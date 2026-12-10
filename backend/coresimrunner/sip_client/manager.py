"""SipClientManager — singleton owning the desktop SIP softphone UA.

Bridges UA callbacks (emitted from the UA's asyncio thread) onto the
FastAPI WebSocket hub, keeps a bounded log buffer for late-joining UI
clients, and provides endpoint + media capability probing.
"""

import asyncio
import socket
import threading
import time
from collections import deque
from typing import Deque, Dict, Optional, Tuple

from loguru import logger
from websockets import connect as ws_connect

from api.ws import ws_hub

from .media import detect_audio_backend, GstRuntime
from .protocol import new_branch, new_call_id, new_tag, parse_server_url
from .ua import SipClientUA


def _empty_snapshot() -> Dict:
    return {
        "registered": False,
        "registering": False,
        "registration_state": "unregistered",
        "registration_error": None,
        "registered_at": None,
        "expires": 600,
        "extension": "",
        "domain": "",
        "contact_uri": "",
        "connection_status": "disconnected",
        "call_state": "idle",
        "call_peer": "",
        "call_direction": "",
        "call_end_reason": "",
        "connected_at": None,
        "media": None,
    }


class SipClientManager:
    """Owns at most one backend SIP UA for the SIP Dialer tab."""

    _instance: Optional["SipClientManager"] = None
    _inst_lock = threading.Lock()

    @classmethod
    def get(cls) -> "SipClientManager":
        with cls._inst_lock:
            if cls._instance is None:
                cls._instance = SipClientManager()
            return cls._instance

    def __init__(self):
        self._lock = threading.RLock()
        self._log_lock = threading.Lock()
        self._ua: Optional[SipClientUA] = None
        self._config_key: Optional[Tuple[str, str, str, str]] = None
        self._logs: Deque[Dict] = deque(maxlen=200)

    # ── event bridge ──

    def _on_event(self, event_type: str, data: Dict):
        if event_type == "sip_client_log":
            entry = {
                "level": data.get("level", "info"),
                "message": data.get("message", ""),
                "time": time.strftime("%H:%M:%S"),
            }
            with self._log_lock:
                self._logs.append(entry)
        try:
            ws_hub.broadcast_sync(event_type, data)
        except Exception as e:
            logger.debug(f"[sip-mgr] broadcast failed: {e}")

    def logs(self) -> list:
        with self._log_lock:
            return list(self._logs)

    # ── lifecycle ──

    def register(self, server_url: str, extension: str, password: str,
                 display_name: str = "UEPhone") -> Dict:
        server_url = (server_url or "").strip()
        extension = (extension or "").strip()
        password = password or ""
        display_name = (display_name or "").strip() or extension
        if not server_url or not extension or not password:
            raise ValueError("server_url, extension and password are required")
        parse_server_url(server_url)  # raises ValueError on invalid scheme/URL

        key = (server_url, extension, password, display_name)
        old_ua: Optional[SipClientUA] = None
        with self._lock:
            ua = self._ua
            if ua is not None and self._config_key == key and ua._thread and ua._thread.is_alive():
                if ua.reg_state in ("registered", "registering"):
                    return ua.snapshot()
                # Same account but previously failed / dropped — retry registration
                ua.register()
                return ua.snapshot()

            old_ua = self._ua
            self._ua = None
            self._config_key = None

        if old_ua is not None:
            old_ua.stop()

        ua = SipClientUA(
            server_url=server_url,
            extension=extension,
            password=password,
            display_name=display_name,
            on_event=self._on_event,
        )
        ua.start()
        with self._lock:
            self._ua = ua
            self._config_key = key
        try:
            ua.register()
        except Exception:
            # Keep the UA alive so the UI can inspect state/logs and retry,
            # unless the transport loop itself died.
            if not (ua._thread and ua._thread.is_alive()):
                with self._lock:
                    if self._ua is ua:
                        self._ua = None
                        self._config_key = None
                ua.stop()
            raise
        return ua.snapshot()

    def unregister(self) -> Dict:
        with self._lock:
            ua, self._ua = self._ua, None
            self._config_key = None
        if ua is not None:
            try:
                ua.unregister()
            finally:
                ua.stop()
        return _empty_snapshot()

    def _require_ua(self) -> SipClientUA:
        with self._lock:
            ua = self._ua
        if ua is None:
            raise RuntimeError("SIP client is not running — register first")
        return ua

    def dial(self, callee: str) -> Dict:
        ua = self._require_ua()
        ua.make_call(callee)
        return ua.snapshot()

    def answer(self) -> Dict:
        ua = self._require_ua()
        ua.answer()
        return ua.snapshot()

    def reject(self) -> Dict:
        ua = self._require_ua()
        ua.reject()
        return ua.snapshot()

    def hangup(self) -> Dict:
        ua = self._require_ua()
        ua.hangup()
        return ua.snapshot()

    def set_muted(self, muted: bool) -> Dict:
        ua = self._require_ua()
        ua.set_muted(muted)
        return ua.snapshot()

    def set_held(self, held: bool) -> Dict:
        ua = self._require_ua()
        ua.set_held(held)
        return ua.snapshot()

    def state(self) -> Dict:
        with self._lock:
            ua = self._ua
        snap = ua.snapshot() if ua is not None else _empty_snapshot()
        snap["media_capabilities"] = media_capabilities()
        return snap

    def shutdown(self):
        try:
            self.unregister()
        except Exception as e:
            logger.debug(f"[sip-mgr] shutdown: {e}")

    # ── probing ──

    async def probe(self, server_url: str) -> Dict:
        """Check GStreamer WebRTC/RTP readiness and SIP endpoint reachability."""
        caps = media_capabilities()
        if not caps["available"]:
            return {"ok": False, "error": caps["error"], "capabilities": caps}

        scheme, host, port, path, _domain = parse_server_url(server_url)
        t0 = time.monotonic()
        try:
            if scheme in ("ws", "wss"):
                import ssl
                ssl_ctx = None
                if scheme == "wss":
                    ssl_ctx = ssl.create_default_context()
                    ssl_ctx.check_hostname = False
                    ssl_ctx.verify_mode = ssl.CERT_NONE
                uri = f"{scheme}://{host}:{port}{path}"
                async with ws_connect(uri, subprotocols=["sip"], ssl=ssl_ctx,
                                      open_timeout=3.5) as ws:
                    subproto = ws.subprotocol
                return {
                    "ok": True, "transport": scheme, "endpoint": uri,
                    "subprotocol": subproto, "latency_ms": round((time.monotonic() - t0) * 1000, 1),
                    "capabilities": caps,
                }
            if scheme == "tcp":
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(host, port), timeout=3.0)
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
                return {
                    "ok": True, "transport": "tcp", "endpoint": f"tcp://{host}:{port}",
                    "latency_ms": round((time.monotonic() - t0) * 1000, 1),
                    "capabilities": caps,
                }
            # UDP: send an out-of-dialog OPTIONS ping and wait for any SIP reply
            loop = asyncio.get_running_loop()
            fut = loop.create_future()

            class _PingProto(asyncio.DatagramProtocol):
                def datagram_received(self, data, addr):
                    if not fut.done():
                        fut.set_result(data)

            transport, _ = await loop.create_datagram_endpoint(
                _PingProto, remote_addr=(host, port))
            try:
                msg = (
                    f"OPTIONS sip:{host}:{port} SIP/2.0\r\n"
                    f"Via: SIP/2.0/UDP 127.0.0.1:5060;branch={new_branch()};rport\r\n"
                    f"From: <sip:probe@127.0.0.1>;tag={new_tag()}\r\n"
                    f"To: <sip:{host}:{port}>\r\n"
                    f"Call-ID: {new_call_id()}\r\n"
                    f"CSeq: 1 OPTIONS\r\n"
                    f"Max-Forwards: 70\r\nContent-Length: 0\r\n\r\n"
                )
                transport.sendto(msg.encode())
                await asyncio.wait_for(fut, timeout=3.0)
            finally:
                transport.close()
            return {
                "ok": True, "transport": "udp", "endpoint": f"udp://{host}:{port}",
                "latency_ms": round((time.monotonic() - t0) * 1000, 1),
                "capabilities": caps,
            }
        except Exception as e:
            return {
                "ok": False, "transport": scheme, "endpoint": f"{scheme}://{host}:{port}",
                "error": str(e) or type(e).__name__, "capabilities": caps,
            }


def media_capabilities() -> Dict:
    """Inspect GStreamer plugins + audio backend without starting a pipeline."""
    try:
        rt = GstRuntime.get()
        Gst = rt.Gst
        needed = [
            "webrtcbin", "opusenc", "opusdec", "mulawenc", "mulawdec",
            "alawenc", "alawdec", "rtpsession", "rtpjitterbuffer",
        ]
        missing = [name for name in needed if Gst.ElementFactory.find(name) is None]
        backend = detect_audio_backend()
        return {
            "available": not missing,
            "error": f"Missing GStreamer plugins: {', '.join(missing)}" if missing else None,
            "gst_version": ".".join(str(x) for x in Gst.version()),
            "webrtc": Gst.ElementFactory.find("webrtcbin") is not None,
            "audio_backend": backend,
            "codecs": ["opus", "ulaw", "alaw"],
        }
    except Exception as e:
        return {
            "available": False,
            "error": f"GStreamer unavailable: {e}",
            "webrtc": False,
            "audio_backend": "null",
            "codecs": [],
        }
