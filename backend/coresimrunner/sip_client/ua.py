"""Asyncio SIP User Agent for the UEPhone backend softphone.

Runs its own event loop on a daemon thread and exposes thread-safe control
methods to FastAPI. Emits state/call/rtp/log events through ``on_event``.
"""

import asyncio
import socket
import ssl
import threading
import time
from typing import Awaitable, Callable, Dict, List, Optional, Tuple

from loguru import logger
from websockets import connect as ws_connect

from .media import (
    PlainRtpMediaSession,
    WebRtcMediaSession,
    alloc_rtp_ports,
    local_ip_for,
)
from .protocol import (
    SipMessage,
    build_digest_header,
    extract_uri,
    extract_uri_user,
    new_branch,
    new_call_id,
    new_tag,
    parse_server_url,
    parse_sip,
)
from .sdp import build_plain_sdp, parse_sdp, pick_audio_codec

REGISTER_EXPIRES = 600
INVITE_TIMEOUT = 25.0
RESPONSE_TIMEOUT = 12.0
STATS_INTERVAL = 1.0

EventCallback = Callable[[str, Dict], None]


class _UdpProtocol(asyncio.DatagramProtocol):
    def __init__(self, ua: "SipClientUA"):
        self.ua = ua

    def datagram_received(self, data: bytes, addr):
        self.ua._on_datagram(data, addr)

    def error_received(self, exc):
        logger.debug(f"[sip-ua] UDP error: {exc}")


class SipClientUA:
    """A single-account SIP softphone UA (registration + one active call)."""

    def __init__(self, server_url: str, extension: str, password: str,
                 display_name: str = "UEPhone",
                 on_event: Optional[EventCallback] = None):
        self.server_url = server_url.strip()
        self.extension = extension.strip()
        self.password = password
        self.display_name = display_name.strip() or extension.strip()
        self.on_event = on_event or (lambda _t, _d: None)

        self.scheme, self.server_host, self.server_port, self.ws_path, self.domain = (
            parse_server_url(self.server_url))

        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._thread: Optional[threading.Thread] = None
        self._started = threading.Event()
        self._stop_event: Optional[asyncio.Event] = None
        self._stopping = False
        self._connect_lock: Optional[asyncio.Lock] = None

        # Transport state
        self._udp_transport: Optional[asyncio.DatagramTransport] = None
        self._tcp_reader: Optional[asyncio.StreamReader] = None
        self._tcp_writer: Optional[asyncio.StreamWriter] = None
        self._ws = None
        self._reader_task: Optional[asyncio.Task] = None
        self._local_ip = "127.0.0.1"
        self._local_port = 0
        self._ws_via_host = f"{new_tag()}.invalid"

        # Registration state
        self.reg_state = "unregistered"   # unregistered|registering|registered|failed
        self.reg_error: Optional[str] = None
        self.registered_at: Optional[float] = None
        self._reg_call_id = new_call_id()
        self._reg_cseq = 0
        self._reg_tag = new_tag()
        self._reg_auth_retries = 0
        self._reg_refresh_task: Optional[asyncio.Task] = None
        self._want_registered = False

        # Call state
        self.call_state = "idle"          # idle|calling|ringing|incoming|connected|on-hold
        self.call_peer = ""
        self.call_direction = ""          # outbound|inbound
        self.call_end_reason = ""
        self.connected_at: Optional[float] = None
        self._call_id = ""
        self._local_tag = ""
        self._remote_tag = ""
        self._local_cseq = 0
        self._invite_branch = ""
        self._local_uri = ""
        self._remote_uri = ""
        self._remote_target = ""
        self._route_set: List[str] = []
        self._via_header = ""
        self._invite_tx_pending = False
        self._reinvite_tx_pending = False
        self._early_media_applied = False
        self._incoming_msg: Optional[SipMessage] = None
        self._incoming_answer_sdp: Optional[str] = None
        self._incoming_answer_ready: Optional[asyncio.Event] = None
        self._early_task: Optional[asyncio.Task] = None
        self._pending_local_rtp: Optional[Tuple[int, int]] = None
        self._pending_incoming_plain: Optional[Tuple] = None
        self._media = None
        self._media_task: Optional[asyncio.Task] = None
        self._outgoing_task: Optional[asyncio.Task] = None
        self._stats_task: Optional[asyncio.Task] = None
        self._hold_remote_addr = False

        # Pending client transactions: branch -> Future[SipMessage]
        self._pending: Dict[str, asyncio.Future] = {}

    # ────────────────────────── lifecycle ──────────────────────────

    def start(self):
        self._thread = threading.Thread(target=self._thread_main, name="sip-ua-loop", daemon=True)
        self._thread.start()
        if not self._started.wait(5.0):
            raise RuntimeError("SIP UA event loop failed to start")

    def _thread_main(self):
        self._loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self._loop)
        self._started.set()
        try:
            self._loop.run_until_complete(self._main())
        except Exception as e:
            logger.exception(f"[sip-ua] loop crashed: {e}")
        finally:
            self._loop.close()

    async def _main(self):
        self._stop_event = asyncio.Event()
        self._connect_lock = asyncio.Lock()
        if self._stopping:
            return
        try:
            self._log("info", f"Starting backend SIP UA ({self.scheme}://{self.server_host}:{self.server_port})")
            await self._connect_transport()
            # Keep loop alive until stop() signals _stop_event
            await self._stop_event.wait()
        finally:
            await self._teardown()

    def _submit(self, coro: Awaitable, timeout: float = 10.0):
        if not self._loop or self._loop.is_closed():
            raise RuntimeError("SIP UA is not running")
        fut = asyncio.run_coroutine_threadsafe(coro, self._loop)
        return fut.result(timeout)

    async def _run_sync(self, fn: Callable, *args):
        """Python 3.8-compatible equivalent of asyncio.to_thread."""
        return await self._loop.run_in_executor(None, lambda: fn(*args))

    def stop(self):
        self._stopping = True
        self._want_registered = False
        if self._loop and not self._loop.is_closed() and self._stop_event is not None:
            try:
                self._loop.call_soon_threadsafe(self._stop_event.set)
            except Exception:
                pass
        if self._thread and self._thread.is_alive() and threading.current_thread() is not self._thread:
            self._thread.join(timeout=8.0)

    async def _teardown(self):
        if self.call_state != "idle":
            try:
                await self._hangup()
            except Exception:
                pass
        self._stopping = True
        if self._reg_refresh_task:
            self._reg_refresh_task.cancel()
        if self._stats_task:
            self._stats_task.cancel()
        if self._media_task:
            self._media_task.cancel()
        if self._outgoing_task and not self._outgoing_task.done():
            self._outgoing_task.cancel()
        await self._stop_media()
        if self.reg_state == "registered":
            try:
                await self._send_register(expires=0)
            except Exception:
                pass
        for fut in self._pending.values():
            if not fut.done():
                fut.cancel()
        self._pending.clear()
        if self._ws:
            try:
                await self._ws.close()
            except Exception:
                pass
        if self._tcp_writer:
            self._tcp_writer.close()
        if self._udp_transport:
            self._udp_transport.close()
        self.reg_state = "unregistered"
        self.call_state = "idle"

    # ────────────────────────── public control API ──────────────────────────

    def register(self):
        self._want_registered = True
        return self._submit(self._register_flow(), timeout=15.0)

    def unregister(self):
        self._want_registered = False
        return self._submit(self._unregister_flow(), timeout=10.0)

    def make_call(self, callee: str):
        return self._submit(self._make_call(callee), timeout=15.0)

    def answer(self):
        return self._submit(self._answer(), timeout=15.0)

    def reject(self):
        return self._submit(self._reject(), timeout=5.0)

    def hangup(self):
        return self._submit(self._hangup(), timeout=8.0)

    def set_muted(self, muted: bool):
        return self._submit(self._set_muted(muted), timeout=3.0)

    def set_held(self, held: bool):
        return self._submit(self._set_held(held), timeout=15.0)

    def snapshot(self) -> Dict:
        return {
            "registered": self.reg_state == "registered",
            "registering": self.reg_state == "registering",
            "registration_state": self.reg_state,
            "registration_error": self.reg_error,
            "registered_at": self.registered_at,
            "expires": REGISTER_EXPIRES,
            "extension": self.extension if self.reg_state == "registered" else "",
            "domain": self.domain,
            "contact_uri": self._contact_uri() if self._local_ip else "",
            "connection_status": "connected" if self._transport_connected() else "disconnected",
            "call_state": self.call_state,
            "call_peer": self.call_peer,
            "call_direction": self.call_direction,
            "call_end_reason": self.call_end_reason,
            "connected_at": self.connected_at,
            "media": self._media.stats() if self._media else None,
        }

    # ────────────────────────── event helpers ──────────────────────────

    def _log(self, level: str, message: str):
        logger.log(level.upper() if level != "success" else "INFO", f"[sip-ua] {message}")
        self.on_event("sip_client_log", {"level": level, "message": message})

    def _emit_state(self):
        self.on_event("sip_client_state", self.snapshot())

    def _emit_call(self, state: Optional[str] = None, reason: str = ""):
        if state is not None:
            self.call_state = state
        if reason:
            self.call_end_reason = reason
        self.on_event("sip_client_call", {
            "state": self.call_state,
            "peer": self.call_peer,
            "direction": self.call_direction,
            "reason": self.call_end_reason,
            "connected_at": self.connected_at,
        })

    def _reset_call(self, reason: str = ""):
        self.call_state = "idle"
        self.call_end_reason = reason
        self.call_peer = ""
        self.call_direction = ""
        self.connected_at = None
        self._incoming_msg = None
        self._incoming_answer_sdp = None
        self._incoming_answer_ready = None
        if self._early_task and not self._early_task.done():
            self._early_task.cancel()
        self._early_task = None
        self._pending_local_rtp = None
        self._pending_incoming_plain = None
        self._media = None
        self._outgoing_task = None
        self._early_media_applied = False
        self._invite_tx_pending = False
        self._reinvite_tx_pending = False
        self._route_set = []
        if self._stats_task:
            self._stats_task.cancel()
            self._stats_task = None
        self.on_event("sip_client_rtp", {
            "codec": "", "local_addr": "", "remote_addr": "",
            "packets_sent": 0, "bytes_sent": 0, "packets_received": 0,
            "bytes_received": 0, "jitter": 0, "packet_loss": 0, "rtt": 0,
        })
        self._emit_call("idle", reason)
        self._emit_state()

    # ────────────────────────── transport ──────────────────────────

    def _transport_connected(self) -> bool:
        if self.scheme == "udp":
            return self._udp_transport is not None
        if self.scheme == "tcp":
            return self._tcp_writer is not None and not self._tcp_writer.is_closing()
        return self._ws is not None and not self._ws.closed

    def _via_hostport(self) -> str:
        if self.scheme in ("ws", "wss"):
            return self._ws_via_host
        return f"{self._local_ip}:{self._local_port}"

    def _contact_uri(self) -> str:
        tp = self.scheme if self.scheme in ("ws", "wss") else self.scheme
        if self.scheme in ("ws", "wss"):
            return f"sip:{self.extension}@{self._ws_via_host};transport=ws"
        return f"sip:{self.extension}@{self._local_ip}:{self._local_port};transport={tp}"

    async def _connect_transport(self):
        if self._connect_lock is not None:
            async with self._connect_lock:
                if self._transport_connected() or self._stopping:
                    return
                await self._connect_transport_locked()
        else:
            await self._connect_transport_locked()

    async def _connect_transport_locked(self):
        if self._stopping:
            return
        try:
            if self.scheme == "udp":
                self._local_ip = local_ip_for(self.server_host)
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.setblocking(False)
                await self._loop.sock_connect(sock, (self.server_host, self.server_port))
                transport, _ = await self._loop.create_datagram_endpoint(
                    lambda: _UdpProtocol(self), sock=sock)
                self._udp_transport = transport
                self._local_port = transport.get_extra_info("sockname")[1]
                self._log("info", f"UDP transport ready on {self._local_ip}:{self._local_port}")
            elif self.scheme == "tcp":
                self._local_ip = local_ip_for(self.server_host)
                self._tcp_reader, self._tcp_writer = await asyncio.wait_for(
                    asyncio.open_connection(self.server_host, self.server_port), timeout=8.0)
                self._local_port = self._tcp_writer.get_extra_info("sockname")[1]
                self._reader_task = asyncio.create_task(self._tcp_read_loop())
                self._log("info", f"TCP connected to {self.server_host}:{self.server_port}")
            else:
                uri = f"{self.scheme}://{self.server_host}:{self.server_port}{self.ws_path}"
                ssl_ctx = None
                if self.scheme == "wss":
                    ssl_ctx = ssl.create_default_context()
                    ssl_ctx.check_hostname = False
                    ssl_ctx.verify_mode = ssl.CERT_NONE
                self._log("info", f"WebSocket connecting to {uri} …")
                self._ws = await ws_connect(
                    uri, subprotocols=["sip"], ssl=ssl_ctx,
                    open_timeout=8.0, ping_interval=20.0, ping_timeout=20.0)
                self._local_ip = local_ip_for(self.server_host)
                self._local_port = 0
                self._reader_task = asyncio.create_task(self._ws_read_loop())
                self._log("success", f"WebSocket connected ({uri})")
        except Exception as e:
            self.reg_state = "failed"
            self.reg_error = f"Transport connection failed: {e}"
            self._log("error", self.reg_error)
            self._emit_state()
            raise

    def _send_raw(self, text: str):
        data = text.encode()
        if self.scheme == "udp" and self._udp_transport:
            # Socket is already connected to (server_host, server_port).
            self._udp_transport.sendto(data)
        elif self.scheme == "tcp" and self._tcp_writer:
            self._tcp_writer.write(data)
        elif self.scheme in ("ws", "wss") and self._ws:
            asyncio.ensure_future(self._ws.send(text))

    async def _tcp_read_loop(self):
        buf = b""
        try:
            while self._tcp_reader and not self._stopping:
                chunk = await self._tcp_reader.read(65536)
                if not chunk:
                    break
                buf += chunk
                while True:
                    idx = buf.find(b"\r\n\r\n")
                    if idx < 0:
                        break
                    head = buf[:idx].decode("utf-8", errors="replace")
                    clen = 0
                    for line in head.split("\r\n")[1:]:
                        if line.lower().startswith("content-length:"):
                            clen = int(line.split(":", 1)[1].strip() or 0)
                    total = idx + 4 + clen
                    if len(buf) < total:
                        break
                    raw, buf = buf[:total], buf[total:]
                    msg = parse_sip(raw)
                    if msg:
                        self._dispatch(msg)
        except Exception as e:
            if not self._stopping:
                self._log("warning", f"TCP read ended: {e}")
        finally:
            self._tcp_writer = None
            if not self._stopping:
                self.reg_state = "failed"
                self.reg_error = "SIP TCP connection lost"
                self._emit_state()

    async def _ws_read_loop(self):
        try:
            while self._ws and not self._stopping:
                raw = await self._ws.recv()
                if isinstance(raw, bytes):
                    raw = raw.decode("utf-8", errors="replace")
                msg = parse_sip(raw)
                if msg:
                    self._dispatch(msg)
        except Exception as e:
            if not self._stopping:
                self._log("warning", f"WebSocket closed: {e}")
        finally:
            self._ws = None
            if not self._stopping:
                was_registered = self.reg_state == "registered"
                self.reg_state = "unregistered"
                self.reg_error = "SIP WebSocket disconnected"
                self._emit_state()
                if was_registered and self._want_registered and not self._stopping:
                    await asyncio.sleep(3.0)
                    try:
                        await self._connect_transport()
                        await self._register_flow()
                    except Exception:
                        pass

    def _on_datagram(self, data: bytes, addr):
        msg = parse_sip(data)
        if msg:
            self._dispatch(msg)

    def _dispatch(self, msg: SipMessage):
        try:
            if msg.is_request:
                self._handle_request(msg)
            else:
                self._handle_response(msg)
        except Exception as e:
            logger.exception(f"[sip-ua] dispatch error: {e}")

    # ────────────────────────── transactions ──────────────────────────

    async def _send_request(self, method: str, uri: str, headers: str,
                            body: str = "", timeout: float = RESPONSE_TIMEOUT,
                            branch: Optional[str] = None) -> SipMessage:
        br = branch or new_branch()
        if body and "Content-Length:" not in headers:
            headers += f"Content-Length: {len(body.encode())}\r\n"
        elif not body and "Content-Length:" not in headers:
            headers += "Content-Length: 0\r\n"
        via = f"Via: SIP/2.0/{self.scheme.upper()} {self._via_hostport()};branch={br}"
        if self.scheme == "udp":
            via += ";rport"
        text = f"{method} {uri} SIP/2.0\r\n{via}\r\n{headers}\r\n{body}"
        fut = self._loop.create_future()
        self._pending[br] = fut
        self._send_raw(text)
        if self.scheme != "udp":
            try:
                return await asyncio.wait_for(fut, timeout=timeout)
            finally:
                self._pending.pop(br, None)

        # UDP retransmissions: T1=0.5s doubling up to 4s (RFC 3261)
        elapsed = 0.0
        interval = 0.5
        while elapsed < timeout:
            try:
                return await asyncio.wait_for(asyncio.shield(fut), timeout=interval)
            except asyncio.TimeoutError:
                elapsed += interval
                if fut.done():
                    return fut.result()
                if elapsed >= timeout:
                    self._pending.pop(br, None)
                    raise
                self._send_raw(text)
                interval = min(interval * 2, 4.0)
        self._pending.pop(br, None)
        raise asyncio.TimeoutError(f"{method} timed out")

    def _handle_response(self, msg: SipMessage):
        # CANCEL responses match the INVITE branch; ACK for non-2xx matches too.
        br = msg.branch
        fut = self._pending.get(br)
        if fut and not fut.done():
            cseq_num, cseq_method = msg.cseq
            # INVITE 1xx responses are provisional: never resolve the INVITE future.
            if cseq_method == "INVITE" and msg.status_code < 200:
                cb = getattr(fut, "_invite_progress_cb", None)
                if cb:
                    cb(msg)
                return
            # CANCEL shares branch with INVITE: route CANCEL 200 OK only to CANCEL waiter
            expected = getattr(fut, "_method", "")
            if expected and cseq_method and cseq_method != expected:
                return
            self._pending.pop(br, None)
            fut.set_result(msg)

    def _base_headers(self, call_id: str, cseq: int, method: str,
                      from_uri: str, from_tag: str,
                      to_uri: str, to_tag: str = "",
                      routes: Optional[List[str]] = None,
                      contact: bool = False) -> str:
        to = f"<{to_uri}>" + (f";tag={to_tag}" if to_tag else "")
        h = (
            f"Max-Forwards: 70\r\n"
            f"From: \"{self.display_name}\" <{from_uri}>;tag={from_tag}\r\n"
            f"To: {to}\r\n"
            f"Call-ID: {call_id}\r\n"
            f"CSeq: {cseq} {method}\r\n"
        )
        for r in (routes or []):
            h += f"Route: {r}\r\n"
        if contact:
            h += f"Contact: <{self._contact_uri()}>\r\n"
        return h

    # ────────────────────────── registration ──────────────────────────

    async def _register_flow(self):
        if not self._transport_connected():
            await self._connect_transport()
        self.reg_state = "registering"
        self.reg_error = None
        self._reg_auth_retries = 0
        self._emit_state()
        self._log("info", f"Registering sip:{self.extension}@{self.domain} …")
        try:
            resp = await self._send_register(expires=REGISTER_EXPIRES)
        except asyncio.TimeoutError:
            self.reg_state = "failed"
            self.reg_error = (
                f"Timeout — no REGISTER response from {self.server_host}:{self.server_port} "
                f"within {RESPONSE_TIMEOUT}s"
            )
            self._log("error", self.reg_error)
            self._emit_state()
            return

        while resp.status_code in (401, 407) and self._reg_auth_retries < 2:
            self._reg_auth_retries += 1
            hdr_name = "www-authenticate" if resp.status_code == 401 else "proxy-authenticate"
            challenge = resp.get(hdr_name)
            if not challenge:
                break
            self._log("info", f"REGISTER challenged ({resp.status_code}) — sending Digest credentials")
            try:
                resp = await self._send_register(expires=REGISTER_EXPIRES, challenge=challenge,
                                                 proxy=(resp.status_code == 407))
            except asyncio.TimeoutError:
                resp = None
                break

        if resp is None:
            self.reg_state = "failed"
            self.reg_error = "Registration timed out during digest authentication"
            self._emit_state()
            return

        if resp.status_code == 200:
            self.reg_state = "registered"
            self.reg_error = None
            self.registered_at = time.time()
            self._log("success", f"Registered as sip:{self.extension}@{self.domain}")
            if self._reg_refresh_task:
                self._reg_refresh_task.cancel()
            self._reg_refresh_task = asyncio.create_task(self._refresh_loop())
            self._emit_state()
        else:
            self.reg_state = "failed"
            hint = {
                403: "Forbidden (check password or endpoint permissions)",
                404: f"Registrar AOR mismatch (server needs aors={self.extension})",
                401: "Digest authentication failed (wrong extension or password)",
            }.get(resp.status_code, "")
            self.reg_error = f"Registration failed: {resp.status_code} {resp.reason}".strip()
            if hint:
                self.reg_error += f" — {hint}"
            self._log("error", self.reg_error)
            self._emit_state()

    async def _send_register(self, expires: int, challenge: str = "",
                             proxy: bool = False) -> SipMessage:
        self._reg_cseq += 1
        target = f"sip:{self.domain}"
        aor = f"sip:{self.extension}@{self.domain}"
        headers = self._base_headers(
            self._reg_call_id, self._reg_cseq, "REGISTER",
            aor, self._reg_tag, aor, contact=False)
        headers += (
            f"Contact: <{self._contact_uri()}>;expires={expires}\r\n"
            f"Expires: {expires}\r\n"
            f"User-Agent: UEPhone/1.0 (Backend SIP)\r\n"
        )
        if challenge:
            auth_hdr = "Proxy-Authorization" if proxy else "Authorization"
            auth_val = build_digest_header("REGISTER", target, self.extension,
                                           self.password, challenge)
            headers += f"{auth_hdr}: {auth_val}\r\n"
        return await self._send_request("REGISTER", target, headers, timeout=RESPONSE_TIMEOUT)

    async def _refresh_loop(self):
        try:
            while not self._stopping and self.reg_state == "registered":
                await asyncio.sleep(REGISTER_EXPIRES * 0.75)
                if self.reg_state == "registered" and not self._stopping:
                    self._log("info", "Refreshing SIP registration")
                    await self._register_flow()
        except asyncio.CancelledError:
            pass

    async def _unregister_flow(self):
        if self._reg_refresh_task:
            self._reg_refresh_task.cancel()
            self._reg_refresh_task = None
        if self.reg_state in ("registered", "registering") and self._transport_connected():
            try:
                await self._send_register(expires=0)
            except Exception:
                pass
        self.reg_state = "unregistered"
        self.registered_at = None
        self.reg_error = None
        self._log("info", "Unregistered")
        if self.call_state != "idle":
            await self._hangup()
        self._emit_state()

    # ────────────────────────── SDP / media negotiation ──────────────────────────

    def _is_webrtc_sdp(self, sdp_text: str) -> bool:
        s = parse_sdp(sdp_text)
        m = s.audio
        return bool(m and m.is_webrtc)

    def _pick_plain_codec(self, sdp_text: str) -> Tuple[str, int, int, int]:
        s = parse_sdp(sdp_text)
        m = s.audio
        if not m:
            raise RuntimeError("remote SDP has no audio media")
        chosen = pick_audio_codec(m, ("PCMU", "PCMA", "OPUS"))
        if not chosen:
            raise RuntimeError("no common audio codec (need PCMU, PCMA or Opus)")
        return chosen

    async def _start_plain_media(self, remote_ip: str, remote_port: int,
                                 remote_rtcp: int, codec: Tuple[str, int, int, int],
                                 local_rtp_port: Optional[int] = None,
                                 local_rtcp_port: Optional[int] = None):
        if self._media:
            return
        loop = asyncio.get_running_loop()
        media = PlainRtpMediaSession(
            self._local_ip, remote_ip, remote_port, remote_rtcp, codec,
            local_rtp_port=local_rtp_port, local_rtcp_port=local_rtcp_port,
            on_ready=lambda: loop.call_soon_threadsafe(self._on_media_ready),
            on_failed=lambda err: loop.call_soon_threadsafe(self._on_media_failed, err),
        )
        await self._run_sync(media.start)
        self._media = media
        self._start_stats_loop()

    async def _start_webrtc_with_answer(self, media: WebRtcMediaSession):
        self._media = media
        self._start_stats_loop()

    def _on_media_ready(self):
        self._log("success", f"Media active ({self._media.codec if self._media else 'audio'})")
        self._emit_state()

    def _on_media_failed(self, err: str):
        self._log("error", f"Media failed: {err}")
        self.reg_error = err
        self._emit_state()

    async def _stop_media(self):
        media, self._media = self._media, None
        if media:
            await self._run_sync(media.stop)
        if self._stats_task:
            self._stats_task.cancel()
            self._stats_task = None

    def _start_stats_loop(self):
        if self._stats_task:
            self._stats_task.cancel()
        self._stats_task = asyncio.create_task(self._stats_loop())

    async def _stats_loop(self):
        try:
            while not self._stopping and self._media:
                if self._media:
                    self.on_event("sip_client_rtp", self._media.stats())
                await asyncio.sleep(STATS_INTERVAL)
        except asyncio.CancelledError:
            pass

    # ────────────────────────── outgoing calls ──────────────────────────

    async def _make_call(self, callee: str):
        if self.reg_state != "registered":
            raise RuntimeError("Not registered — register first")
        if self.call_state != "idle":
            raise RuntimeError("A call is already active")
        callee = callee.strip()
        if not callee:
            raise ValueError("callee is required")
        target_uri = callee if callee.lower().startswith("sip:") else f"sip:{callee}@{self.domain}"
        if extract_uri_user(target_uri) == self.extension:
            raise ValueError(f"Cannot call your own extension ({self.extension})")

        self.call_peer = extract_uri_user(target_uri) or callee
        self.call_direction = "outbound"
        self.call_end_reason = ""
        self.connected_at = None
        self._local_uri = f"sip:{self.extension}@{self.domain}"
        self._remote_uri = target_uri
        self._remote_target = target_uri
        self._call_id = new_call_id(self.domain)
        self._local_tag = new_tag()
        self._remote_tag = ""
        self._local_cseq = 1
        self._route_set = []
        self._early_media_applied = False
        self._emit_call("calling")

        # WebSocket endpoints in VoxEra/RANtern are WebRTC (DTLS-SRTP); UDP/TCP are classic RTP.
        use_webrtc = self.scheme in ("ws", "wss")
        codec_pref = "OPUS" if use_webrtc else "PCMU"
        # Non-blocking like JsSIP: return once INVITE is dispatched; progress,
        # early media, 200 OK and failures arrive via events.
        call_id = self._call_id
        self._outgoing_task = asyncio.create_task(
            self._run_outgoing_invite(call_id, target_uri, use_webrtc, codec_pref))

    async def _run_outgoing_invite(self, call_id: str, target_uri: str,
                                   use_webrtc: bool, codec_pref: str):
        try:
            await self._send_outgoing_invite(target_uri, use_webrtc, codec_pref)
        except asyncio.CancelledError:
            pass
        except Exception as e:
            if self._call_id != call_id or self.call_state == "idle":
                return  # already cancelled/hung up locally
            self._log("error", str(e))
            await self._stop_media()
            self._reset_call(str(e))

    async def _send_outgoing_invite(self, target_uri: str, use_webrtc: bool, codec_pref: str):
        if use_webrtc:
            media = WebRtcMediaSession(
                self.server_host, codec_name=codec_pref,
                on_ready=self._on_media_ready, on_failed=self._on_media_failed)
            sdp_offer = await self._run_sync(media.create_offer, 1.2)
            self._media = media
        else:
            rtp_port, rtcp_port = alloc_rtp_ports()
            self._pending_local_rtp = (rtp_port, rtcp_port)
            codec_map = {"PCMU": ("PCMU", 0, 8000, 1), "PCMA": ("PCMA", 8, 8000, 1),
                         "OPUS": ("OPUS", 111, 48000, 1)}
            ordered = [codec_pref] + [c for c in ("PCMU", "PCMA", "OPUS") if c != codec_pref]
            sdp_offer = build_plain_sdp(self._local_ip, rtp_port, rtcp_port,
                                        [codec_map[c] for c in ordered])

        self._invite_branch = new_branch()
        headers = self._base_headers(
            self._call_id, self._local_cseq, "INVITE",
            self._local_uri, self._local_tag, target_uri, contact=True)
        headers += (
            "Allow: INVITE, ACK, CANCEL, BYE, OPTIONS, INFO, UPDATE\r\n"
            "Supported: replaces\r\n"
            "Content-Type: application/sdp\r\n"
        )
        self._log("info", f"INVITE {target_uri} ({'WebRTC' if use_webrtc else 'RTP/' + codec_pref})")
        self._invite_tx_pending = True

        progress: List[SipMessage] = []
        fut = self._loop.create_future()

        def on_progress(resp: SipMessage):
            progress.append(resp)
            self._log("info", f"SIP {resp.status_code} {resp.reason}")
            if resp.status_code in (180, 183):
                self._emit_call("ringing")

        # Register a progress-aware future on the INVITE branch
        self._pending[self._invite_branch] = fut
        fut._invite_progress_cb = on_progress  # type: ignore[attr-defined]
        fut._method = "INVITE"  # type: ignore[attr-defined]

        body = sdp_offer
        via = f"Via: SIP/2.0/{self.scheme.upper()} {self._via_hostport()};branch={self._invite_branch}"
        if self.scheme == "udp":
            via += ";rport"
        wire = f"INVITE {target_uri} SIP/2.0\r\n{via}\r\n{headers}Content-Length: {len(body.encode())}\r\n\r\n{body}"
        self._send_raw(wire)

        # Early-media polling + UDP retransmissions + final response wait
        retransmit_task = self._start_invite_retransmit(wire, self._invite_branch, fut)
        try:
            deadline = time.time() + INVITE_TIMEOUT
            resp: Optional[SipMessage] = None
            seen = 0
            while time.time() < deadline:
                if fut.done():
                    resp = fut.result()
                    break
                while seen < len(progress):
                    r = progress[seen]
                    seen += 1
                    if r.status_code == 183 and r.body and not self._early_media_applied:
                        if self._early_task is None or self._early_task.done():
                            self._early_task = asyncio.create_task(
                                self._apply_remote_sdp(r.body, early=True))
                await asyncio.sleep(0.05)
            if resp is None:
                if self._media:
                    await self._stop_media()
                raise TimeoutError(f"No response to INVITE within {int(INVITE_TIMEOUT)}s")
        finally:
            if retransmit_task:
                retransmit_task.cancel()
            self._pending.pop(self._invite_branch, None)
            self._invite_tx_pending = False

        if resp.status_code in (401, 407):
            hdr_name = "www-authenticate" if resp.status_code == 401 else "proxy-authenticate"
            challenge = resp.get(hdr_name)
            if challenge:
                self._send_ack_non2xx(resp)
                auth_hdr = "Proxy-Authorization" if resp.status_code == 407 else "Authorization"
                auth_val = build_digest_header("INVITE", target_uri, self.extension,
                                               self.password, challenge)
                self._local_cseq += 1
                hdrs2 = self._base_headers(
                    self._call_id, self._local_cseq, "INVITE",
                    self._local_uri, self._local_tag, target_uri, contact=True)
                hdrs2 += (
                    f"{auth_hdr}: {auth_val}\r\n"
                    "Allow: INVITE, ACK, CANCEL, BYE, OPTIONS, INFO, UPDATE\r\n"
                    "Supported: replaces\r\n"
                    "Content-Type: application/sdp\r\n"
                )
                self._log("info", f"INVITE challenged ({resp.status_code}) — retrying with Digest")
                self._invite_branch = new_branch()
                self._invite_tx_pending = True
                fut2 = self._loop.create_future()
                fut2._method = "INVITE"  # type: ignore[attr-defined]
                self._pending[self._invite_branch] = fut2
                br = self._invite_branch
                via2 = f"Via: SIP/2.0/{self.scheme.upper()} {self._via_hostport()};branch={br}"
                if self.scheme == "udp":
                    via2 += ";rport"
                wire2 = f"INVITE {target_uri} SIP/2.0\r\n{via2}\r\n{hdrs2}Content-Length: {len(body.encode())}\r\n\r\n{body}"
                self._send_raw(wire2)
                rt2 = self._start_invite_retransmit(wire2, br, fut2)
                try:
                    resp = await asyncio.wait_for(fut2, timeout=INVITE_TIMEOUT)
                except asyncio.TimeoutError:
                    raise TimeoutError("INVITE (authenticated) timed out")
                finally:
                    if rt2:
                        rt2.cancel()
                    self._pending.pop(br, None)
                    self._invite_tx_pending = False

        if 300 <= resp.status_code < 700:
            self._send_ack_non2xx(resp)
            if use_webrtc and resp.status_code in (488, 415, 606, 500):
                # Endpoint may not support Opus/WebRTC — retry once with PCMU
                await self._stop_media()
                self._log("warning", f"INVITE rejected ({resp.status_code}) — retrying with PCMU")
                self._local_cseq += 1
                await self._send_outgoing_invite(target_uri, True, "PCMU")
                return
            raise RuntimeError(f"Call failed: {resp.status_code} {resp.reason}".strip())

        # 2xx OK — establish dialog and media
        self._remote_tag = resp.header_param("to", "tag") or self._remote_tag
        rr = resp.get_all("record-route")
        self._route_set = list(reversed(rr))
        contact_uri = extract_uri(resp.get("contact"))
        if contact_uri.lower().startswith(("sip:", "sips:")):
            self._remote_target = contact_uri

        if self._early_task and not self._early_task.done():
            try:
                await self._early_task
            except Exception as e:
                self._log("warning", f"Early media setup failed: {e}")
        if resp.body and "application/sdp" in resp.get("content-type", "application/sdp"):
            await self._apply_remote_sdp(resp.body, early=False)

        self._send_ack_2xx(resp)
        self.connected_at = time.time()
        self._emit_call("connected")
        self._emit_state()
        self._log("success", f"Call connected to {self.call_peer}")

    async def _apply_remote_sdp(self, sdp_text: str, early: bool):
        if early and self._early_media_applied:
            return
        s = parse_sdp(sdp_text)
        m = s.audio
        if not m or m.port == 0:
            return
        remote_ip = m.connection or s.connection or self.server_host

        if self.scheme in ("ws", "wss") and m.is_webrtc:
            if not isinstance(self._media, WebRtcMediaSession):
                return
            if early:
                await self._run_sync(self._media.set_remote_answer, sdp_text)
                self._start_stats_loop()
            else:
                if not self._early_media_applied:
                    await self._run_sync(self._media.set_remote_answer, sdp_text)
            self._early_media_applied = True
            return

        # Plain RTP path
        if isinstance(self._media, WebRtcMediaSession):
            # Server answered plain RTP to a WebSocket WebRTC offer — unlikely,
            # but fail cleanly rather than leaking the peer connection.
            await self._stop_media()
            raise RuntimeError("Server answered plain RTP to a WebRTC offer")
        codec = self._pick_plain_codec(sdp_text)
        rtcp_port = m.port + 1
        if self._media is None:
            lport, lrtcp = self._pending_local_rtp or (None, None)
            await self._start_plain_media(remote_ip, m.port, rtcp_port, codec, lport, lrtcp)
        self._early_media_applied = True

    def _start_invite_retransmit(self, wire: str, branch: str, fut: asyncio.Future):
        if self.scheme != "udp":
            return None

        async def _loop():
            interval = 0.5
            elapsed = 0.0
            try:
                while not fut.done() and elapsed < INVITE_TIMEOUT:
                    await asyncio.sleep(interval)
                    elapsed += interval
                    if not fut.done() and elapsed < INVITE_TIMEOUT:
                        self._send_raw(wire)
                        interval = min(interval * 2, 4.0)
            except asyncio.CancelledError:
                pass

        return asyncio.create_task(_loop())

    def _send_ack_2xx(self, resp: SipMessage):
        to_hdr = resp.get("to")
        to_tag = resp.header_param("to", "tag")
        to = f"<{self._remote_uri}>" + (f";tag={to_tag}" if to_tag else "")
        rr = "".join(f"Route: {r}\r\n" for r in reversed(resp.get_all("record-route")))
        cseq_num, _ = resp.cseq
        br = new_branch()
        via = f"Via: SIP/2.0/{self.scheme.upper()} {self._via_hostport()};branch={br}"
        msg = (
            f"ACK {self._remote_target} SIP/2.0\r\n"
            f"{via}\r\n"
            f"Max-Forwards: 70\r\n"
            f"From: \"{self.display_name}\" <{self._local_uri}>;tag={self._local_tag}\r\n"
            f"To: {to}\r\n"
            f"Call-ID: {self._call_id}\r\n"
            f"CSeq: {cseq_num or self._local_cseq} ACK\r\n"
            f"{rr}"
            f"Content-Length: 0\r\n\r\n"
        )
        self._send_raw(msg)

    def _send_ack_non2xx(self, resp: SipMessage):
        to_tag = resp.header_param("to", "tag")
        to = f"<{self._remote_uri}>" + (f";tag={to_tag}" if to_tag else "")
        br = resp.branch or new_branch()
        via = f"Via: SIP/2.0/{self.scheme.upper()} {self._via_hostport()};branch={br}"
        if self.scheme == "udp":
            via += ";rport"
        cseq_num, _ = resp.cseq
        msg = (
            f"ACK {self._remote_uri} SIP/2.0\r\n"
            f"{via}\r\n"
            f"Max-Forwards: 70\r\n"
            f"From: \"{self.display_name}\" <{self._local_uri}>;tag={self._local_tag}\r\n"
            f"To: {to}\r\n"
            f"Call-ID: {self._call_id}\r\n"
            f"CSeq: {cseq_num or self._local_cseq} ACK\r\n"
            f"Content-Length: 0\r\n\r\n"
        )
        self._send_raw(msg)

    # ────────────────────────── incoming calls ──────────────────────────

    def _handle_request(self, msg: SipMessage):
        method = msg.method
        if method == "INVITE":
            if self.call_state != "idle" and msg.call_id == self._call_id:
                if self.call_state == "incoming":
                    # Retransmitted initial INVITE — repeat 180 Ringing
                    self._send_simple_response(msg, 180, "Ringing",
                                               extra_headers=f"Contact: <{self._contact_uri()}>\r\n")
                elif self.call_state in ("connected", "on-hold"):
                    # In-dialog re-INVITE (e.g. Asterisk post-answer SDP refresh)
                    asyncio.create_task(self._on_reinvite(msg))
                return
            asyncio.create_task(self._on_invite(msg))
        elif method == "ACK":
            if self.call_state == "incoming" and self._incoming_answer_sdp is not None:
                # ACK after our 200 OK
                self.connected_at = time.time()
                self._emit_call("connected")
                self._emit_state()
                self._log("success", f"Incoming call from {self.call_peer} connected")
        elif method == "CANCEL":
            if msg.call_id != self._call_id:
                self._send_simple_response(msg, 481, "Call/Transaction Does Not Exist")
                return
            self._send_simple_response(msg, 200, "OK")
            if self.call_state in ("incoming", "calling", "ringing"):
                self._send_simple_response(self._incoming_msg or msg, 487, "Request Terminated")
                self._log("info", "Incoming call cancelled by remote")
                asyncio.create_task(self._end_call_cleanup("Cancelled by remote"))
        elif method == "BYE":
            if msg.call_id != self._call_id:
                self._send_simple_response(msg, 481, "Call/Transaction Does Not Exist")
                return
            self._send_simple_response(msg, 200, "OK")
            self._log("info", "Remote party hung up (BYE)")
            asyncio.create_task(self._end_call_cleanup("Remote ended call"))
        elif method == "OPTIONS":
            self._send_simple_response(msg, 200, "OK")
        else:
            self._send_simple_response(msg, 405, "Method Not Allowed")

    def _send_simple_response(self, req: SipMessage, code: int, reason: str,
                              extra_headers: str = "", body: str = ""):
        via_lines = "".join(f"Via: {v}\r\n" for v in req.get_all("via"))
        to = req.get("to")
        if code > 100 and "tag=" not in to.lower():
            to += f";tag={self._local_tag or new_tag()}"
        headers = (
            f"{via_lines}"
            f"From: {req.get('from')}\r\n"
            f"To: {to}\r\n"
            f"Call-ID: {req.call_id}\r\n"
            f"CSeq: {req.get('cseq')}\r\n"
            f"{extra_headers}"
            f"Content-Length: {len(body.encode())}\r\n\r\n{body}"
        )
        self._send_raw(f"SIP/2.0 {code} {reason}\r\n{headers}")

    async def _on_invite(self, msg: SipMessage):
        if self.call_state != "idle":
            self._send_simple_response(msg, 486, "Busy Here")
            return
        if self.reg_state != "registered":
            self._send_simple_response(msg, 480, "Temporarily Unavailable")
            return

        self._call_id = msg.call_id
        self._remote_tag = msg.header_param("from", "tag")
        self._local_tag = new_tag()
        self._local_cseq = msg.cseq[0] + 1
        self._local_uri = f"sip:{self.extension}@{self.domain}"
        self._remote_uri = extract_uri(msg.get("from"))
        self._remote_target = extract_uri(msg.get("contact")) or self._remote_uri
        self._route_set = msg.get_all("record-route")
        # Asterisk endpoints configured with from_user rewrite From on outgoing
        # calls; prefer P-Asserted-Identity / Remote-Party-ID for caller ID.
        id_hdr = msg.get("p-asserted-identity") or msg.get("remote-party-id")
        caller = (
            extract_uri_user(id_hdr)
            or extract_display_name(id_hdr)
            or extract_uri_user(self._remote_uri)
            or extract_display_name(msg.get("from"))
            or "Unknown"
        )
        self.call_peer = caller
        self.call_direction = "inbound"
        self.call_end_reason = ""
        self.connected_at = None
        self._incoming_msg = msg
        self._incoming_answer_sdp = None
        self._incoming_answer_ready = asyncio.Event()

        self._log("info", f"Incoming INVITE from {caller}")
        self._send_simple_response(msg, 100, "Trying")
        self._send_simple_response(msg, 180, "Ringing",
                                   extra_headers=f"Contact: <{self._contact_uri()}>\r\n")
        self._emit_call("incoming")

        # Pre-negotiate SDP answer in the background so Answer is instant.
        asyncio.create_task(self._prepare_incoming_answer(msg))

    async def _prepare_incoming_answer(self, msg: SipMessage):
        try:
            if not msg.body:
                return
            if self._is_webrtc_sdp(msg.body):
                s = parse_sdp(msg.body)
                chosen = pick_audio_codec(s.audio, ("OPUS", "PCMU", "PCMA")) if s.audio else None
                if not chosen:
                    self._send_simple_response(msg, 488, "Not Acceptable Here")
                    return
                media = WebRtcMediaSession(
                    self.server_host, codec_name=chosen[0],
                    on_ready=self._on_media_ready, on_failed=self._on_media_failed)
                answer = await self._run_sync(media.create_answer, msg.body, 1.2)
                if self._incoming_msg is not msg:
                    await self._run_sync(media.stop)
                    return
                self._media = media
                self._incoming_answer_sdp = answer
            else:
                codec = self._pick_plain_codec(msg.body)
                s = parse_sdp(msg.body)
                remote_ip = s.audio.connection or s.connection or self.server_host
                from .media import alloc_rtp_ports
                rtp_port, rtcp_port = alloc_rtp_ports()
                self._incoming_answer_sdp = build_plain_sdp(
                    self._local_ip, rtp_port, rtcp_port, [codec])
                self._pending_incoming_plain = (remote_ip, s.audio.port, s.audio.port + 1, codec,
                                                rtp_port, rtcp_port)
            if self._incoming_answer_ready:
                self._incoming_answer_ready.set()
        except Exception as e:
            self._log("error", f"Failed to prepare call answer: {e}")
            if self._incoming_msg is msg:
                self._send_simple_response(msg, 488, "Not Acceptable Here")
                await self._end_call_cleanup(str(e))

    async def _answer(self):
        msg = self._incoming_msg
        if self.call_state != "incoming" or not msg:
            raise RuntimeError("No incoming call to answer")
        if self._incoming_answer_ready and not self._incoming_answer_ready.is_set():
            self._log("info", "Preparing audio answer…")
            try:
                await asyncio.wait_for(self._incoming_answer_ready.wait(), timeout=6.0)
            except asyncio.TimeoutError:
                raise RuntimeError("Audio setup timed out — try again")
        if not self._incoming_answer_sdp:
            raise RuntimeError("Audio negotiation failed")

        if not isinstance(self._media, WebRtcMediaSession):
            remote_ip, rport, rrtcp, codec, lport, lrtcp = self._pending_incoming_plain
            await self._start_plain_media(remote_ip, rport, rrtcp, codec, lport, lrtcp)

        extra = (
            f"Contact: <{self._contact_uri()}>\r\n"
            f"Allow: INVITE, ACK, CANCEL, BYE, OPTIONS, INFO, UPDATE\r\n"
            f"Content-Type: application/sdp\r\n"
        )
        self._send_simple_response(msg, 200, "OK", extra_headers=extra,
                                   body=self._incoming_answer_sdp)
        self._start_stats_loop()

    async def _reject(self):
        msg = self._incoming_msg
        if self.call_state != "incoming" or not msg:
            return
        self._send_simple_response(msg, 486, "Busy Here")
        self._log("info", f"Rejected incoming call from {self.call_peer}")
        await self._end_call_cleanup("Rejected")

    async def _on_reinvite(self, msg: SipMessage):
        self._send_simple_response(msg, 100, "Trying")
        try:
            direction = "sendonly" if self.call_state == "on-hold" else "sendrecv"
            if msg.body and self._is_webrtc_sdp(msg.body):
                if not isinstance(self._media, WebRtcMediaSession):
                    self._send_simple_response(msg, 488, "Not Acceptable Here")
                    return
                sdp = await self._run_sync(self._media.create_answer, msg.body, 1.5, True)
            elif msg.body:
                s = parse_sdp(msg.body)
                m = s.audio
                if not m or m.port == 0:
                    self._send_simple_response(msg, 488, "Not Acceptable Here")
                    return
                codec = self._pick_plain_codec(msg.body)
                remote_ip = m.connection or s.connection or self.server_host
                if isinstance(self._media, PlainRtpMediaSession):
                    await self._run_sync(self._media.update_remote,
                                         remote_ip, m.port, m.port + 1)
                    lport, lrtcp = self._media.local_rtp_port, self._media.local_rtcp_port
                else:
                    lport, lrtcp = alloc_rtp_ports()
                    await self._start_plain_media(remote_ip, m.port, m.port + 1,
                                                  codec, lport, lrtcp)
                sdp = build_plain_sdp(self._local_ip, lport, lrtcp, [codec], direction=direction)
            else:
                # Offerless re-INVITE: answer with our current local media description
                if isinstance(self._media, PlainRtpMediaSession):
                    enc_map = {"ulaw": ("PCMU", 0, 8000, 1), "alaw": ("PCMA", 8, 8000, 1),
                               "opus": ("OPUS", 111, 48000, 1)}
                    codec = enc_map.get(self._media.codec, ("PCMU", 0, 8000, 1))
                    sdp = build_plain_sdp(self._local_ip, self._media.local_rtp_port,
                                          self._media.local_rtcp_port, [codec], direction=direction)
                else:
                    self._send_simple_response(msg, 488, "Not Acceptable Here")
                    return
            extra = (
                f"Contact: <{self._contact_uri()}>\r\n"
                f"Allow: INVITE, ACK, CANCEL, BYE, OPTIONS, INFO, UPDATE\r\n"
                f"Content-Type: application/sdp\r\n"
            )
            self._send_simple_response(msg, 200, "OK", extra_headers=extra, body=sdp)
            self._log("info", "Answered in-dialog re-INVITE")
        except Exception as e:
            self._log("warning", f"re-INVITE failed: {e}")
            self._send_simple_response(msg, 500, "Server Internal Error")

    async def _end_call_cleanup(self, reason: str):
        await self._stop_media()
        self._reset_call(reason)

    # ────────────────────────── hangup / mute / hold ──────────────────────────

    async def _hangup(self):
        if self.call_state == "idle":
            return
        try:
            if self.call_state == "incoming" and self._incoming_msg:
                self._send_simple_response(self._incoming_msg, 486, "Busy Here")
                self._log("info", "Rejected incoming call")
            elif self.call_direction == "outbound" and self._invite_tx_pending:
                cseq_num = 1
                hdrs = self._base_headers(
                    self._call_id, cseq_num, "CANCEL",
                    self._local_uri, self._local_tag, self._remote_uri,
                    to_tag=self._remote_tag)
                via = f"Via: SIP/2.0/{self.scheme.upper()} {self._via_hostport()};branch={self._invite_branch}"
                if self.scheme == "udp":
                    via += ";rport"
                self._send_raw(f"CANCEL {self._remote_uri} SIP/2.0\r\n{via}\r\n{hdrs}Content-Length: 0\r\n\r\n")
                self._log("info", "Sent CANCEL")
            elif self.call_state in ("connected", "on-hold"):
                self._local_cseq += 1
                hdrs = self._base_headers(
                    self._call_id, self._local_cseq, "BYE",
                    self._local_uri, self._local_tag, self._remote_uri,
                    to_tag=self._remote_tag, routes=self._route_set)
                try:
                    await self._send_request("BYE", self._remote_target, hdrs, timeout=4.0)
                    self._log("info", "Sent BYE")
                except asyncio.TimeoutError:
                    self._log("warning", "BYE timed out — ending call locally")
        finally:
            await self._end_call_cleanup("Ended")

    async def _set_muted(self, muted: bool):
        if self._media:
            self._media.set_muted(muted)
        self._log("info", "Microphone muted" if muted else "Microphone unmuted")
        self._emit_state()

    async def _set_held(self, held: bool):
        if self.call_state not in ("connected", "on-hold") or not self._media:
            raise RuntimeError("No active call to hold/resume")
        if held == (self.call_state == "on-hold"):
            return

        direction = "sendonly" if held else "sendrecv"
        self._local_cseq += 1
        if isinstance(self._media, WebRtcMediaSession):
            # Rebuilding a full WebRTC re-offer on GStreamer 1.16 is fragile;
            # mute local TX and keep the DTLS session up (standard local hold).
            self._media.set_held(held)
            self._emit_call("on-hold" if held else "connected")
            self._log("info", "Call on hold" if held else "Call resumed")
            return

        # Reuse the existing RTP port so the remote keeps sending to the same flow
        lport = self._media.local_rtp_port
        lrtcp = self._media.local_rtcp_port
        enc_map = {"ulaw": ("PCMU", 0, 8000, 1), "alaw": ("PCMA", 8, 8000, 1),
                   "opus": ("OPUS", 111, 48000, 1)}
        codec = enc_map.get(self._media.codec, ("PCMU", 0, 8000, 1))
        sdp = build_plain_sdp(self._local_ip, lport, lrtcp, [codec], direction=direction)
        hdrs = self._base_headers(
            self._call_id, self._local_cseq, "INVITE",
            self._local_uri, self._local_tag, self._remote_uri,
            to_tag=self._remote_tag, routes=self._route_set, contact=True)
        hdrs += "Content-Type: application/sdp\r\n"
        resp = await self._send_request("INVITE", self._remote_target, hdrs, body=sdp, timeout=6.0)
        if resp.status_code == 200:
            if resp.body:
                s = parse_sdp(resp.body)
                if s.audio and s.audio.port > 0:
                    # Remote may have changed its port on hold
                    pass
            self._send_ack_2xx(resp)
            self._media.set_held(held)
            self._emit_call("on-hold" if held else "connected")
            self._log("info", "Call on hold" if held else "Call resumed")
        else:
            raise RuntimeError(f"Hold failed: {resp.status_code} {resp.reason}")

