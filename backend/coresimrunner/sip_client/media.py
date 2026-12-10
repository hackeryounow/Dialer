"""GStreamer-backed audio media sessions for the backend SIP softphone.

Two session flavours share the same capture/playback helpers:
  · PlainRtpMediaSession — classic SIP ``RTP/AVP`` over UDP (PCMU/PCMA/Opus)
    with ``rtpsession`` for RTCP SR/RR, jitter and loss statistics.
  · WebRtcMediaSession   — WebRTC ``UDP/TLS/RTP/SAVPF`` using ``webrtcbin``
    (ICE host gathering, DTLS-SRTP, rtcp-mux) driven from Python via
    PyGObject + a tiny ctypes shim for ``GstWebRTCSessionDescription``
    (whose fields PyGObject 3.36 does not expose directly).

Everything runs on one dedicated GLib main-loop thread so GStreamer promises
and bus callbacks never touch FastAPI's asyncio loop or the caller's thread.
"""

import ctypes
import os
import shutil
import socket
import subprocess
import threading
import time
from typing import Callable, Dict, List, Optional, Tuple

from loguru import logger

from .sdp import filter_udp_candidates, parse_sdp, parse_candidate, pick_audio_codec


class _SdpDesc(ctypes.Structure):
    _fields_ = [("type", ctypes.c_int), ("sdp", ctypes.c_void_p)]


class GstRuntime:
    """Singleton GLib main loop + ctypes bindings for GStreamer WebRTC."""

    _instance: Optional["GstRuntime"] = None
    _inst_lock = threading.Lock()

    @classmethod
    def get(cls) -> "GstRuntime":
        with cls._inst_lock:
            if cls._instance is None:
                cls._instance = GstRuntime()
            return cls._instance

    def __init__(self):
        import gi
        gi.require_version("Gst", "1.0")
        from gi.repository import Gst, GLib, GObject  # noqa: E402

        self.Gst = Gst
        self.GLib = GLib
        self.GObject = GObject
        Gst.init(None)

        self.gobj = ctypes.CDLL("libgobject-2.0.so.0")
        self.gst = ctypes.CDLL("libgstreamer-1.0.so.0")
        self.sdp_lib = ctypes.CDLL("libgstsdp-1.0.so.0")
        self.rtc_lib = ctypes.CDLL("libgstwebrtc-1.0.so.0")

        self.gobj.g_value_get_boxed.argtypes = [ctypes.c_void_p]
        self.gobj.g_value_get_boxed.restype = ctypes.c_void_p
        self.gst.gst_structure_get_value.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
        self.gst.gst_structure_get_value.restype = ctypes.c_void_p
        self.sdp_lib.gst_sdp_message_new_from_text.argtypes = [
            ctypes.c_char_p, ctypes.POINTER(ctypes.c_void_p)]
        self.sdp_lib.gst_sdp_message_new_from_text.restype = ctypes.c_int
        self.sdp_lib.gst_sdp_message_as_text.argtypes = [ctypes.c_void_p]
        self.sdp_lib.gst_sdp_message_as_text.restype = ctypes.c_void_p
        self.rtc_lib.gst_webrtc_session_description_new.argtypes = [
            ctypes.c_int, ctypes.c_void_p]
        self.rtc_lib.gst_webrtc_session_description_new.restype = ctypes.c_void_p
        self.rtc_lib.gst_webrtc_session_description_free.argtypes = [ctypes.c_void_p]
        self.gobj.g_signal_emit_by_name.restype = None
        self.gobj.g_free.argtypes = [ctypes.c_void_p]

        self._promises = set()
        self.loop = GLib.MainLoop()
        self._ready = threading.Event()
        self._thread = threading.Thread(target=self._run, name="gst-media-loop", daemon=True)
        self._thread.start()
        self._ready.wait(5.0)

    def _run(self):
        self._ready.set()
        self.loop.run()

    def call_sync(self, fn: Callable, timeout: float = 5.0):
        """Run ``fn()`` on the GLib thread and wait for its return value."""
        if threading.current_thread() is self._thread:
            return fn()
        done = threading.Event()
        box: Dict[str, object] = {}

        def wrapper():
            try:
                box["result"] = fn()
            except Exception as e:  # pragma: no cover - surfaced to caller
                box["error"] = e
            done.set()
            return False

        self.GLib.idle_add(wrapper)
        if not done.wait(timeout):
            raise TimeoutError("GStreamer operation timed out")
        if "error" in box:
            raise box["error"]  # type: ignore[misc]
        return box.get("result")

    def emit_sdp(self, webrtc, signal: str, sdp_type: int, text: str,
                 on_done: Callable[[], None]):
        """Emit set-local/remote-description (1=offer, 3=answer) asynchronously."""
        msg = ctypes.c_void_p()
        if self.sdp_lib.gst_sdp_message_new_from_text(text.encode(), ctypes.byref(msg)) != 0:
            raise ValueError("invalid SDP text")
        desc = self.rtc_lib.gst_webrtc_session_description_new(sdp_type, msg)
        if not desc:
            raise RuntimeError("failed to allocate GstWebRTCSessionDescription")

        def done(promise, _pspec):
            self._promises.discard(promise)
            self.rtc_lib.gst_webrtc_session_description_free(desc)
            on_done()

        promise = self.Gst.Promise.new_with_change_func(done, None)
        self._promises.add(promise)
        self.gobj.g_signal_emit_by_name(
            ctypes.c_void_p(hash(webrtc)), signal.encode(),
            ctypes.c_void_p(desc), ctypes.c_void_p(hash(promise)))

    def create_sdp(self, webrtc, action: str, on_done: Callable[[Optional[str]], None]):
        """Run create-offer / create-answer and return the SDP text."""
        key = b"offer" if action == "create-offer" else b"answer"

        def done(promise, _pspec):
            self._promises.discard(promise)
            reply = promise.get_reply()
            if not reply:
                on_done(None)
                return
            val = self.gst.gst_structure_get_value(hash(reply), key)
            boxed = self.gobj.g_value_get_boxed(val) if val else None
            if not boxed:
                on_done(None)
                return
            d = ctypes.cast(boxed, ctypes.POINTER(_SdpDesc)).contents
            txt_ptr = self.sdp_lib.gst_sdp_message_as_text(d.sdp)
            try:
                text = ctypes.string_at(txt_ptr).decode() if txt_ptr else None
            finally:
                if txt_ptr:
                    self.gobj.g_free(txt_ptr)
            on_done(text)

        promise = self.Gst.Promise.new_with_change_func(done, None)
        self._promises.add(promise)
        webrtc.emit(action, self.Gst.Structure.new_empty("options"), promise)


_AUDIO_BACKEND: Optional[str] = None


def detect_audio_backend() -> str:
    """Pick the best available capture/playback backend: pulse > alsa > null."""
    global _AUDIO_BACKEND
    if _AUDIO_BACKEND:
        return _AUDIO_BACKEND
    pulse_sock = f"/run/user/{os.getuid()}/pulse/native"
    if os.path.exists(pulse_sock):
        # Tauri may launch without XDG_RUNTIME_DIR / PULSE_SERVER exported.
        os.environ.setdefault("PULSE_SERVER", f"unix:{pulse_sock}")
        xdg = os.environ.get("XDG_RUNTIME_DIR", "")
        if not xdg or not os.path.isdir(xdg) or not os.access(xdg, os.W_OK):
            os.environ["XDG_RUNTIME_DIR"] = f"/run/user/{os.getuid()}"
    if shutil.which("pactl"):
        try:
            r = subprocess.run(["pactl", "info"], stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, timeout=2.0)
            if r.returncode == 0:
                _AUDIO_BACKEND = "pulse"
                return _AUDIO_BACKEND
        except Exception:
            pass
    if os.path.exists(pulse_sock):
        _AUDIO_BACKEND = "pulse"
        return _AUDIO_BACKEND
    if os.path.exists("/dev/snd/pcmC0D0c") or os.path.exists("/dev/snd/pcmC0D0p"):
        _AUDIO_BACKEND = "alsa"
    else:
        _AUDIO_BACKEND = "null"
    return _AUDIO_BACKEND


def local_ip_for(remote_host: str) -> str:
    """Discover the local IPv4 address used to reach ``remote_host``."""
    try:
        infos = socket.getaddrinfo(remote_host, None, socket.AF_INET, socket.SOCK_DGRAM)
        ip = infos[0][4][0]
    except Exception:
        ip = remote_host
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((ip, 5060))
        return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"
    finally:
        s.close()


def alloc_rtp_ports() -> Tuple[int, int]:
    """Reserve an even RTP port and the following odd RTCP port."""
    for _ in range(32):
        s1 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s1.bind(("0.0.0.0", 0))
        p1 = s1.getsockname()[1]
        if p1 % 2 == 1:
            s1.close()
            continue
        s2 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s2.bind(("0.0.0.0", p1 + 1))
            return p1, p1 + 1
        except OSError:
            pass
        finally:
            s2.close()
            s1.close()
    s1 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s1.bind(("0.0.0.0", 0))
    p = s1.getsockname()[1]
    s1.close()
    return p, p + 1


_CODEC_ELEMENTS = {
    "PCMU": ("mulawenc", "rtppcmupay", "rtppcmudepay", "mulawdec", 8000, 1),
    "PCMA": ("alawenc", "rtppcmapay", "rtppcmadepay", "alawdec", 8000, 1),
    "OPUS": ("opusenc", "rtpopuspay", "rtpopusdepay", "opusdec", 48000, 1),
}


class MediaSession:
    """Base class managing a GStreamer pipeline and RTP counters."""

    def __init__(self, remote_host: str, on_ready: Optional[Callable[[], None]] = None,
                 on_failed: Optional[Callable[[str], None]] = None):
        self.rt = GstRuntime.get()
        self.Gst = self.rt.Gst
        self.remote_host = remote_host
        self.on_ready = on_ready
        self.on_failed = on_failed
        self.pipeline = None
        self.webrtc = None
        self.rtpsession = None
        self.jitterbuffer = None
        self.volume = None
        self.codec = ""
        self.local_addr = ""
        self.remote_addr = ""
        self.tx_packets = 0
        self.tx_bytes = 0
        self.rx_packets = 0
        self.rx_bytes = 0
        self._muted = False
        self._held = False
        self._started = False
        self._ready_fired = False
        self.audio_backend = detect_audio_backend()

    # ── pipeline building blocks (called on GLib thread) ──

    def _make_src_chain(self, enc_name: str, pay_name: str, pt: int,
                        rate: int, channels: int) -> List:
        Gst = self.Gst
        backend = self.audio_backend
        if backend == "pulse":
            src = Gst.ElementFactory.make("pulsesrc")
            src.set_property("do-timestamp", True)
            # NOTE: buffer-time == 2 * latency-time (e.g. 20ms/10ms) stalls
            # pulsesrc on GStreamer 1.16 / PulseAudio 13; 40ms/10ms is stable.
            src.set_property("buffer-time", 40000)
            src.set_property("latency-time", 10000)
        elif backend == "alsa":
            src = Gst.ElementFactory.make("alsasrc")
            src.set_property("do-timestamp", True)
            src.set_property("buffer-time", 40000)
            src.set_property("latency-time", 10000)
        else:
            src = Gst.ElementFactory.make("audiotestsrc")
            src.set_property("is-live", True)
            src.set_property("freq", 440.0)
            src.set_property("volume", 0.15)
            src.set_property("samplesperbuffer", 882)  # ~20 ms at 44.1 kHz
            logger.warning("[sip-media] no audio device available — using tone source")

        conv = Gst.ElementFactory.make("audioconvert")
        res = Gst.ElementFactory.make("audioresample")
        raw_caps = Gst.ElementFactory.make("capsfilter")
        raw_caps.set_property("caps", Gst.Caps.from_string(
            f"audio/x-raw,format=S16LE,rate={rate},channels={channels}"))
        vol = Gst.ElementFactory.make("volume")
        self.volume = vol

        enc = Gst.ElementFactory.make(enc_name)
        if enc_name == "opusenc":
            enc.set_property("bitrate", 32000)
            enc.set_property("inband-fec", True)
            enc.set_property("packet-loss-percentage", 5)
        pay = Gst.ElementFactory.make(pay_name)
        pay.set_property("pt", pt)
        ssrc = int.from_bytes(os.urandom(4), "big") or 1
        pay.set_property("ssrc", ssrc)
        encoding_name = {"mulawenc": "PCMU", "alawenc": "PCMA", "opusenc": "OPUS"}[enc_name]
        rtp_caps = Gst.ElementFactory.make("capsfilter")
        rtp_caps.set_property("caps", self._rtp_caps(encoding_name, pt, rate, channels, ssrc))
        self._payloader = pay
        self._rtp_caps_filter = rtp_caps
        self._tx_encoding = encoding_name
        self._tx_ssrc = ssrc
        for e in (src, conv, res, raw_caps, vol, enc, pay, rtp_caps):
            self.pipeline.add(e)
        prev = src
        for nxt in (conv, res, raw_caps, vol, enc, pay, rtp_caps):
            if not prev.link(nxt):
                raise RuntimeError(f"failed to link {prev.get_name()} -> {nxt.get_name()}")
            prev = nxt
        pay.get_static_pad("src").add_probe(
            self.Gst.PadProbeType.BUFFER, self._on_tx_buffer)
        return [src, conv, res, raw_caps, vol, enc, pay, rtp_caps]

    def _rtp_caps(self, encoding_name: str, pt: int, rate: int, channels: int, ssrc: int):
        return self.Gst.Caps.from_string(
            f"application/x-rtp,media=audio,encoding-name={encoding_name},"
            f"payload={pt},clock-rate={rate},channels={channels},ssrc=(uint){ssrc}")

    def _make_sink_chain(self, depay_name: str, dec_name: str) -> List:
        Gst = self.Gst
        depay = Gst.ElementFactory.make(depay_name)
        dec = Gst.ElementFactory.make(dec_name)
        conv = Gst.ElementFactory.make("audioconvert")
        res = Gst.ElementFactory.make("audioresample")
        if self.audio_backend == "pulse":
            sink = Gst.ElementFactory.make("pulsesink")
            sink.set_property("sync", True)
            sink.set_property("async", False)
        elif self.audio_backend == "alsa":
            sink = Gst.ElementFactory.make("alsasink")
            sink.set_property("sync", True)
            sink.set_property("async", False)
        else:
            sink = Gst.ElementFactory.make("fakesink")
            sink.set_property("sync", False)
            sink.set_property("async", False)
        for e in (depay, dec, conv, res, sink):
            self.pipeline.add(e)
        prev = depay
        for nxt in (dec, conv, res, sink):
            if not prev.link(nxt):
                raise RuntimeError(f"failed to link {prev.get_name()} -> {nxt.get_name()}")
            prev = nxt
        depay.get_static_pad("sink").add_probe(
            self.Gst.PadProbeType.BUFFER, self._on_rx_buffer)
        return [depay, dec, conv, res, sink]

    def _on_tx_buffer(self, _pad, info):
        if not self._muted and not self._held:
            self.tx_packets += 1
            self.tx_bytes += info.get_buffer().get_size()
        return self.Gst.PadProbeReturn.OK

    def _on_rx_buffer(self, _pad, info):
        self.rx_packets += 1
        self.rx_bytes += info.get_buffer().get_size()
        if self.rx_packets == 1 and not self._ready_fired:
            self._ready_fired = True
            if self.on_ready:
                self.rt.GLib.idle_add(self._fire_ready)
        return self.Gst.PadProbeReturn.OK

    def _fire_ready(self):
        if self.on_ready:
            self.on_ready()
        return False

    def _check_bus(self):
        """Poll bus errors synchronously (called before returning from setup)."""
        bus = self.pipeline.get_bus()
        msg = bus.pop_filtered(self.Gst.MessageType.ERROR)
        if msg:
            err, dbg = msg.parse_error()
            raise RuntimeError(f"{err.message} ({dbg or ''})")

    def set_muted(self, muted: bool):
        self._muted = muted
        if self.volume:
            self.volume.set_property("volume", 0.0 if (muted or self._held) else 1.0)

    def set_held(self, held: bool):
        self._held = held
        if self.volume:
            self.volume.set_property("volume", 0.0 if (held or self._muted) else 1.0)

    def stats(self) -> Dict[str, object]:
        jitter_ms = 0.0
        loss_pct = 0.0
        rtt_ms = 0.0
        if self.jitterbuffer:
            try:
                st = self.jitterbuffer.get_property("stats")
                pushed = int(st.get_value("num-pushed") or 0)
                lost = int(st.get_value("num-lost") or 0)
                jitter_ms = round(float(st.get_value("avg-jitter") or 0) / 1e6, 1)
                total = pushed + lost
                loss_pct = round(lost * 100.0 / total, 2) if total > 0 else 0.0
            except Exception:
                pass
        if self.rtpsession:
            try:
                st = self.rtpsession.get_property("stats")
                arr = st.get_value("source-stats")
                for item in (arr or []):
                    if hasattr(item, "get_value"):
                        rtt_ns = float(item.get_value("rtt") or 0)
                        if rtt_ns > 0:
                            rtt_ms = round(rtt_ns / 1e6, 1)
                        break
            except Exception:
                pass
        return {
            "codec": self.codec,
            "local_addr": self.local_addr,
            "remote_addr": self.remote_addr,
            "packets_sent": self.tx_packets,
            "bytes_sent": self.tx_bytes,
            "packets_received": self.rx_packets,
            "bytes_received": self.rx_bytes,
            "jitter": jitter_ms,
            "packet_loss": loss_pct,
            "rtt": rtt_ms,
            "audio_backend": self.audio_backend,
        }

    def stop(self):
        def _stop():
            if self.pipeline:
                self.pipeline.set_state(self.Gst.State.NULL)
                self.pipeline = None
            self.webrtc = None
            self.rtpsession = None
        try:
            self.rt.call_sync(_stop, timeout=3.0)
        except Exception:
            pass
        self._started = False


class PlainRtpMediaSession(MediaSession):
    """Classic SIP RTP/AVP session over UDP with RTCP (rtpsession)."""

    def __init__(self, local_ip: str, remote_ip: str, remote_rtp_port: int,
                 remote_rtcp_port: int, codec: Tuple[str, int, int, int],
                 local_rtp_port: Optional[int] = None,
                 local_rtcp_port: Optional[int] = None, **kw):
        super().__init__(remote_ip, **kw)
        enc, pt, rate, ch = codec
        self.codec_info = codec
        self.local_ip = local_ip
        self.remote_ip = remote_ip
        self.remote_rtp_port = remote_rtp_port
        self.remote_rtcp_port = remote_rtcp_port or (remote_rtp_port + 1)
        if local_rtp_port is None:
            local_rtp_port, local_rtcp_port = alloc_rtp_ports()
        self.local_rtp_port = local_rtp_port
        self.local_rtcp_port = local_rtcp_port or (local_rtp_port + 1)
        self.local_addr = f"{local_ip}:{self.local_rtp_port}"
        self.remote_addr = f"{remote_ip}:{self.remote_rtp_port}"
        self.codec = enc.lower() if enc != "PCMU" else "ulaw"

    def start(self):
        def _start():
            Gst = self.Gst
            enc_name, pay_name, depay_name, dec_name, _r, _c = _CODEC_ELEMENTS[self.codec_info[0]]
            self.pipeline = Gst.Pipeline.new("sip-plain-rtp")
            rtp = Gst.ElementFactory.make("rtpsession", "rtp")
            rtp.set_property("rtp-profile", 1)  # avp
            rtp.set_property("rtcp-min-interval", 1_000_000_000)
            self.rtpsession = rtp
            self.pipeline.add(rtp)

            chain = self._make_src_chain(enc_name, pay_name, self.codec_info[1],
                                         self.codec_info[2], self.codec_info[3])
            chain[-1].get_static_pad("src").link(rtp.get_request_pad("send_rtp_sink"))

            rtp_tx = Gst.ElementFactory.make("udpsink", "rtp_tx")
            rtp_tx.set_property("host", self.remote_ip)
            rtp_tx.set_property("port", self.remote_rtp_port)
            # Capture source is already live; sync=True on udpsink deadlocks
            # PAUSED->PLAYING against an RX sink waiting for remote RTP.
            rtp_tx.set_property("sync", False)
            rtp_tx.set_property("async", False)
            rtcp_tx = Gst.ElementFactory.make("udpsink", "rtcp_tx")
            rtcp_tx.set_property("host", self.remote_ip)
            rtcp_tx.set_property("port", self.remote_rtcp_port)
            rtcp_tx.set_property("sync", False)
            rtcp_tx.set_property("async", False)
            self.pipeline.add(rtp_tx)
            self.pipeline.add(rtcp_tx)
            rtp.get_static_pad("send_rtp_src").link(rtp_tx.get_static_pad("sink"))
            rtp.get_request_pad("send_rtcp_src").link(rtcp_tx.get_static_pad("sink"))

            rtp_rx = Gst.ElementFactory.make("udpsrc", "rtp_rx")
            rtp_rx.set_property("port", self.local_rtp_port)
            rtp_rx.set_property("caps", Gst.Caps.from_string(
                f"application/x-rtp,media=audio,encoding-name={self.codec_info[0]},"
                f"payload={self.codec_info[1]},clock-rate={self.codec_info[2]}"))
            rtcp_rx = Gst.ElementFactory.make("udpsrc", "rtcp_rx")
            rtcp_rx.set_property("port", self.local_rtcp_port)
            rtcp_rx.set_property("caps", Gst.Caps.from_string("application/x-rtcp"))
            self.pipeline.add(rtp_rx)
            self.pipeline.add(rtcp_rx)
            rtp_rx.get_static_pad("src").link(rtp.get_request_pad("recv_rtp_sink"))
            rtcp_rx.get_static_pad("src").link(rtp.get_request_pad("recv_rtcp_sink"))

            jb = Gst.ElementFactory.make("rtpjitterbuffer", "jb")
            jb.set_property("latency", 60)
            jb.set_property("drop-on-latency", True)
            self.jitterbuffer = jb
            self.pipeline.add(jb)
            rtp.get_static_pad("recv_rtp_src").link(jb.get_static_pad("sink"))

            sink_chain = self._make_sink_chain(depay_name, dec_name)
            jb.get_static_pad("src").link(sink_chain[0].get_static_pad("sink"))

            self.pipeline.set_state(Gst.State.PLAYING)
            self._check_bus()

        self.rt.call_sync(_start)
        self._started = True

    def update_remote(self, remote_ip: str, rtp_port: int, rtcp_port: int):
        """Update the remote RTP/RTCP destination after a re-INVITE."""
        def _upd():
            self.remote_ip = remote_ip
            self.remote_rtp_port = rtp_port
            self.remote_rtcp_port = rtcp_port or (rtp_port + 1)
            self.remote_addr = f"{remote_ip}:{rtp_port}"
            if self.pipeline:
                for name, port in (("rtp_tx", self.remote_rtp_port),
                                   ("rtcp_tx", self.remote_rtcp_port)):
                    el = self.pipeline.get_by_name(name)
                    if el:
                        el.set_property("host", remote_ip)
                        el.set_property("port", port)
        self.rt.call_sync(_upd)


class WebRtcMediaSession(MediaSession):
    """WebRTC session (ICE + DTLS-SRTP + rtcp-mux) backed by webrtcbin."""

    def __init__(self, remote_host: str, codec_name: str = "OPUS", **kw):
        super().__init__(remote_host, **kw)
        self.codec_info = _CODEC_ELEMENTS[codec_name]
        self.codec = codec_name.lower()
        self.pt = 111 if self.codec_info[0] == "opusenc" else 0
        self._payloader = None
        self._rtp_caps_filter = None
        self._tx_encoding = ""
        self._tx_ssrc = 0
        self._remote_ready = threading.Event()
        self._ice_done = threading.Event()
        self._candidates: List[Tuple[int, str]] = []
        self._sink_linked = False

    @property
    def codec_tuple(self) -> Tuple[str, int, int, int]:
        return self.codec_info[0], self.pt, self.codec_info[4], self.codec_info[5]

    def _build(self, direction: int = 2):
        Gst = self.Gst
        self.pipeline = Gst.Pipeline.new("sip-webrtc")
        webrtc = Gst.ElementFactory.make("webrtcbin", "webrtc")
        # GStreamer 1.16 does not implement balanced (1) and silently falls
        # back to none, splitting RTP/RTCP across unbundled DTLS transports.
        # max-bundle (3) is required for standard WebRTC rtcp-mux interop.
        webrtc.set_property("bundle-policy", 3)  # max-bundle
        if self.audio_backend == "null":
            # No audio hardware in this environment — still run ICE/DTLS/RTP.
            pass
        self.pipeline.add(webrtc)
        self.webrtc = webrtc

        enc_name, pay_name, depay_name, dec_name, rate, ch = self.codec_info
        chain = self._make_src_chain(enc_name, pay_name, self.pt, rate, ch)
        chain[-1].get_static_pad("src").link(webrtc.get_request_pad("sink_0"))

        webrtc.connect("on-ice-candidate", self._on_ice)
        webrtc.connect("pad-added", self._on_pad)
        for prop in ("ice-connection-state", "connection-state", "ice-gathering-state"):
            webrtc.connect(f"notify::{prop}", self._on_webrtc_prop)
        self.pipeline.set_state(Gst.State.PLAYING)
        self._check_bus()

    def _on_webrtc_prop(self, we, _pspec):
        prop = _pspec.name
        val = int(we.get_property(prop))
        if prop == "ice-gathering-state" and val == 2:
            self._ice_done.set()
        elif prop == "ice-connection-state":
            if val == 2:  # connected
                if not self._ready_fired:
                    self._ready_fired = True
                    self.rt.GLib.idle_add(self._fire_ready)
            elif val == 4 and self.on_failed:  # failed
                self.on_failed("ICE connection failed")
        elif prop == "connection-state" and val == 4 and self.on_failed:
            self.on_failed("WebRTC peer connection failed")

    def _set_payload_type(self, pt: int):
        """Align the local payloader PT with the remote offer (RFC 3264).

        GStreamer 1.16's webrtcbin matches sink_0 to a remote m-line by exact
        RTP caps (including payload type). If Asterisk offers Opus on PT 107
        while our payloader defaults to 111, webrtcbin leaves the transceiver
        unbound for sending and generates a recvonly answer.
        """
        if pt == self.pt:
            return
        self.pt = pt
        if self._payloader:
            self._payloader.set_property("pt", pt)
        if self._rtp_caps_filter:
            self._rtp_caps_filter.set_property(
                "caps", self._rtp_caps(self._tx_encoding, pt, self.codec_info[4],
                                       self.codec_info[5], self._tx_ssrc))

    def _on_ice(self, _we, mline: int, candidate: str):
        if candidate:
            self._candidates.append((mline, candidate))
            if not self.local_addr:
                info = parse_candidate(candidate)
                if info and info["type"] == "host" and ":" not in str(info["address"]):
                    self.local_addr = f"{info['address']}:{info['port']}"

    def _on_pad(self, _we, pad):
        # webrtcbin's rtpjitterbuffer starts pushing on its streaming thread as
        # soon as pad-added is emitted. Deferring the link to an idle callback
        # makes the first push fail with GST_FLOW_NOT_LINKED, which permanently
        # pauses both the jitterbuffer and the ICE receive source in GStreamer
        # 1.16. Link synchronously here instead.
        if self._sink_linked or pad.is_linked():
            return
        try:
            depay_name, dec_name = self.codec_info[2], self.codec_info[3]
            sink_chain = self._make_sink_chain(depay_name, dec_name)
            ret = pad.link(sink_chain[0].get_static_pad("sink"))
            if ret != self.Gst.PadLinkReturn.OK:
                raise RuntimeError(f"pad link failed: {ret}")
            for el in sink_chain:
                el.sync_state_with_parent()
            self._sink_linked = True
            self._bind_rtp_stats()
        except Exception as e:
            logger.error(f"[sip-media] failed to link remote pad: {e}")

    def _find_child(self, bin_el, factory_name: str):
        it = bin_el.iterate_elements()
        while True:
            res, el = it.next()
            if res != 1:
                return None
            fac = el.get_factory()
            if fac and fac.get_name() == factory_name:
                return el
            if isinstance(el, self.Gst.Bin):
                found = self._find_child(el, factory_name)
                if found:
                    return found
        return None

    def _bind_rtp_stats(self):
        if not self.webrtc:
            return
        rtp = self._find_child(self.webrtc, "rtpsession")
        if rtp:
            self.rtpsession = rtp
        jb = self._find_child(self.webrtc, "rtpjitterbuffer")
        if jb:
            self.jitterbuffer = jb

    def _update_remote_addr(self, sdp_text: str):
        s = parse_sdp(sdp_text)
        m = s.audio
        if m and m.port:
            ip = m.connection or s.connection or self.remote_host
            self.remote_addr = f"{ip}:{m.port}"

    def _wait_ice_and_sdp(self, timeout: float = 1.5) -> str:
        deadline = time.time() + timeout
        while time.time() < deadline and not self._ice_done.is_set():
            time.sleep(0.03)

        def _read():
            ld = self.webrtc.get_property("local-description")
            if not ld:
                raise RuntimeError("missing local WebRTC description")
            d = ctypes.cast(hash(ld) if not isinstance(ld, int) else ld,
                            ctypes.POINTER(_SdpDesc)).contents
            tp = self.rt.sdp_lib.gst_sdp_message_as_text(d.sdp)
            try:
                return ctypes.string_at(tp).decode() if tp else ""
            finally:
                if tp:
                    self.rt.gobj.g_free(tp)

        raw = self.rt.call_sync(_read)
        return self._with_candidates(filter_udp_candidates(raw))

    def _with_candidates(self, sdp_text: str) -> str:
        """Inline gathered UDP candidates into the audio m-section.

        webrtcbin advertises ``a=ice-options:trickle`` and leaves gathered
        candidates out of ``local-description`` (they are normally trickled
        via signalling). SIP carries a complete SDP in INVITE / 200 OK, so
        append the UDP candidates collected from ``on-ice-candidate``.
        """
        lines = [l for l in sdp_text.replace("\r\n", "\n").split("\n") if l.strip()]
        if any(l.startswith("a=candidate:") for l in lines):
            return "\r\n".join(lines) + "\r\n"
        out: List[str] = []
        in_audio = False
        inserted = False
        for line in lines:
            if line.startswith("m="):
                if in_audio and not inserted:
                    self._append_candidates(out)
                    inserted = True
                in_audio = line.startswith("m=audio ")
            out.append(line)
        if in_audio and not inserted:
            self._append_candidates(out)
        return "\r\n".join(out) + "\r\n"

    def _append_candidates(self, out: List[str]):
        for _mline, cand in self._candidates:
            if not cand or " tcptype " in f" {cand} ":
                continue
            # webrtcbin already prefixes candidates with "candidate:"
            out.append(f"a={cand}" if cand.startswith("candidate:") else f"a=candidate:{cand}")
        out.append("a=end-of-candidates")

    def create_offer(self, timeout: float = 1.5) -> str:
        def _step1():
            self._build()
            self.rt.create_sdp(self.webrtc, "create-offer", _got_offer)

        def _got_offer(offer: Optional[str]):
            if not offer:
                self._remote_ready.set()
                return
            self.rt.emit_sdp(self.webrtc, "set-local-description", 1, offer,
                             self._remote_ready.set)

        self.rt.call_sync(_step1)
        self._remote_ready.wait(5.0)
        if not self.webrtc:
            raise RuntimeError("failed to create WebRTC offer")
        return self._wait_ice_and_sdp(timeout)

    def create_answer(self, remote_offer: str, timeout: float = 1.5, reuse: bool = False) -> str:
        def _step1():
            if not reuse or self.webrtc is None:
                self._build()
            offer_sess = parse_sdp(remote_offer)
            chosen = pick_audio_codec(offer_sess.audio) if offer_sess.audio else None
            if chosen:
                self._set_payload_type(chosen[1])
            self._remote_ready.clear()
            self._ice_done.clear()
            self.rt.emit_sdp(self.webrtc, "set-remote-description", 1, remote_offer,
                             lambda: self.rt.create_sdp(self.webrtc, "create-answer", _got_answer))

        def _got_answer(answer: Optional[str]):
            if not answer:
                self._remote_ready.set()
                return
            self.rt.emit_sdp(self.webrtc, "set-local-description", 3, answer,
                             self._remote_ready.set)

        self.rt.call_sync(_step1)
        if not self._remote_ready.wait(5.0):
            raise RuntimeError("timed out creating WebRTC answer")
        sdp = self._wait_ice_and_sdp(timeout)
        if "m=audio 0 " in sdp or "a=rtpmap" not in sdp:
            raise RuntimeError("WebRTC codec negotiation failed")
        self._update_remote_addr(remote_offer)
        self.rt.call_sync(self._bind_rtp_stats)
        return sdp

    def set_remote_answer(self, remote_answer: str):
        # Some SIP B2BUAs (e.g. Asterisk with Dial(..., r) ringback) erroneously
        # answer a sendrecv offer with `a=recvonly` while still bridging remote
        # audio toward us. Browsers keep the receiver alive and play it, whereas
        # GStreamer 1.16 webrtcbin skips creating src_0 on recvonly/inactive and
        # drops every incoming RTP packet (transportreceivebin rtp_src unlinked).
        # Keep the receive direction enabled so actual incoming media is played.
        local_dir = "sendrecv"
        ld = self.webrtc.get_property("local-description") if self.webrtc else None
        if ld:
            try:
                d = ctypes.cast(hash(ld) if not isinstance(ld, int) else ld,
                                ctypes.POINTER(_SdpDesc)).contents
                tp = self.rt.sdp_lib.gst_sdp_message_as_text(d.sdp)
                try:
                    local_sdp = parse_sdp(ctypes.string_at(tp).decode() if tp else "")
                    if local_sdp.audio and local_sdp.audio.direction in ("sendonly", "inactive"):
                        local_dir = local_sdp.audio.direction
                finally:
                    if tp:
                        self.rt.gobj.g_free(tp)
            except Exception:
                pass
        if local_dir == "sendrecv":
            remote_answer = remote_answer.replace(
                "\r\na=recvonly\r\n", "\r\na=sendrecv\r\n").replace(
                "\na=recvonly\n", "\na=sendrecv\n").replace(
                "\r\na=inactive\r\n", "\r\na=sendrecv\r\n").replace(
                "\na=inactive\n", "\na=sendrecv\n")
        done = threading.Event()
        self.rt.call_sync(
            lambda: self.rt.emit_sdp(self.webrtc, "set-remote-description", 3,
                                     remote_answer, done.set))
        if not done.wait(5.0):
            raise RuntimeError("timed out applying remote WebRTC answer")
        self._update_remote_addr(remote_answer)
        self.rt.call_sync(self._bind_rtp_stats)
