"""
phone_sim/sip_ue.py — Minimal IMS SIP UA living inside the GTP-U tunnel.

All SIP messages are sent as real UDP/IP packets (src = UE IMS PDU-session
IP, dst = P-CSCF:5060) through the GTP-U tunnel to the UPF, i.e. the
signaling travels phone -> GTP-U -> UPF -> P-CSCF like a real device.

Authentication is AKAv1-MD5 (RFC 3310), computed to match Kamailio
ims_auth (see modules/ims_auth/authorize.c):
  HA1  = hex(MD5(username ":" realm ":" XRES))        # XRES = f2 raw 16B
  HA2  = hex(MD5(method ":" uri))
  response = hex(MD5(HA1 ":" nonce ":" nc ":" cnonce ":" qop ":" HA2))
  nonce  = base64(RAND || AUTN)  (from the 401 challenge)

SQN sync-failure is handled with an AUTS re-sync (RFC 3316).
Password-digest cores (algorithm=MD5, random nonce, no RAND/AUTN in the
challenge) are answered with a plain RFC 2617 MD5 digest when a SIP
password is configured.
Voice media uses real GStreamer AMR-WB / AMR RTP over the IMS GTP-U tunnel
(capture -> encode -> rtpamrpay -> GTP-U, and GTP-U -> rtpamrdepay -> decode
-> playback), falling back to replayed AMR-WB frames when no audio stack is
available.
"""

import base64
import glob
import hashlib
import hmac
import os
import pwd
import re
import struct
import threading
import time
from typing import Callable, Dict, List, Optional, Tuple

from loguru import logger

from CryptoMobile.Milenage import Milenage
from Crypto.Cipher import AES

SQN_WINDOW = 2 ** 28  # accept network SQN ahead of ours within this window
SQN_RESYNC_DELTA = 1

_VOICE_BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                          "amrwb_voice.bin")
_VOICE_CACHE: Optional[List[bytes]] = None


def _load_amrwb_voice() -> List[bytes]:
    """Length-prefixed AMR-WB payloads captured from the reference UE in
    pcaps/5GVoNR2.pcap — real encoded speech the VoLTE callee accepts."""
    global _VOICE_CACHE
    if _VOICE_CACHE is not None:
        return _VOICE_CACHE
    frames: List[bytes] = []
    try:
        with open(_VOICE_BIN, "rb") as f:
            blob = f.read()
        off = 0
        while off + 1 < len(blob):
            ln = blob[off]
            off += 1
            frames.append(blob[off:off + ln])
            off += ln
    except Exception:
        frames = []
    _VOICE_CACHE = frames
    return frames


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _ip_checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return (~s) & 0xFFFF


def build_udp_datagram(src_ip: str, dst_ip: str, src_port: int, dst_port: int,
                       payload: bytes) -> bytes:
    """Build a UDP datagram (header + payload) with correct checksum."""
    udp_len = 8 + len(payload)
    udp_hdr = struct.pack("!HHHH", src_port, dst_port, udp_len, 0)
    udp_ck = _ip_checksum(struct.pack("!4s4sxBH",
                                      bytes(int(x) for x in src_ip.split(".")),
                                      bytes(int(x) for x in dst_ip.split(".")),
                                      17, udp_len)
                          + udp_hdr + payload)
    return struct.pack("!HHHH", src_port, dst_port, udp_len, udp_ck) + payload


def build_ipv4_udp(src_ip: str, dst_ip: str, src_port: int, dst_port: int,
                   payload: bytes) -> bytes:
    """Build a complete IPv4 + UDP packet."""
    dgram = build_udp_datagram(src_ip, dst_ip, src_port, dst_port, payload)
    total_len = 20 + len(dgram)
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len,
                         0x1234, 0, 64, 17, 0,
                         bytes(int(x) for x in src_ip.split(".")),
                         bytes(int(x) for x in dst_ip.split(".")))
    ip_ck = _ip_checksum(ip_hdr)
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len,
                         0x1234, 0, 64, 17, ip_ck,
                         bytes(int(x) for x in src_ip.split(".")),
                         bytes(int(x) for x in dst_ip.split(".")))
    return ip_hdr + dgram


def build_ipv4_esp(src_ip: str, dst_ip: str, esp_blob: bytes) -> bytes:
    """Build a complete IPv4 packet carrying an ESP payload (proto 50)."""
    src_b = bytes(int(x) for x in src_ip.split("."))
    dst_b = bytes(int(x) for x in dst_ip.split("."))
    total_len = 20 + len(esp_blob)
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len,
                         0x1236, 0, 64, 50, 0, src_b, dst_b)
    ip_ck = _ip_checksum(ip_hdr)
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len,
                         0x1236, 0, 64, 50, ip_ck, src_b, dst_b)
    return ip_hdr + esp_blob


def esp_pack(key: Optional[bytes], auth_key: bytes, spi: int, seq: int,
             inner: bytes, ealg: str = "aes-cbc",
             nexthdr: int = 17) -> bytes:
    """RFC 4303 ESP, transport mode: AES-128-CBC or null encryption, plus
    HMAC-SHA1-96 ICV.

    ``inner`` is the protected datagram (UDP datagram or TCP segment).
    3GPP TS 33.203 ipsec-3gpp; keys are CK (cipher) and IK (integrity)
    from the AKA run, as used by Kamailio ims_ipsec_pcscf. Wire evidence
    (pcaps/5GVoNR2.pcap) shows vendor cores commonly select ealg=null
    (integrity-only).
    """
    pad_n = (-(len(inner) + 2)) % 16
    trailer = inner + bytes(range(1, pad_n + 1)) + bytes([pad_n, nexthdr])
    if ealg == "null":
        body = trailer
    else:
        iv = os.urandom(16)
        body = iv + AES.new(key, AES.MODE_CBC, iv).encrypt(trailer)
    head = struct.pack("!II", spi, seq) + body
    icv = hmac.new(auth_key, head, hashlib.sha1).digest()[:12]
    return head + icv


def esp_unpack(key: Optional[bytes], auth_key: bytes, blob: bytes,
               want_spi: int,
               ealg: str = "aes-cbc") -> Optional[Tuple[bytes, int]]:
    """Verify ICV and decrypt an ESP blob -> (inner, next_header) or None."""
    spi = struct.unpack("!I", blob[:4])[0]
    if spi != want_spi:
        return None
    head, icv = blob[:-12], blob[-12:]
    calc = hmac.new(auth_key, head, hashlib.sha1).digest()[:12]
    if not hmac.compare_digest(calc, icv):
        logger.warning("[phone][sip] ESP ICV mismatch (spi={:#x}) — key "
                       "derivation differs from the core", spi)
        return None
    body = blob[8:-12]
    if ealg == "null":
        pt = body
    else:
        if len(body) < 16 + 16:
            return None
        pt = AES.new(key, AES.MODE_CBC, body[:16]).decrypt(body[16:])
    if len(pt) < 2:
        return None
    pad_n = pt[-2]
    if pad_n > len(pt) - 2:
        return None
    return pt[:len(pt) - 2 - pad_n], pt[-1]


def parse_ipv4(pkt: bytes) -> Optional[Dict]:
    """Parse an IPv4 packet -> dict with src/dst/port/payload (UDP/TCP)."""
    if len(pkt) < 20 or (pkt[0] >> 4) != 4:
        return None
    ihl = (pkt[0] & 0x0F) * 4
    proto = pkt[9]
    src = ".".join(str(b) for b in pkt[12:16])
    dst = ".".join(str(b) for b in pkt[16:20])
    body = pkt[ihl:]
    out = {"src": src, "dst": dst, "proto": proto, "payload": body}
    if proto == 17 and len(body) >= 8:
        out["src_port"], out["dst_port"] = struct.unpack("!HH", body[:4])
        out["payload"] = body[8:]
    elif proto == 6 and len(body) >= 20:
        out["src_port"], out["dst_port"] = struct.unpack("!HH", body[:4])
    return out


def build_tcp_segment(src_ip: str, dst_ip: str, src_port: int, dst_port: int,
                      seq: int, ack: int, flags: int,
                      payload: bytes = b"") -> bytes:
    """TCP header + payload with checksum (no options, window 32768)."""
    src_b = bytes(int(x) for x in src_ip.split("."))
    dst_b = bytes(int(x) for x in dst_ip.split("."))
    tcp_hdr = struct.pack("!HHIIBBHHH", src_port, dst_port, seq & 0xFFFFFFFF,
                          ack & 0xFFFFFFFF, 5 << 4, flags, 32768, 0, 0)
    tcp_ck = _ip_checksum(struct.pack("!4s4sxBH", src_b, dst_b, 6,
                                      len(tcp_hdr) + len(payload))
                          + tcp_hdr + payload)
    return struct.pack("!HHIIBBHHH", src_port, dst_port, seq & 0xFFFFFFFF,
                       ack & 0xFFFFFFFF, 5 << 4, flags, 32768, tcp_ck, 0) + payload


def build_ipv4_tcp(src_ip: str, dst_ip: str, src_port: int, dst_port: int,
                   seq: int, ack: int, flags: int, payload: bytes = b"") -> bytes:
    """Build a complete IPv4 + TCP segment (no options, window 32768)."""
    src_b = bytes(int(x) for x in src_ip.split("."))
    dst_b = bytes(int(x) for x in dst_ip.split("."))
    seg = build_tcp_segment(src_ip, dst_ip, src_port, dst_port, seq, ack,
                            flags, payload)
    total_len = 20 + len(seg)
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len,
                         0x1235, 0, 64, 6, 0, src_b, dst_b)
    ip_ck = _ip_checksum(ip_hdr)
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len,
                         0x1235, 0, 64, 6, ip_ck, src_b, dst_b)
    return ip_hdr + seg


# ────────────────────────── AKA helpers ──────────────────────────

class AkaContext:
    """Milenage state for AKAv1-MD5 digest + AUTS re-sync."""

    def __init__(self, ki: bytes, opc: bytes):
        self.ki = ki
        self.mil = Milenage(opc)
        self.mil.set_opc(opc)
        self.sqn_ms = 0  # our (UE-side) sequence number state
        # CK/IK from the last verified challenge — these double as the
        # IPsec ESP keys (TS 33.203 ipsec-3gpp, no IKE).
        self.ck: Optional[bytes] = None
        self.ik: Optional[bytes] = None

    def compute(self, nonce_b64: str, username: str, realm: str, uri: str,
                method: str, cnonce: str, nc: str, qop: str) -> Tuple[str, bool, bool]:
        """Legacy wrapper: nonce = base64(RAND||AUTN)."""
        raw = base64.b64decode(nonce_b64)
        return self.compute_rand_autn(raw[:16], raw[16:32], nonce_b64, username,
                                      realm, uri, method, cnonce, nc, qop)

    def compute_rand_autn(self, rand: bytes, autn: bytes, nonce_wire: str,
                          username: str, realm: str, uri: str, method: str,
                          cnonce: str, nc: str,
                          qop: str) -> Tuple[str, bool, bool]:
        """Return (digest_response, mac_ok, sqn_ok).

        ``nonce_wire`` is the nonce value exactly as received in the challenge
        (RFC 2617 digests hash the header value verbatim); ``rand``/``autn``
        are the decoded 16-byte AKA vectors.
        """
        res, _ck, _ik, ak = self.mil.f2345(self.ki, rand)
        sqn = _xor(autn[:6], ak)
        amf = autn[6:8]
        mac_rx = autn[8:16]
        mac = self.mil.f1(self.ki, rand, SQN=sqn, AMF=amf)
        if mac != mac_rx:
            # MAC-A mismatch: credentials/parse problem — never AUTS here,
            # an AUTS built from an unverified challenge would corrupt the
            # HSS SQN state.
            logger.error("[phone][sip] AUTN MAC-A verification failed — "
                         "check Ki/OPc match the HSS entry for this IMSI")
            return "", False, False
        sqn_int = int.from_bytes(sqn, "big")
        sqn_ok = sqn_int <= self.sqn_ms + SQN_WINDOW
        if sqn_ok:
            self.sqn_ms = max(self.sqn_ms, sqn_int + SQN_RESYNC_DELTA)
            self.ck, self.ik = _ck, _ik
        ha1 = hashlib.md5(username.encode() + b":" + realm.encode() + b":" + res).hexdigest()
        ha2 = hashlib.md5(f"{method}:{uri}".encode()).hexdigest()
        if qop:
            digest = hashlib.md5(
                f"{ha1}:{nonce_wire}:{nc}:{cnonce}:{qop}:{ha2}".encode()
            ).hexdigest()
        else:
            digest = hashlib.md5(f"{ha1}:{nonce_wire}:{ha2}".encode()).hexdigest()
        return digest, True, sqn_ok

    def build_auts(self, rand: bytes) -> bytes:
        """AUTS (14B) for SQN re-sync, from the same challenge RAND."""
        sqn_ms = self.sqn_ms.to_bytes(6, "big")
        ak_s = self.mil.f5star(self.ki, rand)
        mac_s = self.mil.f1star(self.ki, rand, SQN=sqn_ms, AMF=b"\x00\x00")
        return _xor(sqn_ms, ak_s) + mac_s

    def advance_after_auts(self, rand: bytes, autn: bytes):
        """After building AUTS from the network's SQN, advance our state."""
        _res, _ck, _ik, ak = self.mil.f2345(self.ki, rand)
        sqn_int = int.from_bytes(_xor(autn[:6], ak), "big")
        self.sqn_ms = sqn_int + SQN_RESYNC_DELTA


# ────────────────────────── SIP message helpers ──────────────────────────

def _parse_digest_header(value: str) -> Dict[str, str]:
    """Parse 'Digest k=v, k2="v2"' challenge/credentials into a dict."""
    out: Dict[str, str] = {}
    if value.lower().startswith("digest "):
        value = value[7:]
    for m in re.finditer(r'(\w+)\s*=\s*(?:"([^"]*)"|([^,\s]+))', value):
        out[m.group(1).lower()] = m.group(2) if m.group(2) is not None else m.group(3)
    return out


def _decode_bytes(s: str, want: int) -> Optional[bytes]:
    """Decode a hex- or base64-encoded string into exactly ``want`` bytes."""
    s = (s or "").strip().strip('"')
    if not s:
        return None
    if len(s) == want * 2 and re.fullmatch(r"[0-9a-fA-F]+", s):
        return bytes.fromhex(s)
    try:
        raw = base64.b64decode(s)
    except Exception:
        return None
    return raw if len(raw) == want else None


def _extract_rand_autn(challenge: Dict[str, str]) -> Optional[Tuple[bytes, bytes]]:
    """Decode RAND/AUTN (16 bytes each) from a digest challenge.

    Supports the common wire formats:
      * nonce = base64/hex(RAND || AUTN)               (Kamailio ims_auth)
      * nonce = base64/hex(RAND) + autn = hex/base64   (separate AUTN param)
    """
    nonce = challenge.get("nonce", "")
    autn_p = challenge.get("autn", "")
    both = _decode_bytes(nonce, 32)
    if both:
        return both[:16], both[16:]
    rand = _decode_bytes(nonce, 16)
    if rand:
        autn = _decode_bytes(autn_p, 16)
        if autn:
            return rand, autn
    return None


def parse_sip(text: str) -> Dict:
    """Parse a SIP message into {is_request, method, status, headers, body, start_line}."""
    head, _, body = text.partition("\r\n\r\n")
    lines = head.split("\r\n")
    start = lines[0] if lines else ""
    headers: Dict[str, str] = {}
    headers_all: List[Tuple[str, str]] = []
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            kv = (k.strip().lower(), v.strip())
            headers[kv[0]] = kv[1]
            headers_all.append(kv)
    msg = {"headers": headers, "headers_all": headers_all,
           "body": body, "start_line": start}
    if start.startswith("SIP/2.0 "):
        parts = start.split(" ", 2)
        msg["is_request"] = False
        msg["status"] = int(parts[1])
        msg["reason"] = parts[2] if len(parts) > 2 else ""
    else:
        parts = start.split(" ", 2)
        msg["is_request"] = True
        msg["method"] = parts[0]
        msg["uri"] = parts[1] if len(parts) > 1 else ""
    return msg


# ────────────────────────── VoNR GStreamer media ──────────────────────────

class VoNrMedia:
    """Full-duplex AMR-WB / AMR voice over the IMS GTP-U tunnel via GStreamer.

    TX: pulsesrc (fallback alsasrc -> audiotestsrc) -> voamrwbenc ->
        rtpamrpay -> appsink -> IPv4/UDP -> tunnel.send_ip()
    RX: tunnel RX -> appsrc -> rtpjitterbuffer -> rtpamrdepay -> amrwbdec ->
        pulsesink (fallback alsasink -> fakesink)
    """

    def __init__(self, tunnel, ue_ip: str, peer_ip: str, peer_port: int,
                 pt: int = 104, clock_rate: int = 16000):
        import gi
        gi.require_version("Gst", "1.0")
        from gi.repository import Gst, GLib
        self.Gst = Gst
        self.GLib = GLib
        Gst.init(None)

        self.tunnel = tunnel
        self.ue_ip = ue_ip
        self.peer_ip = peer_ip
        self.peer_port = int(peer_port)
        self.pt = int(pt) & 0x7F
        self.clock_rate = int(clock_rate) or 16000
        self.is_wb = self.pt == 104 or self.clock_rate == 16000
        if self.is_wb and not Gst.ElementFactory.find("voamrwbenc"):
            raise RuntimeError("voamrwbenc plugin unavailable")
        if not self.is_wb:
            # No AMR-NB encoder on Ubuntu 20.04 (only amrnbdec): still decode
            # inbound NB audio, transmit SID/comfort-noise frames via caller.
            raise RuntimeError("AMR-NB encode not supported; use AMR-WB")

        self.tx_packets = 0
        self.tx_bytes = 0
        self.rx_packets = 0
        self.rx_bytes = 0
        self.rtcp_tx = 0
        self.rtcp_rx = 0
        self.jitter_ms = 0.0
        self.lost = 0
        self.expected = 0
        self._ssrc_rx: Optional[int] = None
        self._last_seq: Optional[int] = None
        self._last_arrival: Optional[float] = None
        self._last_rtp_ts: Optional[int] = None
        self._last_sr_ntp: Optional[int] = None
        self._last_sr_sent = 0.0
        self.rtt_ms: Optional[float] = None
        self.started_at = time.time()
        self.audio_in = "none"
        self.audio_out = "none"
        self.mic_peak_db: Optional[float] = None
        self.mic_rms_db: Optional[float] = None
        self.mic_silent = False
        self._silent_since: Optional[float] = None
        self._silent_warned = False
        self.muted = False
        self._running = True
        self._lock = threading.Lock()
        self._ssrc = int.from_bytes(os.urandom(4), "big")

        # Dispatch GStreamer bus signals (message::element / message::error)
        self._glib_loop = GLib.MainLoop()
        self._glib_thread = threading.Thread(
            target=self._glib_loop.run, name="vonr-glib", daemon=True)
        self._glib_thread.start()

        self._tx_pipe = self._build_tx()
        self._rx_pipe = self._build_rx()
        self._rtcp_stop = threading.Event()
        self._rtcp_thread = threading.Thread(
            target=self._rtcp_loop, name="vonr-rtcp", daemon=True)
        self._rtcp_thread.start()
        logger.info("[phone][media] GStreamer VoNR started: {} -> {}:{} "
                    "(pt={}, {}Hz, in={} out={})", ue_ip, peer_ip, peer_port,
                    self.pt, self.clock_rate, self.audio_in, self.audio_out)

    def _probe_pulse(self) -> bool:
        Gst = self.Gst
        try:
            p = Gst.parse_launch("pulsesrc num-buffers=1 ! fakesink")
            p.set_state(Gst.State.PLAYING)
            msg = p.get_bus().timed_pop_filtered(
                400 * Gst.MSECOND, Gst.MessageType.ERROR | Gst.MessageType.EOS)
            p.set_state(Gst.State.NULL)
            return not (msg and msg.type == Gst.MessageType.ERROR)
        except Exception:
            return False

    def _pulse_available(self) -> bool:
        """Probe PulseAudio; when running as root (e.g. dev backend or
        installed .deb started from a root shell), libpulse rejects the
        desktop user's socket on SO_PEERCRED unless PULSE_SERVER and
        PULSE_COOKIE point at that user's runtime socket and cookie."""
        if self._probe_pulse():
            return True
        if os.geteuid() != 0:
            return False
        for native in sorted(glob.glob("/run/user/[0-9]*/pulse/native")):
            run_dir = os.path.dirname(os.path.dirname(native))
            try:
                pw = pwd.getpwuid(os.stat(run_dir).st_uid)
            except (OSError, KeyError):
                continue
            cookies = [os.path.join(pw.pw_dir, ".config/pulse/cookie"),
                       os.path.join(run_dir, "pulse/cookie")]
            cookie = next((c for c in cookies if os.path.isfile(c)), None)
            if not cookie:
                continue
            saved = {k: os.environ.get(k) for k in ("PULSE_SERVER", "PULSE_COOKIE")}
            os.environ["PULSE_SERVER"] = f"unix:{native}"
            os.environ["PULSE_COOKIE"] = cookie
            if self._probe_pulse():
                logger.info("[phone][media] using desktop PulseAudio {} "
                            "(user={})", native, pw.pw_name)
                return True
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
        return False

    def _build_tx(self):
        Gst = self.Gst
        # Probe capture source: PulseAudio (multi-window safe) -> ALSA -> tone
        candidates = []
        if self._pulse_available():
            candidates.append(("pulsesrc", "pulse"))
        candidates.append(("alsasrc", "alsa"))
        candidates.append(("audiotestsrc freq=440 volume=0.25", "tone"))
        last_err = None
        for src_desc, label in candidates:
            desc = (
                f"{src_desc} name=capture ! audioconvert ! audioresample ! "
                f"audio/x-raw,format=S16LE,rate={self.clock_rate},channels=1 ! "
                f"level name=mic_level post-messages=true interval=200000000 ! "
                f"voamrwbenc band-mode=2 ! rtpamrpay pt={self.pt} ! "
                "appsink name=txsink emit-signals=true max-buffers=8 drop=true"
            )
            try:
                pipe = Gst.parse_launch(desc)
                sink = pipe.get_by_name("txsink")
                sink.connect("new-sample", self._on_tx_sample, None)
                bus = pipe.get_bus()
                bus.add_signal_watch()
                bus.connect("message::error", self._on_bus_error, "tx")
                bus.connect("message::element", self._on_level_message, "tx")
                pipe.set_state(Gst.State.PLAYING)
                self.audio_in = label
                if label == "tone":
                    logger.warning("[phone][media] microphone unavailable — "
                                   "TX using 440Hz test tone")
                return pipe
            except Exception as e:
                last_err = e
                logger.warning(f"[phone][media] TX source {label} failed: {e}")
        raise RuntimeError(f"no usable GStreamer audio TX pipeline: {last_err}")

    def _build_rx(self):
        Gst = self.Gst
        enc_name = "AMR-WB" if self.is_wb else "AMR"
        dec = "amrwbdec" if self.is_wb else "amrnbdec"
        sinks = []
        if self._pulse_available():
            sinks.append(("pulsesink", "pulse"))
        sinks.append(("alsasink", "alsa"))
        sinks.append(("fakesink", "null"))
        last_err = None
        for sink_desc, label in sinks:
            desc = (
                f"appsrc name=rxsrc is-live=true format=time do-timestamp=true "
                f"caps=application/x-rtp,media=audio,clock-rate={self.clock_rate},"
                f"encoding-name={enc_name},payload={self.pt},octet-align=(string)1 ! "
                f"rtpjitterbuffer latency=60 drop-on-latency=true ! "
                f"rtpamrdepay ! {dec} ! audioconvert ! audioresample ! "
                f"audio/x-raw,format=S16LE,rate={self.clock_rate},channels=1 ! "
                f"{sink_desc}"
            )
            try:
                pipe = Gst.parse_launch(desc)
                bus = pipe.get_bus()
                bus.add_signal_watch()
                bus.connect("message::error", self._on_bus_error, "rx")
                pipe.set_state(Gst.State.PLAYING)
                self.audio_out = label
                return pipe
            except Exception as e:
                last_err = e
                logger.warning(f"[phone][media] RX sink {label} failed: {e}")
        raise RuntimeError(f"no usable GStreamer audio RX pipeline: {last_err}")

    def _on_bus_error(self, _bus, msg, direction):
        err, dbg = msg.parse_error()
        logger.warning(f"[phone][media] GStreamer {direction} error: {err} ({dbg})")

    def _on_level_message(self, _bus, msg, _direction):
        """Track live microphone input level (dBFS) and flag silent mics."""
        st = msg.get_structure()
        if not st or st.get_name() != "level":
            return
        try:
            peak = float(st.get_value("peak")[0])
            rms = float(st.get_value("rms")[0])
        except (TypeError, ValueError, IndexError):
            return
        # JSON cannot encode -inf; clamp digital silence to -100 dBFS.
        self.mic_peak_db = round(max(-100.0, peak), 1)
        self.mic_rms_db = round(max(-100.0, rms), 1)
        if self.muted or self.audio_in == "tone":
            self.mic_silent = False
            self._silent_since = None
            return
        now = time.monotonic()
        if self.mic_peak_db <= -90.0:
            if self._silent_since is None:
                self._silent_since = now
            elif not self._silent_warned and now - self._silent_since >= 4.0:
                self._silent_warned = True
                logger.warning(
                    "[phone][media] microphone input is silent (<-90 dBFS) "
                    "on {} — check OS mic volume, mute switch, or VM audio "
                    "input passthrough", self.audio_in)
        else:
            self._silent_since = None
            self._silent_warned = False
        self.mic_silent = self._silent_since is not None and \
            (now - self._silent_since) >= 2.0

    def _on_tx_sample(self, appsink, _user):
        Gst = self.Gst
        sample = appsink.emit("pull-sample")
        if sample is None or not self._running:
            return Gst.FlowReturn.OK
        buf = sample.get_buffer()
        ok, mi = buf.map(Gst.MapFlags.READ)
        if not ok:
            return Gst.FlowReturn.OK
        try:
            data = bytes(mi.data)
            if self.muted:
                return Gst.FlowReturn.OK
            pkt = build_ipv4_udp(self.ue_ip, self.peer_ip,
                                 SipPhone.RTP_PORT, self.peer_port, data)
            self.tunnel.send_ip(pkt)
            self.tx_packets += 1
            self.tx_bytes += len(data)
        except Exception as e:
            logger.debug(f"[phone][media] TX send error: {e}")
        finally:
            buf.unmap(mi)
        return Gst.FlowReturn.OK

    def push_rtp(self, payload: bytes, arrival: float):
        """Feed an inbound RTP datagram from the GTP-U tunnel into the decoder."""
        if not self._running or len(payload) < 12 or (payload[0] & 0xC0) != 0x80:
            return
        pt = payload[1] & 0x7F
        if pt != self.pt:
            return
        seq, ts, ssrc = struct.unpack("!HII", payload[2:12])
        with self._lock:
            self.rx_packets += 1
            self.rx_bytes += len(payload)
            if ssrc != self._ssrc_rx:
                if self._ssrc_rx is not None:
                    logger.info("[phone][media] RX SSRC changed {:#x} -> {:#x} "
                                "— resetting loss/jitter baseline", self._ssrc_rx, ssrc)
                self._ssrc_rx = ssrc
                self._last_seq = None
                self._last_arrival = None
                self._last_rtp_ts = None
            self.expected += 1
            in_order = True
            if self._last_seq is not None:
                diff = (seq - self._last_seq) & 0xFFFF
                if diff == 0 or diff >= 0x8000:
                    in_order = False  # duplicate or late/reordered packet
                elif diff > 1:
                    self.lost += diff - 1
                    self.expected += diff - 1
            if in_order:
                self._last_seq = seq
                if self._last_arrival is not None and self._last_rtp_ts is not None:
                    # RFC 3550 §6.4.1 interarrival jitter (in seconds -> ms)
                    d = (arrival - self._last_arrival) - \
                        (((ts - self._last_rtp_ts) & 0xFFFFFFFF) / float(self.clock_rate))
                    self.jitter_ms += (abs(d) * 1000.0 - self.jitter_ms) / 16.0
                self._last_arrival = arrival
                self._last_rtp_ts = ts
        try:
            buf = self.Gst.Buffer.new_wrapped(bytes(payload))
            buf.pts = int(time.monotonic() * 1_000_000_000)
            self._rx_pipe.get_by_name("rxsrc").emit("push-buffer", buf)
        except Exception as e:
            logger.debug(f"[phone][media] RX push error: {e}")

    def handle_rtcp(self, payload: bytes):
        """Walk compound RTCP packets; compute RTT from RR(LSR, DLSR)."""
        if len(payload) < 8 or (payload[0] & 0xC0) != 0x80:
            return
        off = 0
        while off + 8 <= len(payload):
            ptype = payload[off + 1]
            length = struct.unpack("!H", payload[off + 2:off + 4])[0] * 4 + 4
            if length < 8 or off + length > len(payload):
                break
            if ptype == 200:  # Sender Report
                self.rtcp_rx += 1
            elif ptype == 201 and length >= 32:  # Receiver Report
                self.rtcp_rx += 1
                lsr, dlsr = struct.unpack("!II", payload[off + 24:off + 32])
                if lsr and lsr == self._last_sr_ntp:
                    now_ntp = int((time.time() + 2208988800) * 65536) & 0xFFFFFFFF
                    rtt = ((now_ntp - lsr - dlsr) & 0xFFFFFFFF) / 65536.0
                    if 0 <= rtt < 10.0:
                        self.rtt_ms = round(rtt * 1000.0, 1)
            off += length

    def _send_rtcp_rr(self):
        """Send RTCP Sender Report + Receiver Report block (RFC 3550 §6.4)."""
        if not self._running:
            return
        frac_lost = int((self.lost / max(self.expected, 1)) * 256) & 0xFF
        cum_lost = min(self.lost, 0xFFFFFF)
        ext_seq = self._last_seq or 0
        jitter_ts = int(self.jitter_ms * self.clock_rate / 1000.0)
        ssrc = self._ssrc
        ntp = (time.time() + 2208988800) * 65536
        ntp_sec = int(ntp // 65536) & 0xFFFFFFFF
        ntp_frac = int(ntp % 65536) & 0xFFFFFFFF
        rtp_ts = ((int(time.time() * self.clock_rate)) & 0xFFFFFFFF)
        # SR: header(4) + SSRC(4) + NTP(8) + RTP-TS(4) + pkt/byte counts(8) = 28B
        sr = struct.pack("!BBHIIIIII", 0x80, 200, 6, ssrc,
                         ntp_sec, ntp_frac, rtp_ts,
                         self.tx_packets & 0xFFFFFFFF, self.tx_bytes & 0xFFFFFFFF)
        # RR block: SSRC(4) + frac/cum(4) + ext_seq(4) + jitter(4) + LSR(4) + DLSR(4)
        rr = struct.pack("!BBHII", 0x81, 201, 8, ssrc, ssrc)
        rr += bytes([frac_lost]) + cum_lost.to_bytes(3, "big")
        rr += struct.pack("!III", ext_seq, jitter_ts & 0xFFFFFFFF,
                          self._last_sr_ntp or 0)
        rr += struct.pack("!I", 0)
        try:
            pkt = build_ipv4_udp(self.ue_ip, self.peer_ip,
                                 SipPhone.RTP_PORT + 1, self.peer_port + 1, sr + rr)
            self.tunnel.send_ip(pkt)
            self._last_sr_ntp = (ntp_sec << 16) | (ntp_frac >> 16)
            self._last_sr_sent = time.time()
            self.rtcp_tx += 1
        except Exception:
            pass

    def _rtcp_loop(self):
        while not self._rtcp_stop.wait(5.0):
            try:
                self._send_rtcp_rr()
            except Exception:
                pass

    def set_mute(self, muted: bool):
        self.muted = bool(muted)

    def stats(self) -> Dict:
        with self._lock:
            loss_pct = round(100.0 * self.lost / self.expected, 1) if self.expected else 0.0
            return {
                "tx": self.tx_packets,
                "rx": self.rx_packets,
                "peer": f"{self.peer_ip}:{self.peer_port}",
                "local": f"{self.ue_ip}:{SipPhone.RTP_PORT}",
                "codec": "AMR-WB" if self.is_wb else "AMR-NB",
                "jitter_ms": round(self.jitter_ms, 1),
                "loss_pct": loss_pct,
                "rtt_ms": self.rtt_ms,
                "audio_in": self.audio_in,
                "audio_out": self.audio_out,
                "mic_peak_db": self.mic_peak_db,
                "mic_rms_db": self.mic_rms_db,
                "mic_silent": self.mic_silent,
                "muted": self.muted,
                "engine": "gstreamer",
            }

    def stop(self):
        self._running = False
        self._rtcp_stop.set()
        for pipe in (getattr(self, "_tx_pipe", None), getattr(self, "_rx_pipe", None)):
            if pipe is not None:
                try:
                    pipe.set_state(self.Gst.State.NULL)
                except Exception:
                    pass
        if getattr(self, "_glib_loop", None) is not None:
            self._glib_loop.quit()
        logger.info("[phone][media] GStreamer VoNR stopped (tx={} rx={})",
                    self.tx_packets, self.rx_packets)


# ────────────────────────── SIP UA ──────────────────────────

class SipPhone:
    """IMS SIP UA carried over the GTP-U tunnel of the IMS PDU session."""

    LOCAL_PORT = 15060
    RTP_PORT = 40000
    EXPIRES = 3600

    def __init__(self, tunnel, ue_ip: str, pcscf_addr: str, realm: str,
                 impi: str, impu: str, msisdn: str, ki: bytes, opc: bytes,
                 on_event: Callable[[str, Dict], None], pcscf_port: int = 5060,
                 password: str = "", auto_answer: bool = False,
                 rat: str = "5g", tac: str = "000001", nci: int = 1):
        self.tunnel = tunnel
        self.ue_ip = ue_ip
        self.pcscf = (pcscf_addr, pcscf_port)
        self.realm = realm
        self.impi = impi
        self.impu = impu
        self.msisdn = msisdn
        self.on_event = on_event
        self.aka = AkaContext(ki, opc)
        self.password = password

        # MD5 password-digest cores: candidate (username, password) pairs.
        # An explicit SIP password is tried first; otherwise lab-style
        # defaults derived from the SIM. Ki-hex is tried before IMSI/MSISDN
        # because vendor lab cores (Kamailio subscriber DB) commonly store
        # the Ki hex string as the digest password — this ordering avoids
        # transient 403 "Authentication Failed" noise on the core.
        imsi = impi.split("@")[0]
        pws = []
        for p in ([password] if password else []) + [ki.hex(), imsi, msisdn, opc.hex()]:
            if p and p not in pws:
                pws.append(p)
        self._md5_cands = [(u, p) for u in (impi, imsi) for p in pws]
        self._md5_idx = 0
        self._md5_last: Optional[Tuple[str, str]] = None
        self._md5_ok: Optional[Tuple[str, str]] = None

        self.state = "unregistered"       # unregistered|registering|registered|failed
        self.call_state = "idle"          # idle|calling|ringing|incoming|connected|ended
        # auto_answer: answer incoming INVITEs immediately (headless mode);
        # otherwise ring and wait for answer_call() from the UI.
        self.auto_answer = auto_answer
        self._invite_msg: Optional[Dict] = None
        self._invite_answer = ""
        self._invite_extra = ""
        self.call_peer = ""
        self.call_end_reason = ""          # why the last call ended
        # Call display identity: the MSISDN-based IMPU (like the reference
        # UE, whose INVITE From is sip:<msisdn>@realm, not the IMSI IMPU).
        # Refined from P-Associated-URI once the REGISTER is accepted.
        self._call_impu = (f"sip:{msisdn.lstrip('+')}@{realm}" if msisdn
                           else impu)
        self.registered_at = 0.0
        self.expires = self.EXPIRES

        self._branch_counter = 0
        self._tag = hashlib.md5(os.urandom(8)).hexdigest()[:8]
        self._call_id_reg = f"{hashlib.md5(os.urandom(8)).hexdigest()}@{ue_ip}"
        self._cseq_reg = 1
        self._call_id_call: Optional[str] = None
        self._cseq_call = 1
        # Call dialog state (RFC 3261 §12): captured from INVITE responses
        self._invite_branch = ""
        self._invite_cseq = 1
        self._call_to_tag = ""
        self._call_target = ""
        self._call_routes: List[str] = []
        # reg-event subscription (SUBSCRIBE/NOTIFY after REGISTER accepted,
        # as seen in pcaps/5GVoNR2.pcap)
        self._call_id_sub: Optional[str] = None
        self._cseq_sub = 0
        self.sub_state = "none"          # none|pending|active|terminated
        self._reg_timer: Optional[threading.Timer] = None
        self._sub_timer: Optional[threading.Timer] = None
        self._reg_retries = 0
        # REGISTER watchdog: refreshes can stall silently when the core
        # connection dies — retransmit and fail instead of hanging in
        # "registering" forever.
        self._reg_watch_timer: Optional[threading.Timer] = None
        self._reg_watch_retries = 0
        self._reg_sa_recovered = False
        self._reg_retry_timer: Optional[threading.Timer] = None
        self._reg_gen = 0
        self._reg_fail_reason = ""
        self._s_cscf = ""
        self._media: Optional[VoNrMedia] = None
        # Access-network info per TS 24.229: NR for 5G SA (VoNR), E-UTRAN for 4G
        imsi_digits = impi.split("@")[0]
        plmn = imsi_digits[:5] if len(imsi_digits) == 15 else "46009"
        try:
            tac_int = int(str(tac), 16)
        except ValueError:
            tac_int = 1
        if rat == "4g":
            self._pan_info = (f"3GPP-E-UTRAN-FDD;utran-cell-id-3gpp="
                              f"{plmn}{tac_int:04x}{int(nci):07x}")
        elif rat == "vowifi":
            # TS 24.229: untrusted WLAN / VoWiFi access over SWu
            self._pan_info = "IEEE-802.11"
        else:
            self._pan_info = (f"3GPP-NR;utran-cell-id-3gpp="
                              f"{plmn}{tac_int:06x}{int(nci):09x}")
        # INVITE watchdog: the outbound ESP-TCP stream may die silently
        # (vendor P-CSCF closes/loses it) — drop it and reconnect+retransmit
        self._invite_watch_timer: Optional[threading.Timer] = None
        self._invite_watch_retries = 0
        self._invite_sa_recovered = False
        self._invite_403_retries = 0
        self._running = True

        # In-tunnel minimal TCP server: the P-CSCF delivers in-dialog
        # requests (NOTIFY) over TCP to our Contact when its own egress
        # prefers TCP (observed on the vendor core). Only what SIP needs:
        # handshake, ACK, Content-Length framing, FIN.
        self._tcp_conns: Dict[Tuple[str, int], Dict] = {}
        self._tcp_active: Optional[Tuple[str, int]] = None
        # Transport the pending incoming INVITE arrived on: the deferred
        # 200 OK (manual answer) must ride that same connection even long
        # after _tcp_active was cleared by the handler's finally block.
        self._invite_tcp_key: Optional[Tuple[str, int]] = None
        self._retrans_timer: Optional[threading.Timer] = None

        # IPsec-ESP (3GPP TS 33.203) state: SPI pair advertised in
        # Security-Client. Two mechanisms are offered — null encryption
        # first (vendor cores prefer integrity-only, cf. the negotiated
        # ealg=null in pcaps/5GVoNR2.pcap), then aes-cbc.
        self._new_sec_agreement()
        # IPsec-ESP runtime: Security-Server from the P-CSCF, ESP sequence
        # numbers per direction, and the reply direction while handling an
        # in-dialog request that arrived on our server-side SA.
        self._sec_server: Optional[Dict[str, str]] = None
        self._ipsec_on = False
        self._esp_ealg = "null"
        self._esp_seq_c = 0
        self._esp_seq_s = 0
        self._esp_reply_dir: Optional[str] = None
        # ESP-wrapped TCP connections: inbound (P-CSCF server -> our
        # server port, NOTIFY delivery) and one outbound client
        # connection (us -> P-CSCF port-c) carrying our requests.
        # Reference UE flow (pcaps/5GVoNR2.pcap frame 35265) shows the
        # authenticated REGISTER travels as TCP inside ESP.
        self._esp_tcp: Dict[Tuple[str, int], Dict] = {}
        self._esp_tcp_out: Optional[Tuple[str, int]] = None
        self._esp_tcp_active: Optional[Tuple[str, int]] = None
        # Last downlink ESP segment (any kind) — the SA liveness proof.
        # The vendor P-CSCF silently kills the SA after ~1 min of quiet.
        self._esp_last_dl = 0.0

        # RTP media (simulated voice): G.711 u-law silence at 20ms pace,
        # carried over the IMS PDU session like a real UE
        self._rtp_peer: Optional[Tuple[str, int]] = None
        self._rtp_stop = threading.Event()
        self._rtp_thread: Optional[threading.Thread] = None
        self._rtp_tx = 0
        self._rtp_rx = 0
        self._rtp_seq = int.from_bytes(os.urandom(2), "big")
        self._rtp_ts = int.from_bytes(os.urandom(4), "big")
        self._rtp_ssrc = int.from_bytes(os.urandom(4), "big")
        self._rtp_pt = 0
        self._rtp_step = 160

        tunnel.add_handler(self._on_ip_packet)

    # ── security agreement / SA recovery ──

    def _new_sec_agreement(self):
        """Generate a fresh SPI pair and rebuild the Security-Client
        header value. Called at construction and again when recovering
        from a dead SA — a new SPI pair forces the P-CSCF to create a
        brand-new IPsec SA on the next authenticated REGISTER."""
        self._spi_c = int.from_bytes(os.urandom(4), "big") or 0x1000
        self._spi_s = int.from_bytes(os.urandom(4), "big") or 0x2000
        mech = (f"ipsec-3gpp; q=0.1; alg=hmac-sha-1-96; prot-esp; "
                f"spi-c={self._spi_c}; spi-s={self._spi_s}; {{ealg}}; "
                f"port-c={self.LOCAL_PORT + 1}; port-s={self.LOCAL_PORT}")
        self._sec_client = mech.format(ealg="ealg=null") + "," + \
            mech.format(ealg="ealg=aes-cbc")

    def _recover_dead_sa(self, reason: str):
        """The vendor P-CSCF silently kills our outbound ESP SA after
        some time: requests leave the wire but get zero response (no
        100 Trying, no TCP ACK, no SYN-ACK for reconnects). Reconnects
        on the same SA are useless — recovery is a full re-REGISTER
        under the unchanged SPI pair (see below). REGISTER #1 travels plaintext UDP
        (works even with a dead SA), then REGISTER #2 rides the SA
        refreshed in place under the unchanged SPI pair."""
        logger.warning("[phone][sip] ESP SA presumed dead ({}) — "
                       "re-REGISTER (keeping SPIs spi-c={} spi-s={})",
                       reason, self._spi_c, self._spi_s)
        # Keep the SPI pair: the re-REGISTER refreshes the same SA in
        # place (new ck/ik from the fresh challenge). Generating new
        # SPIs churns SA records at the vendor P-CSCF — after a few
        # cycles the old-SA teardown deregisters the user at the
        # S-CSCF and subsequent INVITEs fail 403 "You must register
        # first with a S-CSCF" (wire-verified).
        self._sec_server = None
        self._ipsec_on = False
        self._esp_ealg = "null"
        self._esp_seq_c = 0
        self._esp_seq_s = 0
        self._esp_reply_dir = None
        self._esp_tcp.clear()
        self._esp_tcp_out = None
        self._esp_tcp_active = None
        self._esp_last_dl = 0.0
        if self._reg_timer:
            self._reg_timer.cancel()
            self._reg_timer = None
        self.register()

    # ── transport ──

    def _esp_spi_ports(self, server_side: bool) -> Tuple[int, int, int]:
        """(spi, src_port, dst_port) for an outbound ESP packet.

        SA mapping per Kamailio ims_ipsec_pcscf and pcaps/5GVoNR2.pcap
        (UE TCP-SYN 42809->6100 with the P-CSCF's spi-s): UE-client ->
        P-CSCF uses the P-CSCF's spi-s and its port-s; UE-server replies
        go to the P-CSCF's port-c with the P-CSCF's spi-c.
        """
        if server_side:
            return (int(self._sec_server.get("spi-c", "0")),
                    self.LOCAL_PORT,
                    int(self._sec_server.get("port-c", "5060")))
        return (int(self._sec_server.get("spi-s", "0")),
                self.LOCAL_PORT + 1,
                int(self._sec_server.get("port-s", "5060")))

    def _send(self, msg: str):
        if self._tcp_active is not None:
            # Reply must ride the same transport the request came in on
            self._tcp_send_sip(self._tcp_active, msg.encode())
            return
        if (self._invite_tcp_key is not None
                and self._invite_tcp_key in self._tcp_conns):
            # Deferred reply (e.g. the 200 OK of a manually answered
            # INVITE): RFC 3261 §18.2.2 — use the INVITE's connection
            self._tcp_send_sip(self._invite_tcp_key, msg.encode())
            return
        if self._esp_tcp_active is not None:
            # Same rule inside ESP: reply on the ESP-TCP stream the
            # message is being handled on
            self._esp_tcp_send_sip(self._esp_tcp_active, msg.encode())
            return
        if self._ipsec_on and self._sec_server and self.aka.ck and self.aka.ik:
            # Post-agreement signaling. The vendor P-CSCF's ESP child
            # processes answer TCP (the reference UE carries REGISTER #2
            # as TCP-in-ESP), so requests ride our outbound ESP-TCP
            # client connection.
            key = self._esp_tcp_out
            if key is not None:
                self._esp_tcp_send_sip(key, msg.encode())
                return
            self._esp_tcp_open()
            if self._esp_tcp_out is not None:
                self._esp_tcp_send_sip(self._esp_tcp_out, msg.encode())
                return
            # Once the security agreement is established, SIP travels as
            # ESP (TS 33.203); the UDP-in-ESP path below is only a
            # fallback for cores whose ESP listeners bind UDP.
            try:
                server_side = self._esp_reply_dir == "server"
                spi, src_port, dst_port = self._esp_spi_ports(server_side)
                if server_side:
                    self._esp_seq_s = (self._esp_seq_s + 1) & 0xFFFFFFFF
                    seq = self._esp_seq_s
                else:
                    self._esp_seq_c = (self._esp_seq_c + 1) & 0xFFFFFFFF
                    seq = self._esp_seq_c
                dgram = build_udp_datagram(self.ue_ip, self.pcscf[0],
                                           src_port, dst_port, msg.encode())
                blob = esp_pack(self.aka.ck, self.aka.ik, spi, seq, dgram,
                                self._esp_ealg, nexthdr=17)
                self.tunnel.send_ip(build_ipv4_esp(self.ue_ip, self.pcscf[0], blob))
                return
            except Exception as e:
                logger.warning(f"[phone][sip] ESP send failed ({e}) — "
                               "falling back to cleartext")
        pkt = build_ipv4_udp(self.ue_ip, self.pcscf[0], self.LOCAL_PORT,
                             self.pcscf[1], msg.encode())
        self.tunnel.send_ip(pkt)

    def _next_branch(self) -> str:
        self._branch_counter += 1
        return f"z9hG4bK{hashlib.md5(os.urandom(8)).hexdigest()[:16]}{self._branch_counter}"

    def _on_ip_packet(self, pkt: bytes):
        info = parse_ipv4(pkt)
        if not info:
            return
        if info["proto"] == 50:
            self._on_esp_packet(info)
            return
        if info["proto"] == 6:
            if info.get("dst_port") == self.LOCAL_PORT:
                self._on_tcp_segment(info)
            return
        if info["proto"] != 17:
            return
        if info.get("dst_port") == self.RTP_PORT:
            payload = info["payload"]
            if self._media is not None:
                self._media.push_rtp(payload, time.time())
            elif len(payload) >= 12 and (payload[0] & 0xC0) == 0x80:
                self._rtp_rx += 1
            return
        if info.get("dst_port") == self.RTP_PORT + 1:
            if self._media is not None:
                self._media.handle_rtcp(info["payload"])
            return
        if info.get("dst_port") != self.LOCAL_PORT:
            return
        try:
            msg = parse_sip(info["payload"].decode("utf-8", errors="replace"))
        except Exception:
            return
        try:
            if msg["is_request"]:
                self._handle_request(msg)
            else:
                self._handle_response(msg)
        except Exception as e:
            logger.exception(f"[phone][sip] handler error: {e}")

    # ── in-tunnel TCP endpoint (for NOTIFY delivery from the P-CSCF) ──

    _TCP_FIN, _TCP_SYN, _TCP_RST, _TCP_PSH, _TCP_ACK = 0x01, 0x02, 0x04, 0x08, 0x10

    def _send_tcp(self, peer_ip: str, peer_port: int, seq: int, ack: int,
                  flags: int, payload: bytes = b""):
        pkt = build_ipv4_tcp(self.ue_ip, peer_ip, self.LOCAL_PORT, peer_port,
                             seq, ack, flags, payload)
        self.tunnel.send_ip(pkt)

    def _tcp_send_sip(self, key: Tuple[str, int], data: bytes):
        st = self._tcp_conns.get(key)
        if not st:
            logger.warning("[phone][sip] TCP send to {}:{} — connection "
                           "gone", key[0], key[1])
            return
        self._send_tcp(key[0], key[1], st["our_seq"], st["their_seq"],
                       self._TCP_PSH | self._TCP_ACK, data)
        st["our_seq"] = (st["our_seq"] + len(data)) & 0xFFFFFFFF

    def _on_tcp_segment(self, info: Dict):
        body = info["payload"]
        if len(body) < 20:
            return
        src_port = info["src_port"]
        seq = struct.unpack("!I", body[4:8])[0]
        doff = (body[12] >> 4) * 4
        flags = body[13]
        payload = body[doff:]
        key = (info["src"], src_port)

        if flags & self._TCP_RST:
            self._tcp_conns.pop(key, None)
            return
        if (flags & self._TCP_SYN) and not (flags & self._TCP_ACK):
            # Inbound connection from the P-CSCF (NOTIFY delivery path)
            iss = int.from_bytes(os.urandom(4), "big")
            st = {"their_seq": (seq + 1) & 0xFFFFFFFF,
                  "our_seq": (iss + 1) & 0xFFFFFFFF, "buf": b""}
            self._tcp_conns[key] = st
            self._send_tcp(info["src"], src_port, iss, st["their_seq"],
                           self._TCP_SYN | self._TCP_ACK)
            logger.info("[phone][sip] TCP connection opened by {}:{} "
                        "(in-dialog delivery)", info["src"], src_port)
            return
        st = self._tcp_conns.get(key)
        if st is None:
            return
        if payload:
            if seq == st["their_seq"]:
                st["their_seq"] = (st["their_seq"] + len(payload)) & 0xFFFFFFFF
                st["buf"] += payload
                self._send_tcp(info["src"], src_port, st["our_seq"],
                               st["their_seq"], self._TCP_ACK)
                self._tcp_extract_messages(key)
            else:
                # Retransmit or gap — re-ACK what we have
                self._send_tcp(info["src"], src_port, st["our_seq"],
                               st["their_seq"], self._TCP_ACK)
        if flags & self._TCP_FIN:
            st["their_seq"] = (st["their_seq"] + 1) & 0xFFFFFFFF
            self._send_tcp(info["src"], src_port, st["our_seq"],
                           st["their_seq"], self._TCP_FIN | self._TCP_ACK)
            st["our_seq"] = (st["our_seq"] + 1) & 0xFFFFFFFF
            self._tcp_conns.pop(key, None)

    # ── in-tunnel ESP endpoint (IPsec per TS 33.203) ──

    @staticmethod
    def _parse_sec_params(value: str) -> Dict[str, str]:
        out: Dict[str, str] = {}
        for part in value.split(";"):
            part = part.strip()
            if "=" in part:
                k, _, v = part.partition("=")
                out[k.strip().lower()] = v.strip()
        return out

    def _on_esp_packet(self, info: Dict):
        """Decrypt an inbound ESP packet and dispatch the inner SIP."""
        if not (self.aka.ck and self.aka.ik):
            return
        blob = info["payload"]
        if len(blob) < 8:
            return
        spi = struct.unpack("!I", blob[:4])[0]
        if spi == self._spi_c:
            direction = "client"
        elif spi == self._spi_s:
            direction = "server"
        else:
            logger.warning("[phone][sip] ESP with unknown SPI {:#x}", spi)
            return
        res = esp_unpack(self.aka.ck, self.aka.ik, blob, spi,
                         ealg=self._esp_ealg)
        if res is None:
            return
        inner, nexthdr = res
        if not self._ipsec_on:
            # First decryptable ESP from the P-CSCF — agreement is live
            self._ipsec_on = True
            logger.info("[phone][sip] IPsec-ESP active (direction: {})",
                        direction)
            self.on_event("sip", {"phase": "ipsec", "status": "established"})
        if nexthdr == 6:
            # TCP-in-ESP: our outbound client connection (responses) or
            # an inbound server connection (NOTIFY delivery), like the
            # reference UE flow in pcaps/5GVoNR2.pcap
            self._on_esp_tcp_segment(info["src"], inner, direction)
            return
        if nexthdr != 17 or len(inner) < 8:
            return
        dst_port = struct.unpack("!H", inner[2:4])[0]
        if dst_port not in (self.LOCAL_PORT, self.LOCAL_PORT + 1):
            return
        try:
            msg = parse_sip(inner[8:].decode("utf-8", errors="replace"))
        except Exception:
            return
        try:
            if msg["is_request"]:
                # In-dialog request (NOTIFY) — replies go server-side
                self._esp_reply_dir = "server" if direction == "server" else None
                try:
                    self._handle_request(msg)
                finally:
                    self._esp_reply_dir = None
            else:
                self._handle_response(msg)
        except Exception as e:
            logger.exception(f"[phone][sip] ESP SIP handler error: {e}")

    def _esp_tcp_send(self, key: Tuple[str, int], seq: int, ack: int,
                      flags: int, payload: bytes = b"", direction: str = "server"):
        """Send one TCP segment wrapped in ESP on the given SA direction."""
        if not (self._sec_server and self.aka.ck and self.aka.ik):
            return
        peer_ip, peer_port = key
        spi, src_port, _dst_port = \
            self._esp_spi_ports(server_side=(direction == "server"))
        seg = build_tcp_segment(self.ue_ip, peer_ip, src_port,
                                peer_port, seq, ack, flags, payload)
        if direction == "server":
            self._esp_seq_s = (self._esp_seq_s + 1) & 0xFFFFFFFF
            seqn = self._esp_seq_s
        else:
            self._esp_seq_c = (self._esp_seq_c + 1) & 0xFFFFFFFF
            seqn = self._esp_seq_c
        blob = esp_pack(self.aka.ck, self.aka.ik, spi, seqn, seg,
                        self._esp_ealg, nexthdr=6)
        self.tunnel.send_ip(build_ipv4_esp(self.ue_ip, peer_ip, blob))

    def _esp_tcp_send_sip(self, key: Tuple[str, int], data: bytes):
        st = self._esp_tcp.get(key)
        if not st:
            return
        if not st.get("established"):
            # Handshake still running — queue until the SYN-ACK/ACK done
            st["buf_out"] += data
            return
        self._esp_tcp_send(key, st["our_seq"], st["their_seq"],
                           self._TCP_PSH | self._TCP_ACK, data,
                           st["dir"])
        st["our_seq"] = (st["our_seq"] + len(data)) & 0xFFFFFFFF

    def _esp_tcp_open(self):
        """Open our outbound ESP-TCP client connection to the P-CSCF's
        port-s (authenticated REGISTER rides it; the reference UE does
        TCP 42809->6100 with the P-CSCF's spi-s)."""
        if not self._sec_server:
            return
        peer = (self.pcscf[0], int(self._sec_server.get("port-s", "5060")))
        iss = int.from_bytes(os.urandom(4), "big")
        self._esp_tcp[peer] = {"their_seq": 0, "our_seq": (iss + 1) & 0xFFFFFFFF,
                               "buf": b"", "buf_out": b"",
                               "established": False, "dir": "client"}
        self._esp_tcp_out = peer
        self._esp_tcp_send(peer, iss, 0, self._TCP_SYN, direction="client")
        logger.info("[phone][sip] opening ESP-TCP client connection to {}:{}",
                    peer[0], peer[1])

    def _esp_tcp_flush(self, key: Tuple[str, int]):
        st = self._esp_tcp.get(key)
        if not st or not st.get("established") or not st.get("buf_out"):
            return
        data = st["buf_out"]
        st["buf_out"] = b""
        self._esp_tcp_send(key, st["our_seq"], st["their_seq"],
                           self._TCP_PSH | self._TCP_ACK, data, st["dir"])
        st["our_seq"] = (st["our_seq"] + len(data)) & 0xFFFFFFFF

    def _on_esp_tcp_segment(self, peer_ip: str, seg: bytes, direction: str):
        """TCP endpoint inside ESP — inbound server connections (NOTIFY
        delivery, SPI=_spi_s) and our outbound client connection
        (responses, SPI=_spi_c)."""
        if len(seg) < 20:
            return
        # Any downlink segment (SYN-ACK, payload, FIN) proves the SA is
        # alive at the P-CSCF — used to spot a stale SA before INVITE.
        self._esp_last_dl = time.time()
        src_port, dst_port = struct.unpack("!HH", seg[:4])
        expect_port = self.LOCAL_PORT + 1 if direction == "client" \
            else self.LOCAL_PORT
        if dst_port != expect_port:
            return
        seq = struct.unpack("!I", seg[4:8])[0]
        doff = (seg[12] >> 4) * 4
        flags = seg[13]
        payload = seg[doff:]
        key = (peer_ip, src_port)

        if flags & self._TCP_RST:
            self._esp_tcp.pop(key, None)
            if self._esp_tcp_out == key:
                self._esp_tcp_out = None
            return
        st = self._esp_tcp.get(key)
        if (flags & self._TCP_SYN) and not (flags & self._TCP_ACK):
            # Inbound connection from the P-CSCF (NOTIFY delivery path)
            iss = int.from_bytes(os.urandom(4), "big")
            st = {"their_seq": (seq + 1) & 0xFFFFFFFF,
                  "our_seq": (iss + 1) & 0xFFFFFFFF, "buf": b"", "buf_out": b"",
                  "established": True, "dir": "server"}
            self._esp_tcp[key] = st
            self._esp_tcp_send(key, iss, st["their_seq"],
                               self._TCP_SYN | self._TCP_ACK, direction="server")
            logger.info("[phone][sip] ESP-TCP connection opened by {}:{} "
                        "(in-dialog delivery)", peer_ip, src_port)
            return
        if st is None:
            return
        if (flags & self._TCP_SYN) and (flags & self._TCP_ACK) \
                and not st.get("established"):
            # SYN-ACK completing our outbound client handshake
            st["their_seq"] = (seq + 1) & 0xFFFFFFFF
            st["established"] = True
            self._esp_tcp_send(key, st["our_seq"], st["their_seq"],
                               self._TCP_ACK, direction=st["dir"])
            logger.info("[phone][sip] ESP-TCP client connection established "
                        "({}:{})", peer_ip, src_port)
            self._esp_tcp_flush(key)
            return
        if payload:
            if seq == st["their_seq"]:
                st["their_seq"] = (st["their_seq"] + len(payload)) & 0xFFFFFFFF
                st["buf"] += payload
                self._esp_tcp_send(key, st["our_seq"], st["their_seq"],
                                   self._TCP_ACK, direction=st["dir"])
                self._esp_tcp_extract(key)
            else:
                self._esp_tcp_send(key, st["our_seq"], st["their_seq"],
                                   self._TCP_ACK, direction=st["dir"])
        if flags & self._TCP_FIN:
            st["their_seq"] = (st["their_seq"] + 1) & 0xFFFFFFFF
            self._esp_tcp_send(key, st["our_seq"], st["their_seq"],
                               self._TCP_FIN | self._TCP_ACK, direction=st["dir"])
            st["our_seq"] = (st["our_seq"] + 1) & 0xFFFFFFFF
            self._esp_tcp.pop(key, None)
            if self._esp_tcp_out == key:
                self._esp_tcp_out = None

    def _esp_tcp_drop(self):
        """Forget our outbound ESP-TCP client connection so the next
        request opens a fresh stream (stale streams get no replies)."""
        if self._esp_tcp_out is not None:
            self._esp_tcp.pop(self._esp_tcp_out, None)
            self._esp_tcp_out = None

    def _esp_tcp_extract(self, key: Tuple[str, int]):
        """Frame SIP messages out of an ESP-TCP stream (Content-Length)."""
        st = self._esp_tcp.get(key)
        if not st:
            return
        buf = st["buf"]
        while True:
            i = buf.find(b"\r\n\r\n")
            if i < 0:
                break
            head = buf[:i].decode("utf-8", errors="replace")
            m = re.search(r"(?im)^Content-Length:\s*(\d+)", head)
            total = i + 4 + (int(m.group(1)) if m else 0)
            if len(buf) < total:
                break
            text = buf[:total].decode("utf-8", errors="replace")
            buf = buf[total:]
            try:
                msg = parse_sip(text)
                logger.info("[phone][sip] SIP over ESP-TCP: {}",
                            msg.get("method", f"response {msg.get('status')}"))
                self._esp_tcp_active = key
                if msg["is_request"] and st.get("dir") == "server":
                    self._esp_reply_dir = "server"
                try:
                    if msg["is_request"]:
                        self._handle_request(msg)
                    else:
                        self._handle_response(msg)
                finally:
                    self._esp_tcp_active = None
                    self._esp_reply_dir = None
            except Exception as e:
                logger.exception(f"[phone][sip] ESP-TCP SIP handler error: {e}")
        st["buf"] = buf

    def _tcp_extract_messages(self, key: Tuple[str, int]):
        """Frame SIP messages out of the TCP stream (Content-Length)."""
        st = self._tcp_conns.get(key)
        if not st:
            return
        buf = st["buf"]
        while True:
            i = buf.find(b"\r\n\r\n")
            if i < 0:
                break
            head = buf[:i].decode("utf-8", errors="replace")
            m = re.search(r"(?im)^Content-Length:\s*(\d+)", head)
            total = i + 4 + (int(m.group(1)) if m else 0)
            if len(buf) < total:
                break
            text = buf[:total].decode("utf-8", errors="replace")
            buf = buf[total:]
            try:
                msg = parse_sip(text)
                logger.info("[phone][sip] SIP over TCP: {}",
                            msg.get("method", f"response {msg.get('status')}"))
                self._tcp_active = key
                try:
                    if msg["is_request"]:
                        self._handle_request(msg)
                    else:
                        self._handle_response(msg)
                finally:
                    self._tcp_active = None
            except Exception as e:
                logger.exception(f"[phone][sip] TCP SIP handler error: {e}")
        st["buf"] = buf

    # ── message builders ──

    def _security_verify_header(self) -> str:
        """RFC 3329 / TS 33.203: mirror the P-CSCF's Security-Server in
        post-agreement requests (REGISTER #2, SUBSCRIBE, INVITE, ...).
        Without it ims_ipsec_pcscf treats the freshly created SA as unused
        and tears it down on the next REGISTER."""
        if not self._sec_server:
            return ""
        ss = self._sec_server
        return (f"Security-Verify: ipsec-3gpp;q=0.1;prot=esp;mod=trans;"
                f"spi-c={ss.get('spi-c')};spi-s={ss.get('spi-s')};"
                f"port-c={ss.get('port-c')};port-s={ss.get('port-s')};"
                f"alg={ss.get('alg', 'hmac-sha-1-96')};"
                f"ealg={ss.get('ealg', 'null')}\r\n")

    def _common_headers(self, call_id: str, cseq: int, method: str,
                        contact: bool = True, contact_uri: str = "",
                        branch: str = "", to_uri: str = "", to_tag: str = "",
                        routes: Optional[List[str]] = None,
                        from_uri: str = "", ppi: str = "") -> str:
        via_branch = branch or self._next_branch()
        to = f"<{to_uri or self.impu}>"
        if to_tag:
            to += f";tag={to_tag}"
        h = (
            f"Via: SIP/2.0/UDP {self.ue_ip}:{self.LOCAL_PORT};branch={via_branch}\r\n"
            f"Max-Forwards: 70\r\n"
            f"From: <{from_uri or self.impu}>;tag={self._tag}\r\n"
            f"To: {to}\r\n"
            f"Call-ID: {call_id}\r\n"
            f"CSeq: {cseq} {method}\r\n"
        )
        # Dialog Route set (from Record-Route, received order)
        for r in (routes or []):
            h += f"Route: {r}\r\n"
        if contact:
            # Contact user must be the IMPU user (MSISDN); the host is our
            # UE IP — a double-@ URI (e.g. IMPI with realm) is malformed
            # and crashes ims_usrloc_pcscf on the P-CSCF. In-dialog
            # requests (NOTIFY) are routed to this Contact, so per-method
            # overrides must keep the user identical to From/To.
            cu = contact_uri or (
                f"sip:+{self.msisdn}@{self.ue_ip}:{self.LOCAL_PORT};transport=udp"
            )
            h += (f"Contact: <{cu}>;expires={self.expires};"
                  '+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel";audio\r\n')
        h += (
            f"P-Access-Network-Info: {self._pan_info}\r\n"
            f"P-Preferred-Identity: <{ppi or self.impu}>\r\n"
            f"Security-Client: {self._sec_client}\r\n"
            + self._security_verify_header()
            + "User-Agent: RANternPhone/1.0\r\n"
        )
        return h

    # ── registration ──

    def register(self, _is_retry: bool = False):
        self._reg_gen += 1
        if not _is_retry:
            self._reg_retries = 0
            if self._reg_retry_timer:
                self._reg_retry_timer.cancel()
                self._reg_retry_timer = None
        self._reg_fail_reason = ""
        self.state = "registering"
        self.on_event("sip", {"phase": "register", "status": "sending"})
        self._cseq_reg += 1
        # Like the real UE in pcaps/5GVoNR2.pcap: an (empty) Digest
        # Authorization is present from the very first REGISTER — the
        # vendor S-CSCF then issues an AKAv1-MD5 challenge carrying ck/ik,
        # which the P-CSCF needs to create the IPsec SAs.
        early_auth = (
            f'Authorization: Digest uri="sip:{self.realm}",'
            f'username="{self.impi}",response="",realm="{self.realm}",nonce=""\r\n'
        )
        msg = (
            f"REGISTER sip:{self.realm} SIP/2.0\r\n"
            + self._common_headers(self._call_id_reg, self._cseq_reg, "REGISTER")
            + early_auth
            + "Content-Length: 0\r\n\r\n"
        )
        self._send(msg)
        self._reg_watch_arm()

    def unregister(self):
        """Deregister (Expires: 0), best-effort."""
        if self.state not in ("registered", "registering"):
            return
        self._running = False
        if self._reg_timer:
            self._reg_timer.cancel()
        self._reg_watchdog_cancel()
        self.expires = 0
        self._cseq_reg += 1
        msg = (
            f"REGISTER sip:{self.realm} SIP/2.0\r\n"
            + self._common_headers(self._call_id_reg, self._cseq_reg, "REGISTER")
            + "Content-Length: 0\r\n\r\n"
        )
        try:
            self._send(msg)
        except Exception:
            pass
        self.state = "unregistered"

    def _reregister(self, seconds: float):
        if not self._running:
            return
        self._reg_timer = threading.Timer(seconds, self._maybe_renew)
        self._reg_timer.daemon = True
        self._reg_timer.start()

    def _maybe_renew(self):
        if self._running and self.state == "registered":
            logger.info("[phone][sip] periodic re-REGISTER")
            self.register()

    def _reg_watch_arm(self):
        self._reg_watchdog_cancel()
        self._reg_watch_timer = threading.Timer(8.0, self._reg_watch_timeout)
        self._reg_watch_timer.daemon = True
        self._reg_watch_timer.start()

    def _reg_watchdog_cancel(self):
        if self._reg_watch_timer:
            self._reg_watch_timer.cancel()
            self._reg_watch_timer = None

    def _reg_watch_timeout(self):
        if not self._running or self.state != "registering":
            return
        if self._reg_watch_retries < 3:
            self._reg_watch_retries += 1
            logger.warning("[phone][sip] REGISTER watchdog: no final response "
                           "(retry {}/3) — resending", self._reg_watch_retries)
            self.register()
            return
        if not self._reg_sa_recovered:
            # Refresh unanswered for 30+s — the ESP SA is likely dead at
            # the P-CSCF. One full recovery attempt with fresh SPIs.
            self._reg_sa_recovered = True
            self._reg_watch_retries = 0
            logger.error("[phone][sip] REGISTER watchdog: no final response "
                         "after retries — recovering SA")
            self._recover_dead_sa("REGISTER unanswered")
            return
        logger.error("[phone][sip] REGISTER watchdog: no final response after "
                     "retries — marking failed")
        self.state = "failed"
        self.on_event("sip", {"phase": "register", "status": "timeout"})
        # A call waiting on SA recovery cannot proceed without registration
        if self.call_state == "calling":
            self.call_end_reason = "invite timeout"
            self._set_call_state("ended")
            self.on_event("sip", {"phase": "invite", "status": "timeout"})

    def _invite_watch_arm(self):
        self._invite_watch_cancel()
        self._invite_watch_timer = threading.Timer(
            5.0, self._invite_watch_timeout)
        self._invite_watch_timer.daemon = True
        self._invite_watch_timer.start()

    def _invite_watch_cancel(self):
        if self._invite_watch_timer:
            self._invite_watch_timer.cancel()
            self._invite_watch_timer = None

    def _invite_watch_timeout(self):
        if not self._running or self.call_state != "calling":
            return
        st = self._esp_tcp.get(self._esp_tcp_out) if self._esp_tcp_out else None
        established = bool(st and st.get("established"))
        if self._invite_watch_retries < 2 and established:
            self._invite_watch_retries += 1
            logger.warning("[phone][sip] INVITE watchdog: no response "
                           "(retry {}/2) — reconnecting ESP-TCP, resending",
                           self._invite_watch_retries)
            # 5s without any byte means the ESP-TCP stream is dead (the
            # vendor P-CSCF closes it ~1 min after the REGISTER answer,
            # silently from our side) — drop it so the resend opens a
            # fresh connection on the SA.
            self._esp_tcp_drop()
            self._send_invite()
            return
        # Not established: the reconnect SYN never got a SYN-ACK — the SA
        # itself is dead at the P-CSCF, retrying on it is futile (wire-
        # verified). Skip straight to SA recovery.
        if not self._invite_sa_recovered:
            # Wire-verified failure mode of the vendor P-CSCF: it silently
            # drops our outbound ESP SA — the INVITE leaves but nothing
            # comes back, and reconnects on the same SA stay dead. Escalate
            # once: fresh SPIs + full re-REGISTER, then resend the INVITE
            # (done from the REGISTER-200 path).
            self._invite_sa_recovered = True
            self._invite_watch_retries = 0
            logger.error("[phone][sip] INVITE watchdog: no response after "
                         "retries — recovering dead SA before giving up")
            self._recover_dead_sa("INVITE unanswered")
            return
        logger.error("[phone][sip] INVITE watchdog: no response after "
                     "SA recovery — giving up")
        self.call_end_reason = "invite timeout"
        self._set_call_state("ended")
        self.on_event("sip", {"phase": "invite", "status": "timeout"})

    # ── reg-event subscription (SUBSCRIBE/NOTIFY, cf. pcaps/5GVoNR2.pcap) ──

    def subscribe_reg(self):
        """Subscribe to our own reg event, like a real UE does right after
        the REGISTER is accepted (cf. pcaps/5GVoNR2.pcap frame 35658):
        R-URI/From/To = the MSISDN-based IMPU, Contact = a stable UUID
        user — the S-CSCF routes the in-dialog NOTIFY back to that
        Contact (frame 35669). Using the IMSI IMPU here is the wrong
        identity: the subscription identity is the public MSISDN IMPU."""
        if self.state != "registered" or not self._running:
            return
        if self._call_id_sub is None:
            self._call_id_sub = f"{hashlib.md5(os.urandom(8)).hexdigest()}@{self.ue_ip}"
            self._cseq_sub = 0
            # UUID Contact user, stable across refreshes (like real UEs)
            r = os.urandom(16)
            self._sub_uuid = (f"{r[0:4].hex()}-{r[4:6].hex()}-{r[6:8].hex()}-"
                              f"{r[8:10].hex()}-{r[10:16].hex()}")
        self._cseq_sub += 1
        self.sub_state = "pending"
        msisdn_user = self.msisdn.lstrip("+") or \
            self.impu.replace("sip:", "").split("@")[0]
        sub_impu = f"sip:{msisdn_user}@{self.realm}"
        contact_uri = f"sip:{self._sub_uuid}@{self.ue_ip}:{self.LOCAL_PORT}"
        msg = (
            f"SUBSCRIBE {sub_impu} SIP/2.0\r\n"
            f"Via: SIP/2.0/UDP {self.ue_ip}:{self.LOCAL_PORT};branch={self._next_branch()}\r\n"
            f"Max-Forwards: 70\r\n"
            f"From: <{sub_impu}>;tag={self._tag}\r\n"
            f"To: <{sub_impu}>\r\n"
            f"Call-ID: {self._call_id_sub}\r\n"
            f"CSeq: {self._cseq_sub} SUBSCRIBE\r\n"
            f"Contact: <{contact_uri}>\r\n"
            f"Event: reg\r\n"
            f"Accept: application/reginfo+xml\r\n"
            f"Expires: {self.EXPIRES}\r\n"
            f"P-Access-Network-Info: {self._pan_info}\r\n"
            f"P-Preferred-Identity: <{sub_impu}>\r\n"
            f"Security-Client: {self._sec_client}\r\n"
            + self._security_verify_header()
            + "User-Agent: RANternPhone/1.0\r\n"
            f"Content-Length: 0\r\n\r\n"
        )
        logger.info("[phone][sip] sending SUBSCRIBE (Event: reg, CSeq {}) to {}",
                    self._cseq_sub, sub_impu)
        self.on_event("sip", {"phase": "subscribe", "status": "sending"})
        self._send(msg)

    def _maybe_resub(self):
        if self._running and self.state == "registered":
            logger.info("[phone][sip] periodic SUBSCRIBE refresh (reg event)")
            self.subscribe_reg()

    def _send_register_auth(self, challenge: Dict[str, str], auts: Optional[bytes] = None):
        nonce = challenge.get("nonce", "")
        realm = challenge.get("realm", self.realm)
        qop = challenge.get("qop", "").split(",")[0].strip()
        uri = f"sip:{realm}"
        cnonce = hashlib.md5(os.urandom(8)).hexdigest()[:16]
        nc = "00000001"

        auth_parts = (
            f'username="{self.impi}", realm="{realm}", nonce="{nonce}", '
            f'uri="{uri}", algorithm=AKAv1-MD5'
        )
        if auts is not None:
            # SQN re-sync: carry auts, no response yet (RFC 3316 / Kamailio)
            auth_parts += f', auts="{base64.b64encode(auts).decode()}"'
        else:
            pair = _extract_rand_autn(challenge)
            if pair is None:
                logger.error("[phone][sip] cannot decode RAND/AUTN from 401 "
                             f"challenge: {challenge}")
                self.state = "failed"
                self.on_event("sip", {"phase": "register", "status": "auth_failed"})
                return
            rand, autn = pair
            digest, mac_ok, sqn_ok = self.aka.compute_rand_autn(
                rand, autn, nonce, self.impi, realm, uri, "REGISTER", cnonce, nc, qop
            )
            if not mac_ok:
                # Unverifiable challenge — abort instead of sending a bogus
                # AUTS (which would re-sync the HSS SQN to garbage).
                self.state = "failed"
                self.on_event("sip", {"phase": "register", "status": "auth_failed"})
                return
            if not sqn_ok:
                logger.warning("[phone][sip] SQN sync failure -> sending AUTS")
                auts = self.aka.build_auts(rand)
                self.aka.advance_after_auts(rand, autn)
                return self._send_register_auth(challenge, auts=auts)
            auth_parts += f', response="{digest}"'
            if qop:
                auth_parts += f', qop={qop}, nc={nc}, cnonce="{cnonce}"'

        self._cseq_reg += 1
        # From this (authenticated) REGISTER on, TS 33.203 protects the
        # signaling with ESP when a security agreement was established.
        if self._sec_server and self.aka.ck and self.aka.ik:
            self._esp_ealg = self._sec_server.get("ealg", "") or "null"
            self._ipsec_on = True
            # New SA — drop any stale outbound ESP-TCP connection whose
            # port-s no longer matches so REGISTER #2 opens a fresh one.
            # With unchanged SPIs the port-s is identical but the stream
            # is keyed with the old ck/ik and was declared dead anyway —
            # drop it unconditionally so REGISTER #2 always starts a
            # clean connection under the new keys.
            want = (self.pcscf[0], int(self._sec_server.get("port-s", "5060")))
            if self._esp_tcp_out is not None:
                self._esp_tcp.pop(self._esp_tcp_out, None)
                self._esp_tcp_out = None
            logger.info("[phone][sip] IPsec-ESP engaged: alg={} ealg={} "
                        "pcscf spi-c={} spi-s={} ports {}/{}",
                        self._sec_server.get("alg"), self._sec_server.get("ealg"),
                        self._sec_server.get("spi-c"), self._sec_server.get("spi-s"),
                        self._sec_server.get("port-c"), self._sec_server.get("port-s"))
        msg = (
            f"REGISTER sip:{self.realm} SIP/2.0\r\n"
            + self._common_headers(self._call_id_reg, self._cseq_reg, "REGISTER")
            + f"Authorization: Digest {auth_parts}\r\n"
            + "Content-Length: 0\r\n\r\n"
        )
        logger.info("[phone][sip] sending authenticated REGISTER (CSeq {})",
                    self._cseq_reg)
        self._send(msg)
        self._reg_watch_arm()

    def _md5_digest(self, realm: str, uri: str, method: str, nonce: str,
                    qop: str, cnonce: str, nc: str, user: str, pw: str) -> str:
        """RFC 2617 MD5 digest response for password-based cores."""
        ha1 = hashlib.md5(f"{user}:{realm}:{pw}".encode()).hexdigest()
        ha2 = hashlib.md5(f"{method}:{uri}".encode()).hexdigest()
        if qop:
            return hashlib.md5(
                f"{ha1}:{nonce}:{nc}:{cnonce}:{qop}:{ha2}".encode()).hexdigest()
        return hashlib.md5(f"{ha1}:{nonce}:{ha2}".encode()).hexdigest()

    def _send_register_md5(self, challenge: Dict[str, str], user: str, pw: str):
        """Answer a password-based (algorithm=MD5) REGISTER challenge."""
        nonce = challenge.get("nonce", "")
        realm = challenge.get("realm", self.realm)
        qop = challenge.get("qop", "").split(",")[0].strip()
        uri = f"sip:{realm}"
        cnonce = hashlib.md5(os.urandom(8)).hexdigest()[:16]
        nc = "00000001"
        digest = self._md5_digest(realm, uri, "REGISTER", nonce, qop, cnonce, nc,
                                  user, pw)
        auth_parts = (
            f'username="{user}", realm="{realm}", nonce="{nonce}", '
            f'uri="{uri}", response="{digest}", algorithm=MD5'
        )
        if qop:
            auth_parts += f', qop={qop}, nc={nc}, cnonce="{cnonce}"'
        self._cseq_reg += 1
        msg = (
            f"REGISTER sip:{self.realm} SIP/2.0\r\n"
            + self._common_headers(self._call_id_reg, self._cseq_reg, "REGISTER")
            + f"Authorization: Digest {auth_parts}\r\n"
            + "Content-Length: 0\r\n\r\n"
        )
        logger.info("[phone][sip] sending MD5-authenticated REGISTER (CSeq {})",
                    self._cseq_reg)
        self._send(msg)
        self._reg_watch_arm()

    # ── calls ──

    def _call_route_set(self) -> str:
        """Preload Route for origination requests: P-CSCF (its port-s)
        then the S-CSCF orig marker, exactly like the reference UE
        (pcaps/5GVoNR2.pcap): Route: <pcscf:port-s;lr>,<orig@scscf;lr>.
        Without it the P-CSCF has no S-CSCF association for a tel: R-URI
        and the INVITE silently times out (408)."""
        h = (f"Route: <sip:{self.pcscf[0]}:{self._sec_server.get('port-s', '5060') if self._sec_server else self.pcscf[1]};lr>\r\n"
             f"Route: <sip:orig@scscf.{self.realm}:6060;lr>\r\n")
        return h

    def _call_request_headers(self, call_id: str, cseq: int, method: str,
                              ruri: str, to_uri: str, branch: str = "",
                              to_tag: str = "", routes: Optional[List[str]] = None,
                              sec_agree: bool = False) -> str:
        """Headers for call requests (INVITE/ACK/CANCEL/BYE), shaped after
        the reference UE's originating INVITE."""
        via_branch = branch or self._next_branch()
        to = f"<{to_uri}>"
        if to_tag:
            to += f";tag={to_tag}"
        msisdn_user = self.msisdn.lstrip("+")
        # The reference UE advertises Via: SIP/2.0/TCP on requests that
        # ride the ESP-TCP connection (pcaps/5GVoNR2.pcap)
        via_tp = "TCP" if (self._ipsec_on and self._sec_server) else "UDP"
        h = (
            f"Via: SIP/2.0/{via_tp} {self.ue_ip}:{self.LOCAL_PORT};branch={via_branch}\r\n"
            f"Max-Forwards: 70\r\n"
            f"From: <{self._call_impu}>;tag={self._tag}\r\n"
            f"To: {to}\r\n"
            f"Call-ID: {call_id}\r\n"
            f"CSeq: {cseq} {method}\r\n"
        )
        if routes:
            for r in routes:
                h += f"Route: {r}\r\n"
        elif sec_agree:
            h += self._call_route_set()
        h += (
            f"Contact: <sip:+{msisdn_user}@{self.ue_ip}:{self.LOCAL_PORT}>;"
            '+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel";'
            "audio\r\n"
            f"P-Access-Network-Info: {self._pan_info}\r\n"
            f"P-Preferred-Identity: <{self._call_impu}>\r\n"
        )
        h += self._security_verify_header()
        if sec_agree:
            h += ("Proxy-Require: sec-agree\r\n"
                  "Require: sec-agree\r\n")
        h += (
            "Allow: INVITE,ACK,CANCEL,BYE,UPDATE,PRACK,MESSAGE,REFER,NOTIFY,INFO,OPTIONS\r\n"
            "P-Preferred-Service: urn:urn-7:3gpp-service.ims.icsi.mmtel\r\n"
            'Accept-Contact: *;+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel"\r\n'
            "User-Agent: RANternPhone/1.0\r\n"
        )
        return h

    def invite(self, callee: str):
        if self.state != "registered":
            self.on_event("sip", {"phase": "invite", "status": "not_registered"})
            return
        # tel: URI with phone-context, exactly like the reference UE
        # (pcaps/5GVoNR2.pcap): INVITE tel:<msisdn>;phone-context=<realm>
        user = callee.replace("sip:", "").replace("tel:", "").split("@")[0].lstrip("+").split(";")[0]
        user = re.sub(r"[^\d*#]", "", user)
        # Reject mis-dialed numbers early instead of letting the core
        # answer 604 (digits-only, E.164-like length 2..15)
        if not (2 <= len(user) <= 15):
            raise RuntimeError(f"Invalid callee number: {callee!r}")
        self.call_peer = f"tel:{user};phone-context={self.realm}"
        self.call_state = "calling"
        self._call_id_call = f"{hashlib.md5(os.urandom(8)).hexdigest()}@{self.ue_ip}"
        self._cseq_call = 1
        # Fresh dialog: stable INVITE branch (CANCEL reuses it); dialog
        # state (To-tag, Contact, Route set) is captured from responses
        self._invite_branch = self._next_branch()
        self._invite_cseq = self._cseq_call
        self._call_to_tag = ""
        self._call_target = ""
        self._call_routes = []
        # Fresh media counters for the new call (no stale values in state)
        self._rtp_tx = 0
        self._rtp_rx = 0
        self._rtp_peer = None
        self.call_end_reason = ""
        self.on_event("call", {"state": "calling", "peer": self.call_peer})
        self._invite_watch_retries = 0
        self._invite_sa_recovered = False
        self._invite_403_retries = 0
        # Proactive staleness check: the vendor P-CSCF silently kills the
        # ESP SA after ~1 min of silence — an INVITE into it vanishes and
        # would burn watchdog cycles before recovery kicks in anyway. If
        # no downlink ESP traffic arrived for a while, re-REGISTER on a
        # fresh SA up front; the REGISTER-200 path resends this INVITE.
        if self._ipsec_on and self._esp_last_dl and \
                (time.time() - self._esp_last_dl) > 30.0:
            logger.info("[phone][sip] no ESP traffic for {:.0f}s — "
                        "refreshing SA before INVITE",
                        time.time() - self._esp_last_dl)
            self._recover_dead_sa("stale before INVITE")
            return
        self._send_invite()

    def _invite_sdp(self) -> str:
        # AMR-WB + AMR + telephone-event. The explicit a=rtcp line lets the
        # P-CSCF derive the RTCP flow for PCF Rx/N5 QoS authorization.
        return (
            "v=0\r\n"
            f"o=- {int(time.time())} 1000 IN IP4 {self.ue_ip}\r\n"
            "s=UEPhone\r\n"
            f"c=IN IP4 {self.ue_ip}\r\n"
            "b=AS:41\r\n"
            "b=RS:600\r\n"
            "b=RR:2000\r\n"
            "t=0 0\r\n"
            f"m=audio {self.RTP_PORT} RTP/AVP 104 102 96 97\r\n"
            "a=rtpmap:104 AMR-WB/16000/1\r\n"
            "a=fmtp:104 mode-change-capability=2;max-red=0;octet-align=1\r\n"
            "a=rtpmap:102 AMR/8000/1\r\n"
            "a=fmtp:102 mode-change-capability=2;max-red=0;octet-align=1\r\n"
            "a=rtpmap:96 telephone-event/16000\r\n"
            "a=fmtp:96 0-15\r\n"
            "a=rtpmap:97 telephone-event/8000\r\n"
            "a=fmtp:97 0-15\r\n"
            "a=sendrecv\r\n"
            f"a=rtcp:{self.RTP_PORT + 1}\r\n"
            "a=maxptime:240\r\n"
            "a=ptime:20\r\n"
        )

    def _send_invite(self, auth_header: str = ""):
        sdp = self._invite_sdp()
        logger.info("[phone][sip] sending INVITE {} (CSeq {})",
                    self.call_peer, self._cseq_call)
        msg = (
            f"INVITE {self.call_peer} SIP/2.0\r\n"
            + self._call_request_headers(self._call_id_call, self._cseq_call,
                                         "INVITE", self.call_peer,
                                         self.call_peer,
                                         branch=self._invite_branch,
                                         sec_agree=not auth_header)
        )
        if auth_header:
            msg += f"Authorization: Digest {auth_header}\r\n"
        msg += (
            "Content-Type: application/sdp\r\n"
            f"Content-Length: {len(sdp)}\r\n\r\n" + sdp
        )
        self._send(msg)
        self._invite_watch_arm()

    @staticmethod
    def _parse_sdp_media(body: str) -> Optional[Tuple[str, int, int, int]]:
        """Extract (media_ip, media_port, payload_type, clock_rate) from
        an SDP answer. clock_rate falls back to 8000 when unknown."""
        ip = ""
        port = 0
        pt = 0
        clock = 8000
        rtpmap: Dict[str, int] = {}
        for line in body.splitlines():
            line = line.strip()
            if line.startswith("c=IN IP4 "):
                ip = line.split()[-1]
            elif line.startswith("m=audio "):
                parts = line.split()
                try:
                    port = int(parts[1])
                    pt = int(parts[3]) if len(parts) > 3 else 0
                except (ValueError, IndexError):
                    port = 0
            elif line.startswith("a=rtpmap:"):
                m = re.match(r"a=rtpmap:(\d+)\s+[^/]+/(\d+)", line)
                if m:
                    rtpmap[m.group(1)] = int(m.group(2))
        if pt:
            clock = rtpmap.get(str(pt), 8000)
        if ip and port:
            return ip, port, pt, clock
        return None

    def _start_rtp(self, peer_ip: str, peer_port: int,
                   pt: int = 0, clock: int = 8000):
        """Start bidirectional voice media toward the SDP answer endpoint.

        Prefers real GStreamer microphone capture + AMR-WB encode/decode +
        speaker playback (VoNrMedia); falls back to replaying reference
        AMR-WB speech frames when no audio stack can be initialized.
        """
        if (self._rtp_peer == (peer_ip, peer_port)
                and self._rtp_pt == (pt & 0x7F)
                and (self._media is not None
                     or (self._rtp_thread and self._rtp_thread.is_alive()))):
            # Retransmitted 200 OK for the same answer must not tear down
            # and rebuild the running GStreamer pipelines mid-call.
            logger.debug("[phone][sip] RTP already active -> {}:{} — skip restart",
                         peer_ip, peer_port)
            return
        self._stop_rtp()
        self._rtp_tx = 0
        self._rtp_rx = 0
        self._rtp_peer = (peer_ip, peer_port)
        self._rtp_pt = pt & 0x7F
        self._rtp_step = max(1, clock // 50)
        try:
            self._media = VoNrMedia(
                tunnel=self.tunnel, ue_ip=self.ue_ip,
                peer_ip=peer_ip, peer_port=peer_port,
                pt=self._rtp_pt, clock_rate=clock,
            )
            logger.info("[phone][sip] RTP media (GStreamer) started -> {}:{} "
                        "(pt={}, {}Hz)", peer_ip, peer_port, pt, clock)
            return
        except Exception as e:
            logger.warning(f"[phone][sip] GStreamer media unavailable ({e}) "
                           "— falling back to AMR-WB frame replay")
            self._media = None
        self._amrwb_voice = _load_amrwb_voice()
        self._voice_idx = 0
        self._rtp_stop.clear()
        self._rtp_thread = threading.Thread(target=self._rtp_loop, daemon=True)
        self._rtp_thread.start()
        logger.info("[phone][sip] RTP (simulated) started -> {}:{} (pt={}, {}Hz)",
                    peer_ip, peer_port, pt, clock)

    def set_mute(self, muted: bool):
        """Mute/unmute microphone uplink on the active call."""
        if self._media is not None:
            self._media.set_mute(muted)

    def _stop_rtp(self):
        self._rtp_stop.set()
        if self._media is not None:
            try:
                self._media.stop()
            except Exception:
                pass
            self._media = None
        if self._rtp_thread and self._rtp_thread.is_alive():
            self._rtp_thread.join(timeout=1.0)
        self._rtp_thread = None
        self._rtp_peer = None

    def _rtp_loop(self):
        next_t = time.time()
        while not self._rtp_stop.is_set() and self._rtp_peer:
            ip, port = self._rtp_peer
            self._rtp_seq = (self._rtp_seq + 1) & 0xFFFF
            self._rtp_ts = (self._rtp_ts + self._rtp_step) & 0xFFFFFFFF
            hdr = struct.pack("!BBHII", 0x80, self._rtp_pt, self._rtp_seq,
                              self._rtp_ts, self._rtp_ssrc)
            if self._rtp_pt == 104:
                if self._amrwb_voice:
                    payload = self._amrwb_voice[
                        self._voice_idx % len(self._amrwb_voice)]
                    self._voice_idx += 1
                else:
                    # AMR-WB SID fallback (FT=9): BWE header + 40-bit SID
                    payload = b"\x4c" + b"\x00" * 5
            elif self._rtp_pt == 102:
                # AMR-NB SID (FT=8): 1-byte BWE payload header + 39-bit SID
                payload = b"\x44" + b"\x00" * 5
            else:
                payload = b"\xff" * self._rtp_step
            try:
                pkt = build_ipv4_udp(self.ue_ip, ip, self.RTP_PORT, port,
                                     hdr + payload)
                self.tunnel.send_ip(pkt)
                self._rtp_tx += 1
            except Exception:
                pass
            next_t += 0.02
            delay = next_t - time.time()
            if delay < 0:
                next_t = time.time()
                delay = 0.0
            time.sleep(delay)

    def rtp_stats(self) -> Dict:
        if self._media is not None:
            return self._media.stats()
        return {
            "tx": self._rtp_tx,
            "rx": self._rtp_rx,
            "peer": (f"{self._rtp_peer[0]}:{self._rtp_peer[1]}"
                     if self._rtp_peer else ""),
            "local": f"{self.ue_ip}:{self.RTP_PORT}",
            "codec": ("AMR-WB" if self._rtp_pt == 104 else
                      "AMR-NB" if self._rtp_pt == 102 else "G.711"),
            "jitter_ms": 0.0,
            "loss_pct": 0.0,
            "rtt_ms": None,
            "engine": "simulated",
        }

    def _send_ack(self, cseq: int):
        # ACK to a 2xx is its own transaction: fresh branch, same CSeq
        # number as the answered INVITE, R-URI = the remote Contact,
        # To-tag and the dialog Route set (RFC 3261 §13.2.2.4)
        msg = (
            f"ACK {self._call_target or self.call_peer} SIP/2.0\r\n"
            + self._common_headers(self._call_id_call, cseq, "ACK",
                                   contact=False, branch=self._next_branch(),
                                   to_uri=self.call_peer,
                                   to_tag=self._call_to_tag,
                                   routes=self._call_routes,
                                   from_uri=self._call_impu,
                                   ppi=self._call_impu)
            + "Content-Length: 0\r\n\r\n"
        )
        self._send(msg)

    def hangup(self):
        if self.call_state == "incoming":
            # terminating side, still alerting — decline (486), not CANCEL
            self.reject_call()
            return
        self._invite_watch_cancel()
        if self.call_state in ("calling", "ringing"):
            # Pre-200: CANCEL — same branch and CSeq number as the
            # pending INVITE (RFC 3261 §9.1), no CSeq bump
            msg = (
                f"CANCEL {self.call_peer} SIP/2.0\r\n"
                + self._common_headers(self._call_id_call, self._invite_cseq,
                                       "CANCEL", contact=False,
                                       branch=self._invite_branch,
                                       to_uri=self.call_peer,
                                       to_tag=self._call_to_tag,
                                       from_uri=self._call_impu,
                                       ppi=self._call_impu)
                + "Content-Length: 0\r\n\r\n"
            )
            self._send(msg)
        elif self.call_state == "connected":
            # In-dialog BYE: remote target + To-tag + Route set
            self._cseq_call += 1
            msg = (
                f"BYE {self._call_target or self.call_peer} SIP/2.0\r\n"
                + self._common_headers(self._call_id_call, self._cseq_call, "BYE",
                                       contact=False, to_uri=self.call_peer,
                                       to_tag=self._call_to_tag,
                                       routes=self._call_routes,
                                       from_uri=self._call_impu,
                                       ppi=self._call_impu)
                + "Content-Length: 0\r\n\r\n"
            )
            self._send(msg)
        self._set_call_state("ended")

    def _set_call_state(self, state: str):
        self.call_state = state
        self.on_event("call", {"state": state, "peer": self.call_peer,
                               "reason": self.call_end_reason})
        if state == "ended":
            self._stop_rtp()
            self._call_id_call = None

    def _send_invite_auth(self, challenge: Dict[str, str]):
        nonce = challenge.get("nonce", "")
        realm = challenge.get("realm", self.realm)
        qop = challenge.get("qop", "").split(",")[0].strip()
        uri = self.call_peer
        cnonce = hashlib.md5(os.urandom(8)).hexdigest()[:16]
        nc = "00000001"
        pair = _extract_rand_autn(challenge)
        if pair is not None:
            rand, autn = pair
            digest, mac_ok, _sqn_ok = self.aka.compute_rand_autn(
                rand, autn, nonce, self.impi, realm, uri, "INVITE", cnonce, nc, qop
            )
            if not mac_ok or not digest:
                self.on_event("sip", {"phase": "invite", "status": "auth_failed"})
                return
            user = self.impi
            alg = "AKAv1-MD5"
        elif self.password or self._md5_ok:
            user, pw = self._md5_ok or (self.impi, self.password)
            digest = self._md5_digest(realm, uri, "INVITE", nonce, qop, cnonce, nc,
                                      user, pw)
            alg = "MD5"
        else:
            logger.error("[phone][sip] cannot decode RAND/AUTN from INVITE "
                         f"401 challenge and no SIP password set: {challenge}")
            self.on_event("sip", {"phase": "invite", "status": "auth_failed"})
            return
        auth = (
            f'username="{user}", realm="{realm}", nonce="{nonce}", '
            f'uri="{uri}", response="{digest}", algorithm={alg}'
        )
        if qop:
            auth += f', qop={qop}, nc={nc}, cnonce="{cnonce}"'
        # Authenticated re-INVITE is a new transaction: new branch/CSeq
        self._cseq_call += 1
        self._invite_branch = self._next_branch()
        self._invite_cseq = self._cseq_call
        self._send_invite(auth_header=auth)

    # ── response/request handling ──

    def _capture_dialog(self, msg: Dict):
        """Capture dialog state from an INVITE response: the remote To-tag
        and the Route set (Record-Route in received order, RFC 3261
        §12.1.2)."""
        m = re.search(r"tag=([^;>\s]+)", msg["headers"].get("to", ""))
        if m and m.group(1):
            self._call_to_tag = m.group(1)
        routes = [v for k, v in msg.get("headers_all", []) if k == "record-route"]
        if routes:
            self._call_routes = routes

    def _reply(self, msg: Dict, code: int, reason: str, extra: str = "",
               body: str = ""):
        to_hdr = msg["headers"].get("to", "")
        if ";tag=" not in to_hdr:
            to_hdr += f";tag={self._tag}"
        # RFC 3261 §8.2.6: the UAS copies ALL Via headers in order —
        # the top one belongs to the last hop (the P-CSCF), which matches
        # our response against its transaction; echoing only the bottom
        # Via (the dict keeps the last duplicate) makes the P-CSCF drop
        # the response and time out the INVITE with 408.
        vias = [v for k, v in msg.get("headers_all", []) if k == "via"]
        if not vias:
            vias = [msg["headers"].get("via", "")]
        via_block = "".join(f"Via: {v}\r\n" for v in vias)
        resp = (
            f"SIP/2.0 {code} {reason}\r\n"
            + via_block +
            f"From: {msg['headers'].get('from', '')}\r\n"
            f"To: {to_hdr}\r\n"
            f"Call-ID: {msg['headers'].get('call-id', '')}\r\n"
            f"CSeq: {msg['headers'].get('cseq', '1 OPTIONS')}\r\n"
            + extra +
            f"Content-Length: {len(body)}\r\n\r\n" + body
        )
        self._send(resp)

    def _handle_request(self, msg: Dict):
        method = msg["method"]
        if method == "INVITE":
            self._handle_invite_request(msg)
            return
        if method == "ACK":
            self._handle_ack_request(msg)
            return
        if method in ("BYE", "CANCEL"):
            self._invite_tcp_key = None
            self._reply(msg, 200, "OK")
            if method == "CANCEL" and self.call_state in ("ringing", "incoming"):
                # RFC 3261 §9.2: the INVITE transaction itself still needs
                # a final response — 487 Request Terminated
                self._reply(msg, 487, "Request Terminated")
                self._invite_msg = None
            if self.call_state in ("calling", "ringing", "incoming", "connected"):
                self.call_end_reason = "Remote party ended the call"
                self._set_call_state("ended")
        elif method == "OPTIONS":
            self._reply(msg, 200, "OK")
        elif method == "NOTIFY":
            # reg-event NOTIFY from the S-CSCF (in-dialog of our SUBSCRIBE).
            # RFC 6665: the 200 OK must echo the Event header.
            event = msg["headers"].get("event", "reg")
            self._reply(msg, 200, "OK", extra=f"Event: {event}\r\n")
            sub_state = msg["headers"].get("subscription-state", "")
            logger.info("[phone][sip] NOTIFY received (Event: {}) — 200 OK, "
                        "Subscription-State: {}", event, sub_state or "n/a")
            if sub_state.lower().startswith("terminated"):
                self.sub_state = "terminated"
                self.on_event("sip", {"phase": "subscribe", "status": "terminated"})
            else:
                self.sub_state = "active"
                self.on_event("sip", {"phase": "subscribe", "status": "active"})
                # Renew the subscription ahead of its expiry
                m = re.search(r"expires=(\d+)", sub_state)
                renew = float(m.group(1)) * 0.8 if m else self.EXPIRES * 0.8
                if self._sub_timer:
                    self._sub_timer.cancel()
                self._sub_timer = threading.Timer(renew, self._maybe_resub)
                self._sub_timer.daemon = True
                self._sub_timer.start()
        elif method == "MESSAGE":
            # SMS-over-IMS probes from the SMSC — accept silently
            self._reply(msg, 200, "OK")
        else:
            self._reply(msg, 405, "Method Not Allowed")

    # ── terminating side (incoming calls) ──

    def _handle_invite_request(self, msg: Dict):
        """Incoming INVITE — alert and (optionally) answer: always 180
        Ringing first; the 200 OK with the SDP answer goes out right away
        in auto_answer mode, otherwise it waits for answer_call()."""
        hdrs = msg["headers"]
        if self.call_state not in ("idle", "ended"):
            self._reply(msg, 486, "Busy Here")
            return
        self._invite_tcp_key = self._tcp_active
        m = re.search(r"<([^>]+)>", hdrs.get("from", ""))
        caller = m.group(1) if m else hdrs.get("from", "")
        logger.info("[phone][sip] incoming INVITE from {} ({})",
                    caller, "auto-answer" if self.auto_answer else "alerting")
        # Server-side dialog (RFC 3261 §12.1.1): our local tag is the
        # global one; the remote tag is the caller's From-tag; the Route
        # set is the Record-Route set in reverse order; the remote target
        # for our subsequent in-dialog requests is the INVITE Contact.
        self._call_id_call = hdrs.get("call-id", "")
        self._cseq_call = 1
        self.call_peer = caller
        m = re.search(r"tag=([^;>\s]+)", hdrs.get("from", ""))
        self._call_to_tag = m.group(1) if m else ""
        rr = [v for k, v in msg.get("headers_all", []) if k == "record-route"]
        self._call_routes = list(reversed(rr))
        m = re.search(r"<([^>]+)>", hdrs.get("contact", ""))
        self._call_target = m.group(1) if m else caller
        self.call_end_reason = ""
        self._rtp_tx = 0
        self._rtp_rx = 0
        self._rtp_peer = None
        self._negotiated_pt = 0
        self._negotiated_clock = 0
        self._invite_offer = msg.get("body", "")
        answer = self._invite_answer_sdp(self._invite_offer)
        if not answer:
            logger.warning("[phone][sip] incoming INVITE without a usable "
                           "codec — 488")
            self._reply(msg, 488, "Not Acceptable Here")
            self._call_id_call = None
            self._invite_tcp_key = None
            return
        msisdn_user = self.msisdn.lstrip("+")
        extra = "".join(f"Record-Route: {r}\r\n" for r in rr)
        extra += (
            f"Contact: <sip:+{msisdn_user}@{self.ue_ip}:{self.LOCAL_PORT}>\r\n"
            "Content-Type: application/sdp\r\n"
        )
        if self.auto_answer:
            self._reply(msg, 180, "Ringing")
            self.call_state = "ringing"
            self.on_event("call", {"state": "ringing", "peer": self.call_peer})
            self._reply(msg, 200, "OK", extra=extra, body=answer)
            return
        # Manual mode: alert the UI and hold the INVITE transaction open
        # until the user picks up (or the caller gives up → CANCEL).
        self._invite_msg = msg
        self._invite_answer = answer
        self._invite_extra = extra
        self.call_state = "incoming"
        self.on_event("call", {"state": "incoming", "peer": self.call_peer})
        # Contact on the 180 as well: the P-CSCF's ims_dialog module
        # needs it to build the dialog legs (error without it)
        self._reply(msg, 180, "Ringing",
                    extra=f"Contact: <sip:+{msisdn_user}@{self.ue_ip}:{self.LOCAL_PORT}>\r\n")

    def answer_call(self):
        """User picked up: send the held 200 OK (SDP answer) for the
        incoming INVITE. Media starts once the ACK arrives."""
        msg = self._invite_msg
        if self.call_state != "incoming" or not msg:
            logger.warning("[phone][sip] answer_call with no pending INVITE")
            return
        logger.info("[phone][sip] user answered — sending 200 OK")
        self._reply(msg, 200, "OK", extra=self._invite_extra,
                    body=self._invite_answer)
        self._retrans_200(msg)

    def _retrans_200(self, msg: Dict, interval: float = 0.5,
                     left: int = 4):
        """RFC 3261 §13.3.1.1: the UAS retransmits the 200 OK (T1, doubled
        each round) until the ACK arrives — guards against a lost first
        200 on the INVITE transport."""
        if left <= 0 or self.call_state not in ("incoming", "ringing"):
            return
        t = threading.Timer(interval, self._retrans_200,
                            args=(msg, min(interval * 2, 4.0), left - 1))
        t.daemon = True
        t.start()
        self._retrans_timer = t
        self._reply(msg, 200, "OK", extra=self._invite_extra,
                    body=self._invite_answer)

    def reject_call(self):
        """User declined: 486 Busy Here for the pending incoming INVITE."""
        msg = self._invite_msg
        if self.call_state != "incoming" or not msg:
            logger.warning("[phone][sip] reject_call with no pending INVITE")
            return
        logger.info("[phone][sip] user declined — 486 Busy Here")
        self._invite_msg = None
        self._reply(msg, 486, "Busy Here")
        self.call_end_reason = "Call declined"
        self._set_call_state("ended")

    def _handle_ack_request(self, msg: Dict):
        """ACK of our 200 OK — the terminating call is now connected;
        start media toward the offerer's SDP endpoint."""
        if self.call_state not in ("ringing", "incoming"):
            return
        logger.info("[phone][sip] ACK received — terminating call connected")
        if self._retrans_timer:
            self._retrans_timer.cancel()
            self._retrans_timer = None
        media = self._parse_sdp_media(getattr(self, "_invite_offer", ""))
        self.call_state = "connected"
        self.on_event("call", {"state": "connected", "peer": self.call_peer})
        if media:
            ip, port, _pt, _clock = media
            # transmit with the codec we answered, not the offer's first pt
            pt = getattr(self, "_negotiated_pt", 0) or _pt
            clock = getattr(self, "_negotiated_clock", 0) or _clock
            self._start_rtp(ip, port, pt, clock)
        else:
            logger.warning("[phone][sip] INVITE offer without usable SDP "
                           "— no RTP media")

    def _invite_answer_sdp(self, offer: str) -> str:
        """Build an SDP answer to an incoming offer.

        Payload types are per-offer numbering: the answer must reuse the
        offer's pt values and mirror the offer's rtpmap/fmtp for the
        selected formats.  The vendor P-CSCF derives its Rx media
        components from this answer — answering with a pt we mislabel
        (e.g. telephone-event as the voice codec) makes the PCF abort
        the dedicated voice QoS flow within a second of setup.
        No RFC 3312 precondition attributes are included: the caller's
        offer marks our segment optional, and strengthening it (or even
        echoing mismatched curr/des strengths) makes the MTK UAC reject
        the 200 outright — observed live as a never-ACKed 200 followed
        by CANCEL.  A plain codec/bandwidth answer is ACKed immediately.
        """
        offer_rtpmap: Dict[int, str] = {}
        offer_fmtp: Dict[int, str] = {}
        offer_pts: List[int] = []
        for line in offer.splitlines():
            line = line.strip()
            m = re.match(r"a=rtpmap:(\d+)\s+(\S+)", line)
            if m:
                offer_rtpmap[int(m.group(1))] = m.group(2)
                continue
            m = re.match(r"a=fmtp:(\d+)\s+(.*)", line)
            if m:
                offer_fmtp[int(m.group(1))] = m.group(2)
                continue
            if line.startswith("m=audio "):
                for t in line.split()[3:]:
                    try:
                        offer_pts.append(int(t))
                    except ValueError:
                        pass
        voice = [p for p in offer_pts
                 if offer_rtpmap.get(p, "") in ("AMR-WB/16000/1", "AMR/8000/1")]
        if not voice:
            return ""
        primary = voice[0]
        clock = 16000 if offer_rtpmap[primary].startswith("AMR-WB") else 8000
        # telephone-event at the negotiated clock (DTMF), offer order
        tev = [p for p in offer_pts
               if offer_rtpmap.get(p, "") == f"telephone-event/{clock}"]
        pts = [primary] + tev
        # remember the negotiation for _handle_ack_request RTP start
        self._negotiated_pt = primary
        self._negotiated_clock = clock
        sdp = (
            "v=0\r\n"
            f"o=- {int(time.time())} 1000 IN IP4 {self.ue_ip}\r\n"
            "s=RANternPhone\r\n"
            f"c=IN IP4 {self.ue_ip}\r\n"
            "b=AS:41\r\n"
            "b=RS:600\r\n"
            "b=RR:2000\r\n"
            "t=0 0\r\n"
            f"m=audio {self.RTP_PORT} RTP/AVP "
            + " ".join(str(p) for p in pts) + "\r\n"
            "b=AS:41\r\n"
            "b=RS:600\r\n"
            "b=RR:2000\r\n"
            "a=maxptime:240\r\n"
        )
        for p in pts:
            sdp += f"a=rtpmap:{p} {offer_rtpmap[p]}\r\n"
            fmtp = offer_fmtp.get(p)
            if not fmtp:
                fmtp = ("mode-change-capability=2;max-red=0;octet-align=1"
                        if not offer_rtpmap[p].startswith("telephone-event")
                        else "0-15")
            elif not offer_rtpmap[p].startswith("telephone-event") and \
                    "octet-align" not in fmtp:
                # GStreamer's rtpamrpay/rtpamrdepay only handle octet-aligned
                # AMR frames (RFC 4867 octet-align=1).
                fmtp += ";octet-align=1"
            sdp += f"a=fmtp:{p} {fmtp}\r\n"
        sdp += ("a=sendrecv\r\n"
                f"a=rtcp:{self.RTP_PORT + 1}\r\n"
                "a=ptime:20\r\n")
        return sdp

    def _handle_response(self, msg: Dict):
        status = msg["status"]
        hdrs = msg["headers"]
        cseq = hdrs.get("cseq", "")
        logger.debug("[phone][sip] RX {} ({})",
                     msg["start_line"], hdrs.get("call-id", ""))
        if hdrs.get("security-server"):
            logger.info("[phone][sip] Security-Server from P-CSCF: {}",
                        hdrs["security-server"])
            # First listed mechanism (the one the P-CSCF selected)
            self._sec_server = self._parse_sec_params(
                hdrs["security-server"].split(",")[0])
        for auth_h in ("www-authenticate", "proxy-authenticate"):
            if hdrs.get(auth_h):
                logger.info("[phone][sip] {} challenge: {}",
                            auth_h, hdrs[auth_h][:240])
        is_reg = "REGISTER" in cseq
        is_invite = "INVITE" in cseq
        is_sub = "SUBSCRIBE" in cseq

        if is_sub:
            # SUBSCRIBE final response (200 OK expected; NOTIFY follows)
            if status == 200:
                logger.info("[phone][sip] SUBSCRIBE accepted (reg event)")
            elif status >= 400:
                logger.warning("[phone][sip] SUBSCRIBE rejected: {} {}",
                               status, msg.get("reason", ""))
                self.sub_state = "terminated"
                self.on_event("sip", {"phase": "subscribe",
                                      "status": "rejected", "code": status})
            return

        if is_reg:
            if status >= 200:
                self._reg_watchdog_cancel()
            if status == 401:
                challenge = _parse_digest_header(hdrs.get("www-authenticate", ""))
                logger.info("[phone][sip] 401 challenge: alg={} nonce_len={} "
                            "autn_param={} qop={} full={}",
                            challenge.get("algorithm", "AKAv1-MD5"),
                            len(challenge.get("nonce", "")),
                            bool(challenge.get("autn")),
                            challenge.get("qop", ""),
                            challenge)
                if _extract_rand_autn(challenge) is not None:
                    # AKA vectors on the wire — answer AKAv1-MD5 no matter
                    # what the algorithm label says.
                    self.on_event("sip", {"phase": "register", "status": "challenged"})
                    self._send_register_auth(challenge)
                    return
                if self._md5_idx < len(self._md5_cands):
                    # Password-digest core (algorithm=MD5, random nonce):
                    # walk the candidate (username, password) list, keeping
                    # a previously successful pair first.
                    ordered = list(self._md5_cands)
                    if self._md5_ok is not None and self._md5_ok in ordered:
                        ordered.remove(self._md5_ok)
                        ordered.insert(0, self._md5_ok)
                    user, pw = ordered[self._md5_idx]
                    self._md5_idx += 1
                    self._md5_last = (user, pw)
                    logger.info("[phone][sip] MD5 digest attempt {}/{} "
                                "username={} pw-len={}",
                                self._md5_idx, len(ordered), user, len(pw))
                    self.on_event("sip", {"phase": "register",
                                          "status": "challenged",
                                          "attempt": self._md5_idx,
                                          "total": len(ordered)})
                    self._send_register_md5(challenge, user, pw)
                    return
                logger.warning("[phone][sip] MD5 digest candidates exhausted "
                               "— set the real password in SIM Settings "
                               "(SIP Password)")
                self.state = "failed"
                self.on_event("sip", {"phase": "register",
                                      "status": "rejected", "code": 401,
                                      "reason": msg.get("reason", "")})
            elif status == 200:
                self.state = "registered"
                self.registered_at = time.time()
                self._reg_watch_retries = 0
                self._reg_sa_recovered = False
                # The S-CSCF confirms our public identities; prefer the
                # MSISDN-based one as the caller display identity (the
                # IMSI IMPU would show up as the caller number).
                msisdn_user = self.msisdn.lstrip("+")
                for m in re.finditer(r"<([^>]+)>",
                                     hdrs.get("p-associated-uri", "")):
                    u = m.group(1)
                    if msisdn_user and msisdn_user in u:
                        self._call_impu = u
                        break
                logger.info("[phone][sip] call display identity: {}",
                            self._call_impu)
                if self._md5_last is not None:
                    self._md5_ok = self._md5_last
                self._reg_fail_reason = ""
                self._reg_retries = 0
                if self._reg_retry_timer:
                    self._reg_retry_timer.cancel()
                    self._reg_retry_timer = None
                sr = hdrs.get("service-route", "")
                m_sc = re.search(r"<([^>]+)>", sr)
                if m_sc:
                    self._s_cscf = m_sc.group(1)
                self.on_event("sip", {"phase": "register", "status": "registered",
                                      "s_cscf": self._s_cscf})
                logger.info(f"[phone][sip] REGISTER accepted ({self.impu})")
                self._reregister(self.EXPIRES * 0.8)
                # SA recovery mid-call: the INVITE watchdog escalated into
                # this re-REGISTER — resend the INVITE on the fresh SA so
                # the call still connects.
                if self.call_state == "calling" and self.call_peer:
                    logger.info("[phone][sip] SA recovered mid-call — "
                                "resending INVITE to {}", self.call_peer)
                    # Reuse the ESP-TCP stream REGISTER #2 just opened —
                    # the P-CSCF ignores new ESP-TCP connections on the SA
                    self._send_invite()
                # Complete the registration flow like a real UE: subscribe
                # to our own reg event; the S-CSCF answers with NOTIFY.
                if self._call_id_sub is None:
                    self.subscribe_reg()
            elif status == 403:
                if 0 < self._md5_idx < len(self._md5_cands):
                    # Wrong password candidate — solicit a fresh challenge
                    # and try the next candidate. Emit a progress event so
                    # the UI shows the walk instead of a dead failure.
                    logger.warning("[phone][sip] 403 — candidate {}/{} "
                                   "rejected, trying next",
                                   self._md5_idx, len(self._md5_cands))
                    self.on_event("sip", {"phase": "register",
                                          "status": "auth_retry",
                                          "attempt": self._md5_idx,
                                          "total": len(self._md5_cands)})
                    threading.Timer(0.5, self.register).start()
                    return
                # digest rejected once — one AUTS re-sync retry is already done;
                # treat as failure if we get here again
                self.state = "failed"
                self.on_event("sip", {"phase": "register", "status": "rejected",
                                      "code": status,
                                      "reason": msg.get("reason", "")})
                logger.error(f"[phone][sip] REGISTER rejected: {status} "
                             f"{msg.get('reason', '')} {hdrs}")
            elif status in (408, 480, 500, 503, 504):
                # Transient server failure (e.g. 480 "Diameter Cx interface
                # failed" when PyHSS/icscf restarts at the I-CSCF) — retry
                # with backoff, then surface the exact failure reason.
                reason = msg.get("reason", "")
                if self._reg_retries < 3:
                    self._reg_retries += 1
                    delay = 2.0 * (2 ** (self._reg_retries - 1))
                    logger.warning(f"[phone][sip] REGISTER got {status} {reason}, "
                                   f"retry {self._reg_retries}/3 in {delay:.0f}s")
                    self.on_event("sip", {
                        "phase": "register", "status": "retrying",
                        "code": status, "reason": reason,
                        "attempt": self._reg_retries, "total": 3,
                        "detail": f"{status} {reason}".strip(),
                    })
                    self._schedule_register_retry(delay)
                else:
                    self.state = "failed"
                    self._reg_fail_reason = f"{status} {reason}".strip()
                    self.on_event("sip", {
                        "phase": "register", "status": "rejected",
                        "code": status, "reason": reason,
                        "detail": self._reg_fail_reason,
                    })
                    logger.error(f"[phone][sip] REGISTER failed after retries: "
                                 f"{self._reg_fail_reason}")
            elif status >= 400:
                reason = msg.get("reason", "")
                self.state = "failed"
                self._reg_fail_reason = f"{status} {reason}".strip()
                self.on_event("sip", {
                    "phase": "register", "status": "rejected",
                    "code": status, "reason": reason,
                    "detail": self._reg_fail_reason,
                })
                logger.error(f"[phone][sip] REGISTER rejected: {self._reg_fail_reason}")
        elif is_invite:
            if self._call_id_call is None or \
                    hdrs.get("call-id") != self._call_id_call:
                return  # foreign/stale dialog
            try:
                resp_cseq = int(cseq.split()[0])
            except (ValueError, IndexError):
                resp_cseq = 0
            if resp_cseq and resp_cseq < self._cseq_call:
                return  # stale response for an earlier INVITE attempt
            self._invite_watch_cancel()  # any response means the core heard us
            if status in (401, 407):
                ch_hdr = hdrs.get("www-authenticate") or \
                    hdrs.get("proxy-authenticate", "")
                challenge = _parse_digest_header(ch_hdr)
                logger.info("[phone][sip] INVITE {} challenge: alg={} "
                            "nonce_len={} autn_param={}",
                            status,
                            challenge.get("algorithm", "AKAv1-MD5"),
                            len(challenge.get("nonce", "")),
                            bool(challenge.get("autn")))
                self.on_event("sip", {"phase": "invite", "status": "challenged"})
                self._send_invite_auth(challenge)
            elif status in (180, 183):
                self._capture_dialog(msg)
                logger.info("[phone][sip] INVITE {}: {}",
                            status, msg.get("reason", ""))
                self.call_state = "ringing"
                self.on_event("call", {"state": "ringing", "peer": self.call_peer})
            elif status == 200:
                self._capture_dialog(msg)
                # Remote target = the Contact of the 200
                m = re.search(r"<([^>]+)>", hdrs.get("contact", ""))
                if m:
                    self._call_target = m.group(1)
                self._send_ack(resp_cseq or self._cseq_call)
                logger.info("[phone][sip] INVITE 200 OK — call connected")
                self.call_state = "connected"
                self.on_event("call", {"state": "connected", "peer": self.call_peer})
                # Media: parse the SDP answer and start the RTP stream
                media = self._parse_sdp_media(msg.get("body", ""))
                if media:
                    self._start_rtp(*media)
                else:
                    logger.warning("[phone][sip] 200 OK without usable SDP "
                                   "answer — no RTP media")
            elif status >= 400:
                # No retry heuristics: with a tel: URI + phone-context the
                # core resolves the callee authoritatively; a 404/604 means
                # the dialed number really does not exist.
                # ACK the non-2xx final response (same branch as INVITE)
                ack = (
                    f"ACK {self.call_peer} SIP/2.0\r\n"
                    + self._common_headers(self._call_id_call, self._cseq_call,
                                           "ACK", contact=False,
                                           branch=self._invite_branch,
                                           to_uri=self.call_peer,
                                           to_tag=self._call_to_tag,
                                           from_uri=self._call_impu,
                                           ppi=self._call_impu)
                    + "Content-Length: 0\r\n\r\n"
                )
                try:
                    self._send(ack)
                except Exception:
                    pass
                if status == 403 and self._invite_403_retries < 3 and \
                        "s-cscf" in msg.get("reason", "").lower():
                    # Race after SA-recovery re-REGISTER: the INVITE outran
                    # the S-CSCF (re)assignment ("You must register first
                    # with a S-CSCF"). The usrloc propagation can take a
                    # few seconds — back off 2s/4s/8s and retry as a fresh
                    # transaction.
                    self._invite_403_retries += 1
                    delay = 2.0 * (2 ** (self._invite_403_retries - 1))
                    logger.warning("[phone][sip] INVITE 403 (S-CSCF race) — "
                                   "retry {}/3 in {:.0f}s",
                                   self._invite_403_retries, delay)
                    self._cseq_call += 1
                    self._invite_branch = self._next_branch()
                    self._invite_cseq = self._cseq_call
                    threading.Timer(delay, self._send_invite).start()
                    return
                logger.info("[phone][sip] INVITE final response: {} {}",
                            status, msg.get("reason", ""))
                self.call_end_reason = (
                    f"Call failed — {status} {msg.get('reason', '')}".strip())
                self.on_event("call", {"state": "failed", "peer": self.call_peer,
                                       "code": status})
                self._set_call_state("ended")

    def _schedule_register_retry(self, delay: float):
        if self._reg_retry_timer:
            self._reg_retry_timer.cancel()
        gen = self._reg_gen

        def _retry():
            if self._running and self.state == "registering" and gen == self._reg_gen:
                self.register(_is_retry=True)

        self._reg_retry_timer = threading.Timer(delay, _retry)
        self._reg_retry_timer.daemon = True
        self._reg_retry_timer.start()

    def stop(self):
        self._running = False
        self._stop_rtp()
        self._invite_watch_cancel()
        if self._reg_timer:
            self._reg_timer.cancel()
        if self._sub_timer:
            self._sub_timer.cancel()
        if self._reg_retry_timer:
            self._reg_retry_timer.cancel()
        self._reg_watchdog_cancel()
