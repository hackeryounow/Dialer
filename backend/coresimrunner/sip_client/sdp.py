"""Minimal SDP parser and builder for SIP audio sessions (RFC 4566 / 8866).

Supports both classic RTP profiles (``RTP/AVP`` with PCMU/PCMA/Opus) and
WebRTC profiles (``UDP/TLS/RTP/SAVPF`` with ICE ufrag/pwd, DTLS fingerprint,
rtcp-mux and Opus/PCMU/PCMA).
"""

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple


@dataclass
class SdpMedia:
    media: str = "audio"
    port: int = 0
    proto: str = "RTP/AVP"
    formats: List[str] = field(default_factory=list)
    connection: str = ""
    direction: str = "sendrecv"
    mid: str = ""
    ice_ufrag: str = ""
    ice_pwd: str = ""
    ice_options: str = ""
    candidates: List[str] = field(default_factory=list)
    fingerprint: str = ""          # e.g. "sha-256 AA:BB:..."
    setup: str = ""                # actpass | active | passive
    rtcp_mux: bool = False
    rtcp_rsize: bool = False
    rtpmaps: Dict[str, Tuple[str, int, int]] = field(default_factory=dict)
    fmtps: Dict[str, str] = field(default_factory=dict)
    rtcp_fbs: Dict[str, List[str]] = field(default_factory=dict)
    ssrcs: List[str] = field(default_factory=list)
    crypto: List[str] = field(default_factory=list)

    @property
    def is_webrtc(self) -> bool:
        return "TLS" in self.proto.upper() or bool(self.fingerprint)

    @property
    def has_ice(self) -> bool:
        return bool(self.ice_ufrag and self.ice_pwd)

    @property
    def is_held(self) -> bool:
        return self.direction in ("sendonly", "inactive") or self.connection == "0.0.0.0"

    def codec_name(self, pt: str) -> str:
        if pt in self.rtpmaps:
            return self.rtpmaps[pt][0].upper()
        return {"0": "PCMU", "8": "PCMA", "18": "G729"}.get(pt, f"PT{pt}")


@dataclass
class SdpSession:
    version: int = 0
    origin: str = "- 0 0 IN IP4 0.0.0.0"
    name: str = "UEPhone"
    connection: str = ""
    timing: str = "0 0"
    direction: str = ""
    medias: List[SdpMedia] = field(default_factory=list)

    @property
    def audio(self) -> Optional[SdpMedia]:
        for m in self.medias:
            if m.media == "audio":
                return m
        return None


def parse_sdp(text: str) -> SdpSession:
    """Parse an SDP body into a :class:`SdpSession`."""
    sess = SdpSession()
    cur: Optional[SdpMedia] = None
    for raw in (text or "").replace("\r\n", "\n").split("\n"):
        line = raw.strip()
        if len(line) < 2 or line[1] != "=":
            continue
        key, val = line[0], line[2:].strip()
        if key == "v" and cur is None:
            try:
                sess.version = int(val)
            except ValueError:
                pass
        elif key == "o" and cur is None:
            sess.origin = val
        elif key == "s" and cur is None:
            sess.name = val
        elif key == "t" and cur is None:
            sess.timing = val
        elif key == "m":
            parts = val.split()
            if len(parts) >= 4:
                try:
                    port = int(parts[1].split("/")[0])
                except ValueError:
                    port = 0
                cur = SdpMedia(media=parts[0], port=port, proto=parts[2],
                               formats=parts[3:])
                sess.medias.append(cur)
        elif key == "c":
            parts = val.split()
            addr = parts[2].split("/")[0] if len(parts) >= 3 else ""
            if cur is None:
                sess.connection = addr
            else:
                cur.connection = addr
        elif key == "a":
            attr, _, a_val = val.partition(":")
            if cur is None:
                if attr in ("sendrecv", "sendonly", "recvonly", "inactive"):
                    sess.direction = attr
                continue
            if attr in ("sendrecv", "sendonly", "recvonly", "inactive"):
                cur.direction = attr
            elif attr == "mid":
                cur.mid = a_val
            elif attr == "ice-ufrag":
                cur.ice_ufrag = a_val
            elif attr == "ice-pwd":
                cur.ice_pwd = a_val
            elif attr == "ice-options":
                cur.ice_options = a_val
            elif attr == "candidate":
                cur.candidates.append(a_val)
            elif attr == "fingerprint":
                cur.fingerprint = a_val
            elif attr == "setup":
                cur.setup = a_val
            elif attr == "rtcp-mux":
                cur.rtcp_mux = True
            elif attr == "rtcp-rsize":
                cur.rtcp_rsize = True
            elif attr == "crypto":
                cur.crypto.append(a_val)
            elif attr == "ssrc":
                cur.ssrcs.append(a_val)
            elif attr == "rtpmap":
                pt, _, enc = a_val.partition(" ")
                eparts = enc.split("/")
                if len(eparts) >= 2:
                    try:
                        rate = int(eparts[1])
                    except ValueError:
                        rate = 8000
                    try:
                        ch = int(eparts[2]) if len(eparts) >= 3 else 1
                    except ValueError:
                        ch = 1
                    cur.rtpmaps[pt.strip()] = (eparts[0].upper(), rate, ch)
            elif attr == "fmtp":
                pt, _, params = a_val.partition(" ")
                cur.fmtps[pt.strip()] = params
            elif attr == "rtcp-fb":
                pt, _, fb = a_val.partition(" ")
                cur.rtcp_fbs.setdefault(pt.strip(), []).append(fb)
    return sess


def pick_audio_codec(media: SdpMedia,
                     preferred: Tuple[str, ...] = ("OPUS", "PCMU", "PCMA")
                     ) -> Optional[Tuple[str, int, int, int]]:
    """Choose the best mutually supported audio codec.

    Returns ``(encoding_name, payload_type, clock_rate, channels)`` or None.
    """
    for want in preferred:
        for pt in media.formats:
            enc, rate, ch = media.rtpmaps.get(pt, ("PCMU" if pt == "0" else
                                                   "PCMA" if pt == "8" else "", 0, 1))
            if enc == want:
                # Opus RTP clock rate is always 48000 (RFC 7587)
                if enc == "OPUS":
                    rate, ch = 48000, 1
                elif rate == 0:
                    rate = 8000
                return enc, int(pt), rate, ch
    return None


def build_plain_sdp(local_ip: str, rtp_port: int, rtcp_port: int,
                    codecs: List[Tuple[str, int, int, int]],
                    direction: str = "sendrecv",
                    dtmf_pt: Optional[int] = 101) -> str:
    """Build a classic ``RTP/AVP`` audio SDP offer/answer."""
    fmt_pts = [str(c[1]) for c in codecs]
    if dtmf_pt is not None:
        fmt_pts.append(str(dtmf_pt))
    lines = [
        "v=0",
        f"o=- {int(rtp_port)} 1 IN IP4 {local_ip}",
        "s=UEPhone",
        f"c=IN IP4 {local_ip}",
        "t=0 0",
        f"m=audio {rtp_port} RTP/AVP {' '.join(fmt_pts)}",
    ]
    for enc, pt, rate, ch in codecs:
        if enc == "OPUS":
            lines.append(f"a=rtpmap:{pt} OPUS/48000/2")
            lines.append(f"a=fmtp:{pt} minptime=10;useinbandfec=1")
        else:
            suffix = f"/{ch}" if ch > 1 else ""
            lines.append(f"a=rtpmap:{pt} {enc}/{rate}{suffix}")
    if dtmf_pt is not None:
        lines.append(f"a=rtpmap:{dtmf_pt} telephone-event/8000")
        lines.append(f"a=fmtp:{dtmf_pt} 0-16")
    lines.append(f"a=rtcp:{rtcp_port}")
    lines.append(f"a={direction}")
    return "\r\n".join(lines) + "\r\n"


def parse_candidate(cand: str) -> Optional[Dict[str, object]]:
    """Parse an ICE candidate attribute value (without the ``candidate:`` prefix)."""
    parts = cand.split()
    if len(parts) < 8 or parts[0].startswith("candidate:"):
        if parts and parts[0].startswith("candidate:"):
            parts[0] = parts[0][len("candidate:"):]
        else:
            return None
    try:
        return {
            "foundation": parts[0],
            "component": int(parts[1]),
            "transport": parts[2].upper(),
            "priority": int(parts[3]),
            "address": parts[4],
            "port": int(parts[5]),
            "type": parts[7],
            "raw": cand,
        }
    except (ValueError, IndexError):
        return None


def filter_udp_candidates(sdp_text: str) -> str:
    """Strip TCP host candidates from a webrtcbin SDP.

    GStreamer 1.16's libnice emits TCP active/passive candidates on every
    interface (dozens of lines on hosts with Docker bridges). Asterisk only
    needs UDP candidates, and dropping TCP keeps the SIP INVITE compact.
    """
    out = []
    for line in sdp_text.replace("\r\n", "\n").split("\n"):
        if line.startswith("a=candidate:") and " tcptype " in f" {line} ":
            continue
        if line.strip():
            out.append(line)
    return "\r\n".join(out) + "\r\n"
