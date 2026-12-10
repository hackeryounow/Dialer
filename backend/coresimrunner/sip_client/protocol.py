"""SIP protocol helpers: message framing/parsing, URI utilities, Digest auth."""

import hashlib
import os
import re
import secrets
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

_COMPACT_HEADERS = {
    "f": "from",
    "t": "to",
    "i": "call-id",
    "m": "contact",
    "v": "via",
    "l": "content-length",
    "c": "content-type",
    "s": "subject",
    "k": "supported",
}


@dataclass
class SipMessage:
    is_request: bool
    method: str = ""
    uri: str = ""
    status_code: int = 0
    reason: str = ""
    headers: Dict[str, List[str]] = field(default_factory=dict)
    body: str = ""

    def get(self, name: str, default: str = "") -> str:
        vals = self.headers.get(name.lower())
        return vals[0] if vals else default

    def get_all(self, name: str) -> List[str]:
        return self.headers.get(name.lower(), [])

    @property
    def call_id(self) -> str:
        return self.get("call-id")

    @property
    def cseq(self) -> Tuple[int, str]:
        parts = self.get("cseq").split()
        if len(parts) >= 2 and parts[0].isdigit():
            return int(parts[0]), parts[1].upper()
        return 0, ""

    @property
    def branch(self) -> str:
        via = self.get("via")
        m = re.search(r";branch=([^;\s]+)", via, re.I)
        return m.group(1) if m else ""

    def header_param(self, header: str, param: str) -> str:
        val = self.get(header)
        m = re.search(rf"(?:^|;)\s*{re.escape(param)}=([^;]+)", val, re.I)
        if not m:
            return ""
        return m.group(1).strip().strip('"')


def parse_sip(data) -> Optional[SipMessage]:
    """Parse a SIP request or response (bytes or str)."""
    if isinstance(data, bytes):
        text = data.decode("utf-8", errors="replace")
    else:
        text = data
    text = text.replace("\r\n", "\n")
    head, sep, body = text.partition("\n\n")
    if not sep:
        return None
    lines = head.split("\n")
    start = lines[0].strip()
    if not start:
        return None
    msg = SipMessage(is_request=not start.startswith("SIP/2.0"))
    if msg.is_request:
        parts = start.split()
        if len(parts) < 3:
            return None
        msg.method = parts[0].upper()
        msg.uri = parts[1]
    else:
        parts = start.split(None, 2)
        if len(parts) < 2 or not parts[1].isdigit():
            return None
        msg.status_code = int(parts[1])
        msg.reason = parts[2] if len(parts) > 2 else ""

    last_key: Optional[str] = None
    for raw in lines[1:]:
        if not raw.strip():
            continue
        if raw[0] in " \t" and last_key:
            msg.headers[last_key][-1] += " " + raw.strip()
            continue
        if ":" not in raw:
            continue
        k, _, v = raw.partition(":")
        key = k.strip().lower()
        key = _COMPACT_HEADERS.get(key, key)
        msg.headers.setdefault(key, []).append(v.strip())
        last_key = key

    try:
        clen = int(msg.get("content-length", "-1"))
        if clen >= 0:
            msg.body = body[:clen]
        else:
            msg.body = body
    except ValueError:
        msg.body = body
    return msg


def extract_uri_user(uri_or_header: str) -> str:
    """Extract the user part from ``sip:user@host`` or ``"Name" <sip:user@host>``."""
    m = re.search(r"sips?:([^@;>\s]+)@", uri_or_header or "", re.I)
    if m:
        return m.group(1)
    return ""


def extract_uri_hostport(uri_or_header: str) -> Tuple[str, int]:
    m = re.search(r"sips?:(?:[^@;>\s]+@)?([^;>\s:]+)(?::(\d+))?", uri_or_header or "", re.I)
    if m:
        return m.group(1), int(m.group(2) or 5060)
    return "", 5060


def extract_uri(header_or_uri: str) -> str:
    """Extract a bare SIP URI from ``"Name" <sip:...;transport=ws>`` or a From/To header."""
    s = (header_or_uri or "").strip()
    if not s:
        return ""
    m = re.search(r"<([^>]+)>", s)
    if m:
        return m.group(1).strip()
    s = re.sub(r";tag=[^;\s]+", "", s, flags=re.I)
    return s.strip()


def extract_display_name(header: str) -> str:
    m = re.match(r'^\s*"?([^"<]+?)"?\s*<', header or "")
    return m.group(1).strip() if m else ""


def new_branch() -> str:
    return "z9hG4bK" + secrets.token_hex(8)


def new_tag() -> str:
    return secrets.token_hex(6)


def new_call_id(domain: str = "") -> str:
    suffix = domain or "uephone.local"
    return f"{secrets.token_hex(12)}@{suffix}"


def parse_server_url(raw: str) -> Tuple[str, str, int, str, str]:
    """Normalize a user-entered SIP server URL.

    Accepts ``ws://host:8089/ws``, ``wss://...``, ``udp://host:5060``,
    ``tcp://host:5060``, ``sip:host:5060`` or bare ``host[:port]``.
    Returns ``(scheme, host, port, path, domain)``.
    """
    raw = (raw or "").strip()
    if not raw:
        raise ValueError("SIP server URL is empty")
    if "://" not in raw:
        if raw.lower().startswith("sip:"):
            raw = "udp://" + raw[4:]
        else:
            raw = "udp://" + raw
    parsed = urlparse(raw)
    scheme = (parsed.scheme or "udp").lower()
    if scheme == "sip":
        scheme = "udp"
    if scheme not in ("udp", "tcp", "ws", "wss"):
        raise ValueError(f"unsupported SIP transport scheme: {scheme}")
    host = parsed.hostname or "127.0.0.1"
    default_port = 5060 if scheme in ("udp", "tcp") else (443 if scheme == "wss" else 80)
    port = parsed.port or default_port
    path = parsed.path or ("/ws" if scheme in ("ws", "wss") else "")
    domain = host
    return scheme, host, port, path, domain


def build_digest_header(method: str, uri: str, username: str, password: str,
                        challenge_header: str, nc_count: int = 1) -> str:
    """Build a Digest Authorization / Proxy-Authorization header value."""
    raw = challenge_header.strip()
    if raw.lower().startswith("digest"):
        raw = raw[6:].strip()
    params: Dict[str, str] = {}
    for m in re.finditer(r'(\w+)\s*=\s*(?:"([^"]*)"|([^,\s]+))', raw):
        params[m.group(1).lower()] = m.group(2) if m.group(2) is not None else m.group(3)

    realm = params.get("realm", "")
    nonce = params.get("nonce", "")
    opaque = params.get("opaque", "")
    algorithm = params.get("algorithm", "MD5")
    qop_raw = params.get("qop", "")
    qops = [q.strip().lower() for q in qop_raw.split(",") if q.strip()]
    qop = "auth" if "auth" in qops else (qops[0] if qops else "")

    def md5_hex(s: str) -> str:
        return hashlib.md5(s.encode()).hexdigest()

    ha1 = md5_hex(f"{username}:{realm}:{password}")
    cnonce = secrets.token_hex(8)
    nc = f"{nc_count:08x}"
    if algorithm.upper() == "MD5-SESS":
        ha1 = md5_hex(f"{ha1}:{nonce}:{cnonce}")
    ha2 = md5_hex(f"{method}:{uri}")
    if qop:
        response = md5_hex(f"{ha1}:{nonce}:{nc}:{cnonce}:{qop}:{ha2}")
    else:
        response = md5_hex(f"{ha1}:{nonce}:{ha2}")

    parts = [
        f'username="{username}"',
        f'realm="{realm}"',
        f'nonce="{nonce}"',
        f'uri="{uri}"',
        f'response="{response}"',
        f"algorithm={algorithm}",
    ]
    if opaque:
        parts.append(f'opaque="{opaque}"')
    if qop:
        parts.extend([f"qop={qop}", f"nc={nc}", f'cnonce="{cnonce}"'])
    return "Digest " + ", ".join(parts)
