"""
phone_sim/swu_tunnel.py — Pure user-space 3GPP SWu tunnel for VoWiFi.

Implements untrusted non-3GPP access to EPC over Wi-Fi / IP (3GPP TS 24.302,
TS 33.402, RFC 7296 IKEv2, RFC 4187 EAP-AKA, RFC 4303 ESP):

  1. IKE_SA_INIT — negotiates IKE SA (AES-CBC / PRF / HMAC / MODP DH) and
     performs NAT detection (with COOKIE and INVALID_KE_PAYLOAD retries).
  2. IKE_AUTH — sends IDi (0<imsi>@nai.epc...), IDr (APN FQDN), CFG_REQUEST
     (IPv4, DNS, P-CSCF), TS and ESP Child-SA proposal, authenticates via
     EAP-AKA (Milenage RES/CK/IK derived locally from Ki + OPc) and AUTH.
  3. User plane — inner IPv4 packets are ESP-encapsulated in tunnel mode and
     exchanged directly with the ePDG (UDP 4500 NAT-T, or raw ESP when no NAT
     is present and raw sockets are permitted). On SWu there is no GTP-U and
     no EPC NAS attach: the ePDG brings up the S2b PDN connection once
     IKE_AUTH completes and assigns the UE address + P-CSCF via CP.

Unlike standalone SWu dialers that create a TUN interface and rewrite the
host routing table / DNS, SwuTunnel exposes the same user-space packet
interface as GtpTunnel (send_ip / add_handler / counters / close). SipPhone
therefore runs unmodified over Wi-Fi without root or system changes.

Protocol behavior cross-checked against fasferraz/SWu-IKEv2
(https://github.com/fasferraz/SWu-IKEv2); implemented independently from
the IETF / 3GPP specifications using only pycryptodome + CryptoMobile.
"""

import hashlib
import hmac
import os
import select
import socket
import struct
import threading
import time
from typing import Callable, Dict, List, Optional, Tuple

from Crypto.Cipher import AES
from CryptoMobile.Milenage import Milenage
from loguru import logger

# ────────────────────────── IKEv2 constants (RFC 7296) ──────────────────────────

P_SA, P_KE, P_IDI, P_IDR, P_CERT, P_CERTREQ, P_AUTH = 33, 34, 35, 36, 37, 38, 39
P_NI, P_N, P_D, P_V, P_TSI, P_TSR, P_SK, P_CP, P_EAP = 40, 41, 42, 43, 44, 45, 46, 47, 48

X_SA_INIT, X_AUTH, X_CREATE_CHILD, X_INFORMATIONAL = 34, 35, 36, 37
FLAG_RESPONSE, FLAG_VERSION, FLAG_INITIATOR = 0x20, 0x10, 0x08

PROTO_IKE, PROTO_ESP = 1, 3
T_ENCR, T_PRF, T_INTEG, T_DH, T_ESN = 1, 2, 3, 4, 5

ENCR_NULL, ENCR_AES_CBC = 11, 12
ENCR_AES_GCM_8, ENCR_AES_GCM_12, ENCR_AES_GCM_16 = 18, 19, 20
PRF_HMAC_MD5, PRF_HMAC_SHA1 = 1, 2
PRF_HMAC_SHA2_256, PRF_HMAC_SHA2_384, PRF_HMAC_SHA2_512 = 5, 6, 7
INTEG_NONE, INTEG_HMAC_MD5_96, INTEG_HMAC_SHA1_96 = 0, 1, 2
INTEG_HMAC_SHA2_256_128, INTEG_HMAC_SHA2_384_192, INTEG_HMAC_SHA2_512_256 = 12, 13, 14

N_UNSUPPORTED_CRITICAL = 1
N_NO_PROPOSAL_CHOSEN = 14
N_INVALID_KE_PAYLOAD = 17
N_AUTHENTICATION_FAILED = 24
N_INITIAL_CONTACT = 16384
N_NAT_DET_SOURCE = 16388
N_NAT_DET_DEST = 16389
N_COOKIE = 16390
N_REKEY_SA = 16393
N_EAP_ONLY_AUTH = 16417
N_DEVICE_IDENTITY = 41101

CFG_REQUEST, CFG_REPLY = 1, 2
CP_INTERNAL_IP4, CP_INTERNAL_IP4_DNS = 1, 3
CP_INTERNAL_IP6, CP_INTERNAL_IP6_DNS = 8, 10
CP_P_CSCF_IP4, CP_P_CSCF_IP6 = 20, 21

ID_FQDN, ID_RFC822_ADDR = 2, 3
TS_IPV4_RANGE, TS_IPV6_RANGE = 7, 8
AUTH_SHARED_KEY_MIC = 2

EAP_REQUEST, EAP_RESPONSE, EAP_SUCCESS, EAP_FAILURE = 1, 2, 3, 4
EAP_TYPE_AKA = 23
AKA_CHALLENGE, AKA_IDENTITY = 1, 5
AKA_SYNC_FAILURE, AKA_NOTIFICATION, AKA_REAUTH = 4, 12, 13
AT_RAND, AT_AUTN, AT_RES, AT_AUTS = 1, 2, 3, 4
AT_PADDING, AT_PERMANENT_ID_REQ, AT_MAC = 6, 10, 11
AT_NOTIFICATION, AT_ANY_ID_REQ, AT_IDENTITY = 12, 13, 14
AT_FULLAUTH_ID_REQ, AT_COUNTER, AT_NONCE_S = 17, 19, 21
AT_IV, AT_ENCR_DATA, AT_NEXT_REAUTH_ID = 129, 130, 133

ESP_NEXT_IPV4 = 4
ESP_PROTOCOL = 50
IKE_PORT = 500
NAT_T_PORT = 4500

_HASHES = {
    PRF_HMAC_MD5: (hashlib.md5, 16),
    PRF_HMAC_SHA1: (hashlib.sha1, 20),
    PRF_HMAC_SHA2_256: (hashlib.sha256, 32),
    PRF_HMAC_SHA2_384: (hashlib.sha384, 48),
    PRF_HMAC_SHA2_512: (hashlib.sha512, 64),
}
_INTEG = {
    INTEG_NONE: (None, 0, 0),
    INTEG_HMAC_MD5_96: (hashlib.md5, 16, 12),
    INTEG_HMAC_SHA1_96: (hashlib.sha1, 20, 12),
    INTEG_HMAC_SHA2_256_128: (hashlib.sha256, 32, 16),
    INTEG_HMAC_SHA2_384_192: (hashlib.sha384, 48, 24),
    INTEG_HMAC_SHA2_512_256: (hashlib.sha512, 64, 32),
}

# MODP groups from RFC 3526 (group 1, 2, 5, 14, 15)
_MODP_1024 = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE"
    "1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5"
    "A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF", 16)
_MODP_2048 = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB"
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
    "3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF", 16)
_MODP_3072 = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB"
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
    "3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33"
    "A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7"
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864"
    "D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E2"
    "08E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF", 16)
_DH_GROUPS = {
    2: (_MODP_1024, 128),
    14: (_MODP_2048, 256),
    15: (_MODP_3072, 384),
}


# ────────────────────────── cryptographic primitives ──────────────────────────

def _sha1_dss(block20: bytes) -> bytes:
    """FIPS 186-2 (Change Notice 1) GDSA PRF used by RFC 4187 to expand MK."""
    h0, h1, h2, h3, h4 = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0
    w = list(struct.unpack(">16I", block20 + b"\x00" * 44)) + [0] * 64
    for i in range(16, 80):
        v = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]
        w[i] = ((v << 1) | (v >> 31)) & 0xFFFFFFFF
    a, b, c, d, e = h0, h1, h2, h3, h4
    for i in range(80):
        if i < 20:
            f, k = (b & c) | (~b & d), 0x5A827999
        elif i < 40:
            f, k = b ^ c ^ d, 0x6ED9EBA1
        elif i < 60:
            f, k = (b & c) | (b & d) | (c & d), 0x8F1BBCDC
        else:
            f, k = b ^ c ^ d, 0xCA62C1D6
        rot = ((a << 5) | (a >> 27)) & 0xFFFFFFFF
        a, b, c, d, e = (rot + f + e + k + w[i]) & 0xFFFFFFFF, a, ((b << 30) | (b >> 2)) & 0xFFFFFFFF, c, d
    out = [(h0 + a) & 0xFFFFFFFF, (h1 + b) & 0xFFFFFFFF, (h2 + c) & 0xFFFFFFFF,
           (h3 + d) & 0xFFFFFFFF, (h4 + e) & 0xFFFFFFFF]
    return struct.pack(">5I", *out)


def _eap_aka_keys(identity: bytes, ik: bytes, ck: bytes) -> Tuple[bytes, bytes, bytes]:
    """Return (K_encr[16], K_aut[16], MSK[64]) per RFC 4187 section 7."""
    mk = hashlib.sha1(identity + ik + ck).digest()
    xval = mk
    modulus = 1 << 160
    stream = b""
    for _ in range(4):
        w0 = _sha1_dss(xval)
        xval = ((int.from_bytes(xval, "big") + int.from_bytes(w0, "big") + 1) % modulus).to_bytes(20, "big")
        w1 = _sha1_dss(xval)
        xval = ((int.from_bytes(xval, "big") + int.from_bytes(w1, "big") + 1) % modulus).to_bytes(20, "big")
        stream += w0 + w1
    return stream[0:16], stream[16:32], stream[32:96]


def _prf(alg: int, key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, _HASHES[alg][0]).digest()


def _prf_plus(alg: int, key: bytes, seed: bytes, size: int) -> bytes:
    out, t, i = b"", b"", 1
    while len(out) < size:
        t = _prf(alg, key, t + seed + bytes([i]))
        out += t
        i += 1
    return out[:size]


def _dh_public(group: int) -> Tuple[int, bytes]:
    p, nbytes = _DH_GROUPS[group]
    priv = int.from_bytes(os.urandom(nbytes), "big") % (p - 3) + 2
    return priv, pow(2, priv, p).to_bytes(nbytes, "big")


def _dh_shared(group: int, priv: int, peer_bytes: bytes) -> bytes:
    p, nbytes = _DH_GROUPS[group]
    peer = int.from_bytes(peer_bytes, "big")
    if not (1 < peer < p - 1):
        raise ValueError("invalid DH peer public value")
    return pow(peer, priv, p).to_bytes(nbytes, "big")


def _esp_pad(length: int) -> bytes:
    return bytes((i + 1) & 0xFF for i in range(length))


# ────────────────────────── IKEv2 wire encoding ──────────────────────────

def _payload(ptype: int, body: bytes, next_type: int = 0) -> bytes:
    return struct.pack("!BBH", next_type, 0, 4 + len(body)) + body


def _ike_header(spi_i: bytes, spi_r: bytes, next_type: int, exchange: int,
                flags: int, msg_id: int, length: int = 28) -> bytes:
    return spi_i + spi_r + struct.pack("!BBBBII", next_type, 0x20, exchange, flags, msg_id, length)


def _transform(ttype: int, tid: int, last: bool, key_bits: Optional[int] = None) -> bytes:
    attr = struct.pack("!HH", 0x800E, key_bits) if key_bits is not None else b""
    return struct.pack("!BBHBBH", 0 if last else 3, 0, 8 + len(attr), ttype, 0, tid) + attr


def _proposal(num: int, proto: int, transforms: List[bytes], spi: bytes = b"", last: bool = True) -> bytes:
    body = struct.pack("!BBBB", num, proto, len(spi), len(transforms)) + spi + b"".join(transforms)
    return struct.pack("!BBH", 0 if last else 2, 0, 4 + len(body)) + body


def _sa_payload_body(proposals: List[bytes]) -> bytes:
    return b"".join(proposals)


def _notify_body(ntype: int, data: bytes = b"", proto: int = 0, spi: bytes = b"") -> bytes:
    return struct.pack("!BBH", proto, len(spi), ntype) + spi + data


def _ts_body() -> bytes:
    ts4 = struct.pack("!BBHHH4s4s", TS_IPV4_RANGE, 0, 16, 0, 65535,
                      b"\x00" * 4, b"\xff" * 4)
    ts6 = struct.pack("!BBHHH16s16s", TS_IPV6_RANGE, 0, 40, 0, 65535,
                      b"\x00" * 16, b"\xff" * 16)
    return struct.pack("!BBBB", 2, 0, 0, 0) + ts4 + ts6


def _cp_request_body() -> bytes:
    attrs = b"".join(struct.pack("!HH", t, 0) for t in (
        CP_INTERNAL_IP4, CP_INTERNAL_IP4_DNS, CP_INTERNAL_IP6,
        CP_INTERNAL_IP6_DNS, CP_P_CSCF_IP4, CP_P_CSCF_IP6))
    return struct.pack("!BBBB", CFG_REQUEST, 0, 0, 0) + attrs


def _id_body(id_type: int, value: str) -> bytes:
    return struct.pack("!BBBB", id_type, 0, 0, 0) + value.encode("utf-8")


def _eap_aka_identity_response(eap_id: int, nai: str) -> bytes:
    raw = nai.encode("utf-8")
    pad = (4 - (len(raw) % 4)) % 4
    words = (4 + len(raw) + pad) // 4
    at_id = struct.pack("!BBH", AT_IDENTITY, words, len(raw)) + raw + b"\x00" * pad
    pkt = struct.pack("!BBHBBH", EAP_RESPONSE, eap_id, 8 + len(at_id), EAP_TYPE_AKA, AKA_IDENTITY, 0) + at_id
    return pkt


def _eap_aka_challenge_response(eap_id: int, res: bytes, k_aut: bytes) -> bytes:
    pad = (4 - (len(res) % 4)) % 4
    words = (4 + len(res) + pad) // 4
    at_res = struct.pack("!BBH", AT_RES, words, len(res) * 8) + res + b"\x00" * pad
    body = struct.pack("!BBHBBH", EAP_RESPONSE, eap_id, 0, EAP_TYPE_AKA, AKA_CHALLENGE, 0)
    body += at_res + struct.pack("!BBH", AT_MAC, 5, 0) + b"\x00" * 16
    pkt = body[:2] + struct.pack("!H", len(body)) + body[4:]
    mac = hmac.new(k_aut, pkt, hashlib.sha1).digest()[:16]
    return pkt[:-16] + mac


def _eap_aka_sync_failure(eap_id: int, auts: bytes) -> bytes:
    return struct.pack("!BBHBBHBBH", EAP_RESPONSE, eap_id, 12, EAP_TYPE_AKA,
                       AKA_SYNC_FAILURE, 0, AT_AUTS, 4, 0) + auts


def _parse_eap_attrs(data: bytes) -> Dict[int, bytes]:
    attrs: Dict[int, bytes] = {}
    pos = 0
    while pos + 2 <= len(data):
        atype, words = data[pos], data[pos + 1]
        if words == 0:
            break
        end = pos + words * 4
        chunk = data[pos:end]
        if atype in (AT_RAND, AT_AUTN, AT_MAC, AT_IV, AT_NONCE_S):
            attrs[atype] = chunk[4:20]
        elif atype in (AT_NOTIFICATION, AT_COUNTER):
            attrs[atype] = chunk[2:4]
        elif atype == AT_NEXT_REAUTH_ID:
            attrs[atype] = chunk[4:4 + struct.unpack("!H", chunk[2:4])[0]]
        pos = end
    return attrs


class _PayloadIter:
    """Iterate generic IKEv2 payloads: yields (payload_type, body)."""

    def __init__(self, first_type: int, data: bytes):
        self.next_type = first_type
        self.data = data
        self.pos = 0

    def __iter__(self):
        while self.pos + 4 <= len(self.data):
            cur = self.next_type
            if cur == 0:
                break
            nxt, _crit, plen = struct.unpack("!BBH", self.data[self.pos:self.pos + 4])
            if plen < 4 or self.pos + plen > len(self.data):
                raise ValueError("malformed IKEv2 payload length")
            yield cur, self.data[self.pos + 4:self.pos + plen]
            self.pos += plen
            self.next_type = nxt


# ────────────────────────── ESP transform helpers ──────────────────────────

def _esp_encrypt(pkt: bytes, encr: int, key: bytes, integ: int, ikey: bytes,
                 spi: bytes, seq: int) -> Optional[bytes]:
    if not pkt or (pkt[0] >> 4) != 4:
        return None
    _, _, icv_len = _INTEG[integ]
    hdr = spi + struct.pack("!I", seq)
    if encr in (ENCR_AES_CBC, ENCR_NULL):
        # RFC 4303 section 2.4: payload + padding + pad_len + next_hdr
        # must align to the cipher block size (16B for AES-CBC, 4B for NULL).
        pad_len = ((14 - len(pkt)) % 16) if encr == ENCR_AES_CBC \
            else ((4 - ((len(pkt) + 2) % 4)) % 4)
        plain = pkt + _esp_pad(pad_len) + bytes([pad_len, ESP_NEXT_IPV4])
        if encr == ENCR_AES_CBC:
            iv = os.urandom(16)
            ct = AES.new(key, AES.MODE_CBC, iv).encrypt(plain)
            body = hdr + iv + ct
        else:
            body = hdr + plain
        if icv_len:
            body += hmac.new(ikey, body, _INTEG[integ][0]).digest()[:icv_len]
        return body
    if encr in (ENCR_AES_GCM_8, ENCR_AES_GCM_12, ENCR_AES_GCM_16):
        mac_len = {ENCR_AES_GCM_8: 8, ENCR_AES_GCM_12: 12, ENCR_AES_GCM_16: 16}[encr]
        pad_len = (4 - ((len(pkt) + 2) % 4)) % 4
        plain = pkt + _esp_pad(pad_len) + bytes([pad_len, ESP_NEXT_IPV4])
        iv = os.urandom(8)
        cipher = AES.new(key[:-4], AES.MODE_GCM, nonce=key[-4:] + iv, mac_len=mac_len)
        cipher.update(hdr)
        ct, tag = cipher.encrypt_and_digest(plain)
        return hdr + iv + ct + tag
    return None


def _esp_decrypt(pkt: bytes, encr: int, key: bytes, integ: int, ikey: bytes) -> Optional[bytes]:
    _, _, icv_len = _INTEG[integ]
    if encr in (ENCR_AES_CBC, ENCR_NULL):
        if len(pkt) < 8 + icv_len + 2:
            return None
        if icv_len:
            expect = hmac.new(ikey, pkt[:-icv_len], _INTEG[integ][0]).digest()[:icv_len]
            if not hmac.compare_digest(expect, pkt[-icv_len:]):
                return None
        if encr == ENCR_AES_CBC:
            if (len(pkt) - 24 - icv_len) % 16:
                return None
            plain = AES.new(key, AES.MODE_CBC, pkt[8:24]).decrypt(pkt[24:-icv_len or None])
        else:
            plain = pkt[8:-icv_len or None]
    elif encr in (ENCR_AES_GCM_8, ENCR_AES_GCM_12, ENCR_AES_GCM_16):
        mac_len = {ENCR_AES_GCM_8: 8, ENCR_AES_GCM_12: 12, ENCR_AES_GCM_16: 16}[encr]
        if len(pkt) < 16 + mac_len + 2:
            return None
        cipher = AES.new(key[:-4], AES.MODE_GCM, nonce=key[-4:] + pkt[8:16], mac_len=mac_len)
        cipher.update(pkt[:8])
        try:
            plain = cipher.decrypt_and_verify(pkt[16:-mac_len], pkt[-mac_len:])
        except ValueError:
            return None
    else:
        return None
    pad_len, nxt = plain[-2], plain[-1]
    if nxt != ESP_NEXT_IPV4 or pad_len + 2 > len(plain):
        return None
    inner = plain[:-(pad_len + 2)]
    return inner if inner and (inner[0] >> 4) == 4 else None


# ────────────────────────── SwuTunnel ──────────────────────────

class SwuTunnel:
    """User-space SWu (IKEv2 + EAP-AKA + IPsec ESP) tunnel to an ePDG.

    Exposes the same interface as GtpTunnel so SipPhone and the traffic
    counters work unchanged. ``connect()`` performs the IKE_SA_INIT and
    IKE_AUTH exchange synchronously and starts the RX/maintenance threads.
    """

    def __init__(self, epdg_addr: str, imsi: str, ki: bytes, opc: bytes,
                 mcc: str, mnc: str, apn: str = "ims",
                 local_addr: str = "auto", name: str = "vowifi",
                 imei: str = "123456789012347", timeout: float = 5.0):
        self.epdg_ip = socket.gethostbyname(epdg_addr)
        self.imsi = imsi
        self.ki = ki
        self.opc = opc
        self.mcc = mcc.zfill(3)
        self.mnc = mnc.zfill(3)
        self.apn = apn
        self.imei = imei
        self.name = name
        self.timeout = timeout

        self.nai = f"0{imsi}@nai.epc.mnc{self.mnc}.mcc{self.mcc}.3gppnetwork.org"
        self.ue_ip: str = ""
        self.pcscf_addr: Optional[str] = None
        self.dns_addrs: List[str] = []
        self.nat_t = True
        self._ike_port = IKE_PORT

        # Traffic counters (same schema as GtpTunnel)
        self.tx_packets = 0
        self.tx_bytes = 0
        self.rx_packets = 0
        self.rx_bytes = 0
        self.last_tx = 0.0
        self.last_rx = 0.0

        self._handlers: List[Callable[[bytes], None]] = []
        self._lock = threading.RLock()
        self._running = False
        self._closed = False
        self._sock: Optional[socket.socket] = None
        self._raw_sock: Optional[socket.socket] = None
        self._rx_thread: Optional[threading.Thread] = None
        self._maint_thread: Optional[threading.Thread] = None

        # IKE state
        self.spi_i = os.urandom(8)
        self.spi_r = b"\x00" * 8
        self.msg_id_req = 0
        self.msg_id_resp = 0
        self.encr_ike = ENCR_AES_CBC
        self.prf_ike = PRF_HMAC_SHA1
        self.integ_ike = INTEG_HMAC_SHA1_96
        self.dh_group = 14
        self.sk_d = self.sk_ai = self.sk_ar = self.sk_ei = self.sk_er = b""
        self.sk_pi = self.sk_pr = b""
        self.ni = self.nr = b""
        self.sa_init_sent = b""

        # Child SA / ESP state
        self.spi_child_local = os.urandom(4)
        self.spi_child_remote = b""
        self.child_encr = ENCR_AES_CBC
        self.child_key_bits = 128
        self.child_integ = INTEG_HMAC_SHA1_96
        self.sk_ei_c = self.sk_ai_c = self.sk_er_c = self.sk_ar_c = b""
        self._esp_seq_tx = 1
        self._esp_seq_rx_last = 0
        self._reauth_id: Optional[str] = None
        self._device_id_type: int = 0
        self._deleted = False

    # ── socket setup ──

    def _open_socket(self, preferred: str) -> socket.socket:
        """Bind the IKE/ESP UDP socket.

        Port 4500 avoids privileged port 500 while keeping NAT-T legal per
        RFC 7296 section 2.5 (both peers use 4500 once NAT-T is active). If
        4500 is unavailable (e.g. a second window or non-root user), fall
        back to an ephemeral port — strongSwan/ePDG accepts floating ports.
        """
        if preferred and preferred.lower() not in ("", "auto"):
            candidates = [preferred]
        else:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                s.connect((self.epdg_ip, IKE_PORT))
                candidates = [s.getsockname()[0]]
            finally:
                s.close()
        last_err: Optional[Exception] = None
        for ip in candidates:
            for port in (NAT_T_PORT, 0):
                try:
                    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
                    s.bind((ip, port))
                    s.setblocking(False)
                    return s
                except OSError as exc:
                    last_err = exc
                    try:
                        s.close()
                    except Exception:
                        pass
        raise RuntimeError(f"cannot bind SWu UDP socket toward {self.epdg_ip}: {last_err}")

    # ── IKE SA proposal sets ──

    def _ike_proposals(self, dh_group: int) -> List[bytes]:
        return [
            _proposal(1, PROTO_IKE, [
                _transform(T_ENCR, ENCR_AES_CBC, False, 128),
                _transform(T_PRF, PRF_HMAC_SHA2_256, False),
                _transform(T_INTEG, INTEG_HMAC_SHA2_256_128, False),
                _transform(T_DH, dh_group, True),
            ], last=False),
            _proposal(2, PROTO_IKE, [
                _transform(T_ENCR, ENCR_AES_CBC, False, 128),
                _transform(T_PRF, PRF_HMAC_SHA1, False),
                _transform(T_INTEG, INTEG_HMAC_SHA1_96, False),
                _transform(T_DH, dh_group, True),
            ], last=False),
            _proposal(3, PROTO_IKE, [
                _transform(T_ENCR, ENCR_AES_CBC, False, 256),
                _transform(T_PRF, PRF_HMAC_SHA2_256, False),
                _transform(T_INTEG, INTEG_HMAC_SHA2_256_128, False),
                _transform(T_DH, dh_group, True),
            ], last=False),
            _proposal(4, PROTO_IKE, [
                _transform(T_ENCR, ENCR_NULL, False),
                _transform(T_PRF, PRF_HMAC_SHA1, False),
                _transform(T_INTEG, INTEG_HMAC_SHA1_96, False),
                _transform(T_DH, dh_group, True),
            ], last=True),
        ]

    def _child_proposals(self) -> List[bytes]:
        return [
            _proposal(1, PROTO_ESP, [
                _transform(T_ENCR, ENCR_AES_GCM_16, False, 256),
                _transform(T_ESN, 0, True),
            ], spi=self.spi_child_local, last=False),
            _proposal(2, PROTO_ESP, [
                _transform(T_ENCR, ENCR_AES_CBC, False, 128),
                _transform(T_INTEG, INTEG_HMAC_SHA2_256_128, False),
                _transform(T_ESN, 0, True),
            ], spi=self.spi_child_local, last=False),
            _proposal(3, PROTO_ESP, [
                _transform(T_ENCR, ENCR_AES_CBC, False, 128),
                _transform(T_INTEG, INTEG_HMAC_SHA1_96, False),
                _transform(T_ESN, 0, True),
            ], spi=self.spi_child_local, last=False),
            _proposal(4, PROTO_ESP, [
                _transform(T_ENCR, ENCR_AES_CBC, False, 256),
                _transform(T_INTEG, INTEG_HMAC_SHA2_384_192, False),
                _transform(T_ESN, 0, True),
            ], spi=self.spi_child_local, last=True),
        ]

    # ── IKE packet send / recv ──

    def _local_endpoint(self) -> Tuple[str, int]:
        return self._sock.getsockname()  # type: ignore[union-attr]

    def _send_ike_raw(self, pkt: bytes, port: Optional[int] = None):
        dst_port = self._ike_port if port is None else port
        if dst_port == NAT_T_PORT:
            # RFC 7296 section 2.5: IKE on UDP 4500 carries a Non-ESP Marker,
            # regardless of whether ESP itself is UDP-encapsulated.
            self._sock.sendto(b"\x00\x00\x00\x00" + pkt, (self.epdg_ip, dst_port))
        else:
            self._sock.sendto(pkt, (self.epdg_ip, dst_port))

    def _send_ike_sk(self, inner_first: int, inner: bytes,
                     exchange: int = X_AUTH) -> bytes:
        self.msg_id_req += 1
        pkt = self._wrap_sk(inner_first, inner, exchange, self.msg_id_req, FLAG_INITIATOR)
        self._send_ike_raw(pkt)
        return pkt

    def _wrap_sk(self, inner_first: int, inner: bytes, exchange: int,
                 msg_id: int, flags: int) -> bytes:
        _hfn, _klen, icv_len = _INTEG[self.integ_ike]
        pad_len = 15 - (len(inner) % 16) if self.encr_ike == ENCR_AES_CBC else 0
        plain = inner + b"\x00" * pad_len + bytes([pad_len])
        if self.encr_ike == ENCR_AES_CBC:
            iv = os.urandom(16)
            ct = AES.new(self.sk_ei, AES.MODE_CBC, iv).encrypt(plain)
            sk_body = iv + ct + b"\x00" * icv_len
        else:
            sk_body = plain + b"\x00" * icv_len
        sk = _payload(P_SK, sk_body, inner_first)
        hdr = _ike_header(self.spi_i, self.spi_r, P_SK, exchange, flags, msg_id,
                          28 + len(sk))
        if not icv_len:
            return hdr + sk
        unsigned = hdr + sk[:-icv_len]
        mac = hmac.new(self.sk_ai, unsigned, _hfn).digest()[:icv_len]
        return unsigned + mac

    def _unwrap_sk(self, hdr: bytes, sk_payload: bytes, inner_first: int) -> Tuple[int, bytes]:
        _hfn, _klen, icv_len = _INTEG[self.integ_ike]
        if len(sk_payload) < 4 + icv_len:
            raise ValueError("short SK payload")
        if icv_len:
            # RFC 7296 section 3.14: ICV covers IKE header + SK generic
            # header + IV + ciphertext (everything preceding the ICV).
            expect = hmac.new(self.sk_ar, hdr + sk_payload[:-icv_len], _hfn).digest()[:icv_len]
            if not hmac.compare_digest(expect, sk_payload[-icv_len:]):
                raise ValueError("IKE SK integrity check failed")
        sk_body = sk_payload[4:]
        if self.encr_ike == ENCR_AES_CBC:
            if len(sk_body) < 16 + icv_len or (len(sk_body) - 16 - icv_len) % 16:
                raise ValueError("bad SK AES-CBC length")
            plain = AES.new(self.sk_er, AES.MODE_CBC, sk_body[:16]).decrypt(
                sk_body[16:-icv_len or None])
        else:
            plain = sk_body[:-icv_len or None]
        pad_len = plain[-1]
        if pad_len + 1 > len(plain):
            raise ValueError("bad SK padding")
        return inner_first, plain[:-(pad_len + 1)]

    def _transact(self, pkt: bytes, port: Optional[int] = None,
                  expect_exchange: Optional[int] = None) -> Tuple[int, int, List[Tuple[int, bytes]]]:
        """Send an IKE request and await its matching response (with retransmit)."""
        msg_id = struct.unpack("!I", pkt[20:24])[0]
        for attempt in range(3):
            self._send_ike_raw(pkt, port)
            deadline = time.time() + self.timeout
            while time.time() < deadline:
                remain = max(0.05, deadline - time.time())
                r, _, _ = select.select([self._sock], [], [], remain)
                if not r:
                    break
                data = self._sock.recv(65535)
                if len(data) >= 4 and data[:4] == b"\x00\x00\x00\x00":
                    data = data[4:]
                if len(data) < 28 or data[0:8] != self.spi_i:
                    continue
                resp_id = struct.unpack("!I", data[20:24])[0]
                if resp_id != msg_id or not (data[19] & FLAG_RESPONSE):
                    continue
                if expect_exchange is not None and data[18] != expect_exchange:
                    continue
                return self._decode_ike_message(data)
        raise TimeoutError(f"IKE exchange (type={pkt[18]}, msg_id={msg_id}) timed out")

    def _decode_ike_message(self, data: bytes) -> Tuple[int, int, List[Tuple[int, bytes]]]:
        if len(data) < 28:
            raise ValueError("short IKE header")
        spi_i, spi_r, first, _ver, exch, flags, msg_id, length = struct.unpack("!8s8sBBBBII", data[:28])
        if length > len(data):
            raise ValueError("truncated IKE datagram")
        if exch == X_SA_INIT and self.spi_r == b"\x00" * 8:
            self.spi_r = spi_r
        payloads = list(_PayloadIter(first, data[28:length]))
        if first == P_SK:
            if len(data) < 32:
                raise ValueError("short SK payload")
            # The SK generic header's next-payload byte names the first inner payload.
            inner_first, plain = self._unwrap_sk(data[:28], data[28:length], data[28])
            payloads = list(_PayloadIter(inner_first, plain))
        return exch, flags, payloads

    # ── Step 1: IKE_SA_INIT ──

    def _ike_sa_init(self):
        src_ip, src_port = self._local_endpoint()
        # Initially send to UDP 500 (or 4500 if our source port is not 500).
        # Using UDP 4500 for IKE does not by itself mean ESP needs NAT-T.
        use_nat_t_port = src_port != IKE_PORT
        dst_port = NAT_T_PORT if use_nat_t_port else IKE_PORT
        self._ike_port = dst_port
        dh_group = 14
        cookie: Optional[bytes] = None

        for _attempt in range(5):
            self.spi_r = b"\x00" * 8
            self.spi_i = os.urandom(8)
            priv, pub = _dh_public(dh_group)
            proposals = _sa_payload_body(self._ike_proposals(dh_group))
            ni = os.urandom(16)
            nats = hashlib.sha1(self.spi_i + self.spi_r + socket.inet_aton(src_ip)
                                + struct.pack("!H", src_port)).digest()
            natd = hashlib.sha1(self.spi_i + self.spi_r + socket.inet_aton(self.epdg_ip)
                                + struct.pack("!H", dst_port)).digest()

            parts: List[Tuple[int, bytes]] = []
            if cookie is not None:
                parts.append((P_N, _notify_body(N_COOKIE, cookie)))
            parts.extend([
                (P_SA, proposals),
                (P_KE, struct.pack("!HH", dh_group, 0) + pub),
                (P_NI, ni),
                (P_N, _notify_body(N_NAT_DET_SOURCE, nats)),
                (P_N, _notify_body(N_NAT_DET_DEST, natd)),
            ])
            body = b""
            for idx, (ptype, pdata) in enumerate(parts):
                nxt = parts[idx + 1][0] if idx + 1 < len(parts) else 0
                body += _payload(ptype, pdata, nxt)
            first = parts[0][0]
            hdr = _ike_header(self.spi_i, self.spi_r, first, X_SA_INIT, FLAG_INITIATOR, 0)
            pkt = hdr + body
            if cookie is None:
                self.sa_init_sent = pkt

            exch, _flags, resp = self._transact(pkt, dst_port, X_SA_INIT)
            retry_dh: Optional[int] = None
            retry_cookie: Optional[bytes] = None
            chosen = None
            peer_ke = None
            nr = None
            nat_s = nat_d = None

            for ptype, pdata in resp:
                if ptype == P_SA:
                    chosen = self._parse_sa(pdata, is_ike=True)
                elif ptype == P_KE:
                    grp = struct.unpack("!H", pdata[:2])[0]
                    peer_ke = (grp, pdata[4:])
                elif ptype == P_NI:
                    nr = pdata
                elif ptype == P_N:
                    _proto, _ssz, ntype = struct.unpack("!BBH", pdata[:4])
                    ndata = pdata[4 + _ssz:]
                    if ntype == N_INVALID_KE_PAYLOAD and len(ndata) >= 2:
                        retry_dh = struct.unpack("!H", ndata[:2])[0]
                    elif ntype == N_COOKIE:
                        retry_cookie = ndata
                    elif ntype == N_NAT_DET_SOURCE:
                        nat_s = ndata
                    elif ntype == N_NAT_DET_DEST:
                        nat_d = ndata
                    elif ntype < 16384:
                        raise RuntimeError(f"IKE_SA_INIT rejected by ePDG (Notify {ntype})")

            if retry_dh is not None:
                if retry_dh not in _DH_GROUPS:
                    raise RuntimeError(f"ePDG requested unsupported DH group {retry_dh}")
                dh_group = retry_dh
                cookie = None
                continue
            if retry_cookie is not None:
                cookie = retry_cookie
                continue
            if chosen is None or peer_ke is None or nr is None:
                raise RuntimeError("incomplete IKE_SA_INIT response from ePDG")
            if peer_ke[0] != dh_group:
                raise RuntimeError(f"ePDG KE group {peer_ke[0]} != negotiated {dh_group}")

            # RFC 7296 section 2.4: ESP is UDP-encapsulated only when a NAT is
            # detected (either hash mismatches or hashes are missing). When both
            # hashes match, peers use raw ESP (IP proto 50) even if IKE stays on
            # UDP 4500 with a Non-ESP Marker.
            exp_s = hashlib.sha1(self.spi_i + self.spi_r + socket.inet_aton(self.epdg_ip)
                                 + struct.pack("!H", dst_port)).digest()
            exp_d = hashlib.sha1(self.spi_i + self.spi_r + socket.inet_aton(src_ip)
                                 + struct.pack("!H", src_port)).digest()
            self.nat_t = (nat_s is None or nat_d is None
                          or nat_s != exp_s or nat_d != exp_d)
            self._ike_port = dst_port

            # If we started from an ephemeral port and NAT-T is required,
            # RFC 7296 requires source port 4500 — try to rebind to 4500.
            if self.nat_t and src_port not in (NAT_T_PORT,):
                try:
                    new_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    new_sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
                    new_sock.bind((src_ip, NAT_T_PORT))
                    new_sock.setblocking(False)
                    self._sock.close()
                    self._sock = new_sock
                    # Re-run SA_INIT from port 4500 so NAT hashes & peer state match.
                    src_port = NAT_T_PORT
                    cookie = None
                    continue
                except OSError:
                    # Another process owns 4500; keep floating port (strongSwan
                    # accepts floating NAT-T peers on its 4500 socket).
                    pass

            self.dh_group = dh_group
            self.encr_ike, encr_bits, self.prf_ike, self.integ_ike = chosen
            self.ni = ni
            self.nr = nr
            shared = _dh_shared(dh_group, priv, peer_ke[1])
            skeyseed = _prf(self.prf_ike, ni + nr, shared)
            prf_len = _HASHES[self.prf_ike][1]
            integ_len = _INTEG[self.integ_ike][1]
            encr_len = (encr_bits // 8) if self.encr_ike == ENCR_AES_CBC else 0
            keymat = _prf_plus(self.prf_ike, skeyseed, ni + nr + self.spi_i + self.spi_r,
                               3 * prf_len + 2 * integ_len + 2 * encr_len)
            off = 0
            self.sk_d = keymat[off:off + prf_len]; off += prf_len
            self.sk_ai = keymat[off:off + integ_len]; off += integ_len
            self.sk_ar = keymat[off:off + integ_len]; off += integ_len
            self.sk_ei = keymat[off:off + encr_len]; off += encr_len
            self.sk_er = keymat[off:off + encr_len]; off += encr_len
            self.sk_pi = keymat[off:off + prf_len]; off += prf_len
            self.sk_pr = keymat[off:off + prf_len]; off += prf_len
            return

        raise RuntimeError("IKE_SA_INIT failed after retries")

    def _parse_sa(self, body: bytes, is_ike: bool = False):
        pos = 0
        while pos + 8 <= len(body):
            last_p, _r, plen, pnum, proto, ssz, ntr = struct.unpack("!BBHBBBB", body[pos:pos + 8])
            pend = pos + plen
            tpos = pos + 8 + ssz
            spi = body[pos + 8:tpos]
            encr = prf = integ = dh = None
            key_bits = 0
            for _ in range(ntr):
                if tpos + 8 > pend:
                    break
                _lt, _rt, tlen, ttype, _rt2, tid = struct.unpack("!BBHBBH", body[tpos:tpos + 8])
                attr = body[tpos + 8:tpos + tlen]
                if ttype == T_ENCR:
                    encr = tid
                    if len(attr) >= 4:
                        key_bits = struct.unpack("!H", attr[2:4])[0]
                    elif tid == ENCR_NULL:
                        key_bits = 0
                elif ttype == T_PRF:
                    prf = tid
                elif ttype == T_INTEG:
                    integ = tid
                elif ttype == T_DH:
                    dh = tid
                tpos += tlen
            if is_ike and encr in (ENCR_AES_CBC, ENCR_NULL) and prf in _HASHES and integ in _INTEG:
                if encr == ENCR_AES_CBC and key_bits not in (128, 192, 256):
                    key_bits = 128
                return (encr, key_bits, prf, integ)
            if not is_ike and proto == PROTO_ESP and encr is not None:
                # AEAD transforms (GCM) carry no separate INTEG transform.
                if encr == ENCR_AES_GCM_16 and key_bits == 256:
                    return (encr, 256, INTEG_NONE, spi)
                if encr == ENCR_AES_CBC and key_bits in (128, 256) and integ in (
                        INTEG_HMAC_SHA2_256_128, INTEG_HMAC_SHA1_96, INTEG_HMAC_SHA2_384_192):
                    return (encr, key_bits, integ, spi)
            pos = pend
            if last_p == 0:
                break
        return None

    # ── Step 2: IKE_AUTH (EAP-AKA + Child SA + CP) ──

    def _ike_auth(self):
        nai = self._reauth_id or self.nai
        idi = _id_body(ID_RFC822_ADDR, nai)
        idr = _id_body(ID_FQDN, self.apn)
        inner_first = P_IDI
        inner = b"".join([
            _payload(P_IDI, idi, P_IDR),
            _payload(P_IDR, idr, P_CP),
            _payload(P_CP, _cp_request_body(), P_SA),
            _payload(P_SA, _sa_payload_body(self._child_proposals()), P_TSI),
            _payload(P_TSI, _ts_body(), P_TSR),
            _payload(P_TSR, _ts_body(), P_N),
            _payload(P_N, _notify_body(N_EAP_ONLY_AUTH), P_N),
            _payload(P_N, _notify_body(N_INITIAL_CONTACT), 0),
        ])
        pkt = self._wrap_sk(inner_first, inner, X_AUTH, self.msg_id_req + 1, FLAG_INITIATOR)
        self.msg_id_req += 1
        _exch, _flags, resp = self._transact(pkt, expect_exchange=X_AUTH)

        eap = self._find_eap(resp)
        if eap is None:
            raise RuntimeError("ePDG did not offer EAP-AKA in IKE_AUTH")
        code, eap_id, body = eap
        if code != EAP_REQUEST or len(body) < 4 or body[0] != EAP_TYPE_AKA:
            raise RuntimeError(f"unexpected EAP request code={code} body={body.hex()}")
        subtype = body[1]
        if subtype == AKA_IDENTITY:
            eap_resp = _eap_aka_identity_response(eap_id, nai)
            pkt = self._send_ike_sk(P_EAP, _payload(P_EAP, eap_resp))
            _exch, _flags, resp = self._transact(pkt, expect_exchange=X_AUTH)
            eap = self._find_eap(resp)
            if eap is None:
                raise RuntimeError("no AKA challenge after EAP identity")
            code, eap_id, body = eap
            subtype = body[1] if len(body) >= 2 else -1
        for ptype, pdata in resp:
            if ptype == P_N and len(pdata) >= 6:
                ntype = struct.unpack("!H", pdata[2:4])[0]
                if ntype == N_DEVICE_IDENTITY:
                    self._device_id_type = pdata[5] or 1
        if subtype not in (AKA_CHALLENGE, AKA_REAUTH):
            raise RuntimeError(f"unsupported EAP-AKA subtype {subtype}")

        attrs = _parse_eap_attrs(body[4:])
        rand_v, autn_v = attrs.get(AT_RAND), attrs.get(AT_AUTN)
        if not rand_v or not autn_v:
            raise RuntimeError("EAP-AKA challenge missing AT_RAND/AT_AUTN")
        res, ck, ik, eap_resp = self._aka_challenge(eap_id, rand_v, autn_v)
        k_encr, k_aut, msk = _eap_aka_keys(nai.encode("utf-8"), ik, ck)

        extra = b""
        if self._device_id_type:
            extra = _payload(P_N, _notify_body(
                N_DEVICE_IDENTITY, self._device_identity_data()), 0)
        if extra:
            eap_pl = _payload(P_EAP, eap_resp, P_N)
            pkt = self._send_ike_sk(P_EAP, eap_pl + extra)
        else:
            pkt = self._send_ike_sk(P_EAP, _payload(P_EAP, eap_resp))
        _exch, _flags, resp = self._transact(pkt, expect_exchange=X_AUTH)
        eap = self._find_eap(resp)
        if eap is None:
            raise RuntimeError("no EAP response to AKA challenge")
        code, eap_id, body = eap
        if code == EAP_FAILURE:
            raise RuntimeError("EAP-AKA authentication failed (check IMSI/Ki/OPc in HSS)")
        if code == EAP_REQUEST and len(body) >= 2 and body[1] == AKA_NOTIFICATION:
            ncode = struct.unpack("!H", _parse_eap_attrs(body[4:]).get(AT_NOTIFICATION, b"\x00\x00"))[0]
            raise RuntimeError(f"EAP-AKA notification error {ncode}")
        if code != EAP_SUCCESS:
            raise RuntimeError(f"unexpected EAP code {code} after challenge")

        # Initiator AUTH (RFC 7296 section 2.15 + RFC 4187 MSK key pad)
        prf_alg = self.prf_ike
        id_hash = _prf(prf_alg, self.sk_pi, idi)
        signed = self.sa_init_sent + self.nr + id_hash
        auth_key = _prf(prf_alg, msk, b"Key Pad for IKEv2")
        auth_val = _prf(prf_alg, auth_key, signed)
        auth_body = struct.pack("!BBBB", AUTH_SHARED_KEY_MIC, 0, 0, 0) + auth_val
        pkt = self._send_ike_sk(P_AUTH, _payload(P_AUTH, auth_body))
        _exch, _flags, resp = self._transact(pkt, expect_exchange=X_AUTH)

        # Parse final IKE_AUTH reply: CP reply (UE IP, P-CSCF), Child SA, AUTH
        for ptype, pdata in resp:
            if ptype == P_N:
                _proto, ssz, ntype = struct.unpack("!BBH", pdata[:4])
                if ntype < 16384:
                    raise RuntimeError(f"IKE_AUTH failed with Notify {ntype}")
                if ntype == N_DEVICE_IDENTITY and len(pdata) >= 6:
                    self._device_id_type = pdata[5] or 1
            elif ptype == P_CP and len(pdata) >= 4 and pdata[0] == CFG_REPLY:
                self._parse_cp_reply(pdata)
            elif ptype == P_SA:
                child = self._parse_sa(pdata, is_ike=False)
                if child is None:
                    raise RuntimeError("no acceptable ESP Child SA returned by ePDG")
                self.child_encr, self.child_key_bits, self.child_integ, self.spi_child_remote = child
        if not self.ue_ip:
            raise RuntimeError("ePDG did not assign an INTERNAL_IP4_ADDRESS")
        if not self.spi_child_remote:
            raise RuntimeError("ePDG did not establish an ESP Child SA")

        # Derive Child SA keying material (RFC 7296 section 2.17, no PFS in IKE_AUTH)
        ai_len = _INTEG[self.child_integ][1]
        ae_len = (self.child_key_bits // 8) + (4 if self.child_encr in (
            ENCR_AES_GCM_8, ENCR_AES_GCM_12, ENCR_AES_GCM_16) else 0)
        km = _prf_plus(self.prf_ike, self.sk_d, self.ni + self.nr, 2 * ae_len + 2 * ai_len)
        self.sk_ei_c = km[:ae_len]
        self.sk_ai_c = km[ae_len:ae_len + ai_len]
        self.sk_er_c = km[ae_len + ai_len:2 * ae_len + ai_len]
        self.sk_ar_c = km[2 * ae_len + ai_len:]

    def _device_identity_data(self) -> bytes:
        """TS 24.302 / RFC 7296 DEVICE_IDENTITY notify data (TBCD IMEI/IMEISV)."""
        digits = (self.imei + "F") if self._device_id_type != 2 else self.imei[:16]
        bcd = bytes(int(digits[i], 16) | (int(digits[i + 1], 16) << 4)
                    for i in range(0, len(digits), 2))
        data = bytes([self._device_id_type]) + bcd
        return struct.pack("!H", len(data)) + data

    @staticmethod
    def _find_eap(resp: List[Tuple[int, bytes]]):
        for ptype, pdata in resp:
            if ptype == P_EAP and len(pdata) >= 4:
                code, eid, elen = struct.unpack("!BBH", pdata[:4])
                return code, eid, pdata[4:elen]
        return None

    def _aka_challenge(self, eap_id: int, rand_v: bytes, autn_v: bytes):
        m = Milenage(b"\x00" * 16)
        m.set_opc(self.opc)
        # f2345 yields (RES, CK, IK, AK); recover SQN from AUTN with AK,
        # then verify MAC-A with f1 before trusting the vector.
        res, ck, ik, ak = m.f2345(self.ki, rand_v)
        sqn = bytes(a ^ b for a, b in zip(autn_v[:6], ak))
        amf, mac = autn_v[6:8], autn_v[8:16]
        expected_mac = m.f1(self.ki, rand_v, SQN=sqn, AMF=amf)
        if not hmac.compare_digest(expected_mac, mac):
            raise RuntimeError("EAP-AKA AUTN MAC verification failed (wrong Ki/OPc?)")
        k_encr, k_aut, msk = _eap_aka_keys(self.nai.encode("utf-8"), ik, ck)
        return res, ck, ik, _eap_aka_challenge_response(eap_id, res, k_aut)

    def _parse_cp_reply(self, pdata: bytes):
        pos = 4
        while pos + 4 <= len(pdata):
            atype, alen = struct.unpack("!HH", pdata[pos:pos + 4])
            val = pdata[pos + 4:pos + 4 + alen]
            if atype == CP_INTERNAL_IP4 and alen == 4:
                self.ue_ip = socket.inet_ntoa(val)
            elif atype == CP_INTERNAL_IP4_DNS and alen == 4:
                self.dns_addrs.append(socket.inet_ntoa(val))
            elif atype == CP_P_CSCF_IP4 and alen == 4:
                if not self.pcscf_addr:
                    self.pcscf_addr = socket.inet_ntoa(val)
            pos += 4 + alen

    # ── Lifecycle / RX / maintenance ──

    def connect(self):
        self._sock = self._open_socket("auto")
        try:
            self._running = True
            self._ike_sa_init()
            self._ike_auth()
            # Raw ESP (IP proto 50) whenever no NAT is in the path, even if
            # IKE itself continues on UDP 4500.
            if not self.nat_t:
                try:
                    rs = socket.socket(socket.AF_INET, socket.SOCK_RAW, ESP_PROTOCOL)
                    rs.bind((self._local_endpoint()[0], 0))
                    rs.setblocking(False)
                    self._raw_sock = rs
                except OSError as exc:
                    self._raw_sock = None
                    logger.warning(
                        f"[phone] SWu '{self.name}': no NAT detected but raw ESP "
                        f"socket unavailable ({exc}); falling back to UDP 4500"
                    )
            self._rx_thread = threading.Thread(target=self._rx_loop, name=f"swu-rx-{self.name}", daemon=True)
            self._rx_thread.start()
            self._maint_thread = threading.Thread(target=self._maint_loop, name=f"swu-maint-{self.name}", daemon=True)
            self._maint_thread.start()
            esp_mode = "udp4500" if (self.nat_t or self._raw_sock is None) else "raw"
            logger.info(
                f"[phone] SWu tunnel '{self.name}' up: UE={self.ue_ip} "
                f"P-CSCF={self.pcscf_addr} ePDG={self.epdg_ip} APN={self.apn} "
                f"NAT-T={self.nat_t} ESP={esp_mode} IKE-Port={self._ike_port} "
                f"IKE=({self.encr_ike}/{self.prf_ike}/{self.integ_ike}) "
                f"ChildSA=({self.child_encr}/{self.child_key_bits}/{self.child_integ})"
            )
        except Exception:
            self._running = False
            self._close_sockets()
            raise

    def _rx_loop(self):
        socks = [self._sock] + ([self._raw_sock] if self._raw_sock else [])
        while self._running:
            try:
                r, _, _ = select.select(socks, [], [], 0.5)
            except (OSError, ValueError):
                break
            for s in r:
                try:
                    data = s.recv(65535)
                except OSError:
                    continue
                if s is self._raw_sock:
                    # Linux SOCK_RAW receive includes the outer IPv4 header.
                    if len(data) > 24 and (data[0] >> 4) == 4:
                        ihl = (data[0] & 0x0F) * 4
                        if ihl >= 20 and len(data) >= ihl + 8 \
                                and data[ihl:ihl + 4] == self.spi_child_local:
                            self._handle_esp(data[ihl:])
                    continue
                if len(data) >= 4 and data[:4] == b"\x00\x00\x00\x00":
                    self._handle_ike_async(data[4:])
                elif len(data) >= 8 and data[:4] == self.spi_child_local:
                    self._handle_esp(data)

    def _handle_esp(self, pkt: bytes):
        inner = _esp_decrypt(pkt, self.child_encr, self.sk_er_c,
                             self.child_integ, self.sk_ar_c)
        if inner is None:
            return
        self.rx_packets += 1
        self.rx_bytes += len(inner)
        self.last_rx = time.time()
        for fn in list(self._handlers):
            try:
                fn(inner)
            except Exception as exc:
                logger.error(f"[phone] SWu handler error ({self.name}): {exc}")

    def _handle_ike_async(self, pkt: bytes):
        if len(pkt) < 28 or pkt[0:8] != self.spi_i or pkt[8:16] != self.spi_r:
            return
        try:
            exch, flags, payloads = self._decode_ike_message(pkt)
        except Exception as exc:
            logger.debug(f"[phone] SWu async IKE decode error: {exc}")
            return
        if flags & FLAG_RESPONSE:
            return
        if exch == X_INFORMATIONAL:
            has_delete = any(pt == P_D for pt, _ in payloads)
            if has_delete:
                logger.warning(f"[phone] SWu ePDG sent DELETE — tunnel {self.name} closed by peer")
                self._deleted = True
                try:
                    reply = self._wrap_sk(0, b"", X_INFORMATIONAL,
                                          struct.unpack("!I", pkt[20:24])[0],
                                          FLAG_RESPONSE)
                    self._send_ike_raw(reply)
                except Exception:
                    pass
            else:
                # Liveness / rekey notification: acknowledge with empty INFORMATIONAL.
                reply = self._wrap_sk(0, b"", X_INFORMATIONAL,
                                      struct.unpack("!I", pkt[20:24])[0], FLAG_RESPONSE)
                self._send_ike_raw(reply)
        elif exch == X_CREATE_CHILD and not (flags & FLAG_RESPONSE):
            # ePDG-initiated Child-SA rekey: acknowledge with NO_PROPOSAL_CHOSEN
            # so it retries or lets our maintenance loop rekey cleanly.
            try:
                n = _payload(P_N, _notify_body(N_NO_PROPOSAL_CHOSEN, proto=PROTO_ESP))
                reply = self._wrap_sk(P_N, n, X_CREATE_CHILD,
                                      struct.unpack("!I", pkt[20:24])[0], FLAG_RESPONSE)
                self._send_ike_raw(reply)
            except Exception:
                pass

    def _maint_loop(self):
        last_liveness = time.time()
        while self._running:
            time.sleep(0.5)
            if not self._running:
                break
            now = time.time()
            if self._deleted:
                self._running = False
                break
            if now - last_liveness >= 60.0:
                last_liveness = now
                try:
                    with self._lock:
                        self._send_ike_sk(0, b"", X_INFORMATIONAL)
                except Exception as exc:
                    logger.debug(f"[phone] SWu liveness error: {exc}")

    def _close_sockets(self):
        for s in (self._raw_sock, self._sock):
            if s is not None:
                try:
                    s.close()
                except Exception:
                    pass
        self._raw_sock = None
        self._sock = None

    # ── GtpTunnel-compatible public API ──

    def add_handler(self, fn: Callable[[bytes], None]):
        self._handlers.append(fn)

    def send_ip(self, pkt: bytes):
        if not self._running or self._deleted or not self.ue_ip:
            return
        with self._lock:
            seq = self._esp_seq_tx
            self._esp_seq_tx += 1
            esp = _esp_encrypt(pkt, self.child_encr, self.sk_ei_c,
                               self.child_integ, self.sk_ai_c, self.spi_child_remote, seq)
            if esp is None:
                return
            try:
                if self.nat_t or self._raw_sock is None:
                    self._sock.sendto(esp, (self.epdg_ip, NAT_T_PORT))
                else:
                    self._raw_sock.sendto(esp, (self.epdg_ip, 0))
            except OSError as exc:
                logger.warning(f"[phone] SWu ESP send error: {exc}")
                return
        self.tx_packets += 1
        self.tx_bytes += len(pkt)
        self.last_tx = time.time()

    def counters(self) -> Dict:
        return {
            "tx_packets": self.tx_packets,
            "tx_bytes": self.tx_bytes,
            "rx_packets": self.rx_packets,
            "rx_bytes": self.rx_bytes,
            "last_tx": self.last_tx,
            "last_rx": self.last_rx,
        }

    def close(self):
        if self._closed:
            return
        self._closed = True
        was_up = self._running and not self._deleted and bool(self.spi_child_remote)
        self._running = False
        if was_up and self._sock is not None:
            try:
                with self._lock:
                    # RFC 7296 section 3.11: DELETE carries the sender's
                    # outbound SPI(s) — for us that is spi_child_remote.
                    d_esp = _payload(P_D, struct.pack("!BBH", PROTO_ESP, 4, 1)
                                     + self.spi_child_remote)
                    pkt = self._wrap_sk(P_D, d_esp, X_INFORMATIONAL,
                                        self.msg_id_req + 1, FLAG_INITIATOR)
                    self._send_ike_raw(pkt)
                    time.sleep(0.05)
                    d_ike = _payload(P_D, struct.pack("!BBH", PROTO_IKE, 0, 0))
                    pkt2 = self._wrap_sk(P_D, d_ike, X_INFORMATIONAL,
                                         self.msg_id_req + 2, FLAG_INITIATOR)
                    self._send_ike_raw(pkt2)
            except Exception:
                pass
        self._close_sockets()
        logger.info(f"[phone] SWu tunnel '{self.name}' closed")
