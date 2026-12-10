"""
phone_sim/gtp_tunnel.py — GTP-U tunnel endpoint for the simulated phone.

One tunnel per PDU session. Uplink IP packets are encapsulated in GTP-U
(TS 29.281) using the UE-side TEID received in the PDU Session
Establishment Accept and sent to the UPF's N3 (GTP-U) address; downlink
GTP-U from the UPF is decapsulated and dispatched to registered handlers.
RX/TX packet+byte counters drive the phone UI's up/down arrows.

All tunnels sharing the same local (gNB/N3) address share a single UDP
socket bound to <gnb_address>:2152 — the port the UPF uses when sending
downlink G-PDUs to the endpoint advertised in the PDU Session Resource
Setup Response. Incoming GTP-U is dispatched to the tunnel matching the
TEID. The outer source IP must equal the transportLayerAddress advertised
over N2, otherwise the UPF answers with an Error Indication.
"""

import socket
import struct
import subprocess
import threading
import time
from typing import Callable, Dict, List, Optional, Tuple

from loguru import logger

GTPU_PORT = 2152
GTP_MSG_GPDU = 0xFF  # G-PDU (encapsulated user data)

# PDU Session Container (TS 38.415) extension header type
GTPU_EXT_PDU_SESSION_CONTAINER = 0x85


# ────────────────────────── local N3 address discovery ──────────────────────────

def detect_local_ip(remote_ip: str, port: int = 9) -> str:
    """Return the local IPv4 address the kernel uses to reach ``remote_ip``.

    A UDP ``connect()`` only installs a route lookup in the kernel — no
    packets are sent — so this works even when ICMP/UDP to the core is
    filtered. Falls back to ``127.0.0.1`` if the core is unreachable.
    """
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((remote_ip, port))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def local_ipv4_addrs() -> List[str]:
    """All non-loopback IPv4 addresses configured on local interfaces."""
    addrs: List[str] = []
    try:
        out = subprocess.check_output(
            ["ip", "-o", "-4", "addr", "show"], text=True, timeout=2)
        for line in out.splitlines():
            parts = line.split()
            if "inet" in parts:
                ip = parts[parts.index("inet") + 1].split("/")[0]
                if not ip.startswith("127.") and ip not in addrs:
                    addrs.append(ip)
    except Exception:
        pass
    if not addrs:
        try:
            for info in socket.getaddrinfo(socket.gethostname(), None,
                                           socket.AF_INET):
                ip = info[4][0]
                if not ip.startswith("127.") and ip not in addrs:
                    addrs.append(ip)
        except OSError:
            pass
    return addrs


# Bound (ip, port) sockets reserved by resolve_gnb_address() until
# _SharedEndpoint adopts them. Prevents two windows attaching concurrently
# from both probing the same free IP before either has bound :2152.
_RESERVATIONS: Dict[Tuple[str, int], socket.socket] = {}


def release_gnb_reservation(ip: str, port: int = GTPU_PORT):
    """Release a reserved GTP-U socket if attach failed before tunnel setup."""
    with _SharedEndpoint._registry_lock:
        s = _RESERVATIONS.pop((ip, port), None)
    if s is not None:
        try:
            s.close()
        except OSError:
            pass


def resolve_gnb_address(preferred: str, core_ip: str,
                        port: int = GTPU_PORT) -> str:
    """Pick the gNB/N3 IPv4 to advertise to the core and reserve GTP-U on.

    ``preferred`` may be ``"auto"`` / empty (probe the route to ``core_ip``)
    or an explicit IPv4. If the preferred IP is not a local interface address,
    or its ``:2152`` is already taken by another window/process, fall back to
    another local IPv4 that can reach ``core_ip`` and bind ``:2152``.
    The chosen ``(ip, port)`` stays bound until ``_SharedEndpoint`` adopts it.
    """
    auto_ip = detect_local_ip(core_ip)
    pref = (preferred or "").strip()
    if pref.lower() in ("", "auto"):
        pref = auto_ip
    candidates = [pref] + [auto_ip] + local_ipv4_addrs()
    for ip in candidates:
        if ip == "0.0.0.0":
            return ip
        # Verify the kernel routes to the core with this source IP
        # (skips stale manual IPs and docker/veth bridge addresses).
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.bind((ip, 0))
            s.connect((core_ip, 9))
            src = s.getsockname()[0]
            s.close()
            if src != ip:
                continue
        except OSError:
            continue
        with _SharedEndpoint._registry_lock:
            if ip in _SharedEndpoint._registry or (ip, port) in _RESERVATIONS:
                return ip
            try:
                hold = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                hold.bind((ip, port))
                _RESERVATIONS[(ip, port)] = hold
            except OSError:
                continue
        if ip != (preferred or "").strip():
            logger.info(f"[phone] gNB N3 address resolved: {ip} "
                        f"(requested={preferred or 'auto'}, core={core_ip})")
        return ip
    raise RuntimeError(
        f"no local IPv4 available to bind GTP-U :{port} toward {core_ip}")


def _guess_qfi(qfi: int) -> int:
    try:
        v = int(qfi)
        return v if 1 <= v <= 63 else 1
    except (TypeError, ValueError):
        return 1


class _SharedEndpoint:
    """Single UDP socket on (local_addr, 2152) dispatching by TEID."""

    _registry: Dict[str, "_SharedEndpoint"] = {}
    _registry_lock = threading.Lock()

    @classmethod
    def get(cls, local_addr: str) -> "_SharedEndpoint":
        with cls._registry_lock:
            ep = cls._registry.get(local_addr)
            if ep is None:
                reserved = _RESERVATIONS.pop((local_addr, GTPU_PORT), None)
                ep = cls(local_addr, reserved)
                cls._registry[local_addr] = ep
            ep._refs += 1
            return ep

    def __init__(self, local_addr: str, sock: Optional[socket.socket] = None):
        self.local_addr = local_addr
        self._refs = 0
        self._tunnels: Dict[int, "GtpTunnel"] = {}
        self._by_ip: Dict[str, "GtpTunnel"] = {}
        self._lock = threading.Lock()
        self._running = True
        if sock is not None:
            self.sock = sock
        else:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.sock.bind((local_addr, GTPU_PORT))
        self.sock.settimeout(0.5)
        self._thread = threading.Thread(
            target=self._recv_loop,
            name=f"gtp-rx-{local_addr}", daemon=True,
        )
        self._thread.start()
        logger.info(f"[phone] GTP-U endpoint up on {local_addr}:{GTPU_PORT}")

    def register(self, tunnel: "GtpTunnel"):
        with self._lock:
            self._tunnels[tunnel.teid] = tunnel
            self._by_ip[tunnel.ue_ip] = tunnel

    def unregister(self, tunnel: "GtpTunnel"):
        close = False
        with self._lock:
            self._tunnels.pop(tunnel.teid, None)
            self._by_ip.pop(tunnel.ue_ip, None)
        with _SharedEndpoint._registry_lock:
            self._refs -= 1
            if self._refs <= 0 and not self._tunnels:
                _SharedEndpoint._registry.pop(self.local_addr, None)
                close = True
        if close:
            self._running = False
            try:
                self.sock.close()
            except Exception:
                pass
            logger.info(f"[phone] GTP-U endpoint down on {self.local_addr}:{GTPU_PORT}")

    def send(self, payload: bytes, dest: Tuple[str, int]):
        with self._lock:
            self.sock.sendto(payload, dest)

    def _recv_loop(self):
        while self._running:
            try:
                data, _peer = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            if len(data) < 8:
                continue
            flags, mtype, _length, teid = struct.unpack("!BBHI", data[:8])
            if mtype != GTP_MSG_GPDU:
                continue  # echo/error indications are not user data
            offset = 8
            if flags & 0x07:  # E, S or PN bit set -> 4 extra octets
                offset += 4   # seq(2), N-PDU(1), next-ext-type(1)
                if flags & 0x04:  # walk the extension header chain
                    while offset < len(data):
                        # last byte of the previous segment names the next
                        # extension header type; 0 terminates the chain
                        if data[offset - 1] == 0:
                            break
                        ext_len = data[offset]  # in units of 4 octets
                        if ext_len == 0:
                            break
                        offset += ext_len * 4
            inner = data[offset:]
            if not inner:
                continue
            # Downlink G-PDUs carry the TEID the gNB advertised over N2
            # (the same value for every session), so dispatch primarily by
            # the inner destination IP; fall back to TEID.
            tunnel = None
            if len(inner) >= 20 and (inner[0] >> 4) == 4:
                dst_ip = socket.inet_ntoa(inner[16:20])
                with self._lock:
                    tunnel = self._by_ip.get(dst_ip)
            if tunnel is None:
                with self._lock:
                    tunnel = self._tunnels.get(teid)
            if tunnel is None:
                continue
            tunnel._on_rx(inner)


class GtpTunnel:
    """GTP-U endpoint for one PDU session.

    local_addr must be the gNB/N3 address advertised over N2; the tunnel
    then shares the process-wide (local_addr, 2152) socket so downlink
    G-PDUs from the UPF are received.
    """

    def __init__(self, teid: int, upf_addr: str, ue_ip: str, name: str = "tunnel",
                 local_addr: str = "0.0.0.0", qfi: int = 1, plain: bool = False):
        self.teid = teid                    # uplink TEID (assigned by UPF/SMF)
        self.upf_addr = (upf_addr, GTPU_PORT)
        self.ue_ip = ue_ip
        self.name = name
        self.qfi = _guess_qfi(qfi)          # QoS Flow ID of the default QoS flow
        # plain=True -> 4G S1-U: bare G-PDU without the 5G PDU Session
        # Container extension header (SGW-U rejects PSC-tagged uplink).
        self.plain = plain

        # Traffic counters (drive the UI up/down indicators)
        self.tx_packets = 0
        self.tx_bytes = 0
        self.rx_packets = 0
        self.rx_bytes = 0
        self.last_tx = 0.0
        self.last_rx = 0.0

        self._handlers: List[Callable[[bytes], None]] = []
        self._running = True
        self._endpoint = _SharedEndpoint.get(local_addr)
        self._endpoint.register(self)
        logger.info(
            f"[phone] GTP-U tunnel '{name}' up: TEID=0x{teid:08x} UE={ue_ip} -> "
            f"UPF={upf_addr}:{GTPU_PORT} via {local_addr}:{GTPU_PORT} QFI={qfi}"
        )

    def add_handler(self, fn: Callable[[bytes], None]):
        """Register a callback for decapsulated downlink IP packets."""
        self._handlers.append(fn)

    def send_ip(self, pkt: bytes):
        """Encapsulate an inner IPv4 packet in GTP-U and send to the UPF.

        The G-PDU carries a PDU Session Container (TS 38.415) extension
        header with the QFI of the default QoS flow — Open5GS matches
        incoming G-PDUs against the PDR's QFI and answers with a GTP-U
        Error Indication when it is missing.
        """
        if not self._running:
            return
        if self.plain:
            # 4G S1-U: flags = version 1, PT=1, no extension headers (0x30)
            hdr = struct.pack("!BBHI", 0x30, GTP_MSG_GPDU,
                              len(pkt), self.teid)
            self._endpoint.send(hdr + pkt, self.upf_addr)
        else:
            # flags: version=1, PT=1, E=1 (extension header present) -> 0x34
            # PDU Session Container (TS 38.415), UL PDU Session INFORMATION
            # (PDU type = 1):
            # [len=0x01][PDU type 1 << 4 | spare][spare | QFI][next ext = 0]
            psc = bytes([0x01, 0x10, self.qfi & 0x3F, 0x00])
            # Length field covers inner packet + optional part (4) + PSC (4)
            hdr = struct.pack("!BBHI", 0x34, GTP_MSG_GPDU,
                              len(pkt) + 8, self.teid)
            # Optional part: sequence number, N-PDU number, first ext hdr type
            hdr += struct.pack("!HBB", 0, 0, GTPU_EXT_PDU_SESSION_CONTAINER)
            hdr += psc
            self._endpoint.send(hdr + pkt, self.upf_addr)
        self.tx_packets += 1
        self.tx_bytes += len(pkt)
        self.last_tx = time.time()

    def _on_rx(self, inner: bytes):
        if not self._running:
            return
        self.rx_packets += 1
        self.rx_bytes += len(inner)
        self.last_rx = time.time()
        for handler in self._handlers:
            try:
                handler(inner)
            except Exception as e:
                logger.error(f"[phone] GTP-U handler error ({self.name}): {e}")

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
        self._running = False
        try:
            self._endpoint.unregister(self)
        except Exception:
            pass
        logger.info(f"[phone] GTP-U tunnel '{self.name}' closed")
