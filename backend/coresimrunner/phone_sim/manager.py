"""
phone_sim/manager.py — PhoneSessionManager: state machine for a simulated phone.

One instance per phone (each browser tab owns one); PhoneRegistry keeps
all live phones so several tabs can run independent phones that can call
each other over IMS. Orchestrates the whole lifecycle:
  airplane -> attaching -> attached -> ims_registered

Attach reuses Integrated4GGNB + IntegratedUE (same SCTP-to-AMF path as
ue_test_runner.py) with enable_ims=True to establish both the `internet`
and `ims` PDU sessions. Once the sessions are up, a GTP-U tunnel is opened
per session and the SIP UA registers over the IMS tunnel (AKAv1-MD5).

All progress is broadcast via ws_hub events:
  phone_state    — full state snapshot
  phone_attach   — attach step progress (NGAP/NAS/PDU/SIP)
  phone_sip      — SIP REGISTER/INVITE progress
  phone_call     — call state transitions
  phone_traffic  — periodic tunnel counters (drive UI up/down arrows)
"""

import os
import json
import struct
import threading
import time
from typing import Dict, List, Optional

from loguru import logger

from api.ws import ws_hub
from coresimrunner.config_loader import ConfigLoader
from coresimrunner.phone_sim.gtp_tunnel import (
    GtpTunnel, resolve_gnb_address, release_gnb_reservation,
)
from coresimrunner.phone_sim.sip_ue import SipPhone, build_ipv4_udp
from coresimrunner.phone_sim.swu_tunnel import SwuTunnel

ATTACH_TIMEOUT = 60.0       # seconds to wait for registration + PDU sessions
DEREGISTER_TIMEOUT = 15.0
TRAFFIC_INTERVAL = 1.0


class PhoneSessionManager:
    """One simulated phone: airplane mode, attach, IMS SIP, dialer, ping.

    Multiple instances coexist (one per browser tab); PhoneRegistry maps
    phone id -> manager. Every WebSocket event carries phone_id so each
    tab renders only its own phone.
    """

    def __init__(self, phone_id: str, slot: int = 0):
        self.phone_id = phone_id
        self.slot = slot  # offsets IMSI index / gNB id so phones stay unique
        self._lock = threading.RLock()

        # Phone state
        self.airplane = True
        self.phase = "idle"          # idle|attaching|attached|ims_registered|detaching|error
        self.error: Optional[str] = None
        self.sim: Dict = {}
        self.session: Dict = {}      # {internet:{ip,teid}, ims:{ip,teid}}
        self.sip_state = "unregistered"
        self.sip_error: Optional[str] = None
        self.s_cscf = ""
        self.sub_state = "none"      # reg-event SUBSCRIBE/NOTIFY state
        self.call_state = "idle"
        self.call_peer = ""
        self.call_end_reason = ""
        self.attach_progress: list = []
        self.registered_at: Optional[float] = None

        # Runtime objects
        self._gnb = None
        self._ue = None
        self._internet_tunnel: Optional[GtpTunnel] = None
        self._ims_tunnel: Optional[GtpTunnel] = None
        self._swu_tunnel: Optional[SwuTunnel] = None
        self._sip: Optional[SipPhone] = None
        self._attach_thread: Optional[threading.Thread] = None
        self._traffic_thread: Optional[threading.Thread] = None
        self._stop_traffic = threading.Event()
        self._abort_attach = threading.Event()

        self._cfg = ConfigLoader()

    # ────────────────────────── config defaults ──────────────────────────

    def defaults(self) -> Dict:
        """SIM panel prefills derived from the active profile."""
        cfg = self._cfg
        plmn = cfg.get_plmn()
        mcc, mnc = plmn[:3], plmn[3:]
        # Each phone gets its own IMSI/MSISDN (slot offset) so several
        # phones can be registered at the core simultaneously.
        imsi_index = cfg.get_int("INITIAL_IMSI_INDEX", 1) + self.slot
        imsi = plmn + f"{imsi_index:010d}"
        ki = cfg.get("PERMANENT_KEY", "12341234123412341234123412340000")
        opc = cfg.get("OPC_VALUE", "71a121bb69baf3c0cc53fb5038a0131f")

        prefixes = [p.strip() for p in (cfg.get("MSISDN_PREFIXES", "133") or "133").split(",") if p.strip()]
        prefix = prefixes[0] if prefixes else "133"
        msisdn_len = cfg.get_int("MSISDN_LENGTH", 11)
        tail_len = max(msisdn_len - len(prefix), 1)
        msisdn = prefix + imsi[-tail_len:]

        core = cfg.get_core_address()
        realm = f"ims.mnc{int(mnc):03d}.mcc{mcc}.3gppnetwork.org"
        return {
            "imsi": imsi,
            "ki": ki,
            "opc": opc,
            "msisdn": msisdn,
            "mcc": mcc,
            "mnc": mnc,
            "core_address": core,
            # docker_open5gs single-host layout defaults to the core IP;
            # vendor cores may expose the P-CSCF on a separate address
            "pcscf_address": cfg.get("PCSCF_ADDRESS", core),
            # VoWiFi (SWu): ePDG IKEv2 endpoint; defaults to the core host
            # (docker_open5gs runs strongSwan ePDG alongside the EPC).
            "epdg_address": cfg.get("EPDG_ADDRESS", core),
            "upf_address": core,
            "gnb_address": cfg.get("GNB_ADDRESS", "192.168.100.10"),
            "realm": realm,
            "profile": cfg.get_active_profile(),
            # RAT: "5g" (NGAP->AMF) or "4g" (S1AP->MME, VoLTE). Profiles of
            # an EPC-only topology set DEFAULT_RAT=4g.
            "rat": cfg.get("DEFAULT_RAT", "5g").strip().lower(),
        }

    # ────────────────────────── state / events ──────────────────────────

    def get_state(self) -> Dict:
        with self._lock:
            traffic = self._traffic_snapshot()
            return {
                "phone_id": self.phone_id,
                "airplane": self.airplane,
                "phase": self.phase,
                "error": self.error,
                "sim": {k: self.sim.get(k, "") for k in
                        ("imsi", "msisdn", "mcc", "mnc", "core_address",
                         "pcscf_address", "epdg_address", "upf_address",
                         "realm", "rat")},
                "session": self.session,
                "sip_state": self.sip_state,
                "sip_error": self.sip_error,
                "s_cscf": self.s_cscf,
                "registered_at": self.registered_at,
                "sub_state": self.sub_state,
                "call_state": self.call_state,
                "call_peer": self.call_peer,
                "call_end_reason": self.call_end_reason,
                "call_rtp": self._sip.rtp_stats() if self._sip else None,
                "attach_progress": self.attach_progress[-12:],
                "traffic": traffic,
            }

    def _emit_state(self):
        ws_hub.broadcast_sync("phone_state", self.get_state())

    def _emit(self, event_type: str, data: Dict):
        ws_hub.broadcast_sync(event_type, {**data, "phone_id": self.phone_id})

    def _step(self, step: str, status: str, detail: str = ""):
        entry = {"step": step, "status": status, "detail": detail, "ts": time.time()}
        with self._lock:
            # keep latest status per step
            self.attach_progress = [e for e in self.attach_progress if e["step"] != step]
            self.attach_progress.append(entry)
        self._emit("phone_attach", entry)

    def _traffic_snapshot(self) -> Dict:
        out = {}
        if self._internet_tunnel:
            out["internet"] = self._internet_tunnel.counters()
        if self._ims_tunnel:
            out["ims"] = self._ims_tunnel.counters()
        return out

    def _start_traffic_loop(self):
        self._stop_traffic.clear()

        def loop():
            while not self._stop_traffic.wait(TRAFFIC_INTERVAL):
                snap = self._traffic_snapshot()
                if snap:
                    self._emit("phone_traffic", {
                        "traffic": snap,
                        "call_rtp": self._sip.rtp_stats() if self._sip else None,
                    })

        self._traffic_thread = threading.Thread(target=loop, name="phone-traffic", daemon=True)
        self._traffic_thread.start()

    # ────────────────────────── airplane mode ──────────────────────────

    def set_airplane(self, enabled: bool, sim: Optional[Dict] = None) -> Dict:
        with self._lock:
            if enabled == self.airplane and not enabled and self.phase != "error":
                return self.get_state()
            if enabled:
                self._teardown()
            else:
                if self.phase == "attaching":
                    return self.get_state()
                self.sim = self._normalize_sim(sim)
                self.error = None
                self.sip_error = None
                self.s_cscf = ""
                self.attach_progress = []
                self.airplane = False
                self.phase = "attaching"
                self._abort_attach.clear()
                self._attach_thread = threading.Thread(
                    target=self._attach_worker, name="phone-attach", daemon=True
                )
                self._attach_thread.start()
        self._emit_state()
        return self.get_state()

    def _normalize_sim(self, sim: Optional[Dict]) -> Dict:
        d = self.defaults()
        if sim:
            for k in ("imsi", "ki", "opc", "msisdn", "mcc", "mnc",
                      "core_address", "pcscf_address", "epdg_address",
                      "upf_address", "gnb_address", "sip_password", "rat",
                      "realm"):
                v = sim.get(k)
                if v not in (None, ""):
                    d[k] = str(v).strip()
            if sim.get("auto_answer") is not None:
                d["auto_answer"] = bool(sim["auto_answer"])
        if not d.get("epdg_address"):
            d["epdg_address"] = d["core_address"]
        # MCC / MNC default to the IMSI prefix unless explicitly overridden
        imsi = d.get("imsi", "")
        if len(imsi) >= 5 and imsi[:5].isdigit():
            if not (sim and sim.get("mcc")):
                d["mcc"] = imsi[:3]
            if not (sim and sim.get("mnc")):
                d["mnc"] = imsi[3:5]
        # UPF N3 defaults to the Core address unless explicitly overridden
        if not (sim and sim.get("upf_address")):
            d["upf_address"] = d["core_address"]
        # Home IMS realm always follows the IMSI PLMN (TS 23.003), even when
        # radio MCC/MNC is manually overridden to match the RAN/MME served PLMN
        if not (sim and sim.get("realm")):
            if len(imsi) >= 5 and imsi[:5].isdigit():
                d["realm"] = f"ims.mnc{int(imsi[3:5]):03d}.mcc{imsi[:3]}.3gppnetwork.org"
            else:
                d["realm"] = f"ims.mnc{int(d['mnc']):03d}.mcc{d['mcc']}.3gppnetwork.org"
        return d

    # ────────────────────────── attach flow ──────────────────────────

    def _attach_worker(self):
        sim = self.sim
        rat = sim.get("rat", "5g")
        if rat == "4g":
            self._attach_4g(sim)
        elif rat == "vowifi":
            self._attach_vowifi(sim)
        else:
            self._attach_5g(sim)

    def _attach_5g(self, sim: Dict):
        try:
            from coresimrunner.integration.integrated_gnb import IntegratedGNB

            # Resolve GNBIP: "auto" (or a stale/busy address) picks the local
            # NIC IPv4 that routes directly to the 5GC and can bind GTP-U :2152.
            gnb_ip = resolve_gnb_address(sim.get("gnb_address", "auto"),
                                         sim["core_address"])
            sim["gnb_address"] = gnb_ip
            tac = self._cfg.get("TAC", "000001")
            nci = self._cfg.get_int("GNB_NR_CELL_ID", 1)

            self._step("gnb", "running", f"gNB @ {gnb_ip}")
            self._step("ngap", "running", f"NGSetup -> AMF {sim['core_address']}:38412")
            mcc = sim["mcc"]
            mnc = sim["mnc"]
            # IMS (second DNN + SIP) only for cores that have an IMS stack;
            # plain Free5GC profiles keep ENABLE_IMS=false.
            ims_enabled = self._cfg.get("ENABLE_IMS", "false").strip().lower() in ("true", "1", "yes")

            self._gnb = IntegratedGNB(
                mcc=mcc,
                mnc=mnc,
                # Slice from the profile; Open5GS requires the SD (if any) to
                # match a configured S-NSSAI or NG Setup is rejected.
                slices=_profile_slices(self._cfg),
                gnb_address=gnb_ip,
                amf_address=sim["core_address"],
                amf_port=38412,
                tac=tac,
                # per-phone gNB id + name: the AMF treats each id as a distinct
                # gNB, so concurrent windows don't clash on NG Setup
                gnb_id=self._cfg.get_int("GNB_ID", 513) + self.slot,
                gnb_nr_cell_id=nci,
                gnb_name=f"uephone-gnb-{self.slot}",
                start_imsi=sim["imsi"],
                number_of_ues=1,
                ki=sim["ki"],
                opc=sim["opc"],
                dnn="internet",
                enable_ims=ims_enabled,
                ue_init_delay=0.3,
            )
            self._gnb.run()
            self._step("gnb", "done")

            ue = self._gnb.ues[0] if self._gnb.ues else None
            if ue is None:
                raise RuntimeError("gNB started but no UE was created")
            self._ue = ue

            # Wait for NAS registration
            self._step("nas", "running", "Registration Procedure")
            if not self._wait(lambda: ue.registered or ue.registration_rejected,
                              ATTACH_TIMEOUT):
                raise RuntimeError("UE registration timed out")
            if ue.registration_rejected:
                raise RuntimeError(
                    f"5G Registration rejected by AMF (5GMM cause={ue.registration_reject_cause})")
            self._step("nas", "done", f"SUPI={getattr(ue, 'supi', sim['imsi'])}")

            # Internet PDU session
            self._step("pdu_internet", "running", "DNN=internet")
            if not self._wait(lambda: ue.dnn_internet_connected, ATTACH_TIMEOUT):
                raise RuntimeError("internet PDU session timed out")
            self._step("pdu_internet", "done",
                       f"IP={ue.dnn_ipv4} TEID={ue.dnn_gtp_teid}")

            # IMS PDU session (only when the profile has an IMS stack)
            ims_ok = False
            if ims_enabled:
                self._step("pdu_ims", "running", "DNN=ims")
                ims_ok = self._wait(lambda: ue.dnn2_ims_connected, 30.0)
                if ims_ok:
                    self._step("pdu_ims", "done",
                               f"IP={ue.dnn2_ipv4} TEID={ue.dnn2_gtp_teid}")
                else:
                    self._step("pdu_ims", "failed", "IMS PDU session not established")

            with self._lock:
                self.session = {
                    "internet": {"ip": ue.dnn_ipv4, "teid": ue.dnn_gtp_teid},
                }
                if ims_ok:
                    self.session["ims"] = {"ip": ue.dnn2_ipv4, "teid": ue.dnn2_gtp_teid}
                self.phase = "attached"
            self._emit_state()

            # Open GTP-U tunnels (bound to the advertised N3/gNB address so
            # the UPF accepts our uplink and delivers downlink to :2152).
            # UPF endpoint: prefer what the core advertised in the PDU
            # session setup over the static profile value — the UPF may
            # move between core rebuilds while the profile stays stale.
            upf_internet = getattr(ue, "dnn_upf_addr", None) or sim["upf_address"]
            self._internet_tunnel = GtpTunnel(
                teid=int(ue.dnn_gtp_teid, 16),
                upf_addr=upf_internet,
                ue_ip=ue.dnn_ipv4,
                name="internet",
                local_addr=gnb_ip,
                qfi=int(getattr(ue, "dnn_internet_qos", None) or 1),
            )
            if ims_ok:
                upf_ims = getattr(ue, "dnn2_upf_addr", None) or sim["upf_address"]
                self._ims_tunnel = GtpTunnel(
                    teid=int(ue.dnn2_gtp_teid, 16),
                    upf_addr=upf_ims,
                    ue_ip=ue.dnn2_ipv4,
                    name="ims",
                    local_addr=gnb_ip,
                    qfi=int(getattr(ue, "dnn2_ims_qos", None) or 1),
                )
            self._start_traffic_loop()

            # SIP REGISTER over the IMS tunnel
            if ims_ok:
                self._step("sip", "running", "REGISTER via P-CSCF")
                impi = f"{sim['imsi']}@{sim['realm']}"
                # IMSI-user IMPU: the initial (unauthenticated) REGISTER has
                # no Authorization header, so the I-CSCF UAR looks the user
                # up in the HSS by From/To user — an IMSI user matches the
                # HSS imsi column (a +MSISDN user would give User-Unknown).
                impu = f"sip:{sim['imsi']}@{sim['realm']}"
                self._sip = SipPhone(
                    tunnel=self._ims_tunnel,
                    ue_ip=ue.dnn2_ipv4,
                    pcscf_addr=sim["pcscf_address"],
                    realm=sim["realm"],
                    impi=impi,
                    impu=impu,
                    msisdn=sim["msisdn"],
                    ki=bytes.fromhex(sim["ki"]),
                    opc=bytes.fromhex(sim["opc"]),
                    on_event=self._on_sip_event,
                    password=sim.get("sip_password", "") or "",
                    auto_answer=bool(sim.get("auto_answer", False)),
                    rat="5g",
                    tac=tac,
                    nci=nci,
                )
                self._sip.register()
            logger.info("[phone] attach complete (ims={} sip={})", ims_ok,
                        "started" if ims_ok else "n/a")
        except Exception as e:
            logger.exception(f"[phone] attach failed: {e}")
            if sim.get("gnb_address"):
                release_gnb_reservation(sim["gnb_address"])
            with self._lock:
                self.phase = "error"
                self.error = str(e)
            self._step("error", "failed", str(e))
            self._cleanup_runtime()
            self._emit_state()

    def _attach_4g(self, sim: Dict):
        """VoLTE attach: S1AP eNB -> MME, EPS attach with APN=internet,
        second PDN APN=ims, plain GTP-U S1-U tunnels toward the SGW-U,
        then SIP REGISTER over the IMS bearer (same SipPhone as 5G)."""
        try:
            from coresimrunner.integration.integrated_4g_gnb import Integrated4GGNB

            gnb_ip = resolve_gnb_address(sim.get("gnb_address", "auto"),
                                         sim["core_address"])
            sim["gnb_address"] = gnb_ip
            self._step("enb", "running", f"eNB @ {gnb_ip}")
            self._step("s1ap", "running", f"S1 Setup -> MME {sim['core_address']}:36412")
            mcc = sim["mcc"]
            mnc = sim["mnc"]
            # S1AP TAC is 16-bit (4 hex digits); a 5G profile may carry 6.
            tac = self._cfg.get("TAC", "0001")[-4:]
            nci = self._cfg.get_int("GNB_NR_CELL_ID", 1)

            self._gnb = Integrated4GGNB(
                mcc=mcc,
                mnc=mnc,
                enb_name=f"uephone-enb-{self.slot}",
                enb_ip=gnb_ip,
                mme_ip=sim["core_address"],
                mme_port=36412,
                enb_id=self._cfg.get_int("GNB_ID", 513) + self.slot,
                enb_cell_id=nci,
                tac=tac,
                plmn=f"{mcc}{mnc}",
                ki=sim["ki"],
                opc=sim["opc"],
                apn="internet",
                number_of_ues=1,
                start_imsi=sim["imsi"],
            )
            self._gnb.run()
            self._step("enb", "done")

            ue = self._gnb.ues[0] if self._gnb.ues else None
            if ue is None:
                raise RuntimeError("eNB started but no UE was created")
            self._ue = ue

            # EPS attach (default bearer = APN internet)
            self._step("nas", "running", "EPS Attach")
            if not self._wait(lambda: ue.registered or ue.attach_rejected,
                              ATTACH_TIMEOUT):
                raise RuntimeError("EPS attach timed out")
            if ue.attach_rejected:
                raise RuntimeError(f"EPS Attach rejected (EMM cause={ue.attach_reject_cause})")
            self._step("nas", "done", f"IMSI={ue.supi}")

            self._step("pdu_internet", "running", "APN=internet")
            if not self._wait(lambda: (ue.pdn_connected and ue.sgw_teid) or ue.pdn_rejected,
                              ATTACH_TIMEOUT):
                raise RuntimeError("internet PDN connection timed out")
            if ue.pdn_rejected:
                raise RuntimeError(f"internet PDN rejected (ESM cause={ue.pdn_reject_cause})")
            inet_ip = ue.pdn_address_ipv4
            self._step("pdu_internet", "done", f"IP={inet_ip}")

            # Second PDN: APN=ims (PCO requests the P-CSCF address)
            self._step("pdu_ims", "running", "APN=ims")
            self._gnb.send_message(ue.send_pdn_connectivity_request(apn="ims", pti=1))
            ims_ok = self._wait(
                lambda: (len(ue.eps_bearer_identity) >= 2 and len(ue.sgw_teid) >= 2)
                or ue.pdn_rejected,
                30.0) and not ue.pdn_rejected
            # pdn_address_ipv4 is overwritten by the latest Activate Default
            # Bearer -> it holds the IMS PDN address once bearer 2 is up
            ims_ip = ue.pdn_address_ipv4 if ims_ok else None
            if ims_ok:
                self._step("pdu_ims", "done", f"IP={ims_ip}")
            else:
                self._step("pdu_ims", "failed", "IMS PDN not established")

            with self._lock:
                self.session = {
                    "internet": {"ip": inet_ip, "teid": _teid_hex(ue.sgw_teid[0])},
                }
                if ims_ok:
                    self.session["ims"] = {"ip": ims_ip, "teid": _teid_hex(ue.sgw_teid[1])}
                self.phase = "attached"
            self._emit_state()

            # S1-U tunnels toward the SGW-U advertised in the E-RAB setup;
            # local_addr must equal the eNB address the UE advertised in the
            # E-RAB setup responses. Plain GTP-U (no PDU Session Container).
            sgw_inet = _sgw_ip(ue.sgw_gtp_address[0]) or sim["upf_address"]
            self._internet_tunnel = GtpTunnel(
                teid=_teid_int(ue.sgw_teid[0]),
                upf_addr=sgw_inet,
                ue_ip=inet_ip,
                name="internet",
                local_addr=gnb_ip,
                plain=True,
            )
            if ims_ok:
                sgw_ims = _sgw_ip(ue.sgw_gtp_address[1]) or sgw_inet
                self._ims_tunnel = GtpTunnel(
                    teid=_teid_int(ue.sgw_teid[1]),
                    upf_addr=sgw_ims,
                    ue_ip=ims_ip,
                    name="ims",
                    local_addr=gnb_ip,
                    plain=True,
                )
            self._start_traffic_loop()

            # SIP REGISTER over the IMS bearer (identical to the 5G path)
            if ims_ok:
                self._step("sip", "running", "REGISTER via P-CSCF")
                impi = f"{sim['imsi']}@{sim['realm']}"
                impu = f"sip:{sim['imsi']}@{sim['realm']}"
                self._sip = SipPhone(
                    tunnel=self._ims_tunnel,
                    ue_ip=ims_ip,
                    pcscf_addr=sim["pcscf_address"],
                    realm=sim["realm"],
                    impi=impi,
                    impu=impu,
                    msisdn=sim["msisdn"],
                    ki=bytes.fromhex(sim["ki"]),
                    opc=bytes.fromhex(sim["opc"]),
                    on_event=self._on_sip_event,
                    password=sim.get("sip_password", "") or "",
                    auto_answer=bool(sim.get("auto_answer", False)),
                    rat="4g",
                    tac=tac,
                    nci=nci,
                )
                self._sip.register()
            logger.info("[phone] 4G attach complete (ims={} sip={})", ims_ok,
                        "started" if ims_ok else "n/a")
        except Exception as e:
            logger.exception(f"[phone] 4G attach failed: {e}")
            if sim.get("gnb_address"):
                release_gnb_reservation(sim["gnb_address"])
            with self._lock:
                self.phase = "error"
                self.error = str(e)
            self._step("error", "failed", str(e))
            self._cleanup_runtime()
            self._emit_state()

    def _attach_vowifi(self, sim: Dict):
        """VoWiFi attach over untrusted Wi-Fi (3GPP TS 24.302 / TS 33.402):
        pure user-space SWu tunnel (IKEv2 + EAP-AKA + IPsec ESP) to the ePDG,
        APN=ims PDN connection carrying IMS signaling + media to P-CSCF.
        Uses the exact same SIM credentials and SipPhone as 4G VoLTE / 5G VoNR.
        """
        try:
            epdg_ip = sim.get("epdg_address") or sim["core_address"]
            sim["epdg_address"] = epdg_ip
            apn = "ims"
            self._step("swu", "running", f"IKEv2 + EAP-AKA → ePDG {epdg_ip}")
            swu = SwuTunnel(
                epdg_addr=epdg_ip,
                imsi=sim["imsi"],
                ki=bytes.fromhex(sim["ki"]),
                opc=bytes.fromhex(sim["opc"]),
                mcc=sim["mcc"],
                mnc=sim["mnc"],
                apn=apn,
                name=f"vowifi-{self.slot}",
            )
            swu.connect()
            if self._abort_attach.is_set():
                swu.close()
                return
            self._swu_tunnel = swu
            ue_ip = swu.ue_ip
            pcscf = swu.pcscf_addr or sim["pcscf_address"]
            sim["pcscf_address"] = pcscf
            self._step("swu", "done",
                       f"UE={ue_ip} NAT-T={'on' if swu.nat_t else 'off'}")

            # On SWu the ePDG establishes the S2b PDN connection during
            # IKE_AUTH: a single APN=ims session carries IMS signaling + media.
            self._step("pdu_internet", "done", f"APN={apn} IP={ue_ip} via SWu")
            self._step("pdu_ims", "done", f"P-CSCF={pcscf} via SWu")

            with self._lock:
                self.session = {
                    "internet": {"ip": ue_ip, "apn": apn, "epdg": epdg_ip},
                    "ims": {"ip": ue_ip, "pcscf": pcscf, "apn": apn},
                }
                self.phase = "attached"
            # Single user-space ESP tunnel carries both internet and IMS;
            # SipPhone and ping() demultiplex by inner IP protocol/port.
            self._internet_tunnel = swu
            self._ims_tunnel = swu  # type: ignore[assignment]
            self._start_traffic_loop()
            self._emit_state()

            self._step("sip", "running", "REGISTER via P-CSCF")
            impi = f"{sim['imsi']}@{sim['realm']}"
            impu = f"sip:{sim['imsi']}@{sim['realm']}"
            self._sip = SipPhone(
                tunnel=self._ims_tunnel,
                ue_ip=ue_ip,
                pcscf_addr=pcscf,
                realm=sim["realm"],
                impi=impi,
                impu=impu,
                msisdn=sim["msisdn"],
                ki=bytes.fromhex(sim["ki"]),
                opc=bytes.fromhex(sim["opc"]),
                on_event=self._on_sip_event,
                password=sim.get("sip_password", "") or "",
                auto_answer=bool(sim.get("auto_answer", False)),
                rat="vowifi",
            )
            self._sip.register()
            logger.info("[phone] VoWiFi attach complete (ue={} pcscf={})", ue_ip, pcscf)
        except Exception as e:
            logger.exception(f"[phone] VoWiFi attach failed: {e}")
            with self._lock:
                self.phase = "error"
                self.error = str(e)
            self._step("error", "failed", str(e))
            self._cleanup_runtime()
            self._emit_state()

    def _wait(self, cond, timeout: float) -> bool:
        start = time.time()
        while time.time() - start < timeout:
            if self._abort_attach.is_set():
                return False
            if cond():
                return True
            time.sleep(0.3)
        return False

    def _on_sip_event(self, kind: str, data: Dict):
        """Callback from SipPhone (runs in tunnel RX thread)."""
        if kind == "sip":
            with self._lock:
                status = data.get("status")
                phase = data.get("phase")
                if phase == "register":
                    if status == "registered":
                        self.sip_state = "registered"
                        self.sip_error = None
                        self.s_cscf = data.get("s_cscf") or ""
                        self.registered_at = time.time()
                        if self.phase == "attached":
                            self.phase = "ims_registered"
                        self._step("sip", "done", "REGISTER accepted")
                    elif status in ("rejected", "timeout", "auth_failed"):
                        self.sip_state = "failed"
                        reason = data.get("detail") or data.get("reason") or \
                            (f"code={data.get('code')}" if data.get("code") else status)
                        self.sip_error = f"IMS REGISTER failed: {reason}"
                        self._step("sip", "failed", reason)
                    elif status == "retrying":
                        self.sip_state = "registering"
                        self._step("sip", "running",
                                   f"{data.get('detail', 'transient error')} — "
                                   f"retry {data.get('attempt')}/{data.get('total')}")
                    elif status in ("sending", "challenged"):
                        self.sip_state = "registering"
                        if data.get("attempt"):
                            self._step("sip", "running",
                                       f"auth attempt {data['attempt']}/{data.get('total', '?')}")
                    elif status == "auth_retry":
                        self.sip_state = "registering"
                        self._step("sip", "running",
                                   f"403 — retrying credentials "
                                   f"({data.get('attempt')}/{data.get('total', '?')})")
                elif phase == "subscribe":
                    # reg-event SUBSCRIBE/NOTIFY after REGISTER accepted
                    self.sub_state = {"sending": "pending", "active": "active",
                                      "terminated": "terminated",
                                      "rejected": "failed"}.get(status, self.sub_state)
                    if status == "sending":
                        self._step("sip", "running", "SUBSCRIBE (Event: reg)")
                    elif status == "active":
                        self._step("sip", "done",
                                   "REGISTER accepted · reg-event subscribed")
            self._emit("phone_sip", data)
            self._emit_state()
        elif kind == "call":
            with self._lock:
                self.call_state = data.get("state", self.call_state)
                self.call_peer = data.get("peer", self.call_peer)
                if "reason" in data:
                    self.call_end_reason = data.get("reason") or ""
            self._emit("phone_call", data)
            self._emit_state()

    # ────────────────────────── teardown / airplane ON ──────────────────────────

    def _teardown(self):
        """Airplane ON: deregister + close everything. Caller holds lock."""
        if self.phase in ("attaching",):
            self._abort_attach.set()
        self.phase = "detaching" if (self._gnb or self._swu_tunnel or self._sip) else "idle"
        self._emit_state()

        # Hangup + SIP deregister (best effort)
        try:
            if self._sip and self.call_state in ("calling", "ringing", "connected"):
                self._sip.hangup()
        except Exception:
            pass
        try:
            if self._sip:
                self._sip.unregister()
        except Exception:
            pass

        # NAS deregistration (5G Deregistration Request / 4G Detach Request)
        if self._gnb and self._ue and self._ue.registered and \
                (hasattr(self._ue, "send_deregistration_request")
                 or hasattr(self._ue, "send_detach_request")):
            try:
                if hasattr(self._ue, "send_deregistration_request"):
                    msg = self._ue.send_deregistration_request()
                    timeout = DEREGISTER_TIMEOUT
                else:
                    msg = self._ue.send_detach_request()
                    timeout = 3.0
                self._gnb.message_queue.put(msg)
                start = time.time()
                while time.time() - start < timeout:
                    if not self._ue.registered:
                        break
                    time.sleep(0.2)
            except Exception as e:
                logger.warning(f"[phone] deregistration error: {e}")

        self._cleanup_runtime()
        self.airplane = True
        self.phase = "idle"
        self.sip_state = "unregistered"
        self.sip_error = None
        self.s_cscf = ""
        self.sub_state = "none"
        self.call_state = "idle"
        self.call_peer = ""
        self.call_end_reason = ""
        self.session = {}
        self.registered_at = None
        logger.info("[phone] airplane mode ON — phone detached")

    def _cleanup_runtime(self):
        for obj in (self._sip,):
            try:
                if obj:
                    obj.stop()
            except Exception:
                pass
        self._sip = None
        self._stop_traffic.set()
        closed_ids = set()
        for t in (self._internet_tunnel, self._ims_tunnel, self._swu_tunnel):
            try:
                if t and id(t) not in closed_ids:
                    closed_ids.add(id(t))
                    t.close()
            except Exception:
                pass
        self._internet_tunnel = None
        self._ims_tunnel = None
        self._swu_tunnel = None
        try:
            if self._gnb:
                self._gnb.close()
        except Exception as e:
            logger.warning(f"[phone] gNB close error: {e}")
        self._gnb = None
        self._ue = None

    # ────────────────────────── dialer ──────────────────────────

    def dial(self, callee: str) -> Dict:
        with self._lock:
            if not self._sip or self.sip_state != "registered":
                raise RuntimeError("Phone is not IMS-registered")
            self._sip.invite(callee)
        return self.get_state()

    def hangup(self) -> Dict:
        with self._lock:
            if self._sip:
                self._sip.hangup()
        return self.get_state()

    def answer(self) -> Dict:
        """Pick up the ringing incoming call (sends the held 200 OK)."""
        with self._lock:
            if not self._sip or self.call_state != "incoming":
                raise RuntimeError("No incoming call to answer")
            self._sip.answer_call()
        return self.get_state()

    def reject(self) -> Dict:
        """Decline the ringing incoming call (486 Busy Here)."""
        with self._lock:
            if not self._sip or self.call_state != "incoming":
                raise RuntimeError("No incoming call to reject")
            self._sip.reject_call()
        return self.get_state()

    def set_auto_answer(self, enabled: bool) -> Dict:
        """Runtime toggle: answer incoming INVITEs without UI interaction
        (headless/interval-test mode)."""
        with self._lock:
            if self._sip:
                self._sip.auto_answer = bool(enabled)
        return self.get_state()

    def set_mute(self, enabled: bool) -> Dict:
        """Mute/unmute microphone uplink on the active IMS call."""
        with self._lock:
            if self._sip:
                self._sip.set_mute(enabled)
        return self.get_state()

    # ────────────────────────── connectivity probe (ICMP via tunnel) ──────────────────────────

    def ping(self, target: str = "8.8.8.8", timeout: float = 3.0) -> Dict:
        """Send an ICMP echo request from the UE's internet IP through the
        GTP-U tunnel; return {ok, rtt_ms, error}."""
        tunnel = self._internet_tunnel
        if not tunnel:
            return {"ok": False, "error": "no data session"}
        result = {"ok": False, "rtt_ms": None, "error": "timeout"}
        done = threading.Event()
        icmp_id = 0x5241  # 'RA'

        def _rx(pkt: bytes):
            info = _parse_icmp_reply(pkt)
            if info and info["id"] == icmp_id:
                result["ok"] = True
                result["rtt_ms"] = round((time.time() - t0) * 1000, 1)
                result["error"] = None
                done.set()

        t0 = time.time()
        tunnel.add_handler(_rx)
        try:
            pkt = _build_icmp_echo(tunnel.ue_ip, target, icmp_id, seq=1)
            tunnel.send_ip(pkt)
            done.wait(timeout)
        finally:
            try:
                tunnel._handlers.remove(_rx)
            except ValueError:
                pass
        return result

    # ────────────────────────── uplink/downlink traffic ──────────────────────────

    def send_traffic(self, burst: int = 20, target: str = "8.8.8.8",
                     port: int = 33434) -> Dict:
        """Send uplink UDP packets through the internet GTP-U tunnel.

        Each packet is counted by the tunnel; the periodic phone_traffic
        broadcast (every TRAFFIC_INTERVAL) carries the live UL/DL counters
        to the UI. Downlink counters advance when the peer replies (use the
        connectivity ping for a guaranteed UL+DL round trip).
        """
        tunnel = self._internet_tunnel
        if not tunnel:
            return {"ok": False, "sent": 0, "error": "no data session"}
        burst = max(1, min(int(burst or 1), 200))
        sent = 0
        for i in range(burst):
            payload = f"RANtern-traffic seq={i}".encode()
            pkt = build_ipv4_udp(tunnel.ue_ip, target,
                                 30000 + (i % 2000), port, payload)
            try:
                tunnel.send_ip(pkt)
                sent += 1
            except Exception as e:
                logger.warning(f"[phone] traffic send error: {e}")
                break
            time.sleep(0.02)
        logger.info("[phone] uplink traffic burst: {}/{} UDP pkts -> {}:{}",
                    sent, burst, target, port)
        snap = self._traffic_snapshot()
        self._emit("phone_traffic", {"traffic": snap})
        return {"ok": True, "sent": sent, "target": target,
                "traffic": snap}

    def shutdown(self):
        """Graceful shutdown (e.g. on backend exit)."""
        with self._lock:
            self._abort_attach.set()
            self._cleanup_runtime()
            self.airplane = True
            self.phase = "idle"

    def brief(self) -> Dict:
        """One-line summary for the phone list endpoint."""
        with self._lock:
            return {
                "phone_id": self.phone_id,
                "airplane": self.airplane,
                "phase": self.phase,
                "sip_state": self.sip_state,
                "call_state": self.call_state,
                "imsi": self.sim.get("imsi", ""),
                "msisdn": self.sim.get("msisdn", ""),
            }


class PhoneRegistry:
    """Process-wide registry of simulated phones (one per browser tab)."""

    _phones: Dict[str, PhoneSessionManager] = {}
    _lock = threading.Lock()

    @classmethod
    def _alloc_slot(cls) -> int:
        """Lowest free slot starting at UEPHONE_SLOT (set by the Tauri shell
        per window) so independent sidecars in two windows never pick the
        same IMSI index, gNB-ID, or SIP URI."""
        try:
            base = max(0, int(os.environ.get("UEPHONE_SLOT", "0")))
        except ValueError:
            base = 0
        used = {m.slot for m in cls._phones.values()}
        slot = base
        while slot in used:
            slot += 1
        return slot

    @classmethod
    def acquire(cls, phone_id: str) -> PhoneSessionManager:
        """Idempotent: return the existing phone or create a new one."""
        with cls._lock:
            mgr = cls._phones.get(phone_id)
            if mgr is None:
                mgr = PhoneSessionManager(phone_id, cls._alloc_slot())
                cls._phones[phone_id] = mgr
                logger.info(f"[phone] new phone '{phone_id}' (slot {mgr.slot})")
            return mgr

    @classmethod
    def get(cls, phone_id: str) -> Optional[PhoneSessionManager]:
        return cls._phones.get(phone_id)

    @classmethod
    def all(cls) -> List[PhoneSessionManager]:
        return list(cls._phones.values())

    @classmethod
    def release(cls, phone_id: str) -> bool:
        """Detach + remove a phone from the registry."""
        with cls._lock:
            mgr = cls._phones.pop(phone_id, None)
        if mgr is None:
            return False
        mgr.shutdown()
        logger.info(f"[phone] phone '{phone_id}' released")
        return True

    @classmethod
    def shutdown_all(cls):
        for mgr in cls.all():
            try:
                mgr.shutdown()
            except Exception:
                pass


# ────────────────────────── slice / S-NSSAI helpers ──────────────────────────

def _profile_slices(cfg) -> Dict:
    """Parse the profile SLICES key into a dict the UE can embed in NSSAI.

    The SD must be an int for pycrate's SNSSAI encoder; profiles carry it as
    a 6-hex-digit string (e.g. "010203").
    """
    raw = cfg.get("SLICES", "")
    slices = {"SST": 1}
    if raw:
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict) and "SST" in parsed:
                slices = parsed
        except (ValueError, TypeError):
            pass
    sd = slices.get("SD")
    if isinstance(sd, str) and sd:
        try:
            slices["SD"] = int(sd, 16)
        except ValueError:
            slices.pop("SD", None)
    return slices


# ────────────────────────── 4G S1AP raw-value helpers ──────────────────────────

def _sgw_ip(addr) -> Optional[str]:
    """Normalize an S1AP transportLayerAddress (BIT STRING) to an IPv4 str."""
    if addr is None:
        return None
    try:
        if isinstance(addr, tuple):
            addr = addr[0]
        if isinstance(addr, int):
            b = addr.to_bytes((addr.bit_length() + 7) // 8 or 4, "big")
        else:
            b = bytes(addr)
        return ".".join(str(x) for x in b[:4])
    except Exception:
        return None


def _teid_int(teid) -> int:
    """Normalize a GTP-TEID (OCTET STRING bytes / int) to an integer."""
    if isinstance(teid, tuple):
        teid = teid[0]
    if isinstance(teid, bytes):
        return int.from_bytes(teid.rjust(4, b"\x00")[-4:], "big")
    return int(teid)


def _teid_hex(teid) -> str:
    return f"{_teid_int(teid):08x}"


# ────────────────────────── ICMP helpers ──────────────────────────

def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return (~s) & 0xFFFF


def _build_icmp_echo(src_ip: str, dst_ip: str, icmp_id: int, seq: int) -> bytes:
    payload = b"RANtern-phone-ping"
    icmp = struct.pack("!BBHHH", 8, 0, 0, icmp_id, seq) + payload
    icmp = struct.pack("!BBHHH", 8, 0, _checksum(icmp), icmp_id, seq) + payload
    total_len = 20 + len(icmp)
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len,
                         0x2345, 0, 64, 1, 0,
                         bytes(int(x) for x in src_ip.split(".")),
                         bytes(int(x) for x in dst_ip.split(".")))
    ck = _checksum(ip_hdr)
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len,
                         0x2345, 0, 64, 1, ck,
                         bytes(int(x) for x in src_ip.split(".")),
                         bytes(int(x) for x in dst_ip.split(".")))
    return ip_hdr + icmp


def _parse_icmp_reply(pkt: bytes) -> Optional[Dict]:
    if len(pkt) < 28 or (pkt[0] >> 4) != 4 or pkt[9] != 1:
        return None
    ihl = (pkt[0] & 0x0F) * 4
    icmp = pkt[ihl:]
    icmp_type, _code, _ck, icmp_id, _seq = struct.unpack("!BBHHH", icmp[:8])
    if icmp_type != 0:  # echo reply
        return None
    return {"id": icmp_id, "seq": _seq}
