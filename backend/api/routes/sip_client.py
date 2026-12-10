"""Backend SIP softphone REST surface (/api/sip/*).

Replaces in-webview JsSIP/WebRTC: the Python sidecar owns SIP signalling
(UDP/TCP/WebSocket) and GStreamer audio (classic RTP + WebRTC DTLS-SRTP).
Real-time updates are broadcast over /ws as:
  sip_client_state / sip_client_call / sip_client_rtp / sip_client_log
"""

from typing import Optional

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from starlette.concurrency import run_in_threadpool

from coresimrunner.sip_client.manager import SipClientManager, media_capabilities

router = APIRouter()


class SipRegisterRequest(BaseModel):
    server_url: str
    extension: str
    password: str
    display_name: Optional[str] = "UEPhone"


class SipProbeRequest(BaseModel):
    server_url: str


class SipDialRequest(BaseModel):
    callee: str


class SipMuteRequest(BaseModel):
    muted: bool


class SipHoldRequest(BaseModel):
    held: bool


def _call(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except TimeoutError as e:
        raise HTTPException(status_code=504, detail=str(e) or "SIP operation timed out")
    except RuntimeError as e:
        raise HTTPException(status_code=409, detail=str(e))


@router.get("/sip/state")
async def sip_state():
    mgr = SipClientManager.get()
    return await run_in_threadpool(mgr.state)


@router.get("/sip/logs")
async def sip_logs():
    mgr = SipClientManager.get()
    return {"logs": mgr.logs()}


@router.get("/sip/capabilities")
async def sip_capabilities():
    return media_capabilities()


@router.post("/sip/probe")
async def sip_probe(req: SipProbeRequest):
    mgr = SipClientManager.get()
    try:
        return await mgr.probe(req.server_url)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.post("/sip/register")
async def sip_register(req: SipRegisterRequest):
    mgr = SipClientManager.get()
    return await run_in_threadpool(
        _call, mgr.register,
        req.server_url, req.extension, req.password, req.display_name or "UEPhone",
    )


@router.post("/sip/unregister")
async def sip_unregister():
    mgr = SipClientManager.get()
    return await run_in_threadpool(_call, mgr.unregister)


@router.post("/sip/dial")
async def sip_dial(req: SipDialRequest):
    if not req.callee.strip():
        raise HTTPException(status_code=400, detail="callee is required")
    mgr = SipClientManager.get()
    return await run_in_threadpool(_call, mgr.dial, req.callee.strip())


@router.post("/sip/hangup")
async def sip_hangup():
    mgr = SipClientManager.get()
    return await run_in_threadpool(_call, mgr.hangup)


@router.post("/sip/answer")
async def sip_answer():
    mgr = SipClientManager.get()
    return await run_in_threadpool(_call, mgr.answer)


@router.post("/sip/reject")
async def sip_reject():
    mgr = SipClientManager.get()
    return await run_in_threadpool(_call, mgr.reject)


@router.post("/sip/mute")
async def sip_mute(req: SipMuteRequest):
    mgr = SipClientManager.get()
    return await run_in_threadpool(_call, mgr.set_muted, req.muted)


@router.post("/sip/hold")
async def sip_hold(req: SipHoldRequest):
    mgr = SipClientManager.get()
    return await run_in_threadpool(_call, mgr.set_held, req.held)
