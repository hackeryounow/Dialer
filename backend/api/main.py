"""
UEPhone sidecar backend — FastAPI entry point.

Trimmed-down CoreSimRunner API exposing only what the desktop dialer needs:
  · /api/health            — liveness probe (the Tauri shell polls this)
  · /api/phones/*          — simulated-phone control surface (attach/dial/…)
  · /ws                    — event hub (phone_state / phone_attach / phone_sip /
                             phone_call / phone_traffic broadcasts)

Run with: python3 -m uvicorn api.main:app --host 127.0.0.1 --port 8765
"""

import asyncio
import os
import sys
import json
from contextlib import asynccontextmanager

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from loguru import logger

# Ensure backend/ is on the Python path so both `api` and `coresimrunner`
# are importable regardless of the process working directory.
_BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _BACKEND_DIR not in sys.path:
    sys.path.insert(0, _BACKEND_DIR)

from api.ws import ws_hub  # noqa: E402
from api.routes import phone, sip_client  # noqa: E402


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup / shutdown lifecycle."""
    ws_hub.set_loop(asyncio.get_running_loop())
    yield
    # Shutdown: stop backend SIP UA and detach all simulated phones
    try:
        from coresimrunner.sip_client.manager import SipClientManager
        SipClientManager.get().shutdown()
    except Exception:
        pass
    try:
        from coresimrunner.phone_sim.manager import PhoneRegistry
        PhoneRegistry.shutdown_all()
    except Exception:
        pass


app = FastAPI(
    title="UEPhone API",
    description="Desktop IMS dialer sidecar (5G/4G attach + IMS + SIP)",
    version="0.1.0",
    lifespan=lifespan,
)

# CORS — the Tauri webview origin (http(s)://tauri.localhost) differs from
# the loopback API origin, so keep this permissive for the local sidecar.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(phone.router, prefix="/api", tags=["Phone"])
app.include_router(sip_client.router, prefix="/api", tags=["SIP Client"])


@app.get("/api/health")
async def health_check():
    return {"status": "ok", "service": "UEPhone"}


# WebSocket endpoint — event hub + client pings
@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    await ws_hub.connect(websocket)
    try:
        while True:
            data = await websocket.receive_text()
            if data == "ping":
                await websocket.send_text("pong")
                continue
            # Handle SIP-related JSON messages (call tracking, presence)
            try:
                msg = json.loads(data)
                msg_type = msg.get("type")
                payload = msg.get("data", {})
                if msg_type and msg_type.startswith(("sip_", "call_")):
                    ws_hub.handle_sip_message(websocket, msg_type, payload)
            except json.JSONDecodeError:
                pass
    except WebSocketDisconnect:
        await ws_hub.disconnect(websocket)


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=int(os.environ.get("UEPHONE_PORT", "8765")))
