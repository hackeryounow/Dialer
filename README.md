# Dialer

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Ubuntu%2020.04%2B-orange.svg)](https://ubuntu.com/)
[![Tauri](https://img.shields.io/badge/Tauri-v1-24C8DB.svg)](https://tauri.app/)
[![Vue 3](https://img.shields.io/badge/Vue-3-42B883.svg)](https://vuejs.org/)
[![GStreamer](https://img.shields.io/badge/Media-GStreamer-336791.svg)](https://gstreamer.freedesktop.org/)

Dialer is a lightweight Linux softphone for testing voice calls. It can register with SIP servers such as Asterisk and FreeSWITCH, place outgoing calls, and answer incoming calls. It also supports IMS registration and voice call testing over LTE (VoLTE), 5G (VoNR), and Wi-Fi (VoWiFi).

The application combines a Vue 3 + Tauri desktop interface with a local Python (FastAPI) sidecar. All SIP/IMS signaling and RTP media are processed natively on the host using GStreamer, providing real microphone capture, speaker playback, IPsec-ESP security, and live call-quality metrics without relying on browser WebRTC support.

<p align="center">
  <img src="docs/images/ims-dialer-compact.png" alt="Dialer IMS Dialer compact window" width="360">
</p>

## Features

- **SIP Softphone**
  - Register and place/receive voice calls against Asterisk, FreeSWITCH, and standard SIP servers.
  - Supports WebSocket (WebRTC DTLS-SRTP), UDP, and TCP transports.
  - In-call controls: mute, hold/resume, DTMF keypad, and hang-up.
- **IMS & Cellular Voice Testing**
  - 5G Standalone (VoNR) registration, PDU session establishment, and dedicated QoS flow (QFI) setup.
  - LTE (VoLTE) attach and PDN connectivity, plus Wi-Fi (VoWiFi) IMS registration.
  - 3GPP AKA / Milenage authentication (`5G_AKA`, `AKAv1-MD5`) and `IPsec-ESP` (`hmac-sha-1-96` + `aes-cbc`) signaling per TS 33.203.
  - AMR-WB / AMR-NB voice codecs with RTCP SR/RR statistics (RTT, jitter, packet loss).
- **Multi-Window & Multi-UE Testing**
  - Each window runs an isolated backend sidecar, allowing multiple SIP extensions (e.g. `1001` and `1002`) or IMS subscribers (UE1 / UE2) to call each other on the same machine.
  - Automatic local gNB N3 IP selection and cross-process GTP-U port reservation.
- **Adaptive Desktop UI**
  - Launches as a compact `460×780` dialer-only window.
  - Maximizing the window expands to a full three-column console (Configuration | Dialer | Registration, Call Session, Media Quality & Signaling Log).

## Installation

### Pre-built Package (Ubuntu 20.04+ / amd64)

1. Download the latest `.deb` package from the [GitHub Releases](https://github.com/hackeryounow/Dialer/releases) page (e.g. `Dialer_0.1.0_amd64_ubuntu20.04.deb`).
2. Install the package:

   ```bash
   sudo dpkg -i Dialer_0.1.0_amd64_ubuntu20.04.deb
   # If any system dependencies are missing:
   sudo apt-get install -f
   ```

3. Launch **Dialer** from your application menu, or run `dialer` in a terminal:

   ```bash
   # Default compact window
   dialer

   # Open directly into IMS mode with a fixed UE slot (0 = UE1, 1 = UE2)
   dialer --mode ims --slot 0
   dialer --mode ims --slot 1
   ```

### Build from Source

#### Prerequisites

- **OS**: Ubuntu 20.04 or newer (x86_64)
- **Toolchains**: Node.js 18+, Rust 1.70+ (`cargo`), Python 3.8+
- **System libraries**:

  ```bash
  sudo apt-get update
  sudo apt-get install -y \
    build-essential curl wget file libssl-dev libgtk-3-dev \
    libayatana-appindicator3-dev librsvg2-dev libwebkit2gtk-4.0-dev \
    python3 python3-pip python3-gi \
    gir1.2-gstreamer-1.0 gir1.2-gst-plugins-base-1.0 \
    gstreamer1.0-tools gstreamer1.0-plugins-base gstreamer1.0-plugins-good \
    gstreamer1.0-plugins-bad gstreamer1.0-plugins-ugly gstreamer1.0-libav \
    libsctp-dev pulseaudio-utils
  ```

- **Python dependencies**:

  ```bash
  pip3 install -r backend/requirements.txt
  ```

#### Build Steps

```bash
git clone https://github.com/hackeryounow/Dialer.git
cd Dialer
npm install

# Development mode (hot-reload frontend + Tauri shell + Python sidecar)
npx tauri dev

# Production build (.deb and .AppImage)
npx tauri build --bundles deb
```

The resulting installer is written to `src-tauri/target/release/bundle/deb/dialer_0.1.0_amd64.deb`.

> **Note**: `Cargo.toml` patches `wry` with the in-tree copy under `src-tauri/vendor/wry` to enable WebRTC / `getUserMedia` permission handling on WebKitGTK. Keep this directory intact when building.

## Usage

### SIP Dialer

1. Select **SIP Dialer** in the top bar.
2. Enter your SIP server URL (`ws://host:8089/ws`, `udp://host:5060`, or `tcp://host:5060`), account/extension, password, and display name.
3. Click **Register SIP**. Once registered, enter a destination number and press the green call button.
4. To test two local extensions (e.g. `1001` ↔ `1002`), click **+ → New Window**, register the second account in the new window, and dial across them.

### IMS Dialer (VoNR / VoLTE / VoWiFi)

1. Select **IMS Dialer** in the top bar (or open **+ → IMS UE1 (Slot 0)** and **IMS UE2 (Slot 1)** in two windows).
2. Click the gear icon (or maximize the window) to review **IMS UE Settings**:
   - **Core / AMF Address** and **P-CSCF Address**
   - **IMSI**, **MSISDN**, **Ki / OPc**, **Realm**, and **Network Type** (`5G NR` or `4G LTE`)
3. Turn off **Airplane Mode** and click **Register to 5G IMS**. The attach progress steps (NGAP/LTE attach → PDU/PDN session → SIP REGISTER → reg-event subscription) are shown in real time.
4. Dial the peer's MSISDN (or use the **Call Peer** shortcut) and answer on the remote UE to establish a bidirectional voice call.
5. Maximize the window to monitor live RTP address pairs, RTT, jitter, packet loss, and the SIP signaling log.

## Configuration Profiles

Core network presets are stored in `backend/data/profiles/*.env`:

| Profile | Description |
| --- | --- |
| `local-vonr.env` | Local 5GC + IMS testbed (Open5GS / Kamailio / PyHSS) |
| `local-volte.env` | Local LTE EPC + VoLTE testbed |
| `free5gc.env` | free5GC core network preset |
| `n6gcore.env` | N6GCore testbed preset |
| `default.env` | Default template |

Each window derives its subscriber index (`INITIAL_IMSI_INDEX + slot`) and gNB ID from its slot so multiple UEs can attach concurrently without IMSI or GTP-U port collisions.

## Project Structure

```text
Dialer/
├── docs/images/                # Application screenshots
├── src/                        # Vue 3 + TypeScript frontend
│   ├── components/             # SIP / IMS panels and console UI kit
│   ├── composables/            # Phone, SIP, responsive layout, and health state
│   ├── services/               # REST / WebSocket clients and toast notifications
│   └── styles/                 # Console theme and responsive grid
├── src-tauri/                  # Rust Tauri v1 shell (sidecar lifecycle, multi-window)
│   └── vendor/wry/             # Patched WebKitGTK WebRTC backend
├── backend/                    # Python FastAPI sidecar
│   ├── api/                    # REST routes and WebSocket event hub
│   ├── coresimrunner/
│   │   ├── integration/        # 5G gNB/UE (NGAP) and 4G eNB/UE (S1AP) simulation
│   │   ├── phone_sim/          # IMS SIP UA, IPsec-ESP, GTP-U tunnel, GStreamer VoNR
│   │   └── sip_client/         # Classic SIP UA and WebRTC/RTP media client
│   └── data/profiles/          # Core network environment profiles
└── scripts/                    # Headless smoke-test helpers
```

## License

This project is licensed under the [MIT License](LICENSE).
