# Dialer

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Ubuntu%2020.04%20%26%2022.04-orange.svg)](https://ubuntu.com/)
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
  - LTE (VoLTE) attach and PDN connectivity, plus Wi-Fi (VoWiFi) over SWu (IKEv2 + EAP-AKA + IPsec ESP) with `ims` APN.
  - 3GPP AKA / Milenage authentication (`5G_AKA`, `AKAv1-MD5`) and `IPsec-ESP` (`hmac-sha-1-96` + `aes-cbc`) signaling per TS 33.203.
  - Automatic SWu NAT traversal: raw ESP (IP proto 50) on non-NAT networks and UDP 4500 encapsulation when NAT is detected.
  - AMR-WB / AMR-NB voice codecs with RTCP SR/RR statistics (RTT, jitter, packet loss).
- **Multi-Window & Multi-UE Testing**
  - Each window runs an isolated backend sidecar, allowing multiple SIP extensions (e.g. `1001` and `1002`) or IMS subscribers (UE1 / UE2) to call each other on the same machine.
  - Automatic local gNB N3 IP selection and cross-process GTP-U port reservation.
- **Adaptive Desktop UI**
  - Launches as a compact `460×780` dialer-only window.
  - Maximizing the window expands to a full three-column console (Configuration | Dialer | Registration, Call Session, Media Quality & Signaling Log).

## Installation

### Pre-built Packages (Ubuntu 20.04 / 22.04, amd64)

Download the package matching your Ubuntu release from the [GitHub Releases](https://github.com/hackeryounow/Dialer/releases) page, or use the locally built files in `packaging/dist/`:

| Ubuntu release | Package |
| --- | --- |
| Ubuntu 20.04 | `Dialer_0.1.1_amd64_ubuntu20.04.deb` |
| Ubuntu 22.04 | `Dialer_0.1.1_amd64_ubuntu22.04.deb` |

Install with `apt` so the system dependencies declared in `Depends` are resolved automatically:

```bash
# Ubuntu 20.04
sudo apt install ./Dialer_0.1.1_amd64_ubuntu20.04.deb

# Ubuntu 22.04
sudo apt install ./Dialer_0.1.1_amd64_ubuntu22.04.deb
```

This installs WebKitGTK/GTK, the Python runtime, PyGObject, SCTP, GStreamer plugins, and PulseAudio utilities as needed. Each package also bundles a self-contained Python virtual environment, so **end users do not need `pip`, `python3-pip`, or any manual `pip install`**.

> `sudo dpkg -i` does not resolve dependencies by itself. If you use `dpkg`, run `sudo apt-get install -f` afterward to install any missing system packages.

Launch **Dialer** from your application menu, or run `dialer` in a terminal:

```bash
# Default compact window
dialer

# Open directly into IMS mode with a fixed UE slot (0 = UE1, 1 = UE2)
dialer --mode ims --slot 0
dialer --mode ims --slot 1
```

### Build from Source

#### Prerequisites

- **OS**: Ubuntu 20.04 or 22.04 (x86_64)
- **Toolchains**: Node.js 18+, Rust 1.70+ (`cargo`), Python 3.8+ (3.8 on Ubuntu 20.04, 3.10 on Ubuntu 22.04)
- **System libraries**:

  ```bash
  sudo apt-get update
  sudo apt-get install -y \
    build-essential pkg-config curl wget file ca-certificates git \
    libssl-dev libgtk-3-dev libayatana-appindicator3-dev librsvg2-dev \
    libwebkit2gtk-4.0-dev \
    python3 python3-dev python3-venv python3-gi libsctp-dev \
    gir1.2-gstreamer-1.0 gir1.2-gst-plugins-base-1.0 \
    gstreamer1.0-tools gstreamer1.0-plugins-base gstreamer1.0-plugins-good \
    gstreamer1.0-plugins-bad gstreamer1.0-plugins-ugly gstreamer1.0-libav \
    pulseaudio-utils
  ```

- **Python dependencies for development** (installed into the project venv, not system-wide):

  ```bash
  python3 -m venv packaging/venv
  packaging/venv/bin/python3 -m pip install --upgrade pip
  packaging/venv/bin/python3 -m pip install -r backend/requirements.txt
  VENV_SITE="$(packaging/venv/bin/python3 -c 'import site; print(site.getsitepackages()[0])')"
  echo "/usr/lib/python3/dist-packages" > "$VENV_SITE/dialer_system.pth"
  ```

#### Build Steps

```bash
git clone https://github.com/hackeryounow/Dialer.git
cd Dialer
npm ci

# Development mode (hot-reload frontend + Tauri shell + Python sidecar)
npx tauri dev

# Production build (.deb)
npx tauri build --bundles deb
```

The resulting installer is written to `src-tauri/target/release/bundle/deb/dialer_0.1.1_amd64.deb`.

#### Reproducible Ubuntu 20.04 and 22.04 Packages (Docker)

Use the two-stage build to keep system and Python dependencies in reusable images:

```bash
# Stage 1: build and verify the dependency images (apt + Python venv)
bash packaging/build_deps_images.sh 20.04 22.04

# Stage 2: package using those images; apt/pip are not reinstalled
bash packaging/build_all_debs.sh 20.04 22.04
```

The resulting packages are:

- `packaging/dist/Dialer_0.1.1_amd64_ubuntu20.04.deb`
- `packaging/dist/Dialer_0.1.1_amd64_ubuntu22.04.deb`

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
   - **Core / AMF Address** and **P-CSCF Address** (for **VoWiFi**, set **ePDG Address**; P-CSCF is also learned via SWu Configuration Payload)
   - **IMSI**, **MSISDN**, **Ki / OPc**, **Realm**, and **Network Type** (`5G NR`, `4G LTE`, or `VoWiFi`)
3. Turn off **Airplane Mode** and click **Register to 5G IMS**. The attach progress steps (NGAP/LTE attach or SWu IKEv2/EAP-AKA → PDU/PDN session → SIP REGISTER → reg-event subscription) are shown in real time.
4. Dial the peer's MSISDN (or use the **Call Peer** shortcut) and answer on the remote UE to establish a bidirectional voice call.
5. Maximize the window to monitor live RTP address pairs, RTT, jitter, packet loss, and the SIP signaling log.

### Local VoWiFi Testbed (Open5GS + Osmocom ePDG)

`deploy/vowifi/` contains a Docker Compose testbed adapted from `5gc-deployments/open5gs/vowifi-2.8.1` for local SWu testing on the same host:

- Host port exposure is trimmed: GTP-U `2152` and ePDG ports are **not** published on the host. The ePDG keeps the fixed container IP `172.22.0.41` on `172.22.0.0/24`, so UEs reach it directly over SWu.
- WebUI is exposed on `http://127.0.0.1:9999` (`admin` / `1423`) and PyHSS API on `http://127.0.0.1:8080`.

```bash
# 1. Start the core network + IMS + ePDG
cd deploy/vowifi
docker compose up -d

# 2. Provision 5 test subscribers (IMSIs 460090000000001..5, MSISDN 13300000001..5)
coresimrunner --mode provision --core-network open5gs --count 5 \
  --plmn 46009 --initial-imsi-index 1 \
  --ki 12341234123412341234123412340000 \
  --opc 71a121bb69baf3c0cc53fb5038a0131f \
  --dnn internet --enable-ims \
  --core-address 127.0.0.1 --webui-port 9999 \
  --username admin --password 1423
```

In Dialer, select **VoWiFi** as the Network Type, set **ePDG Address** to `172.22.0.41`, **Realm** to `ims.mnc009.mcc460.3gppnetwork.org`, and use the provisioned IMSI / Ki / OPc / MSISDN.

> **Notes**
> - VoWiFi establishes a single **`ims` APN** PDN connection (`172.29.0.0/16`) over SWu, matching the QCI=1 PCC rule that `coresimrunner` provisions under the `ims` APN. If the UE is forced onto the `internet` APN (QCI=9 only), PCRF rejects the Rx `AUDIO` QoS request and P-CSCF replies `488 Sorry no QoS available`.
> - If `osmoepdg` is restarted, wait ~10 seconds for the SMF's S6b Diameter connection to re-establish before attaching.
> - On a non-NAT local bridge, the UE uses raw ESP (IP proto 50) while keeping IKE on UDP 4500 with a Non-ESP Marker; behind NAT it switches to UDP 4500 ESP encapsulation.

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
│   │   ├── phone_sim/          # IMS SIP UA, IPsec-ESP, GTP-U / SWu tunnels, GStreamer media
│   │   └── sip_client/         # Classic SIP UA and WebRTC/RTP media client
│   └── data/profiles/          # Core network environment profiles
├── deploy/vowifi/              # Local Open5GS + Osmocom ePDG VoWiFi testbed
└── scripts/                    # Headless smoke-test helpers
```

## License

This project is licensed under the [MIT License](LICENSE).
