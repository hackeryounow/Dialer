// UEPhone — Tauri shell.
//
// Spawns a dedicated Python FastAPI sidecar (5G/4G attach + IMS + SIP
// signalling stack) on a loopback port per window, exposes its URL to the
// frontend via the `backend_url` command, and terminates it when the app
// exits. Each window owns its sidecar so two windows can register different
// SIP extensions (e.g. 1001 and 1002) and call each other. Set
// UEPHONE_REUSE_BACKEND=1 to reuse a manually started dev backend instead.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::Duration;
use tauri::{Manager, RunEvent, State};

const PORT_RANGE: std::ops::Range<u16> = 8765..8785;

#[derive(Default, Clone)]
struct CliOptions {
    ext: Option<String>,
    mode: Option<String>,
    slot: Option<u32>,
}

fn sanitize_ext(raw: &str) -> Option<String> {
    let clean: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(32)
        .collect();
    if clean.is_empty() { None } else { Some(clean) }
}

fn parse_cli_args() -> CliOptions {
    let mut opts = CliOptions::default();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--ext" || arg == "--account" {
            opts.ext = args.next().and_then(|v| sanitize_ext(&v));
        } else if let Some(v) = arg.strip_prefix("--ext=").or_else(|| arg.strip_prefix("--account=")) {
            opts.ext = sanitize_ext(v);
        } else if arg == "--mode" {
            opts.mode = args.next();
        } else if let Some(v) = arg.strip_prefix("--mode=") {
            opts.mode = Some(v.to_string());
        } else if arg == "--slot" {
            opts.slot = args.next().and_then(|v| v.parse::<u32>().ok());
        } else if let Some(v) = arg.strip_prefix("--slot=") {
            opts.slot = v.parse::<u32>().ok();
        }
    }
    opts
}

struct BackendState {
    port: u16,
    /// None when reusing an externally started backend
    child: Mutex<Option<Child>>,
}

#[tauri::command]
fn backend_url(state: State<'_, BackendState>) -> String {
    format!("http://127.0.0.1:{}", state.port)
}

/// Frontend diagnostics relayed to the process stdout (useful in dev).
#[tauri::command]
fn client_log(msg: String) {
    println!("[webview] {msg}");
}

/// Open another UEPhone window as an independent process (with its own
/// sidecar) so a second SIP extension can be registered alongside this one.
#[tauri::command]
fn open_new_window(
    ext: Option<String>,
    mode: Option<String>,
    slot: Option<u32>,
) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut cmd = Command::new(exe);
    if let Some(ext) = ext.as_deref().and_then(sanitize_ext) {
        cmd.arg("--ext").arg(ext);
    }
    cmd.arg("--mode").arg(mode.unwrap_or_else(|| "sip".to_string()));
    if let Some(slot) = slot {
        cmd.arg("--slot").arg(slot.to_string());
    }
    cmd.spawn()
        .map_err(|e| format!("failed to open new window: {e}"))?;
    Ok(())
}

fn port_free(port: u16) -> bool {
    TcpListener::bind(("127.0.0.1", port)).is_ok()
}

/// Minimal blocking GET /api/health (avoids pulling in an HTTP client).
fn health_ok(port: u16) -> bool {
    let Ok(mut s) = TcpStream::connect(("127.0.0.1", port)) else {
        return false;
    };
    let _ = s.set_read_timeout(Some(Duration::from_millis(800)));
    let _ = s.set_write_timeout(Some(Duration::from_millis(800)));
    let req = format!(
        "GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        port
    );
    if s.write_all(req.as_bytes()).is_err() {
        return false;
    }
    let mut buf = String::new();
    let _ = s.read_to_string(&mut buf);
    buf.contains("\"status\":\"ok\"") || buf.contains("\"status\": \"ok\"")
}

/// Locate the Python backend directory.
fn backend_dir(app: &tauri::AppHandle) -> Option<PathBuf> {
    // Production: bundled as a Tauri resource. A `../backend` resource path
    // is materialised under `<resource_dir>/_up_/backend` by the bundler.
    if let Some(res) = app.path_resolver().resource_dir() {
        for candidate in [res.join("backend"), res.join("_up_").join("backend")] {
            if candidate.join("api").join("main.py").exists() {
                return Some(candidate);
            }
        }
    }
    // Development: <repo>/backend next to src-tauri
    let dev = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..").join("backend");
    if let Ok(dev) = dev.canonicalize() {
        if dev.join("api").join("main.py").exists() {
            return Some(dev);
        }
    }
    None
}

/// Locate the Python interpreter. Production packages bundle a self-contained
/// venv (`packaging/venv`) so target machines need no `pip install`. Never
/// canonicalize `venv/bin/python3` itself: resolving its symlink would point
/// back to the system interpreter and lose the virtual environment.
fn python_executable(app: &tauri::AppHandle) -> PathBuf {
    if let Some(res) = app.path_resolver().resource_dir() {
        for candidate in [
            res.join("packaging").join("venv").join("bin").join("python3"),
            res.join("_up_").join("packaging").join("venv").join("bin").join("python3"),
        ] {
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    let dev_venv = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("packaging")
        .join("venv")
        .join("bin")
        .join("python3");
    if dev_venv.is_file() {
        return dev_venv;
    }
    PathBuf::from("python3")
}

fn spawn_backend(app: &tauri::AppHandle, slot_hint: Option<u32>) -> BackendState {
    // 1. Optional dev mode: reuse a manually started backend when explicitly
    // requested. Normal launches always get a dedicated sidecar so multiple
    // windows never share (and overwrite) the same SIP registration.
    if std::env::var("UEPHONE_REUSE_BACKEND").as_deref() == Ok("1") {
        for port in PORT_RANGE {
            if !port_free(port) && health_ok(port) {
                println!("[uephone] reusing backend already running on port {port}");
                return BackendState {
                    port,
                    child: Mutex::new(None),
                };
            }
        }
    }

    // 2. Spawn our own sidecar on the first free port.
    let Some(dir) = backend_dir(app) else {
        eprintln!("[uephone] backend directory not found — IMS features unavailable");
        return BackendState {
            port: PORT_RANGE.start,
            child: Mutex::new(None),
        };
    };
    let python = python_executable(app);
    for port in PORT_RANGE {
        if !port_free(port) {
            continue;
        }
        let slot = slot_hint.unwrap_or(port.saturating_sub(PORT_RANGE.start) as u32);
        let spawned = Command::new(&python)
            .args([
                "-m",
                "uvicorn",
                "api.main:app",
                "--host",
                "127.0.0.1",
                "--port",
                &port.to_string(),
            ])
            .current_dir(&dir)
            .env("PYTHONUNBUFFERED", "1")
            .env("UEPHONE_SLOT", slot.to_string())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .spawn();
        match spawned {
            Ok(child) => {
                println!(
                    "[uephone] backend spawned on port {port} (pid {}, UEPHONE_SLOT={slot})",
                    child.id()
                );
                return BackendState {
                    port,
                    child: Mutex::new(Some(child)),
                };
            }
            Err(e) => {
                eprintln!("[uephone] failed to spawn backend: {e}");
                break;
            }
        }
    }
    BackendState {
        port: PORT_RANGE.start,
        child: Mutex::new(None),
    }
}

fn kill_backend(app: &tauri::AppHandle) {
    let state: State<BackendState> = app.state();
    let lock_result = state.child.lock();
    if let Ok(mut guard) = lock_result {
        if let Some(mut child) = guard.take() {
            let _ = child.kill();
            let _ = child.wait();
            println!("[uephone] backend stopped");
        }
    }
}

fn main() {
    let cli = parse_cli_args();
    let mut context = tauri::generate_context!();
    if let Some(win) = context.config_mut().tauri.windows.get_mut(0) {
        let mut query = Vec::new();
        if let Some(ext) = &cli.ext {
            query.push(format!("ext={ext}"));
            win.title = format!("Dialer — {ext}");
        }
        if let Some(mode) = &cli.mode {
            query.push(format!("mode={mode}"));
        }
        if let Some(slot) = cli.slot {
            query.push(format!("slot={slot}"));
            if cli.mode.as_deref() == Some("ims") {
                win.title = format!("Dialer — IMS UE{}", slot + 1);
            }
        }
        if !query.is_empty() {
            win.url = tauri::WindowUrl::App(format!("index.html?{}", query.join("&")).into());
        }
    }

    let cli_slot = cli.slot;
    tauri::Builder::default()
        .setup(move |app| {
            let state = spawn_backend(&app.handle(), cli_slot);
            let instance_idx = state.port.saturating_sub(PORT_RANGE.start);
            // Launch in the compact dialer-only window; maximizing expands
            // to the full three-column console (handled by the frontend).
            if let Some(window) = app.get_window("main") {
                if let Ok(Some(monitor)) = window.current_monitor() {
                    let scale = monitor.scale_factor();
                    let screen_w = monitor.size().width as f64 / scale;
                    let screen_h = monitor.size().height as f64 / scale;
                    let w = 460.0_f64.min((screen_w - 24.0).max(400.0));
                    let h = 780.0_f64.min((screen_h - 48.0).max(600.0));
                    let _ = window.set_size(tauri::Size::Logical(tauri::LogicalSize::new(w, h)));
                }
                let _ = window.center();
                // Cascade additional windows so the new one is visible.
                if instance_idx > 0 {
                    if let Ok(Some(monitor)) = window.current_monitor() {
                        let scale = monitor.scale_factor();
                        if let Ok(pos) = window.outer_position() {
                            let offset = (instance_idx as f64 * 36.0 * scale) as i32;
                            let _ = window.set_position(tauri::Position::Physical(
                                tauri::PhysicalPosition::new(pos.x + offset, pos.y + offset),
                            ));
                        }
                    }
                }
            }
            app.manage(state);
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![backend_url, client_log, open_new_window])
        .build(context)
        .expect("error while building the UEPhone application")
        .run(|app_handle, event| {
            if matches!(event, RunEvent::ExitRequested { .. } | RunEvent::Exit) {
                kill_backend(app_handle);
            }
        });
}
