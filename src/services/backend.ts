/**
 * backend.ts — resolves the sidecar backend's base URL.
 *
 * Inside Tauri the Rust shell spawns the Python FastAPI sidecar on a
 * loopback port and exposes it via the `backend_url` command. In plain
 * browser dev (`npm run dev`) the vite proxy forwards /api and /ws, so
 * the base stays empty (same-origin).
 */

let cachedBase: string | null = null;

export function isTauri(): boolean {
  return typeof window !== 'undefined' && '__TAURI__' in window;
}

export async function backendBase(): Promise<string> {
  if (cachedBase !== null) return cachedBase;
  if (isTauri()) {
    try {
      const { invoke } = await import('@tauri-apps/api/tauri');
      cachedBase = await invoke<string>('backend_url');
      return cachedBase;
    } catch (e) {
      console.warn('[backend] tauri invoke failed, falling back to same-origin', e);
    }
  }
  cachedBase = '';
  return cachedBase;
}

export async function apiUrl(path: string): Promise<string> {
  return `${await backendBase()}${path}`;
}

export async function wsUrl(path: string): Promise<string> {
  const base = await backendBase();
  if (!base) {
    const proto = window.location.protocol === 'https:' ? 'wss' : 'ws';
    return `${proto}://${window.location.host}${path}`;
  }
  return base.replace(/^http/, 'ws') + path;
}

/** Poll /api/health until the sidecar answers (it is spawned by Tauri). */
export async function waitForBackend(timeoutMs = 30000): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const r = await fetch(await apiUrl('/api/health'), { cache: 'no-store' });
      if (r.ok) return true;
    } catch {
      /* sidecar not up yet */
    }
    await new Promise((r) => setTimeout(r, 500));
  }
  return false;
}
