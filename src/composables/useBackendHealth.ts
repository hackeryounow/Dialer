/**
 * useBackendHealth.ts — polls the sidecar's /api/health and exposes the
 * result as a shared reactive flag (drives the header lamp / offline UI).
 */
import { ref } from 'vue';
import { apiUrl } from '../services/backend';

const backendUp = ref(false);
const checked = ref(false);
let started = false;

async function probe() {
  try {
    const r = await fetch(await apiUrl('/api/health'), { cache: 'no-store' });
    backendUp.value = r.ok;
  } catch {
    backendUp.value = false;
  } finally {
    checked.value = true;
  }
}

export function useBackendHealth() {
  if (!started) {
    started = true;
    probe();
    setInterval(probe, 5000);
  }
  return { backendUp, checked, reprobe: probe };
}
