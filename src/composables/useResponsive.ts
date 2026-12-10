/**
 * useResponsive.ts — shared viewport breakpoints for the adaptive console grid.
 *
 * Normal (compact) launch: single-column dialer only; configuration opens
 * as a drawer via the gear button. Maximized (or manually widened >=1180px):
 * full three-column console (configuration | dialer | status & log).
 */
import { ref } from 'vue';

const narrowMql = window.matchMedia('(max-width: 859px)');
const isNarrow = ref(narrowMql.matches);
const isMaximized = ref(false);
let maxTrackingStarted = false;

narrowMql.addEventListener('change', (e) => {
  isNarrow.value = e.matches;
});

function initMaximizedTracking() {
  if (maxTrackingStarted) return;
  maxTrackingStarted = true;
  if (!('__TAURI__' in window)) return;
  import('@tauri-apps/api/window')
    .then(async ({ getCurrent }) => {
      const win = getCurrent();
      const sync = async () => {
        try {
          isMaximized.value = await win.isMaximized();
        } catch {
          /* window closing */
        }
      };
      await sync();
      await win.onResized(sync);
      await win.onMoved(sync);
      await win.onFocusChanged(sync);
    })
    .catch(() => {
      /* browser dev mode */
    });
}

export function useResponsive() {
  initMaximizedTracking();
  return { isNarrow, isMaximized };
}
