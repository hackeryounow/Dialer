<script setup lang="ts">
/**
 * App.vue — UEPhone desktop shell.
 *
 * Header carries only the configuration gear (left), the mode switch
 * (centered) and the live environment lamp (right) — the web console's
 * logo/title block is intentionally omitted in the desktop edition.
 *
 * Both panels stay mounted (v-show) so the SIP UA and the phone's
 * signaling log survive mode switches; the header lamp shows the active
 * panel's environment status.
 */
import { computed, onMounted, reactive, ref, watch } from 'vue';
import SipDialerPanel from './components/SipDialerPanel.vue';
import ImsDialerPanel from './components/ImsDialerPanel.vue';
import StatusDot from './components/console/StatusDot.vue';
import Icon from './components/console/Icon.vue';
import { toneFg } from './components/console/kit';
import type { EnvStatus } from './components/console/kit';
import { toasts, toastError } from './services/toast';
import { isTauri } from './services/backend';
import { useBackendHealth } from './composables/useBackendHealth';
import { usePhone } from './composables/usePhone';
import { useResponsive } from './composables/useResponsive';
import { useSip } from './composables/useSip';

type DialMode = 'sip' | 'ims';

// When the sidecar backend comes up (it is spawned by the Tauri shell),
// (re)acquire the simulated phone so the IMS panel syncs its state.
const { backendUp } = useBackendHealth();
const phone = usePhone();
watch(
  backendUp,
  (up, was) => {
    if (up && !was) {
      phone.acquire();
    }
  },
  { immediate: true },
);

const MODE_KEY = 'uephone_mode';
function initialMode(): DialMode {
  const q = new URLSearchParams(window.location.search).get('mode');
  if (q === 'sip' || q === 'ims') return q;
  return (localStorage.getItem(MODE_KEY) as DialMode) === 'sip' ? 'sip' : 'ims';
}
const mode = ref<DialMode>(initialMode());
watch(mode, (m) => {
  localStorage.setItem(MODE_KEY, m);
  advOpen.value = false;
  drawerOpen.value = false;
});

const advOpen = ref(false);
const leftCollapsed = ref(false);
const drawerOpen = ref(false);
const { isNarrow, isMaximized } = useResponsive();

function toggleSettings() {
  if (isNarrow.value && !isMaximized.value) drawerOpen.value = !drawerOpen.value;
  else leftCollapsed.value = !leftCollapsed.value;
}

const sip = useSip();
const showNewMenu = ref(false);
const activeExt = computed(() => (sip.extension.value || sip.sipConfig.extension).trim());

async function openWindow(ext?: string, targetMode: DialMode = 'sip', slot?: number) {
  showNewMenu.value = false;
  try {
    const { invoke } = await import('@tauri-apps/api/tauri');
    await invoke('open_new_window', {
      ext: ext || null,
      mode: targetMode,
      slot: slot ?? null,
    });
  } catch (e: any) {
    toastError(e?.message || 'Failed to open new window');
  }
}

// Show the active SIP account or IMS subscriber in the OS title bar so two
// windows (e.g. 1001/1002 or UE1/UE2) are easy to tell apart in Alt-Tab.
const urlSlot = new URLSearchParams(window.location.search).get('slot');
const activeImsMsisdn = computed(
  () => phone.state.sim?.msisdn || phone.defaults.value?.msisdn || '',
);
watch(
  [activeExt, activeImsMsisdn, mode],
  async ([ext, msisdn, m]) => {
    const title =
      m === 'ims' && msisdn
        ? `Dialer — IMS ${msisdn}`
        : m === 'sip' && ext
          ? `Dialer — ${ext}`
          : urlSlot !== null
            ? `Dialer — IMS UE${Number(urlSlot) + 1}`
            : 'Dialer';
    document.title = title;
    if (isTauri()) {
      try {
        const { getCurrent } = await import('@tauri-apps/api/window');
        await getCurrent().setTitle(title);
      } catch {
        /* best effort */
      }
    }
  },
  { immediate: true },
);

watch([isNarrow, isMaximized], () => {
  drawerOpen.value = false;
});

const DEFAULT_ENV: EnvStatus = { tone: 'amber', title: 'Checking', sub: 'Probing services…' };
const envByMode = reactive<Record<DialMode, EnvStatus>>({
  sip: { ...DEFAULT_ENV },
  ims: { ...DEFAULT_ENV },
});

// Startup diagnostics (desktop shell only): report the sidecar's SIP media
// capability (GStreamer WebRTC/RTP + audio backend) to the process log.
onMounted(async () => {
  console.log('[uephone] app mounted, tauri =', '__TAURI__' in window);
  if (!('__TAURI__' in window)) return;
  try {
    const { invoke } = await import('@tauri-apps/api/tauri');
    const { apiUrl } = await import('./services/backend');
    invoke('client_log', { msg: '[diag] frontend mounted' });
    const r = await fetch(await apiUrl('/api/sip/capabilities'));
    const caps = await r.json();
    invoke('client_log', {
      msg: `[diag] backend SIP media: webrtc=${caps.webrtc} audio=${caps.audio_backend} gst=${caps.gst_version} error=${caps.error ?? 'none'}`,
    });
  } catch {
    /* diagnostics are best-effort */
  }
});
</script>

<template>
  <div class="app-shell">
    <!-- ── console header (no logo/title in the desktop edition) ── -->
    <header class="console-header">
      <div class="header-side header-left">
        <button
          class="gear-btn"
          :class="{ active: isNarrow && !isMaximized ? drawerOpen : !leftCollapsed }"
          :title="isNarrow && !isMaximized ? 'Open configuration settings' : 'Toggle configuration panel'"
          @click="toggleSettings"
        >
          <Icon name="gear" :size="15" />
        </button>

        <div v-if="isTauri()" class="new-win-wrap">
          <button
            class="new-win-btn"
            :class="{ active: showNewMenu }"
            title="Open another SIP window (e.g. 1001 and 1002)"
            @click="showNewMenu = !showNewMenu"
          >
            <Icon name="plus" :size="14" />
            <span class="new-win-label">New Window</span>
            <span class="new-win-caret"><Icon name="chevron-down" :size="12" /></span>
          </button>
          <div v-if="showNewMenu" class="new-win-menu">
            <div class="new-win-title">Open SIP window as…</div>
            <button class="new-win-item" @click="openWindow('1001', 'sip')">
              <Icon name="user" :size="13" />
              <span>Extension 1001</span>
              <span v-if="mode === 'sip' && activeExt === '1001'" class="new-win-tag">current</span>
            </button>
            <button class="new-win-item" @click="openWindow('1002', 'sip')">
              <Icon name="user" :size="13" />
              <span>Extension 1002</span>
              <span v-if="mode === 'sip' && activeExt === '1002'" class="new-win-tag">current</span>
            </button>
            <button class="new-win-item" @click="openWindow(undefined, 'sip')">
              <Icon name="phone" :size="13" />
              <span>Custom extension…</span>
            </button>
            <div class="new-win-title" style="margin-top: 4px; border-top: 1px solid rgba(148,163,184,0.12); padding-top: 8px">
              Open 5G IMS (VoNR) window…
            </div>
            <button class="new-win-item" @click="openWindow(undefined, 'ims', 0)">
              <Icon name="phone" :size="13" />
              <span>IMS UE1 (Slot 0)</span>
            </button>
            <button class="new-win-item" @click="openWindow(undefined, 'ims', 1)">
              <Icon name="phone" :size="13" />
              <span>IMS UE2 (Slot 1)</span>
            </button>
          </div>
        </div>
      </div>

      <!-- mode switch: sliding thumb glides between the two consoles -->
      <div class="mode-switch">
        <span class="mode-thumb" :class="{ ims: mode === 'ims' }" />
        <button
          v-for="m in ['sip', 'ims'] as DialMode[]"
          :key="m"
          class="mode-btn"
          :class="{ active: mode === m }"
          @click="mode = m"
        >
          {{ m === 'sip' ? 'SIP Dialer' : '5G IMS Dialer' }}
        </button>
      </div>

      <!-- environment lamp -->
      <div class="header-side header-right">
        <div class="env-lamp" :title="`${envByMode[mode].title} — ${envByMode[mode].sub}`">
          <StatusDot :tone="envByMode[mode].tone" :size="10" />
          <div class="env-text">
            <div class="env-title" :style="{ color: toneFg(envByMode[mode].tone) }">
              {{ envByMode[mode].title }}
            </div>
            <div class="env-sub">{{ envByMode[mode].sub }}</div>
          </div>
        </div>
      </div>
    </header>

    <!-- ── active console ── -->
    <main class="console-main">
      <SipDialerPanel
        v-show="mode === 'sip'"
        v-model:adv-open="advOpen"
        :left-collapsed="leftCollapsed"
        :drawer-open="!isMaximized && isNarrow && drawerOpen"
        :maximized="isMaximized"
        @env="envByMode.sip = $event"
      />
      <ImsDialerPanel
        v-show="mode === 'ims'"
        v-model:adv-open="advOpen"
        :left-collapsed="leftCollapsed"
        :drawer-open="!isMaximized && isNarrow && drawerOpen"
        :maximized="isMaximized"
        @env="envByMode.ims = $event"
      />
    </main>

    <!-- click-away backdrop for the new-window menu -->
    <div v-if="showNewMenu" class="menu-backdrop" @click="showNewMenu = false" />

    <!-- narrow-screen settings drawer backdrop -->
    <div v-if="!isMaximized && isNarrow && drawerOpen" class="drawer-backdrop" @click="drawerOpen = false" />

    <!-- toast notifications -->
    <div class="toast-wrap">
      <div v-for="t in toasts" :key="t.id" class="toast" :class="t.kind">{{ t.text }}</div>
    </div>
  </div>
</template>

<style scoped>
.app-shell {
  height: 100vh;
  display: flex;
  flex-direction: column;
  padding: 12px 14px 14px;
  gap: 12px;
}
.console-header {
  display: flex;
  align-items: center;
  gap: 16px;
  padding: 8px 18px;
  background: linear-gradient(90deg, rgba(13, 22, 41, 0.92) 0%, rgba(8, 13, 24, 0.75) 100%);
  border: 1px solid var(--card-border);
  border-radius: 12px;
  flex-shrink: 0;
}
.header-side {
  flex: 1;
  display: flex;
  align-items: center;
  min-width: 0;
}
.header-left {
  justify-content: flex-start;
  gap: 8px;
}
.new-win-wrap {
  position: relative;
}
.new-win-btn {
  height: 34px;
  padding: 0 10px;
  border-radius: 8px;
  cursor: pointer;
  border: 1px solid rgba(59, 130, 246, 0.2);
  background: rgba(148, 163, 184, 0.06);
  color: #cbd5e1;
  display: flex;
  align-items: center;
  gap: 5px;
  font-size: 11.5px;
  font-weight: 600;
  white-space: nowrap;
}
.new-win-btn:hover,
.new-win-btn.active {
  color: #00d4ff;
  border-color: rgba(0, 212, 255, 0.35);
}
.new-win-menu {
  position: absolute;
  top: 40px;
  left: 0;
  z-index: 60;
  min-width: 200px;
  padding: 6px;
  border-radius: 10px;
  border: 1px solid var(--card-border);
  background: #0d1629;
  box-shadow: 0 12px 32px rgba(0, 0, 0, 0.5);
}
.new-win-title {
  padding: 4px 8px 6px;
  font-size: 10.5px;
  color: var(--text-mute);
}
.new-win-item {
  width: 100%;
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 7px 8px;
  border: none;
  border-radius: 7px;
  background: transparent;
  color: #e2e8f0;
  font-size: 12px;
  cursor: pointer;
  text-align: left;
}
.new-win-item:hover {
  background: rgba(37, 99, 235, 0.18);
}
.new-win-tag {
  margin-left: auto;
  font-size: 10px;
  color: #4ade80;
}
.menu-backdrop {
  position: fixed;
  inset: 0;
  z-index: 50;
}
.header-right {
  justify-content: flex-end;
  gap: 12px;
}
.mode-switch {
  position: relative;
  display: flex;
  padding: 3px;
  flex-shrink: 0;
  background: rgba(9, 14, 26, 0.8);
  border: 1px solid rgba(59, 130, 246, 0.25);
  border-radius: 10px;
}
.mode-thumb {
  position: absolute;
  top: 3px;
  bottom: 3px;
  left: 3px;
  width: 128px;
  border-radius: 8px;
  background: linear-gradient(135deg, #2563eb, #1d4ed8);
  box-shadow: 0 0 16px rgba(37, 99, 235, 0.45);
  transition: left 0.25s cubic-bezier(0.4, 0, 0.2, 1);
}
.mode-thumb.ims {
  left: 131px;
}
.mode-btn {
  position: relative;
  z-index: 1;
  width: 128px;
  padding: 8px 0;
  border: none;
  cursor: pointer;
  border-radius: 8px;
  background: transparent;
  color: #94a3b8;
  font-size: 12.5px;
  font-weight: 600;
  letter-spacing: 0.2px;
  transition: color 0.25s ease;
}
.mode-btn.active {
  color: #fff;
}
.env-lamp {
  display: flex;
  align-items: center;
  gap: 9px;
}
.env-text {
  min-width: 0;
}
.env-title {
  font-size: 12.5px;
  font-weight: 700;
  white-space: nowrap;
}
.env-sub {
  color: var(--text-mute);
  font-size: 10.5px;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.gear-btn {
  width: 34px;
  height: 34px;
  border-radius: 8px;
  cursor: pointer;
  border: 1px solid rgba(59, 130, 246, 0.2);
  background: rgba(148, 163, 184, 0.06);
  color: #cbd5e1;
  display: flex;
  align-items: center;
  justify-content: center;
}
.gear-btn.active {
  color: #00d4ff;
}
.console-main {
  flex: 1;
  min-height: 0;
}

@media (max-width: 900px) {
  .new-win-label,
  .new-win-caret {
    display: none;
  }
  .new-win-btn {
    width: 34px;
    padding: 0;
    justify-content: center;
  }
}
@media (max-width: 680px) {
  .console-header {
    padding: 8px 12px;
    gap: 10px;
  }
  .env-text {
    display: none;
  }
}
@media (max-width: 420px) {
  .mode-btn,
  .mode-thumb {
    width: 108px;
  }
  .mode-btn {
    font-size: 11.5px;
  }
  .mode-thumb.ims {
    left: 111px;
  }
}
</style>
