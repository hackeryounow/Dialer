/**
 * usePhone.ts — REST + WebSocket wiring for the app's simulated phone.
 *
 * Module-level singleton: the desktop app owns a single phone instance
 * (fixed id, kept in localStorage so an app restart re-attaches to the
 * same backend phone). State survives panel/mode switches and live
 * updates arrive over the shared /ws hub as events carrying phone_id:
 *   phone_state, phone_attach, phone_sip, phone_call, phone_traffic
 */
import { computed, reactive, ref } from 'vue';
import {
  acquirePhone,
  getPhoneState,
  setPhoneAirplane,
  phoneDial,
  phoneHangup,
  phoneAnswer,
  phoneReject,
  phoneMute,
  phonePing,
  phoneTraffic,
} from '../services/api';
import type { PhoneSimConfig } from '../services/api';
import { subscribeWs } from '../services/ws';

export interface PhoneTrafficCounters {
  tx_packets: number;
  tx_bytes: number;
  rx_packets: number;
  rx_bytes: number;
  last_tx: number;
  last_rx: number;
}

export interface AttachStep {
  step: string;
  status: string;
  detail?: string;
  ts: number;
}

export interface PhoneCallRtp {
  tx: number;
  rx: number;
  peer: string;
  local: string;
  codec: string;
  jitter_ms: number;
  loss_pct: number;
  rtt_ms: number | null;
  audio_in?: string;
  audio_out?: string;
  mic_peak_db?: number | null;
  mic_rms_db?: number | null;
  mic_silent?: boolean;
  muted?: boolean;
  engine?: string;
}

export interface PhoneState {
  airplane: boolean;
  phase: 'idle' | 'attaching' | 'attached' | 'ims_registered' | 'detaching' | 'error';
  error: string | null;
  sim: {
    imsi?: string;
    msisdn?: string;
    mcc?: string;
    mnc?: string;
    core_address?: string;
    pcscf_address?: string;
    epdg_address?: string;
    upf_address?: string;
    realm?: string;
    rat?: string;
  };
  session: {
    internet?: { ip: string; teid?: string; apn?: string; epdg?: string };
    ims?: { ip: string; teid?: string; pcscf?: string; apn?: string };
  };
  sip_state: 'unregistered' | 'registering' | 'registered' | 'failed';
  sip_error?: string | null;
  s_cscf?: string;
  registered_at?: number | null;
  sub_state?: 'none' | 'pending' | 'active' | 'terminated' | 'failed';
  call_state: 'idle' | 'calling' | 'ringing' | 'incoming' | 'connected' | 'ended';
  call_peer: string;
  call_end_reason?: string;
  call_rtp?: PhoneCallRtp | null;
  attach_progress: AttachStep[];
  traffic: Record<string, PhoneTrafficCounters>;
}

export interface PhoneDefaults extends PhoneSimConfig {
  realm?: string;
  profile?: string;
}

const EMPTY_STATE: PhoneState = {
  airplane: true,
  phase: 'idle',
  error: null,
  sim: {},
  session: {},
  sip_state: 'unregistered',
  sub_state: 'none',
  call_state: 'idle',
  call_peer: '',
  call_end_reason: '',
  attach_progress: [],
  traffic: {},
};

function getAppPhoneId(): string {
  // Per-window identity: sessionStorage is isolated per webview/tab (unlike
  // localStorage), so two IMS windows in a shared-backend browser session
  // never attach to the same phone. An explicit ?slot= / ?phone= URL param
  // pins the id so a reload re-attaches to the same backend phone.
  const params = new URLSearchParams(window.location.search);
  const pin = (params.get('phone') || params.get('slot') || '').replace(/[^A-Za-z0-9_-]/g, '');
  const KEY = 'uephone.phoneId';
  try {
    let id = sessionStorage.getItem(KEY);
    if (pin) {
      id = `p-ue-${pin}`.slice(0, 64);
      sessionStorage.setItem(KEY, id);
    }
    if (!id) {
      const rnd = typeof crypto !== 'undefined' && crypto.randomUUID
        ? crypto.randomUUID().replace(/-/g, '').slice(0, 12)
        : Math.random().toString(36).slice(2, 14);
      id = `p-${rnd}`;
      sessionStorage.setItem(KEY, id);
    }
    return id;
  } catch {
    return pin ? `p-ue-${pin}`.slice(0, 64) : 'p-default';
  }
}

// ── singleton state ──────────────────────────────────────────────
const phoneId = getAppPhoneId();
const state = reactive<PhoneState>({ ...EMPTY_STATE });
const defaults = ref<PhoneDefaults>({});
const busy = ref(false);
const acquired = ref(false);
let initialized = false;

function applyState(patch: Partial<PhoneState>) {
  Object.assign(state, patch);
}

async function acquire() {
  try {
    const r = await acquirePhone(phoneId);
    defaults.value = r?.defaults || {};
    applyState({ ...EMPTY_STATE, ...(r?.state || {}) });
    acquired.value = true;
  } catch (e) {
    console.warn('[phone] acquire failed (backend down?)', e);
  }
}

function init() {
  if (initialized) return;
  initialized = true;

  subscribeWs((type, data) => {
    if (!data || data.phone_id !== phoneId) return;
    if (type === 'phone_state') {
      applyState(data);
    } else if (type === 'phone_attach') {
      const steps = state.attach_progress.filter((s) => s.step !== data.step);
      state.attach_progress = [...steps, data];
    } else if (type === 'phone_sip') {
      if (data.phase === 'register') {
        if (data.status === 'registered') state.sip_state = 'registered';
        else if (data.status === 'rejected') state.sip_state = 'failed';
        else if (['sending', 'challenged', 'retrying', 'auth_retry'].includes(data.status))
          state.sip_state = 'registering';
      } else if (data.phase === 'subscribe') {
        if (data.status === 'sending') state.sub_state = 'pending';
        else if (data.status === 'active') state.sub_state = 'active';
        else if (data.status === 'terminated') state.sub_state = 'terminated';
        else if (data.status === 'rejected') state.sub_state = 'failed';
      }
    } else if (type === 'phone_call') {
      if (data.state !== undefined) state.call_state = data.state;
      if (data.peer !== undefined) state.call_peer = data.peer;
      if (data.reason !== undefined) state.call_end_reason = data.reason;
    } else if (type === 'phone_traffic') {
      if (data.traffic) state.traffic = data.traffic;
      if (data.call_rtp !== undefined) state.call_rtp = data.call_rtp;
    }
  });

  acquire();
}

async function toggleAirplane(enabled: boolean, sim?: PhoneSimConfig) {
  busy.value = true;
  try {
    const r = await setPhoneAirplane(phoneId, enabled, sim);
    applyState(r);
    return r;
  } finally {
    busy.value = false;
  }
}

async function dial(callee: string) {
  const r = await phoneDial(phoneId, callee);
  applyState(r);
}

async function hangup() {
  const r = await phoneHangup(phoneId);
  applyState(r);
}

async function answer() {
  const r = await phoneAnswer(phoneId);
  applyState(r);
}

async function reject() {
  const r = await phoneReject(phoneId);
  applyState(r);
}

async function mute(enabled: boolean) {
  const r = await phoneMute(phoneId, enabled);
  applyState(r);
}

async function ping(target?: string) {
  return phonePing(phoneId, target) as Promise<{ ok: boolean; rtt_ms: number | null; error?: string | null }>;
}

async function sendTraffic(burst?: number, target?: string) {
  const r = await phoneTraffic(phoneId, burst, target);
  if (r?.traffic) state.traffic = r.traffic;
  return r as { ok: boolean; sent: number; error?: string };
}

async function refresh() {
  try {
    const r = await getPhoneState(phoneId);
    applyState({ ...EMPTY_STATE, ...r });
  } catch {
    /* backend unreachable */
  }
}

// UL/DL activity flags for the status-bar arrows (re-evaluated on traffic events)
const trafficTick = ref(0);
subscribeWs((type) => {
  if (type === 'phone_traffic') trafficTick.value++;
});
const txActive = computed(() => {
  trafficTick.value;
  const now = Date.now() / 1000;
  return Object.values(state.traffic || {}).some((c) => now - c.last_tx < 2.0);
});
const rxActive = computed(() => {
  trafficTick.value;
  const now = Date.now() / 1000;
  return Object.values(state.traffic || {}).some((c) => now - c.last_rx < 2.0);
});

export function usePhone() {
  init();
  return {
    phoneId,
    state,
    defaults,
    busy,
    acquired,
    txActive,
    rxActive,
    acquire,
    toggleAirplane,
    dial,
    hangup,
    answer,
    reject,
    mute,
    ping,
    sendTraffic,
    refresh,
  };
}
