/**
 * useSip.ts — app-wide SIP softphone state backed by the local Python sidecar.
 *
 * Module-level singleton: the SIP UA lives in the FastAPI backend (UDP/TCP/
 * WebSocket signalling + GStreamer RTP / WebRTC DTLS-SRTP audio), so calls
 * work even on Ubuntu 20.04's WebKitGTK 2.38 which lacks RTCPeerConnection.
 * The UI talks to /api/sip/* and subscribes to /ws events:
 *   sip_client_state / sip_client_call / sip_client_rtp / sip_client_log
 */
import { reactive, ref, watch } from 'vue';
import {
  sipAnswer,
  sipDial,
  sipGetLogs,
  sipGetState,
  sipHangup,
  sipHold,
  sipMute,
  sipRegister,
  sipReject,
  sipUnregister,
} from '../services/api';
import type { SipBackendRtp, SipBackendState } from '../services/api';
import { subscribeWs } from '../services/ws';

export interface SipConfig {
  websocketUrl: string;
  extension: string;
  password: string;
  displayName: string;
}

export interface CallMetrics {
  jitter: number;
  rtt: number;
  packetLoss: number;
  packetsSent: number;
  packetsReceived: number;
  bytesSent: number;
  bytesReceived: number;
}

export type CallStatus =
  | 'idle' | 'calling' | 'ringing' | 'connected' | 'ended' | 'incoming' | 'on-hold';

export interface SipLogEntry {
  level: string;
  message: string;
  time: string;
}

const STORAGE_KEY = 'uephone_sip_config';
const ACCOUNT_KEY_PREFIX = 'uephone_sip_account:';

const defaultMetrics: CallMetrics = {
  jitter: 0, rtt: 0, packetLoss: 0,
  packetsSent: 0, packetsReceived: 0,
  bytesSent: 0, bytesReceived: 0,
};

function readSaved(key: string): any {
  try {
    const raw = localStorage.getItem(key);
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

function loadConfig(): SipConfig {
  const fallback: SipConfig = {
    websocketUrl: 'ws://127.0.0.1:8089/ws',
    extension: '1001',
    password: '',
    displayName: 'Dialer',
  };
  const parsed = readSaved(STORAGE_KEY);
  if (!parsed) return fallback;
  let ext = String(parsed.extension || '');
  if (!ext && parsed.uri) {
    const m = String(parsed.uri).match(/sip:([^@]+)@/);
    ext = m ? m[1] : '';
  }
  const cfg: SipConfig = {
    websocketUrl: parsed.websocketUrl || fallback.websocketUrl,
    extension: ext || fallback.extension,
    password: parsed.password || '',
    displayName: parsed.displayName || fallback.displayName,
  };
  // A window opened with ?ext=1002 uses that account's own saved profile so
  // two windows (e.g. 1001 and 1002) never clobber each other's credentials.
  const urlExt = new URLSearchParams(window.location.search).get('ext')?.trim() || '';
  if (urlExt) cfg.extension = urlExt;
  if (cfg.extension) {
    const acct = readSaved(`${ACCOUNT_KEY_PREFIX}${cfg.extension}`);
    if (acct) {
      if (acct.websocketUrl) cfg.websocketUrl = acct.websocketUrl;
      if (acct.password !== undefined) cfg.password = acct.password;
      if (acct.displayName) cfg.displayName = acct.displayName;
    } else if (urlExt && urlExt !== ext) {
      cfg.password = '';
    }
  }
  return cfg;
}

// ── singleton state ──────────────────────────────────────────────
const sipConfig = reactive<SipConfig>(loadConfig());
const isRegistered = ref(false);
const isRegistering = ref(false);
const registrationError = ref<string | null>(null);
const extension = ref('');
const contactUri = ref('');
const registeredAt = ref<number | null>(null);
const registerExpires = ref(600);
const connectionStatus = ref<'disconnected' | 'connecting' | 'connected'>('disconnected');
const uaLive = ref(false);

const callStatus = ref<CallStatus>('idle');
const callDuration = ref(0);
const incomingCall = ref<any | null>(null);
const incomingFrom = ref<string | null>(null);
const currentCall = ref<any | null>(null);

const rtpMetrics = reactive<CallMetrics>({ ...defaultMetrics });
const mediaInfo = reactive({
  codec: '',
  localAddr: '',
  remoteAddr: '',
  audioBackend: '',
});
const sipLogs = reactive<SipLogEntry[]>([]);

let callTimer: ReturnType<typeof setInterval> | null = null;
let callStartTime: number | null = null;
let registerInProgress = false;
let syncStarted = false;

function addLog(level: string, message: string) {
  sipLogs.push({ level, message, time: new Date().toLocaleTimeString() });
  if (sipLogs.length > 100) sipLogs.splice(0, sipLogs.length - 100);
}

watch(sipConfig, (v) => {
  localStorage.setItem(STORAGE_KEY, JSON.stringify(v));
  const ext = v.extension.trim();
  if (ext) {
    localStorage.setItem(`${ACCOUNT_KEY_PREFIX}${ext}`, JSON.stringify(v));
  }
}, { deep: true });

function stopCallTimer() {
  if (callTimer) clearInterval(callTimer);
  callTimer = null;
  callStartTime = null;
  callDuration.value = 0;
}

function startCallTimer(connectedAtSec?: number | null) {
  const anchor = connectedAtSec ? connectedAtSec * 1000 : (callStartTime || Date.now());
  callStartTime = anchor;
  const tick = () => {
    if (callStartTime) callDuration.value = Math.max(0, Math.floor((Date.now() - callStartTime) / 1000));
  };
  tick();
  if (callTimer) clearInterval(callTimer);
  callTimer = setInterval(tick, 1000);
}

function resetCallState() {
  callStatus.value = 'idle';
  currentCall.value = null;
  incomingCall.value = null;
  incomingFrom.value = null;
  stopCallTimer();
  Object.assign(rtpMetrics, defaultMetrics);
  Object.assign(mediaInfo, { codec: '', localAddr: '', remoteAddr: '', audioBackend: '' });
}

function applyRtp(stats: SipBackendRtp | null | undefined) {
  if (!stats) {
    Object.assign(rtpMetrics, defaultMetrics);
    Object.assign(mediaInfo, { codec: '', localAddr: '', remoteAddr: '', audioBackend: '' });
    return;
  }
  rtpMetrics.jitter = stats.jitter || 0;
  rtpMetrics.rtt = stats.rtt || 0;
  rtpMetrics.packetLoss = stats.packet_loss || 0;
  rtpMetrics.packetsSent = stats.packets_sent || 0;
  rtpMetrics.packetsReceived = stats.packets_received || 0;
  rtpMetrics.bytesSent = stats.bytes_sent || 0;
  rtpMetrics.bytesReceived = stats.bytes_received || 0;
  mediaInfo.codec = stats.codec || '';
  mediaInfo.localAddr = stats.local_addr || '';
  mediaInfo.remoteAddr = stats.remote_addr || '';
  mediaInfo.audioBackend = stats.audio_backend || '';
}

function applyCall(data: {
  state: CallStatus;
  peer: string;
  direction: 'outbound' | 'inbound' | '';
  connected_at?: number | null;
}) {
  const prev = callStatus.value;
  callStatus.value = data.state;
  if (data.state === 'incoming') {
    incomingFrom.value = data.peer;
    incomingCall.value = { peer: data.peer, direction: 'inbound', backend: true };
    currentCall.value = null;
    stopCallTimer();
  } else if (data.state === 'idle' || data.state === 'ended') {
    currentCall.value = null;
    incomingCall.value = null;
    incomingFrom.value = null;
    stopCallTimer();
  } else {
    currentCall.value = { peer: data.peer, direction: data.direction, backend: true };
    incomingCall.value = null;
    incomingFrom.value = null;
    if (data.state === 'connected') {
      if (prev !== 'connected' && prev !== 'on-hold') {
        startCallTimer(data.connected_at);
      }
    } else {
      stopCallTimer();
    }
  }
}

function applyState(s: SipBackendState) {
  isRegistered.value = s.registered;
  isRegistering.value = s.registering;
  if (!s.registering) registerInProgress = false;
  registrationError.value = s.registration_error;
  extension.value = s.extension || '';
  contactUri.value = s.contact_uri || '';
  registeredAt.value = s.registered_at ? s.registered_at * 1000 : null;
  registerExpires.value = s.expires || 600;
  connectionStatus.value = s.connection_status;
  uaLive.value = s.connection_status === 'connected';

  if (s.call_state === 'idle' && callStatus.value !== 'idle') {
    resetCallState();
  } else if (s.call_state !== 'idle') {
    applyCall({
      state: s.call_state,
      peer: s.call_peer,
      direction: s.call_direction,
      connected_at: s.connected_at,
    });
  }
  applyRtp(s.media);
}

function handleWsEvent(type: string, data: any) {
  switch (type) {
    case 'sip_client_log':
      addLog(data.level || 'info', data.message || '');
      break;
    case 'sip_client_state':
      applyState(data as SipBackendState);
      break;
    case 'sip_client_call':
      applyCall(data);
      break;
    case 'sip_client_rtp':
      applyRtp(data as SipBackendRtp);
      break;
    default:
      break;
  }
}

function startBackendSync() {
  if (syncStarted) return;
  syncStarted = true;
  subscribeWs(handleWsEvent);

  // Hydrate current state + recent logs (covers window reload mid-call)
  sipGetState()
    .then((s) => applyState(s))
    .catch(() => { /* sidecar still starting */ });
  sipGetLogs()
    .then((r) => {
      if (sipLogs.length === 0 && r.logs?.length) {
        for (const l of r.logs.slice(-80)) {
          sipLogs.push({ level: l.level, message: l.message, time: l.time });
        }
      }
    })
    .catch(() => { /* best effort */ });

  // Periodic state reconciliation in case a WS frame was missed during reconnect
  setInterval(() => {
    sipGetState()
      .then((s) => applyState(s))
      .catch(() => {
        connectionStatus.value = 'disconnected';
        uaLive.value = false;
      });
  }, 5000);
}

async function register(ext?: string, password?: string, _domainOverride?: string) {
  const serverUrl = sipConfig.websocketUrl.trim();
  let rawExt = ext ? ext.trim() : sipConfig.extension.trim();
  const sipMatch = rawExt.match(/sip:([^@;>]+)@/);
  if (sipMatch) rawExt = sipMatch[1];
  const explicitPass = password !== undefined ? password : (sipConfig.password || '');

  if (!serverUrl || !rawExt || !explicitPass) {
    registrationError.value = 'Server URL, extension and password are required';
    return;
  }
  if (registerInProgress) return;

  registerInProgress = true;
  isRegistering.value = true;
  registrationError.value = null;
  connectionStatus.value = 'connecting';
  addLog('info', `Registering sip:${rawExt} via ${serverUrl} …`);

  try {
    const s = await sipRegister({
      server_url: serverUrl,
      extension: rawExt,
      password: explicitPass,
      display_name: sipConfig.displayName || rawExt,
    });
    applyState(s);
    if (!s.registered && s.registration_error) {
      addLog('error', s.registration_error);
    }
  } catch (err: any) {
    registerInProgress = false;
    isRegistering.value = false;
    connectionStatus.value = 'disconnected';
    uaLive.value = false;
    const msg = err?.message || 'Registration failed';
    registrationError.value = msg;
    addLog('error', msg);
  }
}

async function unregister() {
  registerInProgress = false;
  try {
    await sipUnregister();
  } catch (err: any) {
    addLog('warning', err?.message || 'Unregister failed');
  }
  resetCallState();
  isRegistered.value = false;
  isRegistering.value = false;
  extension.value = '';
  contactUri.value = '';
  registeredAt.value = null;
  connectionStatus.value = 'disconnected';
  uaLive.value = false;
}

async function makeCall(target: string) {
  if (!isRegistered.value) {
    addLog('error', 'Not registered — cannot make call');
    return;
  }
  if (callStatus.value !== 'idle') return;
  const normalizedTarget = target.trim();
  if (!normalizedTarget) return;
  if (normalizedTarget === extension.value || normalizedTarget === sipConfig.extension.trim()) {
    registrationError.value = `Cannot call your own extension (${normalizedTarget})`;
    return;
  }
  try {
    registrationError.value = null;
    applyState(await sipDial(normalizedTarget));
  } catch (err: any) {
    registrationError.value = err?.message || 'Call failed';
    addLog('error', `Call failed: ${registrationError.value}`);
  }
}

async function answerCall() {
  try {
    registrationError.value = null;
    applyState(await sipAnswer());
  } catch (e: any) {
    registrationError.value = e?.message || 'Answer failed';
    addLog('error', `Answer failed: ${registrationError.value}`);
  }
}

async function hangupCall() {
  try {
    await sipHangup();
  } catch (e: any) {
    addLog('warning', e?.message || 'Hangup failed');
  }
  resetCallState();
}

async function rejectCall() {
  try {
    await sipReject();
  } catch (e: any) {
    addLog('warning', e?.message || 'Reject failed');
  }
  resetCallState();
}

async function muteAudio() {
  try {
    await sipMute(true);
  } catch (e: any) {
    addLog('warning', e?.message || 'Mute failed');
  }
}

async function unmuteAudio() {
  try {
    await sipMute(false);
  } catch (e: any) {
    addLog('warning', e?.message || 'Unmute failed');
  }
}

async function holdCall() {
  try {
    applyState(await sipHold(true));
  } catch (e: any) {
    addLog('warning', e?.message || 'Hold failed');
  }
}

async function unholdCall() {
  try {
    applyState(await sipHold(false));
  } catch (e: any) {
    addLog('warning', e?.message || 'Resume failed');
  }
}

export function useSip() {
  startBackendSync();

  return {
    sipConfig,
    isRegistered,
    isRegistering,
    registrationError,
    extension,
    contactUri,
    registeredAt,
    registerExpires,
    connectionStatus,
    uaLive,
    callStatus,
    callDuration,
    incomingCall,
    incomingFrom,
    currentCall,
    rtpMetrics,
    mediaInfo,
    sipLogs,
    register,
    unregister,
    makeCall,
    answerCall,
    hangupCall,
    rejectCall,
    muteAudio,
    unmuteAudio,
    holdCall,
    unholdCall,
    addLog,
    /** true while registered AND the backend SIP transport is connected */
    get sipOnline() {
      return isRegistered.value && connectionStatus.value === 'connected' && uaLive.value;
    },
  };
}
