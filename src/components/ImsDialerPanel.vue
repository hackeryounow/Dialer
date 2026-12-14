<script setup lang="ts">
/**
 * ImsDialerPanel.vue — the simulated 5G/4G/VoWiFi phone console
 * (NGAP/S1AP/SWu attach, GTP-U/ESP user plane, IMS VoNR/VoLTE/VoWiFi dialing).
 *
 * Console layout:
 *   Left   : Configuration (IMS UE settings) + Server Status
 *   Center : phone mockup with the circular keypad
 *   Right  : IMS Registration Status + Call Session + Media Quality + Log
 */
import { computed, reactive, ref, watch, onUnmounted } from 'vue';
import ConsoleCard from './console/ConsoleCard.vue';
import Pill from './console/Pill.vue';
import KvRow from './console/KvRow.vue';
import CfgField from './console/CfgField.vue';
import AdvRow from './console/AdvRow.vue';
import ServerRow from './console/ServerRow.vue';
import MediaTiles from './console/MediaTiles.vue';
import LogConsole from './console/LogConsole.vue';
import DialPanel from './console/DialPanel.vue';
import KeypadScreen from './console/KeypadScreen.vue';
import InCallScreen from './console/InCallScreen.vue';
import Icon from './console/Icon.vue';
import { logTime, fmtDuration } from './console/kit';
import type { EnvStatus, LogEntry, Tone } from './console/kit';
import { usePhone } from '../composables/usePhone';
import { useBackendHealth } from '../composables/useBackendHealth';
import { useRingback } from '../composables/useRingback';
import { subscribeWs } from '../services/ws';
import { toastError, toastInfo, toastSuccess, toastWarning } from '../services/toast';
import type { PhoneSimConfig } from '../services/api';

const props = withDefaults(
  defineProps<{
    advOpen: boolean;
    leftCollapsed: boolean;
    drawerOpen: boolean;
    maximized?: boolean;
  }>(),
  { maximized: false },
);
const emit = defineEmits<{
  (e: 'update:advOpen', v: boolean): void;
  (e: 'env', v: EnvStatus): void;
}>();

const { state, defaults, busy, txActive, rxActive, toggleAirplane, dial, hangup, answer, reject, mute } =
  usePhone();
const { backendUp, checked: backendChecked } = useBackendHealth();

// ── SIM config (per-window slot + profile, prefilled from profile defaults) ──
// Keyed by slot & profile so UE1 and UE2 windows never overwrite each other's
// IMSI/MSISDN, and switching profiles (e.g. local-volte -> local-vonr) does
// not resurrect stale core addresses / PLMNs from an older profile.
const urlParams = new URLSearchParams(window.location.search);
const urlSlot = urlParams.get('slot');
const slotTag = urlSlot !== null ? `slot-${urlSlot}` : 'win';
let simStorageKey = `uephone_sim_v2:${slotTag}`;
const sim = reactive<PhoneSimConfig & { realm?: string }>({});
let loadedForProfile = '';

function loadSimForProfile(d: typeof defaults.value) {
  if (!d.imsi || loadedForProfile === (d.profile || '')) return;
  loadedForProfile = d.profile || '';
  simStorageKey = `uephone_sim_v2:${d.profile || 'default'}:${slotTag}`;
  let saved: Record<string, any> | null = null;
  try {
    const raw = localStorage.getItem(simStorageKey);
    if (raw) saved = JSON.parse(raw);
  } catch {
    /* ignore */
  }
  for (const k of Object.keys(sim)) delete (sim as any)[k];
  Object.assign(sim, d, saved || {});
  // Keep manual MCC/MNC overrides from storage; otherwise derive from IMSI
  if (!saved?.mcc || !saved?.mnc) {
    sim.mcc = (sim.imsi || d.imsi || '').slice(0, 3);
    sim.mnc = (sim.imsi || d.imsi || '').slice(3, 5);
  }
  if (!saved?.upf_address) {
    sim.upf_address = sim.core_address;
  }
  if (!saved?.epdg_address) {
    sim.epdg_address = sim.core_address;
  }
  if (!saved?.realm) {
    const im = (sim.imsi || d.imsi || '').slice(0, 5);
    sim.realm = `ims.mnc${parseInt(im.slice(3, 5) || '0', 10).toString().padStart(3, '0')}.mcc${im.slice(0, 3)}.3gppnetwork.org`;
  }
}

watch(defaults, (d) => loadSimForProfile(d), { immediate: true, deep: true });

// Auto-extract MCC (digits 1-3) and MNC (digits 4-5) when the IMSI PLMN
// prefix changes; manual edits in Advanced settings remain untouched.
watch(
  () => sim.imsi,
  (val, oldVal) => {
    if (!loadedForProfile) return;
    const digits = (val || '').replace(/\D/g, '');
    if (digits.length >= 5 && digits.slice(0, 5) !== (oldVal || '').slice(0, 5)) {
      sim.mcc = digits.slice(0, 3);
      sim.mnc = digits.slice(3, 5);
      sim.realm = `ims.mnc${parseInt(digits.slice(3, 5), 10).toString().padStart(3, '0')}.mcc${digits.slice(0, 3)}.3gppnetwork.org`;
    }
  },
);

// UPF N3 automatically follows the Core address (still manually overridable).
watch(
  () => sim.core_address,
  (val, oldVal) => {
    if (!loadedForProfile) return;
    if (val && val !== oldVal) {
      sim.upf_address = val;
      if (!sim.epdg_address || sim.epdg_address === oldVal) sim.epdg_address = val;
    }
  },
);
watch(
  sim,
  (v) => {
    if (loadedForProfile) localStorage.setItem(simStorageKey, JSON.stringify(v));
  },
  { deep: true },
);

const [number, identity] = [ref(''), ref('UE (IMSI)')];
const logs = ref<LogEntry[]>([]);

// ── signaling log: collect this phone's WS events ──
const ATTACH_LABELS: Record<string, string> = {
  gnb: 'gNB setup',
  ngap: 'NGSetup → AMF',
  enb: 'eNB setup',
  s1ap: 'S1Setup → MME',
  swu: 'SWu · IKEv2/EAP-AKA → ePDG',
  sip: 'IMS REGISTER',
};

function attachLabel(step: string): string {
  const rat = state.sim.rat || sim.rat;
  const fourG = rat === '4g';
  const wifi = rat === 'vowifi';
  if (step === 'nas') return fourG ? 'NAS Attach' : 'NAS Registration';
  if (step === 'pdu_internet') return wifi ? 'PDN · ims (SWu)' : fourG ? 'PDN · internet' : 'PDU · internet';
  if (step === 'pdu_ims') return fourG || wifi ? 'IMS · P-CSCF' : 'PDU · ims';
  return ATTACH_LABELS[step] || step;
}

function pushLog(level: LogEntry['level'], msg: string) {
  logs.value = [...logs.value.slice(-99), { time: logTime(), level, message: msg }];
}

const unsubWs = subscribeWs((type, data) => {
  if (!data || data.phone_id !== usePhone().phoneId) return;
  if (type === 'phone_attach') {
    const label = attachLabel(data.step);
    const detail = data.detail ? ` — ${data.detail}` : '';
    if (data.status === 'done') pushLog('success', `${label} ✓${detail}`);
    else if (data.status === 'failed') pushLog('error', `${label} failed${detail}`);
    else pushLog('info', `${label} …${detail}`);
  } else if (type === 'phone_sip') {
    if (data.phase === 'register') {
      if (data.status === 'sending') pushLog('info', 'Sending IMS REGISTER to P-CSCF');
      else if (data.status === 'challenged') pushLog('info', '401 Unauthorized — computing RES*');
      else if (data.status === 'retrying')
        pushLog('warning', `IMS REGISTER transient failure${data.detail ? ` (${data.detail})` : ''} — retry ${data.attempt}/${data.total}`);
      else if (data.status === 'registered') pushLog('success', '200 OK (IMS Registered)');
      else if (data.status === 'rejected')
        pushLog('error', `IMS REGISTER rejected${data.detail ? ` (${data.detail})` : ''}`);
    } else if (data.phase === 'subscribe') {
      if (data.status === 'sending') pushLog('info', 'REG-EVENT SUBSCRIBE sent');
      else if (data.status === 'active') pushLog('success', 'NOTIFY active (reg-event)');
      else if (data.status === 'terminated') pushLog('info', 'reg-event subscription terminated');
      else if (data.status === 'rejected') pushLog('error', 'reg-event SUBSCRIBE rejected');
    }
  } else if (type === 'phone_call') {
    const peer = data.peer || '';
    if (data.state === 'calling') pushLog('info', `INVITE ${peer}`);
    else if (data.state === 'ringing') pushLog('info', '180 Ringing');
    else if (data.state === 'incoming') pushLog('info', `Incoming INVITE from ${peer}`);
    else if (data.state === 'connected') pushLog('success', '200 OK (Call established) — RTP media up');
    else if (data.state === 'ended')
      pushLog('info', `BYE (Call ended${data.reason ? `: ${data.reason}` : ''})`);
  } else if (type === 'phone_state') {
    if (data.error) pushLog('error', `Attach error: ${data.error}`);
  }
});
onUnmounted(unsubWs);

// ── derived state ──
const activeRat = computed(() => state.sim.rat || sim.rat || '5g');
const is4g = computed(() => activeRat.value === '4g');
const isVowifi = computed(() => activeRat.value === 'vowifi');
const ratShort = computed(() => (isVowifi.value ? 'Wi-Fi' : is4g.value ? '4G' : '5G'));
const authLabel = computed(() =>
  isVowifi.value ? 'EAP-AKA (SWu)' : is4g.value ? 'EPS AKA' : '5G AKA',
);
const attached = computed(() => state.phase === 'attached' || state.phase === 'ims_registered');
const imsRegistered = computed(() => state.sip_state === 'registered');

// Header environment lamp
watch(
  [backendChecked, backendUp, imsRegistered, attached],
  () => {
    if (!backendChecked.value) emit('env', { tone: 'amber', title: 'Checking', sub: 'Probing sidecar backend…' });
    else if (!backendUp.value) emit('env', { tone: 'red', title: 'Offline', sub: 'Backend not running' });
    else if (imsRegistered.value) emit('env', { tone: 'green', title: 'Connected', sub: `${ratShort.value} Core & IMS Ready` });
    else if (attached.value) emit('env', { tone: 'amber', title: 'Core Ready', sub: 'IMS not registered' });
    else emit('env', { tone: 'amber', title: 'Ready', sub: 'UE not attached' });
  },
  { immediate: true },
);

// ── registration timestamp → "Expires In" countdown (IMS EXPIRES=3600) ──
const regAt = ref<number | null>(null);
watch(
  [imsRegistered, () => state.registered_at],
  ([r, at]) => {
    if (r) {
      regAt.value = at ? at * 1000 : regAt.value ?? Date.now();
    } else {
      regAt.value = null;
    }
  },
  { immediate: true },
);
const nowTick = ref(0);
const tickTimer = setInterval(() => nowTick.value++, 1000);
onUnmounted(() => clearInterval(tickTimer));

const expiresLeft = computed(() => {
  nowTick.value;
  return regAt.value !== null
    ? Math.max(0, 3600 - Math.floor((Date.now() - regAt.value) / 1000))
    : null;
});
const regTimeStr = computed(() =>
  regAt.value !== null
    ? new Date(regAt.value).toLocaleString('sv-SE').replace('T', ' ').slice(0, 19)
    : '-',
);

// ── call timer + ringback ──
const callStart = ref<number | null>(null);
const elapsed = ref(0);
const inCall = computed(
  () =>
    state.call_state === 'calling' ||
    state.call_state === 'ringing' ||
    state.call_state === 'connected',
);
const incoming = computed(() => state.call_state === 'incoming');
useRingback(computed(() => inCall.value || incoming.value));

watch(
  () => state.call_state,
  (cs) => {
    if (cs === 'connected' && callStart.value === null) callStart.value = Date.now();
    if (!inCall.value && cs !== 'ended') {
      callStart.value = null;
      elapsed.value = 0;
    }
  },
);
let callTimer: ReturnType<typeof setInterval> | null = null;
watch(callStart, (cs) => {
  if (callTimer) clearInterval(callTimer);
  callTimer = null;
  if (cs !== null) {
    callTimer = setInterval(() => {
      elapsed.value = Math.floor((Date.now() - cs) / 1000);
    }, 500);
  }
});
onUnmounted(() => {
  if (callTimer) clearInterval(callTimer);
});

// ── live IMS media bitrate from the traffic counters ──
const prevSnap = reactive({ ts: 0, rx: 0 });
const bitrate = ref(0);
watch(
  () => state.traffic,
  (traffic) => {
    const ims = traffic?.ims;
    const now = Date.now();
    if (ims && prevSnap.ts) {
      const dt = (now - prevSnap.ts) / 1000;
      if (dt > 0.4) {
        const db = ims.rx_bytes - prevSnap.rx;
        if (db >= 0) bitrate.value = Math.round((db * 8) / dt / 1000);
        prevSnap.ts = now;
        prevSnap.rx = ims.rx_bytes;
      }
    } else if (ims) {
      prevSnap.ts = now;
      prevSnap.rx = ims.rx_bytes;
    } else {
      prevSnap.ts = 0;
      prevSnap.rx = 0;
    }
  },
  { deep: true },
);
const mediaActive = computed(() => {
  nowTick.value;
  const now = Date.now() / 1000;
  return Object.values(state.traffic || {}).some((c) => now - c.last_rx < 2 || now - c.last_tx < 2);
});

// ── actions ──
async function handleRegister() {
  try {
    if (attached.value) {
      await toggleAirplane(true);
      toastSuccess('Deregistered — airplane mode ON');
    } else {
      await toggleAirplane(false, { ...sim });
      const target = sim.rat === 'vowifi' ? 'Wi-Fi (SWu)' : sim.rat === '4g' ? '4G' : '5G';
      toastInfo(`Attaching to ${target} core…`);
    }
  } catch (e: any) {
    toastError(String(e?.message || e));
  }
}

async function handleDial() {
  if (!number.value) return;
  if (!imsRegistered.value) {
    toastWarning('IMS not registered — dialing unavailable');
    return;
  }
  try {
    await dial(number.value);
  } catch (e: any) {
    toastError(String(e?.message || e));
  }
}

const isMuted = ref(false);
async function toggleMute() {
  isMuted.value = !isMuted.value;
  try {
    await mute(isMuted.value);
  } catch (e: any) {
    isMuted.value = !isMuted.value;
    toastError(String(e?.message || e));
  }
}
watch(
  () => state.call_state,
  (cs) => {
    if (cs === 'idle' || cs === 'ended') isMuted.value = false;
  },
);

// Quick-dial peers: the two provisioned lab subscribers (…0001 / …0002)
const peerMsisdn = computed(() => {
  const base = defaults.value.msisdn || sim.msisdn || '';
  if (!/^\d{11}$/.test(base)) return '';
  const mine = (sim.msisdn || base).slice(-1);
  return base.slice(0, -1) + (mine === '1' ? '2' : '1');
});
const myMsisdnShort = computed(() => (sim.msisdn || defaults.value.msisdn || '').slice(-4));
function quickDial(target: string) {
  number.value = target;
  handleDial();
}

// ── identity / IMPU derivation ──
const simImsi = computed(() => state.sim?.imsi || sim.imsi || defaults.value.imsi || '');
const simMsisdn = computed(() => state.sim?.msisdn || sim.msisdn || defaults.value.msisdn || '');
const simRealm = computed(
  () => state.sim?.realm || (sim as any).realm || defaults.value.realm || '',
);
const impu = computed(() =>
  simMsisdn.value ? `sip:${simMsisdn.value}@${simRealm.value || 'ims'}` : '-',
);
const identityOptions = ['UE (IMSI)', 'UE (MSISDN)', 'UE (IMPU)'];
const identityValue = computed({
  get: () => (identityOptions.includes(identity.value) ? identity.value : identityOptions[0]),
  set: (v: string) => (identity.value = v),
});

const peerDisplay = computed(() =>
  state.call_peer
    ? state.call_peer.replace(/^sips?:|^tel:/, '').split(';')[0].split('@')[0]
    : number.value,
);

const stepStatus = (name: string) =>
  state.attach_progress.find((s) => s.step === name)?.status;

function svcRow(done: boolean, starting: boolean, failed: boolean) {
  return done
    ? { status: 'Running', tone: 'green' as Tone }
    : failed
      ? { status: 'Failed', tone: 'red' as Tone }
      : starting
        ? { status: 'Starting', tone: 'amber' as Tone }
        : { status: 'Standby', tone: 'gray' as Tone };
}

const coreRow = computed(() =>
  svcRow(
    attached.value ||
      stepStatus('ngap') === 'done' ||
      stepStatus('s1ap') === 'done' ||
      stepStatus('swu') === 'done',
    state.phase === 'attaching',
    stepStatus('swu') === 'failed',
  ),
);
const imsRow = computed(() =>
  svcRow(imsRegistered.value, state.sip_state === 'registering', state.sip_state === 'failed'),
);
const hssRow = computed(() =>
  svcRow(
    stepStatus('nas') === 'done' || stepStatus('swu') === 'done',
    state.phase === 'attaching',
    stepStatus('nas') === 'failed',
  ),
);
const pcfRow = computed(() =>
  svcRow(
    stepStatus('pdu_internet') === 'done',
    state.phase === 'attaching',
    stepStatus('pdu_internet') === 'failed',
  ),
);
const mediaRow = computed(() => ({
  status: state.call_state === 'connected' ? 'Active' : attached.value ? 'Ready' : 'Standby',
  tone: (state.call_state === 'connected' || attached.value ? 'green' : 'gray') as Tone,
}));

const callLabel = computed(() =>
  state.call_state === 'idle' || state.call_state === 'ended'
    ? 'Idle'
    : state.call_state === 'calling'
      ? 'Calling'
      : state.call_state === 'ringing'
        ? 'Ringing'
        : state.call_state === 'incoming'
          ? 'Incoming'
          : 'Connected',
);

const panelPill = computed(() =>
  state.airplane
    ? 'Airplane'
    : state.phase === 'error'
      ? 'Error'
      : imsRegistered.value
        ? 'IMS Registered'
        : state.phase === 'attaching'
          ? 'Attaching'
          : attached.value
            ? `${ratShort.value} Connected`
            : 'No Service',
);
const panelPillTone = computed<Tone>(() =>
  state.airplane
    ? 'gray'
    : state.phase === 'error'
      ? 'red'
      : imsRegistered.value
        ? 'green'
        : state.phase === 'attaching'
          ? 'amber'
          : attached.value
            ? 'blue'
            : 'gray',
);

const ratBadge = computed(() =>
  attached.value ? (isVowifi.value ? 'Wi-Fi' : is4g.value ? 'LTE' : '5G') : null,
);

const advFields: { key: keyof PhoneSimConfig; label: string }[] = [
  { key: 'ki', label: 'Ki (K)' },
  { key: 'opc', label: 'OPc' },
  { key: 'sip_password', label: 'SIP Password' },
  { key: 'mcc', label: 'MCC' },
  { key: 'mnc', label: 'MNC' },
  { key: 'epdg_address', label: 'ePDG Addr' },
  { key: 'upf_address', label: 'UPF N3' },
  { key: 'gnb_address', label: 'gNB IP' },
];

const rtp = computed(() => state.call_rtp);
const fmtMetric = (v: number | null | undefined) => (v === null || v === undefined ? '-' : String(v));
const audioDevLabel = (dev?: string) => {
  if (dev === 'pulse') return 'PulseAudio';
  if (dev === 'alsa') return 'ALSA';
  if (dev === 'tone') return 'Test Tone';
  if (dev === 'null') return 'Disabled';
  return dev || '-';
};
</script>

<template>
  <div
    class="console-grid"
    :class="{ 'left-collapsed': leftCollapsed, 'drawer-open': drawerOpen, 'is-maximized': maximized }"
  >
    <!-- ── LEFT: configuration + server status ── -->
    <div class="console-col console-col-left">
      <ConsoleCard icon="gear" title="Configuration">
        <div class="section-title">IMS UE Settings</div>

        <CfgField label="Network Type">
          <select class="cfg-input" v-model="sim.rat">
            <option value="5g">5G NR (NGAP · VoNR)</option>
            <option value="4g">4G LTE (S1AP · VoLTE)</option>
            <option value="vowifi">Wi-Fi (SWu · VoWiFi)</option>
          </select>
        </CfgField>
        <CfgField label="Core Addr">
          <input class="cfg-input" v-model="sim.core_address" spellcheck="false" placeholder="10.100.200.9" />
        </CfgField>
        <CfgField label="IMSI">
          <input class="cfg-input" v-model="sim.imsi" spellcheck="false" placeholder="208930000000003" />
        </CfgField>
        <CfgField label="MSISDN">
          <input class="cfg-input" v-model="sim.msisdn" spellcheck="false" placeholder="13300000003" />
        </CfgField>
        <CfgField label="IMPU (SIP URI)">
          <input class="cfg-input" :value="impu === '-' ? '' : impu" readonly title="Derived from MSISDN + domain" />
        </CfgField>
        <CfgField label="Authentication">
          <select class="cfg-input" :value="authLabel">
            <option :value="authLabel">{{ authLabel }}</option>
          </select>
        </CfgField>
        <CfgField label="P-CSCF Address">
          <input class="cfg-input" v-model="sim.pcscf_address" spellcheck="false" placeholder="10.100.200.9" />
        </CfgField>
        <CfgField label="Domain">
          <input class="cfg-input" v-model="sim.realm" spellcheck="false" placeholder="ims.mnc093.mcc208.3gppnetwork.org" />
        </CfgField>

        <AdvRow :open="advOpen" @toggle="emit('update:advOpen', !advOpen)" />
        <div v-if="advOpen" class="adv-body">
          <div v-for="f in advFields" :key="f.key" class="adv-field">
            <span class="adv-field-label">{{ f.label }}</span>
            <input class="cfg-input" v-model="(sim as any)[f.key]" spellcheck="false" />
          </div>
          <div class="adv-hint">
            Applied when airplane mode is switched OFF. Values are prefilled from the active
            profile{{ defaults.profile ? ` (${defaults.profile})` : '' }}; P-CSCF / UPF default to
            the core address.
          </div>
        </div>

        <button
          :class="attached ? 'btn-danger-outline' : 'btn-primary'"
          :disabled="busy"
          @click="handleRegister"
        >
          <Icon name="user" :size="13" />
          {{
            busy
              ? state.airplane
                ? 'Attaching…'
                : 'Detaching…'
              : attached
                ? 'Deregister (Airplane ON)'
                : `Register to ${sim.rat === 'vowifi' ? 'Wi-Fi' : sim.rat === '4g' ? '4G' : '5G'} IMS`
          }}
        </button>
        <div v-if="state.phase === 'error' && state.error" class="error-text">{{ state.error }}</div>
        <div v-else-if="state.sip_error" class="error-text">{{ state.sip_error }}</div>
      </ConsoleCard>

      <ConsoleCard icon="hdd" title="Server Status">
        <template #extra>
          <Pill :tone="imsRegistered ? 'green' : backendUp ? 'amber' : 'red'">
            {{ imsRegistered ? 'Connected' : backendUp ? 'Backend Up' : 'Offline' }}
          </Pill>
        </template>
        <ServerRow
          :label="isVowifi ? 'ePDG (SWu · IKEv2/IPsec)' : is4g ? '4G Core (MME/SGW/PGW)' : '5G Core (AMF/SMF/UPF)'"
          v-bind="coreRow"
        />
        <ServerRow label="IMS (P-CSCF/I-CSCF/S-CSCF)" v-bind="imsRow" />
        <ServerRow label="HSS/UDM" v-bind="hssRow" />
        <ServerRow label="PCRF/PCF" v-bind="pcfRow" />
        <ServerRow label="Media (RTP)" v-bind="mediaRow" last />
        <div v-if="backendChecked && !backendUp" class="hint-block">
          The sidecar backend is not reachable — restart the app or check the Python environment.
        </div>
        <div v-else-if="!attached && state.phase !== 'attaching' && isVowifi" class="hint-block">
          Make sure the ePDG (UDP 500/4500) and IMS stack are running at the core address.
          The SWu tunnel runs in user space — no root or TUN device required.
        </div>
        <div v-else-if="!attached && state.phase !== 'attaching'" class="hint-block">
          Make sure the {{ is4g ? '4G (EPC)' : '5G' }} core network with an IMS stack is running
          and reachable at the core address above.
        </div>
      </ConsoleCard>
    </div>

    <!-- ── CENTER: dial panel with status row + airplane toggle ── -->
    <div class="console-col-center">
      <DialPanel
        :pill="panelPill"
        :pill-tone="panelPillTone"
        :airplane="state.airplane"
        :service="attached"
        :badge="ratBadge"
        :hd="imsRegistered"
        :wifi="isVowifi"
        :tx-active="txActive"
        :rx-active="rxActive"
        v-model:identity="identityValue"
        :identity-options="identityOptions"
        :call-value="callLabel"
        :call-sub="state.call_state === 'connected' ? fmtDuration(elapsed) : incoming ? 'Answer or decline' : 'Ready to call'"
        :media-value="mediaActive ? 'RTP active' : 'No media'"
        :media-sub="mediaActive ? `${bitrate} kbps` : 'RTP not active'"
      >
        <template #toggle>
          <!-- airplane-mode click switch: ON = detached, OFF = attach with the SIM settings -->
          <span class="airplane-toggle">
            <button
              class="airplane-btn"
              :class="{ on: state.airplane }"
              :disabled="busy"
              :title="state.airplane ? 'Airplane mode ON — click to attach' : 'Airplane mode OFF — click to detach'"
              @click="handleRegister"
            >
              <Icon name="airplane" :size="13" />
            </button>
            <span class="airplane-label" :class="{ on: state.airplane }">
              {{ state.airplane ? 'Airplane' : state.phase === 'attaching' ? 'Attaching' : 'Online' }}
            </span>
          </span>
        </template>

        <InCallScreen
          v-if="inCall || incoming"
          :peer="peerDisplay"
          :status-text="
            incoming
              ? 'Incoming call…'
              : state.call_state === 'calling'
                ? 'Calling…'
                : state.call_state === 'ringing'
                  ? 'Ringing…'
                  : fmtDuration(elapsed)
          "
          :status-color="state.call_state === 'connected' ? '#4ade80' : '#fbbf24'"
          :incoming="incoming"
          show-mute
          :muted="isMuted"
          :show-mic-meter="state.call_state === 'connected' && !!rtp"
          :audio-in="rtp?.audio_in"
          :mic-peak-db="rtp?.mic_peak_db ?? null"
          :mic-silent="!!rtp?.mic_silent"
          @answer="answer()"
          @reject="reject()"
          @hangup="hangup()"
          @mute="toggleMute"
        />
        <template v-else>
          <KeypadScreen
            v-model:number="number"
            :call-title="imsRegistered ? 'Call' : 'IMS not registered'"
            @call="handleDial"
            @hangup="hangup()"
          />
          <div v-if="peerMsisdn" class="quick-dial-row">
            <button
              class="quick-dial-chip"
              :class="{ self: myMsisdnShort === peerMsisdn.slice(-4) }"
              :disabled="!imsRegistered"
              :title="imsRegistered ? `Call ${peerMsisdn}` : 'Register to IMS first'"
              @click="quickDial(peerMsisdn)"
            >
              <Icon name="phone-filled" :size="11" />
              Call Peer · {{ peerMsisdn }}
            </button>
          </div>
        </template>
      </DialPanel>
    </div>

    <!-- ── RIGHT: registration / call / media / log ── -->
    <div class="console-col console-col-right">
      <ConsoleCard icon="user" title="IMS Registration Status">
        <template #extra>
          <Pill :tone="imsRegistered ? 'green' : state.sip_state === 'failed' ? 'red' : 'gray'">
            {{ imsRegistered ? 'Registered' : state.sip_state === 'failed' ? 'Failed' : 'Not Registered' }}
          </Pill>
        </template>
        <KvRow
          label="Registration State"
          :dot="imsRegistered ? 'green' : state.sip_state === 'failed' ? 'red' : 'gray'"
          :color="imsRegistered ? '#4ade80' : state.sip_state === 'failed' ? '#f87171' : '#94a3b8'"
          :value="state.airplane ? 'Airplane' : state.sip_state"
        />
        <KvRow label="IMSI" :value="simImsi || '-'" />
        <KvRow label="IMPU (Public Identity)" :value="impu" />
        <KvRow label="P-CSCF" :value="state.sim?.pcscf_address || sim.pcscf_address || '-'" />
        <KvRow label="S-CSCF" :value="state.s_cscf || '-'" />
        <KvRow label="Registration Time" :value="regTimeStr" />
        <KvRow :last="!state.sip_error" label="Expires In" :value="expiresLeft !== null ? `${expiresLeft} s` : '-'" />
        <div v-if="state.sip_error" class="error-text">{{ state.sip_error }}</div>
      </ConsoleCard>

      <ConsoleCard icon="phone" title="Call Session">
        <template #extra>
          <Pill :tone="inCall ? 'green' : 'gray'">{{ inCall ? 'Active Call' : 'No Active Call' }}</Pill>
        </template>
        <div class="session-grid">
          <div class="session-cell">
            <span class="sc-label">Called Number</span>
            <span class="sc-value">{{ inCall || incoming ? peerDisplay : '-' }}</span>
          </div>
          <div class="session-cell">
            <span class="sc-label">Codec</span>
            <span class="sc-value">{{ state.call_state === 'connected' ? rtp?.codec || 'AMR-WB' : '-' }}</span>
          </div>
          <div class="session-cell">
            <span class="sc-label">Call State</span>
            <span class="sc-value">{{ callLabel }}</span>
          </div>
          <div class="session-cell">
            <span class="sc-label">RTP Address (Local)</span>
            <span class="sc-value">{{ rtp?.local || state.session?.ims?.ip || '-' }}</span>
          </div>
          <div class="session-cell">
            <span class="sc-label">Call Type</span>
            <span class="sc-value">{{ isVowifi ? 'IMS Voice (VoWiFi)' : is4g ? 'IMS Voice (VoLTE)' : 'IMS Voice (VoNR)' }}</span>
          </div>
          <div class="session-cell">
            <span class="sc-label">RTP Address (Remote)</span>
            <span class="sc-value">{{ rtp?.peer || '-' }}</span>
          </div>
        </div>
      </ConsoleCard>

      <ConsoleCard icon="bar-chart" title="Media Quality">
        <template #extra>
          <Pill :tone="inCall ? 'green' : 'gray'">{{ inCall ? 'Live' : 'No Active Call' }}</Pill>
        </template>
        <MediaTiles
          :items="[
            { icon: 'swap', label: 'RTT', value: fmtMetric(rtp?.rtt_ms), unit: 'ms' },
            { icon: 'waveform', label: 'Jitter', value: fmtMetric(rtp?.jitter_ms), unit: 'ms' },
            { icon: 'line-chart', label: 'Packet Loss', value: fmtMetric(rtp?.loss_pct), unit: '%' },
            {
              icon: 'gauge',
              label: 'DL Bitrate',
              value: state.call_state === 'connected' ? String(bitrate) : '-',
              unit: 'kbps',
            },
          ]"
        />
        <div v-if="rtp && state.call_state === 'connected'" class="audio-dev-row">
          <span><Icon name="mic" :size="12" /> Mic: <strong>{{ audioDevLabel(rtp.audio_in) }}</strong></span>
          <span>Speaker: <strong>{{ audioDevLabel(rtp.audio_out) }}</strong></span>
          <span class="audio-dev-codec">{{ rtp.codec }} · {{ rtp.engine }}</span>
        </div>
        <div v-if="rtp?.mic_silent && !isMuted && state.call_state === 'connected'" class="audio-dev-warn">
          Microphone input is silent — check OS mic volume/mute, or pass a microphone through to this VM.
        </div>
      </ConsoleCard>

      <ConsoleCard
        icon="file-text"
        title="IMS Signaling Log"
        style="flex: 1; min-height: 200px; display: flex; flex-direction: column"
        :body-style="{ flex: '1', minHeight: '0', display: 'flex', flexDirection: 'column', padding: '10px 12px' }"
      >
        <template #extra>
          <button class="log-clear-btn" @click="logs = []">Clear</button>
        </template>
        <LogConsole :entries="logs" />
      </ConsoleCard>
    </div>
  </div>
</template>

<style scoped>
.audio-dev-row {
  margin-top: 10px;
  display: flex;
  align-items: center;
  gap: 14px;
  flex-wrap: wrap;
  color: var(--text-dim);
  font-size: 11px;
}
.audio-dev-row span {
  display: inline-flex;
  align-items: center;
  gap: 4px;
}
.audio-dev-row strong {
  color: var(--text-hi);
  font-weight: 600;
}
.audio-dev-codec {
  margin-left: auto;
  font-family: var(--mono);
  color: var(--text-mute);
  font-size: 10px;
}
.audio-dev-warn {
  margin-top: 8px;
  color: #fbbf24;
  font-size: 10.5px;
  line-height: 1.5;
}
.section-title {
  color: var(--text-hi);
  font-size: 12.5px;
  font-weight: 700;
  margin-bottom: 12px;
}
.adv-body {
  margin-bottom: 12px;
  display: flex;
  flex-direction: column;
  gap: 9px;
}
.adv-field {
  display: flex;
  align-items: center;
  gap: 10px;
}
.adv-field-label {
  width: 112px;
  flex-shrink: 0;
  color: var(--text-dim);
  font-size: 11.5px;
}
.adv-hint {
  color: var(--text-faint);
  font-size: 10.5px;
  line-height: 1.5;
}
.error-text {
  margin-top: 8px;
  color: #f87171;
  font-size: 10.5px;
  line-height: 1.5;
  word-break: break-word;
}
.quick-dial-row {
  display: flex;
  justify-content: center;
  margin: 10px 0 4px;
  flex-shrink: 0;
}
.quick-dial-chip {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 6px 12px;
  border-radius: 999px;
  border: 1px solid rgba(0, 212, 255, 0.28);
  background: rgba(0, 212, 255, 0.07);
  color: #67e8f9;
  font-size: 11px;
  font-family: var(--mono);
  cursor: pointer;
  transition: all 0.15s ease;
}
.quick-dial-chip:hover:not(:disabled) {
  background: rgba(0, 212, 255, 0.16);
  border-color: rgba(0, 212, 255, 0.5);
}
.quick-dial-chip:disabled {
  opacity: 0.45;
  cursor: default;
}
.hint-block {
  margin-top: 10px;
  color: var(--text-faint);
  font-size: 10.5px;
  line-height: 1.6;
}
.session-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  column-gap: 18px;
}
.airplane-toggle {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  margin-right: 4px;
}
.airplane-btn {
  width: 30px;
  height: 30px;
  border-radius: 50%;
  cursor: pointer;
  border: 1px solid #334155;
  background: #111827;
  color: #94a3b8;
  display: flex;
  align-items: center;
  justify-content: center;
  transition: all 0.18s ease;
}
.airplane-btn.on {
  border-color: #f59e0b;
  background: rgba(245, 158, 11, 0.12);
  color: #f59e0b;
  box-shadow: 0 0 10px rgba(245, 158, 11, 0.25);
}
.airplane-btn:disabled {
  cursor: default;
}
.airplane-label {
  color: #64748b;
  font-size: 10px;
  font-weight: 600;
}
.airplane-label.on {
  color: #f59e0b;
}
.log-clear-btn {
  padding: 3px 12px;
  border-radius: 6px;
  font-size: 11px;
  font-weight: 600;
  cursor: pointer;
  border: none;
  background: rgba(148, 163, 184, 0.1);
  color: #94a3b8;
}
</style>
