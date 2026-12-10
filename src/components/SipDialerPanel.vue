<script setup lang="ts">
/**
 * SipDialerPanel.vue — the desktop SIP softphone console.
 *
 * Signalling (UDP/TCP/WebSocket) and audio (classic RTP + WebRTC DTLS-SRTP)
 * are handled by the local Python sidecar via GStreamer — no webview WebRTC
 * required.
 *
 * Console layout:
 *   Left   : Configuration (SIP account) + Server Status
 *   Center : phone mockup with the circular keypad
 *   Right  : Registration Status + Call Session + Media Quality + Log
 */
import { computed, ref, watch, onUnmounted } from 'vue';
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
import { fmtDuration } from './console/kit';
import type { EnvStatus, LogEntry, Tone } from './console/kit';
import { useSip } from '../composables/useSip';
import { sipProbe } from '../services/api';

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

const sip = useSip();
const config = sip.sipConfig;

const dialedNumber = ref('');
const isMuted = ref(false);
const isHeld = ref(false);
const identity = ref('');
const showPass = ref(false);

const host = computed(() => {
  const raw = config.websocketUrl.trim();
  try {
    const normalized = raw.includes('://')
      ? raw.replace(/^(ws|wss|udp|tcp|sip):/i, 'http:')
      : `http://${raw}`;
    return new URL(normalized).hostname;
  } catch {
    return '';
  }
});
const ext = computed(() => sip.extension.value || config.extension);

// ── Environment readiness probe (via backend) ──
// Checks both the SIP endpoint (WS handshake with sip subprotocol, TCP, or
// UDP OPTIONS ping) and the sidecar's GStreamer WebRTC/RTP audio stack.
const envState = ref<'checking' | 'ready' | 'down'>('checking');
let probeSeq = 0;
let probeInterval: ReturnType<typeof setInterval> | null = null;

async function probe() {
  const seq = ++probeSeq;
  envState.value = 'checking';
  try {
    const r = await sipProbe(config.websocketUrl);
    if (seq === probeSeq) envState.value = r?.ok ? 'ready' : 'down';
  } catch {
    if (seq === probeSeq) envState.value = 'down';
  }
}
probe();
probeInterval = setInterval(probe, 10000);
watch(
  () => config.websocketUrl,
  () => probe(),
);
onUnmounted(() => {
  probeSeq++;
  if (probeInterval) clearInterval(probeInterval);
});

// Header environment lamp
watch(
  [envState, () => config.websocketUrl],
  () => {
    if (envState.value === 'ready')
      emit('env', { tone: 'green', title: 'Connected', sub: 'SIP endpoint reachable' });
    else if (envState.value === 'down')
      emit('env', { tone: 'red', title: 'Offline', sub: 'SIP endpoint unreachable' });
    else emit('env', { tone: 'amber', title: 'Checking', sub: `Probing ${config.websocketUrl} …` });
  },
  { immediate: true },
);

// ── registration timestamp → "Expires In" countdown (register_expires=600) ──
const nowTick = ref(0);
const tickTimer = setInterval(() => nowTick.value++, 1000);
onUnmounted(() => clearInterval(tickTimer));
const expiresLeft = computed(() => {
  nowTick.value;
  const at = sip.registeredAt.value;
  return sip.isRegistered.value && at !== null
    ? Math.max(0, sip.registerExpires.value - Math.floor((Date.now() - at) / 1000))
    : null;
});

// ── live bitrate from the inbound RTP byte counter ──
const bitrate = ref(0);
const prevBytes = ref({ bytes: 0, ts: 0 });
watch(
  () => sip.rtpMetrics.bytesReceived,
  (bytes) => {
    const now = Date.now();
    const p = prevBytes.value;
    const dt = (now - p.ts) / 1000;
    if (p.ts && dt > 0.4) {
      const db = bytes - p.bytes;
      if (db >= 0) bitrate.value = Math.round((db * 8) / dt / 1000);
      prevBytes.value = { bytes, ts: now };
    } else if (!p.ts) {
      prevBytes.value = { bytes, ts: now };
    }
  },
);

// ── signaling log: local window over the shared sipLogs (Clear support) ──
const clearIndex = ref(0);
const logs = computed<LogEntry[]>(() =>
  sip.sipLogs.slice(clearIndex.value).map((l) => ({
    time: l.time,
    level: (['info', 'success', 'warning', 'error'].includes(l.level) ? l.level : 'info') as LogEntry['level'],
    message: l.message,
  })),
);
function clearLogs() {
  clearIndex.value = sip.sipLogs.length;
}

const isInCall = computed(
  () =>
    sip.callStatus.value === 'calling' ||
    sip.callStatus.value === 'connected' ||
    sip.callStatus.value === 'ringing' ||
    sip.callStatus.value === 'on-hold',
);
const isIncoming = computed(() => sip.callStatus.value === 'incoming');
watch(isInCall, (v) => {
  if (!v) {
    bitrate.value = 0;
    prevBytes.value = { bytes: 0, ts: 0 };
  }
});

function handleCall() {
  if (!dialedNumber.value) return;
  sip.makeCall(dialedNumber.value);
}
function handleHangup() {
  sip.hangupCall();
  isMuted.value = false;
  isHeld.value = false;
}
function handleMute() {
  if (isMuted.value) {
    sip.unmuteAudio();
    isMuted.value = false;
  } else {
    sip.muteAudio();
    isMuted.value = true;
  }
}
function handleHold() {
  if (isHeld.value) {
    sip.unholdCall();
    isHeld.value = false;
  } else {
    sip.holdCall();
    isHeld.value = true;
  }
}
function handleRegister() {
  sip.register(config.extension, config.password);
}

// identity selector options inside the phone header
const identityOptions = computed(() => [
  `SIP (${ext.value || '—'})`,
  `sip:${ext.value || '—'}@${host.value || '—'}`,
]);
const identityValue = computed({
  get: () => (identityOptions.value.includes(identity.value) ? identity.value : identityOptions.value[0]),
  set: (v: string) => (identity.value = v),
});

const peer = computed(() =>
  isIncoming.value
    ? sip.incomingFrom.value || ''
    : sip.currentCall.value?.peer || dialedNumber.value || ext.value,
);
const callLabel = computed(() =>
  sip.callStatus.value === 'idle' || sip.callStatus.value === 'ended'
    ? 'Idle'
    : sip.callStatus.value === 'calling'
      ? 'Calling'
      : sip.callStatus.value === 'ringing'
        ? 'Ringing'
        : sip.callStatus.value === 'on-hold'
          ? 'On hold'
          : 'Connected',
);

const panelPill = computed(() =>
  sip.sipOnline ? 'Registered' : sip.isRegistering.value ? 'Registering' : sip.registrationError.value ? 'Error' : 'Idle',
);
const panelPillTone = computed<Tone>(() =>
  sip.sipOnline ? 'green' : sip.isRegistering.value ? 'amber' : sip.registrationError.value ? 'red' : 'gray',
);
</script>

<template>
  <div
    class="console-grid"
    :class="{ 'left-collapsed': leftCollapsed, 'drawer-open': drawerOpen, 'is-maximized': maximized }"
  >
    <audio id="remoteAudio" autoplay style="display: none" />

    <!-- ── LEFT: configuration + server status ── -->
    <div class="console-col console-col-left">
      <ConsoleCard icon="gear" title="Configuration">
        <div class="section-title">SIP Account Settings</div>

        <CfgField label="SIP Server URL">
          <input
            class="cfg-input"
            v-model="config.websocketUrl"
            spellcheck="false"
            placeholder="ws://…:8089/ws or udp://…:5060"
          />
        </CfgField>
        <CfgField label="Account">
          <input class="cfg-input" v-model="config.extension" spellcheck="false" placeholder="1001" />
        </CfgField>
        <CfgField label="Password">
          <span class="pass-wrap">
            <input
              class="cfg-input"
              style="padding-right: 30px"
              :type="showPass ? 'text' : 'password'"
              v-model="config.password"
              placeholder="••••••••"
            />
            <span class="pass-eye" @click="showPass = !showPass">
              <Icon :name="showPass ? 'eye-off' : 'eye'" :size="13" />
            </span>
          </span>
        </CfgField>
        <CfgField label="Display Name">
          <input class="cfg-input" v-model="config.displayName" placeholder="Test UE 1" />
        </CfgField>

        <AdvRow :open="advOpen" @toggle="emit('update:advOpen', !advOpen)" />
        <div v-if="advOpen" class="adv-body">
          <div class="adv-row-line">
            <span style="color: var(--text-dim)">Endpoint probe</span>
            <span
              class="mono"
              :style="{
                color: envState === 'ready' ? '#4ade80' : envState === 'down' ? '#f87171' : '#fbbf24',
              }"
            >
              {{ envState === 'ready' ? 'reachable' : envState === 'down' ? 'unreachable' : 'probing…' }}
            </span>
          </div>
          <div class="adv-hint">
            Credentials are stored locally on this machine only. Signalling and audio run in the
            local backend (GStreamer): WebRTC DTLS-SRTP for WebSocket servers, classic RTP for
            UDP/TCP, using this computer's microphone and speaker.
          </div>
        </div>

        <button v-if="sip.sipOnline" class="btn-danger-outline" @click="sip.unregister">
          <Icon name="user" :size="13" /> Unregister
        </button>
        <button v-else class="btn-primary" :disabled="sip.isRegistering.value" @click="handleRegister">
          <Icon name="user" :size="13" /> {{ sip.isRegistering.value ? 'Registering…' : 'Register SIP' }}
        </button>
        <div v-if="sip.registrationError.value" class="error-text">{{ sip.registrationError.value }}</div>
      </ConsoleCard>

      <ConsoleCard icon="hdd" title="Server Status">
        <template #extra>
          <Pill :tone="envState === 'ready' ? 'green' : envState === 'down' ? 'red' : 'amber'">
            {{ envState === 'ready' ? 'Connected' : envState === 'down' ? 'Offline' : 'Checking' }}
          </Pill>
        </template>
        <ServerRow
          label="SIP Server (Asterisk)"
          :sub="host || config.websocketUrl"
          :status="envState === 'ready' ? 'Online' : envState === 'down' ? 'Offline' : 'Checking'"
          :tone="envState === 'ready' ? 'green' : envState === 'down' ? 'red' : 'amber'"
        />
        <ServerRow
          label="SIP Transport"
          :status="
            sip.connectionStatus.value === 'connected'
              ? 'Online'
              : sip.connectionStatus.value === 'connecting'
                ? 'Connecting'
                : 'Offline'
          "
          :tone="
            sip.connectionStatus.value === 'connected'
              ? 'green'
              : sip.connectionStatus.value === 'connecting'
                ? 'amber'
                : 'red'
          "
        />
        <ServerRow
          label="SIP Registration"
          :status="
            sip.isRegistered.value
              ? 'Registered'
              : sip.isRegistering.value
                ? 'Registering'
                : sip.registrationError.value
                  ? 'Failed'
                  : 'Idle'
          "
          :tone="
            sip.isRegistered.value
              ? 'green'
              : sip.isRegistering.value
                ? 'amber'
                : sip.registrationError.value
                  ? 'red'
                  : 'gray'
          "
        />
        <ServerRow
          last
          label="Media (RTP)"
          :status="sip.callStatus.value === 'connected' ? 'Active' : 'Ready'"
          tone="green"
        />
      </ConsoleCard>
    </div>

    <!-- ── CENTER: dial panel ── -->
    <div class="console-col-center">
      <DialPanel
        :pill="panelPill"
        :pill-tone="panelPillTone"
        :airplane="false"
        :service="sip.connectionStatus.value === 'connected'"
        :badge="sip.isRegistered.value ? 'SIP' : null"
        :hd="sip.mediaInfo.codec === 'opus'"
        :tx-active="sip.callStatus.value === 'connected'"
        :rx-active="sip.callStatus.value === 'connected'"
        v-model:identity="identityValue"
        :identity-options="identityOptions"
        :call-value="isIncoming ? 'Incoming' : callLabel"
        :call-sub="
          sip.callStatus.value === 'connected'
            ? fmtDuration(sip.callDuration.value)
            : isIncoming
              ? 'Answer or decline'
              : 'Ready to call'
        "
        :media-value="sip.callStatus.value === 'connected' ? 'RTP active' : 'No media'"
        :media-sub="sip.callStatus.value === 'connected' ? `${bitrate} kbps` : 'RTP not active'"
      >
        <InCallScreen
          v-if="isInCall || isIncoming"
          :peer="peer"
          :status-text="
            isIncoming
              ? 'Incoming call…'
              : sip.callStatus.value === 'calling'
                ? 'Calling…'
                : sip.callStatus.value === 'ringing'
                  ? 'Ringing…'
                  : sip.callStatus.value === 'on-hold'
                    ? 'On hold'
                    : fmtDuration(sip.callDuration.value)
          "
          :status-color="sip.callStatus.value === 'connected' ? '#4ade80' : '#fbbf24'"
          :incoming="isIncoming"
          :muted="isMuted"
          :held="isHeld"
          show-mute
          show-hold
          @answer="sip.answerCall"
          @reject="sip.rejectCall"
          @hangup="handleHangup"
          @mute="handleMute"
          @hold="handleHold"
        />
        <KeypadScreen
          v-else
          v-model:number="dialedNumber"
          :call-title="sip.sipOnline ? 'Call' : 'Register first'"
          @call="handleCall"
          @hangup="handleHangup"
        />
      </DialPanel>
    </div>

    <!-- ── RIGHT: registration / call / media / log ── -->
    <div class="console-col console-col-right">
      <ConsoleCard icon="user" title="Registration Status">
        <template #extra>
          <Pill :tone="sip.isRegistered.value ? 'green' : sip.registrationError.value ? 'red' : 'gray'">
            {{ sip.isRegistered.value ? 'Registered' : sip.registrationError.value ? 'Failed' : 'Not Registered' }}
          </Pill>
        </template>
        <KvRow
          label="Registration State"
          :dot="sip.isRegistered.value ? 'green' : sip.registrationError.value ? 'red' : 'gray'"
          :color="sip.isRegistered.value ? '#4ade80' : sip.registrationError.value ? '#f87171' : '#94a3b8'"
          :value="
            sip.isRegistered.value
              ? 'Registered'
              : sip.isRegistering.value
                ? 'Registering'
                : sip.registrationError.value
                  ? 'Failed'
                  : 'Idle'
          "
        />
        <KvRow label="Public Identity" :value="`sip:${ext || '—'}@${host || '—'}`" />
        <KvRow label="Contact" :value="sip.contactUri.value || '-'" />
        <KvRow last label="Expires In" :value="expiresLeft !== null ? `${expiresLeft} s` : '-'" />
      </ConsoleCard>

      <ConsoleCard icon="phone" title="Call Session">
        <template #extra>
          <Pill :tone="isInCall ? 'green' : 'gray'">{{ isInCall ? 'Active Call' : 'No Active Call' }}</Pill>
        </template>
        <div class="session-grid">
          <div class="session-cell">
            <span class="sc-label">Called Number</span>
            <span class="sc-value">{{ isInCall || isIncoming ? peer : '-' }}</span>
          </div>
          <div class="session-cell">
            <span class="sc-label">Call State</span>
            <span class="sc-value">{{ isIncoming ? 'Incoming' : callLabel }}</span>
          </div>
          <div class="session-cell">
            <span class="sc-label">Call Type</span>
            <span class="sc-value">SIP Voice (VoIP)</span>
          </div>
          <div class="session-cell">
            <span class="sc-label">Codec</span>
            <span class="sc-value">{{ isInCall ? sip.mediaInfo.codec || '…' : '-' }}</span>
          </div>
          <div class="session-cell">
            <span class="sc-label">RTP Address (Local)</span>
            <span class="sc-value">{{ isInCall ? sip.mediaInfo.localAddr || '…' : '-' }}</span>
          </div>
          <div class="session-cell">
            <span class="sc-label">RTP Address (Remote)</span>
            <span class="sc-value">{{ isInCall ? sip.mediaInfo.remoteAddr || '…' : '-' }}</span>
          </div>
        </div>
      </ConsoleCard>

      <ConsoleCard icon="bar-chart" title="Media Quality">
        <template #extra>
          <Pill :tone="isInCall ? 'green' : 'gray'">{{ isInCall ? 'Live' : 'No Active Call' }}</Pill>
        </template>
        <MediaTiles
          :items="[
            {
              icon: 'swap',
              label: 'RTT',
              value: sip.callStatus.value === 'connected' ? String(sip.rtpMetrics.rtt) : '-',
              unit: 'ms',
            },
            {
              icon: 'waveform',
              label: 'Jitter',
              value: sip.callStatus.value === 'connected' ? String(sip.rtpMetrics.jitter) : '-',
              unit: 'ms',
            },
            {
              icon: 'line-chart',
              label: 'Packet Loss',
              value: sip.callStatus.value === 'connected' ? String(sip.rtpMetrics.packetLoss) : '-',
              unit: '%',
            },
            {
              icon: 'gauge',
              label: 'Bitrate',
              value: sip.callStatus.value === 'connected' ? String(bitrate) : '-',
              unit: 'kbps',
            },
          ]"
        />
      </ConsoleCard>

      <ConsoleCard
        icon="file-text"
        title="SIP / IMS Signaling Log"
        style="flex: 1; min-height: 200px; display: flex; flex-direction: column"
        :body-style="{ flex: '1', minHeight: '0', display: 'flex', flexDirection: 'column', padding: '10px 12px' }"
      >
        <template #extra>
          <button class="log-clear-btn" @click="clearLogs">Clear</button>
        </template>
        <LogConsole :entries="logs" />
      </ConsoleCard>
    </div>
  </div>
</template>

<style scoped>
.section-title {
  color: var(--text-hi);
  font-size: 12.5px;
  font-weight: 700;
  margin-bottom: 12px;
}
.pass-wrap {
  position: relative;
  display: block;
}
.pass-eye {
  position: absolute;
  right: 9px;
  top: 50%;
  transform: translateY(-50%);
  color: #64748b;
  cursor: pointer;
  display: flex;
}
.adv-body {
  margin-bottom: 12px;
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.adv-row-line {
  display: flex;
  justify-content: space-between;
  font-size: 11px;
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
}
.session-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  column-gap: 18px;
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
