<script setup lang="ts">
/**
 * DialPanel.vue — console-styled center panel: status row (registration
 * pill + identity selector + optional toggle + radio indicators), the
 * screen content (default slot), then the Call/Media status footer.
 */
import Pill from './Pill.vue';
import StatusDot from './StatusDot.vue';
import Icon from './Icon.vue';
import type { Tone } from './kit';

withDefaults(
  defineProps<{
    pill: string;
    pillTone: Tone;
    airplane?: boolean;
    service?: boolean;
    badge?: string | null;
    hd?: boolean;
    wifi?: boolean;
    txActive?: boolean;
    rxActive?: boolean;
    identity: string;
    identityOptions: string[];
    callValue: string;
    callSub: string;
    mediaValue: string;
    mediaSub: string;
  }>(),
  {
    airplane: false,
    service: false,
    badge: null,
    hd: false,
    wifi: false,
    txActive: false,
    rxActive: false,
  },
);

const emit = defineEmits<{ (e: 'update:identity', v: string): void }>();

function onIdentityChange(e: Event) {
  emit('update:identity', (e.target as HTMLSelectElement).value);
}
</script>

<template>
  <div class="dial-panel">
    <!-- status row: pill + identity + toggle + radio indicators -->
    <div class="status-row">
      <Pill :tone="pillTone">
        <span style="display: inline-flex; align-items: center; gap: 6px">
          <StatusDot :tone="pillTone" :size="6" />{{ pill }}
        </span>
      </Pill>
      <select class="identity-select" :value="identity" @change="onIdentityChange">
        <option v-for="o in identityOptions" :key="o" :value="o">{{ o }}</option>
      </select>
      <div style="flex: 1" />
      <slot name="toggle" />
      <span class="radio-indicators">
        <template v-if="airplane">
          <Icon name="airplane" :size="13" style="color: #e2e8f0" />
        </template>
        <template v-else-if="service">
          <!-- compact UL/DL markers -->
          <span class="traffic-arrows">
            <svg width="6" height="6" viewBox="0 0 10 10" :style="{ opacity: txActive ? 1 : 0.3 }">
              <path d="M5 0 L9 6 L1 6 Z" :fill="txActive ? '#4ade80' : '#475569'" />
            </svg>
            <svg width="6" height="6" viewBox="0 0 10 10" :style="{ opacity: rxActive ? 1 : 0.3 }">
              <path d="M5 10 L9 4 L1 4 Z" :fill="rxActive ? '#4ade80' : '#475569'" />
            </svg>
          </span>
          <template v-if="wifi">
            <span v-if="hd" class="hd-badge">VoWiFi</span>
            <Icon name="wifi" :size="13" style="color: #e2e8f0" />
            <span v-if="badge && !hd" class="rat-badge">{{ badge }}</span>
          </template>
          <template v-else>
            <span v-if="hd" class="hd-badge">HD</span>
            <span class="signal-bars">
              <span v-for="(h, i) in [4, 6, 8, 10]" :key="i" class="signal-bar" :style="{ height: h + 'px' }" />
            </span>
            <span v-if="badge" class="rat-badge">{{ badge }}</span>
          </template>
        </template>
        <span v-else class="no-service">No Service</span>
      </span>
    </div>

    <!-- screen content -->
    <div class="screen-content">
      <slot />
    </div>

    <!-- call / media status footer -->
    <div class="status-footer">
      <div class="footer-cell">
        <Icon name="phone-filled" :size="14" style="color: #4ade80; margin-top: 2px" />
        <div class="footer-text">
          <div class="footer-title">Call Status</div>
          <div class="footer-value">{{ callValue }}</div>
          <div class="footer-sub">{{ callSub }}</div>
        </div>
      </div>
      <div class="footer-divider" />
      <div class="footer-cell">
        <Icon name="waveform" :size="14" style="color: #4ade80; margin-top: 2px" />
        <div class="footer-text">
          <div class="footer-title">Media Status</div>
          <div class="footer-value">{{ mediaValue }}</div>
          <div class="footer-sub">{{ mediaSub }}</div>
        </div>
      </div>
    </div>
  </div>
</template>

<style scoped>
.dial-panel {
  flex: 1;
  min-width: 0;
  min-height: 0;
  display: flex;
  flex-direction: column;
  gap: 10px;
  background: linear-gradient(180deg, #0d1629 0%, #080d18 100%);
  border: 1px solid var(--card-border);
  border-radius: 14px;
  padding: 14px 18px 16px;
}
.status-row {
  display: flex;
  align-items: center;
  gap: 10px;
}
.identity-select {
  background: transparent;
  border: none;
  outline: none;
  cursor: pointer;
  color: #cbd5e1;
  font-size: 11.5px;
  font-weight: 600;
  max-width: 170px;
  -webkit-appearance: none;
  appearance: none;
}
.identity-select option {
  background: #0d1424;
}
.radio-indicators {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  color: #e2e8f0;
  font-family: var(--mono);
}
.traffic-arrows {
  display: inline-flex;
  align-items: center;
  gap: 1px;
}
.hd-badge {
  font-size: 9px;
  font-weight: 800;
  border: 1px solid #4ade80;
  color: #4ade80;
  border-radius: 3px;
  padding: 0 3px;
  line-height: 12px;
}
.signal-bars {
  display: inline-flex;
  align-items: flex-end;
  gap: 1.5px;
  height: 11px;
}
.signal-bar {
  width: 3px;
  border-radius: 1px;
  background: #e2e8f0;
}
.rat-badge {
  font-size: 10px;
  font-weight: 700;
  letter-spacing: 0.5px;
}
.no-service {
  color: var(--text-faint);
  font-size: 10px;
}
.screen-content {
  flex: 1;
  min-height: 0;
  display: flex;
  flex-direction: column;
  justify-content: center;
  overflow-y: auto;
}
.status-footer {
  padding: 9px 12px;
  display: flex;
}
.footer-cell {
  flex: 1;
  display: flex;
  gap: 9px;
  align-items: flex-start;
}
.footer-divider {
  width: 1px;
  background: rgba(148, 163, 184, 0.15);
  margin: 2px 10px;
}
.footer-text {
  min-width: 0;
}
.footer-title {
  color: var(--text);
  font-size: 11px;
  font-weight: 700;
}
.footer-value {
  color: var(--text-hi);
  font-size: 11.5px;
}
.footer-sub {
  color: var(--text-mute);
  font-size: 9.5px;
}

@media (max-width: 520px) {
  .dial-panel {
    padding: 12px 12px 14px;
  }
  .status-row {
    gap: 8px;
  }
  .identity-select {
    min-width: 0;
    max-width: 118px;
    font-size: 11px;
  }
  .status-footer {
    padding: 8px 4px;
  }
  .footer-cell {
    gap: 6px;
  }
  .footer-divider {
    margin: 2px 6px;
  }
}
</style>
