<script setup lang="ts">
/**
 * InCallScreen.vue — in-call / incoming screen shown inside the phone
 * instead of the keypad.
 */
import { computed } from 'vue';
import Icon from './Icon.vue';

const props = withDefaults(
  defineProps<{
    peer: string;
    statusText: string;
    statusColor: string;
    incoming?: boolean;
    muted?: boolean;
    held?: boolean;
    showMute?: boolean;
    showHold?: boolean;
  }>(),
  { incoming: false, muted: false, held: false, showMute: false, showHold: false },
);

const emit = defineEmits<{
  (e: 'answer'): void;
  (e: 'reject'): void;
  (e: 'hangup'): void;
  (e: 'mute'): void;
  (e: 'hold'): void;
}>();

const avatarText = computed(() =>
  props.peer ? props.peer.replace('+', '').slice(0, 2) : '?',
);
</script>

<template>
  <div class="incall-screen">
    <div class="peer-avatar">{{ avatarText }}</div>
    <div class="peer-name">{{ peer || 'Unknown' }}</div>
    <div class="call-status-text" :style="{ color: statusColor }">{{ statusText }}</div>
    <div style="flex: 1" />
    <div v-if="incoming" class="incoming-actions">
      <button class="round-btn reject-btn" title="Decline" @click="emit('reject')">
        <Icon name="phone-filled" :size="20" style="transform: rotate(135deg)" />
      </button>
      <button class="round-btn answer-btn" title="Answer" @click="emit('answer')">
        <Icon name="phone-filled" :size="20" />
      </button>
    </div>
    <div v-else class="incall-actions">
      <button
        v-if="showMute"
        class="round-btn aux-btn"
        :class="{ active: muted }"
        :title="muted ? 'Unmute' : 'Mute'"
        @click="emit('mute')"
      >
        <span style="font-size: 15px">{{ muted ? '🔇' : '🎙' }}</span>
      </button>
      <button class="round-btn reject-btn" title="Hang up" @click="emit('hangup')">
        <Icon name="phone-filled" :size="20" style="transform: rotate(135deg)" />
      </button>
      <button
        v-if="showHold"
        class="round-btn aux-btn"
        :class="{ active: held }"
        :title="held ? 'Resume' : 'Hold'"
        @click="emit('hold')"
      >
        <span style="font-size: 15px">{{ held ? '▶' : '⏸' }}</span>
      </button>
    </div>
  </div>
</template>

<style scoped>
.incall-screen {
  flex: 1;
  display: flex;
  flex-direction: column;
  align-items: center;
  padding: 26px 20px 10px;
}
.peer-avatar {
  width: 74px;
  height: 74px;
  border-radius: 50%;
  background: linear-gradient(135deg, #1e3a5f, #0e2438);
  border: 1px solid #334155;
  display: flex;
  align-items: center;
  justify-content: center;
  color: var(--accent);
  font-size: 24px;
  font-weight: 600;
}
.peer-name {
  margin-top: 14px;
  color: var(--text-hi);
  font-size: 21px;
  font-weight: 600;
  letter-spacing: 1px;
  font-family: var(--mono);
}
.call-status-text {
  margin-top: 6px;
  font-size: 12px;
}
.incoming-actions {
  display: flex;
  gap: 40px;
  padding-bottom: 8px;
}
.incall-actions {
  display: flex;
  gap: 18px;
  align-items: center;
  padding-bottom: 8px;
}
.round-btn {
  border-radius: 50%;
  border: none;
  cursor: pointer;
  color: #fff;
  display: flex;
  align-items: center;
  justify-content: center;
}
.reject-btn {
  width: 56px;
  height: 56px;
  background: #ef4444;
  box-shadow: 0 4px 14px rgba(239, 68, 68, 0.35);
}
.answer-btn {
  width: 56px;
  height: 56px;
  background: linear-gradient(135deg, #22c55e, #15803d);
  box-shadow: 0 4px 16px rgba(34, 197, 94, 0.45);
}
.aux-btn {
  width: 44px;
  height: 44px;
  background: rgba(148, 163, 184, 0.15);
}
.aux-btn.active {
  background: rgba(250, 173, 20, 0.25);
}
</style>
