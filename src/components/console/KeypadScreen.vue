<script setup lang="ts">
/**
 * KeypadScreen.vue — idle screen: number display + circular keypad +
 * video/call/hangup action row.
 */
import Icon from './Icon.vue';

const props = withDefaults(
  defineProps<{
    number: string;
    hangupDisabled?: boolean;
    callTitle?: string;
    hangupTitle?: string;
  }>(),
  { hangupDisabled: false, callTitle: 'Call', hangupTitle: 'Hang up' },
);

const emit = defineEmits<{
  (e: 'update:number', v: string): void;
  (e: 'key', k: string): void;
  (e: 'call'): void;
  (e: 'hangup'): void;
}>();

const KEYS: { d: string; letters: string }[] = [
  { d: '1', letters: '' }, { d: '2', letters: 'ABC' }, { d: '3', letters: 'DEF' },
  { d: '4', letters: 'GHI' }, { d: '5', letters: 'JKL' }, { d: '6', letters: 'MNO' },
  { d: '7', letters: 'PQRS' }, { d: '8', letters: 'TUV' }, { d: '9', letters: 'WXYZ' },
  { d: '*', letters: '' }, { d: '0', letters: '+' }, { d: '#', letters: '' },
];

function onInput(e: Event) {
  const v = (e.target as HTMLInputElement).value.replace(/[^\d*#+]/g, '');
  emit('update:number', v);
}

function pressKey(d: string) {
  emit('key', d);
  emit('update:number', props.number + d);
}

function backspace() {
  emit('update:number', props.number.slice(0, -1));
}
</script>

<template>
  <!-- number display -->
  <div class="number-display">
    <input
      class="number-input"
      :style="{ fontSize: number.length > 12 ? '18px' : '27px' }"
      :value="number"
      @input="onInput"
    />
    <button
      class="backspace-btn"
      :style="{ visibility: number ? 'visible' : 'hidden' }"
      title="Delete digit"
      @click="backspace"
    >
      <Icon name="close" :size="10" />
    </button>
  </div>

  <!-- keypad -->
  <div class="keypad">
    <button v-for="k in KEYS" :key="k.d" class="key-btn" @click="pressKey(k.d)">
      <span class="key-digit">{{ k.d }}</span>
      <span class="key-letters">{{ k.letters }}</span>
    </button>
  </div>

  <!-- action row -->
  <div class="action-row">
    <button class="round-btn video-btn" disabled title="Video call not supported">
      <Icon name="video" :size="17" />
    </button>
    <button class="round-btn call-btn" :title="callTitle" @click="emit('call')">
      <Icon name="phone-filled" :size="21" />
    </button>
    <button
      class="round-btn hangup-btn"
      :disabled="hangupDisabled"
      :title="hangupTitle"
      @click="emit('hangup')"
    >
      <Icon name="phone-filled" :size="21" style="transform: rotate(135deg)" />
    </button>
  </div>
</template>

<style scoped>
.number-display {
  /* auto top margin pairs with .action-row's auto bottom margin to center
     the keypad when tall, and keep it top-aligned (scrollable) when short */
  margin: auto 14px 12px;
  height: 54px;
  flex-shrink: 0;
  display: flex;
  align-items: center;
}
.number-input {
  flex: 1;
  min-width: 0;
  background: transparent;
  border: none;
  outline: none;
  color: var(--text-hi);
  font-weight: 600;
  text-align: center;
  letter-spacing: 1px;
  font-family: inherit;
}
.backspace-btn {
  width: 28px;
  height: 22px;
  margin-right: 8px;
  border-radius: 6px;
  border: none;
  cursor: pointer;
  background: rgba(148, 163, 184, 0.2);
  color: #cbd5e1;
  display: flex;
  align-items: center;
  justify-content: center;
}
.keypad {
  display: grid;
  grid-template-columns: repeat(3, 62px);
  gap: 12px 24px;
  justify-content: center;
  flex-shrink: 0;
}
.key-btn {
  width: 62px;
  height: 62px;
  border-radius: 50%;
  border: 1px solid rgba(148, 163, 184, 0.06);
  background: rgba(148, 163, 184, 0.1);
  color: var(--text-hi);
  cursor: pointer;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  transition: background 0.15s ease;
}
.key-btn:hover {
  background: rgba(148, 163, 184, 0.2);
}
.key-digit {
  font-size: 20px;
  line-height: 1.1;
  font-weight: 500;
}
.key-letters {
  font-size: 8px;
  letter-spacing: 1.5px;
  color: #7a8db0;
  min-height: 9px;
}
.action-row {
  display: flex;
  justify-content: center;
  align-items: center;
  gap: 22px;
  margin: 16px 0 auto;
  flex-shrink: 0;
}
.round-btn {
  border-radius: 50%;
  border: none;
  display: flex;
  align-items: center;
  justify-content: center;
}
.video-btn {
  width: 46px;
  height: 46px;
  background: rgba(148, 163, 184, 0.12);
  color: #cbd5e1;
  opacity: 0.75;
}
.call-btn {
  width: 58px;
  height: 58px;
  cursor: pointer;
  background: linear-gradient(135deg, #22c55e, #15803d);
  color: #fff;
  box-shadow: 0 4px 16px rgba(34, 197, 94, 0.4);
}
.hangup-btn {
  width: 58px;
  height: 58px;
  cursor: pointer;
  background: #ef4444;
  color: #fff;
  box-shadow: 0 4px 16px rgba(239, 68, 68, 0.35);
}
.hangup-btn:disabled {
  cursor: default;
  opacity: 0.45;
}

@media (max-height: 780px) {
  .number-display {
    margin-bottom: 8px;
    height: 40px;
  }
  .keypad {
    gap: 8px 22px;
  }
  .key-btn {
    width: 54px;
    height: 54px;
  }
  .key-digit {
    font-size: 18px;
  }
  .action-row {
    margin-top: 10px;
    gap: 18px;
  }
  .video-btn {
    width: 42px;
    height: 42px;
  }
  .call-btn,
  .hangup-btn {
    width: 50px;
    height: 50px;
  }
}

@media (max-width: 380px) {
  .number-display {
    margin-left: 0;
    margin-right: 0;
  }
  .keypad {
    grid-template-columns: repeat(3, 56px);
    gap: 10px 18px;
  }
  .key-btn {
    width: 56px;
    height: 56px;
  }
  .action-row {
    gap: 16px;
  }
}
</style>
