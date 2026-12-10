<script setup lang="ts">
/**
 * Pill.vue — small rounded status tag shown in card headers
 * ("Registered", "No Active Call"…).
 */
import { computed } from 'vue';
import { TONE_BG, TONE_BORDER, TONE_FG } from './kit';
import type { Tone } from './kit';

const props = withDefaults(defineProps<{ tone?: Tone }>(), { tone: 'gray' });

const style = computed(() => ({
  fontSize: '11px',
  fontWeight: 600,
  lineHeight: '20px',
  padding: '1px 10px',
  borderRadius: '6px',
  whiteSpace: 'nowrap' as const,
  color: TONE_FG[props.tone],
  background: TONE_BG[props.tone],
  border: `1px solid ${TONE_BORDER[props.tone]}`,
}));
</script>

<template>
  <span :style="style"><slot /></span>
</template>
