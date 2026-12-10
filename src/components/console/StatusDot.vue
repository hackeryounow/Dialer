<script setup lang="ts">
/**
 * StatusDot.vue — glowing status dot.
 */
import { computed } from 'vue';
import { TONE_FG } from './kit';
import type { Tone } from './kit';

const props = withDefaults(defineProps<{ tone?: Tone; size?: number }>(), {
  tone: 'green',
  size: 8,
});

const style = computed(() => {
  const c = TONE_FG[props.tone];
  return {
    width: `${props.size}px`,
    height: `${props.size}px`,
    borderRadius: '50%',
    flexShrink: 0,
    display: 'inline-block',
    background: c,
    boxShadow: `0 0 8px ${c}`,
  };
});
</script>

<template>
  <span :style="style" />
</template>
