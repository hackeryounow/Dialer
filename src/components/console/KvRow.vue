<script setup lang="ts">
/**
 * KvRow.vue — label → value row used inside status cards.
 */
import StatusDot from './StatusDot.vue';
import type { Tone } from './kit';

withDefaults(
  defineProps<{
    label: string;
    value: string | number;
    color?: string;
    dot?: Tone | null;
    last?: boolean;
  }>(),
  { color: '', dot: null, last: false },
);
</script>

<template>
  <div class="kv-row" :class="{ last }">
    <span class="kv-label">{{ label }}</span>
    <span class="kv-value" :style="color ? { color } : {}">
      <StatusDot v-if="dot" :tone="dot" :size="7" />
      <span class="kv-text">{{ value }}</span>
    </span>
  </div>
</template>

<style scoped>
.kv-row {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  padding: 7px 2px;
  border-bottom: 1px solid var(--row-border);
}
.kv-row.last {
  border-bottom: none;
}
.kv-label {
  color: var(--text-dim);
  font-size: 12px;
  flex-shrink: 0;
}
.kv-value {
  color: var(--text);
  font-size: 12px;
  font-family: var(--mono);
  font-weight: 600;
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
}
.kv-text {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
</style>
