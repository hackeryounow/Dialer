<script setup lang="ts">
/**
 * ServerRow.vue — server-status list row: dot + label(+sub) … status text.
 */
import { computed } from 'vue';
import StatusDot from './StatusDot.vue';
import { TONE_FG } from './kit';
import type { Tone } from './kit';

const props = withDefaults(
  defineProps<{
    label: string;
    sub?: string;
    status: string;
    tone: Tone;
    last?: boolean;
  }>(),
  { sub: '', last: false },
);

const statusStyle = computed(() => ({ color: TONE_FG[props.tone] }));
</script>

<template>
  <div class="server-row" :class="{ last }">
    <StatusDot :tone="tone" :size="9" />
    <div class="server-info">
      <div class="server-label">{{ label }}</div>
      <div v-if="sub" class="server-sub">{{ sub }}</div>
    </div>
    <span class="server-status" :style="statusStyle">{{ status }}</span>
  </div>
</template>

<style scoped>
.server-row {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 8px 2px;
  border-bottom: 1px solid var(--row-border);
}
.server-row.last {
  border-bottom: none;
}
.server-info {
  flex: 1;
  min-width: 0;
}
.server-label {
  color: #dbe6f5;
  font-size: 12px;
}
.server-sub {
  color: var(--text-mute);
  font-size: 10.5px;
  font-family: var(--mono);
}
.server-status {
  font-size: 12px;
  font-weight: 600;
}
</style>
