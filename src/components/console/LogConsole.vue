<script setup lang="ts">
/**
 * LogConsole.vue — signaling log viewer (auto-scrolls to the latest entry).
 */
import { ref, watch, nextTick } from 'vue';
import type { LogEntry } from './kit';

const props = defineProps<{ entries: LogEntry[] }>();

const boxRef = ref<HTMLDivElement | null>(null);

watch(
  () => props.entries.length,
  async () => {
    await nextTick();
    const el = boxRef.value;
    if (el) el.scrollTop = el.scrollHeight;
  },
);

const LEVEL_MSG_COLOR: Record<LogEntry['level'], string> = {
  info: '#c3d0e4',
  success: '#4ade80',
  warning: '#fbbf24',
  error: '#f87171',
};

function levelTag(level: LogEntry['level']): string {
  return level === 'warning' ? 'WARN' : level === 'error' ? 'ERROR' : 'INFO';
}
function levelTagColor(level: LogEntry['level']): string {
  return level === 'error' ? '#f87171' : level === 'warning' ? '#fbbf24' : '#3b82f6';
}
</script>

<template>
  <div ref="boxRef" class="log-console">
    <span v-if="entries.length === 0" class="log-empty">No signaling events yet…</span>
    <div v-for="(e, i) in entries" :key="i" class="log-line">
      <span class="log-time">[{{ e.time }}] </span>
      <span :style="{ color: levelTagColor(e.level) }">{{ levelTag(e.level) }}</span>
      <span :style="{ color: LEVEL_MSG_COLOR[e.level] }">{{ '  ' }}{{ e.message }}</span>
    </div>
  </div>
</template>

<style scoped>
.log-console {
  background: rgba(4, 8, 16, 0.55);
  border: 1px solid rgba(59, 130, 246, 0.1);
  border-radius: 8px;
  padding: 8px 10px;
  height: 100%;
  min-height: 120px;
  overflow-y: auto;
  font-family: var(--mono);
  font-size: 10.5px;
  line-height: 1.75;
  user-select: text;
}
.log-empty {
  color: var(--text-faint);
}
.log-line {
  white-space: pre-wrap;
  word-break: break-all;
}
.log-time {
  color: #5a6988;
}
</style>
