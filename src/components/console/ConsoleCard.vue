<script setup lang="ts">
/**
 * ConsoleCard.vue — console card: header row (icon + title + extra)
 * over a padded body.
 */
import Icon from './Icon.vue';

withDefaults(
  defineProps<{
    icon: string;
    title: string;
    bodyStyle?: Record<string, string | number>;
  }>(),
  { bodyStyle: () => ({}) },
);
</script>

<template>
  <div class="console-card">
    <div class="console-card-header">
      <span class="console-card-icon"><Icon :name="icon" :size="15" /></span>
      <span class="console-card-title">{{ title }}</span>
      <slot name="extra" />
    </div>
    <div class="console-card-body" :style="bodyStyle">
      <slot />
    </div>
  </div>
</template>

<style scoped>
.console-card {
  background: linear-gradient(165deg, rgba(13, 22, 41, 0.92) 0%, rgba(8, 13, 24, 0.9) 100%);
  border: 1px solid var(--card-border);
  border-radius: 12px;
  overflow: hidden;
  flex-shrink: 0;
  box-shadow: 0 8px 24px rgba(0, 0, 0, 0.25);
}
.console-card-header {
  display: flex;
  align-items: center;
  gap: 9px;
  padding: 10px 14px;
  border-bottom: 1px solid var(--card-border-soft);
}
.console-card-icon {
  color: var(--accent);
  display: flex;
  align-items: center;
}
.console-card-title {
  color: var(--text-hi);
  font-size: 13.5px;
  font-weight: 700;
  flex: 1;
  min-width: 0;
}
.console-card-body {
  padding: 12px 14px;
}
</style>
