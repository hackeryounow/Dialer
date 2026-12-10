<script setup lang="ts">
/**
 * AdvRow.vue — "Advanced Settings" collapsible row.
 */
import Icon from './Icon.vue';

defineProps<{ open: boolean }>();
const emit = defineEmits<{ (e: 'toggle'): void }>();
</script>

<template>
  <div class="adv-row" @click="emit('toggle')">
    <span class="adv-label">Advanced Settings</span>
    <Icon :name="open ? 'chevron-down' : 'chevron-right'" :size="10" style="color: #64748b" />
  </div>
</template>

<style scoped>
.adv-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 9px 12px;
  border-radius: 8px;
  cursor: pointer;
  user-select: none;
  background: rgba(148, 163, 184, 0.06);
  border: 1px solid rgba(148, 163, 184, 0.1);
  margin: 4px 0 12px;
}
.adv-label {
  color: var(--text);
  font-size: 12px;
  font-weight: 600;
}
</style>
