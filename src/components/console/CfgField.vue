<script setup lang="ts">
/**
 * CfgField.vue — label + control row used inside the Configuration card.
 */
defineProps<{ label: string }>();
</script>

<template>
  <div class="cfg-field">
    <span class="cfg-label">{{ label }}</span>
    <div class="cfg-control">
      <slot />
    </div>
  </div>
</template>

<style scoped>
.cfg-field {
  display: flex;
  align-items: center;
  gap: 10px;
  margin-bottom: 9px;
}
.cfg-label {
  width: 112px;
  flex-shrink: 0;
  color: var(--text-dim);
  font-size: 12px;
}
.cfg-control {
  flex: 1;
  min-width: 0;
}
</style>
