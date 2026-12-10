<script setup lang="ts">
/**
 * MediaTiles.vue — 4-up media quality tiles (RTT / Jitter / Loss / Bitrate).
 */
import Icon from './Icon.vue';

export interface MediaTile {
  icon: string;
  label: string;
  value: string;
  unit: string;
}

defineProps<{ items: MediaTile[] }>();
</script>

<template>
  <div class="media-tiles">
    <div v-for="it in items" :key="it.label" class="media-tile">
      <div class="media-tile-head">
        <span class="media-tile-icon"><Icon :name="it.icon" :size="12" /></span>
        <span class="media-tile-label">{{ it.label }}</span>
      </div>
      <div class="media-tile-value">{{ it.value }}</div>
      <div class="media-tile-unit">{{ it.unit }}</div>
    </div>
  </div>
</template>

<style scoped>
.media-tiles {
  display: grid;
  grid-template-columns: repeat(4, 1fr);
  gap: 8px;
}
.media-tile {
  background: rgba(148, 163, 184, 0.06);
  border: 1px solid rgba(148, 163, 184, 0.08);
  border-radius: 10px;
  padding: 10px 10px 8px;
  min-width: 0;
}
.media-tile-head {
  display: flex;
  align-items: center;
  gap: 5px;
  color: var(--text-dim);
  font-size: 10.5px;
  white-space: nowrap;
  overflow: hidden;
}
.media-tile-icon {
  display: flex;
  align-items: center;
  color: var(--accent);
}
.media-tile-label {
  overflow: hidden;
  text-overflow: ellipsis;
}
.media-tile-value {
  margin-top: 8px;
  color: var(--text-hi);
  font-size: 15px;
  font-weight: 700;
  font-family: var(--mono);
}
.media-tile-unit {
  margin-top: 2px;
  color: var(--text-mute);
  font-size: 10px;
}
</style>
