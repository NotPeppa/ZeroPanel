<script setup lang="ts">
import ZpIcon, { type ZpIconName } from './ZpIcon.vue'

defineProps<{
  icon: ZpIconName
  title: string
  subtitle?: string
  tone?: 'indigo' | 'emerald' | 'sky' | 'amber' | 'rose'
}>()
</script>

<template>
  <div class="zp-page-header">
    <div class="zp-page-header-left">
      <div class="zp-page-header-icon" :class="tone ? `is-${tone}` : ''">
        <ZpIcon :name="icon" :size="20" />
      </div>
      <div>
        <h2 class="zp-page-header-title">{{ title }}</h2>
        <p v-if="subtitle" class="zp-page-header-sub">{{ subtitle }}</p>
      </div>
    </div>
    <div class="zp-page-header-extra">
      <slot name="extra" />
      <slot name="actions" />
    </div>
  </div>
</template>

<style scoped>
.zp-page-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 12px;
  padding: 2px 2px 4px;
}

.zp-page-header-left {
  display: flex;
  align-items: center;
  gap: 13px;
}

.zp-page-header-icon {
  width: 40px;
  height: 40px;
  border-radius: 11px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  background: var(--zp-accent-soft);
  color: var(--zp-accent);
  box-shadow: inset 0 0 0 1px rgba(99, 102, 241, 0.16);
  flex-shrink: 0;
}

.zp-page-header-icon.is-emerald {
  background: var(--zp-emerald-soft);
  color: var(--zp-emerald);
  box-shadow: inset 0 0 0 1px rgba(16, 185, 129, 0.2);
}

.zp-page-header-icon.is-sky {
  background: var(--zp-sky-soft);
  color: var(--zp-sky);
  box-shadow: inset 0 0 0 1px rgba(14, 165, 233, 0.2);
}

.zp-page-header-icon.is-amber {
  background: var(--zp-amber-soft);
  color: var(--zp-amber);
  box-shadow: inset 0 0 0 1px rgba(245, 158, 11, 0.22);
}

.zp-page-header-icon.is-rose {
  background: var(--zp-rose-soft);
  color: var(--zp-rose);
  box-shadow: inset 0 0 0 1px rgba(239, 68, 68, 0.2);
}

.zp-page-header-title {
  margin: 0;
  font-size: 19px;
  font-weight: 700;
  letter-spacing: -0.015em;
  color: var(--zp-text-primary);
  line-height: 1.3;
}

.zp-page-header-sub {
  margin: 3px 0 0;
  font-size: 12.5px;
  color: var(--zp-text-secondary);
  line-height: 1.4;
}

.zp-page-header-extra {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
</style>
