<script setup lang="ts">
import { ref, computed, watch } from 'vue'
import { customPanelLogo } from '../brand'

const props = withDefaults(
  defineProps<{
    size?: number
    src?: string
  }>(),
  {
    size: 34
  }
)

const effectiveSrc = computed(() => {
  if (props.src !== undefined) {
    return props.src.trim()
  }
  return customPanelLogo.value
})

const imgFailed = ref(false)
watch(effectiveSrc, () => {
  imgFailed.value = false
})

const uid = Math.random().toString(36).slice(2, 8)
const bgId = `zp-bg-${uid}`
const glowId = `zp-glow-${uid}`
const rimId = `zp-rim-${uid}`
const zId = `zp-z-${uid}`
</script>

<template>
  <img
    v-if="effectiveSrc && !imgFailed"
    :src="effectiveSrc"
    :width="props.size"
    :height="props.size"
    :style="{
      width: `${props.size}px`,
      height: `${props.size}px`,
      borderRadius: `${Math.round(props.size * 0.24)}px`
    }"
    class="zp-brand-logo-img"
    alt="Panel Logo"
    @error="imgFailed = true"
  />
  <svg
    v-else
    xmlns="http://www.w3.org/2000/svg"
    :width="props.size"
    :height="props.size"
    viewBox="0 0 64 64"
    fill="none"
    class="zp-brand-logo"
    aria-label="ZeroPanel Logo"
  >
    <defs>
      <linearGradient :id="bgId" x1="6" y1="4" x2="58" y2="60" gradientUnits="userSpaceOnUse">
        <stop offset="0%" stop-color="#312E81" />
        <stop offset="52%" stop-color="#4F46E5" />
        <stop offset="100%" stop-color="#0EA5E9" />
      </linearGradient>
      <radialGradient
        :id="glowId"
        cx="0"
        cy="0"
        r="1"
        gradientUnits="userSpaceOnUse"
        gradientTransform="translate(16 12) rotate(48) scale(44)"
      >
        <stop offset="0%" stop-color="#A5B4FC" stop-opacity="0.38" />
        <stop offset="100%" stop-color="#4F46E5" stop-opacity="0" />
      </radialGradient>
      <linearGradient :id="rimId" x1="4" y1="4" x2="60" y2="60" gradientUnits="userSpaceOnUse">
        <stop offset="0%" stop-color="#FFFFFF" stop-opacity="0.38" />
        <stop offset="100%" stop-color="#FFFFFF" stop-opacity="0.06" />
      </linearGradient>
      <linearGradient :id="zId" x1="18" y1="18" x2="46" y2="46" gradientUnits="userSpaceOnUse">
        <stop offset="0%" stop-color="#FFFFFF" />
        <stop offset="100%" stop-color="#E0F2FE" />
      </linearGradient>
    </defs>

    <!-- Squircle Base + Specular Highlight + Glass Rim -->
    <rect x="2" y="2" width="60" height="60" rx="16" :fill="`url(#${bgId})`" />
    <rect x="2" y="2" width="60" height="60" rx="16" :fill="`url(#${glowId})`" />
    <rect x="2.75" y="2.75" width="58.5" height="58.5" rx="15.25" :stroke="`url(#${rimId})`" stroke-width="1.5" />

    <!-- Dual-Plane Privilege Isolation Zero Arcs -->
    <path
      d="M13.2 24.5A20.4 20.4 0 0 1 24.5 13.2"
      stroke="#FFFFFF"
      stroke-opacity="0.24"
      stroke-width="2.4"
      stroke-linecap="round"
    />
    <path
      d="M50.8 39.5A20.4 20.4 0 0 1 39.5 50.8"
      stroke="#BAE6FD"
      stroke-opacity="0.28"
      stroke-width="2.4"
      stroke-linecap="round"
    />

    <!-- Crisp Geometric Z Monogram -->
    <path
      d="M19.5 20.5H44.5L19.5 43.5H35.2"
      :stroke="`url(#${zId})`"
      stroke-width="5.8"
      stroke-linecap="round"
      stroke-linejoin="round"
    />

    <!-- Live Core/Gateway Emerald Node -->
    <circle cx="44.5" cy="43.5" r="6" fill="#34D399" fill-opacity="0.28" />
    <circle cx="44.5" cy="43.5" r="3.4" fill="#6EE7B7" />
  </svg>
</template>

<style scoped>
.zp-brand-logo {
  display: inline-block;
  flex-shrink: 0;
  filter: drop-shadow(0 4px 12px rgba(79, 70, 229, 0.26));
}

.zp-brand-logo-img {
  display: inline-block;
  flex-shrink: 0;
  object-fit: contain;
}
</style>
