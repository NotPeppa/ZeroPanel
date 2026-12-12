<script setup lang="ts">
import { computed, ref } from 'vue'

export interface WebsiteProbeRound {
  checked_at: string
  succeeded: number
  failed: number
  unknown: number
}

const props = defineProps<{
  rounds: WebsiteProbeRound[]
  limit: number
}>()

const selectedTime = ref<string>()
const selectedRound = computed(() => props.rounds.find((round) => round.checked_at === selectedTime.value))
const totals = computed(() => props.rounds.reduce((sum, round) => ({
  succeeded: sum.succeeded + round.succeeded,
  failed: sum.failed + round.failed,
  unknown: sum.unknown + round.unknown
}), { succeeded: 0, failed: 0, unknown: 0 }))

function roundTone(round: WebsiteProbeRound) {
  const total = round.succeeded + round.failed + round.unknown
  if (round.failed > total / 2) return 'down'
  if (round.failed > 0) return 'partial'
  if (round.unknown > 0) return 'unknown'
  return 'up'
}

function describeRound(round: WebsiteProbeRound) {
  const date = new Date(round.checked_at).toLocaleString()
  return `${date} · 成功 ${round.succeeded} · 失败 ${round.failed} · 未知 ${round.unknown}`
}

function selectRound(round: WebsiteProbeRound) {
  selectedTime.value = selectedTime.value === round.checked_at ? undefined : round.checked_at
}
</script>

<template>
  <section class="request-history" aria-label="请求记录">
    <div class="history-heading">
      <span>请求记录 <span class="history-window">最近 {{ limit }} 轮</span></span>
      <div class="history-counts">
        <span class="count-success">成功 {{ totals.succeeded }}</span>
        <span class="count-failure">失败 {{ totals.failed }}</span>
        <span v-if="totals.unknown">未知 {{ totals.unknown }}</span>
      </div>
    </div>
    <div class="history-strip" :style="{ gridTemplateColumns: `repeat(${limit}, minmax(0, 1fr))` }">
      <span
        v-for="slot in Math.max(0, limit - rounds.length)"
        :key="slot"
        class="history-cell is-empty"
        aria-hidden="true"
      />
      <button
        v-for="round in rounds"
        :key="round.checked_at"
        type="button"
        class="history-cell"
        :class="`is-${roundTone(round)}`"
        :title="describeRound(round)"
        :aria-label="describeRound(round)"
        :aria-pressed="selectedTime === round.checked_at"
        @click="selectRound(round)"
      />
    </div>
    <div class="history-detail" :title="selectedRound && describeRound(selectedRound)" aria-live="polite">
      <span v-if="selectedRound">{{ describeRound(selectedRound) }}</span>
      <span v-else-if="!rounds.length">暂无请求记录</span>
    </div>
  </section>
</template>

<style scoped>
.request-history {
  flex-shrink: 0;
  max-width: 560px;
  margin-top: 14px;
  color: var(--zp-text-secondary);
  font-size: 12px;
}
.history-heading,
.history-counts {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  gap: 4px 10px;
}
.history-heading {
  justify-content: space-between;
  margin-bottom: 6px;
}
.history-window {
  margin-inline-start: 4px;
  color: var(--zp-text-muted);
}
.history-counts {
  font-weight: 600;
  font-variant-numeric: tabular-nums;
}
.count-success { color: color-mix(in srgb, var(--zp-emerald) 72%, var(--zp-text-primary)); }
.count-failure { color: color-mix(in srgb, var(--zp-rose) 82%, var(--zp-text-primary)); }
.history-strip {
  display: grid;
  gap: clamp(2px, 0.35vw, 4px);
}
.history-cell {
  display: block;
  height: 16px;
  min-width: 0;
  padding: 0;
  border: 0;
  border-radius: 3px;
}
button.history-cell { cursor: pointer; }
button.history-cell:hover,
button.history-cell:focus-visible,
button.history-cell[aria-pressed='true'] {
  outline: 1px solid var(--zp-text-secondary);
  outline-offset: 1px;
}
.is-empty { background: var(--zp-code-bg); }
.is-up { background: var(--zp-emerald); }
.is-partial { background: var(--zp-amber); }
.is-down { background: var(--zp-rose); }
.is-unknown { background: var(--zp-text-muted); }
.history-detail {
  min-height: 18px;
  margin-top: 6px;
  overflow: hidden;
  line-height: 18px;
  white-space: nowrap;
  text-overflow: ellipsis;
}
</style>
