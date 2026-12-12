<script setup lang="ts">
import { computed } from 'vue'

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

const emit = defineEmits<{ (event: 'view-round', round: WebsiteProbeRound): void }>()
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
  return `${date} · 成功 ${round.succeeded} · 失败 ${round.failed} · 未知 ${round.unknown} · 查看本轮节点`
}
</script>

<template>
  <section class="request-history" aria-label="请求记录">
    <div class="history-heading">
      <span class="history-title">请求记录 <span class="history-window">最近 {{ limit }} 轮</span></span>
      <div v-if="rounds.length" class="history-counts">
        <span class="count-success">成功 {{ totals.succeeded }}</span>
        <span class="count-failure">失败 {{ totals.failed }}</span>
        <span v-if="totals.unknown">未知 {{ totals.unknown }}</span>
      </div>
      <span v-else class="history-window">暂无记录</span>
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
        aria-haspopup="dialog"
        @click="emit('view-round', round)"
      />
    </div>
  </section>
</template>

<style scoped>
.request-history {
  margin-top: 14px;
  padding: 9px 10px 6px;
  border: 1px solid var(--zp-border);
  border-radius: 8px;
  background: var(--zp-bg-elevated);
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
}
.history-title { font-weight: 600; }
.history-window {
  font-weight: 400;
}
.history-title .history-window { margin-inline-start: 4px; }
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
  display: grid;
  align-items: center;
  height: 27px;
  min-width: 0;
  padding: 0;
  border: 0;
  background: transparent;
}
.history-cell::before {
  content: '';
  height: 11px;
  border-radius: 3px;
  background: var(--cell-color);
}
button.history-cell { cursor: pointer; }
button.history-cell:focus-visible { outline: none; }
button.history-cell:hover::before,
button.history-cell:focus-visible::before {
  outline: 1px solid var(--zp-text-primary);
  outline-offset: 1px;
}
.is-empty { --cell-color: var(--zp-code-bg); }
.is-up { --cell-color: var(--zp-emerald); }
.is-partial { --cell-color: var(--zp-amber); }
.is-down { --cell-color: var(--zp-rose); }
.is-unknown { --cell-color: var(--zp-text-muted); }
</style>
