<script setup lang="ts">
import { ref, computed, nextTick, onMounted, onUnmounted } from 'vue'
import { NSwitch } from 'naive-ui'
import type { ECSPingNodeItem } from '../api'
import { CHINA_MAP_VIEWBOX, CHINA_PROVINCES, CHINA_SCS_INSET, type ChinaProvinceShape } from './chinaMapPaths'

const props = defineProps<{
  nodes: ECSPingNodeItem[]
}>()

type CarrierFilter = 'all' | '中国电信' | '中国联通' | '中国移动'
type ColorMetric = 'avg' | 'min'
type LatencyTierKey = 'timeout' | 'gt250' | '201_250' | '101_200' | '51_100' | 'lte50'

interface LegendTier {
  key: LatencyTierKey
  label: string
  color: string
}

const LEGEND_TIERS: LegendTier[] = [
  { key: 'timeout', label: '超时', color: '#ed1c24' },
  { key: 'gt250', label: '>250ms', color: '#f58a1f' },
  { key: '201_250', label: '201ms-250ms', color: '#f4ea2a' },
  { key: '101_200', label: '101ms-200ms', color: '#a7f042' },
  { key: '51_100', label: '51ms-100ms', color: '#38cf38' },
  { key: 'lte50', label: '<=50ms', color: '#1c9e2c' }
]

const TIER_COLOR_MAP: Record<LatencyTierKey, string> = {
  timeout: '#ed1c24',
  gt250: '#f58a1f',
  '201_250': '#f4ea2a',
  '101_200': '#a7f042',
  '51_100': '#38cf38',
  lte50: '#1c9e2c'
}

const scopeTab = ref<'china' | 'overseas'>('china')
const carrierFilter = ref<CarrierFilter>('all')
const colorMetric = ref<ColorMetric>('avg')
const showTimeoutBolts = ref(true)
const hoveredLegendTier = ref<LatencyTierKey | null>(null)
const hoveredTableRegion = ref<string | null>(null)

// Map tooltip state (teleported to body with fixed viewport coordinates so parent overflow never clips it)
const mapStageRef = ref<HTMLElement | null>(null)
const tooltipRef = ref<HTMLElement | null>(null)
const hoveredProvName = ref<string | null>(null)
const tooltipPos = ref({ x: -9999, y: -9999 })
let lastPointer = { x: 0, y: 0 }

const chinaNodes = computed(() =>
  (props.nodes || []).filter((n) => n.province !== '' || n.region !== '海外地区')
)
const overseasNodes = computed(() =>
  (props.nodes || []).filter((n) => n.province === '' && n.region === '海外地区')
)

const activeScopeNodes = computed(() =>
  scopeTab.value === 'overseas' && overseasNodes.value.length > 0 ? overseasNodes.value : chinaNodes.value
)

const validScopeCount = computed(() => activeScopeNodes.value.filter((n) => !n.timeout && n.latency_ms > 0).length)
const timeoutScopeCount = computed(() => activeScopeNodes.value.filter((n) => n.timeout).length)
const reachablePct = computed(() => {
  const total = activeScopeNodes.value.length
  if (!total) return 0
  return Math.round((validScopeCount.value * 100) / total)
})

const availableCarriers = computed(() => {
  const counts: Record<CarrierFilter, number> = {
    all: chinaNodes.value.length,
    中国电信: 0,
    中国联通: 0,
    中国移动: 0
  }
  for (const n of chinaNodes.value) {
    if (n.carrier === '中国电信' || n.carrier === '中国联通' || n.carrier === '中国移动') {
      counts[n.carrier]++
    }
  }
  const opts: { key: CarrierFilter; short: string; count: number }[] = [
    { key: 'all', short: '全部三网', count: counts.all }
  ]
  if (counts['中国电信'] > 0) opts.push({ key: '中国电信', short: '电信', count: counts['中国电信'] })
  if (counts['中国联通'] > 0) opts.push({ key: '中国联通', short: '联通', count: counts['中国联通'] })
  if (counts['中国移动'] > 0) opts.push({ key: '中国移动', short: '移动', count: counts['中国移动'] })
  return opts
})

const filteredMapNodes = computed(() => {
  if (carrierFilter.value === 'all') return chinaNodes.value
  return chinaNodes.value.filter((n) => n.carrier === carrierFilter.value)
})

function classifyLatencyTier(ms: number): LatencyTierKey {
  if (ms <= 50) return 'lte50'
  if (ms <= 100) return '51_100'
  if (ms <= 200) return '101_200'
  if (ms <= 250) return '201_250'
  return 'gt250'
}

interface ProvincePingStat {
  province: string
  totalCount: number
  validCount: number
  timeoutCount: number
  avgMs: number
  minMs: number
  maxMs: number
  tier: LatencyTierKey | null
  fillColor: string
  hasPartialTimeout: boolean
  nodes: ECSPingNodeItem[]
}

const provinceStatsMap = computed<Record<string, ProvincePingStat>>(() => {
  const bucket: Record<string, ECSPingNodeItem[]> = {}
  for (const n of filteredMapNodes.value) {
    if (!n.province) continue
    if (!bucket[n.province]) bucket[n.province] = []
    bucket[n.province].push(n)
  }

  const out: Record<string, ProvincePingStat> = {}
  for (const shape of CHINA_PROVINCES) {
    const list = bucket[shape.name] || []
    if (!list.length) {
      out[shape.name] = {
        province: shape.name,
        totalCount: 0,
        validCount: 0,
        timeoutCount: 0,
        avgMs: 0,
        minMs: 0,
        maxMs: 0,
        tier: null,
        fillColor: 'var(--zp-ping-untested)',
        hasPartialTimeout: false,
        nodes: []
      }
      continue
    }

    const valid = list.filter((x) => !x.timeout && x.latency_ms > 0)
    const timeouts = list.length - valid.length
    const sorted = [...list].sort((a, b) => {
      if (a.timeout !== b.timeout) return a.timeout ? 1 : -1
      return a.latency_ms - b.latency_ms
    })

    if (valid.length === 0) {
      out[shape.name] = {
        province: shape.name,
        totalCount: list.length,
        validCount: 0,
        timeoutCount: timeouts,
        avgMs: 0,
        minMs: 0,
        maxMs: 0,
        tier: 'timeout',
        fillColor: TIER_COLOR_MAP.timeout,
        hasPartialTimeout: false,
        nodes: sorted
      }
      continue
    }

    let sum = 0
    let minV = Infinity
    let maxV = 0
    for (const v of valid) {
      sum += v.latency_ms
      if (v.latency_ms < minV) minV = v.latency_ms
      if (v.latency_ms > maxV) maxV = v.latency_ms
    }
    const avgV = Math.round(sum / valid.length)
    const refMs = colorMetric.value === 'min' ? minV : avgV
    const tier = classifyLatencyTier(refMs)

    out[shape.name] = {
      province: shape.name,
      totalCount: list.length,
      validCount: valid.length,
      timeoutCount: timeouts,
      avgMs: avgV,
      minMs: minV,
      maxMs: maxV,
      tier,
      fillColor: TIER_COLOR_MAP[tier],
      hasPartialTimeout: timeouts > 0,
      nodes: sorted
    }
  }
  return out
})

const hoveredProvinceData = computed(() => {
  if (!hoveredProvName.value) return null
  const shape = CHINA_PROVINCES.find((p) => p.name === hoveredProvName.value)
  const stat = provinceStatsMap.value[hoveredProvName.value]
  if (!shape || !stat) return null
  return { shape, stat }
})

function isProvinceDimmed(shape: ChinaProvinceShape): boolean {
  const st = provinceStatsMap.value[shape.name]
  if (hoveredLegendTier.value) {
    return st?.tier !== hoveredLegendTier.value
  }
  if (hoveredTableRegion.value) {
    return shape.region !== hoveredTableRegion.value
  }
  return false
}

function onProvinceEnter(shape: ChinaProvinceShape, ev: MouseEvent) {
  hoveredProvName.value = shape.name
  lastPointer = { x: ev.clientX, y: ev.clientY }
  applySmartTooltipPosition()
  nextTick(() => {
    if (hoveredProvName.value) {
      applySmartTooltipPosition()
    }
  })
}

function onProvinceMove(ev: MouseEvent) {
  if (!hoveredProvName.value) return
  lastPointer = { x: ev.clientX, y: ev.clientY }
  applySmartTooltipPosition()
}

function onProvinceLeave() {
  hoveredProvName.value = null
}

function applySmartTooltipPosition() {
  const vw = window.innerWidth || 1280
  const vh = window.innerHeight || 800
  const tipEl = tooltipRef.value
  const tipW = tipEl?.offsetWidth || 226
  const tipH = tipEl?.offsetHeight || 215
  const gap = 15

  let x = lastPointer.x + gap
  if (x + tipW + 12 > vw) {
    x = lastPointer.x - tipW - gap
  }
  x = Math.max(12, Math.min(x, vw - tipW - 12))

  // Flip above cursor when near viewport bottom OR in lower portion of map stage
  const stageRect = mapStageRef.value?.getBoundingClientRect()
  const inLowerMap = stageRect ? lastPointer.y > stageRect.top + stageRect.height * 0.56 : false
  let y = lastPointer.y + gap
  if (y + tipH + 14 > vh || (inLowerMap && lastPointer.y - tipH - gap >= 12)) {
    y = lastPointer.y - tipH - gap
  }
  y = Math.max(12, Math.min(y, vh - tipH - 12))

  tooltipPos.value = { x: Math.round(x), y: Math.round(y) }
}

function dismissTooltipOnScroll() {
  if (hoveredProvName.value) {
    hoveredProvName.value = null
  }
}

onMounted(() => {
  window.addEventListener('scroll', dismissTooltipOnScroll, { passive: true, capture: true })
})

onUnmounted(() => {
  window.removeEventListener('scroll', dismissTooltipOnScroll, { capture: true })
})

interface SummaryTableRow {
  key: string
  label: string
  kind: 'all' | 'carrier' | 'region'
  totalCount: number
  validCount: number
  timeoutCount: number
  fastest: ECSPingNodeItem | null
  slowest: ECSPingNodeItem | null
  avgMs: number
}

function buildSummaryRow(
  key: string,
  label: string,
  kind: SummaryTableRow['kind'],
  subset: ECSPingNodeItem[]
): SummaryTableRow {
  const valid = subset.filter((n) => !n.timeout && n.latency_ms > 0)
  const timeoutCount = subset.length - valid.length
  if (!valid.length) {
    return {
      key,
      label,
      kind,
      totalCount: subset.length,
      validCount: 0,
      timeoutCount,
      fastest: null,
      slowest: null,
      avgMs: 0
    }
  }
  let fastest = valid[0]
  let slowest = valid[0]
  let sum = 0
  for (const item of valid) {
    sum += item.latency_ms
    if (item.latency_ms < fastest.latency_ms) fastest = item
    if (item.latency_ms > slowest.latency_ms) slowest = item
  }
  return {
    key,
    label,
    kind,
    totalCount: subset.length,
    validCount: valid.length,
    timeoutCount,
    fastest,
    slowest,
    avgMs: Math.round(sum / valid.length)
  }
}

const summaryRows = computed<SummaryTableRow[]>(() => {
  if (scopeTab.value === 'overseas' && overseasNodes.value.length > 0) {
    return [buildSummaryRow('overseas_all', '海外全部节点', 'all', overseasNodes.value)]
  }

  const src = chinaNodes.value
  const definitions: { key: string; label: string; kind: SummaryTableRow['kind']; match: (n: ECSPingNodeItem) => boolean }[] = [
    { key: 'all', label: '全部节点', kind: 'all', match: () => true },
    { key: '中国电信', label: '中国电信', kind: 'carrier', match: (n) => n.carrier === '中国电信' },
    { key: '中国联通', label: '中国联通', kind: 'carrier', match: (n) => n.carrier === '中国联通' },
    { key: '中国移动', label: '中国移动', kind: 'carrier', match: (n) => n.carrier === '中国移动' },
    { key: '华东地区', label: '华东地区', kind: 'region', match: (n) => n.region === '华东地区' },
    { key: '华南地区', label: '华南地区', kind: 'region', match: (n) => n.region === '华南地区' },
    { key: '华中地区', label: '华中地区', kind: 'region', match: (n) => n.region === '华中地区' },
    { key: '华北地区', label: '华北地区', kind: 'region', match: (n) => n.region === '华北地区' },
    { key: '西南地区', label: '西南地区', kind: 'region', match: (n) => n.region === '西南地区' },
    { key: '西北地区', label: '西北地区', kind: 'region', match: (n) => n.region === '西北地区' },
    { key: '东北地区', label: '东北地区', kind: 'region', match: (n) => n.region === '东北地区' },
    { key: '港澳台', label: '港澳台', kind: 'region', match: (n) => n.region === '港澳台' }
  ]

  const rows: SummaryTableRow[] = []
  for (const def of definitions) {
    const subset = src.filter(def.match)
    if (subset.length === 0) continue
    rows.push(buildSummaryRow(def.key, def.label, def.kind, subset))
  }
  return rows
})

function onClickSummaryRow(row: SummaryTableRow) {
  if (row.kind === 'all') {
    carrierFilter.value = 'all'
  } else if (row.kind === 'carrier') {
    const target = row.key as CarrierFilter
    carrierFilter.value = carrierFilter.value === target ? 'all' : target
  }
}

function onHoverSummaryRow(row: SummaryTableRow | null) {
  if (!row || row.kind !== 'region') {
    hoveredTableRegion.value = null
    return
  }
  hoveredTableRegion.value = row.key
}

function isRowActiveFilter(row: SummaryTableRow): boolean {
  if (row.kind === 'carrier' && carrierFilter.value === row.key) return true
  return false
}

const scsInsetFill = computed(() => {
  const hn = provinceStatsMap.value['海南']
  if (hn && hn.totalCount > 0) return hn.fillColor
  const gd = provinceStatsMap.value['广东']
  if (gd && gd.totalCount > 0) return gd.fillColor
  return 'var(--zp-ping-untested)'
})
</script>

<template>
  <div class="zp-ping-board">
    <!-- LEFT PANE: China Provincial Choropleth Map -->
    <div class="zp-ping-pane zp-ping-map-pane">
      <div class="zp-ping-map-toolbar">
        <div class="zp-ping-filter-group">
          <button
            v-for="c in availableCarriers"
            :key="c.key"
            type="button"
            class="zp-ping-pill-btn"
            :class="{ 'is-active': carrierFilter === c.key }"
            @click="carrierFilter = c.key"
          >
            {{ c.short }}
          </button>

          <span class="zp-ping-divider" />

          <button
            type="button"
            class="zp-ping-metric-toggle"
            :title="colorMetric === 'avg' ? '当前按各省有效节点平均延迟着色，点击切换为最快节点着色' : '当前按各省最快节点延迟着色，点击切换为平均延迟着色'"
            @click="colorMetric = colorMetric === 'avg' ? 'min' : 'avg'"
          >
            {{ colorMetric === 'avg' ? '按均延着色' : '按最快着色' }}
          </button>
        </div>

        <label class="zp-ping-bolt-switch" title="显示或隐藏省内局部节点超时闪电标记">
          <svg class="zp-bolt-icon-inline" viewBox="0 0 12 16" aria-hidden="true">
            <path d="M7.4 0.6L1.2 9.1H6.0L4.6 15.4L10.8 6.9H6.0L7.4 0.6Z" fill="#ed1c24" />
          </svg>
          <n-switch v-model:value="showTimeoutBolts" size="small" />
        </label>
      </div>

      <div ref="mapStageRef" class="zp-ping-map-stage" @mouseleave="onProvinceLeave">
        <svg
          class="zp-china-svg"
          :viewBox="CHINA_MAP_VIEWBOX"
          role="img"
          aria-label="中国全国三网 Ping 延迟分省热力地图"
        >
          <defs>
            <clipPath :id="CHINA_SCS_INSET.clipId">
              <rect
                :x="CHINA_SCS_INSET.x"
                :y="CHINA_SCS_INSET.y"
                :width="CHINA_SCS_INSET.width"
                :height="CHINA_SCS_INSET.height"
                rx="4"
              />
            </clipPath>
          </defs>

          <!-- 34 Provincial Polygons -->
          <g class="zp-china-provinces">
            <path
              v-for="prov in CHINA_PROVINCES"
              :key="prov.id"
              :d="prov.d"
              class="zp-prov-path"
              :class="{
                'is-hovered': hoveredProvName === prov.name,
                'is-dimmed': isProvinceDimmed(prov),
                'is-untested': !provinceStatsMap[prov.name]?.totalCount
              }"
              :style="{ fill: provinceStatsMap[prov.name]?.fillColor || 'var(--zp-ping-untested)' }"
              @mouseenter="onProvinceEnter(prov, $event)"
              @mousemove="onProvinceMove"
            />
          </g>

          <!-- Top-layer unbroken outline for hovered province -->
          <path
            v-if="hoveredProvinceData"
            :d="hoveredProvinceData.shape.d"
            class="zp-prov-hover-outline"
            pointer-events="none"
          />

          <!-- Partial-Timeout Lightning Bolt Markers (ITDOG style) -->
          <g v-if="showTimeoutBolts" class="zp-china-bolts" pointer-events="none">
            <template v-for="prov in CHINA_PROVINCES" :key="`bolt-${prov.id}`">
              <g
                v-if="provinceStatsMap[prov.name]?.hasPartialTimeout"
                :transform="`translate(${prov.cx}, ${prov.cy})`"
                :class="{ 'is-dimmed': isProvinceDimmed(prov) }"
              >
                <path
                  d="M1.3 -6.2L-4.0 1.0H-0.2L-1.4 6.4L4.0 -0.9H0.2L1.3 -6.2Z"
                  class="zp-map-bolt-glyph"
                />
              </g>
            </template>
          </g>

          <!-- South China Sea Inset Box -->
          <g class="zp-scs-inset" pointer-events="none">
            <rect
              :x="CHINA_SCS_INSET.x"
              :y="CHINA_SCS_INSET.y"
              :width="CHINA_SCS_INSET.width"
              :height="CHINA_SCS_INSET.height"
              rx="4"
              class="zp-scs-frame-bg"
            />
            <g :clip-path="`url(#${CHINA_SCS_INSET.clipId})`">
              <path
                :d="CHINA_SCS_INSET.landPath"
                :style="{ fill: scsInsetFill }"
                class="zp-scs-land"
              />
              <path :d="CHINA_SCS_INSET.dashPath" class="zp-scs-dash" />
            </g>
            <rect
              :x="CHINA_SCS_INSET.x"
              :y="CHINA_SCS_INSET.y"
              :width="CHINA_SCS_INSET.width"
              :height="CHINA_SCS_INSET.height"
              rx="4"
              class="zp-scs-frame-border"
            />
            <text
              :x="CHINA_SCS_INSET.x + CHINA_SCS_INSET.width - 6"
              :y="CHINA_SCS_INSET.y + CHINA_SCS_INSET.height - 6"
              text-anchor="end"
              class="zp-scs-caption"
            >
              南海诸岛
            </text>
          </g>
        </svg>

        <!-- Bottom-Left 6-Tier Color Legend (ITDOG layout) -->
        <div class="zp-ping-legend" @mouseleave="hoveredLegendTier = null">
          <div
            v-for="tier in LEGEND_TIERS"
            :key="tier.key"
            class="zp-legend-item"
            :class="{ 'is-active': hoveredLegendTier === tier.key }"
            @mouseenter="hoveredLegendTier = tier.key"
          >
            <span class="zp-legend-swatch" :style="{ backgroundColor: tier.color }" />
            <span class="zp-legend-label zp-tabular">{{ tier.label }}</span>
          </div>
        </div>

        <!-- Floating Province Detail Tooltip (teleported to body to prevent overflow clipping) -->
        <Teleport to="body">
          <div
            v-if="hoveredProvinceData"
            ref="tooltipRef"
            class="zp-map-tooltip"
            :style="{ left: `${tooltipPos.x}px`, top: `${tooltipPos.y}px` }"
          >
            <div class="zp-tip-head">
              <strong>{{ hoveredProvinceData.shape.fullName }}</strong>
              <span class="zp-tip-region">{{ hoveredProvinceData.shape.region }}</span>
            </div>

            <template v-if="hoveredProvinceData.stat.totalCount > 0">
              <div class="zp-tip-metrics zp-tabular">
                <template v-if="hoveredProvinceData.stat.validCount > 0">
                  <span>均延 <strong>{{ hoveredProvinceData.stat.avgMs }}ms</strong></span>
                  <span>最快 <strong>{{ hoveredProvinceData.stat.minMs }}ms</strong></span>
                </template>
                <span v-else class="zp-text-timeout">全部节点超时</span>
                <span v-if="hoveredProvinceData.stat.timeoutCount > 0" class="zp-text-timeout">
                  ⚡ 超时 {{ hoveredProvinceData.stat.timeoutCount }}/{{ hoveredProvinceData.stat.totalCount }}
                </span>
              </div>

              <div class="zp-tip-nodes">
                <div
                  v-for="(nd, idx) in hoveredProvinceData.stat.nodes.slice(0, 9)"
                  :key="`${nd.name}-${idx}`"
                  class="zp-tip-node-row zp-tabular"
                >
                  <span class="zp-tip-node-name">{{ nd.name }}</span>
                  <span v-if="nd.timeout" class="zp-tip-ms is-timeout">超时</span>
                  <span v-else class="zp-tip-ms">{{ nd.latency_ms }}ms</span>
                </div>
                <div v-if="hoveredProvinceData.stat.nodes.length > 9" class="zp-tip-more">
                  等共 {{ hoveredProvinceData.stat.nodes.length }} 个采样点
                </div>
              </div>
            </template>
            <div v-else class="zp-tip-empty">
              当前筛选条件下暂无该省采样节点
            </div>
          </div>
        </Teleport>
      </div>
    </div>

    <!-- RIGHT PANE: Regional & Carrier Summary Table -->
    <div class="zp-ping-pane zp-ping-table-pane">
      <div class="zp-ping-table-header">
        <div class="zp-scope-tabs">
          <button
            type="button"
            class="zp-scope-tab"
            :class="{ 'is-active': scopeTab === 'china' }"
            @click="scopeTab = 'china'"
          >
            中国地区
          </button>
          <button
            v-if="overseasNodes.length > 0"
            type="button"
            class="zp-scope-tab"
            :class="{ 'is-active': scopeTab === 'overseas' }"
            @click="scopeTab = 'overseas'"
          >
            海外地区 ({{ overseasNodes.length }})
          </button>
        </div>

        <div class="zp-ping-progress-info zp-tabular">
          <span class="zp-node-count-badge">{{ activeScopeNodes.length }}</span>
          <span class="zp-progress-text">
            个监测点参与测试<template v-if="timeoutScopeCount > 0">（超时 {{ timeoutScopeCount }}）</template>，连通率:
          </span>
          <div class="zp-reach-bar" :title="`有效响应 ${validScopeCount} 个 / 超时 ${timeoutScopeCount} 个`">
            <div class="zp-reach-fill" :style="{ width: `${Math.max(6, reachablePct)}%` }" />
            <span class="zp-reach-label">{{ reachablePct }}%</span>
          </div>
        </div>
      </div>

      <div class="zp-ping-table-wrap" @mouseleave="onHoverSummaryRow(null)">
        <table class="zp-itdog-table zp-tabular">
          <thead>
            <tr>
              <th>区域/运营商</th>
              <th>最快</th>
              <th>最慢</th>
              <th>平均</th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="row in summaryRows"
              :key="row.key"
              :class="{
                'is-clickable': row.kind === 'carrier' || row.kind === 'all',
                'is-selected': isRowActiveFilter(row)
              }"
              @click="onClickSummaryRow(row)"
              @mouseenter="onHoverSummaryRow(row)"
            >
              <td class="zp-col-region">
                <span class="zp-region-title">{{ row.label }}</span>
                <span
                  v-if="row.timeoutCount > 0 && row.validCount > 0"
                  class="zp-row-loss-dot"
                  :title="`该分组共 ${row.totalCount} 个监测点，其中 ${row.timeoutCount} 个超时 (9999)`"
                >
                  ⚡{{ row.timeoutCount }}
                </span>
              </td>

              <td>
                <template v-if="row.fastest">
                  <span class="zp-node-label">{{ row.fastest.name }}</span>
                  <span class="zp-ms-accent">{{ row.fastest.latency_ms }}ms</span>
                </template>
                <span v-else class="zp-text-timeout">全部超时</span>
              </td>

              <td>
                <template v-if="row.slowest">
                  <span class="zp-node-label">{{ row.slowest.name }}</span>
                  <span class="zp-ms-accent">{{ row.slowest.latency_ms }}ms</span>
                </template>
                <span v-else class="zp-text-timeout">全部超时</span>
              </td>

              <td class="zp-col-avg">
                <span v-if="row.validCount > 0" class="zp-ms-accent zp-ms-avg">{{ row.avgMs }}ms</span>
                <span v-else class="zp-text-timeout">超时</span>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  </div>
</template>

<style scoped>
.zp-ping-board {
  --zp-ping-untested: color-mix(in srgb, var(--zp-text-muted) 22%, var(--zp-bg-elevated));
  --zp-ping-border-stroke: rgba(255, 255, 255, 0.88);
  --zp-ping-untested-stroke: var(--zp-border-strong);
  --zp-ping-ms-color: var(--zp-sky);

  display: grid;
  grid-template-columns: minmax(320px, 1.04fr) minmax(340px, 1.16fr);
  gap: 14px;
  align-items: stretch;
}

@media (max-width: 980px) {
  .zp-ping-board {
    grid-template-columns: 1fr;
  }
}

.zp-ping-pane {
  background: var(--zp-bg-surface);
  border: 1px solid var(--zp-border);
  border-radius: 12px;
  box-shadow: var(--zp-shadow-sm);
  display: flex;
  flex-direction: column;
  overflow: hidden;
}

/* Map Toolbar */
.zp-ping-map-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 10px 14px 4px;
  flex-wrap: wrap;
}

.zp-ping-filter-group {
  display: flex;
  align-items: center;
  gap: 5px;
  flex-wrap: wrap;
}

.zp-ping-pill-btn {
  border: 1px solid var(--zp-border-strong);
  background: var(--zp-bg-elevated);
  color: var(--zp-text-secondary);
  font-size: 11.5px;
  font-weight: 600;
  padding: 3px 9px;
  border-radius: 6px;
  cursor: pointer;
  transition: all 0.15s ease;
}

.zp-ping-pill-btn:hover {
  border-color: var(--zp-accent);
  color: var(--zp-text-primary);
}

.zp-ping-pill-btn.is-active {
  background: #3b6ef5;
  border-color: #3b6ef5;
  color: #ffffff;
}

.zp-ping-divider {
  width: 1px;
  height: 14px;
  background: var(--zp-border-strong);
  margin: 0 2px;
}

.zp-ping-metric-toggle {
  border: 1px dashed var(--zp-border-strong);
  background: transparent;
  color: var(--zp-text-muted);
  font-size: 11px;
  padding: 2px 7px;
  border-radius: 5px;
  cursor: pointer;
  transition: color 0.15s ease, border-color 0.15s ease;
}

.zp-ping-metric-toggle:hover {
  color: var(--zp-text-primary);
  border-color: var(--zp-accent);
}

.zp-ping-bolt-switch {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  cursor: pointer;
  user-select: none;
}

.zp-bolt-icon-inline {
  width: 11px;
  height: 15px;
  display: block;
}

/* SVG Map Stage */
.zp-ping-map-stage {
  position: relative;
  flex: 1;
  min-height: 360px;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 4px 10px 12px;
}

.zp-china-svg {
  width: 100%;
  height: auto;
  max-height: 470px;
  display: block;
  user-select: none;
}

.zp-prov-path {
  stroke: var(--zp-ping-border-stroke);
  stroke-width: 0.9;
  stroke-linejoin: round;
  transition: opacity 0.16s ease, filter 0.14s ease, stroke-width 0.14s ease;
  cursor: pointer;
}

.zp-prov-path.is-untested {
  stroke: var(--zp-ping-untested-stroke);
}

.zp-prov-path.is-hovered {
  filter: brightness(1.06);
}

.zp-prov-hover-outline {
  fill: none;
  stroke: var(--zp-text-primary);
  stroke-width: 1.85;
  stroke-linejoin: round;
}

.zp-prov-path.is-dimmed,
.zp-china-bolts g.is-dimmed {
  opacity: 0.24;
}

.zp-map-bolt-glyph {
  fill: #e60012;
  stroke: rgba(255, 255, 255, 0.92);
  stroke-width: 1.35;
  paint-order: stroke fill;
  stroke-linejoin: round;
}

/* South China Sea Inset */
.zp-scs-frame-bg {
  fill: var(--zp-bg-elevated);
  fill-opacity: 0.65;
}

.zp-scs-frame-border {
  fill: none;
  stroke: var(--zp-border-strong);
  stroke-width: 1;
}

.zp-scs-land {
  stroke: var(--zp-ping-untested-stroke);
  stroke-width: 0.65;
}

.zp-scs-dash {
  fill: none;
  stroke: var(--zp-text-muted);
  stroke-width: 1.25;
  stroke-linecap: round;
}

.zp-scs-caption {
  font-size: 9.5px;
  fill: var(--zp-text-muted);
}

/* Bottom-Left 6-Tier Legend */
.zp-ping-legend {
  position: absolute;
  left: 16px;
  bottom: 14px;
  display: flex;
  flex-direction: column;
  gap: 5px;
  padding: 7px 9px;
  border-radius: 8px;
  background: color-mix(in srgb, var(--zp-bg-surface) 88%, transparent);
  backdrop-filter: blur(4px);
  border: 1px solid var(--zp-border);
}

.zp-legend-item {
  display: flex;
  align-items: center;
  gap: 8px;
  cursor: pointer;
  padding: 1px 3px;
  border-radius: 4px;
  transition: transform 0.12s ease, background 0.12s ease;
}

.zp-legend-item:hover,
.zp-legend-item.is-active {
  background: var(--zp-bg-elevated);
  transform: translateX(2px);
}

.zp-legend-swatch {
  width: 18px;
  height: 11px;
  border-radius: 3.5px;
  flex-shrink: 0;
  box-shadow: inset 0 0 0 1px rgba(0, 0, 0, 0.08);
}

.zp-legend-label {
  font-size: 11.5px;
  color: var(--zp-text-secondary);
  line-height: 1.2;
}

/* Floating Province Tooltip (fixed in viewport via Teleport) */
.zp-map-tooltip {
  position: fixed;
  z-index: 9999;
  width: 226px;
  pointer-events: none;
  padding: 10px 12px;
  border-radius: 10px;
  background: color-mix(in srgb, var(--zp-bg-surface) 96%, transparent);
  backdrop-filter: blur(10px);
  border: 1px solid var(--zp-border-strong);
  box-shadow: var(--zp-shadow-md);
  color: var(--zp-text-primary);
  font-size: 12px;
}

.zp-tip-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
  padding-bottom: 5px;
  margin-bottom: 5px;
  border-bottom: 1px solid var(--zp-border);
}

.zp-tip-region {
  font-size: 11px;
  color: var(--zp-text-muted);
}

.zp-tip-metrics {
  display: flex;
  flex-wrap: wrap;
  gap: 6px 10px;
  font-size: 11.5px;
  color: var(--zp-text-secondary);
  margin-bottom: 6px;
}

.zp-tip-nodes {
  display: flex;
  flex-direction: column;
  gap: 3px;
}

.zp-tip-node-row {
  display: flex;
  justify-content: space-between;
  align-items: center;
  font-size: 11.5px;
}

.zp-tip-node-name {
  color: var(--zp-text-secondary);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  max-width: 145px;
}

.zp-tip-ms {
  font-weight: 600;
  color: var(--zp-sky);
}

.zp-tip-ms.is-timeout,
.zp-text-timeout {
  color: var(--zp-rose);
  font-weight: 600;
}

.zp-tip-more,
.zp-tip-empty {
  font-size: 11px;
  color: var(--zp-text-muted);
  margin-top: 2px;
}

/* Right Table Pane */
.zp-ping-table-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 10px;
  padding: 11px 14px;
  border-bottom: 1px solid var(--zp-border);
}

.zp-scope-tabs {
  display: flex;
  align-items: center;
  gap: 6px;
}

.zp-scope-tab {
  border: none;
  background: transparent;
  color: var(--zp-text-secondary);
  font-size: 12.5px;
  font-weight: 600;
  padding: 4px 11px;
  border-radius: 5px;
  cursor: pointer;
  transition: all 0.15s ease;
}

.zp-scope-tab:hover {
  color: var(--zp-text-primary);
  background: var(--zp-bg-elevated);
}

.zp-scope-tab.is-active {
  background: #3b6ef5;
  color: #ffffff;
}

.zp-ping-progress-info {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
  font-size: 12px;
  color: var(--zp-text-secondary);
}

.zp-node-count-badge {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  padding: 1px 7px;
  border-radius: 5px;
  background: rgba(59, 110, 245, 0.13);
  color: var(--zp-ping-ms-color);
  font-weight: 700;
  font-size: 12px;
}

.zp-reach-bar {
  position: relative;
  width: 106px;
  height: 17px;
  border-radius: 999px;
  background: color-mix(in srgb, var(--zp-text-muted) 45%, var(--zp-bg-elevated));
  overflow: hidden;
  display: inline-flex;
  align-items: center;
  justify-content: center;
}

.zp-reach-fill {
  position: absolute;
  left: 0;
  top: 0;
  bottom: 0;
  background: #3b6ef5;
  border-radius: 999px;
  transition: width 0.3s ease;
}

.zp-reach-label {
  position: relative;
  z-index: 1;
  font-size: 10.5px;
  font-weight: 700;
  color: #ffffff;
  text-shadow: 0 1px 2px rgba(0, 0, 0, 0.45);
}

.zp-ping-table-wrap {
  flex: 1;
  overflow-x: auto;
}

.zp-itdog-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 12.5px;
}

.zp-itdog-table th {
  padding: 10px 10px;
  text-align: center;
  font-weight: 600;
  color: var(--zp-text-secondary);
  background: var(--zp-bg-elevated);
  border-bottom: 1px solid var(--zp-border);
  white-space: nowrap;
}

.zp-itdog-table td {
  padding: 9.5px 10px;
  text-align: center;
  border-bottom: 1px solid var(--zp-border);
  color: var(--zp-text-primary);
  white-space: nowrap;
}

.zp-itdog-table tbody tr:last-child td {
  border-bottom: none;
}

.zp-itdog-table tbody tr:hover td {
  background: var(--zp-bg-elevated);
}

.zp-itdog-table tbody tr.is-clickable {
  cursor: pointer;
}

.zp-itdog-table tbody tr.is-selected td {
  background: rgba(59, 110, 245, 0.09);
}

.zp-col-region {
  font-weight: 500;
  color: var(--zp-text-secondary);
}

.zp-region-title {
  color: var(--zp-text-primary);
}

.zp-row-loss-dot {
  display: inline-block;
  margin-left: 5px;
  padding: 0 4px;
  border-radius: 4px;
  font-size: 10.5px;
  font-weight: 600;
  color: var(--zp-rose);
  background: var(--zp-rose-soft);
}

.zp-node-label {
  margin-right: 5px;
  color: var(--zp-text-primary);
}

.zp-ms-accent {
  color: var(--zp-ping-ms-color);
  font-weight: 600;
}

.zp-ms-avg {
  font-weight: 700;
}
</style>
