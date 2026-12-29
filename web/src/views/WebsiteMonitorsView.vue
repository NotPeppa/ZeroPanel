<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import {
  NButton, NCard, NEmpty, NForm, NFormItem, NInput, NModal,
  NPopconfirm, NSpace, NSpin, NTag, useMessage
} from 'naive-ui'
import { apiRequest } from '../api'
import PageHeader from '../components/PageHeader.vue'
import ZpIcon from '../components/ZpIcon.vue'
import WebsiteRequestHistory, { type WebsiteProbeRound } from '../components/WebsiteRequestHistory.vue'

interface NodeResult {
  id: string
  name: string
  status: 'ok' | 'failed' | 'unknown'
  code?: number
  latency_ms?: number
  reason?: string
}

interface MonitorSnapshot {
  checked_at: string
  nodes: NodeResult[] | null
  failed: number
  unknown: number
}

interface Monitor {
  id: number
  name: string
  url: string
  status: 'pending' | 'up' | 'down' | 'unknown' | 'stale'
  alerting: boolean
  history: WebsiteProbeRound[]
  snapshot: MonitorSnapshot
}

const endpoint = '/website-monitors'
const message = useMessage()
const monitors = ref<Monitor[]>([])
const maxTargets = ref<number>()
const historySize = ref<number>()
const loadError = ref('')
const loading = ref(false)
const saving = ref(false)
const deleting = ref<number>()
const showEditor = ref(false)
const editingId = ref<number | null>(null)
const detailId = ref<number | null>(null)
const detailMonitor = computed(() => monitors.value.find((monitor) => monitor.id === detailId.value))
const detailRound = ref<WebsiteProbeRound>()
const historicalSnapshot = ref<MonitorSnapshot>()
const detailSnapshot = computed(() => detailRound.value ? historicalSnapshot.value : detailMonitor.value?.snapshot)
const detailError = ref('')
const loadingDetails = ref(false)
const name = ref('')
const url = ref('')
let refreshTimer: number | undefined
let loadController: AbortController | undefined
let detailController: AbortController | undefined

const verdicts = {
  pending: { label: '等待首次探测', type: 'default' },
  up: { label: '可用', type: 'success' },
  down: { label: '不可用', type: 'error' },
  unknown: { label: '结果不足', type: 'warning' },
  stale: { label: '结果已过期', type: 'warning' }
} as const
const nodeStatuses = {
  ok: { label: '成功', type: 'success' },
  failed: { label: '失败', type: 'error' },
  unknown: { label: '未知', type: 'default' }
} as const
const reasons: Record<string, string> = {
  timeout: '请求超时',
  request_failed: '连接、DNS、TLS 或重定向错误',
  non_public: '该节点仍使用旧版探测规则，未连接',
  invalid_target: '探测地址无效'
}

async function loadMonitors(quiet = false) {
  loadController?.abort()
  const controller = new AbortController()
  loadController = controller
  if (!quiet) loading.value = true
  try {
    const data = await apiRequest<{ items: Monitor[], max_targets: number, history_size: number }>(endpoint, { signal: controller.signal })
    if (controller.signal.aborted) return
    monitors.value = data.items
    maxTargets.value = data.max_targets
    historySize.value = data.history_size
    loadError.value = ''
  } catch (err) {
    if (!controller.signal.aborted) {
      loadError.value = err instanceof Error ? err.message : '读取网站监控失败'
    }
  } finally {
    if (loadController === controller) {
      loading.value = false
      loadController = undefined
    }
  }
}

function openEditor(monitor?: Monitor) {
  editingId.value = monitor?.id ?? null
  name.value = monitor?.name ?? ''
  url.value = monitor?.url ?? ''
  showEditor.value = true
}

async function saveMonitor() {
  if (saving.value || !url.value.trim()) return
  const id = editingId.value
  saving.value = true
  try {
    await apiRequest(id === null ? endpoint : `${endpoint}/${id}`, {
      method: id === null ? 'POST' : 'PUT',
      body: JSON.stringify({ name: name.value, url: url.value })
    })
    showEditor.value = false
    await loadMonitors()
  } catch (err) {
    message.error(err instanceof Error ? err.message : '保存网站监控失败')
  } finally {
    saving.value = false
  }
}

async function deleteMonitor(id: number | null) {
  if (id === null || deleting.value !== undefined) return
  deleting.value = id
  try {
    await apiRequest(`${endpoint}/${id}`, { method: 'DELETE' })
    showEditor.value = false
    await loadMonitors()
  } catch (err) {
    message.error(err instanceof Error ? err.message : '删除网站监控失败')
  } finally {
    deleting.value = undefined
  }
}

function monitorStatus(monitor: Monitor) {
  if (monitor.status === 'up' && monitor.snapshot.failed > 0) {
    return { label: '部分节点失败', type: 'warning' } as const
  }
  return verdicts[monitor.status]
}

function nodeDetail(node: NodeResult) {
  if (node.code) return `HTTP ${node.code}`
  if (node.reason && reasons[node.reason]) return reasons[node.reason]
  if (node.status === 'unknown') return '本轮未收到探测结果'
  return '请求失败'
}

function nodeSummary(monitor: Monitor) {
  const total = monitor.snapshot.nodes?.length ?? 0
  const { failed, unknown } = monitor.snapshot
  return `${total - failed - unknown}/${total} 节点成功`
}

function closeDetails() {
  detailController?.abort()
  detailController = undefined
  detailId.value = null
  detailRound.value = undefined
  historicalSnapshot.value = undefined
  detailError.value = ''
  loadingDetails.value = false
}

async function openDetails(monitor: Monitor, round?: WebsiteProbeRound) {
  closeDetails()
  detailId.value = monitor.id
  detailRound.value = round
  if (!round) return

  const controller = new AbortController()
  detailController = controller
  loadingDetails.value = true
  try {
    const query = new URLSearchParams({ checked_at: round.checked_at })
    const snapshot = await apiRequest<MonitorSnapshot>(
      `${endpoint}/${monitor.id}/round?${query}`, { signal: controller.signal }
    )
    if (!controller.signal.aborted) historicalSnapshot.value = snapshot
  } catch (err) {
    if (!controller.signal.aborted) {
      detailError.value = err instanceof Error ? err.message : '读取节点详情失败'
    }
  } finally {
    if (detailController === controller) {
      detailController = undefined
      loadingDetails.value = false
    }
  }
}

onMounted(() => {
  void loadMonitors()
  refreshTimer = window.setInterval(() => {
    if (!loadController) void loadMonitors(true)
  }, 15000)
})
onUnmounted(() => {
  window.clearInterval(refreshTimer)
  loadController?.abort()
  closeDetails()
})
</script>

<template>
  <div class="zp-page">
    <PageHeader
      icon="activity"
      title="网站可用性监控"
      subtitle="每分钟由本机和全部纳管节点探测一次。失败节点超过总数一半时告警，未返回结果的节点计为未知。"
    >
      <template #extra>
        <n-space>
          <n-button size="small" secondary :loading="loading" @click="loadMonitors()">刷新</n-button>
          <n-button
            size="small"
            type="primary"
            :disabled="maxTargets !== undefined && monitors.length >= maxTargets"
            @click="openEditor()"
          >添加监控</n-button>
        </n-space>
      </template>
    </PageHeader>

    <p v-if="loadError" class="load-error" role="alert">{{ loadError }}</p>
    <n-spin :show="loading">
      <n-card v-if="!monitors.length && !loadError" size="small" class="empty-card">
        <n-empty description="暂无监控目标" />
      </n-card>
      <div v-else class="monitor-list">
        <n-card v-for="monitor in monitors" :key="monitor.id" size="small" class="monitor-card">
          <div class="monitor-heading">
            <span class="monitor-icon" aria-hidden="true"><ZpIcon name="globe" :size="18" /></span>
            <div class="monitor-identity">
              <h3 class="monitor-name" :title="monitor.name">{{ monitor.name }}</h3>
              <div class="monitor-url" :title="monitor.url">{{ monitor.url }}</div>
            </div>
            <n-tag
              v-if="monitor.alerting && monitor.status !== 'down'"
              size="small" type="error" round :bordered="false"
            >告警未恢复</n-tag>
            <n-tag v-else size="small" round :bordered="false" :type="monitorStatus(monitor).type">
              {{ monitorStatus(monitor).label }}
            </n-tag>
          </div>

          <WebsiteRequestHistory
            v-if="historySize" :rounds="monitor.history" :limit="historySize"
            @view-round="openDetails(monitor, $event)"
          />

          <div class="monitor-footer">
            <span v-if="monitor.snapshot.nodes?.length" class="monitor-node-summary">{{ nodeSummary(monitor) }}</span>
            <div class="monitor-actions">
              <n-button text size="small" @click="openEditor(monitor)">编辑</n-button>
              <n-button text size="small" type="primary" class="open-node-details" aria-haspopup="dialog" @click="openDetails(monitor)">
                节点详情
                <ZpIcon name="chevron-down" :size="14" class="details-arrow" aria-hidden="true" />
              </n-button>
            </div>
          </div>
        </n-card>
      </div>
    </n-spin>

    <n-modal
      :show="!!detailMonitor"
      preset="card"
      :title="detailRound ? '本轮节点详情' : '最新节点详情'"
      style="width: min(600px, calc(100vw - 32px))"
      :mask-closable="false"
      @update:show="(show) => { if (!show) closeDetails() }"
    >
      <template v-if="detailMonitor">
        <div class="detail-heading">
          <strong>{{ detailMonitor.name }}</strong>
          <time v-if="detailRound || detailSnapshot?.nodes?.length" :datetime="detailRound?.checked_at ?? detailSnapshot?.checked_at">
            {{ new Date(detailRound?.checked_at ?? detailSnapshot?.checked_at ?? '').toLocaleString() }}
          </time>
        </div>
        <div v-if="detailRound" class="round-counts">
          <span>成功 {{ detailRound.succeeded }}</span>
          <span>失败 {{ detailRound.failed }}</span>
          <span>未知 {{ detailRound.unknown }}</span>
        </div>
        <div v-if="loadingDetails" class="detail-loading" role="status"><n-spin size="small" /> 正在读取本轮结果</div>
        <p v-else-if="detailError" class="load-error" role="alert">{{ detailError }}</p>
        <n-empty
          v-else-if="!detailSnapshot?.nodes?.length"
          :description="detailRound ? '该轮没有保存逐节点结果' : '等待首次探测'"
        />
        <table v-else class="node-results">
          <thead><tr><th scope="col">节点</th><th scope="col">结果</th><th scope="col">响应</th><th scope="col">耗时</th></tr></thead>
          <tbody>
            <tr v-for="node in detailSnapshot.nodes" :key="node.id">
              <th scope="row">{{ node.name || node.id }}</th>
              <td><n-tag size="tiny" :type="nodeStatuses[node.status].type" :bordered="false">{{ nodeStatuses[node.status].label }}</n-tag></td>
              <td>{{ nodeDetail(node) }}</td>
              <td>{{ node.latency_ms === undefined ? '—' : `${node.latency_ms} ms` }}</td>
            </tr>
          </tbody>
        </table>
      </template>
    </n-modal>

    <n-modal
      v-model:show="showEditor"
      preset="card"
      :title="editingId === null ? '添加网站监控' : '编辑网站监控'"
      :closable="!saving"
      :mask-closable="false"
      :close-on-esc="!saving"
      style="width: min(480px, 94vw)"
    >
      <n-form @submit.prevent="saveMonitor">
        <n-form-item label="监控名称">
          <n-input v-model:value="name" placeholder="留空时使用域名" :maxlength="255" />
        </n-form-item>
        <n-form-item label="探测 URL" required>
          <n-input v-model:value="url" placeholder="https://example.com/health" :maxlength="2048" />
        </n-form-item>
        <p class="form-hint">支持公网和内网 HTTP(S) 地址。探测跟随重定向，最终返回 2xx 即为成功。</p>
        <div class="editor-actions">
          <n-popconfirm v-if="editingId !== null" @positive-click="deleteMonitor(editingId)">
            <template #trigger>
              <n-button text type="error" :disabled="saving" :loading="deleting === editingId">删除监控</n-button>
            </template>
            删除这条监控？
          </n-popconfirm>
          <n-space class="editor-primary-actions" justify="end">
            <n-button :disabled="saving" @click="showEditor = false">取消</n-button>
            <n-button type="primary" attr-type="submit" :loading="saving" :disabled="!url.trim() || deleting !== undefined">
              {{ editingId === null ? '添加' : '保存' }}
            </n-button>
          </n-space>
        </div>
      </n-form>
    </n-modal>
  </div>
</template>

<style scoped>
.monitor-list {
  --monitor-card-width: 26rem;
  --monitor-card-gap: 12px;
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(0, min(100%, var(--monitor-card-width))));
  max-width: calc(3 * var(--monitor-card-width) + 2 * var(--monitor-card-gap));
  grid-auto-rows: 1fr;
  gap: var(--monitor-card-gap);
}
.empty-card { padding-block: 24px; }
.monitor-card { min-width: 0; }
.monitor-card :deep(.n-card-content:first-child) {
  display: flex;
  flex-direction: column;
  padding: 16px;
}
.monitor-heading,
.monitor-footer,
.monitor-actions,
.detail-heading,
.editor-actions {
  display: flex;
  align-items: center;
}
.monitor-heading { gap: 10px; }
.monitor-icon {
  flex: 0 0 36px;
  height: 36px;
  display: grid;
  place-items: center;
  border-radius: 9px;
  color: var(--zp-accent-hover);
  background: var(--zp-accent-soft);
}
.monitor-identity { flex: 1; min-width: 0; }
.monitor-heading :deep(.n-tag) { flex-shrink: 0; }
.monitor-name, .monitor-url {
  overflow: hidden;
  white-space: nowrap;
  text-overflow: ellipsis;
}
.monitor-name { margin: 0 0 2px; color: var(--zp-text-primary); font-size: 15px; font-weight: 650; }
.monitor-url, .monitor-node-summary, .detail-heading time { color: var(--zp-text-secondary); font-size: 12px; }
.monitor-footer {
  justify-content: space-between;
  gap: 4px 12px;
  flex-wrap: wrap;
  margin-top: auto;
  padding-top: 12px;
}
.monitor-node-summary { font-variant-numeric: tabular-nums; }
.monitor-actions { gap: 12px; margin-inline-start: auto; }
.monitor-actions :deep(.n-button) { min-height: 32px; }
.monitor-actions .open-node-details {
  color: color-mix(in srgb, var(--zp-accent-hover) 82%, var(--zp-text-primary));
}
.details-arrow { margin-inline-start: 2px; transform: rotate(-90deg); }
.detail-heading {
  justify-content: space-between;
  gap: 4px 12px;
  flex-wrap: wrap;
  margin-bottom: 12px;
  overflow-wrap: anywhere;
}
.round-counts, .detail-loading {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px 12px;
  margin-bottom: 12px;
  color: var(--zp-text-secondary);
  font-size: 12px;
}
.node-results { width: 100%; border-collapse: collapse; text-align: start; font-size: 13px; }
.node-results th, .node-results td {
  padding: 9px 6px;
  border-bottom: 1px solid var(--zp-border);
  text-align: start;
  overflow-wrap: anywhere;
}
.node-results thead th { color: var(--zp-text-secondary); font-weight: 500; white-space: nowrap; }
.node-results td:last-child { font-variant-numeric: tabular-nums; white-space: nowrap; }
.node-results tbody tr:last-child > * { border-bottom: 0; }
.editor-actions { justify-content: space-between; gap: 8px 12px; flex-wrap: wrap; }
.editor-primary-actions { margin-inline-start: auto; }
.form-hint { margin: 0 0 16px; }
.load-error { color: var(--zp-danger, #b91c1c); }
</style>
