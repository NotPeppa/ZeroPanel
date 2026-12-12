<script setup lang="ts">
import { onMounted, onUnmounted, ref } from 'vue'
import {
  NButton, NCard, NEmpty, NForm, NFormItem, NInput, NModal,
  NPopconfirm, NSpace, NSpin, NTag, useMessage
} from 'naive-ui'
import { apiRequest } from '../api'
import PageHeader from '../components/PageHeader.vue'
import WebsiteRequestHistory, { type WebsiteProbeRound } from '../components/WebsiteRequestHistory.vue'

interface NodeResult {
  id: string
  name: string
  status: 'ok' | 'failed' | 'unknown'
  code?: number
  latency_ms?: number
  reason?: string
}

interface Monitor {
  id: number
  name: string
  url: string
  status: 'pending' | 'up' | 'down' | 'unknown' | 'stale'
  alerting: boolean
  history: WebsiteProbeRound[]
  snapshot: {
    checked_at: string
    nodes: NodeResult[] | null
    failed: number
    unknown: number
  }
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
const name = ref('')
const url = ref('')
let refreshTimer: number | undefined
let loadController: AbortController | undefined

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

async function deleteMonitor(id: number) {
  deleting.value = id
  try {
    await apiRequest(`${endpoint}/${id}`, { method: 'DELETE' })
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

onMounted(() => {
  void loadMonitors()
  refreshTimer = window.setInterval(() => {
    if (!loadController) void loadMonitors(true)
  }, 15000)
})
onUnmounted(() => {
  window.clearInterval(refreshTimer)
  loadController?.abort()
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
          <template #header>
            <div class="monitor-heading">
              <span class="monitor-name" :title="monitor.name">{{ monitor.name }}</span>
              <n-tag size="small" :type="monitorStatus(monitor).type">{{ monitorStatus(monitor).label }}</n-tag>
              <n-tag v-if="monitor.alerting && monitor.status !== 'down'" size="small" type="error">告警未恢复</n-tag>
            </div>
          </template>
          <template #header-extra>
            <n-space align="center" :size="12">
              <n-button text size="small" @click="openEditor(monitor)">编辑</n-button>
              <n-popconfirm @positive-click="deleteMonitor(monitor.id)">
                <template #trigger>
                  <n-button text type="error" size="small" :loading="deleting === monitor.id">删除</n-button>
                </template>
                删除「{{ monitor.name }}」的监控？
              </n-popconfirm>
            </n-space>
          </template>
          <div class="monitor-url" :title="monitor.url">{{ monitor.url }}</div>
          <WebsiteRequestHistory v-if="historySize" :rounds="monitor.history" :limit="historySize" />
          <details v-if="monitor.snapshot.nodes?.length" class="probe-details">
            <summary>
              {{ monitor.snapshot.failed }} / {{ monitor.snapshot.nodes.length }} 个节点失败
              <span v-if="monitor.snapshot.unknown"> · {{ monitor.snapshot.unknown }} 个未知</span>
              <time :datetime="monitor.snapshot.checked_at">
                · {{ new Date(monitor.snapshot.checked_at).toLocaleString() }}
              </time>
            </summary>
            <ul class="node-results">
              <li v-for="node in monitor.snapshot.nodes" :key="node.id">
                <strong>{{ node.name || node.id }}</strong>
                <n-tag size="tiny" :type="nodeStatuses[node.status].type">{{ nodeStatuses[node.status].label }}</n-tag>
                <span>{{ nodeDetail(node) }}</span>
                <span v-if="node.latency_ms !== undefined">{{ node.latency_ms }} ms</span>
              </li>
            </ul>
          </details>
        </n-card>
      </div>
    </n-spin>

    <n-modal
      v-model:show="showEditor"
      preset="card"
      :title="editingId === null ? '添加网站监控' : '编辑网站监控'"
      :closable="!saving"
      :mask-closable="!saving"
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
        <n-space justify="end">
          <n-button :disabled="saving" @click="showEditor = false">取消</n-button>
          <n-button type="primary" attr-type="submit" :loading="saving" :disabled="!url.trim()">
            {{ editingId === null ? '添加' : '保存' }}
          </n-button>
        </n-space>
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
  align-items: start;
  gap: var(--monitor-card-gap);
}
.empty-card { padding-block: 24px; }
.monitor-card { height: 14rem; min-width: 0; }
.monitor-card :deep(.n-card-header__main) { min-width: 0; }
.monitor-card :deep(.n-card-content) {
  display: flex;
  flex-direction: column;
  min-height: 0;
}
.monitor-heading { display: flex; align-items: center; gap: 8px; }
.monitor-heading :deep(.n-tag) { flex-shrink: 0; }
.monitor-name, .monitor-url {
  overflow: hidden;
  white-space: nowrap;
  text-overflow: ellipsis;
}
.monitor-url { flex-shrink: 0; }
.monitor-url, .probe-details, .form-hint { color: var(--zp-text-muted); }
.probe-details { min-height: 0; margin-top: 10px; overflow: auto; }
.probe-details summary { cursor: pointer; }
.node-results { padding: 0; margin: 10px 0 0; list-style: none; }
.node-results li { display: flex; flex-wrap: wrap; gap: 6px 12px; align-items: center; padding: 6px 0; }
.form-hint { margin: 0 0 16px; }
.load-error { color: var(--zp-danger, #b91c1c); }
</style>
