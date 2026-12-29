<script setup lang="ts">
import { ref, onMounted, onUnmounted, h } from 'vue'
import {
  NCard,
  NSpace,
  NButton,
  NTag,
  NAlert,
  NDataTable,
  NModal,
  NInput,
  NInputNumber,
  NSwitch,
  NSelect,
  NPopconfirm,
  useMessage,
  type DataTableColumns
} from 'naive-ui'
import {
  apiRequest,
  type ClusterNodeItem,
  type AlertPolicy,
  type NodeResourceOverride,
  type JoinTokenResponse
} from '../api'
import PageHeader from '../components/PageHeader.vue'
import ZpIcon from '../components/ZpIcon.vue'

const props = defineProps<{
  currentNodeId: string
}>()

const emit = defineEmits<{
  (e: 'select-node', nodeId: string): void
  (e: 'nodes-updated', nodes: ClusterNodeItem[], role: string): void
  (e: 'alias-updated', nodeId: string, newName: string): void
}>()

const message = useMessage()

const loading = ref(false)
const clusterRole = ref<'standalone' | 'master' | 'agent'>('standalone')
const nodes = ref<ClusterNodeItem[]>([])
const promoting = ref(false)

// Join token modal (§15.2)
const showJoinModal = ref(false)
const joinNote = ref('')
const customMasterURL = ref('')
const customScriptURL = ref('')
const showMirrorInput = ref(false)
const generatingToken = ref(false)
const issuedJoin = ref<JoinTokenResponse | null>(null)

// Batch upgrade modal (§15.4)
const showBatchModal = ref(false)
const batchChannel = ref<'stable' | 'beta'>('stable')
const selectedNodeIDs = ref<string[]>([])
const batchUpgrading = ref(false)

// Per-node Display Alias Modal
const showRenameModal = ref(false)
const renameTarget = ref<ClusterNodeItem | null>(null)
const renameInput = ref('')
const savingRename = ref(false)

function openRenameNodeModal(row: ClusterNodeItem) {
  renameTarget.value = row
  renameInput.value = row.name && row.name !== row.hostname ? row.name : ''
  showRenameModal.value = true
}

async function submitRenameNode(resetDefault = false) {
  if (!renameTarget.value) return
  savingRename.value = true
  try {
    const nid = renameTarget.value.id
    const res = await apiRequest<{ id: string; name: string }>(
      `/nodes/${encodeURIComponent(nid)}/alias`,
      {
        method: 'PUT',
        body: JSON.stringify({ name: resetDefault ? '' : renameInput.value.trim() })
      }
    )
    emit('alias-updated', nid, res.name)
    showRenameModal.value = false
    message.success(resetDefault ? '已恢复显示系统默认 Hostname' : `节点别名已更新为「${res.name}」`)
    await fetchNodes()
  } catch (err: any) {
    message.error(err?.message || '修改节点别名失败')
  } finally {
    savingRename.value = false
  }
}

// Per-node Resource Threshold Override Modal
const showThresholdModal = ref(false)
const thresholdNode = ref<ClusterNodeItem | null>(null)
const thresholdMode = ref<'inherit' | 'custom'>('inherit')
const savingThreshold = ref(false)
const thresholdForm = ref<NodeResourceOverride>({
  enabled: true,
  cpu_enabled: true,
  cpu_threshold: 85,
  cpu_sustain_minutes: 3,
  mem_enabled: true,
  mem_threshold: 90,
  mem_sustain_minutes: 3,
  disk_enabled: true,
  disk_threshold: 85,
  net_unit: 'mbps',
  net_tx_enabled: false,
  net_tx_threshold: 100,
  net_tx_sustain_minutes: 3,
  net_rx_enabled: false,
  net_rx_threshold: 100,
  net_rx_sustain_minutes: 3
})

async function openNodeThresholdModal(row: ClusterNodeItem) {
  thresholdNode.value = row
  if (row.has_alert_override && row.alert_override) {
    thresholdMode.value = 'custom'
    thresholdForm.value = {
      net_unit: 'mbps',
      net_tx_enabled: false,
      net_tx_threshold: 100,
      net_tx_sustain_minutes: 3,
      net_rx_enabled: false,
      net_rx_threshold: 100,
      net_rx_sustain_minutes: 3,
      ...row.alert_override
    }
  } else {
    thresholdMode.value = 'inherit'
    try {
      const res = await apiRequest<{ policy: AlertPolicy }>('/notify/policy')
      const p = res.policy
      thresholdForm.value = {
        enabled: true,
        cpu_enabled: p.cpu_enabled,
        cpu_threshold: p.cpu_threshold,
        cpu_sustain_minutes: p.cpu_sustain_minutes,
        mem_enabled: p.mem_enabled,
        mem_threshold: p.mem_threshold,
        mem_sustain_minutes: p.mem_sustain_minutes,
        disk_enabled: p.disk_enabled,
        disk_threshold: p.disk_threshold,
        net_unit: p.net_unit || 'mbps',
        net_tx_enabled: Boolean(p.net_tx_enabled),
        net_tx_threshold: p.net_tx_threshold ?? 100,
        net_tx_sustain_minutes: p.net_tx_sustain_minutes ?? 3,
        net_rx_enabled: Boolean(p.net_rx_enabled),
        net_rx_threshold: p.net_rx_threshold ?? 100,
        net_rx_sustain_minutes: p.net_rx_sustain_minutes ?? 3
      }
    } catch {
      // keep sensible defaults
    }
  }
  showThresholdModal.value = true
}

async function saveNodeThreshold() {
  if (!thresholdNode.value) return
  savingThreshold.value = true
  try {
    const nid = encodeURIComponent(thresholdNode.value.id)
    if (thresholdMode.value === 'inherit') {
      await apiRequest(`/notify/policy/nodes/${nid}`, { method: 'DELETE' })
      message.success(`节点「${thresholdNode.value.name}」已恢复继承全局默认告警阈值`)
    } else {
      await apiRequest(`/notify/policy/nodes/${nid}`, {
        method: 'PUT',
        body: JSON.stringify(thresholdForm.value)
      })
      message.success(`节点「${thresholdNode.value.name}」专属资源告警阈值已生效`)
    }
    showThresholdModal.value = false
    await fetchNodes()
  } catch (err: any) {
    message.error(err?.message || '保存节点告警阈值失败')
  } finally {
    savingThreshold.value = false
  }
}

let pollTimer: number | undefined
let fetchingNodes = false

async function fetchNodes(silent = false) {
  if (fetchingNodes) return
  fetchingNodes = true
  if (!silent) {
    loading.value = true
  }
  try {
    const res = await apiRequest<{ role: 'standalone' | 'master' | 'agent'; items: ClusterNodeItem[] }>(
      silent ? '/nodes' : '/nodes?refresh=1'
    )
    clusterRole.value = res.role || 'standalone'
    nodes.value = res.items || []
    emit('nodes-updated', nodes.value, clusterRole.value)
  } catch (err: any) {
    if (!silent) {
      message.error(err?.message || '加载节点列表失败')
    }
  } finally {
    fetchingNodes = false
    if (!silent) {
      loading.value = false
    }
  }
}

function onVisibilityOrFocus() {
  if (document.visibilityState === 'visible') {
    fetchNodes(true)
  }
}

async function promoteToMaster() {
  promoting.value = true
  try {
    await apiRequest('/nodes/role', {
      method: 'POST',
      body: JSON.stringify({ role: 'master' })
    })
    message.success('已升级为 Master 主控模式并初始化内置集群 CA！')
    fetchNodes()
  } catch (err: any) {
    message.error(err?.message || '升级为 Master 失败')
  } finally {
    promoting.value = false
  }
}

function openJoinTokenModal() {
  joinNote.value = ''
  customMasterURL.value = `${window.location.protocol}//${window.location.host}`
  issuedJoin.value = null
  showJoinModal.value = true
}

async function generateJoinToken() {
  generatingToken.value = true
  try {
    const res = await apiRequest<JoinTokenResponse>('/nodes/join-tokens', {
      method: 'POST',
      body: JSON.stringify({
        note: joinNote.value.trim(),
        master_url: customMasterURL.value.trim(),
        install_script_url: customScriptURL.value.trim()
      })
    })
    issuedJoin.value = res
    message.success('一次性接入令牌已生成（15 分钟内有效）')
  } catch (err: any) {
    message.error(err?.message || '生成接入令牌失败')
  } finally {
    generatingToken.value = false
  }
}

function copyTextCmd(cmd: string | undefined, label: string) {
  if (!cmd) return
  navigator.clipboard?.writeText(cmd)
  message.success(`${label}已复制到剪贴板`)
}

async function revokeNode(row: ClusterNodeItem) {
  try {
    await apiRequest(`/nodes/${encodeURIComponent(row.id)}`, { method: 'DELETE' })
    message.success(`已吊销节点 ${row.name} 的客户端证书并断开隧道`)
    if (props.currentNodeId === row.id) {
      emit('select-node', 'local')
    }
    fetchNodes()
  } catch (err: any) {
    message.error(err?.message || '移除节点失败')
  }
}

function openBatchUpgradeModal() {
  const onlineAgents = nodes.value.filter((n) => n.id !== 'local' && n.online).map((n) => n.id)
  selectedNodeIDs.value = onlineAgents
  showBatchModal.value = true
}

async function submitBatchUpgrade() {
  if (selectedNodeIDs.value.length === 0) {
    message.warning('请至少选择一个在线的受控节点')
    return
  }
  batchUpgrading.value = true
  try {
    const res = await apiRequest<{
      channel: string
      manifest_url: string
      dispatched: string[]
      skipped: string[]
    }>('/nodes/batch-upgrade', {
      method: 'POST',
      body: JSON.stringify({
        node_ids: selectedNodeIDs.value,
        channel: batchChannel.value
      })
    })

    let triggered = 0
    for (const nid of res.dispatched || []) {
      try {
        await apiRequest(`/nodes/${encodeURIComponent(nid)}/_agent_upgrade`, {
          method: 'POST',
          body: JSON.stringify({
            channel: res.channel,
            manifest_url: res.manifest_url
          })
        })
        triggered++
      } catch {
        // individual agent may already be up-to-date or unreachable
      }
    }
    showBatchModal.value = false
    message.success(`已向 ${triggered} 个在线节点下发签名自更新指令`)
  } catch (err: any) {
    message.error(err?.message || '批量升级下发失败')
  } finally {
    batchUpgrading.value = false
  }
}

function pctColor(pct: number): string {
  if (pct >= 90) return '#ef4444'
  if (pct >= 75) return '#f59e0b'
  return '#10b981'
}

const columns: DataTableColumns<ClusterNodeItem> = [
  {
    title: '节点名称 / ID',
    key: 'name',
    width: 225,
    render: (row) =>
      h('div', [
        h('strong', row.name || row.hostname || row.id),
        row.id === props.currentNodeId
          ? h(NTag, { size: 'tiny', type: 'primary', style: 'margin-left: 6px' }, { default: () => '当前管理中' })
          : null,
        h(
          'div',
          { style: 'font-size: 11px; opacity: 0.68; margin-top: 1px' },
          row.hostname && row.hostname !== row.name
            ? [h('code', row.id), ` · ${row.hostname}`]
            : [h('code', row.id)]
        )
      ])
  },
  {
    title: '角色',
    key: 'role',
    width: 105,
    render: (row) =>
      h(
        NTag,
        { size: 'small', type: row.role === 'master' ? 'info' : row.role === 'agent' ? 'default' : 'success' },
        { default: () => row.role }
      )
  },
  {
    title: '隧道状态',
    key: 'online',
    width: 100,
    render: (row) =>
      h(
        NTag,
        { size: 'small', type: row.online ? 'success' : 'error', bordered: false },
        { default: () => (row.online ? '● 在线' : '○ 离线') }
      )
  },
  {
    title: '实时负载 (CPU / 内存 / 磁盘)',
    key: 'metrics',
    width: 245,
    render: (row) => {
      if (!row.online) {
        return h('span', { style: 'font-size: 12px; color: var(--zp-text-muted)' }, '节点离线')
      }
      if (!row.metrics_ready) {
        return h('span', { style: 'font-size: 12px; color: var(--zp-text-muted)' }, '等待心跳采样')
      }
      const cpu = Number(row.cpu_percent || 0)
      const mem = Number(row.mem_percent || 0)
      const disk = Number(row.disk_percent || 0)
      const pill = (label: string, val: number) =>
        h(
          'span',
          {
            class: 'zp-tabular',
            style: `font-size: 11.5px; padding: 2px 6px; border-radius: 5px; background: var(--zp-bg-elevated); border: 1px solid var(--zp-border); color: ${pctColor(val)}`
          },
          `${label} ${val.toFixed(0)}%`
        )
      return h(NSpace, { size: 5, align: 'center' }, () => [
        pill('CPU', cpu),
        pill('内存', mem),
        pill('磁盘', disk),
        row.has_alert_override
          ? h(
              NTag,
              {
                size: 'tiny',
                bordered: false,
                type: row.alert_override?.enabled === false ? 'default' : 'warning'
              },
              { default: () => (row.alert_override?.enabled === false ? '已静默告警' : '独立阈值') }
            )
          : null
      ])
    }
  },
  {
    title: '操作系统 / 架构',
    key: 'os',
    render: (row) => `${row.os || '-'} (${row.arch || '-'})`
  },
  {
    title: '版本',
    key: 'version',
    width: 95,
    render: (row) => `v${row.version || '-'}`
  },
  {
    title: '来源地址 / 最近心跳',
    key: 'address',
    width: 205,
    render: (row) =>
      h('div', { style: 'font-size: 12px' }, [
        h('div', row.address || '-'),
        h(
          'div',
          { style: 'opacity: 0.65' },
          row.last_seen_at ? new Date(row.last_seen_at).toLocaleString() : '-'
        )
      ])
  },
  {
    title: '操作',
    key: 'actions',
    width: 290,
    render: (row) =>
      h(
        NSpace,
        { size: 6 },
        {
          default: () => [
            h(
              NButton,
              {
                size: 'tiny',
                type: row.id === props.currentNodeId ? 'default' : 'primary',
                secondary: true,
                disabled: !row.online || row.id === props.currentNodeId,
                onClick: () => emit('select-node', row.id)
              },
              { default: () => (row.id === props.currentNodeId ? '已选中' : '进入管理') }
            ),
            h(
              NButton,
              {
                size: 'tiny',
                secondary: true,
                onClick: () => openRenameNodeModal(row)
              },
              { default: () => '改别名' }
            ),
            h(
              NButton,
              {
                size: 'tiny',
                secondary: true,
                onClick: () => openNodeThresholdModal(row)
              },
              { default: () => '告警阈值' }
            ),
            row.id !== 'local'
              ? h(
                  NPopconfirm,
                  { onPositiveClick: () => revokeNode(row) },
                  {
                    trigger: () =>
                      h(NButton, { size: 'tiny', type: 'error', quaternary: true }, { default: () => '吊销移除' }),
                    default: () =>
                      `确认吊销节点 ${row.name} 的证书并移除？（被控端可执行 zp node leave 恢复为 standalone）`
                  }
                )
              : null
          ]
        }
      )
  }
]

onMounted(() => {
  fetchNodes(false)
  pollTimer = window.setInterval(() => {
    if (document.visibilityState !== 'hidden') {
      fetchNodes(true)
    }
  }, 8000)
  document.addEventListener('visibilitychange', onVisibilityOrFocus)
  window.addEventListener('focus', onVisibilityOrFocus)
})

onUnmounted(() => {
  if (pollTimer) {
    window.clearInterval(pollTimer)
    pollTimer = undefined
  }
  document.removeEventListener('visibilitychange', onVisibilityOrFocus)
  window.removeEventListener('focus', onVisibilityOrFocus)
})
</script>

<template>
  <div class="zp-page">
    <PageHeader
      icon="network"
      title="多机节点集群管理"
      subtitle="内置集群根 CA 与 mTLS + yamux 反向多路复用隧道，受控机器无需开放任何入站端口即可穿透 NAT 安全纳管"
    >
      <template v-if="clusterRole !== 'standalone'" #extra>
        <n-button size="small" type="primary" @click="openJoinTokenModal">+ 接入新 Agent 节点</n-button>
        <n-button size="small" secondary @click="openBatchUpgradeModal">批量升级节点</n-button>
        <n-button size="small" @click="fetchNodes(false)" :loading="loading">刷新</n-button>
      </template>
    </PageHeader>

    <n-card v-if="clusterRole === 'standalone'" size="small">
      <n-alert type="info" title="当前处于 Standalone 单机独立模式" style="margin-bottom: 16px">
        升级为 <strong>Master 主控节点</strong> 后，ZeroPanel 将初始化内置集群根 CA。受控端（Agent）只需执行一行命令即可主动建立
        <code>证书鉴权 + WebSocket + yamux</code> 反向长连接，支持跨节点透明管理全部模块。
      </n-alert>
      <n-button type="primary" :loading="promoting" @click="promoteToMaster">
        一键升级本机为 Master 主控节点
      </n-button>
    </n-card>

    <n-card v-else size="small">
      <n-data-table :columns="columns" :data="nodes" :loading="loading" :bordered="false" size="small" />
    </n-card>

    <!-- Generate 15-minute Single-Use Join Token Modal (§15.2) -->
    <n-modal v-model:show="showJoinModal" preset="card" title="添加受控子节点 · 生成一次性接入命令 (15 分钟有效)" style="max-width: 650px" :mask-closable="false">
      <n-space vertical :size="12">
        <n-alert type="info">
          接入令牌<strong>仅可使用一次</strong>且 15 分钟后自动作废。受控机器支持<strong>全新裸机免预装一键接入</strong>，自动关闭自身公网监听、无需开放任何入站端口，主动建立反向 <code>mTLS + yamux</code> 隧道。
        </n-alert>
        <div>
          <div style="font-size: 12px; margin-bottom: 4px; opacity: 0.78">
            Master 接入地址（仅需协议 + IP/域名 + 端口，<strong>不含后台安全入口路径</strong>，防泄漏且修改入口不断连）：
          </div>
          <n-input v-model:value="customMasterURL" placeholder="https://1.2.3.4:9800" />
        </div>
        <div>
          <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 4px">
            <span style="font-size: 12px; opacity: 0.78">节点显示别名 / 备注（选填，接入后自动设为该子节点显示名）：</span>
            <n-button text size="tiny" type="primary" @click="showMirrorInput = !showMirrorInput">
              {{ showMirrorInput ? '收起高级镜像选项' : '自定义脚本镜像地址' }}
            </n-button>
          </div>
          <n-input v-model:value="joinNote" placeholder="如：香港边缘-01 / 深圳备份机" />
        </div>
        <div v-if="showMirrorInput">
          <div style="font-size: 12px; margin-bottom: 4px; opacity: 0.78">安装脚本镜像地址（选填，留空默认使用 GitHub 官方脚本）：</div>
          <n-input
            v-model:value="customScriptURL"
            clearable
            placeholder="https://raw.githubusercontent.com/NotPeppa/ZeroPanel/main/scripts/install.sh"
          />
        </div>

        <n-button type="primary" :loading="generatingToken" @click="generateJoinToken">
          生成一次性接入命令
        </n-button>

        <template v-if="issuedJoin">
          <n-card size="small" embedded>
            <n-space vertical :size="12">
              <div v-if="issuedJoin.install_join_command">
                <div style="display: flex; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 6px">
                  <div>
                    <strong style="font-size: 13px">方式一：全新裸机一键下载安装并接入</strong>
                    <n-tag size="tiny" type="success" :bordered="false" style="margin-left: 6px">推荐 · 免预装面板</n-tag>
                  </div>
                  <n-button
                    size="tiny"
                    type="primary"
                    @click="copyTextCmd(issuedJoin.install_join_command, '裸机一键安装接入命令')"
                  >
                    复制一键安装接入命令
                  </n-button>
                </div>
                <pre class="zp-log-viewer" style="margin: 0; white-space: pre-wrap; word-break: break-all">{{ issuedJoin.install_join_command }}</pre>
              </div>

              <div>
                <div style="display: flex; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 6px">
                  <div>
                    <strong style="font-size: 13px">方式二：已安装 ZeroPanel 的服务器直接接入</strong>
                    <n-tag size="tiny" :bordered="false" style="margin-left: 6px">已有 zp 二进制</n-tag>
                  </div>
                  <n-button
                    size="tiny"
                    secondary
                    @click="copyTextCmd(issuedJoin.join_command, '已有节点接入命令')"
                  >
                    复制直接接入命令
                  </n-button>
                </div>
                <pre class="zp-log-viewer" style="margin: 0; white-space: pre-wrap; word-break: break-all">{{ issuedJoin.join_command }}</pre>
              </div>

              <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 6px; font-size: 12px; color: var(--zp-text-muted)">
                <span>过期时间：{{ new Date(issuedJoin.expires_at).toLocaleString() }}</span>
                <span>提示：若受控机当前已是 root 且精简镜像未预装 <code>sudo</code>，去掉命令中的 <code>sudo </code> 即可。</span>
              </div>
            </n-space>
          </n-card>
        </template>
      </n-space>
    </n-modal>

    <!-- Batch Upgrade Modal -->
    <n-modal v-model:show="showBatchModal" preset="card" title="批量升级在线 Agent 节点" style="max-width: 520px" :mask-closable="false">
      <n-space vertical :size="12">
        <div style="font-size: 13px; opacity: 0.8">
          Master 下发升级通道后，各在线 Agent 将独立下载对应架构二进制、强制校验 SHA-256 与内置 Minisign 签名，并执行带 30s 健康检查失败自动回滚的升级流程。
        </div>
        <div>
          <div style="font-size: 12px; margin-bottom: 4px">选择目标节点：</div>
          <n-select
            v-model:value="selectedNodeIDs"
            multiple
            :options="
              nodes
                .filter((n) => n.id !== 'local' && n.online)
                .map((n) => ({ label: `${n.name} (${n.id} · v${n.version})`, value: n.id }))
            "
          />
        </div>
        <div>
          <div style="font-size: 12px; margin-bottom: 4px">升级通道：</div>
          <n-select
            v-model:value="batchChannel"
            :options="[
              { label: 'Stable 稳定版', value: 'stable' },
              { label: 'Beta 预览版', value: 'beta' }
            ]"
          />
        </div>
        <n-space justify="end">
          <n-button @click="showBatchModal = false">取消</n-button>
          <n-button type="primary" :loading="batchUpgrading" @click="submitBatchUpgrade">立即下发批量升级</n-button>
        </n-space>
      </n-space>
    </n-modal>

    <!-- Per-Node Resource Alert Threshold Modal -->
    <n-modal
      v-model:show="showThresholdModal"
      preset="card"
      :title="`节点资源告警阈值 · ${thresholdNode?.name || thresholdNode?.id || ''}`"
      style="max-width: 560px"
      :mask-closable="false"
    >
      <n-space vertical :size="14">
        <div class="zp-mode-grid" style="margin-bottom: 0">
          <button
            type="button"
            class="zp-mode-card"
            :class="{ 'is-active': thresholdMode === 'inherit' }"
            @click="thresholdMode = 'inherit'"
          >
            <span class="zp-mode-card-icon"><ZpIcon name="layers" :size="16" /></span>
            <div>
              <div class="zp-mode-card-title">继承全局默认阈值</div>
              <div class="zp-mode-card-desc">跟随「通知与告警」中的全局默认基线</div>
            </div>
          </button>

          <button
            type="button"
            class="zp-mode-card"
            :class="{ 'is-active': thresholdMode === 'custom' }"
            @click="thresholdMode = 'custom'"
          >
            <span class="zp-mode-card-icon"><ZpIcon name="settings" :size="16" /></span>
            <div>
              <div class="zp-mode-card-title">使用该节点独立阈值</div>
              <div class="zp-mode-card-desc">单独定制此机器的 CPU / 内存 / 磁盘 / 网络速率阈值或静默</div>
            </div>
          </button>
        </div>

        <n-alert v-if="thresholdMode === 'inherit'" type="info">
          当前节点将自动使用全局默认资源阈值基线；如需为小内存机器或高负载构建节点设置差异化告警，请切换至右侧「使用该节点独立阈值」。
        </n-alert>

        <n-card v-else size="small" embedded>
          <n-space vertical :size="12">
            <n-space align="center">
              <n-switch v-model:value="thresholdForm.enabled" />
              <strong>{{ thresholdForm.enabled ? '启用该节点资源阈值监控' : '静默该节点全部资源告警（保留离线通知）' }}</strong>
            </n-space>

            <template v-if="thresholdForm.enabled">
              <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px">
                <n-space align="center">
                  <n-switch v-model:value="thresholdForm.cpu_enabled" size="small" />
                  <span>CPU 使用率</span>
                </n-space>
                <n-space align="center" :size="6">
                  <span style="font-size: 12px">≥</span>
                  <n-input-number v-model:value="thresholdForm.cpu_threshold" size="tiny" :min="10" :max="100" style="width: 82px" />
                  <span style="font-size: 12px">% 持续</span>
                  <n-input-number v-model:value="thresholdForm.cpu_sustain_minutes" size="tiny" :min="1" :max="60" style="width: 72px" />
                  <span style="font-size: 12px">分钟</span>
                </n-space>
              </div>

              <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px">
                <n-space align="center">
                  <n-switch v-model:value="thresholdForm.mem_enabled" size="small" />
                  <span>内存使用率</span>
                </n-space>
                <n-space align="center" :size="6">
                  <span style="font-size: 12px">≥</span>
                  <n-input-number v-model:value="thresholdForm.mem_threshold" size="tiny" :min="10" :max="100" style="width: 82px" />
                  <span style="font-size: 12px">% 持续</span>
                  <n-input-number v-model:value="thresholdForm.mem_sustain_minutes" size="tiny" :min="1" :max="60" style="width: 72px" />
                  <span style="font-size: 12px">分钟</span>
                </n-space>
              </div>

              <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px">
                <n-space align="center">
                  <n-switch v-model:value="thresholdForm.disk_enabled" size="small" />
                  <span>磁盘使用率</span>
                </n-space>
                <n-space align="center" :size="6">
                  <span style="font-size: 12px">≥</span>
                  <n-input-number v-model:value="thresholdForm.disk_threshold" size="tiny" :min="10" :max="100" style="width: 88px" />
                  <span style="font-size: 12px">%</span>
                </n-space>
              </div>

              <div style="border-top: 1px dashed var(--zp-border); padding-top: 10px; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px">
                <span style="font-size: 12px; color: var(--zp-text-secondary)">网络速率告警单位</span>
                <n-select
                  v-model:value="thresholdForm.net_unit"
                  size="tiny"
                  style="width: 148px"
                  :options="[
                    { label: 'Mbps (兆比特/秒)', value: 'mbps' },
                    { label: 'MB/s (兆字节/秒)', value: 'mbs' }
                  ]"
                />
              </div>

              <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px">
                <n-space align="center">
                  <n-switch v-model:value="thresholdForm.net_tx_enabled" size="small" />
                  <span>出站上行速率 (Tx)</span>
                </n-space>
                <n-space align="center" :size="6">
                  <span style="font-size: 12px">≥</span>
                  <n-input-number
                    v-model:value="thresholdForm.net_tx_threshold"
                    size="tiny"
                    :min="0.1"
                    :max="100000"
                    :step="thresholdForm.net_unit === 'mbs' ? 1 : 10"
                    style="width: 88px"
                  />
                  <span style="font-size: 12px">{{ thresholdForm.net_unit === 'mbs' ? 'MB/s' : 'Mbps' }} 持续</span>
                  <n-input-number v-model:value="thresholdForm.net_tx_sustain_minutes" size="tiny" :min="1" :max="60" style="width: 72px" />
                  <span style="font-size: 12px">分钟</span>
                </n-space>
              </div>

              <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px">
                <n-space align="center">
                  <n-switch v-model:value="thresholdForm.net_rx_enabled" size="small" />
                  <span>入站下行速率 (Rx)</span>
                </n-space>
                <n-space align="center" :size="6">
                  <span style="font-size: 12px">≥</span>
                  <n-input-number
                    v-model:value="thresholdForm.net_rx_threshold"
                    size="tiny"
                    :min="0.1"
                    :max="100000"
                    :step="thresholdForm.net_unit === 'mbs' ? 1 : 10"
                    style="width: 88px"
                  />
                  <span style="font-size: 12px">{{ thresholdForm.net_unit === 'mbs' ? 'MB/s' : 'Mbps' }} 持续</span>
                  <n-input-number v-model:value="thresholdForm.net_rx_sustain_minutes" size="tiny" :min="1" :max="60" style="width: 72px" />
                  <span style="font-size: 12px">分钟</span>
                </n-space>
              </div>
            </template>
          </n-space>
        </n-card>

        <n-space justify="end">
          <n-button @click="showThresholdModal = false">取消</n-button>
          <n-button type="primary" :loading="savingThreshold" @click="saveNodeThreshold">保存设置</n-button>
        </n-space>
      </n-space>
    </n-modal>

    <!-- Rename Node Display Alias Modal -->
    <n-modal
      v-model:show="showRenameModal"
      preset="card"
      :title="`设置节点显示别名 · ${renameTarget?.id || ''}`"
      style="max-width: 440px"
      :mask-closable="false"
    >
      <n-space vertical :size="12">
        <n-input
          v-model:value="renameInput"
          maxlength="64"
          show-count
          clearable
          placeholder="如：香港边缘-01 / 深圳备份节点"
          @keyup.enter="submitRenameNode(false)"
        />
        <div style="font-size: 12px; color: var(--zp-text-muted)">
          底层系统 Hostname：<code>{{ renameTarget?.hostname || '-' }}</code>（仅改变面板内显示名与告警通知称呼，不修改系统底层配置）。
        </div>
        <n-space justify="space-between">
          <n-button size="small" quaternary :loading="savingRename" @click="submitRenameNode(true)">
            恢复默认 Hostname
          </n-button>
          <n-space>
            <n-button @click="showRenameModal = false">取消</n-button>
            <n-button type="primary" :loading="savingRename" @click="submitRenameNode(false)">保存别名</n-button>
          </n-space>
        </n-space>
      </n-space>
    </n-modal>
  </div>
</template>
