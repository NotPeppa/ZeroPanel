<script setup lang="ts">
import { ref, computed, onMounted, onUnmounted, h, watch } from 'vue'
import {
  NLayout,
  NLayoutSider,
  NLayoutHeader,
  NLayoutContent,
  NMenu,
  NCard,
  NGrid,
  NGi,
  NProgress,
  NTag,
  NButton,
  NSpace,
  NDataTable,
  NPagination,
  NModal,
  NForm,
  NFormItem,
  NInput,
  NSelect,
  NAlert,
  NBadge,
  NPopover,
  NDrawer,
  NDrawerContent,
  useMessage,
  type MenuOption,
  type DataTableColumns
} from 'naive-ui'
import {
  apiRequest,
  buildWSURL,
  getEntryBase,
  setActiveNodeId,
  type OverviewResponse,
  type MetricPoint,
  type AuditEntry,
  type AuditListResponse,
  type PendingStateView,
  type ClusterNodeItem,
  type NotificationMessageItem,
  type PluginSummaryResponse,
  type UserInfo
} from '../api'
import ZpIcon, { renderZpIcon } from '../components/ZpIcon.vue'
import ZpLogo from '../components/ZpLogo.vue'
import PageHeader from '../components/PageHeader.vue'
import PluginStoreView from './PluginStoreView.vue'
import Fail2banView from './Fail2banView.vue'
import FTPView from './FTPView.vue'
import ECSBenchView from './ECSBenchView.vue'
import NetOptView from './NetOptView.vue'
import SettingsView from './SettingsView.vue'
import FilesView from './FilesView.vue'
import TerminalView from './TerminalView.vue'
import ProcessesView from './ProcessesView.vue'
import ServicesView from './ServicesView.vue'
import CronView from './CronView.vue'
import FirewallView from './FirewallView.vue'
import WebsitesView from './WebsitesView.vue'
import PHPView from './PHPView.vue'
import AppsDatabasesView from './AppsDatabasesView.vue'
import DockerView from './DockerView.vue'
import NodesView from './NodesView.vue'
import NotificationsView from './NotificationsView.vue'
import ProfileView from './ProfileView.vue'
import WebsiteMonitorsView from './WebsiteMonitorsView.vue'

type TabKey =
  | 'overview'
  | 'website-monitors'
  | 'store'
  | 'websites'
  | 'php'
  | 'databases'
  | 'docker'
  | 'ftp'
  | 'files'
  | 'terminal'
  | 'processes'
  | 'services'
  | 'cron'
  | 'ecs'
  | 'netopt'
  | 'firewall'
  | 'fail2ban'
  | 'nodes'
  | 'notifications'
  | 'settings'
  | 'profile'
  | 'audit'

const props = defineProps<{
  user: UserInfo
  dark: boolean
  panelName?: string
  initialPending: PendingStateView
}>()

const emit = defineEmits<{
  (e: 'toggle-theme'): void
  (e: 'logged-out'): void
  (e: 'totp-changed', enabled: boolean): void
  (e: 'username-changed', username: string): void
  (e: 'panel-name-changed', name: string): void
}>()

const ACTIVE_TAB_STORAGE_KEY = 'zp.activeTab'
const VALID_TABS: ReadonlySet<TabKey> = new Set<TabKey>([
  'overview',
  'website-monitors',
  'store',
  'websites',
  'php',
  'databases',
  'docker',
  'ftp',
  'files',
  'terminal',
  'processes',
  'services',
  'cron',
  'ecs',
  'netopt',
  'firewall',
  'fail2ban',
  'nodes',
  'notifications',
  'settings',
  'profile',
  'audit'
])

function loadInitialTab(): TabKey {
  try {
    const saved = window.sessionStorage.getItem(ACTIVE_TAB_STORAGE_KEY) as TabKey | null
    if (saved && VALID_TABS.has(saved)) {
      return saved
    }
  } catch {
    // ignore storage access errors
  }
  return 'overview'
}

const message = useMessage()
const siderCollapsed = ref(false)
const activeTab = ref<TabKey>(loadInitialTab())

watch(activeTab, (tab) => {
  try {
    window.sessionStorage.setItem(ACTIVE_TAB_STORAGE_KEY, tab)
  } catch {
    // ignore storage access errors
  }
})
const overview = ref<OverviewResponse | null>(null)
const overviewOwnerNode = ref<string>('local')
const wsConnected = ref(false)
const selectedNode = ref<string>('local')
const clusterNodes = ref<ClusterNodeItem[]>([])
const clusterRole = ref<string>('standalone')
const refreshingCluster = ref(false)
const nodeOverviewFilter = ref<'all' | 'abnormal'>('all')
const pluginSummary = ref<PluginSummaryResponse>({
  websites_ready: false,
  nginx_installed: false,
  caddy_installed: false,
  php_installed: false,
  php_installed_versions: [],
  database_installed: false,
  installed_apps: [],
  docker_installed: false,
  fail2ban_installed: false,
  ftp_installed: false,
  ecs_installed: false,
  netopt_installed: false
})

async function refreshPluginSummary() {
  try {
    const res = await apiRequest<PluginSummaryResponse>('/nodes/local/plugins/summary')
    pluginSummary.value = res
    if (
      (activeTab.value === 'websites' && !res.websites_ready) ||
      (activeTab.value === 'php' && !res.php_installed) ||
      (activeTab.value === 'databases' && !res.database_installed) ||
      (activeTab.value === 'docker' && !res.docker_installed) ||
      (activeTab.value === 'ftp' && !res.ftp_installed) ||
      (activeTab.value === 'fail2ban' && !res.fail2ban_installed)
    ) {
      activeTab.value = 'store'
    }
  } catch {
    // ignore transient error
  }
}

function openModuleFromStore(tab: string) {
  const next = tab as TabKey
  activeTab.value = next
  stopMonitorWS()
}

// 30-day Historical Metrics Chart state
const historyRange = ref<'1h' | '6h' | '24h' | '7d' | '30d'>('1h')
const historyPoints = ref<MetricPoint[]>([])
const chartBoxRef = ref<HTMLElement | null>(null)
const hoverIdx = ref<number | null>(null)

const rangeOptions = [
  { label: '最近 1 小时', value: '1h' },
  { label: '最近 6 小时', value: '6h' },
  { label: '最近 24 小时', value: '24h' },
  { label: '最近 7 天', value: '7d' },
  { label: '最近 30 天', value: '30d' }
]

const cpuChartPolyline = computed(() => buildSVGPolyline(historyPoints.value.map((p) => p.cpu_percent)))
const memChartPolyline = computed(() => buildSVGPolyline(historyPoints.value.map((p) => p.mem_percent)))
const cpuChartArea = computed(() => (cpuChartPolyline.value ? `0,112 ${cpuChartPolyline.value} 600,112` : ''))
const memChartArea = computed(() => (memChartPolyline.value ? `0,112 ${memChartPolyline.value} 600,112` : ''))

const hoveredPoint = computed<MetricPoint | null>(() => {
  if (hoverIdx.value === null) return null
  return historyPoints.value[hoverIdx.value] ?? null
})

const hoverRatioX = computed<number>(() => {
  const n = historyPoints.value.length
  if (hoverIdx.value === null || n === 0) return 0
  return n === 1 ? 0.5 : hoverIdx.value / (n - 1)
})

function pctToChartTopPct(pct: number): number {
  const clamped = Math.min(100, Math.max(0, Number(pct) || 0))
  return ((112 - clamped * 1.02) / 120) * 100
}

function formatMetricTimestamp(ts: number, full = false): string {
  if (!ts) return '-'
  const ms = ts > 1e12 ? ts : ts * 1000
  const d = new Date(ms)
  const pad = (v: number) => String(v).padStart(2, '0')
  const mmdd = `${pad(d.getMonth() + 1)}-${pad(d.getDate())}`
  const hhmm = `${pad(d.getHours())}:${pad(d.getMinutes())}`
  if (full) {
    return `${d.getFullYear()}-${mmdd} ${hhmm}`
  }
  if (historyRange.value === '7d' || historyRange.value === '30d') {
    return `${mmdd} ${hhmm}`
  }
  const pts = historyPoints.value
  if (pts.length >= 2) {
    const first = new Date(pts[0].ts > 1e12 ? pts[0].ts : pts[0].ts * 1000)
    const last = new Date(pts[pts.length - 1].ts > 1e12 ? pts[pts.length - 1].ts : pts[pts.length - 1].ts * 1000)
    if (first.getDate() !== last.getDate() || first.getMonth() !== last.getMonth()) {
      return `${mmdd} ${hhmm}`
    }
  }
  return hhmm
}

const xAxisTicks = computed(() => {
  const pts = historyPoints.value
  const n = pts.length
  if (n === 0) return []
  if (n === 1) {
    return [{ idx: 0, ratio: 0.5, label: formatMetricTimestamp(pts[0].ts, false) }]
  }
  const slots = Math.min(5, n)
  const out: { idx: number; ratio: number; label: string }[] = []
  const seenIdx = new Set<number>()
  for (let i = 0; i < slots; i++) {
    const idx = Math.round((i / (slots - 1)) * (n - 1))
    if (seenIdx.has(idx)) continue
    seenIdx.add(idx)
    out.push({
      idx,
      ratio: idx / (n - 1),
      label: formatMetricTimestamp(pts[idx].ts, false)
    })
  }
  return out
})

function updateChartHoverByClientX(clientX: number) {
  const el = chartBoxRef.value
  const n = historyPoints.value.length
  if (!el || n === 0) {
    hoverIdx.value = null
    return
  }
  const rect = el.getBoundingClientRect()
  if (rect.width <= 0) return
  const rel = Math.min(1, Math.max(0, (clientX - rect.left) / rect.width))
  hoverIdx.value = n === 1 ? 0 : Math.round(rel * (n - 1))
}

function onChartMouseMove(ev: MouseEvent) {
  updateChartHoverByClientX(ev.clientX)
}

function onChartTouchMove(ev: TouchEvent) {
  if (ev.touches.length > 0) {
    updateChartHoverByClientX(ev.touches[0].clientX)
  }
}

function onChartLeave() {
  hoverIdx.value = null
}

function buildSVGPolyline(values: number[]): string {
  if (!values.length) return ''
  if (values.length === 1) {
    const y = 112 - Math.min(100, Math.max(0, values[0])) * 1.02
    return `0,${y.toFixed(1)} 600,${y.toFixed(1)}`
  }
  return values
    .map((val, idx) => {
      const x = (idx / (values.length - 1)) * 600
      const clamped = Math.min(100, Math.max(0, val))
      const y = 112 - clamped * 1.02
      return `${x.toFixed(1)},${y.toFixed(1)}`
    })
    .join(' ')
}

function metricStatusColor(pct: number): string {
  if (pct >= 88) return 'var(--zp-rose)'
  if (pct >= 72) return 'var(--zp-amber)'
  return 'var(--zp-accent)'
}

// Pending 60s confirmation state
const pendingState = ref<PendingStateView>(props.initialPending)
const countdownSec = ref(props.initialPending.remaining_sec || 0)
const confirmingPending = ref(false)

watch(
  () => props.initialPending,
  (val) => {
    pendingState.value = val
    countdownSec.value = val.remaining_sec || 0
  }
)

function onPendingUpdated(val: PendingStateView) {
  pendingState.value = val
  countdownSec.value = val.remaining_sec || 0
}

async function confirmPendingChange() {
  confirmingPending.value = true
  try {
    await apiRequest('/settings/panel/confirm', {
      method: 'POST',
      body: JSON.stringify({ pending_id: pendingState.value.pending_id || '' })
    })
    pendingState.value = { active: false }
    message.success('新配置已正式确认保留！')
  } catch (err: any) {
    message.error(err?.message || '确认失败')
  } finally {
    confirmingPending.value = false
  }
}

async function rollbackPendingChange() {
  confirmingPending.value = true
  const curEntry = getEntryBase()
  const curPort = Number(window.location.port || (window.location.protocol === 'https:' ? 443 : 80))
  try {
    const res = await apiRequest<{ new_entry: string; new_port: number }>('/settings/panel/rollback', {
      method: 'POST'
    })
    pendingState.value = { active: false }
    message.info('已回滚至修改前的面板配置')
    if (res.new_entry !== curEntry || res.new_port !== curPort) {
      window.setTimeout(() => {
        window.location.href = `${window.location.protocol}//${window.location.hostname}:${res.new_port}${res.new_entry}/`
      }, 500)
    }
  } catch (err: any) {
    message.error(err?.message || '回滚失败')
  } finally {
    confirmingPending.value = false
  }
}

// Paginated Audit Logs
const auditLogs = ref<AuditEntry[]>([])
const auditTotal = ref(0)
const auditPage = ref(1)
const auditSize = ref(20)
const auditActionFilter = ref('')
const auditResultFilter = ref('')
const loadingAudit = ref(false)

// Settings target sub-tab jump state (used by top-bar admin button)
const settingsSubTab = ref('panel')
const settingsSubTabSeq = ref(0)

// Top-bar Notification Bell & Drawer
const unreadNotifyCount = ref(0)
const showNotifyDrawer = ref(false)
const drawerMessages = ref<NotificationMessageItem[]>([])
const loadingDrawerMessages = ref(false)

// Node Display Alias Modal & Top-bar Unified Node Switcher
const showNodeMenu = ref(false)
const showAliasModal = ref(false)
const aliasInput = ref('')
const savingAlias = ref(false)

const isMultiNodeCluster = computed(() => clusterRole.value === 'master' || clusterNodes.value.length > 1)

function isNodeHighLoad(n: ClusterNodeItem): boolean {
  if ((!n.online && n.id !== 'local') || !n.metrics_ready) return false
  const ov = n.has_alert_override ? n.alert_override : undefined
  if (ov && ov.enabled === false) return false
  const cpuTh = ov?.cpu_enabled ? ov.cpu_threshold : 85
  const memTh = ov?.mem_enabled ? ov.mem_threshold : 88
  const diskTh = ov?.disk_enabled ? ov.disk_threshold : 85
  return (
    (n.cpu_percent || 0) >= cpuTh ||
    (n.mem_percent || 0) >= memTh ||
    (n.disk_percent || 0) >= diskTh
  )
}

const overviewClusterNodes = computed<ClusterNodeItem[]>(() => {
  const snap = overview.value
  const liveNodeId = overviewOwnerNode.value
  return clusterNodes.value.map((item) => {
    if (
      snap &&
      liveNodeId === selectedNode.value &&
      item.id === selectedNode.value &&
      (item.online || item.id === 'local')
    ) {
      return {
        ...item,
        online: true,
        metrics_ready: true,
        os: snap.os || item.os,
        arch: snap.arch || item.arch,
        cpu_cores: snap.cpu_cores || item.cpu_cores,
        cpu_percent: snap.cpu_percent,
        mem_total: snap.mem_total || item.mem_total,
        mem_used: snap.mem_used ?? item.mem_used,
        mem_percent: snap.mem_percent,
        disk_total: snap.disk_total || item.disk_total,
        disk_used: snap.disk_used ?? item.disk_used,
        disk_percent: snap.disk_percent,
        load1: snap.load1,
        net_rx_bps: snap.net_rx_bps,
        net_tx_bps: snap.net_tx_bps,
        uptime_sec: snap.uptime_sec || item.uptime_sec
      }
    }
    return item
  })
})

const clusterOverviewSummary = computed(() => {
  const all = overviewClusterNodes.value
  let childTotal = 0
  let childOnline = 0
  let onlineTotal = 0
  let offlineCount = 0
  let highLoadCount = 0
  let totalRxBps = 0
  let totalTxBps = 0

  for (const n of all) {
    const isLocal = n.id === 'local'
    const online = isLocal || Boolean(n.online)
    if (!isLocal) {
      childTotal += 1
      if (online) childOnline += 1
    }
    if (online) {
      onlineTotal += 1
      if (n.metrics_ready) {
        totalRxBps += n.net_rx_bps || 0
        totalTxBps += n.net_tx_bps || 0
      }
      if (isNodeHighLoad(n)) {
        highLoadCount += 1
      }
    } else {
      offlineCount += 1
    }
  }

  return {
    total: all.length,
    onlineTotal,
    childTotal,
    childOnline,
    offlineCount,
    highLoadCount,
    abnormalCount: offlineCount + highLoadCount,
    totalRxBps,
    totalTxBps
  }
})

const displayedClusterNodes = computed<ClusterNodeItem[]>(() => {
  const list = overviewClusterNodes.value
  if (nodeOverviewFilter.value === 'abnormal') {
    const abnormal = list.filter((n) => (!n.online && n.id !== 'local') || isNodeHighLoad(n))
    if (abnormal.length > 0) return abnormal
  }
  return list
})

watch(
  () => clusterOverviewSummary.value.abnormalCount,
  (count) => {
    if (count === 0 && nodeOverviewFilter.value === 'abnormal') {
      nodeOverviewFilter.value = 'all'
    }
  }
)

function toggleAbnormalFilter() {
  if (clusterOverviewSummary.value.abnormalCount === 0) {
    nodeOverviewFilter.value = 'all'
    return
  }
  nodeOverviewFilter.value = nodeOverviewFilter.value === 'abnormal' ? 'all' : 'abnormal'
}

function selectNodeFromOverviewCard(n: ClusterNodeItem) {
  if (!n.online && n.id !== 'local') return
  if (n.id === selectedNode.value) return
  switchActiveNode(n.id)
}

function formatCompactPair(used?: number, total?: number): string {
  if (!total || total <= 0) return ''
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let idx = 0
  let t = total
  while (t >= 1024 && idx < units.length - 1) {
    t /= 1024
    idx++
  }
  const scale = Math.pow(1024, idx)
  const u = Math.max(0, (used || 0) / scale)
  const fmt = (v: number) => (v >= 10 || idx <= 1 ? v.toFixed(0) : v.toFixed(1))
  return `${fmt(u)}/${fmt(t)} ${units[idx]}`
}

function formatShortUptime(sec?: number): string {
  if (!sec || sec <= 0) return ''
  const days = Math.floor(sec / 86400)
  const hours = Math.floor((sec % 86400) / 3600)
  if (days > 0) return `${days}天`
  if (hours > 0) return `${hours}小时`
  return `${Math.max(1, Math.floor(sec / 60))}分`
}

const activeNodeOnline = computed(() => {
  if (selectedNode.value === 'local') return true
  const found = clusterNodes.value.find((n) => n.id === selectedNode.value)
  return found ? Boolean(found.online) : true
})

function selectNodeFromMenu(n: ClusterNodeItem) {
  if (!n.online && n.id !== 'local') return
  showNodeMenu.value = false
  switchActiveNode(n.id)
}

function goClusterManageFromMenu() {
  showNodeMenu.value = false
  handleMenuSelect('nodes')
}

const activeNodeDisplayName = computed(() => {
  if (selectedNode.value !== 'local') {
    const found = clusterNodes.value.find((n) => n.id === selectedNode.value)
    if (found?.name) return found.name
  }
  const localFound = clusterNodes.value.find((n) => n.id === 'local')
  if (selectedNode.value === 'local' && overview.value?.display_name) {
    return overview.value.display_name
  }
  if (selectedNode.value === 'local' && localFound?.name && localFound.name !== '本机节点 (Local)') {
    return localFound.name
  }
  return overview.value?.hostname || '正在连接节点...'
})

const activeNodeRawHostname = computed(() => {
  if (selectedNode.value !== 'local') {
    const found = clusterNodes.value.find((n) => n.id === selectedNode.value)
    return found?.hostname || overview.value?.hostname || ''
  }
  return overview.value?.hostname || ''
})

function openAliasModal() {
  const curDisp = activeNodeDisplayName.value
  const rawHost = activeNodeRawHostname.value
  aliasInput.value = curDisp === rawHost || curDisp === '正在连接节点...' ? '' : curDisp
  showAliasModal.value = true
}

async function submitNodeAlias(clearToDefault = false) {
  const targetName = clearToDefault ? '' : aliasInput.value.trim()
  savingAlias.value = true
  try {
    const res = await apiRequest<{ id: string; name: string; has_alias: boolean }>(
      `/nodes/${encodeURIComponent(selectedNode.value)}/alias`,
      {
        method: 'PUT',
        body: JSON.stringify({ name: targetName })
      }
    )
    if (selectedNode.value === 'local' && overview.value) {
      overview.value = { ...overview.value, display_name: res.name }
    }
    await refreshClusterNodes()
    showAliasModal.value = false
    message.success(clearToDefault ? '已恢复显示系统默认 Hostname' : `节点显示别名已更新为「${res.name}」`)
  } catch (err: any) {
    message.error(err?.message || '更新显示别名失败')
  } finally {
    savingAlias.value = false
  }
}

async function refreshUnreadCount() {
  try {
    const res = await apiRequest<{ unread_count: number }>('/notify/unread-count')
    unreadNotifyCount.value = res.unread_count || 0
  } catch {
    // ignore transient background error
  }
}

async function openNotifyDrawer() {
  showNotifyDrawer.value = true
  loadingDrawerMessages.value = true
  if (clusterRole.value === 'master' || clusterNodes.value.length > 1) {
    refreshClusterNodes()
  }
  try {
    const res = await apiRequest<{ items: NotificationMessageItem[]; unread_count: number }>(
      '/notify/messages?page=1&size=15'
    )
    drawerMessages.value = res.items || []
    unreadNotifyCount.value = res.unread_count || 0
  } catch {
    // ignore
  } finally {
    loadingDrawerMessages.value = false
  }
}

async function markAllDrawerRead() {
  try {
    const res = await apiRequest<{ unread_count: number }>('/notify/messages/read', {
      method: 'POST',
      body: JSON.stringify({ all: true })
    })
    unreadNotifyCount.value = res.unread_count || 0
    drawerMessages.value = drawerMessages.value.map((m) => ({ ...m, is_read: true }))
  } catch (err: any) {
    message.error(err?.message || '操作失败')
  }
}

function goNotifyCenter() {
  showNotifyDrawer.value = false
  activeTab.value = 'notifications'
  stopMonitorWS()
}

const showUserMenu = ref(false)
const userAvatarInitial = computed(() => (props.user.username || 'A').slice(0, 1).toUpperCase())

function goProfile() {
  showUserMenu.value = false
  activeTab.value = 'profile'
  stopMonitorWS()
}

function goSecuritySubTab(subTab: '2fa' | 'sessions') {
  showUserMenu.value = false
  settingsSubTab.value = subTab
  settingsSubTabSeq.value += 1
  activeTab.value = 'settings'
  stopMonitorWS()
}

function onClickLogout() {
  showUserMenu.value = false
  handleLogout()
}

let monitorWS: WebSocket | null = null
let wsReconnectTimer: number | undefined
let tickTimer: number | undefined

const menuOptions = computed<MenuOption[]>(() => {
  const ps = pluginSummary.value
  const webChildren: MenuOption[] = []
  if (ps.websites_ready) {
    webChildren.push({ label: '网站与证书', key: 'websites', icon: renderZpIcon('globe', 17) })
  }
  webChildren.push({ label: '网站可用性监控', key: 'website-monitors', icon: renderZpIcon('activity', 17) })
  if (ps.php_installed) {
    webChildren.push({ label: 'PHP 运行时', key: 'php', icon: renderZpIcon('code', 17) })
  }
  if (ps.database_installed) {
    webChildren.push({ label: '数据库管理', key: 'databases', icon: renderZpIcon('database', 17) })
  }
  if (ps.docker_installed) {
    webChildren.push({ label: 'Docker 容器', key: 'docker', icon: renderZpIcon('box', 17) })
  }
  if (ps.ftp_installed) {
    webChildren.push({ label: 'FTP 服务', key: 'ftp', icon: renderZpIcon('upload', 17) })
  }

  const secChildren: MenuOption[] = [
    { label: '防火墙与软件源', key: 'firewall', icon: renderZpIcon('shield', 17) }
  ]
  if (ps.fail2ban_installed) {
    secChildren.push({ label: 'Fail2ban 防爆破', key: 'fail2ban', icon: renderZpIcon('lock', 17) })
  }
  secChildren.push(
    { label: '多机节点集群', key: 'nodes', icon: renderZpIcon('network', 17) },
    { label: '通知与告警', key: 'notifications', icon: renderZpIcon('bell', 17) },
    { label: '面板与安全设置', key: 'settings', icon: renderZpIcon('settings', 17) },
    { label: '安全审计日志', key: 'audit', icon: renderZpIcon('audit', 17) }
  )

  const opsChildren: MenuOption[] = [
    { label: '文件管理', key: 'files', icon: renderZpIcon('folder', 17) },
    { label: '网页终端', key: 'terminal', icon: renderZpIcon('terminal', 17) },
    { label: '进程与端口', key: 'processes', icon: renderZpIcon('activity', 17) },
    { label: '系统服务', key: 'services', icon: renderZpIcon('layers', 17) },
    { label: '计划任务', key: 'cron', icon: renderZpIcon('clock', 17) }
  ]
  if (ps.ecs_installed) {
    opsChildren.push({ label: '主机融合测评', key: 'ecs', icon: renderZpIcon('sparkles', 17) })
  }
  if (ps.netopt_installed) {
    opsChildren.push({ label: 'BBR 与网络调优', key: 'netopt', icon: renderZpIcon('wifi', 17) })
  }

  if (siderCollapsed.value) {
    return [
      { label: '系统概览', key: 'overview', icon: renderZpIcon('dashboard', 17) },
      { label: '插件商店', key: 'store', icon: renderZpIcon('store', 17) },
      ...webChildren,
      ...opsChildren,
      ...secChildren
    ]
  }

  const groups: MenuOption[] = [
    {
      type: 'group',
      label: '监控与商店',
      key: 'grp-core',
      children: [
        { label: '系统概览', key: 'overview', icon: renderZpIcon('dashboard', 17) },
        { label: '插件商店', key: 'store', icon: renderZpIcon('store', 17) }
      ]
    },
    {
      type: 'group',
      label: '应用与建站',
      key: 'grp-web',
      children: webChildren
    },
    {
      type: 'group',
      label: '主机运维',
      key: 'grp-ops',
      children: opsChildren
    },
    {
      type: 'group',
      label: '安全与集群',
      key: 'grp-sec',
      children: secChildren
    }
  ]
  return groups
})

const resultFilterOptions = [
  { label: '全部结果', value: '' },
  { label: '仅成功 (success)', value: 'success' },
  { label: '仅失败 (failed)', value: 'failed' }
]

const auditColumns: DataTableColumns<AuditEntry> = [
  {
    title: '时间',
    key: 'created_at',
    width: 185,
    render: (row) => h('span', { class: 'zp-tabular' }, new Date(row.created_at).toLocaleString())
  },
  { title: '操作者', key: 'actor', width: 130 },
  {
    title: '来源 IP',
    key: 'ip',
    width: 140,
    render: (row) => h('code', row.ip || '-')
  },
  {
    title: '动作',
    key: 'action',
    width: 190,
    render: (row) => h('strong', { style: 'font-size: 12.5px' }, row.action)
  },
  { title: '目标对象', key: 'target', width: 150, ellipsis: { tooltip: true } },
  {
    title: '结果',
    key: 'result',
    width: 95,
    render: (row) =>
      h(
        NTag,
        { size: 'small', bordered: false, type: row.result === 'success' ? 'success' : 'error' },
        { default: () => row.result }
      )
  },
  { title: '详情', key: 'detail', ellipsis: { tooltip: true } }
]

async function fetchHistory() {
  try {
    const res = await apiRequest<{ points: MetricPoint[] }>(
      `/nodes/local/monitor/history?range=${historyRange.value}`
    )
    historyPoints.value = res.points || []
    if (hoverIdx.value !== null && hoverIdx.value >= historyPoints.value.length) {
      hoverIdx.value = null
    }
  } catch {
    // ignore
  }
}

// Subscribe to on-demand 5s WebSocket stream ONLY while Overview tab is active (§1.2 & §9).
function startMonitorWS() {
  stopMonitorWS()
  const targetNode = selectedNode.value
  const sock = new WebSocket(buildWSURL('/nodes/local/ws/monitor'))
  monitorWS = sock

  sock.onopen = () => {
    wsConnected.value = true
  }
  sock.onmessage = (ev) => {
    if (selectedNode.value !== targetNode) return
    try {
      const snap = JSON.parse(ev.data) as OverviewResponse
      overview.value = snap
      overviewOwnerNode.value = targetNode
    } catch {
      // ignore malformed frame
    }
  }
  sock.onclose = () => {
    wsConnected.value = false
    if (activeTab.value === 'overview') {
      wsReconnectTimer = window.setTimeout(() => {
        if (activeTab.value === 'overview') startMonitorWS()
      }, 3000)
    }
  }
}

function stopMonitorWS() {
  if (wsReconnectTimer) {
    window.clearTimeout(wsReconnectTimer)
    wsReconnectTimer = undefined
  }
  if (monitorWS) {
    monitorWS.onclose = null
    monitorWS.close()
    monitorWS = null
  }
  wsConnected.value = false
}

async function fetchAudit() {
  loadingAudit.value = true
  try {
    const q = new URLSearchParams({
      page: String(auditPage.value),
      size: String(auditSize.value)
    })
    if (auditActionFilter.value.trim()) {
      q.set('action', auditActionFilter.value.trim())
    }
    if (auditResultFilter.value) {
      q.set('result', auditResultFilter.value)
    }
    const res = await apiRequest<AuditListResponse>(`/audit?${q.toString()}`)
    auditLogs.value = res.items || []
    auditTotal.value = res.total || 0
  } catch (err: any) {
    message.error(err?.message || '加载审计日志失败')
  } finally {
    loadingAudit.value = false
  }
}

function handleMenuSelect(key: string) {
  const next = key as TabKey
  if (next === 'settings') {
    settingsSubTab.value = 'panel'
    settingsSubTabSeq.value += 1
  }
  activeTab.value = next
  if (next === 'overview') {
    startMonitorWS()
    fetchHistory()
    if (isMultiNodeCluster.value) {
      refreshClusterNodes(true)
    }
  } else {
    stopMonitorWS()
  }
  if (next === 'audit') {
    fetchAudit()
  }
}

async function handleLogout() {
  stopMonitorWS()
  try {
    window.sessionStorage.removeItem(ACTIVE_TAB_STORAGE_KEY)
  } catch {
    // ignore storage access errors
  }
  try {
    await apiRequest('/auth/logout', { method: 'POST' })
  } finally {
    emit('logged-out')
  }
}

function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let i = 0
  let v = bytes
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024
    i++
  }
  return `${v.toFixed(v >= 10 || i === 0 ? 1 : 2)} ${units[i]}`
}

function formatRate(bps: number): string {
  return `${formatBytes(bps)}/s`
}

function formatDuration(sec: number): string {
  if (!sec || sec <= 0) return '0 分钟'
  const days = Math.floor(sec / 86400)
  const hours = Math.floor((sec % 86400) / 3600)
  const mins = Math.floor((sec % 3600) / 60)
  if (days > 0) return `${days} 天 ${hours} 小时`
  if (hours > 0) return `${hours} 小时 ${mins} 分钟`
  return `${Math.max(1, mins)} 分钟`
}

async function refreshClusterNodes(withLiveTelemetry = false, manual = false) {
  if (manual) {
    refreshingCluster.value = true
  }
  try {
    const res = await apiRequest<{ role: string; items: ClusterNodeItem[] }>(
      withLiveTelemetry ? '/nodes?refresh=1' : '/nodes'
    )
    clusterRole.value = res.role || 'standalone'
    clusterNodes.value = res.items || []
  } catch {
    // ignore
  } finally {
    if (manual) {
      refreshingCluster.value = false
    }
  }
}

function switchActiveNode(nodeId: string) {
  const targetNode = nodeId || 'local'
  selectedNode.value = targetNode
  setActiveNodeId(targetNode)
  refreshPluginSummary()
  apiRequest<OverviewResponse>('/nodes/local/overview')
    .then((snap) => {
      if (selectedNode.value === targetNode) {
        overview.value = snap
        overviewOwnerNode.value = targetNode
      }
    })
    .catch(() => {})
  if (activeTab.value === 'overview') {
    startMonitorWS()
    fetchHistory()
  }
}

function onNodesUpdated(list: ClusterNodeItem[], role: string) {
  clusterNodes.value = list
  clusterRole.value = role
}

function onSelectNodeFromView(nodeId: string) {
  switchActiveNode(nodeId)
  activeTab.value = 'overview'
  startMonitorWS()
  fetchHistory()
}

onMounted(() => {
  refreshClusterNodes(true)
  refreshUnreadCount()
  refreshPluginSummary()
  apiRequest<OverviewResponse>('/nodes/local/overview')
    .then((snap) => {
      if (selectedNode.value === 'local') {
        overview.value = snap
        overviewOwnerNode.value = 'local'
      }
    })
    .catch(() => {})
  if (activeTab.value === 'overview') {
    startMonitorWS()
    fetchHistory()
  } else if (activeTab.value === 'audit') {
    fetchAudit()
  }

  let tickCounter = 0
  tickTimer = window.setInterval(() => {
    tickCounter += 1
    if (document.visibilityState !== 'hidden' && (clusterRole.value === 'master' || clusterNodes.value.length > 1)) {
      if (activeTab.value === 'overview') {
        if (tickCounter % 10 === 0) {
          refreshClusterNodes(true)
        }
      } else if (tickCounter % 15 === 0) {
        refreshClusterNodes(false)
      }
    }
    if (tickCounter % 30 === 0 && document.visibilityState !== 'hidden') {
      refreshUnreadCount()
    }
    if (pendingState.value.active && countdownSec.value > 0) {
      countdownSec.value -= 1
      if (countdownSec.value <= 0) {
        pendingState.value = { active: false }
        message.warning('未在 60 秒内确认改动，面板已自动回滚至旧配置')
      }
    }
  }, 1000)
})

onUnmounted(() => {
  stopMonitorWS()
  if (tickTimer) window.clearInterval(tickTimer)
})
</script>

<template>
  <n-layout has-sider class="shell-layout">
    <n-layout-sider
      bordered
      collapse-mode="width"
      :collapsed-width="68"
      :width="234"
      :collapsed="siderCollapsed"
      :native-scrollbar="true"
      content-style="height: 100%; overflow: hidden; display: flex; flex-direction: column;"
      show-trigger="arrow-circle"
      class="shell-sider"
      @collapse="siderCollapsed = true"
      @expand="siderCollapsed = false"
    >
      <div class="sider-inner" :class="{ 'is-collapsed': siderCollapsed }">
        <div class="sider-brand" :class="{ 'is-collapsed': siderCollapsed }">
          <ZpLogo :size="34" />
          <template v-if="!siderCollapsed">
            <div class="sider-brand-meta">
              <span class="sider-name" :title="props.panelName || 'ZeroPanel'">{{ props.panelName || 'ZeroPanel' }}</span>
              <span class="sider-ver">v{{ overview?.panel.version || '0.1.0' }}</span>
            </div>
            <n-tag
              size="tiny"
              :bordered="false"
              :type="selectedNode === 'local' ? 'info' : 'warning'"
              style="margin-left: auto"
            >
              {{ selectedNode === 'local' ? '本机' : '远端' }}
            </n-tag>
          </template>
        </div>

        <div class="sider-menu-scroll">
          <n-menu
            :value="activeTab"
            :collapsed="siderCollapsed"
            :collapsed-width="68"
            :collapsed-icon-size="19"
            :indent="16"
            :options="menuOptions"
            @update:value="handleMenuSelect"
          />
        </div>

        <div
          class="sider-footer"
          :class="{ 'is-collapsed': siderCollapsed }"
          title="Gateway 低权限暴露面与 Core 特权守护进程已隔离运行"
        >
          <span class="live-dot is-subtle"></span>
          <template v-if="!siderCollapsed">
            <span class="sider-footer-text">权限分离守护中</span>
            <span class="sider-footer-arch">Core · GW</span>
          </template>
        </div>
      </div>
    </n-layout-sider>

    <n-layout
      class="shell-main"
      content-style="display: flex; flex-direction: column; height: 100%; overflow: hidden;"
    >
      <n-layout-header bordered class="top-bar">
        <div class="host-bar-left">
          <!-- Multi-node Master mode: unified switcher pill (single colored status dot + node name + quick alias edit) -->
          <div v-if="isMultiNodeCluster" class="node-switcher-group">
            <n-popover
              v-model:show="showNodeMenu"
              trigger="click"
              placement="bottom-start"
              :show-arrow="false"
              raw
            >
              <template #trigger>
                <button
                  type="button"
                  class="node-switcher-trigger"
                  :class="{ 'is-open': showNodeMenu }"
                  title="点击切换当前管理的集群节点"
                >
                  <span
                    class="live-dot"
                    :class="{
                      'is-ws': activeNodeOnline && wsConnected,
                      'is-offline': !activeNodeOnline
                    }"
                  ></span>
                  <strong class="host-name">{{ activeNodeDisplayName }}</strong>
                  <span class="node-switcher-chevron" :class="{ 'is-open': showNodeMenu }">
                    <ZpIcon name="chevron-down" :size="13" />
                  </span>
                </button>
              </template>

              <div class="node-dropdown-panel">
                <div class="node-dropdown-head">
                  <span>切换管理节点 ({{ clusterNodes.length }})</span>
                  <button type="button" class="node-dropdown-manage" @click="goClusterManageFromMenu">
                    集群管理
                  </button>
                </div>

                <div class="node-dropdown-list">
                  <button
                    v-for="item in clusterNodes"
                    :key="item.id"
                    type="button"
                    class="node-dropdown-item"
                    :class="{
                      'is-current': item.id === selectedNode,
                      'is-disabled': !item.online && item.id !== 'local'
                    }"
                    :disabled="!item.online && item.id !== 'local'"
                    @click="selectNodeFromMenu(item)"
                  >
                    <span
                      class="live-dot is-menu-dot"
                      :class="{ 'is-offline': !item.online && item.id !== 'local' }"
                    ></span>
                    <div class="node-dropdown-item-main">
                      <div class="node-dropdown-item-top">
                        <span class="node-dropdown-item-name">{{ item.name || item.hostname || item.id }}</span>
                        <span v-if="item.id === 'local'" class="node-dropdown-badge is-master">主控</span>
                        <span v-else-if="!item.online" class="node-dropdown-badge is-off">离线</span>
                      </div>
                      <span v-if="item.address" class="node-dropdown-item-sub zp-tabular">{{ item.address }}</span>
                    </div>
                  </button>
                </div>
              </div>
            </n-popover>

            <button
              type="button"
              class="node-alias-btn"
              :title="
                activeNodeRawHostname
                  ? `修改当前节点显示别名（底层 Hostname: ${activeNodeRawHostname}）`
                  : '修改当前节点显示别名'
              "
              @click="openAliasModal"
            >
              <ZpIcon name="edit" :size="13" />
            </button>
          </div>

          <!-- Standalone mode: single clickable node identity -->
          <button
            v-else
            type="button"
            class="host-identity is-clickable"
            :title="
              activeNodeRawHostname
                ? `点击设置面板显示别名（底层系统 Hostname: ${activeNodeRawHostname}）`
                : '点击设置面板显示别名'
            "
            @click="openAliasModal"
          >
            <span class="live-dot" :class="{ 'is-ws': wsConnected }"></span>
            <strong class="host-name">{{ activeNodeDisplayName }}</strong>
            <span class="host-edit-hint"><ZpIcon name="edit" :size="13" /></span>
          </button>

          <span v-if="overview?.os" class="os-chip">{{ overview.os }}</span>

          <n-tag v-if="overview?.panel.safe_mode" size="small" type="warning" :bordered="false">
            安全模式 (127.0.0.1)
          </n-tag>
          <n-tag size="small" type="primary" :bordered="false">
            {{ overview?.panel.role || clusterRole }}
          </n-tag>
          <n-tag v-if="activeTab === 'overview' && wsConnected" size="tiny" type="success" :bordered="false" round>
            5s 实时流
          </n-tag>
        </div>

        <div class="host-bar-right">
          <n-badge :value="unreadNotifyCount" :max="99" :offset="[-4, 4]">
            <n-button quaternary size="small" title="站内告警与通知中心" @click="openNotifyDrawer">
              <template #icon><ZpIcon name="bell" :size="16" /></template>
              通知
            </n-button>
          </n-badge>

          <n-button
            quaternary
            size="small"
            @click="emit('toggle-theme')"
            :title="props.dark ? '切换为浅色主题' : '切换为深色主题'"
          >
            <template #icon><ZpIcon :name="props.dark ? 'sun' : 'moon'" :size="16" /></template>
            {{ props.dark ? '浅色' : '深色' }}
          </n-button>

          <n-popover
            v-model:show="showUserMenu"
            trigger="click"
            placement="bottom-end"
            :show-arrow="false"
            raw
          >
            <template #trigger>
              <button
                type="button"
                class="user-menu-trigger"
                :class="{ 'is-open': showUserMenu, 'is-active': activeTab === 'profile' }"
              >
                <span class="user-trigger-avatar">{{ userAvatarInitial }}</span>
                <span class="user-trigger-name">{{ props.user.username }}</span>
                <span class="user-trigger-chevron" :class="{ 'is-open': showUserMenu }">
                  <ZpIcon name="chevron-down" :size="13" />
                </span>
              </button>
            </template>

            <div class="user-dropdown-panel">
              <div class="user-dropdown-head">
                <span class="user-dropdown-avatar">{{ userAvatarInitial }}</span>
                <div class="user-dropdown-meta">
                  <span class="user-dropdown-name">{{ props.user.username }}</span>
                  <span class="user-dropdown-role">
                    管理员 · {{ props.user.totp_enabled ? '2FA 已开启' : '本地认证' }}
                  </span>
                </div>
              </div>

              <div class="user-dropdown-divider"></div>

              <button
                type="button"
                class="user-dropdown-item"
                :class="{ 'is-current': activeTab === 'profile' }"
                @click="goProfile"
              >
                <ZpIcon name="user" :size="15" />
                <span>个人中心</span>
              </button>

              <button
                type="button"
                class="user-dropdown-item"
                @click="goSecuritySubTab('2fa')"
              >
                <ZpIcon name="shield" :size="15" />
                <span>双因素与会话</span>
              </button>

              <div class="user-dropdown-divider"></div>

              <button
                type="button"
                class="user-dropdown-item is-danger"
                @click="onClickLogout"
              >
                <ZpIcon name="logout" :size="15" />
                <span>退出登录</span>
              </button>
            </div>
          </n-popover>
        </div>
      </n-layout-header>

      <n-alert
        v-if="pendingState.active"
        type="warning"
        title="面板访问配置待确认（60 秒防锁死自动回滚保护）"
        style="flex: none"
      >
        <n-space align="center" justify="space-between" wrap>
          <span>
            新配置已热重载生效，请在 <strong class="zp-tabular">{{ countdownSec }} 秒</strong> 内确认保留修改；若超时未响应，系统将自动恢复旧配置。
          </span>
          <n-space>
            <n-button size="small" type="warning" secondary :loading="confirmingPending" @click="rollbackPendingChange">
              立即回滚
            </n-button>
            <n-button size="small" type="primary" :loading="confirmingPending" @click="confirmPendingChange">
              确认保留修改
            </n-button>
          </n-space>
        </n-space>
      </n-alert>

      <n-layout-content class="shell-content" :native-scrollbar="true">
        <div class="content-container">
          <!-- OVERVIEW DASHBOARD -->
          <div v-if="activeTab === 'overview'" class="zp-page">
            <n-grid cols="1 s:2 m:4" responsive="screen" :x-gap="14" :y-gap="14">
              <!-- KPI 1: CPU -->
              <n-gi>
                <n-card size="small" class="kpi-card">
                  <div class="kpi-top">
                    <div>
                      <div class="kpi-label">CPU 处理器负载</div>
                      <div class="kpi-value zp-tabular">{{ (overview?.cpu_percent || 0).toFixed(1) }}<small>%</small></div>
                    </div>
                    <div class="zp-stat-icon">
                      <ZpIcon name="cpu" :size="20" />
                    </div>
                  </div>
                  <n-progress
                    type="line"
                    :show-indicator="false"
                    :height="6"
                    :border-radius="99"
                    :color="metricStatusColor(overview?.cpu_percent || 0)"
                    :percentage="Number((overview?.cpu_percent || 0).toFixed(1))"
                  />
                  <div class="kpi-foot">
                    <span>逻辑核心</span>
                    <strong class="zp-tabular">{{ overview?.cpu_cores || '-' }} Cores</strong>
                  </div>
                </n-card>
              </n-gi>

              <!-- KPI 2: Memory & Swap -->
              <n-gi>
                <n-card size="small" class="kpi-card">
                  <div class="kpi-top">
                    <div>
                      <div class="kpi-label">物理内存与 Swap</div>
                      <div class="kpi-value zp-tabular">{{ (overview?.mem_percent || 0).toFixed(1) }}<small>%</small></div>
                    </div>
                    <div class="zp-stat-icon is-sky">
                      <ZpIcon name="memory" :size="20" />
                    </div>
                  </div>
                  <n-progress
                    type="line"
                    :show-indicator="false"
                    :height="6"
                    :border-radius="99"
                    color="var(--zp-sky)"
                    :percentage="Number((overview?.mem_percent || 0).toFixed(1))"
                  />
                  <div class="kpi-foot zp-tabular">
                    <span>物理内存</span>
                    <strong>{{ formatBytes(overview?.mem_used || 0) }} / {{ formatBytes(overview?.mem_total || 0) }}</strong>
                  </div>
                  <div class="kpi-foot is-sub zp-tabular">
                    <span>Swap 交换区</span>
                    <strong v-if="(overview?.swap_total || 0) > 0">
                      {{ formatBytes(overview?.swap_used || 0) }} / {{ formatBytes(overview?.swap_total || 0) }} ({{ (overview?.swap_percent || 0).toFixed(1) }}%)
                    </strong>
                    <span v-else class="kpi-muted">未启用</span>
                  </div>
                </n-card>
              </n-gi>

              <!-- KPI 3: Disk -->
              <n-gi>
                <n-card size="small" class="kpi-card">
                  <div class="kpi-top">
                    <div>
                      <div class="kpi-label">根分区存储 (/)</div>
                      <div class="kpi-value zp-tabular">{{ (overview?.disk_percent || 0).toFixed(1) }}<small>%</small></div>
                    </div>
                    <div class="zp-stat-icon is-emerald">
                      <ZpIcon name="harddrive" :size="20" />
                    </div>
                  </div>
                  <n-progress
                    type="line"
                    :show-indicator="false"
                    :height="6"
                    :border-radius="99"
                    color="var(--zp-emerald)"
                    :percentage="Number((overview?.disk_percent || 0).toFixed(1))"
                  />
                  <div class="kpi-foot zp-tabular">
                    <span>已用 / 容量</span>
                    <strong>{{ formatBytes(overview?.disk_used || 0) }} / {{ formatBytes(overview?.disk_total || 0) }}</strong>
                  </div>
                </n-card>
              </n-gi>

              <!-- KPI 4: Network & Load -->
              <n-gi>
                <n-card size="small" class="kpi-card">
                  <div class="kpi-top" style="margin-bottom: 10px">
                    <div>
                      <div class="kpi-label">系统负载与实时吞吐</div>
                      <div class="kpi-value zp-tabular" style="font-size: 21px">
                        {{ (overview?.load1 ?? 0).toFixed(2) }}
                        <span class="load-sub">/ {{ (overview?.load5 ?? 0).toFixed(2) }} / {{ (overview?.load15 ?? 0).toFixed(2) }}</span>
                      </div>
                    </div>
                    <div class="zp-stat-icon is-amber">
                      <ZpIcon name="wifi" :size="20" />
                    </div>
                  </div>
                  <div class="net-rates zp-tabular">
                    <div class="net-pill">
                      <span class="net-dir is-rx">↓ RX</span>
                      <strong>{{ formatRate(overview?.net_rx_bps || 0) }}</strong>
                    </div>
                    <div class="net-pill">
                      <span class="net-dir is-tx">↑ TX</span>
                      <strong>{{ formatRate(overview?.net_tx_bps || 0) }}</strong>
                    </div>
                  </div>
                </n-card>
              </n-gi>
            </n-grid>

            <!-- Cluster & Child Nodes Status Section (Master / Multi-Node Mode) -->
            <n-card v-if="isMultiNodeCluster" size="small" class="cluster-overview-card">
              <template #header>
                <div class="cluster-ov-head">
                  <div class="cluster-ov-title">
                    <ZpIcon name="network" :size="17" style="color: var(--zp-accent)" />
                    <span>集群与子节点状态</span>
                  </div>
                  <div class="cluster-ov-pills zp-tabular">
                    <span class="cluster-pill is-neutral">
                      主控 1 · 子节点 {{ clusterOverviewSummary.childOnline }}/{{ clusterOverviewSummary.childTotal }} 在线
                    </span>
                    <button
                      v-if="clusterOverviewSummary.offlineCount > 0"
                      type="button"
                      class="cluster-pill is-rose is-interactive"
                      :class="{ 'is-selected': nodeOverviewFilter === 'abnormal' }"
                      title="点击筛选异常/离线节点"
                      @click="toggleAbnormalFilter"
                    >
                      ● 离线 {{ clusterOverviewSummary.offlineCount }}
                    </button>
                    <button
                      v-if="clusterOverviewSummary.highLoadCount > 0"
                      type="button"
                      class="cluster-pill is-amber is-interactive"
                      :class="{ 'is-selected': nodeOverviewFilter === 'abnormal' }"
                      title="点击筛选高负载/异常节点"
                      @click="toggleAbnormalFilter"
                    >
                      ▲ 高负载 {{ clusterOverviewSummary.highLoadCount }}
                    </button>
                    <span
                      v-if="clusterOverviewSummary.offlineCount === 0 && clusterOverviewSummary.highLoadCount === 0 && clusterOverviewSummary.childTotal > 0"
                      class="cluster-pill is-emerald"
                    >
                      ● 全部节点运行正常
                    </span>
                  </div>
                </div>
              </template>

              <template #header-extra>
                <div class="cluster-ov-actions">
                  <span v-if="clusterOverviewSummary.onlineTotal > 0" class="cluster-net-summary zp-tabular">
                    总吞吐
                    <em class="is-rx">↓ {{ formatRate(clusterOverviewSummary.totalRxBps) }}</em>
                    <em class="is-tx">↑ {{ formatRate(clusterOverviewSummary.totalTxBps) }}</em>
                  </span>
                  <n-button
                    v-if="nodeOverviewFilter === 'abnormal'"
                    size="tiny"
                    quaternary
                    type="primary"
                    @click="nodeOverviewFilter = 'all'"
                  >
                    显示全部 ({{ clusterOverviewSummary.total }})
                  </n-button>
                  <n-button
                    size="tiny"
                    quaternary
                    :loading="refreshingCluster"
                    title="立即采样刷新所有在线子节点状态"
                    @click="refreshClusterNodes(true, true)"
                  >
                    <template #icon><ZpIcon name="refresh" :size="13" /></template>
                    刷新
                  </n-button>
                  <n-button size="tiny" type="primary" secondary @click="handleMenuSelect('nodes')">
                    集群管理
                  </n-button>
                </div>
              </template>

              <div class="cluster-node-grid">
                <div
                  v-for="nodeItem in displayedClusterNodes"
                  :key="nodeItem.id"
                  class="cluster-node-card"
                  :class="{
                    'is-current': nodeItem.id === selectedNode,
                    'is-clickable': (nodeItem.online || nodeItem.id === 'local') && nodeItem.id !== selectedNode,
                    'is-offline': !nodeItem.online && nodeItem.id !== 'local',
                    'is-hot': isNodeHighLoad(nodeItem)
                  }"
                  :role="(nodeItem.online || nodeItem.id === 'local') && nodeItem.id !== selectedNode ? 'button' : undefined"
                  :tabindex="(nodeItem.online || nodeItem.id === 'local') && nodeItem.id !== selectedNode ? 0 : undefined"
                  @click="selectNodeFromOverviewCard(nodeItem)"
                  @keydown.enter.prevent="selectNodeFromOverviewCard(nodeItem)"
                  @keydown.space.prevent="selectNodeFromOverviewCard(nodeItem)"
                >
                  <div class="cn-top">
                    <div class="cn-identity">
                      <span
                        class="live-dot"
                        :class="{
                          'is-ws': nodeItem.id === selectedNode && (nodeItem.online || nodeItem.id === 'local') && wsConnected,
                          'is-offline': !nodeItem.online && nodeItem.id !== 'local'
                        }"
                      ></span>
                      <strong class="cn-name" :title="nodeItem.name || nodeItem.hostname || nodeItem.id">
                        {{ nodeItem.name || nodeItem.hostname || nodeItem.id }}
                      </strong>
                      <span class="cn-role-badge" :class="nodeItem.id === 'local' ? 'is-master' : 'is-agent'">
                        {{ nodeItem.id === 'local' ? '主控' : '子节点' }}
                      </span>
                    </div>

                    <div class="cn-state">
                      <span v-if="nodeItem.id === selectedNode" class="cn-status-tag is-current">当前查看</span>
                      <span v-else-if="!nodeItem.online && nodeItem.id !== 'local'" class="cn-status-tag is-off">离线</span>
                      <span v-else-if="isNodeHighLoad(nodeItem)" class="cn-status-tag is-hot">高负载</span>
                      <span v-else class="cn-switch-hint">切换查看 →</span>
                    </div>
                  </div>

                  <div class="cn-meta zp-tabular">
                    <span class="cn-addr">{{ nodeItem.address || nodeItem.hostname || nodeItem.id }}</span>
                    <span v-if="nodeItem.os" class="cn-os" :title="`${nodeItem.os} (${nodeItem.arch || '-'})`">
                      {{ nodeItem.os }}
                    </span>
                    <span v-if="formatShortUptime(nodeItem.uptime_sec)" class="cn-uptime">
                      运行 {{ formatShortUptime(nodeItem.uptime_sec) }}
                    </span>
                  </div>

                  <template v-if="!nodeItem.online && nodeItem.id !== 'local'">
                    <div class="cn-offline-box">
                      <span>反向隧道已断开，无法采集实时负载</span>
                      <div class="cn-offline-foot">
                        <span class="zp-tabular">
                          上次心跳：{{ nodeItem.last_seen_at ? new Date(nodeItem.last_seen_at).toLocaleString() : '-' }}
                        </span>
                        <n-button size="tiny" text type="primary" @click.stop="handleMenuSelect('nodes')">
                          排查 →
                        </n-button>
                      </div>
                    </div>
                  </template>

                  <template v-else-if="!nodeItem.metrics_ready">
                    <div class="cn-waiting-box">
                      隧道在线，正在等待首次遥测采样...
                    </div>
                  </template>

                  <template v-else>
                    <div class="cn-metrics-grid zp-tabular">
                      <div class="cn-metric-col">
                        <div class="cn-metric-head">
                          <span>CPU</span>
                          <strong :style="{ color: metricStatusColor(nodeItem.cpu_percent || 0) }">
                            {{ (nodeItem.cpu_percent || 0).toFixed(0) }}%
                          </strong>
                        </div>
                        <div class="cn-mini-track">
                          <i
                            :style="{
                              width: `${Math.min(100, Math.max(0, nodeItem.cpu_percent || 0))}%`,
                              background: metricStatusColor(nodeItem.cpu_percent || 0)
                            }"
                          ></i>
                        </div>
                        <div class="cn-metric-sub">
                          {{ nodeItem.cpu_cores ? `${nodeItem.cpu_cores} Cores` : `Load ${(nodeItem.load1 || 0).toFixed(2)}` }}
                        </div>
                      </div>

                      <div class="cn-metric-col">
                        <div class="cn-metric-head">
                          <span>内存</span>
                          <strong :style="{ color: metricStatusColor(nodeItem.mem_percent || 0) }">
                            {{ (nodeItem.mem_percent || 0).toFixed(0) }}%
                          </strong>
                        </div>
                        <div class="cn-mini-track">
                          <i
                            :style="{
                              width: `${Math.min(100, Math.max(0, nodeItem.mem_percent || 0))}%`,
                              background: (nodeItem.mem_percent || 0) >= 72 ? metricStatusColor(nodeItem.mem_percent || 0) : 'var(--zp-sky)'
                            }"
                          ></i>
                        </div>
                        <div class="cn-metric-sub" :title="formatCompactPair(nodeItem.mem_used, nodeItem.mem_total)">
                          {{ formatCompactPair(nodeItem.mem_used, nodeItem.mem_total) || '物理内存' }}
                        </div>
                      </div>

                      <div class="cn-metric-col">
                        <div class="cn-metric-head">
                          <span>磁盘</span>
                          <strong :style="{ color: metricStatusColor(nodeItem.disk_percent || 0) }">
                            {{ (nodeItem.disk_percent || 0).toFixed(0) }}%
                          </strong>
                        </div>
                        <div class="cn-mini-track">
                          <i
                            :style="{
                              width: `${Math.min(100, Math.max(0, nodeItem.disk_percent || 0))}%`,
                              background: (nodeItem.disk_percent || 0) >= 72 ? metricStatusColor(nodeItem.disk_percent || 0) : 'var(--zp-emerald)'
                            }"
                          ></i>
                        </div>
                        <div class="cn-metric-sub" :title="formatCompactPair(nodeItem.disk_used, nodeItem.disk_total)">
                          {{ formatCompactPair(nodeItem.disk_used, nodeItem.disk_total) || '根分区 /' }}
                        </div>
                      </div>
                    </div>

                    <div class="cn-foot zp-tabular">
                      <span class="cn-load">
                        Load <strong>{{ (nodeItem.load1 || 0).toFixed(2) }}</strong>
                        <template v-if="nodeItem.version"> · v{{ nodeItem.version }}</template>
                      </span>
                      <span class="cn-net">
                        <em class="is-rx">↓ {{ formatRate(nodeItem.net_rx_bps || 0) }}</em>
                        <em class="is-tx">↑ {{ formatRate(nodeItem.net_tx_bps || 0) }}</em>
                      </span>
                    </div>
                  </template>
                </div>

                <!-- Empty child-node guide tile when Master mode has 0 enrolled agents -->
                <div v-if="clusterOverviewSummary.childTotal === 0" class="cluster-empty-guide">
                  <div class="cluster-empty-text">
                    <strong>尚未接入受控子节点</strong>
                    <span>当前已启用 Master 主控模式，受控服务器无需开放入站端口，执行一行命令即可通过反向隧道纳管。</span>
                  </div>
                  <n-button size="small" type="primary" secondary @click="handleMenuSelect('nodes')">
                    + 接入新子节点
                  </n-button>
                </div>
              </div>
            </n-card>

            <!-- Historical Metrics Area Chart Card -->
            <n-card size="small">
              <template #header>
                <div style="display: flex; align-items: center; gap: 8px">
                  <ZpIcon name="activity" :size="17" style="color: var(--zp-accent)" />
                  <span>资源历史趋势</span>
                  <span style="font-size: 12px; font-weight: 400; color: var(--zp-text-muted)">
                    每分钟聚合写入 SQLite · 保留 30 天
                  </span>
                </div>
              </template>
              <template #header-extra>
                <n-space align="center" size="medium">
                  <span class="legend-dot"><i style="background: var(--zp-accent)"></i>CPU %</span>
                  <span class="legend-dot"><i style="background: var(--zp-sky)"></i>内存 %</span>
                  <n-select
                    v-model:value="historyRange"
                    size="small"
                    :options="rangeOptions"
                    style="width: 132px"
                    @update:value="fetchHistory"
                  />
                </n-space>
              </template>

              <div v-if="historyPoints.length > 0" class="chart-wrap">
                <div class="chart-y-axis zp-tabular">
                  <span>100%</span>
                  <span>50%</span>
                  <span>0%</span>
                </div>
                <div class="chart-main-col">
                  <div
                    ref="chartBoxRef"
                    class="chart-box"
                    @mousemove="onChartMouseMove"
                    @mouseleave="onChartLeave"
                    @touchstart.passive="onChartTouchMove"
                    @touchmove.passive="onChartTouchMove"
                  >
                    <svg viewBox="0 0 600 120" preserveAspectRatio="none" class="trend-svg">
                      <defs>
                        <linearGradient id="zpCpuGrad" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="0%" stop-color="#6366f1" stop-opacity="0.28" />
                          <stop offset="100%" stop-color="#6366f1" stop-opacity="0.0" />
                        </linearGradient>
                        <linearGradient id="zpMemGrad" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="0%" stop-color="#0ea5e9" stop-opacity="0.22" />
                          <stop offset="100%" stop-color="#0ea5e9" stop-opacity="0.0" />
                        </linearGradient>
                      </defs>
                      <line x1="0" y1="10" x2="600" y2="10" stroke="var(--zp-border)" stroke-dasharray="4" vector-effect="non-scaling-stroke" />
                      <line x1="0" y1="61" x2="600" y2="61" stroke="var(--zp-border)" stroke-dasharray="4" vector-effect="non-scaling-stroke" />
                      <line x1="0" y1="112" x2="600" y2="112" stroke="var(--zp-border-strong)" vector-effect="non-scaling-stroke" />
                      <polygon v-if="memChartArea" fill="url(#zpMemGrad)" :points="memChartArea" />
                      <polygon v-if="cpuChartArea" fill="url(#zpCpuGrad)" :points="cpuChartArea" />
                      <polyline
                        fill="none"
                        stroke="#0ea5e9"
                        stroke-width="2"
                        stroke-linejoin="round"
                        vector-effect="non-scaling-stroke"
                        :points="memChartPolyline"
                      />
                      <polyline
                        fill="none"
                        stroke="#6366f1"
                        stroke-width="2.3"
                        stroke-linejoin="round"
                        vector-effect="non-scaling-stroke"
                        :points="cpuChartPolyline"
                      />
                    </svg>

                    <!-- Interactive Hover Crosshair, Highlight Dots & Detail Tooltip -->
                    <template v-if="hoveredPoint">
                      <div class="chart-crosshair" :style="{ left: `${hoverRatioX * 100}%` }"></div>
                      <div
                        class="chart-dot is-mem"
                        :style="{
                          left: `${hoverRatioX * 100}%`,
                          top: `${pctToChartTopPct(hoveredPoint.mem_percent)}%`
                        }"
                      ></div>
                      <div
                        class="chart-dot is-cpu"
                        :style="{
                          left: `${hoverRatioX * 100}%`,
                          top: `${pctToChartTopPct(hoveredPoint.cpu_percent)}%`
                        }"
                      ></div>

                      <div
                        class="chart-tooltip zp-tabular"
                        :style="
                          hoverRatioX <= 0.58
                            ? { left: `calc(${hoverRatioX * 100}% + 14px)` }
                            : { right: `calc(${(1 - hoverRatioX) * 100}% + 14px)` }
                        "
                      >
                        <div class="chart-tt-head">
                          <span>{{ formatMetricTimestamp(hoveredPoint.ts, true) }}</span>
                          <span class="chart-tt-load">Load {{ (hoveredPoint.load1 || 0).toFixed(2) }}</span>
                        </div>
                        <div class="chart-tt-row">
                          <span class="chart-tt-label"><i style="background: #6366f1"></i>CPU 使用率</span>
                          <strong>{{ (hoveredPoint.cpu_percent || 0).toFixed(1) }}%</strong>
                        </div>
                        <div class="chart-tt-row">
                          <span class="chart-tt-label"><i style="background: #0ea5e9"></i>内存使用率</span>
                          <strong>
                            {{ (hoveredPoint.mem_percent || 0).toFixed(1) }}%
                            <small v-if="hoveredPoint.mem_total > 0">
                              ({{ formatBytes(hoveredPoint.mem_used) }} / {{ formatBytes(hoveredPoint.mem_total) }})
                            </small>
                          </strong>
                        </div>
                        <div class="chart-tt-row">
                          <span class="chart-tt-label"><i style="background: #10b981"></i>磁盘占用</span>
                          <strong>
                            {{ (hoveredPoint.disk_percent || 0).toFixed(1) }}%
                            <small v-if="hoveredPoint.disk_total > 0">
                              ({{ formatBytes(hoveredPoint.disk_used) }})
                            </small>
                          </strong>
                        </div>
                        <div class="chart-tt-net">
                          <span class="is-rx">↓ {{ formatRate(hoveredPoint.net_rx_bps || 0) }}</span>
                          <span class="is-tx">↑ {{ formatRate(hoveredPoint.net_tx_bps || 0) }}</span>
                        </div>
                      </div>
                    </template>
                  </div>

                  <div class="chart-x-axis zp-tabular">
                    <span
                      v-for="tk in xAxisTicks"
                      :key="tk.idx"
                      class="chart-x-tick"
                      :class="{
                        'is-start': tk.ratio === 0,
                        'is-end': tk.ratio === 1
                      }"
                      :style="{ left: `${tk.ratio * 100}%` }"
                    >
                      {{ tk.label }}
                    </span>
                  </div>
                </div>
              </div>
              <div v-else class="empty-chart">
                正在积累分钟级监控采样数据，稍后将自动绘制平滑趋势曲线...
              </div>
            </n-card>

            <!-- Host Specs & Security Architecture -->
            <n-grid cols="1 m:2" responsive="screen" :x-gap="14" :y-gap="14">
              <n-gi>
                <n-card size="small">
                  <template #header>
                    <div style="display: flex; align-items: center; gap: 8px">
                      <ZpIcon name="server" :size="17" style="color: var(--zp-sky)" />
                      <span>主机环境与内核信息</span>
                    </div>
                  </template>
                  <div class="kv-list">
                    <div class="kv-row">
                      <span>主机名 (Hostname)</span>
                      <strong>{{ overview?.hostname || '-' }}</strong>
                    </div>
                    <div class="kv-row">
                      <span>发行版系统</span>
                      <strong>{{ overview?.os || '-' }}</strong>
                    </div>
                    <div class="kv-row">
                      <span>内核与硬件架构</span>
                      <code>{{ overview?.kernel || '-' }} ({{ overview?.arch || '-' }})</code>
                    </div>
                    <div class="kv-row">
                      <span>Init 服务管理器</span>
                      <n-tag size="small" type="info" :bordered="false">{{ overview?.init_system || '-' }}</n-tag>
                    </div>
                    <div class="kv-row">
                      <span>系统连续运行</span>
                      <strong class="zp-tabular">{{ formatDuration(overview?.uptime_sec || 0) }}</strong>
                    </div>
                  </div>
                </n-card>
              </n-gi>

              <n-gi>
                <n-card size="small">
                  <template #header>
                    <div style="display: flex; align-items: center; gap: 8px">
                      <ZpIcon name="shield" :size="17" style="color: var(--zp-emerald)" />
                      <span>控制平面安全状态 (双进程隔离)</span>
                    </div>
                  </template>
                  <div class="kv-list">
                    <div class="kv-row">
                      <span>面板版本与传输层</span>
                      <strong>v{{ overview?.panel.version || '0.1.0' }} · TLS {{ overview?.panel.tls_mode || '-' }}</strong>
                    </div>
                    <div class="kv-row">
                      <span>Core 特权守护进程</span>
                      <span class="zp-tabular">
                        <code>PID {{ overview?.panel.core_pid || '-' }}</code> · Go Heap {{ overview?.panel.core_heap_kb || 0 }} KB
                      </span>
                    </div>
                    <div class="kv-row">
                      <span>Gateway 暴露面进程</span>
                      <span class="zp-tabular">
                        <code>PID {{ overview?.panel.gateway_pid || '-' }}</code> (低权限非 root 隔离)
                      </span>
                    </div>
                    <div class="kv-row">
                      <span>双因素认证 (TOTP 2FA)</span>
                      <n-tag v-if="props.user.totp_enabled" size="small" type="success" :bordered="false">已开启保护</n-tag>
                      <n-tag v-else size="small" type="warning" :bordered="false">建议在设置中开启</n-tag>
                    </div>
                    <div class="kv-row">
                      <span>SSH 离线救援命令</span>
                      <span>终端输入 <code>sudo zp</code> 唤起数字救援菜单</span>
                    </div>
                  </div>
                </n-card>
              </n-gi>
            </n-grid>
          </div>

          <template v-else-if="activeTab === 'store'">
            <PluginStoreView
              :key="selectedNode"
              @open-module="openModuleFromStore"
              @plugins-changed="refreshPluginSummary"
            />
          </template>

          <template v-else-if="activeTab === 'website-monitors'">
            <WebsiteMonitorsView />
          </template>

          <template v-else-if="activeTab === 'websites'">
            <WebsitesView :key="selectedNode" />
          </template>

          <template v-else-if="activeTab === 'php'">
            <PHPView :key="selectedNode" />
          </template>

          <template v-else-if="activeTab === 'databases'">
            <AppsDatabasesView :key="selectedNode" @open-store="openModuleFromStore('store')" />
          </template>

          <template v-else-if="activeTab === 'docker'">
            <DockerView :key="selectedNode" />
          </template>

          <template v-else-if="activeTab === 'ftp'">
            <FTPView :key="selectedNode" @open-store="openModuleFromStore('store')" />
          </template>

          <template v-else-if="activeTab === 'files'">
            <FilesView :key="selectedNode" />
          </template>

          <template v-else-if="activeTab === 'terminal'">
            <TerminalView :key="selectedNode" />
          </template>

          <template v-else-if="activeTab === 'processes'">
            <ProcessesView :key="selectedNode" />
          </template>

          <template v-else-if="activeTab === 'services'">
            <ServicesView :key="selectedNode" />
          </template>

          <template v-else-if="activeTab === 'cron'">
            <CronView :key="selectedNode" />
          </template>

          <template v-else-if="activeTab === 'ecs'">
            <ECSBenchView
              :key="selectedNode"
              @open-store="openModuleFromStore('store')"
              @open-module="openModuleFromStore"
              @plugins-changed="refreshPluginSummary"
            />
          </template>

          <template v-else-if="activeTab === 'netopt'">
            <NetOptView
              :key="selectedNode"
              @plugins-changed="refreshPluginSummary"
            />
          </template>

          <template v-else-if="activeTab === 'firewall'">
            <FirewallView :key="selectedNode" />
          </template>

          <template v-else-if="activeTab === 'fail2ban'">
            <Fail2banView :key="selectedNode" @open-store="openModuleFromStore('store')" />
          </template>

          <template v-else-if="activeTab === 'nodes'">
            <NodesView
              :current-node-id="selectedNode"
              @select-node="onSelectNodeFromView"
              @nodes-updated="onNodesUpdated"
              @alias-updated="
                (nid, newName) => {
                  if (nid === 'local' && overview) overview = { ...overview, display_name: newName }
                }
              "
            />
          </template>

          <template v-else-if="activeTab === 'notifications'">
            <NotificationsView @unread-changed="(c) => (unreadNotifyCount = c)" />
          </template>

          <template v-else-if="activeTab === 'profile'">
            <ProfileView
              :user="props.user"
              @username-changed="(name) => emit('username-changed', name)"
              @logged-out="emit('logged-out')"
              @open-security-tab="goSecuritySubTab"
            />
          </template>

          <template v-else-if="activeTab === 'settings'">
            <SettingsView
              :target-sub-tab="settingsSubTab"
              :sub-tab-seq="settingsSubTabSeq"
              @pending-updated="onPendingUpdated"
              @totp-changed="(enabled) => emit('totp-changed', enabled)"
              @panel-name-changed="(name) => emit('panel-name-changed', name)"
            />
          </template>

          <div v-else-if="activeTab === 'audit'" class="zp-page">
            <PageHeader
              icon="audit"
              tone="emerald"
              title="安全审计日志"
              subtitle="全量记录所有管理端写操作、认证事件与网页终端会话轨迹，支持多维检索回溯"
            />
            <n-card size="small">
              <div class="zp-toolbar" style="margin-bottom: 14px">
                <n-space align="center">
                  <n-input
                    v-model:value="auditActionFilter"
                    size="small"
                    clearable
                    placeholder="按动作前缀过滤 (如 site. / files.)"
                    style="width: 230px"
                    @keyup.enter="auditPage = 1; fetchAudit()"
                  />
                  <n-select
                    v-model:value="auditResultFilter"
                    size="small"
                    :options="resultFilterOptions"
                    style="width: 155px"
                    @update:value="auditPage = 1; fetchAudit()"
                  />
                  <n-button size="small" type="primary" secondary @click="auditPage = 1; fetchAudit()" :loading="loadingAudit">
                    查询日志
                  </n-button>
                </n-space>
                <span style="font-size: 12px; color: var(--zp-text-muted)" class="zp-tabular">
                  共 {{ auditTotal }} 条记录
                </span>
              </div>

              <n-data-table
                :columns="auditColumns"
                :data="auditLogs"
                :loading="loadingAudit"
                :bordered="false"
                size="small"
              />

              <div style="display: flex; justify-content: flex-end; margin-top: 14px">
                <n-pagination
                  v-model:page="auditPage"
                  :item-count="auditTotal"
                  :page-size="auditSize"
                  @update:page="fetchAudit"
                />
              </div>
            </n-card>
          </div>
        </div>
      </n-layout-content>
    </n-layout>

    <n-modal v-model:show="showAliasModal" preset="card" title="设置节点面板显示别名" style="max-width: 440px" :mask-closable="false">
      <n-form @submit.prevent="submitNodeAlias(false)">
        <n-form-item label="面板显示别名（留空则显示系统原 Hostname）">
          <n-input
            v-model:value="aliasInput"
            maxlength="64"
            show-count
            clearable
            placeholder="如：香港轻量网关-01 / 北京生产主库"
          />
        </n-form-item>
        <div style="font-size: 12px; color: var(--zp-text-muted); margin-bottom: 14px">
          底层系统 Hostname：<code>{{ activeNodeRawHostname || '-' }}</code>（仅修改面板显示与告警备注名称，绝不改动操作系统底层配置）。
        </div>
        <n-space justify="space-between">
          <n-button size="small" quaternary :loading="savingAlias" @click="submitNodeAlias(true)">
            恢复默认 Hostname
          </n-button>
          <n-space>
            <n-button @click="showAliasModal = false">取消</n-button>
            <n-button type="primary" :loading="savingAlias" attr-type="submit">保存别名</n-button>
          </n-space>
        </n-space>
      </n-form>
    </n-modal>

    <n-drawer v-model:show="showNotifyDrawer" :width="410" placement="right" :mask-closable="false">
      <n-drawer-content title="最近告警与通知" closable :mask-closable="false">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px">
          <n-button size="tiny" type="primary" secondary @click="goNotifyCenter">
            渠道配置与告警规则
          </n-button>
          <n-button size="tiny" secondary :disabled="unreadNotifyCount === 0" @click="markAllDrawerRead">
            全部已读
          </n-button>
        </div>

        <div v-if="loadingDrawerMessages" style="padding: 24px 0; text-align: center; opacity: 0.7">
          正在加载消息...
        </div>
        <div
          v-else-if="drawerMessages.length === 0"
          style="padding: 36px 12px; text-align: center; color: var(--zp-text-muted); font-size: 13px"
        >
          当前暂无告警消息记录。<br />可点击上方「渠道配置与告警规则」添加微信 WxPusher、Telegram、飞书、钉钉等推送渠道。
        </div>
        <n-space v-else vertical :size="10">
          <n-card
            v-for="item in drawerMessages"
            :key="item.id"
            size="small"
            embedded
            :style="item.is_read ? 'opacity: 0.78' : 'border-color: var(--zp-accent)'"
          >
            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 4px">
              <n-tag
                size="tiny"
                :bordered="false"
                :type="
                  item.severity === 'critical'
                    ? 'error'
                    : item.severity === 'warning'
                      ? 'warning'
                      : item.severity === 'recovery'
                        ? 'success'
                        : 'info'
                "
              >
                {{ item.category }}
              </n-tag>
              <span class="zp-tabular" style="font-size: 11px; color: var(--zp-text-muted)">
                {{ new Date(item.created_at).toLocaleString() }}
              </span>
            </div>
            <div style="font-weight: 600; font-size: 13px; margin-bottom: 4px">{{ item.title }}</div>
            <div style="font-size: 12px; color: var(--zp-text-secondary); white-space: pre-wrap">{{ item.body }}</div>
          </n-card>
        </n-space>
      </n-drawer-content>
    </n-drawer>
  </n-layout>
</template>

<style scoped>
.shell-layout {
  height: 100vh;
  overflow: hidden;
  background: var(--zp-bg-canvas);
}

.shell-sider {
  height: 100vh;
  background: var(--zp-bg-sider) !important;
}

.sider-inner {
  height: 100%;
  min-height: 0;
  display: flex;
  flex-direction: column;
  padding: 12px 10px 10px;
  transition: padding 0.2s ease;
}

.sider-inner.is-collapsed {
  padding: 12px 0 10px;
}

.sider-brand {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 2px 8px 12px;
  margin-bottom: 2px;
  border-bottom: 1px solid var(--zp-border);
  flex-shrink: 0;
}

.sider-brand.is-collapsed {
  justify-content: center;
  margin: 0 12px 2px;
  padding: 2px 0 12px;
}

.sider-logo {
  width: 34px;
  height: 34px;
  border-radius: 10px;
  background: linear-gradient(135deg, #4f46e5 0%, #6366f1 55%, #0ea5e9 100%);
  color: #fff;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  box-shadow: 0 4px 12px rgba(79, 70, 229, 0.28);
  flex-shrink: 0;
}

.sider-brand-meta {
  display: flex;
  flex-direction: column;
  line-height: 1.15;
  min-width: 0;
}

.sider-name {
  font-weight: 800;
  font-size: 15.5px;
  letter-spacing: -0.02em;
  color: var(--zp-text-primary);
  max-width: 118px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.sider-ver {
  font-size: 11px;
  color: var(--zp-text-muted);
  margin-top: 2px;
}

.sider-menu-scroll {
  flex: 1;
  min-height: 0;
  overflow-y: auto;
  overflow-x: hidden;
  padding: 4px 0;
  scrollbar-width: none;
  -ms-overflow-style: none;
}

.sider-menu-scroll::-webkit-scrollbar {
  width: 0;
  height: 0;
  display: none;
}

.sider-menu-scroll :deep(.n-menu-item-group-title) {
  height: 24px !important;
  line-height: 24px !important;
  padding-top: 4px !important;
  padding-left: 14px !important;
  font-size: 11px !important;
  font-weight: 600;
  letter-spacing: 0.03em;
  color: var(--zp-text-muted) !important;
}

.sider-menu-scroll :deep(.n-menu-item) {
  margin-top: 2px !important;
}

/* Collapsed sidebar: symmetric 38x38 centered icon tiles inside 68px rail */
.sider-menu-scroll :deep(.n-menu.n-menu--collapsed .n-menu-item) {
  height: 38px !important;
  margin-top: 3px !important;
}

.sider-menu-scroll :deep(.n-menu.n-menu--collapsed .n-menu-item-content) {
  padding-left: 0 !important;
  padding-right: 0 !important;
  display: flex !important;
  align-items: center !important;
  justify-content: center !important;
}

.sider-menu-scroll :deep(.n-menu.n-menu--collapsed .n-menu-item-content-header),
.sider-menu-scroll :deep(.n-menu.n-menu--collapsed .n-menu-item-content__arrow) {
  display: none !important;
}

.sider-menu-scroll :deep(.n-menu.n-menu--collapsed .n-menu-item-content__icon) {
  margin-right: 0 !important;
}

.sider-menu-scroll :deep(.n-menu.n-menu--collapsed .n-menu-item-content::before) {
  left: 14px !important;
  right: 14px !important;
  border-radius: 11px !important;
}

.sider-menu-scroll :deep(.n-menu.n-menu--collapsed .n-menu-item-content--selected::before) {
  box-shadow: 0 0 0 1px rgba(99, 102, 241, 0.28) inset;
}

.shell-sider :deep(.n-layout-toggle-button) {
  width: 24px;
  height: 24px;
  background-color: var(--zp-bg-elevated) !important;
  border: 1px solid var(--zp-border-strong) !important;
  color: var(--zp-text-secondary) !important;
  box-shadow: var(--zp-shadow-sm) !important;
}

.shell-sider :deep(.n-layout-toggle-button:hover) {
  color: var(--zp-accent) !important;
  border-color: var(--zp-accent) !important;
}

.sider-footer {
  flex-shrink: 0;
  margin-top: auto;
  padding: 10px 10px 2px;
  border-top: 1px solid var(--zp-border);
  display: flex;
  align-items: center;
  gap: 7px;
  font-size: 11.5px;
  color: var(--zp-text-muted);
  user-select: none;
}

.sider-footer.is-collapsed {
  justify-content: center;
  margin: auto 12px 0;
  padding: 10px 0 2px;
}

.sider-footer-text {
  color: var(--zp-text-secondary);
  font-size: 11.5px;
  white-space: nowrap;
}

.sider-footer-arch {
  margin-left: auto;
  font-size: 10.5px;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  color: var(--zp-text-muted);
  opacity: 0.78;
}

.shell-main {
  height: 100vh;
  background: var(--zp-bg-canvas) !important;
}

.top-bar {
  flex-shrink: 0;
  z-index: 20;
  min-height: 58px;
  padding: 8px 24px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 12px;
  background: var(--zp-bg-header) !important;
  backdrop-filter: blur(12px);
  -webkit-backdrop-filter: blur(12px);
}

.host-bar-left {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 10px;
}

.host-identity {
  display: inline-flex;
  align-items: center;
  gap: 8px;
}

.host-identity.is-clickable {
  border: 1px solid transparent;
  background: transparent;
  color: inherit;
  padding: 4px 8px;
  margin-left: -6px;
  border-radius: 8px;
  cursor: pointer;
  transition: background 0.15s ease, border-color 0.15s ease;
}

.host-identity.is-clickable:hover {
  background: var(--zp-bg-elevated);
  border-color: var(--zp-border-strong);
}

.host-edit-hint {
  opacity: 0.38;
  display: inline-flex;
  align-items: center;
  transition: opacity 0.15s ease, color 0.15s ease;
}

.host-identity.is-clickable:hover .host-edit-hint {
  opacity: 0.95;
  color: var(--zp-accent);
}

.host-name {
  font-size: 15px;
  font-weight: 700;
  letter-spacing: -0.01em;
}

.live-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  background: #10b981;
  display: inline-block;
  flex-shrink: 0;
}

.live-dot.is-ws {
  box-shadow: 0 0 0 4px rgba(16, 185, 129, 0.18);
}

.live-dot.is-offline {
  background: var(--zp-text-muted);
  box-shadow: none;
  opacity: 0.55;
}

.live-dot.is-menu-dot {
  width: 7.5px;
  height: 7.5px;
}

.live-dot.is-subtle {
  width: 6.5px;
  height: 6.5px;
  opacity: 0.9;
}

.node-switcher-group {
  display: inline-flex;
  align-items: center;
  height: 32px;
  border-radius: 9px;
  border: 1px solid var(--zp-border-strong);
  background: var(--zp-bg-elevated);
  transition: border-color 0.15s ease, box-shadow 0.15s ease;
}

.node-switcher-group:hover,
.node-switcher-group:focus-within {
  border-color: var(--zp-accent);
}

.node-switcher-trigger {
  height: 100%;
  padding: 0 10px 0 11px;
  border: none;
  border-radius: 8px 0 0 8px;
  background: transparent;
  color: var(--zp-text-primary);
  font-family: inherit;
  display: inline-flex;
  align-items: center;
  gap: 8px;
  cursor: pointer;
  transition: background 0.14s ease;
}

.node-switcher-trigger:hover,
.node-switcher-trigger.is-open {
  background: var(--zp-bg-surface);
}

.node-switcher-trigger .host-name {
  font-size: 14px;
  max-width: 170px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.node-switcher-chevron {
  display: inline-flex;
  align-items: center;
  color: var(--zp-text-muted);
  transition: transform 0.18s ease, color 0.15s ease;
}

.node-switcher-chevron.is-open {
  transform: rotate(180deg);
  color: var(--zp-accent);
}

.node-alias-btn {
  height: 100%;
  width: 30px;
  padding: 0;
  border: none;
  border-left: 1px solid var(--zp-border);
  border-radius: 0 8px 8px 0;
  background: transparent;
  color: var(--zp-text-muted);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  cursor: pointer;
  transition: color 0.15s ease, background 0.15s ease;
}

.node-alias-btn:hover {
  color: var(--zp-accent);
  background: var(--zp-bg-surface);
}

.node-dropdown-panel {
  min-width: 248px;
  max-width: 310px;
  margin-top: 6px;
  padding: 6px;
  border-radius: 12px;
  background: var(--zp-bg-surface);
  border: 1px solid var(--zp-border-strong);
  box-shadow: var(--zp-shadow-md);
}

.node-dropdown-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 6px 9px 7px;
  font-size: 11.5px;
  font-weight: 600;
  color: var(--zp-text-muted);
  border-bottom: 1px solid var(--zp-border);
  margin-bottom: 4px;
}

.node-dropdown-manage {
  border: none;
  background: transparent;
  padding: 2px 6px;
  border-radius: 5px;
  font-family: inherit;
  font-size: 11.5px;
  font-weight: 600;
  color: var(--zp-accent);
  cursor: pointer;
  transition: background 0.14s ease;
}

.node-dropdown-manage:hover {
  background: var(--zp-accent-soft);
}

.node-dropdown-list {
  max-height: 290px;
  overflow-y: auto;
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.node-dropdown-item {
  width: 100%;
  padding: 7px 9px;
  border-radius: 8px;
  border: none;
  background: transparent;
  color: var(--zp-text-primary);
  font-family: inherit;
  display: flex;
  align-items: center;
  gap: 9px;
  text-align: left;
  cursor: pointer;
  transition: background 0.14s ease;
}

.node-dropdown-item:hover:not(.is-disabled) {
  background: var(--zp-bg-elevated);
}

.node-dropdown-item.is-current {
  background: var(--zp-accent-soft);
}

.node-dropdown-item.is-disabled {
  opacity: 0.52;
  cursor: not-allowed;
}

.node-dropdown-item-main {
  flex: 1;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 1px;
}

.node-dropdown-item-top {
  display: flex;
  align-items: center;
  gap: 6px;
}

.node-dropdown-item-name {
  font-size: 13px;
  font-weight: 600;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.node-dropdown-item.is-current .node-dropdown-item-name {
  color: var(--zp-accent);
}

.node-dropdown-item-sub {
  font-size: 11px;
  color: var(--zp-text-muted);
}

.node-dropdown-badge {
  font-size: 10.5px;
  font-weight: 600;
  padding: 1px 5px;
  border-radius: 5px;
  flex-shrink: 0;
}

.node-dropdown-badge.is-master {
  background: var(--zp-sky-soft);
  color: var(--zp-sky);
}

.node-dropdown-badge.is-off {
  background: var(--zp-rose-soft);
  color: var(--zp-rose);
}

.os-chip {
  font-size: 12px;
  color: var(--zp-text-secondary);
  padding: 2px 9px;
  border-radius: 999px;
  background: var(--zp-bg-elevated);
  border: 1px solid var(--zp-border);
}

.host-bar-right {
  display: flex;
  align-items: center;
  gap: 8px;
}

.user-menu-trigger {
  height: 30px;
  padding: 0 9px 0 5px;
  border-radius: 9px;
  border: 1px solid var(--zp-border-strong);
  background: var(--zp-bg-elevated);
  color: var(--zp-text-primary);
  display: inline-flex;
  align-items: center;
  gap: 7px;
  font-family: inherit;
  cursor: pointer;
  transition: border-color 0.15s ease, background 0.15s ease, box-shadow 0.15s ease;
}

.user-menu-trigger:hover,
.user-menu-trigger.is-open,
.user-menu-trigger.is-active {
  border-color: var(--zp-accent);
  background: var(--zp-bg-surface);
}

.user-menu-trigger.is-open {
  box-shadow: 0 0 0 2px var(--zp-accent-soft);
}

.user-trigger-avatar {
  width: 20px;
  height: 20px;
  border-radius: 6px;
  background: linear-gradient(135deg, #4f46e5 0%, #6366f1 55%, #0ea5e9 100%);
  color: #fff;
  font-size: 11.5px;
  font-weight: 700;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
  user-select: none;
}

.user-trigger-name {
  font-size: 13px;
  font-weight: 600;
  max-width: 120px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.user-trigger-chevron {
  display: inline-flex;
  align-items: center;
  color: var(--zp-text-muted);
  transition: transform 0.18s ease, color 0.15s ease;
}

.user-trigger-chevron.is-open {
  transform: rotate(180deg);
  color: var(--zp-accent);
}

.user-dropdown-panel {
  min-width: 214px;
  margin-top: 6px;
  padding: 6px;
  border-radius: 12px;
  background: var(--zp-bg-surface);
  border: 1px solid var(--zp-border-strong);
  box-shadow: var(--zp-shadow-md);
}

.user-dropdown-head {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 8px 10px;
}

.user-dropdown-avatar {
  width: 34px;
  height: 34px;
  border-radius: 9px;
  background: linear-gradient(135deg, #4f46e5 0%, #6366f1 55%, #0ea5e9 100%);
  color: #fff;
  font-size: 14.5px;
  font-weight: 800;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
  user-select: none;
}

.user-dropdown-meta {
  display: flex;
  flex-direction: column;
  min-width: 0;
  gap: 2px;
}

.user-dropdown-name {
  font-size: 13.5px;
  font-weight: 700;
  color: var(--zp-text-primary);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.user-dropdown-role {
  font-size: 11.5px;
  color: var(--zp-text-muted);
}

.user-dropdown-divider {
  height: 1px;
  margin: 5px 4px;
  background: var(--zp-border);
}

.user-dropdown-item {
  width: 100%;
  padding: 8px 10px;
  border-radius: 8px;
  border: none;
  background: transparent;
  color: var(--zp-text-primary);
  font-family: inherit;
  font-size: 13px;
  font-weight: 500;
  display: flex;
  align-items: center;
  gap: 9px;
  cursor: pointer;
  text-align: left;
  transition: background 0.14s ease, color 0.14s ease;
}

.user-dropdown-item:hover {
  background: var(--zp-bg-elevated);
  color: var(--zp-accent);
}

.user-dropdown-item.is-current {
  background: var(--zp-accent-soft);
  color: var(--zp-accent);
  font-weight: 600;
}

.user-dropdown-item.is-danger {
  color: var(--zp-rose);
}

.user-dropdown-item.is-danger:hover {
  background: var(--zp-rose-soft);
  color: var(--zp-rose);
}

.shell-content {
  flex: 1;
  min-height: 0;
  overflow-y: auto;
  background: transparent !important;
}

.content-container {
  max-width: 1480px;
  margin: 0 auto;
  padding: 22px 24px 36px;
}

/* KPI Cards */
.kpi-card {
  height: 100%;
}

.kpi-top {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  margin-bottom: 14px;
}

.kpi-label {
  font-size: 12.5px;
  color: var(--zp-text-secondary);
  font-weight: 500;
}

.kpi-value {
  margin-top: 4px;
  font-size: 27px;
  font-weight: 800;
  letter-spacing: -0.025em;
  color: var(--zp-text-primary);
  line-height: 1.15;
}

.kpi-value small {
  font-size: 14px;
  font-weight: 600;
  margin-left: 2px;
  color: var(--zp-text-secondary);
}

.load-sub {
  font-size: 13px;
  font-weight: 500;
  color: var(--zp-text-muted);
}

.kpi-foot {
  margin-top: 11px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  font-size: 12px;
  color: var(--zp-text-secondary);
}

.kpi-foot strong {
  color: var(--zp-text-primary);
  font-weight: 600;
}

.kpi-foot.is-sub {
  margin-top: 5px;
  padding-top: 5px;
  border-top: 1px dashed var(--zp-border);
}

.kpi-muted {
  color: var(--zp-text-muted);
  font-weight: 500;
}

.net-rates {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 8px;
  margin-top: 4px;
}

.net-pill {
  padding: 7px 10px;
  border-radius: 9px;
  background: var(--zp-bg-elevated);
  border: 1px solid var(--zp-border);
  display: flex;
  flex-direction: column;
  gap: 2px;
  font-size: 12px;
}

.net-dir {
  font-size: 11px;
  font-weight: 600;
}

.net-dir.is-rx {
  color: var(--zp-emerald);
}

.net-dir.is-tx {
  color: var(--zp-sky);
}

/* Trend Chart */
.legend-dot {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 12px;
  color: var(--zp-text-secondary);
}

.legend-dot i {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  display: inline-block;
}

.chart-wrap {
  display: flex;
  gap: 10px;
  align-items: stretch;
}

.chart-y-axis {
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  font-size: 11px;
  color: var(--zp-text-muted);
  padding: 6px 0 26px;
  user-select: none;
}

.chart-main-col {
  flex: 1;
  min-width: 0;
  display: flex;
  flex-direction: column;
}

.chart-box {
  position: relative;
  width: 100%;
  height: 155px;
  cursor: crosshair;
  user-select: none;
}

.trend-svg {
  width: 100%;
  height: 100%;
  display: block;
}

.chart-crosshair {
  position: absolute;
  top: 8.33%;
  bottom: 6.67%;
  width: 0;
  border-left: 1px dashed var(--zp-accent);
  opacity: 0.72;
  pointer-events: none;
  transform: translateX(-0.5px);
}

.chart-dot {
  position: absolute;
  width: 9px;
  height: 9px;
  border-radius: 50%;
  border: 2px solid var(--zp-bg-card, #0f172a);
  transform: translate(-50%, -50%);
  pointer-events: none;
  z-index: 2;
}

.chart-dot.is-cpu {
  background: #6366f1;
  box-shadow: 0 0 0 3px rgba(99, 102, 241, 0.24);
}

.chart-dot.is-mem {
  background: #0ea5e9;
  box-shadow: 0 0 0 3px rgba(14, 165, 233, 0.22);
}

.chart-tooltip {
  position: absolute;
  top: 4px;
  z-index: 10;
  min-width: 215px;
  padding: 9px 11px;
  border-radius: 10px;
  background: var(--zp-bg-header);
  backdrop-filter: blur(12px);
  -webkit-backdrop-filter: blur(12px);
  border: 1px solid var(--zp-border-strong);
  box-shadow: var(--zp-shadow-md, 0 8px 24px rgba(0, 0, 0, 0.28));
  pointer-events: none;
  font-size: 12px;
  line-height: 1.45;
}

.chart-tt-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding-bottom: 6px;
  margin-bottom: 6px;
  border-bottom: 1px solid var(--zp-border);
  font-weight: 600;
  color: var(--zp-text-primary);
}

.chart-tt-load {
  font-size: 11px;
  font-weight: 500;
  padding: 1px 6px;
  border-radius: 5px;
  background: var(--zp-bg-elevated);
  border: 1px solid var(--zp-border);
  color: var(--zp-text-secondary);
}

.chart-tt-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 3px;
}

.chart-tt-label {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  color: var(--zp-text-secondary);
}

.chart-tt-label i {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  display: inline-block;
}

.chart-tt-row strong {
  color: var(--zp-text-primary);
  font-weight: 600;
}

.chart-tt-row strong small {
  font-weight: 400;
  font-size: 11px;
  color: var(--zp-text-muted);
  margin-left: 3px;
}

.chart-tt-net {
  margin-top: 5px;
  padding-top: 5px;
  border-top: 1px dashed var(--zp-border);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  font-size: 11.5px;
}

.chart-tt-net .is-rx {
  color: var(--zp-emerald);
}

.chart-tt-net .is-tx {
  color: var(--zp-sky);
}

.chart-x-axis {
  position: relative;
  height: 18px;
  margin-top: 4px;
  font-size: 11px;
  color: var(--zp-text-muted);
  user-select: none;
}

.chart-x-tick {
  position: absolute;
  top: 0;
  transform: translateX(-50%);
  white-space: nowrap;
}

.chart-x-tick.is-start {
  transform: none;
}

.chart-x-tick.is-end {
  transform: translateX(-100%);
}

.empty-chart {
  padding: 32px 0;
  text-align: center;
  color: var(--zp-text-muted);
  font-size: 13px;
}

/* Clean KV List */
.kv-list {
  display: flex;
  flex-direction: column;
}

.kv-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 9px 2px;
  font-size: 13px;
  border-bottom: 1px solid var(--zp-border);
}

.kv-row:last-child {
  border-bottom: none;
  padding-bottom: 2px;
}

.kv-row > span:first-child {
  color: var(--zp-text-secondary);
}

/* Cluster & Child Nodes Overview Card */
.cluster-ov-head {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 10px;
}

.cluster-ov-title {
  display: inline-flex;
  align-items: center;
  gap: 8px;
}

.cluster-ov-pills {
  display: inline-flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
  font-weight: 500;
}

.cluster-pill {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  font-size: 11.5px;
  line-height: 1.4;
  padding: 2px 8px;
  border-radius: 999px;
  border: 1px solid transparent;
}

.cluster-pill.is-neutral {
  background: var(--zp-bg-elevated);
  border-color: var(--zp-border);
  color: var(--zp-text-secondary);
}

.cluster-pill.is-emerald {
  background: var(--zp-emerald-soft);
  color: var(--zp-emerald);
}

.cluster-pill.is-amber {
  background: var(--zp-amber-soft);
  color: var(--zp-amber);
}

.cluster-pill.is-rose {
  background: var(--zp-rose-soft);
  color: var(--zp-rose);
}

.cluster-pill.is-interactive {
  font-family: inherit;
  font-weight: 600;
  cursor: pointer;
  transition: transform 0.14s ease, border-color 0.14s ease;
}

.cluster-pill.is-interactive:hover,
.cluster-pill.is-interactive.is-selected {
  border-color: currentColor;
}

.cluster-ov-actions {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}

.cluster-net-summary {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  font-size: 12px;
  color: var(--zp-text-secondary);
  margin-right: 4px;
}

.cluster-net-summary em,
.cn-net em {
  font-style: normal;
  font-weight: 600;
}

.cluster-net-summary em.is-rx,
.cn-net em.is-rx {
  color: var(--zp-emerald);
}

.cluster-net-summary em.is-tx,
.cn-net em.is-tx {
  color: var(--zp-sky);
}

.cluster-node-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(292px, 1fr));
  gap: 12px;
}

.cluster-node-card {
  display: flex;
  flex-direction: column;
  gap: 9px;
  padding: 12px 14px;
  border-radius: 12px;
  background: var(--zp-bg-elevated);
  border: 1px solid var(--zp-border);
  transition: border-color 0.16s ease, background 0.16s ease, box-shadow 0.16s ease, transform 0.16s ease;
}

.cluster-node-card.is-clickable {
  cursor: pointer;
}

.cluster-node-card.is-clickable:hover,
.cluster-node-card.is-clickable:focus-visible {
  border-color: var(--zp-accent);
  background: var(--zp-bg-surface);
  box-shadow: var(--zp-shadow-sm);
  outline: none;
}

.cluster-node-card.is-current {
  border-color: var(--zp-accent);
  background: var(--zp-bg-surface);
  box-shadow: 0 0 0 1px var(--zp-accent-soft), var(--zp-shadow-sm);
}

.cluster-node-card.is-hot:not(.is-current) {
  border-color: rgba(245, 158, 11, 0.42);
}

.cluster-node-card.is-offline {
  border-color: rgba(239, 68, 68, 0.28);
  opacity: 0.88;
}

.cn-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  min-width: 0;
}

.cn-identity {
  display: flex;
  align-items: center;
  gap: 7px;
  min-width: 0;
  flex: 1;
}

.cn-name {
  font-size: 13.5px;
  font-weight: 700;
  color: var(--zp-text-primary);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.cn-role-badge {
  font-size: 10.5px;
  font-weight: 600;
  padding: 1px 6px;
  border-radius: 5px;
  flex-shrink: 0;
}

.cn-role-badge.is-master {
  background: var(--zp-sky-soft);
  color: var(--zp-sky);
}

.cn-role-badge.is-agent {
  background: var(--zp-code-bg);
  color: var(--zp-text-secondary);
}

.cn-state {
  flex-shrink: 0;
  display: inline-flex;
  align-items: center;
}

.cn-status-tag {
  font-size: 11px;
  font-weight: 600;
  padding: 1.5px 7px;
  border-radius: 6px;
}

.cn-status-tag.is-current {
  background: var(--zp-accent-soft);
  color: var(--zp-accent);
}

.cn-status-tag.is-off {
  background: var(--zp-rose-soft);
  color: var(--zp-rose);
}

.cn-status-tag.is-hot {
  background: var(--zp-amber-soft);
  color: var(--zp-amber);
}

.cn-switch-hint {
  font-size: 11.5px;
  font-weight: 500;
  color: var(--zp-text-muted);
  opacity: 0.72;
  transition: color 0.15s ease, opacity 0.15s ease;
}

.cluster-node-card.is-clickable:hover .cn-switch-hint {
  color: var(--zp-accent);
  opacity: 1;
}

.cn-meta {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 11.5px;
  color: var(--zp-text-muted);
  min-width: 0;
}

.cn-addr {
  font-family: 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 11px;
  color: var(--zp-text-secondary);
  flex-shrink: 0;
}

.cn-os {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  flex: 1;
  min-width: 0;
}

.cn-uptime {
  flex-shrink: 0;
  margin-left: auto;
}

.cn-metrics-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 9px;
  padding: 8px 9px;
  border-radius: 9px;
  background: var(--zp-bg-surface);
  border: 1px solid var(--zp-border);
}

.cluster-node-card.is-current .cn-metrics-grid,
.cluster-node-card.is-clickable:hover .cn-metrics-grid {
  background: var(--zp-bg-elevated);
}

.cn-metric-col {
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-width: 0;
}

.cn-metric-head {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: 4px;
  font-size: 11.5px;
  color: var(--zp-text-secondary);
}

.cn-metric-head strong {
  font-size: 12.5px;
  font-weight: 700;
}

.cn-mini-track {
  width: 100%;
  height: 4px;
  border-radius: 999px;
  background: var(--zp-border-strong);
  overflow: hidden;
}

.cn-mini-track > i {
  display: block;
  height: 100%;
  border-radius: 999px;
  transition: width 0.28s ease;
}

.cn-metric-sub {
  font-size: 10.5px;
  color: var(--zp-text-muted);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.cn-foot {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  font-size: 11.5px;
  color: var(--zp-text-muted);
}

.cn-load strong {
  color: var(--zp-text-secondary);
  font-weight: 600;
}

.cn-net {
  display: inline-flex;
  align-items: center;
  gap: 8px;
}

.cn-offline-box,
.cn-waiting-box {
  padding: 10px 11px;
  border-radius: 9px;
  font-size: 12px;
  background: var(--zp-bg-surface);
  border: 1px dashed var(--zp-border-strong);
  color: var(--zp-text-muted);
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.cn-offline-foot {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  font-size: 11px;
}

.cluster-empty-guide {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 14px;
  padding: 14px 16px;
  border-radius: 12px;
  border: 1px dashed var(--zp-border-strong);
  background: var(--zp-bg-elevated);
}

.cluster-empty-text {
  display: flex;
  flex-direction: column;
  gap: 4px;
  font-size: 12px;
  color: var(--zp-text-secondary);
}

.cluster-empty-text strong {
  font-size: 13px;
  color: var(--zp-text-primary);
}
</style>
