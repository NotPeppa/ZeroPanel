<script setup lang="ts">
import { ref, computed, nextTick, onMounted, onUnmounted, h, type VNode } from 'vue'
import {
  NCard,
  NTabs,
  NTabPane,
  NSpace,
  NButton,
  NTag,
  NDataTable,
  NModal,
  NForm,
  NFormItem,
  NInput,
  NInputNumber,
  NSelect,
  NSwitch,
  NAlert,
  NProgress,
  NPopconfirm,
  useMessage,
  type DataTableColumns
} from 'naive-ui'
import { Terminal } from '@xterm/xterm'
import { FitAddon } from '@xterm/addon-fit'
import '@xterm/xterm/css/xterm.css'
import {
  apiRequest,
  buildWSURL,
  type DockerStatusResponse,
  type DockerContainerItem,
  type DockerContainerStats,
  type DockerComposeProjectItem,
  type DockerDiscoveredComposeItem,
  type DockerImageItem,
  type DockerNetworkItem,
  type DockerVolumeItem,
  type TaskRecordItem
} from '../api'
import PageHeader from '../components/PageHeader.vue'
import PathPickerModal from '../components/PathPickerModal.vue'
import ZpIcon from '../components/ZpIcon.vue'

const message = useMessage()

// --- Async Task Watcher ---
const showTaskModal = ref(false)
const watchedTask = ref<TaskRecordItem | null>(null)
const watchedTaskLogs = ref('')
let taskPollTimer: number | undefined

function watchTask(taskId: string, onDone?: () => void) {
  showTaskModal.value = true
  watchedTask.value = {
    id: taskId,
    type: 'docker',
    status: 'pending',
    progress: 15,
    error_msg: '',
    created_at: '',
    updated_at: ''
  }
  watchedTaskLogs.value = '容器任务已提交，正在执行...\n'
  if (taskPollTimer) window.clearInterval(taskPollTimer)

  const poll = async () => {
    try {
      const res = await apiRequest<{ task: TaskRecordItem; logs: string }>(`/tasks/${taskId}`)
      watchedTask.value = res.task
      watchedTaskLogs.value = res.logs || ''
      if (res.task.status === 'success' || res.task.status === 'failed' || res.task.status === 'interrupted') {
        if (taskPollTimer) window.clearInterval(taskPollTimer)
        taskPollTimer = undefined
        if (res.task.status === 'success') {
          message.success('容器任务执行完成')
          onDone?.()
        } else {
          message.error(res.task.error_msg || '容器任务失败')
        }
      }
    } catch {
      // ignore transient error
    }
  }
  poll()
  taskPollTimer = window.setInterval(poll, 1000)
}

// --- Engine Status & Install / Daemon Config ---
const loadingStatus = ref(false)
const status = ref<DockerStatusResponse | null>(null)
const installSource = ref('docker-ce')
const installMirrorsText = ref('')
const installingDocker = ref(false)

const showDaemonModal = ref(false)
const daemonMirrorsText = ref('')
const daemonLiveRestore = ref(true)
const daemonLogMaxSize = ref('50m')
const daemonLogMaxFile = ref('3')
const daemonIPv6 = ref(false)
const daemonRestartAfterSave = ref(true)
const savingDaemon = ref(false)

// --- Active Tab & Data Lists ---
const activeSubTab = ref('containers')
const containers = ref<DockerContainerItem[]>([])
const loadingContainers = ref(false)
const containerSearch = ref('')
const containerStateFilter = ref('')
const containerSortMode = ref<'compose' | 'created' | 'name'>('compose')

const composeProjects = ref<DockerComposeProjectItem[]>([])
const loadingCompose = ref(false)
const discoveredCompose = ref<DockerDiscoveredComposeItem[]>([])
const discoveringCompose = ref(false)
const adoptingComposeKey = ref<string | null>(null)

const images = ref<DockerImageItem[]>([])
const loadingImages = ref(false)
const pullImageRef = ref('')

const networks = ref<DockerNetworkItem[]>([])
const loadingNetworks = ref(false)

const volumes = ref<DockerVolumeItem[]>([])
const loadingVolumes = ref(false)

// --- Create Container Modal ---
const showCreateContainerModal = ref(false)
const cName = ref('')
const cImage = ref('')
const cPortsText = ref('')
const cVolumesText = ref('')
const cEnvText = ref('')
const cCmdText = ref('')
const cNetwork = ref('bridge')
const cRestartPolicy = ref('unless-stopped')
const cMemoryMB = ref<number | null>(0)
const creatingContainer = ref(false)

// --- Container Remove Modal ---
const showRemoveContainerModal = ref(false)
const removeTargetContainer = ref<DockerContainerItem | null>(null)
const removeForce = ref(true)
const removeAnonVolumes = ref(false)

// --- Container Logs Modal ---
const showLogsModal = ref(false)
const logsTarget = ref<DockerContainerItem | null>(null)
const logsTail = ref(200)
const logsTimestamps = ref(false)
const logsContent = ref('')
const loadingLogs = ref(false)

// --- Container Live Stats Modal ---
const showStatsModal = ref(false)
const statsTarget = ref<DockerContainerItem | null>(null)
const currentStats = ref<DockerContainerStats | null>(null)
const loadingStats = ref(false)

// --- Interactive Container Exec Terminal Modal (PTY + WebSocket) ---
const showExecModal = ref(false)
const execTarget = ref<DockerContainerItem | null>(null)
const execShell = ref('/bin/sh')
const execConnected = ref(false)
const execConnecting = ref(false)
const execTermEl = ref<HTMLDivElement | null>(null)
let execTerm: Terminal | null = null
let execFit: FitAddon | null = null
let execWS: WebSocket | null = null
let execResizeObs: ResizeObserver | null = null

// --- Compose Create / Edit Modal ---
const showComposeModal = ref(false)
const composeEditID = ref<number | null>(null)
const composeEditFile = ref('')
const composeEditIsExternal = ref(false)
const composeName = ref('')
const composeYML = ref('')
const composeEnv = ref('')
const composeRemark = ref('')
const composeAutoStart = ref(true)
const savingCompose = ref(false)

// --- Import External Compose Modal ---
const showImportComposeModal = ref(false)
const importComposePath = ref('')
const importComposeName = ref('')
const importComposeRemark = ref('')
const importingCompose = ref(false)
const showComposePathPicker = ref(false)

// --- Network & Volume Modals ---
const showCreateNetworkModal = ref(false)
const netName = ref('')
const netDriver = ref('bridge')
const netSubnet = ref('')
const netGateway = ref('')
const creatingNetwork = ref(false)

const showCreateVolumeModal = ref(false)
const volName = ref('')
const volDriver = ref('local')
const creatingVolume = ref(false)

const COMPOSE_TEMPLATES: Record<string, { name: string; remark: string; yml: string }> = {
  nginx: {
    name: 'web-gateway',
    remark: '轻量静态站或反向代理容器栈',
    yml: `services:
  web:
    image: nginx:alpine
    restart: unless-stopped
    ports:
      - "127.0.0.1:8085:80"
    volumes:
      - ./html:/usr/share/nginx/html:ro
`
  },
  uptime: {
    name: 'uptime-kuma',
    remark: '自托管站点状态监控面板',
    yml: `services:
  uptime-kuma:
    image: louislam/uptime-kuma:1
    restart: unless-stopped
    ports:
      - "127.0.0.1:3001:3001"
    volumes:
      - uptime_data:/app/data

volumes:
  uptime_data:
`
  },
  redis: {
    name: 'redis-cache',
    remark: '带持久化的独立缓存服务栈',
    yml: `services:
  redis:
    image: redis:7-alpine
    restart: unless-stopped
    command: ["redis-server", "--appendonly", "yes"]
    ports:
      - "127.0.0.1:16379:6379"
    volumes:
      - redis_data:/data

volumes:
  redis_data:
`
  }
}

function containerComposeGroupKey(c: DockerContainerItem): string {
  const proj = (c.compose_project || '').trim().toLowerCase()
  const fileOrDir = (c.compose_config_files || c.compose_working_dir || '').trim().toLowerCase()
  if (!proj && !fileOrDir) return ''
  return `${proj}::${fileOrDir}`
}

const filteredContainers = computed(() => {
  const kw = containerSearch.value.trim().toLowerCase()
  const matched = containers.value.filter((c) => {
    if (containerStateFilter.value && c.state !== containerStateFilter.value) {
      return false
    }
    if (!kw) return true
    return (
      c.name.toLowerCase().includes(kw) ||
      c.image.toLowerCase().includes(kw) ||
      c.short_id.toLowerCase().includes(kw) ||
      (c.compose_project || '').toLowerCase().includes(kw) ||
      (c.compose_service || '').toLowerCase().includes(kw) ||
      (c.compose_config_files || '').toLowerCase().includes(kw)
    )
  })

  const list = [...matched]
  if (containerSortMode.value === 'created') {
    list.sort((a, b) => (b.created || 0) - (a.created || 0))
    return list
  }
  if (containerSortMode.value === 'name') {
    list.sort((a, b) => a.name.localeCompare(b.name))
    return list
  }

  // Default 'compose': keep containers from the same Compose file/project strictly adjacent
  list.sort((a, b) => {
    const ga = containerComposeGroupKey(a)
    const gb = containerComposeGroupKey(b)
    const aHas = Boolean(ga)
    const bHas = Boolean(gb)
    if (aHas !== bHas) return aHas ? -1 : 1
    if (aHas && ga !== gb) {
      return ga.localeCompare(gb)
    }
    if (aHas) {
      const sa = (a.compose_service || '').toLowerCase()
      const sb = (b.compose_service || '').toLowerCase()
      if (sa !== sb) return sa.localeCompare(sb)
    } else {
      const aRun = a.state === 'running'
      const bRun = b.state === 'running'
      if (aRun !== bRun) return aRun ? -1 : 1
    }
    return a.name.localeCompare(b.name)
  })
  return list
})

const composeGroupToneMap = computed(() => {
  const map = new Map<string, number>()
  let idx = 0
  for (const c of filteredContainers.value) {
    const key = containerComposeGroupKey(c)
    if (key && !map.has(key)) {
      map.set(key, idx % 2)
      idx++
    }
  }
  return map
})

function containerRowClassName(row: DockerContainerItem): string {
  if (containerSortMode.value !== 'compose') return ''
  const key = containerComposeGroupKey(row)
  if (!key) return ''
  return composeGroupToneMap.value.get(key) === 1 ? 'zp-compose-row-alt' : 'zp-compose-row'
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

async function loadAll() {
  loadingStatus.value = true
  try {
    const st = await apiRequest<DockerStatusResponse>('/nodes/local/docker/status')
    status.value = st
    if (st.install_sources?.length && !st.install_sources.some((s) => s.value === installSource.value)) {
      installSource.value = st.install_sources[0].value
    }
    await loadCompose()
    if (st.running) {
      await Promise.all([loadContainers(), loadImages(), loadNetworks(), loadVolumes()])
    } else {
      containers.value = []
      images.value = []
      networks.value = []
      volumes.value = []
    }
  } catch (err: any) {
    message.error(err?.message || '读取 Docker 状态失败')
  } finally {
    loadingStatus.value = false
  }
}

async function loadContainers() {
  loadingContainers.value = true
  try {
    const res = await apiRequest<{ items: DockerContainerItem[] }>('/nodes/local/docker/containers')
    containers.value = res.items || []
  } catch (err: any) {
    message.error(err?.message || '加载容器列表失败')
  } finally {
    loadingContainers.value = false
  }
}

async function loadCompose() {
  loadingCompose.value = true
  try {
    const res = await apiRequest<{ items: DockerComposeProjectItem[] }>('/nodes/local/docker/compose')
    composeProjects.value = res.items || []
  } catch {
    // ignore
  } finally {
    loadingCompose.value = false
  }
  void discoverCompose(true)
}

async function discoverCompose(silent = false, scanDir = '') {
  discoveringCompose.value = true
  try {
    const q = scanDir.trim() ? `?dir=${encodeURIComponent(scanDir.trim())}` : ''
    const res = await apiRequest<{ items: DockerDiscoveredComposeItem[] }>(`/nodes/local/docker/compose/discover${q}`)
    discoveredCompose.value = res.items || []
    if (!silent) {
      if (discoveredCompose.value.length > 0) {
        message.success(`发现 ${discoveredCompose.value.length} 个未纳管的外部 Compose 项目`)
      } else {
        message.info('未发现新的未纳管外部 Compose 项目，也可点击「导入已有路径」手动指定目录或编排文件')
      }
    }
  } catch (err: any) {
    if (!silent) {
      message.error(err?.message || '扫描外部 Compose 失败')
    }
  } finally {
    discoveringCompose.value = false
  }
}

function openImportCompose(presetPath = '', presetName = '') {
  importComposePath.value = presetPath
  importComposeName.value = presetName
  importComposeRemark.value = ''
  showImportComposeModal.value = true
}

function onSelectComposePath(selected: string) {
  importComposePath.value = selected
  if (!importComposeName.value.trim()) {
    const clean = selected.replace(/\/+$/, '')
    const parts = clean.split('/').filter(Boolean)
    const last = parts[parts.length - 1] || ''
    const isFile = /\.(ya?ml)$/i.test(last)
    const dirName = isFile ? parts[parts.length - 2] || '' : last
    const normalized = dirName
      .toLowerCase()
      .replace(/[^a-z0-9_-]+/g, '-')
      .replace(/^[-_]+|[-_]+$/g, '')
    if (normalized) {
      importComposeName.value = normalized.slice(0, 48)
    }
  }
}

async function submitImportCompose() {
  if (!importComposePath.value.trim()) {
    message.warning('请填写或选择 Compose 目录或编排文件路径')
    return
  }
  importingCompose.value = true
  try {
    const res = await apiRequest<{ item: DockerComposeProjectItem }>('/nodes/local/docker/compose/import', {
      method: 'POST',
      body: JSON.stringify({
        path: importComposePath.value.trim(),
        name: importComposeName.value.trim(),
        remark: importComposeRemark.value.trim()
      })
    })
    showImportComposeModal.value = false
    message.success(`已原位纳管外部 Compose 项目「${res.item.name}」`)
    await loadCompose()
  } catch (err: any) {
    message.error(err?.message || '导入外部 Compose 失败')
  } finally {
    importingCompose.value = false
  }
}

async function adoptDiscoveredCompose(item: DockerDiscoveredComposeItem) {
  const targetPath = item.compose_file || item.dir_path
  if (!targetPath || !item.file_readable) {
    openImportCompose(item.dir_path || '', item.name)
    message.warning('未能直接读取该项目的编排文件，请手动确认路径')
    return
  }
  const key = item.compose_file || item.dir_path || item.name
  adoptingComposeKey.value = key
  try {
    const res = await apiRequest<{ item: DockerComposeProjectItem }>('/nodes/local/docker/compose/import', {
      method: 'POST',
      body: JSON.stringify({
        path: targetPath,
        name: item.name,
        remark: item.source === 'container' ? '从运行中容器自动纳管' : '从本机目录自动纳管'
      })
    })
    message.success(`已原位纳管「${res.item.name}」`)
    await loadCompose()
  } catch (err: any) {
    message.error(err?.message || '一键纳管失败')
  } finally {
    adoptingComposeKey.value = null
  }
}

async function loadImages() {
  loadingImages.value = true
  try {
    const res = await apiRequest<{ items: DockerImageItem[] }>('/nodes/local/docker/images')
    images.value = res.items || []
  } catch {
    // ignore
  } finally {
    loadingImages.value = false
  }
}

async function loadNetworks() {
  loadingNetworks.value = true
  try {
    const res = await apiRequest<{ items: DockerNetworkItem[] }>('/nodes/local/docker/networks')
    networks.value = res.items || []
  } catch {
    // ignore
  } finally {
    loadingNetworks.value = false
  }
}

async function loadVolumes() {
  loadingVolumes.value = true
  try {
    const res = await apiRequest<{ items: DockerVolumeItem[] }>('/nodes/local/docker/volumes')
    volumes.value = res.items || []
  } catch {
    // ignore
  } finally {
    loadingVolumes.value = false
  }
}

async function submitInstallDocker() {
  installingDocker.value = true
  try {
    const mirrors = installMirrorsText.value
      .split('\n')
      .map((s) => s.trim())
      .filter(Boolean)
    const res = await apiRequest<{ task_id: string }>('/nodes/local/docker/install', {
      method: 'POST',
      body: JSON.stringify({
        source: installSource.value,
        registry_mirrors: mirrors
      })
    })
    watchTask(res.task_id, () => loadAll())
  } catch (err: any) {
    message.error(err?.message || '提交安装任务失败')
  } finally {
    installingDocker.value = false
  }
}

async function controlDockerService(action: 'start' | 'stop' | 'restart') {
  try {
    await apiRequest(`/nodes/local/docker/service/${action}`, { method: 'POST' })
    message.success(`Docker 服务已执行 ${action}`)
    loadAll()
  } catch (err: any) {
    message.error(err?.message || '操作 Docker 服务失败')
  }
}

function openDaemonModal() {
  const dc = status.value?.daemon_config
  daemonMirrorsText.value = (dc?.registry_mirrors || []).join('\n')
  daemonLiveRestore.value = dc ? dc.live_restore : true
  daemonLogMaxSize.value = dc?.log_max_size || '50m'
  daemonLogMaxFile.value = dc?.log_max_file || '3'
  daemonIPv6.value = Boolean(dc?.ipv6)
  daemonRestartAfterSave.value = Boolean(status.value?.running)
  showDaemonModal.value = true
}

async function submitDaemonConfig() {
  savingDaemon.value = true
  try {
    const mirrors = daemonMirrorsText.value
      .split('\n')
      .map((s) => s.trim())
      .filter(Boolean)
    await apiRequest('/nodes/local/docker/daemon', {
      method: 'PUT',
      body: JSON.stringify({
        registry_mirrors: mirrors,
        live_restore: daemonLiveRestore.value,
        log_max_size: daemonLogMaxSize.value.trim() || '50m',
        log_max_file: daemonLogMaxFile.value.trim() || '3',
        ipv6: daemonIPv6.value,
        restart_daemon: daemonRestartAfterSave.value
      })
    })
    showDaemonModal.value = false
    message.success('Docker 守护进程配置已保存')
    loadAll()
  } catch (err: any) {
    message.error(err?.message || '保存配置失败')
  } finally {
    savingDaemon.value = false
  }
}

function openCreateContainer() {
  cName.value = ''
  cImage.value = ''
  cPortsText.value = ''
  cVolumesText.value = ''
  cEnvText.value = ''
  cCmdText.value = ''
  cNetwork.value = 'bridge'
  cRestartPolicy.value = 'unless-stopped'
  cMemoryMB.value = 0
  showCreateContainerModal.value = true
}

async function submitCreateContainer() {
  if (!cImage.value.trim()) {
    message.warning('请输入容器镜像名称（例如 nginx:alpine）')
    return
  }
  creatingContainer.value = true
  try {
    const splitLines = (txt: string) =>
      txt
        .split('\n')
        .map((s) => s.trim())
        .filter(Boolean)
    const cmdArr = cCmdText.value.trim() ? cCmdText.value.trim().split(/\s+/) : []
    const res = await apiRequest<{ task_id: string }>('/nodes/local/docker/containers', {
      method: 'POST',
      body: JSON.stringify({
        name: cName.value.trim(),
        image: cImage.value.trim(),
        ports: splitLines(cPortsText.value),
        volumes: splitLines(cVolumesText.value),
        env: splitLines(cEnvText.value),
        cmd: cmdArr,
        network_mode: cNetwork.value,
        restart_policy: cRestartPolicy.value,
        memory_mb: cMemoryMB.value || 0
      })
    })
    showCreateContainerModal.value = false
    watchTask(res.task_id, () => loadAll())
  } catch (err: any) {
    message.error(err?.message || '创建容器失败')
  } finally {
    creatingContainer.value = false
  }
}

async function actContainer(row: DockerContainerItem, action: string) {
  try {
    await apiRequest(`/nodes/local/docker/containers/${encodeURIComponent(row.id)}/action`, {
      method: 'POST',
      body: JSON.stringify({ action })
    })
    message.success(`容器 ${row.name} 已执行 ${action}`)
    loadAll()
  } catch (err: any) {
    message.error(err?.message || '操作容器失败')
  }
}

function openRemoveContainer(row: DockerContainerItem) {
  removeTargetContainer.value = row
  removeForce.value = row.state === 'running'
  removeAnonVolumes.value = false
  showRemoveContainerModal.value = true
}

async function confirmRemoveContainer() {
  if (!removeTargetContainer.value) return
  try {
    const id = encodeURIComponent(removeTargetContainer.value.id)
    await apiRequest(
      `/nodes/local/docker/containers/${id}?force=${removeForce.value}&volumes=${removeAnonVolumes.value}`,
      { method: 'DELETE' }
    )
    showRemoveContainerModal.value = false
    message.success(`已删除容器 ${removeTargetContainer.value.name}`)
    loadAll()
  } catch (err: any) {
    message.error(err?.message || '删除容器失败')
  }
}

async function openContainerLogs(row: DockerContainerItem) {
  logsTarget.value = row
  showLogsModal.value = true
  await fetchContainerLogs()
}

async function fetchContainerLogs() {
  if (!logsTarget.value) return
  loadingLogs.value = true
  try {
    const id = encodeURIComponent(logsTarget.value.id)
    const res = await apiRequest<{ logs: string }>(
      `/nodes/local/docker/containers/${id}/logs?tail=${logsTail.value}&timestamps=${logsTimestamps.value}`
    )
    logsContent.value = res.logs || '(暂无日志输出)'
  } catch (err: any) {
    logsContent.value = `读取日志失败: ${err?.message || '未知错误'}`
  } finally {
    loadingLogs.value = false
  }
}

async function openContainerStats(row: DockerContainerItem) {
  statsTarget.value = row
  currentStats.value = null
  showStatsModal.value = true
  await refreshContainerStats()
}

async function refreshContainerStats() {
  if (!statsTarget.value) return
  loadingStats.value = true
  try {
    const id = encodeURIComponent(statsTarget.value.id)
    currentStats.value = await apiRequest<DockerContainerStats>(`/nodes/local/docker/containers/${id}/stats`)
  } catch (err: any) {
    message.error(err?.message || '采样容器资源失败')
  } finally {
    loadingStats.value = false
  }
}

// --- Interactive Container Exec Terminal ---
function cleanupExecTerminal() {
  if (execWS) {
    execWS.close()
    execWS = null
  }
  execConnected.value = false
  execConnecting.value = false
  execResizeObs?.disconnect()
  execResizeObs = null
  execTerm?.dispose()
  execTerm = null
  execFit = null
}

async function openExecTerminal(row: DockerContainerItem) {
  execTarget.value = row
  showExecModal.value = true
  await nextTick()
  await connectExecWS()
}

async function connectExecWS() {
  if (!execTarget.value || execConnecting.value) return
  cleanupExecTerminal()
  await nextTick()
  if (!execTermEl.value) return

  execConnecting.value = true
  try {
    const idEnc = encodeURIComponent(execTarget.value.id)
    await apiRequest(`/nodes/local/docker/containers/${idEnc}/exec/prepare`, { method: 'POST' })

    execTerm = new Terminal({
      cursorBlink: true,
      fontSize: 13.5,
      fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
      theme: {
        background: '#0b0f19',
        foreground: '#e2e8f0',
        cursor: '#6366f1'
      }
    })
    execFit = new FitAddon()
    execTerm.loadAddon(execFit)
    execTerm.open(execTermEl.value)
    execFit.fit()

    execTerm.onData((data) => {
      if (execWS && execWS.readyState === WebSocket.OPEN) {
        execWS.send(JSON.stringify({ type: 'input', data }))
      }
    })

    execResizeObs = new ResizeObserver(() => {
      if (execFit && execTerm) {
        execFit.fit()
        if (execWS && execWS.readyState === WebSocket.OPEN) {
          execWS.send(JSON.stringify({ type: 'resize', cols: execTerm.cols, rows: execTerm.rows }))
        }
      }
    })
    execResizeObs.observe(execTermEl.value)

    const q = new URLSearchParams({
      id: execTarget.value.id,
      shell: execShell.value,
      cols: String(execTerm.cols || 100),
      rows: String(execTerm.rows || 26)
    })
    const sock = new WebSocket(buildWSURL(`/nodes/local/ws/docker/exec?${q.toString()}`))
    sock.binaryType = 'arraybuffer'
    execWS = sock

    sock.onopen = () => {
      execConnected.value = true
      execConnecting.value = false
      execTerm?.focus()
    }
    sock.onmessage = (ev) => {
      if (!execTerm) return
      if (ev.data instanceof ArrayBuffer) {
        execTerm.write(new Uint8Array(ev.data))
      } else if (typeof ev.data === 'string') {
        execTerm.write(ev.data)
      }
    }
    sock.onclose = () => {
      if (execConnected.value) {
        execTerm?.writeln('\r\n\x1b[90m[容器终端会话已退出]\x1b[0m')
      }
      execConnected.value = false
      execConnecting.value = false
    }
    sock.onerror = () => {
      execConnected.value = false
      execConnecting.value = false
      message.error('容器终端连接异常（请确认容器正在运行且包含所选 Shell）')
    }
  } catch (err: any) {
    execConnecting.value = false
    message.error(err?.message || '打开容器终端失败')
  }
}

// --- Compose Actions ---
function openCreateCompose(tplKey?: string) {
  composeEditID.value = null
  composeEditFile.value = ''
  composeEditIsExternal.value = false
  const tpl = tplKey ? COMPOSE_TEMPLATES[tplKey] : null
  composeName.value = tpl ? tpl.name : ''
  composeRemark.value = tpl ? tpl.remark : ''
  composeYML.value = tpl
    ? tpl.yml
    : `services:\n  app:\n    image: nginx:alpine\n    restart: unless-stopped\n    ports:\n      - "127.0.0.1:8080:80"\n`
  composeEnv.value = ''
  composeAutoStart.value = true
  showComposeModal.value = true
}

function openEditCompose(row: DockerComposeProjectItem) {
  composeEditID.value = row.id
  composeEditFile.value = row.compose_file || `${row.dir_path}/compose.yaml`
  composeEditIsExternal.value = Boolean(row.is_external)
  composeName.value = row.name
  composeRemark.value = row.remark || ''
  composeYML.value = row.compose_yml
  composeEnv.value = row.env_content || ''
  composeAutoStart.value = true
  showComposeModal.value = true
}

async function submitComposeForm() {
  savingCompose.value = true
  try {
    if (composeEditID.value === null) {
      const res = await apiRequest<{ item: DockerComposeProjectItem; task_id?: string }>('/nodes/local/docker/compose', {
        method: 'POST',
        body: JSON.stringify({
          name: composeName.value.trim(),
          compose_yml: composeYML.value,
          env_content: composeEnv.value,
          remark: composeRemark.value.trim(),
          auto_start: composeAutoStart.value
        })
      })
      showComposeModal.value = false
      if (res.task_id) {
        watchTask(res.task_id, () => loadAll())
      } else {
        message.success(`Compose 编排项目 ${res.item.name} 已保存`)
        loadCompose()
      }
    } else {
      const res = await apiRequest<{ item: DockerComposeProjectItem; task_id?: string }>(
        `/nodes/local/docker/compose/${composeEditID.value}`,
        {
          method: 'PUT',
          body: JSON.stringify({
            compose_yml: composeYML.value,
            env_content: composeEnv.value,
            remark: composeRemark.value.trim(),
            auto_start: true,
            redeploy: composeAutoStart.value
          })
        }
      )
      showComposeModal.value = false
      if (res.task_id) {
        watchTask(res.task_id, () => loadAll())
      } else {
        message.success('Compose 编排配置已保存')
        loadCompose()
      }
    }
  } catch (err: any) {
    message.error(err?.message || '保存 Compose 项目失败')
  } finally {
    savingCompose.value = false
  }
}

async function actCompose(row: DockerComposeProjectItem, action: string) {
  try {
    const res = await apiRequest<{ task_id: string }>(`/nodes/local/docker/compose/${row.id}/action`, {
      method: 'POST',
      body: JSON.stringify({ action })
    })
    watchTask(res.task_id, () => loadAll())
  } catch (err: any) {
    message.error(err?.message || '执行 Compose 操作失败')
  }
}

async function deleteCompose(row: DockerComposeProjectItem) {
  try {
    const query = row.is_external ? 'down=false&purge_files=false' : 'down=true&purge_files=true'
    await apiRequest(`/nodes/local/docker/compose/${row.id}?${query}`, { method: 'DELETE' })
    message.success(row.is_external ? `已取消纳管 ${row.name}（原目录文件与容器已保留）` : `已停止并移除编排项目 ${row.name}`)
    loadAll()
  } catch (err: any) {
    message.error(err?.message || '移除编排项目失败')
  }
}

// --- Images / Networks / Volumes Actions ---
async function submitPullImage() {
  const refName = pullImageRef.value.trim()
  if (!refName) {
    message.warning('请输入要拉取的镜像名（例如 redis:7-alpine）')
    return
  }
  try {
    const res = await apiRequest<{ task_id: string }>('/nodes/local/docker/images/pull', {
      method: 'POST',
      body: JSON.stringify({ image: refName })
    })
    pullImageRef.value = ''
    watchTask(res.task_id, () => loadAll())
  } catch (err: any) {
    message.error(err?.message || '提交拉取镜像任务失败')
  }
}

async function removeImage(row: DockerImageItem) {
  try {
    await apiRequest(`/nodes/local/docker/images/${encodeURIComponent(row.id)}?force=true`, { method: 'DELETE' })
    message.success('镜像已移除')
    loadAll()
  } catch (err: any) {
    message.error(err?.message || '删除镜像失败')
  }
}

async function pruneImages() {
  try {
    const res = await apiRequest<{ space_reclaimed: number; deleted_count: number }>(
      '/nodes/local/docker/images/prune',
      { method: 'POST' }
    )
    message.success(`已清理 ${res.deleted_count} 个悬空镜像，释放 ${formatBytes(res.space_reclaimed)}`)
    loadAll()
  } catch (err: any) {
    message.error(err?.message || '清理悬空镜像失败')
  }
}

async function submitCreateNetwork() {
  creatingNetwork.value = true
  try {
    await apiRequest('/nodes/local/docker/networks', {
      method: 'POST',
      body: JSON.stringify({
        name: netName.value.trim(),
        driver: netDriver.value,
        subnet: netSubnet.value.trim(),
        gateway: netGateway.value.trim()
      })
    })
    showCreateNetworkModal.value = false
    netName.value = ''
    netSubnet.value = ''
    netGateway.value = ''
    message.success('自定义网络已创建')
    loadNetworks()
  } catch (err: any) {
    message.error(err?.message || '创建网络失败')
  } finally {
    creatingNetwork.value = false
  }
}

async function removeNetwork(row: DockerNetworkItem) {
  try {
    await apiRequest(`/nodes/local/docker/networks/${encodeURIComponent(row.id)}`, { method: 'DELETE' })
    message.success(`已删除网络 ${row.name}`)
    loadNetworks()
  } catch (err: any) {
    message.error(err?.message || '删除网络失败')
  }
}

async function submitCreateVolume() {
  creatingVolume.value = true
  try {
    await apiRequest('/nodes/local/docker/volumes', {
      method: 'POST',
      body: JSON.stringify({
        name: volName.value.trim(),
        driver: volDriver.value
      })
    })
    showCreateVolumeModal.value = false
    volName.value = ''
    message.success('存储卷已创建')
    loadVolumes()
  } catch (err: any) {
    message.error(err?.message || '创建存储卷失败')
  } finally {
    creatingVolume.value = false
  }
}

async function removeVolume(row: DockerVolumeItem) {
  try {
    await apiRequest(`/nodes/local/docker/volumes/${encodeURIComponent(row.name)}?force=true`, { method: 'DELETE' })
    message.success(`已删除存储卷 ${row.name}`)
    loadVolumes()
  } catch (err: any) {
    message.error(err?.message || '删除存储卷失败')
  }
}

async function pruneVolumes() {
  try {
    const res = await apiRequest<{ space_reclaimed: number; deleted_count: number }>(
      '/nodes/local/docker/volumes/prune',
      { method: 'POST' }
    )
    message.success(`已清理 ${res.deleted_count} 个未挂载卷，释放 ${formatBytes(res.space_reclaimed)}`)
    loadVolumes()
  } catch (err: any) {
    message.error(err?.message || '清理未挂载卷失败')
  }
}

// --- Table Column Definitions ---
function renderInlineFlex(gap: number, children: Array<VNode | null>) {
  return h(
    'div',
    { style: `display: flex; align-items: center; flex-wrap: wrap; gap: ${gap}px` },
    children.filter((child): child is VNode => child !== null)
  )
}

const containerColumns: DataTableColumns<DockerContainerItem> = [
  {
    title: '容器名称 / ID',
    key: 'name',
    width: 235,
    render: (row) =>
      h('div', [
        h('div', { style: 'display: flex; align-items: center; gap: 6px; flex-wrap: wrap' }, [
          h('strong', row.name),
          row.compose_project
            ? h(
                NTag,
                {
                  size: 'tiny',
                  type: 'info',
                  bordered: false,
                  style: 'cursor: pointer',
                  title: `Compose: ${row.compose_config_files || row.compose_working_dir || row.compose_project}（点击按该编排栈过滤）`,
                  onClick: () => {
                    const proj = row.compose_project || ''
                    containerSearch.value = containerSearch.value.trim() === proj ? '' : proj
                  }
                },
                {
                  default: () =>
                    row.compose_service ? `${row.compose_project} · ${row.compose_service}` : row.compose_project
                }
              )
            : null
        ]),
        h('code', { style: 'font-size: 11px; opacity: 0.65' }, row.short_id)
      ])
  },
  {
    title: '镜像',
    key: 'image',
    width: 195,
    ellipsis: { tooltip: true },
    render: (row) => h('code', row.image)
  },
  {
    title: '状态',
    key: 'state',
    width: 175,
    render: (row) => {
      const tagType =
        row.state === 'running' ? 'success' : row.state === 'paused' ? 'warning' : row.state === 'restarting' ? 'info' : 'default'
      return h('div', [
        h(NTag, { size: 'small', type: tagType, bordered: false }, { default: () => row.state }),
        h('div', { style: 'font-size: 11.5px; color: var(--zp-text-muted); margin-top: 2px' }, row.status)
      ])
    }
  },
  {
    title: '端口映射',
    key: 'ports',
    render: (row) => {
      if (!row.ports?.length) return h('span', { style: 'opacity: 0.5' }, '-')
      return renderInlineFlex(
        4,
        row.ports.map((p) => h(NTag, { key: p, size: 'tiny', bordered: false }, { default: () => p }))
      )
    }
  },
  {
    title: '操作',
    key: 'actions',
    width: 315,
    render: (row) =>
      renderInlineFlex(5, [
        row.state === 'running'
          ? h(
              NButton,
              { key: 'exec', size: 'tiny', type: 'primary', secondary: true, onClick: () => openExecTerminal(row) },
              { default: () => '终端' }
            )
          : null,
        h(
          NButton,
          { key: 'logs', size: 'tiny', secondary: true, onClick: () => openContainerLogs(row) },
          { default: () => '日志' }
        ),
        row.state === 'running'
          ? h(
              NButton,
              { key: 'stats', size: 'tiny', tertiary: true, onClick: () => openContainerStats(row) },
              { default: () => '资源' }
            )
          : null,
        row.state === 'running'
          ? h(
              NButton,
              { key: 'stop', size: 'tiny', type: 'warning', secondary: true, onClick: () => actContainer(row, 'stop') },
              { default: () => '停止' }
            )
          : h(
              NButton,
              { key: 'start', size: 'tiny', type: 'success', secondary: true, onClick: () => actContainer(row, 'start') },
              { default: () => '启动' }
            ),
        h(
          NButton,
          { key: 'restart', size: 'tiny', tertiary: true, onClick: () => actContainer(row, 'restart') },
          { default: () => '重启' }
        ),
        h(
          NButton,
          { key: 'remove', size: 'tiny', type: 'error', quaternary: true, onClick: () => openRemoveContainer(row) },
          { default: () => '删除' }
        )
      ])
  }
]

const composeColumns: DataTableColumns<DockerComposeProjectItem> = [
  {
    title: '项目名称 / 编排文件',
    key: 'name',
    width: 280,
    render: (row) =>
      h('div', [
        h('div', { style: 'display: flex; align-items: center; gap: 6px; flex-wrap: wrap' }, [
          h('strong', row.name),
          row.is_external
            ? h(NTag, { size: 'tiny', type: 'warning', bordered: false }, { default: () => '外部纳管' })
            : null,
          row.file_exists === false
            ? h(NTag, { size: 'tiny', type: 'error', bordered: false }, { default: () => '文件缺失' })
            : null
        ]),
        h('div', [
          h(
            'code',
            { style: 'font-size: 11px; opacity: 0.68; word-break: break-all' },
            row.compose_file || row.dir_path
          )
        ])
      ])
  },
  {
    title: '包含服务 (services)',
    key: 'services',
    render: (row) =>
      renderInlineFlex(
        4,
        (row.services || []).map((s) => h(NTag, { key: s, size: 'tiny', type: 'info', bordered: false }, { default: () => s }))
      )
  },
  {
    title: '容器状态',
    key: 'running',
    width: 135,
    render: (row) => {
      if (row.total_count === 0) {
        return h(NTag, { size: 'small', bordered: false }, { default: () => '未启动 (0)' })
      }
      const allUp = row.running_count === row.total_count
      return h(
        NTag,
        { size: 'small', type: allUp ? 'success' : 'warning', bordered: false },
        { default: () => `${row.running_count} / ${row.total_count} 运行中` }
      )
    }
  },
  { title: '备注', key: 'remark', ellipsis: { tooltip: true } },
  {
    title: '操作',
    key: 'actions',
    width: 315,
    render: (row) =>
      renderInlineFlex(5, [
        h(
          NButton,
          { key: 'up', size: 'tiny', type: 'primary', secondary: true, onClick: () => actCompose(row, 'up') },
          { default: () => '启动 Up' }
        ),
        h(
          NButton,
          { key: 'edit', size: 'tiny', secondary: true, onClick: () => openEditCompose(row) },
          { default: () => '编辑编排' }
        ),
        h(
          NButton,
          { key: 'pull', size: 'tiny', tertiary: true, onClick: () => actCompose(row, 'pull') },
          { default: () => '拉取更新' }
        ),
        h(
          NButton,
          { key: 'down', size: 'tiny', type: 'warning', quaternary: true, onClick: () => actCompose(row, 'down') },
          { default: () => '停止 Down' }
        ),
        h(
          NPopconfirm,
          { key: 'delete', onPositiveClick: () => deleteCompose(row) },
          {
            trigger: () =>
              h(
                NButton,
                { size: 'tiny', type: 'error', quaternary: true },
                { default: () => (row.is_external ? '取消纳管' : '删除') }
              ),
            default: () =>
              row.is_external
                ? `仅从面板移除「${row.name}」的纳管记录，不停止运行中的容器，也不删除原目录文件，确认继续？`
                : `确认执行 down 并删除编排项目 ${row.name}？`
          }
        )
      ])
  }
]

const imageColumns: DataTableColumns<DockerImageItem> = [
  {
    title: '镜像标签 (RepoTags)',
    key: 'tags',
    render: (row) => renderInlineFlex(4, row.tags.map((t) => h('code', { key: t }, t)))
  },
  { title: '镜像 ID', key: 'short_id', width: 135, render: (row) => h('code', row.short_id) },
  {
    title: '体积',
    key: 'size',
    width: 115,
    render: (row) => h('span', { class: 'zp-tabular' }, formatBytes(row.size))
  },
  {
    title: '创建时间',
    key: 'created',
    width: 175,
    render: (row) => (row.created ? new Date(row.created * 1000).toLocaleString() : '-')
  },
  {
    title: '操作',
    key: 'actions',
    width: 100,
    render: (row) =>
      h(
        NPopconfirm,
        { onPositiveClick: () => removeImage(row) },
        {
          trigger: () => h(NButton, { size: 'tiny', type: 'error', quaternary: true }, { default: () => '删除' }),
          default: () => '确认强制删除该本地镜像？'
        }
      )
  }
]

const networkColumns: DataTableColumns<DockerNetworkItem> = [
  {
    title: '网络名称',
    key: 'name',
    width: 200,
    render: (row) =>
      h('div', { style: 'display: flex; align-items: center; gap: 6px' }, [
        h('strong', row.name),
        row.built_in ? h(NTag, { size: 'tiny', bordered: false }, { default: () => '系统内置' }) : null
      ])
  },
  { title: '驱动 (Driver)', key: 'driver', width: 120, render: (row) => h('code', row.driver) },
  { title: '作用域', key: 'scope', width: 100 },
  { title: '子网 (Subnet)', key: 'subnet', render: (row) => (row.subnet ? h('code', row.subnet) : '-') },
  { title: '网关 (Gateway)', key: 'gateway', render: (row) => (row.gateway ? h('code', row.gateway) : '-') },
  {
    title: '操作',
    key: 'actions',
    width: 100,
    render: (row) =>
      row.built_in
        ? h('span', { style: 'font-size: 12px; opacity: 0.45' }, '受保护')
        : h(
            NPopconfirm,
            { onPositiveClick: () => removeNetwork(row) },
            {
              trigger: () => h(NButton, { size: 'tiny', type: 'error', quaternary: true }, { default: () => '删除' }),
              default: () => `确认删除网络 ${row.name}？`
            }
          )
  }
]

const volumeColumns: DataTableColumns<DockerVolumeItem> = [
  { title: '存储卷名称', key: 'name', width: 210, render: (row) => h('strong', row.name) },
  { title: '驱动', key: 'driver', width: 105, render: (row) => h('code', row.driver) },
  {
    title: '宿主机挂载路径 (Mountpoint)',
    key: 'mountpoint',
    ellipsis: { tooltip: true },
    render: (row) => h('code', row.mountpoint)
  },
  {
    title: '操作',
    key: 'actions',
    width: 100,
    render: (row) =>
      h(
        NPopconfirm,
        { onPositiveClick: () => removeVolume(row) },
        {
          trigger: () => h(NButton, { size: 'tiny', type: 'error', quaternary: true }, { default: () => '删除' }),
          default: () => `确认删除存储卷 ${row.name}？`
        }
      )
  }
]

onMounted(() => {
  loadAll()
})

onUnmounted(() => {
  if (taskPollTimer) window.clearInterval(taskPollTimer)
  cleanupExecTerminal()
})
</script>

<template>
  <div class="zp-page">
    <PageHeader
      icon="box"
      tone="sky"
      title="Docker 容器与 Compose 编排"
      subtitle="零重型 SDK 依赖直连 Unix Socket，按需启用（未安装时零后台开销），默认开启 live-restore 容器保活与日志防爆盘轮转"
    >
      <template #extra>
        <n-button size="small" secondary @click="openDaemonModal">镜像加速与守护配置</n-button>
        <n-button v-if="status?.running" size="small" secondary @click="controlDockerService('restart')">
          重启 Docker
        </n-button>
        <n-button size="small" :loading="loadingStatus" @click="loadAll">刷新</n-button>
      </template>
    </PageHeader>

    <!-- State 1: Docker Not Installed (Optional Module Onboarding) -->
    <n-card v-if="status && !status.installed" size="small" style="margin-bottom: 14px">
      <div style="display: flex; flex-direction: column; gap: 12px">
        <n-alert type="info" title="当前节点尚未安装 Docker Engine（按需可选模块）">
          ZeroPanel 的网站、PHP/Java/Python 与数据库均采用更省内存的系统原生部署，无需强制依赖 Docker。如果你需要运行第三方容器镜像或
          <code>compose.yaml</code> 编排栈，可在下方一键安装 Docker Engine 与 Compose 插件。
        </n-alert>

        <n-form label-placement="left" label-width="140" style="max-width: 640px" @submit.prevent="submitInstallDocker">
          <n-form-item label="安装软件源">
            <n-select v-model:value="installSource" :options="status.install_sources || []" />
          </n-form-item>
          <n-form-item label="预设镜像加速源">
            <n-input
              v-model:value="installMirrorsText"
              type="textarea"
              :rows="2"
              placeholder="选填，每行一个加速地址，如 https://mirror.example.com（自动开启 live-restore 与 50m*3 日志轮转）"
            />
          </n-form-item>
          <n-space>
            <n-button type="primary" :loading="installingDocker" attr-type="submit">
              一键安装 Docker Engine + Compose
            </n-button>
          </n-space>
        </n-form>
      </div>
    </n-card>

    <!-- State 2: Installed but Stopped -->
    <n-alert
      v-else-if="status && status.installed && !status.running"
      type="warning"
      title="检测到已安装 Docker，但守护进程尚未运行"
      style="margin-bottom: 14px"
    >
      <div style="display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 10px">
        <span>Socket 路径：<code>{{ status.socket_path }}</code> · 点击右侧按钮即可启动 Docker 服务。</span>
        <n-button size="small" type="primary" @click="controlDockerService('start')">立即启动 Docker 服务</n-button>
      </div>
    </n-alert>

    <!-- Summary Strip when Engine is Running -->
    <div v-if="status?.running && status.engine" class="zp-stat-strip">
      <div class="zp-stat-pill">
        <div class="zp-stat-icon is-emerald"><ZpIcon name="box" :size="18" /></div>
        <div>
          <div style="font-size: 12px; color: var(--zp-text-muted)">运行中 / 总容器</div>
          <strong class="zp-tabular" style="font-size: 16px">
            {{ status.engine.containers_running }} / {{ status.engine.containers_total }}
          </strong>
        </div>
      </div>

      <div class="zp-stat-pill">
        <div class="zp-stat-icon is-sky"><ZpIcon name="layers" :size="18" /></div>
        <div>
          <div style="font-size: 12px; color: var(--zp-text-muted)">受管 Compose 编排栈</div>
          <div style="display: flex; align-items: center; gap: 6px">
            <strong class="zp-tabular" style="font-size: 16px">{{ composeProjects.length }}</strong>
            <n-tag v-if="status.compose_available" size="tiny" type="info" :bordered="false">
              v{{ status.compose_version || '2.x' }}
            </n-tag>
          </div>
        </div>
      </div>

      <div class="zp-stat-pill">
        <div class="zp-stat-icon is-amber"><ZpIcon name="archive" :size="18" /></div>
        <div>
          <div style="font-size: 12px; color: var(--zp-text-muted)">本地镜像数量</div>
          <strong class="zp-tabular" style="font-size: 16px">{{ status.engine.images_total }}</strong>
        </div>
      </div>

      <div class="zp-stat-pill">
        <div class="zp-stat-icon is-emerald"><ZpIcon name="shield" :size="18" /></div>
        <div>
          <div style="display: flex; align-items: center; gap: 6px">
            <strong style="font-size: 13.5px">Docker v{{ status.engine.server_version }}</strong>
            <n-tag
              size="tiny"
              :bordered="false"
              :type="status.daemon_config?.live_restore ? 'success' : 'default'"
            >
              {{ status.daemon_config?.live_restore ? 'live-restore 保活' : '标准模式' }}
            </n-tag>
          </div>
          <div style="font-size: 11.5px; color: var(--zp-text-muted)">
            驱动 <code>{{ status.engine.storage_driver || 'overlay2' }}</code>
          </div>
        </div>
      </div>
    </div>

    <!-- Main Resource Tabs -->
    <n-card size="small">
      <n-tabs v-model:value="activeSubTab" type="line" animated>
        <!-- Tab 1: Containers -->
        <n-tab-pane name="containers" :tab="`容器列表 (${containers.length})`">
          <div class="zp-toolbar" style="margin-bottom: 12px">
            <n-space wrap>
              <n-button size="small" type="primary" :disabled="!status?.running" @click="openCreateContainer">
                + 创建容器
              </n-button>
              <n-input
                v-model:value="containerSearch"
                size="small"
                clearable
                placeholder="搜索容器名 / 镜像 / 编排栈"
                style="width: 215px"
              />
              <n-select
                v-model:value="containerStateFilter"
                size="small"
                style="width: 135px"
                :options="[
                  { label: '全部状态', value: '' },
                  { label: '运行中 (running)', value: 'running' },
                  { label: '已退出 (exited)', value: 'exited' },
                  { label: '已暂停 (paused)', value: 'paused' }
                ]"
              />
              <n-select
                v-model:value="containerSortMode"
                size="small"
                style="width: 165px"
                :options="[
                  { label: '按 Compose 编排聚合', value: 'compose' },
                  { label: '按创建时间排序', value: 'created' },
                  { label: '按容器名称排序', value: 'name' }
                ]"
              />
            </n-space>
            <n-button size="small" :loading="loadingContainers" :disabled="!status?.running" @click="loadContainers">
              刷新
            </n-button>
          </div>
          <n-data-table
            :columns="containerColumns"
            :data="filteredContainers"
            :row-key="(row: DockerContainerItem) => row.id"
            :row-class-name="containerRowClassName"
            :loading="loadingContainers"
            :bordered="false"
            size="small"
          />
        </n-tab-pane>

        <!-- Tab 2: Compose Projects -->
        <n-tab-pane name="compose" :tab="`Compose 编排 (${composeProjects.length})`">
          <div class="zp-toolbar" style="margin-bottom: 12px">
            <n-space wrap>
              <n-button size="small" type="primary" @click="openCreateCompose()">+ 新建 Compose 编排栈</n-button>
              <n-button size="small" type="info" secondary :loading="discoveringCompose" @click="discoverCompose(false)">
                扫描已有 Compose
              </n-button>
              <n-button size="small" secondary @click="openImportCompose()">导入已有路径</n-button>
              <n-button size="small" tertiary @click="openCreateCompose('nginx')">模板：Nginx Web</n-button>
              <n-button size="small" tertiary @click="openCreateCompose('uptime')">模板：Uptime Kuma</n-button>
              <n-button size="small" tertiary @click="openCreateCompose('redis')">模板：Redis 栈</n-button>
            </n-space>
            <n-button size="small" :loading="loadingCompose" @click="loadCompose">刷新</n-button>
          </div>

          <!-- Discovered External Compose Banner -->
          <div v-if="discoveredCompose.length > 0" class="zp-discover-box">
            <div class="zp-discover-head">
              <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap">
                <strong>发现 {{ discoveredCompose.length }} 个未纳管的服务器已有 Compose 编排</strong>
                <span style="font-size: 12px; color: var(--zp-text-muted)">
                  原位纳管，不移动原目录、不重启现有容器
                </span>
              </div>
              <n-button size="tiny" quaternary :loading="discoveringCompose" @click="discoverCompose(false)">
                重新扫描
              </n-button>
            </div>
            <div class="zp-discover-list">
              <div
                v-for="item in discoveredCompose"
                :key="item.compose_file || item.dir_path || item.name"
                class="zp-discover-item"
              >
                <div style="min-width: 0; flex: 1">
                  <div style="display: flex; align-items: center; gap: 6px; flex-wrap: wrap; margin-bottom: 3px">
                    <strong>{{ item.name }}</strong>
                    <n-tag size="tiny" :type="item.source === 'container' ? 'success' : 'info'" :bordered="false">
                      {{ item.source === 'container' ? `${item.running_count}/${item.total_count} 容器` : '本机目录' }}
                    </n-tag>
                    <n-tag v-if="item.has_env" size="tiny" :bordered="false">.env</n-tag>
                    <n-tag
                      v-for="svc in item.services.slice(0, 5)"
                      :key="svc"
                      size="tiny"
                      :bordered="true"
                    >
                      {{ svc }}
                    </n-tag>
                  </div>
                  <code style="font-size: 11.5px; color: var(--zp-text-secondary); word-break: break-all">
                    {{ item.compose_file || item.dir_path || '未能从容器标签读取路径' }}
                  </code>
                </div>
                <n-space :size="6" style="flex-shrink: 0">
                  <n-button
                    size="tiny"
                    type="primary"
                    secondary
                    :loading="adoptingComposeKey === (item.compose_file || item.dir_path || item.name)"
                    @click="adoptDiscoveredCompose(item)"
                  >
                    {{ item.file_readable ? '一键纳管' : '指定路径纳管' }}
                  </n-button>
                </n-space>
              </div>
            </div>
          </div>

          <n-data-table
            :columns="composeColumns"
            :data="composeProjects"
            :row-key="(row: DockerComposeProjectItem) => row.id"
            :loading="loadingCompose"
            :bordered="false"
            size="small"
          />
        </n-tab-pane>

        <!-- Tab 3: Images -->
        <n-tab-pane name="images" :tab="`本地镜像 (${images.length})`">
          <div class="zp-toolbar" style="margin-bottom: 12px">
            <n-space wrap>
              <n-input
                v-model:value="pullImageRef"
                size="small"
                placeholder="输入镜像名，如 nginx:alpine 或 postgres:17-alpine"
                style="width: 290px"
                @keyup.enter="submitPullImage"
              />
              <n-button size="small" type="primary" :disabled="!status?.running" @click="submitPullImage">
                拉取镜像 (Pull)
              </n-button>
              <n-popconfirm @positive-click="pruneImages">
                <template #trigger>
                  <n-button size="small" secondary :disabled="!status?.running">清理悬空无用镜像</n-button>
                </template>
                确认清理所有未被标签引用的悬空镜像（dangling images）？
              </n-popconfirm>
            </n-space>
            <n-button size="small" :loading="loadingImages" :disabled="!status?.running" @click="loadImages">
              刷新
            </n-button>
          </div>
          <n-data-table
            :columns="imageColumns"
            :data="images"
            :row-key="(row: DockerImageItem) => row.id"
            :loading="loadingImages"
            :bordered="false"
            size="small"
          />
        </n-tab-pane>

        <!-- Tab 4: Networks -->
        <n-tab-pane name="networks" :tab="`容器网络 (${networks.length})`">
          <div class="zp-toolbar" style="margin-bottom: 12px">
            <n-button
              size="small"
              type="primary"
              :disabled="!status?.running"
              @click="showCreateNetworkModal = true"
            >
              + 新建自定义网络
            </n-button>
            <n-button size="small" :loading="loadingNetworks" :disabled="!status?.running" @click="loadNetworks">
              刷新
            </n-button>
          </div>
          <n-data-table
            :columns="networkColumns"
            :data="networks"
            :row-key="(row: DockerNetworkItem) => row.id"
            :loading="loadingNetworks"
            :bordered="false"
            size="small"
          />
        </n-tab-pane>

        <!-- Tab 5: Volumes -->
        <n-tab-pane name="volumes" :tab="`持久化存储卷 (${volumes.length})`">
          <div class="zp-toolbar" style="margin-bottom: 12px">
            <n-space>
              <n-button
                size="small"
                type="primary"
                :disabled="!status?.running"
                @click="showCreateVolumeModal = true"
              >
                + 新建存储卷
              </n-button>
              <n-popconfirm @positive-click="pruneVolumes">
                <template #trigger>
                  <n-button size="small" secondary :disabled="!status?.running">清理未挂载空卷</n-button>
                </template>
                确认清理所有未被任何容器引用的匿名存储卷？
              </n-popconfirm>
            </n-space>
            <n-button size="small" :loading="loadingVolumes" :disabled="!status?.running" @click="loadVolumes">
              刷新
            </n-button>
          </div>
          <n-data-table
            :columns="volumeColumns"
            :data="volumes"
            :row-key="(row: DockerVolumeItem) => row.name"
            :loading="loadingVolumes"
            :bordered="false"
            size="small"
          />
        </n-tab-pane>
      </n-tabs>
    </n-card>

    <!-- Create Container Modal -->
    <n-modal v-model:show="showCreateContainerModal" preset="card" title="创建并启动容器" style="max-width: 600px" :mask-closable="false">
      <n-form label-placement="left" label-width="115" @submit.prevent="submitCreateContainer">
        <n-form-item label="容器名称">
          <n-input v-model:value="cName" placeholder="选填，如 my-redis（留空由 Docker 自动命名）" />
        </n-form-item>
        <n-form-item label="镜像名称">
          <n-input v-model:value="cImage" placeholder="必填，如 nginx:alpine（本地不存在时自动拉取）" />
        </n-form-item>
        <n-form-item label="端口映射">
          <n-input
            v-model:value="cPortsText"
            type="textarea"
            :rows="2"
            placeholder="每行一条：宿主机端口:容器端口 或 127.0.0.1:8080:80/tcp"
          />
        </n-form-item>
        <n-form-item label="目录 / 卷挂载">
          <n-input
            v-model:value="cVolumesText"
            type="textarea"
            :rows="2"
            placeholder="每行一条：/data/app:/app/data 或 vol_name:/var/lib/data:ro"
          />
        </n-form-item>
        <n-form-item label="环境变量">
          <n-input
            v-model:value="cEnvText"
            type="textarea"
            :rows="2"
            placeholder="每行一条：TZ=Asia/Shanghai"
          />
        </n-form-item>
        <n-form-item label="启动命令覆盖">
          <n-input v-model:value="cCmdText" placeholder="选填，留空使用镜像默认 ENTRYPOINT / CMD" />
        </n-form-item>
        <n-form-item label="网络模式">
          <n-select
            v-model:value="cNetwork"
            :options="
              networks.length > 0
                ? networks.map((n) => ({ label: `${n.name} (${n.driver})`, value: n.name }))
                : [
                    { label: 'bridge (默认桥接)', value: 'bridge' },
                    { label: 'host (共享宿主机网络)', value: 'host' },
                    { label: 'none', value: 'none' }
                  ]
            "
          />
        </n-form-item>
        <n-form-item label="重启策略">
          <n-select
            v-model:value="cRestartPolicy"
            :options="[
              { label: 'unless-stopped (推荐 · 开机自启直至手动停止)', value: 'unless-stopped' },
              { label: 'always (始终自动重启)', value: 'always' },
              { label: 'on-failure (仅非零退出重启)', value: 'on-failure' },
              { label: 'no (不自动重启)', value: 'no' }
            ]"
          />
        </n-form-item>
        <n-form-item label="内存硬上限 (MB)">
          <n-input-number v-model:value="cMemoryMB" :min="0" :step="64" style="width: 100%" placeholder="0 表示不限制" />
        </n-form-item>
        <n-space justify="end">
          <n-button @click="showCreateContainerModal = false">取消</n-button>
          <n-button type="primary" :loading="creatingContainer" attr-type="submit">创建并启动</n-button>
        </n-space>
      </n-form>
    </n-modal>

    <!-- Remove Container Modal -->
    <n-modal
      v-model:show="showRemoveContainerModal"
      preset="card"
      :title="`删除容器 — ${removeTargetContainer?.name || ''}`"
      style="max-width: 460px"
      :mask-closable="false"
    >
      <n-space vertical :size="12">
        <div>确认删除容器 <code>{{ removeTargetContainer?.name }}</code> ({{ removeTargetContainer?.short_id }})？</div>
        <n-space align="center">
          <n-switch v-model:value="removeForce" size="small" />
          <span style="font-size: 13px">强制停止并移除运行中容器 (force)</span>
        </n-space>
        <n-space align="center">
          <n-switch v-model:value="removeAnonVolumes" size="small" />
          <span style="font-size: 13px">同步清理容器关联的匿名存储卷（不影响命名卷）</span>
        </n-space>
        <n-space justify="end">
          <n-button @click="showRemoveContainerModal = false">取消</n-button>
          <n-button type="error" @click="confirmRemoveContainer">确认删除</n-button>
        </n-space>
      </n-space>
    </n-modal>

    <!-- Container Logs Modal -->
    <n-modal
      v-model:show="showLogsModal"
      preset="card"
      :title="`容器标准输出日志 — ${logsTarget?.name || ''}`"
      style="max-width: 760px"
      :mask-closable="false"
    >
      <div class="zp-toolbar" style="margin-bottom: 10px">
        <n-space align="center">
          <n-select
            v-model:value="logsTail"
            size="small"
            style="width: 140px"
            :options="[
              { label: '最近 100 行', value: 100 },
              { label: '最近 200 行', value: 200 },
              { label: '最近 500 行', value: 500 },
              { label: '最近 1500 行', value: 1500 }
            ]"
            @update:value="fetchContainerLogs"
          />
          <n-switch v-model:value="logsTimestamps" size="small" @update:value="fetchContainerLogs" />
          <span style="font-size: 12.5px">显示时间戳</span>
        </n-space>
        <n-button size="small" :loading="loadingLogs" @click="fetchContainerLogs">刷新日志</n-button>
      </div>
      <pre class="zp-log-viewer" style="max-height: 420px; white-space: pre-wrap">{{ logsContent }}</pre>
    </n-modal>

    <!-- Container Live Stats Modal (On-Demand Zero Idle Polling) -->
    <n-modal
      v-model:show="showStatsModal"
      preset="card"
      :title="`容器即时资源占用 — ${statsTarget?.name || ''}`"
      style="max-width: 480px"
      :mask-closable="false"
    >
      <div v-if="currentStats" style="display: flex; flex-direction: column; gap: 14px">
        <div>
          <div style="display: flex; justify-content: space-between; margin-bottom: 4px; font-size: 13px">
            <span>CPU 使用率</span>
            <strong class="zp-tabular">{{ currentStats.cpu_percent.toFixed(2) }}%</strong>
          </div>
          <n-progress type="line" :percentage="Math.min(100, Number(currentStats.cpu_percent.toFixed(1)))" :show-indicator="false" />
        </div>
        <div>
          <div style="display: flex; justify-content: space-between; margin-bottom: 4px; font-size: 13px">
            <span>内存占用（已剔除页缓存）</span>
            <strong class="zp-tabular">
              {{ formatBytes(currentStats.mem_used) }} / {{ formatBytes(currentStats.mem_limit) }}
              ({{ currentStats.mem_percent.toFixed(1) }}%)
            </strong>
          </div>
          <n-progress type="line" :percentage="Math.min(100, Number(currentStats.mem_percent.toFixed(1)))" :show-indicator="false" />
        </div>
        <div style="font-size: 13px; color: var(--zp-text-secondary)">
          累计网络流量：入站 <code>{{ formatBytes(currentStats.net_rx_bytes) }}</code> · 出站
          <code>{{ formatBytes(currentStats.net_tx_bytes) }}</code>
        </div>
      </div>
      <div v-else style="padding: 20px 0; text-align: center; opacity: 0.7">正在采样容器即时指标...</div>
      <n-space justify="end" style="margin-top: 14px">
        <n-button size="small" :loading="loadingStats" @click="refreshContainerStats">重新采样</n-button>
        <n-button size="small" type="primary" @click="showStatsModal = false">关闭</n-button>
      </n-space>
    </n-modal>

    <!-- Interactive Container Exec Terminal Modal -->
    <n-modal
      v-model:show="showExecModal"
      preset="card"
      :title="`容器交互终端 (docker exec) — ${execTarget?.name || ''}`"
      style="max-width: 860px"
      @after-leave="cleanupExecTerminal"
      :mask-closable="false"
    >
      <div class="zp-toolbar" style="margin-bottom: 10px">
        <n-space align="center">
          <n-select
            v-model:value="execShell"
            size="small"
            style="width: 150px"
            :options="[
              { label: '/bin/sh (通用兼容)', value: '/bin/sh' },
              { label: '/bin/bash', value: '/bin/bash' },
              { label: '/bin/ash (Alpine)', value: '/bin/ash' }
            ]"
            @update:value="connectExecWS"
          />
          <n-tag size="small" :bordered="false" :type="execConnected ? 'success' : 'default'">
            {{ execConnected ? '● 已连接容器 PTY' : execConnecting ? '正在连接...' : '○ 已断开' }}
          </n-tag>
        </n-space>
        <n-button size="small" secondary @click="connectExecWS">重新连接</n-button>
      </div>
      <div
        ref="execTermEl"
        style="height: 410px; background: #0b0f19; border-radius: 8px; padding: 6px; overflow: hidden"
      ></div>
    </n-modal>

    <!-- Compose Create / Edit Modal -->
    <n-modal
      v-model:show="showComposeModal"
      preset="card"
      :title="composeEditID === null ? '新建 Docker Compose 编排项目' : `编辑 Compose 项目 — ${composeName}`"
      style="max-width: 720px"
      :mask-closable="false"
    >
      <n-form label-placement="top" @submit.prevent="submitComposeForm">
        <n-alert
          v-if="composeEditID !== null && composeEditFile"
          :type="composeEditIsExternal ? 'warning' : 'info'"
          :bordered="false"
          style="margin-bottom: 12px"
        >
          {{ composeEditIsExternal ? '外部原位编辑：' : '编排文件路径：' }}<code>{{ composeEditFile }}</code>
        </n-alert>
        <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 12px">
          <n-form-item label="编排项目名称 (小写字母/数字/连字符)">
            <n-input v-model:value="composeName" :disabled="composeEditID !== null" placeholder="如 uptime-kuma" />
          </n-form-item>
          <n-form-item label="项目备注">
            <n-input v-model:value="composeRemark" placeholder="选填" />
          </n-form-item>
        </div>
        <n-form-item label="compose.yaml 编排内容">
          <n-input
            v-model:value="composeYML"
            type="textarea"
            :rows="11"
            style="font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12.5px"
          />
        </n-form-item>
        <n-form-item label="可选环境变量 (.env，权限 0600)">
          <n-input
            v-model:value="composeEnv"
            type="textarea"
            :rows="3"
            placeholder="选填，每行 KEY=VALUE，供 compose.yaml 引用"
            style="font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12.5px"
          />
        </n-form-item>
        <div style="display: flex; align-items: center; justify-content: space-between">
          <n-space align="center">
            <n-switch v-model:value="composeAutoStart" size="small" />
            <span style="font-size: 13px">
              {{ composeEditID === null ? '保存后立即执行 docker compose up -d' : '保存后重新执行 up -d 滚动生效' }}
            </span>
          </n-space>
          <n-space>
            <n-button @click="showComposeModal = false">取消</n-button>
            <n-button type="primary" :loading="savingCompose" attr-type="submit">保存编排</n-button>
          </n-space>
        </div>
      </n-form>
    </n-modal>

    <!-- Create Network Modal -->
    <n-modal v-model:show="showCreateNetworkModal" preset="card" title="新建自定义 Docker 网络" style="max-width: 480px" :mask-closable="false">
      <n-form label-placement="left" label-width="110" @submit.prevent="submitCreateNetwork">
        <n-form-item label="网络名称">
          <n-input v-model:value="netName" placeholder="如 app_internal_net" />
        </n-form-item>
        <n-form-item label="网络驱动">
          <n-select
            v-model:value="netDriver"
            :options="[
              { label: 'bridge (桥接隔离网络)', value: 'bridge' },
              { label: 'macvlan', value: 'macvlan' }
            ]"
          />
        </n-form-item>
        <n-form-item label="子网 CIDR">
          <n-input v-model:value="netSubnet" placeholder="选填，如 172.28.0.0/16" />
        </n-form-item>
        <n-form-item label="网关 IP">
          <n-input v-model:value="netGateway" placeholder="选填，如 172.28.0.1" />
        </n-form-item>
        <n-space justify="end">
          <n-button @click="showCreateNetworkModal = false">取消</n-button>
          <n-button type="primary" :loading="creatingNetwork" attr-type="submit">立即创建</n-button>
        </n-space>
      </n-form>
    </n-modal>

    <!-- Create Volume Modal -->
    <n-modal v-model:show="showCreateVolumeModal" preset="card" title="新建持久化存储卷" style="max-width: 440px" :mask-closable="false">
      <n-form label-placement="left" label-width="105" @submit.prevent="submitCreateVolume">
        <n-form-item label="存储卷名称">
          <n-input v-model:value="volName" placeholder="如 pg_prod_data" />
        </n-form-item>
        <n-form-item label="存储驱动">
          <n-select v-model:value="volDriver" :options="[{ label: 'local (本地目录卷)', value: 'local' }]" />
        </n-form-item>
        <n-space justify="end">
          <n-button @click="showCreateVolumeModal = false">取消</n-button>
          <n-button type="primary" :loading="creatingVolume" attr-type="submit">创建存储卷</n-button>
        </n-space>
      </n-form>
    </n-modal>

    <!-- Daemon Config Modal (daemon.json) -->
    <n-modal
      v-model:show="showDaemonModal"
      preset="card"
      title="Docker 守护进程与镜像加速配置 (daemon.json)"
      style="max-width: 560px"
      :mask-closable="false"
    >
      <n-form label-placement="left" label-width="145" @submit.prevent="submitDaemonConfig">
        <n-form-item label="镜像加速源地址">
          <n-input
            v-model:value="daemonMirrorsText"
            type="textarea"
            :rows="3"
            placeholder="每行一个 https:// 镜像加速源地址；留空则使用 Docker Hub 默认源"
          />
        </n-form-item>
        <n-form-item label="容器热保活 (live-restore)">
          <div>
            <n-switch v-model:value="daemonLiveRestore" size="small" />
            <div style="font-size: 12px; color: var(--zp-text-muted); margin-top: 4px">
              推荐开启：重启或升级 Docker 守护进程时不会中断正在运行的业务容器。
            </div>
          </div>
        </n-form-item>
        <n-form-item label="单容器日志上限">
          <n-space>
            <n-input v-model:value="daemonLogMaxSize" style="width: 120px" placeholder="50m" />
            <span style="font-size: 12.5px; line-height: 34px">保留份数：</span>
            <n-input v-model:value="daemonLogMaxFile" style="width: 90px" placeholder="3" />
          </n-space>
        </n-form-item>
        <n-form-item label="启用 IPv6 网络">
          <n-switch v-model:value="daemonIPv6" size="small" />
        </n-form-item>
        <n-form-item label="立即重启生效">
          <n-switch v-model:value="daemonRestartAfterSave" size="small" />
        </n-form-item>
        <n-space justify="end">
          <n-button @click="showDaemonModal = false">取消</n-button>
          <n-button type="primary" :loading="savingDaemon" attr-type="submit">保存配置</n-button>
        </n-space>
      </n-form>
    </n-modal>

    <!-- Import External Compose Modal -->
    <n-modal v-model:show="showImportComposeModal" preset="card" title="导入服务器已有 Compose 编排" style="max-width: 560px" :mask-closable="false">
      <n-form label-placement="top" @submit.prevent="submitImportCompose">
        <n-alert type="info" :bordered="false" style="margin-bottom: 12px">
          支持选择已有项目目录或 <code>docker-compose.yml</code> / <code>compose.yaml</code> 文件进行原位纳管，会自动读取同目录的 <code>.env</code>，不移动原文件、不重启现有容器。
        </n-alert>
        <n-form-item label="编排目录或文件路径（绝对路径）">
          <div style="display: flex; gap: 8px; width: 100%">
            <n-input
              v-model:value="importComposePath"
              placeholder="如 /opt/myapp 或 /opt/myapp/docker-compose.yml"
              style="flex: 1"
            />
            <n-button secondary @click="showComposePathPicker = true">浏览选择</n-button>
          </div>
        </n-form-item>
        <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 12px">
          <n-form-item label="编排项目名称（留空自动取目录名）">
            <n-input v-model:value="importComposeName" placeholder="小写字母/数字/连字符" />
          </n-form-item>
          <n-form-item label="备注">
            <n-input v-model:value="importComposeRemark" placeholder="选填" />
          </n-form-item>
        </div>
        <n-space justify="end">
          <n-button @click="showImportComposeModal = false">取消</n-button>
          <n-button type="primary" :loading="importingCompose" attr-type="submit">确认纳管</n-button>
        </n-space>
      </n-form>
    </n-modal>

    <PathPickerModal
      v-model:show="showComposePathPicker"
      mode="any"
      title="选择已有 Compose 目录或 YAML 文件"
      :initial-path="importComposePath || '/opt'"
      @select="onSelectComposePath"
    />

    <!-- Async Task Progress Modal -->
    <n-modal v-model:show="showTaskModal" preset="card" title="Docker 异步任务输出" style="max-width: 640px" :mask-closable="false">
      <n-space vertical :size="10">
        <n-progress
          type="line"
          :percentage="watchedTask?.progress || 0"
          :status="watchedTask?.status === 'failed' ? 'error' : watchedTask?.status === 'success' ? 'success' : 'default'"
        />
        <pre class="zp-log-viewer" style="max-height: 280px; white-space: pre-wrap">{{ watchedTaskLogs }}</pre>
      </n-space>
    </n-modal>
  </div>
</template>

<style scoped>
.zp-discover-box {
  margin-bottom: 14px;
  padding: 12px 14px;
  border-radius: 10px;
  background: var(--zp-bg-elevated);
  border: 1px solid var(--zp-border);
}

.zp-discover-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  margin-bottom: 10px;
}

.zp-discover-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.zp-discover-item {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 8px 10px;
  border-radius: 8px;
  border: 1px solid var(--zp-border);
  background: var(--zp-bg-surface, transparent);
}

:deep(.zp-compose-row td:first-child) {
  box-shadow: inset 3px 0 0 var(--zp-accent);
}

:deep(.zp-compose-row-alt td:first-child) {
  box-shadow: inset 3px 0 0 #0ea5e9;
}
</style>
