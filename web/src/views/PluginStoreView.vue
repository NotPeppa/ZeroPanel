<script setup lang="ts">
import { ref, computed, onMounted, onUnmounted } from 'vue'
import {
  NCard,
  NGrid,
  NGi,
  NSpace,
  NButton,
  NTag,
  NInput,
  NSelect,
  NSwitch,
  NAlert,
  NModal,
  NForm,
  NFormItem,
  NProgress,
  NPopconfirm,
  useMessage
} from 'naive-ui'
import {
  apiRequest,
  ApiError,
  type WebEngineStatus,
  type WebEngineVersionOption,
  type PHPVersionListResponse,
  type PHPVersionItem,
  type SiteRuntimesResponse,
  type AdoptiumReleaseCatalog,
  type AvailableOSPackageOption,
  type AppCatalogItem,
  type DockerStatusResponse,
  type Fail2banStatusResponse,
  type FTPStatusResponse,
  type ECSStatusResponse,
  type NetOptStatusResponse,
  type TaskRecordItem,
  type RepoCatalogItem
} from '../api'
import PageHeader from '../components/PageHeader.vue'
import ZpIcon, { type ZpIconName } from '../components/ZpIcon.vue'

const emit = defineEmits<{
  (e: 'open-module', tab: string): void
  (e: 'plugins-changed'): void
}>()

const message = useMessage()

type StoreCategory = 'all' | 'installed' | 'web' | 'database' | 'container' | 'security' | 'ops'

const activeCategory = ref<StoreCategory>('all')
const searchQuery = ref('')
const loading = ref(false)

// Fetched states across capabilities
const activeWebEngine = ref('nginx')
const webEngines = ref<WebEngineStatus[]>([])
const phpData = ref<PHPVersionListResponse | null>(null)
const runtimesData = ref<SiteRuntimesResponse | null>(null)
const recipeApps = ref<AppCatalogItem[]>([])
const dockerState = ref<DockerStatusResponse | null>(null)
const fail2banState = ref<Fail2banStatusResponse | null>(null)
const ftpState = ref<FTPStatusResponse | null>(null)
const ecsState = ref<ECSStatusResponse | null>(null)
const netoptState = ref<NetOptStatusResponse | null>(null)

// Shared Async Task Progress Modal
const showTaskModal = ref(false)
const watchedTask = ref<TaskRecordItem | null>(null)
const watchedTaskLogs = ref('')
let taskPollTimer: number | undefined

function watchTask(taskId: string, onDone?: () => void) {
  showTaskModal.value = true
  watchedTask.value = {
    id: taskId,
    type: 'running',
    status: 'pending',
    progress: 10,
    error_msg: '',
    created_at: '',
    updated_at: ''
  }
  watchedTaskLogs.value = '任务已进入执行队列，正在输出实时日志...\n'
  if (taskPollTimer) window.clearInterval(taskPollTimer)

  const poll = async () => {
    try {
      const res = await apiRequest<{ task: TaskRecordItem; logs: string }>(`/tasks/${taskId}`)
      watchedTask.value = res.task
      watchedTaskLogs.value = res.logs || '(等待日志输出...)'
      if (res.task.status === 'success' || res.task.status === 'failed' || res.task.status === 'interrupted') {
        if (taskPollTimer) window.clearInterval(taskPollTimer)
        taskPollTimer = undefined
        if (res.task.status === 'success') {
          message.success('插件任务执行完成')
          await loadAllCatalog()
          emit('plugins-changed')
          onDone?.()
        } else {
          message.error(res.task.error_msg || '任务执行失败')
        }
      }
    } catch {
      // ignore transient poll error
    }
  }
  poll()
  taskPollTimer = window.setInterval(poll, 1000)
}

// L3 Repository Consent Helper (handles 409 REPO_CONSENT_REQUIRED across PHP, RHEL EPEL Fail2ban, Recipes)
const showConsentModal = ref(false)
const consentRepo = ref<RepoCatalogItem | null>(null)
const submittingConsent = ref(false)
let consentRetryFn: ((repoId: string) => Promise<void>) | null = null

function promptRepoConsentIfNeeded(err: any, retryWithRepo: (repoId: string) => Promise<void>): boolean {
  if (err instanceof ApiError && err.status === 409 && err.code === 'REPO_CONSENT_REQUIRED' && err.detail?.repo) {
    consentRepo.value = err.detail.repo as RepoCatalogItem
    consentRetryFn = retryWithRepo
    showConsentModal.value = true
    return true
  }
  return false
}

async function confirmRepoConsent() {
  if (!consentRepo.value || !consentRetryFn) return
  submittingConsent.value = true
  try {
    const repoId = consentRepo.value.id
    await apiRequest('/nodes/local/repos/consent', {
      method: 'POST',
      body: JSON.stringify({ repo_id: repoId })
    })
    showConsentModal.value = false
    const fn = consentRetryFn
    consentRetryFn = null
    await fn(repoId)
  } catch (err: any) {
    message.error(err?.message || '软件源授权失败')
  } finally {
    submittingConsent.value = false
  }
}

type CardKind = StoreCardItem['kind']
const status = ref<Partial<Record<CardKind, 'ready' | 'error'>>>({})
const catalogVisible = ref(false)
let catalogRequest = 0

async function loadAllCatalog() {
  const request = ++catalogRequest
  loading.value = true
  status.value = {}

  async function load<T>(kind: CardKind, path: string, apply: (data: T) => void) {
    try {
      const data = await apiRequest<T>('/nodes/local/' + path)
      if (request !== catalogRequest) return
      apply(data)
      status.value[kind] = 'ready'
    } catch {
      if (request !== catalogRequest) return
      status.value[kind] = 'error'
    }
    if (kind === 'recipe') catalogVisible.value = true
  }

  await Promise.all([
    load<{ items: AppCatalogItem[] }>('recipe', 'apps', data => { recipeApps.value = data.items || [] }),
    load<{ active_engine: string; engines: WebEngineStatus[] }>('webserver', 'webserver', data => {
      activeWebEngine.value = data.active_engine || 'nginx'
      webEngines.value = data.engines || []
    }),
    load<PHPVersionListResponse>('php', 'php/versions', data => { phpData.value = data }),
    load<SiteRuntimesResponse>('runtime', 'sites/runtimes', data => { runtimesData.value = data }),
    load<DockerStatusResponse>('docker', 'docker/status', data => { dockerState.value = data }),
    load<Fail2banStatusResponse>('fail2ban', 'fail2ban/status', data => { fail2banState.value = data }),
    load<FTPStatusResponse>('ftp', 'ftp/status', data => { ftpState.value = data }),
    load<ECSStatusResponse>('ecs', 'ecs/status', data => { ecsState.value = data }),
    load<NetOptStatusResponse>('netopt', 'netopt/status', data => { netoptState.value = data })
  ])
  if (request === catalogRequest) loading.value = false
}

// --- Unified Card Model ---
interface StoreCardItem {
  key: string
  kind: 'webserver' | 'php' | 'runtime' | 'recipe' | 'docker' | 'fail2ban' | 'ftp' | 'ecs' | 'netopt'
  category: 'web' | 'database' | 'container' | 'security' | 'ops'
  icon: ZpIconName
  tone: 'indigo' | 'emerald' | 'sky' | 'amber' | 'rose'
  name: string
  versionBadge: string
  installed: boolean
  running: boolean
  supported: boolean
  unsupportedReason?: string
  summary: string
  metaTag?: string
  rawApp?: AppCatalogItem
  lang?: 'java' | 'python'
  engineId?: 'nginx' | 'caddy'
}

const storeCards = computed<StoreCardItem[]>(() => {
  const list: StoreCardItem[] = []

  // 1. Nginx & Caddy
  const ng = webEngines.value.find((e) => e.id === 'nginx')
  const cd = webEngines.value.find((e) => e.id === 'caddy')
  list.push({
    key: 'nginx',
    kind: 'webserver',
    engineId: 'nginx',
    category: 'web',
    icon: 'globe',
    tone: 'emerald',
    name: 'Nginx',
    versionBadge: ng?.version ? `v${ng.version}` : '稳定版',
    installed: Boolean(ng?.installed),
    running: Boolean(ng?.running),
    supported: true,
    summary: '高性能事件驱动 HTTP 与反向代理服务器，与面板建站、SSL 证书及 PHP-FPM 深度联动。',
    metaTag: ng?.installed && activeWebEngine.value === 'nginx' ? '当前活动 Web 引擎' : undefined
  })
  list.push({
    key: 'caddy',
    kind: 'webserver',
    engineId: 'caddy',
    category: 'web',
    icon: 'globe',
    tone: 'sky',
    name: 'Caddy',
    versionBadge: cd?.version ? `v${cd.version}` : 'v2',
    installed: Boolean(cd?.installed),
    running: Boolean(cd?.running),
    supported: true,
    summary: '现代轻量级 Go 原生 Web 服务器，与 Nginx 同为一等公民，支持 SQLite 驱动一键无缝切换引擎。',
    metaTag: cd?.installed && activeWebEngine.value === 'caddy' ? '当前活动 Web 引擎' : undefined
  })

  // 2. PHP Multi-version Runtime
  const phpItems = phpData.value?.items || []
  const instPHPs = phpItems.filter((p) => p.installed)
  list.push({
    key: 'php',
    kind: 'php',
    category: 'web',
    icon: 'code',
    tone: 'indigo',
    name: 'PHP 多版本运行时',
    versionBadge: instPHPs.length > 0 ? instPHPs.map((p) => p.version).join(' / ') : '7.4 – 8.4',
    installed: instPHPs.length > 0,
    running: instPHPs.some((p) => p.running),
    supported: phpItems.length === 0 || phpItems.some((p) => p.supported),
    summary: '支持 PHP 7.4–8.4 多版本并存、按站点独立 ondemand FPM 进程池、常用扩展一键装卸与 php.ini 调优。',
    metaTag: instPHPs.length > 0 ? `已装 ${instPHPs.length} 个版本` : undefined
  })

  // 3. Java & Python Runtimes
  const javaList = (runtimesData.value?.java_runtimes || []).filter((r) => r.installed)
  list.push({
    key: 'java-runtime',
    kind: 'runtime',
    lang: 'java',
    category: 'web',
    icon: 'layers',
    tone: 'amber',
    name: 'Java 运行时 (JDK / JRE)',
    versionBadge: javaList.length > 0 ? `${javaList.length} 个环境` : 'Temurin / OpenJDK',
    installed: javaList.length > 0,
    running: javaList.length > 0,
    supported: true,
    summary: '支持 Eclipse Adoptium (Temurin) LTS 在线校验直装、发行版 OpenJDK 安装及本地自定义 JDK 登记。',
    metaTag: javaList[0]?.version || undefined
  })

  const pyList = (runtimesData.value?.python_runtimes || []).filter((r) => r.installed)
  list.push({
    key: 'python-runtime',
    kind: 'runtime',
    lang: 'python',
    category: 'web',
    icon: 'terminal',
    tone: 'sky',
    name: 'Python 运行时',
    versionBadge: pyList.length > 0 ? `${pyList.length} 个环境` : 'Python 3',
    installed: pyList.length > 0,
    running: pyList.length > 0,
    supported: true,
    summary: '支持系统源一键安装 Python 3 与 venv 隔离环境构建，配合建站模块托管 Gunicorn / Uvicorn / ASGI 服务。',
    metaTag: pyList[0]?.version || undefined
  })

  // 3.5 FTP Server (vsftpd)
  const ftp = ftpState.value
  list.push({
    key: 'ftp',
    kind: 'ftp',
    category: 'web',
    icon: 'upload',
    tone: 'emerald',
    name: 'FTP 服务 (vsftpd)',
    versionBadge: ftp?.version ? `v${ftp.version}` : 'vsftpd 轻量版',
    installed: Boolean(ftp?.installed),
    running: Boolean(ftp?.running),
    supported: true,
    summary: '基于 vsftpd 白名单与 Chroot 目录锁定机制，支持按站点目录分配独立读写/只读 FTP 账号、被动端口放行与显式 FTPS 加密。',
    metaTag: ftp?.installed ? `账号 ${ftp.users?.length || 0} 个 · 端口 ${ftp.config?.port || 21}` : undefined
  })

  // 4. Fail2ban Security Plugin
  const f2b = fail2banState.value
  list.push({
    key: 'fail2ban',
    kind: 'fail2ban',
    category: 'security',
    icon: 'lock',
    tone: 'rose',
    name: 'Fail2ban 防暴力破解',
    versionBadge: f2b?.version || 'SSH / Web 防护',
    installed: Boolean(f2b?.installed),
    running: Boolean(f2b?.running),
    supported: true,
    summary: '实时监控 SSH 密码爆破与 Nginx 异常认证扫描，自动联动 ufw / firewalld / nftables / iptables 动态封禁攻击 IP。',
    metaTag: f2b?.installed ? `封禁中 ${f2b.banned_ips?.length || 0} 个 IP` : undefined
  })

  // 4.5 ECS Server Benchmark & Diagnostic Plugin (oneclickvirt/ecs)
  const ecs = ecsState.value
  list.push({
    key: 'ecs',
    kind: 'ecs',
    category: 'ops',
    icon: 'sparkles',
    tone: 'amber',
    name: '融合怪主机综合测评',
    versionBadge: ecs?.version ? `v${ecs.version}` : 'oneclickvirt/ecs',
    installed: Boolean(ecs?.installed),
    running: Boolean(ecs?.running),
    supported: ecs ? ecs.supported : true,
    summary: '集成 goecs 零依赖全栈服务器体检套件，一键测试硬件算力、FIO 随机 IO、流媒体/AI 解锁、IP 欺诈分与三网回程并生成智能诊断解读。',
    metaTag: ecs?.latest_report
      ? `最新 ${ecs.latest_report.grade} 级 (${ecs.latest_report.overall_score}分) · 归档 ${ecs.reports?.length || 1} 份`
      : ecs?.installed
        ? '支持四档测评与外部报告解读'
        : undefined
  })

  // 4.6 BBR & Kernel Network Optimizer Plugin
  const nopt = netoptState.value
  list.push({
    key: 'netopt',
    kind: 'netopt',
    category: 'ops',
    icon: 'wifi',
    tone: 'sky',
    name: 'BBR 与内核网络调优',
    versionBadge: nopt?.bbr_active ? 'BBR 已激活' : 'Linux 原生内核',
    installed: Boolean(nopt?.installed),
    running: Boolean(nopt?.bbr_active),
    supported: nopt ? nopt.supported && nopt.kernel_bbr_ready : true,
    unsupportedReason: nopt && !nopt.kernel_bbr_ready ? `内核版本 (${nopt.kernel_version}) 低于 4.9` : undefined,
    summary: '基于物理内存自适应计算 BDP 读写窗口与并发队列，内置跨境高延迟/高并发建站三档预设、业务端口冲突保护与调优前快照一键无损回滚。',
    metaTag: nopt?.current_cc
      ? `当前算法: ${nopt.current_cc} / ${nopt.current_qdisc || 'fq'}`
      : undefined
  })

  // 5. Docker Engine & Compose
  const dk = dockerState.value
  list.push({
    key: 'docker',
    kind: 'docker',
    category: 'container',
    icon: 'box',
    tone: 'sky',
    name: 'Docker Engine & Compose',
    versionBadge: dk?.engine?.server_version ? `v${dk.engine.server_version}` : 'Docker + Compose v2',
    installed: Boolean(dk?.installed),
    running: Boolean(dk?.running),
    supported: true,
    summary: '容器与 Compose 编排运行环境，安装后自动配置日志轮转与 live-restore，并点亮侧边栏容器工作台。',
    metaTag:
      dk?.installed && dk.engine
        ? `容器 ${dk.engine.containers_running}/${dk.engine.containers_total}`
        : undefined
  })

  // 6. YAML Recipe Apps (PostgreSQL, MariaDB, MySQL, Redis, Memcached & Custom Imported Recipes)
  for (const app of recipeApps.value) {
    let cat: 'database' | 'web' | 'security' | 'container' = 'database'
    if (app.category === 'security') cat = 'security'
    else if (app.category === 'web') cat = 'web'
    list.push({
      key: `recipe:${app.id}`,
      kind: 'recipe',
      category: cat,
      icon: app.category === 'cache' ? 'memory' : 'database',
      tone: app.category === 'cache' ? 'rose' : 'indigo',
      name: app.name,
      versionBadge: app.current_params?.db_version && app.current_params.db_version !== 'distro'
        ? `v${app.current_params.db_version}`
        : `v${app.version}`,
      installed: app.installed,
      running: app.running,
      supported: app.supported,
      unsupportedReason: app.unsupported_reason,
      summary: app.description || '基于声明式 YAML 配方安装与托管，支持参数热渲染与失败逆序自动回滚。',
      metaTag: app.installed && app.current_params?.port ? `端口 ${app.current_params.port}` : undefined,
      rawApp: app
    })
  }

  return list
})

const filteredCards = computed(() => {
  const q = searchQuery.value.trim().toLowerCase()
  return storeCards.value.filter((item) => {
    if (activeCategory.value === 'installed' && !item.installed) return false
    if (
      activeCategory.value !== 'all' &&
      activeCategory.value !== 'installed' &&
      item.category !== activeCategory.value
    ) {
      return false
    }
    if (q) {
      return (
        item.name.toLowerCase().includes(q) ||
        item.key.toLowerCase().includes(q) ||
        item.summary.toLowerCase().includes(q)
      )
    }
    return true
  })
})

const installedTotalCount = computed(() => storeCards.value.filter((c) => c.installed).length)

const categoryTabs = computed<Array<{ key: StoreCategory; label: string; count: number }>>(() => {
  const all = storeCards.value
  return [
    { key: 'all', label: '全部', count: all.length },
    { key: 'installed', label: '已安装', count: installedTotalCount.value },
    { key: 'web', label: 'Web 与运行时', count: all.filter((c) => c.category === 'web').length },
    { key: 'database', label: '数据库与缓存', count: all.filter((c) => c.category === 'database').length },
    { key: 'container', label: '容器编排', count: all.filter((c) => c.category === 'container').length },
    { key: 'security', label: '安全防护', count: all.filter((c) => c.category === 'security').length },
    { key: 'ops', label: '测评与调优', count: all.filter((c) => c.category === 'ops').length }
  ]
})

// --- Actions: Web Server (Nginx / Caddy Versioned Install & Switch) ---
const showWebInstallModal = ref(false)
const targetWebEngine = ref<'nginx' | 'caddy'>('nginx')
const chosenWebVersion = ref('')
const dynamicCaddyVersions = ref<string[]>([])
const loadingCaddyReleases = ref(false)
const submittingWebInstall = ref(false)

const currentWebEngineOptions = computed<WebEngineVersionOption[]>(() => {
  const eng = webEngines.value.find((e) => e.id === targetWebEngine.value)
  const base = [...(eng?.version_options || [])]
  if (targetWebEngine.value === 'caddy' && dynamicCaddyVersions.value.length > 0) {
    const distroOnly = base.some((o) => o.source === 'github-release' && !o.supported)
    const existingVals = new Set(base.map((o) => o.value))
    const extra: WebEngineVersionOption[] = []
    for (const ver of dynamicCaddyVersions.value) {
      if (!existingVals.has(ver)) {
        extra.push({
          value: ver,
          label: `Caddy v${ver} (GitHub 官方 Release · SHA-512 校验直装)`,
          description: '在线拉取到的官方预编译稳定版本，下载后强制校验 checksums.txt SHA-512',
          source: 'github-release',
          recommended: false,
          supported: !distroOnly,
          reason: distroOnly ? '当前已开启仅使用发行版自带源 (distro_only) 策略' : undefined
        })
      }
    }
    if (extra.length > 0) {
      const distroIdx = base.findIndex((o) => o.value === 'distro')
      if (distroIdx >= 0) {
        base.splice(distroIdx, 0, ...extra)
      } else {
        base.push(...extra)
      }
    }
  }
  return base
})

async function openWebEngineInstallModal(engine: 'nginx' | 'caddy') {
  targetWebEngine.value = engine
  const opts = webEngines.value.find((e) => e.id === engine)?.version_options || []
  const rec = opts.find((o) => o.recommended && o.supported) || opts.find((o) => o.supported)
  chosenWebVersion.value = rec?.value || 'distro'
  showWebInstallModal.value = true

  if (engine === 'caddy' && dynamicCaddyVersions.value.length === 0) {
    loadingCaddyReleases.value = true
    try {
      const res = await apiRequest<{ online: boolean; versions: string[] }>('/nodes/local/webserver/caddy/releases')
      dynamicCaddyVersions.value = res.versions || []
    } catch {
      // fallback to built-in options
    } finally {
      loadingCaddyReleases.value = false
    }
  }
}

async function submitInstallWebEngine() {
  if (!chosenWebVersion.value) {
    message.warning('请选择要安装的版本')
    return
  }
  submittingWebInstall.value = true
  try {
    const res = await apiRequest<{ task_id: string }>('/nodes/local/webserver/install', {
      method: 'POST',
      body: JSON.stringify({
        engine: targetWebEngine.value,
        version: chosenWebVersion.value
      })
    })
    showWebInstallModal.value = false
    watchTask(res.task_id)
  } catch (err: any) {
    message.error(err?.message || `提交安装 ${targetWebEngine.value} 任务失败`)
  } finally {
    submittingWebInstall.value = false
  }
}

async function uninstallWebEngine(engine: 'nginx' | 'caddy') {
  try {
    const res = await apiRequest<{ task_id: string }>(`/nodes/local/webserver/${engine}`, {
      method: 'DELETE'
    })
    watchTask(res.task_id)
  } catch (err: any) {
    message.error(err?.message || `卸载 ${engine} 失败`)
  }
}

async function switchActiveWebEngine(engine: 'nginx' | 'caddy') {
  try {
    await apiRequest('/nodes/local/webserver/select', {
      method: 'POST',
      body: JSON.stringify({ engine })
    })
    message.success(`已切换当前活动 Web 引擎为 ${engine.toUpperCase()}`)
    await loadAllCatalog()
  } catch (err: any) {
    message.error(err?.message || '切换 Web 引擎失败')
  }
}

// --- Actions: FTP (vsftpd) ---
async function installFTP() {
  try {
    const res = await apiRequest<{ task_id: string }>('/nodes/local/ftp/install', {
      method: 'POST',
      body: JSON.stringify({})
    })
    watchTask(res.task_id)
  } catch (err: any) {
    message.error(err?.message || '安装 FTP 服务失败')
  }
}

async function uninstallFTP() {
  try {
    const res = await apiRequest<{ task_id: string }>('/nodes/local/ftp', {
      method: 'DELETE'
    })
    watchTask(res.task_id)
  } catch (err: any) {
    message.error(err?.message || '卸载 FTP 服务失败')
  }
}

// --- Actions: Fail2ban ---
async function installFail2ban(acceptRepos: string[] = []) {
  try {
    const res = await apiRequest<{ task_id: string }>('/nodes/local/fail2ban/install', {
      method: 'POST',
      body: JSON.stringify({ accept_repos: acceptRepos })
    })
    watchTask(res.task_id)
  } catch (err: any) {
    if (promptRepoConsentIfNeeded(err, (repoId) => installFail2ban([repoId]))) return
    message.error(err?.message || '安装 Fail2ban 失败')
  }
}

async function uninstallFail2ban() {
  try {
    const res = await apiRequest<{ task_id: string }>('/nodes/local/fail2ban', {
      method: 'DELETE'
    })
    watchTask(res.task_id)
  } catch (err: any) {
    message.error(err?.message || '卸载 Fail2ban 失败')
  }
}

// --- Actions: ECS Server Benchmark (oneclickvirt/ecs) ---
async function installECS() {
  try {
    const res = await apiRequest<{ task_id: string }>('/nodes/local/ecs/install', {
      method: 'POST',
      body: JSON.stringify({ mirror: 'auto' })
    })
    watchTask(res.task_id)
  } catch (err: any) {
    message.error(err?.message || '安装融合怪测评插件失败')
  }
}

async function uninstallECS() {
  try {
    const res = await apiRequest<{ task_id: string }>('/nodes/local/ecs', {
      method: 'DELETE'
    })
    watchTask(res.task_id)
  } catch (err: any) {
    message.error(err?.message || '卸载融合怪测评插件失败')
  }
}

// --- Actions: BBR & Kernel Network Optimizer ---
async function installNetOpt() {
  try {
    await apiRequest('/nodes/local/netopt/install', {
      method: 'POST',
      body: JSON.stringify({})
    })
    message.success('已启用 BBR 与内核网络调优插件并备份当前内核初始快照')
    await loadAllCatalog()
    emit('plugins-changed')
    emit('open-module', 'netopt')
  } catch (err: any) {
    message.error(err?.message || '启用网络调优插件失败')
  }
}

async function uninstallNetOpt() {
  try {
    await apiRequest('/nodes/local/netopt', { method: 'DELETE' })
    message.success('已卸载网络调优插件并还原系统初始默认参数')
    await loadAllCatalog()
    emit('plugins-changed')
  } catch (err: any) {
    message.error(err?.message || '卸载网络调优插件失败')
  }
}

// --- Actions: Docker Modal ---
const showDockerInstallModal = ref(false)
const dockerInstallSource = ref('docker-ce')
const dockerMirrorsText = ref('')
const submittingDocker = ref(false)

function openDockerInstallModal() {
  const sources = dockerState.value?.install_sources || []
  const rec = sources.find((s) => s.recommended) || sources[0]
  dockerInstallSource.value = rec?.value || 'distro'
  dockerMirrorsText.value = (dockerState.value?.daemon_config?.registry_mirrors || []).join('\n')
  showDockerInstallModal.value = true
}

async function submitInstallDocker() {
  submittingDocker.value = true
  try {
    const mirrors = dockerMirrorsText.value
      .split('\n')
      .map((s) => s.trim())
      .filter(Boolean)
    const res = await apiRequest<{ task_id: string }>('/nodes/local/docker/install', {
      method: 'POST',
      body: JSON.stringify({
        source: dockerInstallSource.value,
        registry_mirrors: mirrors,
        accept_repos: ['docker-ce']
      })
    })
    showDockerInstallModal.value = false
    watchTask(res.task_id)
  } catch (err: any) {
    message.error(err?.message || '安装 Docker 失败')
  } finally {
    submittingDocker.value = false
  }
}

async function uninstallDocker() {
  try {
    const res = await apiRequest<{ task_id: string }>('/nodes/local/docker', {
      method: 'DELETE'
    })
    watchTask(res.task_id)
  } catch (err: any) {
    message.error(err?.message || '卸载 Docker 失败')
  }
}

// --- Actions: PHP Multi-version Picker Modal ---
const showPHPModal = ref(false)

async function installPHPVersion(item: PHPVersionItem, acceptRepos: string[] = []) {
  try {
    const res = await apiRequest<{ task_id: string }>(`/nodes/local/php/${item.version}/install`, {
      method: 'POST',
      body: JSON.stringify({ accept_repos: acceptRepos })
    })
    showPHPModal.value = false
    watchTask(res.task_id)
  } catch (err: any) {
    if (promptRepoConsentIfNeeded(err, (repoId) => installPHPVersion(item, [...acceptRepos, repoId]))) return
    message.error(err?.message || `安装 PHP ${item.version} 失败`)
  }
}

async function uninstallPHPVersion(item: PHPVersionItem) {
  try {
    const res = await apiRequest<{ task_id: string }>(`/nodes/local/php/${item.version}`, {
      method: 'DELETE'
    })
    showPHPModal.value = false
    watchTask(res.task_id)
  } catch (err: any) {
    message.error(err?.message || `卸载 PHP ${item.version} 失败`)
  }
}

// --- Actions: Java / Python Runtime Modal ---
const showRuntimeModal = ref(false)
const runtimeLang = ref<'java' | 'python'>('java')
const adoptiumCatalog = ref<AdoptiumReleaseCatalog | null>(null)
const selectedAdoptiumVer = ref(21)
const selectedAdoptiumImage = ref<'jdk' | 'jre'>('jdk')
const submittingRuntime = ref(false)

async function openRuntimeModal(lang: 'java' | 'python') {
  runtimeLang.value = lang
  showRuntimeModal.value = true
  if (lang === 'java' && !adoptiumCatalog.value) {
    try {
      const cat = await apiRequest<AdoptiumReleaseCatalog>('/nodes/local/runtimes/adoptium/releases')
      adoptiumCatalog.value = cat
      if (cat.most_recent_lts) selectedAdoptiumVer.value = cat.most_recent_lts
    } catch {
      // ignore offline
    }
  }
}

async function installAdoptiumJava() {
  submittingRuntime.value = true
  try {
    const res = await apiRequest<{ task_id: string }>('/nodes/local/runtimes/install', {
      method: 'POST',
      body: JSON.stringify({
        mode: 'adoptium',
        lang: 'java',
        feature_version: selectedAdoptiumVer.value,
        image_type: selectedAdoptiumImage.value
      })
    })
    showRuntimeModal.value = false
    watchTask(res.task_id)
  } catch (err: any) {
    message.error(err?.message || '提交 Temurin Java 安装任务失败')
  } finally {
    submittingRuntime.value = false
  }
}

async function installOSRuntimePkg(opt: AvailableOSPackageOption) {
  submittingRuntime.value = true
  try {
    const res = await apiRequest<{ task_id: string }>('/nodes/local/runtimes/install', {
      method: 'POST',
      body: JSON.stringify({
        mode: 'pkg',
        lang: opt.lang,
        version: opt.version,
        packages: opt.packages
      })
    })
    showRuntimeModal.value = false
    watchTask(res.task_id)
  } catch (err: any) {
    message.error(err?.message || '提交系统运行时安装任务失败')
  } finally {
    submittingRuntime.value = false
  }
}

async function removeManagedRuntime(id: string) {
  try {
    await apiRequest(`/nodes/local/runtimes/${encodeURIComponent(id)}`, { method: 'DELETE' })
    message.success('运行时已移除')
    await loadAllCatalog()
    emit('plugins-changed')
  } catch (err: any) {
    message.error(err?.message || '移除运行时失败')
  }
}

// --- Actions: YAML Recipe Apps (Install / Config / Secrets / Service / Uninstall / Import) ---
const showAppModal = ref(false)
const editingAppMode = ref<'install' | 'config'>('install')
const activeApp = ref<AppCatalogItem | null>(null)
const appFormParams = ref<Record<string, string>>({})
const savingApp = ref(false)

const showSecretsModal = ref(false)
const revealedAppTitle = ref('')
const revealedSecrets = ref<Record<string, string>>({})

const showUninstallAppModal = ref(false)
const uninstallTargetApp = ref<AppCatalogItem | null>(null)
const uninstallPurgeData = ref(false)

const showImportRecipeModal = ref(false)
const customRecipeYAML = ref('')
const customTemplateContent = ref('')
const importingRecipe = ref(false)

function openRecipeModal(app: AppCatalogItem, mode: 'install' | 'config') {
  activeApp.value = app
  editingAppMode.value = mode
  const form: Record<string, string> = {}
  for (const p of app.params || []) {
    form[p.key] = app.current_params?.[p.key] ?? p.default ?? ''
  }
  appFormParams.value = form
  showAppModal.value = true
}

async function submitRecipeForm(acceptRepos: string[] = []) {
  if (!activeApp.value) return
  const targetApp = activeApp.value
  savingApp.value = true
  try {
    if (editingAppMode.value === 'install') {
      const res = await apiRequest<{ task_id: string }>(`/nodes/local/apps/${targetApp.id}/install`, {
        method: 'POST',
        body: JSON.stringify({
          params: appFormParams.value,
          accept_repos: acceptRepos
        })
      })
      showAppModal.value = false
      watchTask(res.task_id)
    } else {
      await apiRequest(`/nodes/local/apps/${targetApp.id}/config`, {
        method: 'PUT',
        body: JSON.stringify({ params: appFormParams.value })
      })
      showAppModal.value = false
      message.success(`${targetApp.name} 配置已重新渲染并生效`)
      await loadAllCatalog()
    }
  } catch (err: any) {
    if (promptRepoConsentIfNeeded(err, (repoId) => submitRecipeForm([...acceptRepos, repoId]))) return
    message.error(err?.message || '操作失败')
  } finally {
    savingApp.value = false
  }
}

async function revealRecipeSecrets(app: AppCatalogItem) {
  try {
    const res = await apiRequest<{ secrets: Record<string, string> }>(`/nodes/local/apps/${app.id}/secrets`)
    revealedAppTitle.value = `${app.name} 初始凭据密钥`
    revealedSecrets.value = res.secrets || {}
    showSecretsModal.value = true
  } catch (err: any) {
    message.error(err?.message || '解密查看凭据失败')
  }
}

async function recipeServiceAction(app: AppCatalogItem, action: 'start' | 'stop' | 'restart') {
  try {
    await apiRequest(`/nodes/local/apps/${app.id}/service/${action}`, { method: 'POST' })
    message.success(`${app.name} 执行 ${action} 成功`)
    await loadAllCatalog()
  } catch (err: any) {
    message.error(err?.message || '服务操作失败')
  }
}

function openUninstallRecipeModal(app: AppCatalogItem) {
  uninstallTargetApp.value = app
  uninstallPurgeData.value = false
  showUninstallAppModal.value = true
}

async function confirmUninstallRecipe() {
  if (!uninstallTargetApp.value) return
  const app = uninstallTargetApp.value
  showUninstallAppModal.value = false
  try {
    const q = uninstallPurgeData.value ? '?purge_data=true' : ''
    const res = await apiRequest<{ task_id: string }>(`/nodes/local/apps/${app.id}${q}`, {
      method: 'DELETE'
    })
    watchTask(res.task_id)
  } catch (err: any) {
    message.error(err?.message || '提交卸载任务失败')
  }
}

async function submitImportRecipe() {
  if (!customRecipeYAML.value.trim()) {
    message.warning('请粘贴插件 YAML 配方内容')
    return
  }
  importingRecipe.value = true
  try {
    await apiRequest('/nodes/local/apps/recipes/import', {
      method: 'POST',
      body: JSON.stringify({
        recipe_yaml: customRecipeYAML.value,
        template_content: customTemplateContent.value
      })
    })
    showImportRecipeModal.value = false
    customRecipeYAML.value = ''
    customTemplateContent.value = ''
    message.success('自定义插件配方导入成功')
    await loadAllCatalog()
  } catch (err: any) {
    message.error(err?.message || '导入配方失败')
  } finally {
    importingRecipe.value = false
  }
}

onMounted(() => {
  loadAllCatalog()
})

onUnmounted(() => {
  if (taskPollTimer) window.clearInterval(taskPollTimer)
})
</script>

<template>
  <div class="zp-page">
    <PageHeader
      icon="store"
      tone="indigo"
      title="插件商店"
      subtitle="按需安装 Web 引擎、多版本运行时、数据库、容器与安全防护组件；未装组件不占内存与侧边栏，安装后自动点亮"
    >
      <template #extra>
        <n-button size="small" secondary @click="showImportRecipeModal = true">+ 导入自定义 YAML 插件</n-button>
        <n-button size="small" @click="loadAllCatalog" :loading="loading">刷新</n-button>
      </template>
    </PageHeader>

    <n-card size="small">
      <div v-if="!catalogVisible" role="status">正在加载插件目录…</div>
      <n-alert v-if="status.recipe === 'error'" type="warning">插件配方目录加载失败，列表可能不完整。请点击刷新重试。</n-alert>
      <div v-if="catalogVisible" class="store-filter-bar">
        <div class="store-cat-pills" role="tablist" aria-label="插件分类">
          <button
            v-for="cat in categoryTabs"
            :key="cat.key"
            type="button"
            role="tab"
            class="store-cat-pill"
            :class="{ 'is-active': activeCategory === cat.key }"
            :aria-selected="activeCategory === cat.key"
            @click="activeCategory = cat.key"
          >
            <span>{{ cat.label }}</span>
            <span class="store-cat-count zp-tabular">{{ cat.count }}</span>
          </button>
        </div>

        <n-input
          v-model:value="searchQuery"
          size="small"
          clearable
          placeholder="搜索插件名称或用途（如 fail2ban / nginx / redis）..."
          style="width: 265px"
        />
      </div>

      <div v-if="catalogVisible && filteredCards.length === 0 && !loading" style="padding: 36px 0; text-align: center; color: var(--zp-text-muted)">
        当前分类下暂无匹配的插件条目
      </div>

      <n-grid v-else-if="catalogVisible" cols="1 m:2 l:3" responsive="screen" :x-gap="13" :y-gap="13" style="margin-top: 4px">
        <n-gi v-for="card in filteredCards" :key="card.key">
          <div class="plugin-card" :class="{ 'is-installed': card.installed, 'is-unsupported': !card.supported }">
            <div class="plugin-card-head">
              <div class="plugin-card-title-wrap">
                <span class="plugin-icon" :class="`is-${card.tone}`">
                  <ZpIcon :name="card.icon" :size="19" />
                </span>
                <div>
                  <div style="display: flex; align-items: center; gap: 6px; flex-wrap: wrap">
                    <strong class="plugin-name">{{ card.name }}</strong>
                    <n-tag size="tiny" :bordered="false">{{ card.versionBadge }}</n-tag>
                  </div>
                  <div v-if="card.metaTag" class="plugin-meta">{{ card.metaTag }}</div>
                </div>
              </div>

              <div>
                <n-tag v-if="status[card.kind] !== 'ready'" size="small" :bordered="false">{{ status[card.kind] === 'error' ? '状态不可用' : '正在读取状态…' }}</n-tag>
                <n-tag v-else-if="!card.supported" size="small" type="error" :bordered="false">本系统不支持</n-tag>
                <n-tag v-else-if="card.installed && card.kind === 'ecs' && card.running" size="small" type="info" :bordered="false">
                  ● 测评中
                </n-tag>
                <n-tag v-else-if="card.installed && (card.kind === 'runtime' || card.kind === 'ecs' || card.kind === 'netopt')" size="small" type="success" :bordered="false">
                  {{ card.kind === 'netopt' && card.running ? '● BBR 运行中' : '● 已就绪' }}
                </n-tag>
                <n-tag v-else-if="card.installed && card.running" size="small" type="success" :bordered="false">
                  ● 运行中
                </n-tag>
                <n-tag v-else-if="card.installed" size="small" type="warning" :bordered="false">已安装</n-tag>
                <n-tag v-else size="small" :bordered="false">未安装</n-tag>
              </div>
            </div>

            <p class="plugin-desc">
              {{ !card.supported && card.unsupportedReason ? card.unsupportedReason : card.summary }}
            </p>

            <div v-if="status[card.kind] === 'ready'" class="plugin-card-foot">
              <!-- 1. Web Server (Nginx / Caddy) -->
              <template v-if="card.kind === 'webserver' && card.engineId">
                <template v-if="!card.installed">
                  <n-button size="small" type="primary" @click="openWebEngineInstallModal(card.engineId)">
                    选择版本安装
                  </n-button>
                </template>
                <template v-else>
                  <n-space :size="6" wrap>
                    <n-button size="small" type="primary" secondary @click="emit('open-module', 'websites')">
                      进入建站管理
                    </n-button>
                    <n-button
                      v-if="activeWebEngine !== card.engineId"
                      size="small"
                      secondary
                      @click="switchActiveWebEngine(card.engineId)"
                    >
                      设为活动引擎
                    </n-button>
                    <n-button size="small" quaternary @click="openWebEngineInstallModal(card.engineId)">
                      切换版本
                    </n-button>
                    <n-popconfirm @positive-click="uninstallWebEngine(card.engineId)">
                      <template #trigger>
                        <n-button size="small" type="error" quaternary>卸载</n-button>
                      </template>
                      确认卸载 {{ card.name }} 吗？（已保存的站点配置记录仍保留在面板数据库）
                    </n-popconfirm>
                  </n-space>
                </template>
              </template>

              <!-- 2. PHP Multi-version -->
              <template v-else-if="card.kind === 'php'">
                <n-space :size="6" wrap>
                  <n-button
                    v-if="card.installed"
                    size="small"
                    type="primary"
                    secondary
                    @click="emit('open-module', 'php')"
                  >
                    进入 PHP 管理
                  </n-button>
                  <n-button
                    size="small"
                    :type="card.installed ? 'default' : 'primary'"
                    :secondary="card.installed"
                    :disabled="!card.supported"
                    @click="showPHPModal = true"
                  >
                    {{ card.installed ? '增删 PHP 版本' : '选择版本安装' }}
                  </n-button>
                </n-space>
              </template>

              <!-- 3. Java / Python Runtimes -->
              <template v-else-if="card.kind === 'runtime' && card.lang">
                <n-space :size="6" wrap>
                  <n-button
                    size="small"
                    :type="card.installed ? 'default' : 'primary'"
                    :secondary="card.installed"
                    @click="openRuntimeModal(card.lang)"
                  >
                    {{ card.installed ? '管理 / 新增版本' : '安装运行时' }}
                  </n-button>
                  <n-button
                    v-if="card.installed"
                    size="small"
                    type="primary"
                    quaternary
                    @click="emit('open-module', 'websites')"
                  >
                    去部署项目
                  </n-button>
                </n-space>
              </template>

              <!-- 3.5 FTP Server -->
              <template v-else-if="card.kind === 'ftp'">
                <template v-if="!card.installed">
                  <n-button size="small" type="primary" @click="installFTP">一键安装</n-button>
                </template>
                <template v-else>
                  <n-space :size="6" wrap>
                    <n-button size="small" type="primary" secondary @click="emit('open-module', 'ftp')">
                      进入 FTP 管理
                    </n-button>
                    <n-popconfirm @positive-click="uninstallFTP">
                      <template #trigger>
                        <n-button size="small" type="error" quaternary>卸载</n-button>
                      </template>
                      确认停止并卸载 FTP 服务 (vsftpd) 吗？（已创建的账号记录与目录文件将保留）
                    </n-popconfirm>
                  </n-space>
                </template>
              </template>

              <!-- 4. Fail2ban -->
              <template v-else-if="card.kind === 'fail2ban'">
                <template v-if="!card.installed">
                  <n-button size="small" type="primary" @click="installFail2ban()">一键安装</n-button>
                </template>
                <template v-else>
                  <n-space :size="6" wrap>
                    <n-button size="small" type="primary" secondary @click="emit('open-module', 'fail2ban')">
                      进入防爆破管理
                    </n-button>
                    <n-popconfirm @positive-click="uninstallFail2ban">
                      <template #trigger>
                        <n-button size="small" type="error" quaternary>卸载</n-button>
                      </template>
                      确认停止并卸载 Fail2ban 防暴力破解插件吗？
                    </n-popconfirm>
                  </n-space>
                </template>
              </template>

              <!-- 4.5 ECS Benchmark -->
              <template v-else-if="card.kind === 'ecs'">
                <template v-if="!card.installed">
                  <n-space :size="6" wrap>
                    <n-button size="small" type="primary" :disabled="!card.supported" @click="installECS">
                      一键安装
                    </n-button>
                    <n-button size="small" secondary @click="emit('open-module', 'ecs')">
                      解读外部报告
                    </n-button>
                  </n-space>
                </template>
                <template v-else>
                  <n-space :size="6" wrap>
                    <n-button size="small" type="primary" secondary @click="emit('open-module', 'ecs')">
                      进入测评与解读
                    </n-button>
                    <n-popconfirm @positive-click="uninstallECS">
                      <template #trigger>
                        <n-button size="small" type="error" quaternary>卸载</n-button>
                      </template>
                      确认卸载融合怪主机综合测评引擎吗？（已归档的测评解读报告将保留）
                    </n-popconfirm>
                  </n-space>
                </template>
              </template>

              <!-- 4.6 BBR & Kernel Network Optimizer -->
              <template v-else-if="card.kind === 'netopt'">
                <template v-if="!card.installed">
                  <n-button size="small" type="primary" :disabled="!card.supported" @click="installNetOpt">
                    一键启用并调优
                  </n-button>
                </template>
                <template v-else>
                  <n-space :size="6" wrap>
                    <n-button size="small" type="primary" secondary @click="emit('open-module', 'netopt')">
                      进入网络调优
                    </n-button>
                    <n-popconfirm @positive-click="uninstallNetOpt">
                      <template #trigger>
                        <n-button size="small" type="error" quaternary>卸载并还原</n-button>
                      </template>
                      确认卸载网络调优插件并将内核网络参数恢复为调优前初始基线吗？
                    </n-popconfirm>
                  </n-space>
                </template>
              </template>

              <!-- 5. Docker -->
              <template v-else-if="card.kind === 'docker'">
                <template v-if="!card.installed">
                  <n-button size="small" type="primary" @click="openDockerInstallModal">安装 Docker</n-button>
                </template>
                <template v-else>
                  <n-space :size="6" wrap>
                    <n-button size="small" type="primary" secondary @click="emit('open-module', 'docker')">
                      进入容器管理
                    </n-button>
                    <n-popconfirm @positive-click="uninstallDocker">
                      <template #trigger>
                        <n-button size="small" type="error" quaternary>卸载</n-button>
                      </template>
                      确认停止并卸载 Docker Engine 吗？（默认保留 /var/lib/docker 数据卷）
                    </n-popconfirm>
                  </n-space>
                </template>
              </template>

              <!-- 6. YAML Recipe Apps (Databases, Redis, Memcached, Custom) -->
              <template v-else-if="card.kind === 'recipe' && card.rawApp">
                <template v-if="!card.installed">
                  <n-button
                    size="small"
                    type="primary"
                    :disabled="!card.supported"
                    @click="openRecipeModal(card.rawApp, 'install')"
                  >
                    配置并安装
                  </n-button>
                </template>
                <template v-else>
                  <n-space :size="6" wrap>
                    <n-button
                      v-if="['mysql', 'mariadb', 'postgresql', 'redis'].includes(card.rawApp.id)"
                      size="small"
                      type="primary"
                      secondary
                      @click="emit('open-module', 'databases')"
                    >
                      进入数据库管理
                    </n-button>
                    <n-button size="small" secondary @click="openRecipeModal(card.rawApp, 'config')">参数</n-button>
                    <n-button
                      v-if="card.rawApp.params?.some((p) => p.secret)"
                      size="small"
                      quaternary
                      @click="revealRecipeSecrets(card.rawApp)"
                    >
                      密钥
                    </n-button>
                    <n-button
                      v-if="!card.running"
                      size="small"
                      type="success"
                      quaternary
                      @click="recipeServiceAction(card.rawApp, 'start')"
                    >
                      启动
                    </n-button>
                    <n-button
                      v-else
                      size="small"
                      quaternary
                      @click="recipeServiceAction(card.rawApp, 'restart')"
                    >
                      重启
                    </n-button>
                    <n-button size="small" type="error" quaternary @click="openUninstallRecipeModal(card.rawApp)">
                      卸载
                    </n-button>
                  </n-space>
                </template>
              </template>
            </div>
          </div>
        </n-gi>
      </n-grid>
    </n-card>

    <!-- Nginx / Caddy Version Selection Modal -->
    <n-modal
      v-model:show="showWebInstallModal"
      preset="card"
      :title="`选择 ${targetWebEngine === 'nginx' ? 'Nginx' : 'Caddy'} 安装版本`"
      style="max-width: 620px"
      :mask-closable="false"
    >
      <n-space vertical :size="10">
        <div
          v-if="targetWebEngine === 'caddy' && loadingCaddyReleases"
          style="font-size: 12px; color: var(--zp-text-muted)"
        >
          正在同步 GitHub 官方最新 Caddy Release 版本列表...
        </div>

        <button
          v-for="opt in currentWebEngineOptions"
          :key="opt.value"
          type="button"
          class="web-ver-card"
          :class="{
            'is-selected': chosenWebVersion === opt.value,
            'is-disabled': !opt.supported
          }"
          :disabled="!opt.supported"
          @click="opt.supported && (chosenWebVersion = opt.value)"
        >
          <div style="display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap">
            <div style="display: flex; align-items: center; gap: 7px; flex-wrap: wrap">
              <strong style="font-size: 13.5px">{{ opt.label }}</strong>
              <n-tag v-if="opt.recommended && opt.supported" size="tiny" type="success" :bordered="false">
                推荐
              </n-tag>
            </div>
            <n-tag size="tiny" :type="opt.supported ? 'info' : 'error'" :bordered="false">
              {{
                !opt.supported
                  ? '不可选'
                  : opt.source === 'vendor'
                    ? 'L2 官方源'
                    : opt.source === 'github-release'
                      ? 'SHA-512 校验直装'
                      : opt.source === 'module'
                        ? 'L1 模块流'
                        : 'L1 系统源'
              }}
            </n-tag>
          </div>
          <div style="font-size: 12px; color: var(--zp-text-secondary); margin-top: 4px; line-height: 1.45">
            {{ !opt.supported && opt.reason ? opt.reason : opt.description }}
          </div>
        </button>

        <n-space justify="end" style="margin-top: 4px">
          <n-button @click="showWebInstallModal = false">取消</n-button>
          <n-button type="primary" :loading="submittingWebInstall" @click="submitInstallWebEngine">
            立即安装所选版本
          </n-button>
        </n-space>
      </n-space>
    </n-modal>

    <!-- PHP Multi-Version Install / Uninstall Modal -->
    <n-modal v-model:show="showPHPModal" preset="card" title="PHP 多版本运行时选装 (7.4 – 8.4)" style="max-width: 620px" :mask-closable="false">
      <n-space vertical :size="10">
        <n-alert v-if="phpData?.alpine_notice" type="info">
          Alpine Linux 使用官方 community 仓库原生的并存包，仅支持当前发行版仓库提供的 PHP 版本。
        </n-alert>
        <div
          v-for="item in phpData?.items || []"
          :key="item.version"
          style="display: flex; justify-content: space-between; align-items: center; gap: 10px; padding: 10px 12px; border-radius: 9px; background: var(--zp-bg-elevated); border: 1px solid var(--zp-border)"
        >
          <div>
            <div style="display: flex; align-items: center; gap: 8px">
              <strong>{{ item.display_name || `PHP ${item.version}` }}</strong>
              <n-tag v-if="item.installed" size="tiny" type="success" :bordered="false">已安装</n-tag>
              <n-tag v-else-if="!item.supported" size="tiny" type="error" :bordered="false">不支持</n-tag>
            </div>
            <div style="font-size: 12px; color: var(--zp-text-muted); margin-top: 2px">
              {{ !item.supported ? item.unsupported_reason : `FPM 服务: ${item.fpm_service}` }}
            </div>
          </div>
          <div>
            <n-button
              v-if="!item.installed"
              size="small"
              type="primary"
              :disabled="!item.supported"
              @click="installPHPVersion(item)"
            >
              安装
            </n-button>
            <n-popconfirm v-else @positive-click="uninstallPHPVersion(item)">
              <template #trigger>
                <n-button size="small" type="error" secondary :disabled="item.site_count > 0">
                  {{ item.site_count > 0 ? `${item.site_count} 站点使用中` : '卸载' }}
                </n-button>
              </template>
              确认卸载 PHP {{ item.version }} 吗？
            </n-popconfirm>
          </div>
        </div>
      </n-space>
    </n-modal>

    <!-- Java / Python Runtime Install & Manage Modal -->
    <n-modal
      v-model:show="showRuntimeModal"
      preset="card"
      :title="runtimeLang === 'java' ? 'Java 运行时 (JDK / JRE) 安装与管理' : 'Python 运行时安装与管理'"
      style="max-width: 640px"
      :mask-closable="false"
    >
      <n-space vertical :size="12">
        <div v-if="runtimeLang === 'java'" style="padding: 12px; border-radius: 9px; background: var(--zp-bg-elevated); border: 1px solid var(--zp-border)">
          <div style="font-weight: 600; margin-bottom: 8px">Eclipse Adoptium (Temurin) 官方二进制在线直装（推荐）</div>
          <n-space align="center" wrap>
            <n-select
              v-model:value="selectedAdoptiumVer"
              size="small"
              style="width: 155px"
              :options="
                (adoptiumCatalog?.releases?.length ? adoptiumCatalog.releases : [21, 17, 11, 8]).map((v) => ({
                  label: `Java ${v}${adoptiumCatalog?.lts_releases?.includes(v) || [8, 11, 17, 21].includes(v) ? ' (LTS)' : ''}`,
                  value: v
                }))
              "
            />
            <n-select
              v-model:value="selectedAdoptiumImage"
              size="small"
              style="width: 135px"
              :options="[
                { label: 'JDK (完整开发包)', value: 'jdk' },
                { label: 'JRE (精简运行包)', value: 'jre' }
              ]"
            />
            <n-button size="small" type="primary" :loading="submittingRuntime" @click="installAdoptiumJava">
              下载并校验安装
            </n-button>
          </n-space>
        </div>

        <div>
          <div style="font-weight: 600; font-size: 13px; margin-bottom: 6px">发行版系统软件源可装版本：</div>
          <div
            v-if="
              (runtimeLang === 'java' ? runtimesData?.os_java_packages : runtimesData?.os_python_packages)?.length === 0
            "
            style="font-size: 12px; color: var(--zp-text-muted)"
          >
            当前系统源暂无额外可装条目
          </div>
          <n-space v-else vertical :size="6">
            <div
              v-for="opt in runtimeLang === 'java' ? runtimesData?.os_java_packages : runtimesData?.os_python_packages"
              :key="opt.label"
              style="display: flex; justify-content: space-between; align-items: center; padding: 8px 10px; border-radius: 8px; background: var(--zp-bg-elevated); border: 1px solid var(--zp-border)"
            >
              <span style="font-size: 13px">{{ opt.label }}</span>
              <n-button size="tiny" type="primary" secondary :loading="submittingRuntime" @click="installOSRuntimePkg(opt)">
                安装
              </n-button>
            </div>
          </n-space>
        </div>

        <div>
          <div style="font-weight: 600; font-size: 13px; margin-bottom: 6px">本机已就绪运行时列表：</div>
          <div
            v-if="(runtimeLang === 'java' ? runtimesData?.java_runtimes : runtimesData?.python_runtimes)?.length === 0"
            style="font-size: 12px; color: var(--zp-text-muted)"
          >
            尚未检测到已安装的 {{ runtimeLang === 'java' ? 'Java' : 'Python' }} 环境
          </div>
          <n-space v-else vertical :size="6">
            <div
              v-for="rt in runtimeLang === 'java' ? runtimesData?.java_runtimes : runtimesData?.python_runtimes"
              :key="rt.id"
              style="display: flex; justify-content: space-between; align-items: center; padding: 8px 10px; border-radius: 8px; background: var(--zp-bg-elevated); border: 1px solid var(--zp-border)"
            >
              <div>
                <strong style="font-size: 13px">{{ rt.label }}</strong>
                <div style="font-size: 11.5px; color: var(--zp-text-muted)"><code>{{ rt.binary }}</code></div>
              </div>
              <n-button
                v-if="rt.removable"
                size="tiny"
                type="error"
                quaternary
                :disabled="rt.site_count > 0"
                @click="removeManagedRuntime(rt.id)"
              >
                移除
              </n-button>
            </div>
          </n-space>
        </div>
      </n-space>
    </n-modal>

    <!-- Docker Install Modal -->
    <n-modal v-model:show="showDockerInstallModal" preset="card" title="安装 Docker Engine 与 Compose" style="max-width: 540px" :mask-closable="false">
      <n-space vertical :size="12">
        <div>
          <div style="font-size: 12px; margin-bottom: 4px">选择安装软件源：</div>
          <n-select
            v-model:value="dockerInstallSource"
            :options="
              (dockerState?.install_sources || [{ value: 'distro', label: '系统官方仓库', recommended: true }]).map(
                (s) => ({ label: s.label, value: s.value })
              )
            "
          />
        </div>
        <div>
          <div style="font-size: 12px; margin-bottom: 4px">Registry 镜像加速源（选填，每行一个 https:// 地址）：</div>
          <n-input
            v-model:value="dockerMirrorsText"
            type="textarea"
            :rows="3"
            placeholder="https://mirror.example.com"
          />
        </div>
        <n-space justify="end">
          <n-button @click="showDockerInstallModal = false">取消</n-button>
          <n-button type="primary" :loading="submittingDocker" @click="submitInstallDocker">立即安装并启用</n-button>
        </n-space>
      </n-space>
    </n-modal>

    <!-- YAML Recipe Install / Config Modal -->
    <n-modal
      v-model:show="showAppModal"
      preset="card"
      :title="editingAppMode === 'install' ? `安装 ${activeApp?.name || ''}` : `参数配置 · ${activeApp?.name || ''}`"
      style="max-width: 540px"
      :mask-closable="false"
    >
      <n-form v-if="activeApp" label-placement="left" label-width="140" size="small">
        <n-form-item v-for="param in activeApp.params" :key="param.key" :label="param.label || param.key">
          <n-select
            v-if="param.options && param.options.length > 0"
            v-model:value="appFormParams[param.key]"
            :disabled="editingAppMode === 'config' && param.immutable"
            :options="param.options"
          />
          <n-input
            v-else
            v-model:value="appFormParams[param.key]"
            :type="param.secret ? 'password' : 'text'"
            show-password-on="click"
            :disabled="editingAppMode === 'config' && param.immutable"
            :placeholder="param.generate ? '留空自动生成高强度随机密钥' : param.default"
          />
        </n-form-item>
        <n-space justify="end">
          <n-button @click="showAppModal = false">取消</n-button>
          <n-button type="primary" :loading="savingApp" @click="submitRecipeForm()">
            {{ editingAppMode === 'install' ? '开始安装' : '保存并重渲染配置' }}
          </n-button>
        </n-space>
      </n-form>
    </n-modal>

    <!-- Recipe Secrets Modal -->
    <n-modal v-model:show="showSecretsModal" preset="card" :title="revealedAppTitle" style="max-width: 460px" :mask-closable="false">
      <n-space vertical :size="8">
        <div
          v-for="(val, key) in revealedSecrets"
          :key="key"
          style="display: flex; justify-content: space-between; align-items: center; padding: 8px 10px; border-radius: 8px; background: var(--zp-bg-elevated)"
        >
          <span style="font-size: 12.5px; color: var(--zp-text-secondary)">{{ key }}</span>
          <code>{{ val }}</code>
        </div>
      </n-space>
    </n-modal>

    <!-- Uninstall Recipe App Modal -->
    <n-modal
      v-model:show="showUninstallAppModal"
      preset="card"
      :title="`卸载 ${uninstallTargetApp?.name || ''}`"
      style="max-width: 460px"
      :mask-closable="false"
    >
      <n-space vertical :size="12">
        <div>确认停止并卸载 <strong>{{ uninstallTargetApp?.name }}</strong> 软件包与服务吗？</div>
        <div style="display: flex; align-items: center; gap: 8px">
          <n-switch v-model:value="uninstallPurgeData" />
          <span style="font-size: 12.5px; color: var(--zp-rose)">同时彻底删除底层数据库/缓存数据目录（不可恢复）</span>
        </div>
        <n-space justify="end">
          <n-button @click="showUninstallAppModal = false">取消</n-button>
          <n-button type="error" @click="confirmUninstallRecipe">确认卸载</n-button>
        </n-space>
      </n-space>
    </n-modal>

    <!-- Import Custom YAML Plugin Recipe Modal -->
    <n-modal v-model:show="showImportRecipeModal" preset="card" title="导入自定义 YAML 插件配方" style="max-width: 600px" :mask-closable="false">
      <n-space vertical :size="12">
        <div>
          <div style="font-size: 12px; margin-bottom: 4px">插件配方 YAML 定义：</div>
          <n-input v-model:value="customRecipeYAML" type="textarea" :rows="8" placeholder="id: my-plugin&#10;name: My Plugin..." />
        </div>
        <div>
          <div style="font-size: 12px; margin-bottom: 4px">配套配置模板 (.tmpl，选填)：</div>
          <n-input v-model:value="customTemplateContent" type="textarea" :rows="4" placeholder="可选 Go text/template 配置模板" />
        </div>
        <n-space justify="end">
          <n-button @click="showImportRecipeModal = false">取消</n-button>
          <n-button type="primary" :loading="importingRecipe" @click="submitImportRecipe">导入到插件商店</n-button>
        </n-space>
      </n-space>
    </n-modal>

    <!-- L3 Community Repository Consent Modal -->
    <n-modal v-model:show="showConsentModal" preset="card" title="第三方社区软件源信任授权 (L3)" style="max-width: 500px" :mask-closable="false">
      <n-space v-if="consentRepo" vertical :size="12">
        <n-alert type="warning">
          安装此插件需要启用 L3 社区软件源 <strong>{{ consentRepo.name }}</strong>（维护方：{{ consentRepo.maintainer }}）。面板将强制校验其固定 GPG 指纹。
        </n-alert>
        <div style="font-size: 12px; color: var(--zp-text-secondary)">
          <div>用途：{{ consentRepo.purpose }}</div>
          <div style="margin-top: 4px">GPG 指纹：<code>{{ consentRepo.gpg_fingerprint }}</code></div>
        </div>
        <n-space justify="end">
          <n-button @click="showConsentModal = false">取消</n-button>
          <n-button type="primary" :loading="submittingConsent" @click="confirmRepoConsent">授权信任并继续安装</n-button>
        </n-space>
      </n-space>
    </n-modal>

    <!-- Real-time Async Task Progress Modal -->
    <n-modal v-model:show="showTaskModal" preset="card" title="插件安装 / 卸载实时进度" style="max-width: 660px" :mask-closable="false">
      <n-space v-if="watchedTask" vertical :size="12">
        <n-progress
          type="line"
          :percentage="watchedTask.progress"
          :status="watchedTask.status === 'failed' ? 'error' : watchedTask.status === 'success' ? 'success' : 'default'"
          :processing="watchedTask.status === 'running' || watchedTask.status === 'pending'"
        />
        <pre class="zp-log-viewer" style="max-height: 340px; margin: 0; white-space: pre-wrap">{{ watchedTaskLogs }}</pre>
      </n-space>
    </n-modal>
  </div>
</template>

<style scoped>
.store-filter-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 10px;
  margin-bottom: 14px;
}

.store-cat-pills {
  display: inline-flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 4px;
  padding: 4px;
  border-radius: 10px;
  background: var(--zp-bg-canvas);
  border: 1px solid var(--zp-border);
}

.store-cat-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 5px 11px;
  border-radius: 7px;
  border: none;
  background: transparent;
  color: var(--zp-text-secondary);
  font-size: 12.5px;
  font-weight: 500;
  line-height: 1.3;
  cursor: pointer;
  white-space: nowrap;
  transition: background 0.15s ease, color 0.15s ease, box-shadow 0.15s ease;
}

.store-cat-pill:hover {
  color: var(--zp-text-primary);
  background: rgba(148, 163, 184, 0.09);
}

.store-cat-pill.is-active {
  background: var(--zp-accent);
  color: #ffffff;
  font-weight: 600;
  box-shadow: 0 2px 8px rgba(99, 102, 241, 0.28);
}

.store-cat-count {
  font-size: 11px;
  padding: 1px 6px;
  border-radius: 999px;
  background: rgba(148, 163, 184, 0.14);
  color: var(--zp-text-muted);
}

.store-cat-pill.is-active .store-cat-count {
  background: rgba(255, 255, 255, 0.22);
  color: #ffffff;
}

.plugin-card {
  height: 100%;
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  padding: 15px 16px;
  border-radius: 12px;
  border: 1px solid var(--zp-border);
  background: var(--zp-bg-elevated);
  transition: border-color 0.16s ease, transform 0.16s ease;
}

.plugin-card:hover:not(.is-unsupported) {
  border-color: var(--zp-border-strong);
}

.plugin-card.is-installed {
  border-color: rgba(99, 102, 241, 0.34);
}

.plugin-card.is-unsupported {
  opacity: 0.62;
}

.plugin-card-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 10px;
}

.plugin-card-title-wrap {
  display: flex;
  align-items: center;
  gap: 11px;
  min-width: 0;
}

.plugin-icon {
  width: 38px;
  height: 38px;
  border-radius: 10px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
  background: rgba(99, 102, 241, 0.14);
  color: var(--zp-accent);
}

.plugin-icon.is-emerald {
  background: rgba(16, 185, 129, 0.14);
  color: #10b981;
}

.plugin-icon.is-sky {
  background: rgba(14, 165, 233, 0.14);
  color: #0ea5e9;
}

.plugin-icon.is-amber {
  background: rgba(245, 158, 11, 0.14);
  color: #f59e0b;
}

.plugin-icon.is-rose {
  background: rgba(244, 63, 94, 0.14);
  color: #f43f5e;
}

.plugin-name {
  font-size: 14.5px;
  color: var(--zp-text-primary);
}

.plugin-meta {
  font-size: 11.5px;
  color: var(--zp-text-muted);
  margin-top: 2px;
}

.plugin-desc {
  margin: 11px 0 14px;
  font-size: 12.5px;
  line-height: 1.5;
  color: var(--zp-text-secondary);
  flex: 1;
}

.plugin-card-foot {
  padding-top: 10px;
  border-top: 1px solid var(--zp-border);
  display: flex;
  align-items: center;
  justify-content: space-between;
}

.web-ver-card {
  width: 100%;
  text-align: left;
  padding: 11px 13px;
  border-radius: 9px;
  border: 1px solid var(--zp-border);
  background: var(--zp-bg-elevated);
  color: var(--zp-text-primary);
  cursor: pointer;
  transition: border-color 0.15s ease, background 0.15s ease;
}

.web-ver-card:hover:not(.is-disabled) {
  border-color: var(--zp-accent);
}

.web-ver-card.is-selected {
  border-color: var(--zp-accent);
  background: rgba(99, 102, 241, 0.08);
}

.web-ver-card.is-disabled {
  opacity: 0.5;
  cursor: not-allowed;
}
</style>
