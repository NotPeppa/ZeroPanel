<script setup lang="ts">
import { ref, computed, onMounted, onUnmounted, h } from 'vue'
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
  NDescriptions,
  NDescriptionsItem,
  NCheckbox,
  useMessage,
  type DataTableColumns
} from 'naive-ui'
import {
  apiRequest,
  type WebEngineStatus,
  type ExternalNginxFileItem,
  type ExternalNginxListResponse,
  type SiteItem,
  type CertItem,
  type DNSAccountItem,
  type TaskRecordItem,
  type PHPVersionItem,
  type PHPVersionListResponse,
  type SiteUserItem,
  type PermissionReportItem,
  type RuntimeInventoryItem,
  type AvailableOSPackageOption,
  type SiteRuntimesResponse,
  type AdoptiumReleaseCatalog,
  type SiteConfigPreviewResponse
} from '../api'
import PageHeader from '../components/PageHeader.vue'
import ZpIcon from '../components/ZpIcon.vue'
import PathPickerModal from '../components/PathPickerModal.vue'

const message = useMessage()

// --- WebServer Engine State ---
const activeEngine = ref<'nginx' | 'caddy'>('nginx')
const engines = ref<WebEngineStatus[]>([])
const switchingEngine = ref(false)

// --- Async Task Watcher Modal ---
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
    progress: 5,
    error_msg: '',
    created_at: '',
    updated_at: ''
  }
  watchedTaskLogs.value = '任务已提交，正在等待执行输出...\n'
  if (taskPollTimer) window.clearInterval(taskPollTimer)

  const poll = async () => {
    try {
      const res = await apiRequest<{ task: TaskRecordItem; logs: string }>(`/tasks/${taskId}`)
      watchedTask.value = res.task
      watchedTaskLogs.value = res.logs || '(暂无日志输出)'
      if (res.task.status === 'success' || res.task.status === 'failed' || res.task.status === 'interrupted') {
        if (taskPollTimer) window.clearInterval(taskPollTimer)
        taskPollTimer = undefined
        if (res.task.status === 'success') {
          message.success('任务执行成功')
          onDone?.()
        } else {
          message.error(res.task.error_msg || '任务执行失败')
        }
      }
    } catch {
      // ignore transient error
    }
  }
  poll()
  taskPollTimer = window.setInterval(poll, 1200)
}

type SiteCategory = 'static' | 'proxy' | 'php' | 'java' | 'python'
type MainTabKey = 'php' | 'java' | 'python' | 'proxy' | 'static' | 'all' | 'certs' | 'dns'

const siteTypeLabels: Record<SiteCategory, string> = {
  php: 'PHP 站点',
  java: 'Java 项目',
  python: 'Python 项目',
  proxy: '反向代理',
  static: '纯静态网站'
}

// --- Sites & Runtime / Site Users State ---
const activeMainTab = ref<MainTabKey>('php')
const initialTabPicked = ref(false)
const searchKeyword = ref('')
const modalLockedType = ref(false)

const sites = ref<SiteItem[]>([])
const loadingSites = ref(false)
const phpVersions = ref<PHPVersionItem[]>([])
const siteUsers = ref<SiteUserItem[]>([])
const javaRuntimes = ref<RuntimeInventoryItem[]>([])
const pythonRuntimes = ref<RuntimeInventoryItem[]>([])
const osJavaPackages = ref<AvailableOSPackageOption[]>([])
const osPythonPackages = ref<AvailableOSPackageOption[]>([])
const pythonModes = ref<Array<{ value: string; label: string }>>([
  { value: 'uvicorn', label: 'Uvicorn ASGI (FastAPI / Starlette / Litestar)' },
  { value: 'gunicorn', label: 'Gunicorn WSGI (Django / Flask)' },
  { value: 'python', label: 'Python 脚本直启 (python app.py / 自定义服务)' }
])

// --- Dynamic JDK / Python Runtime Manager Modal State ---
const showRuntimeMgrModal = ref(false)
const runtimeMgrLang = ref<'java' | 'python'>('java')
const runtimeAddTab = ref<'adoptium' | 'pkg' | 'custom'>('adoptium')
const adoptiumCatalog = ref<AdoptiumReleaseCatalog>({
  online: false,
  releases: [25, 21, 17, 11, 8],
  lts_releases: [21, 17, 11, 8],
  most_recent_lts: 21
})
const loadingAdoptium = ref(false)
const selectedAdoptiumVer = ref<number>(21)
const selectedAdoptiumImage = ref<'jre' | 'jdk'>('jre')
const customRtName = ref('')
const customRtPath = ref('')
const tarballRtName = ref('')
const tarballRtURL = ref('')
const tarballRtSHA256 = ref('')
const submittingRuntime = ref(false)

function filterByKeyword(list: SiteItem[]): SiteItem[] {
  const kw = searchKeyword.value.trim().toLowerCase()
  if (!kw) return list
  return list.filter(
    (s) =>
      s.name.toLowerCase().includes(kw) ||
      (s.domains || []).some((d) => d.toLowerCase().includes(kw)) ||
      (s.root_dir || '').toLowerCase().includes(kw) ||
      (s.proxy_upstream || '').toLowerCase().includes(kw) ||
      (s.app_entry || '').toLowerCase().includes(kw)
  )
}

const phpSites = computed(() => sites.value.filter((s) => s.site_type === 'php'))
const javaSites = computed(() => sites.value.filter((s) => s.site_type === 'java'))
const pythonSites = computed(() => sites.value.filter((s) => s.site_type === 'python'))
const proxySites = computed(() => sites.value.filter((s) => s.site_type === 'proxy'))
const staticSites = computed(() => sites.value.filter((s) => s.site_type === 'static'))

const filteredPHPSites = computed(() => filterByKeyword(phpSites.value))
const filteredJavaSites = computed(() => filterByKeyword(javaSites.value))
const filteredPythonSites = computed(() => filterByKeyword(pythonSites.value))
const filteredProxySites = computed(() => filterByKeyword(proxySites.value))
const filteredStaticSites = computed(() => filterByKeyword(staticSites.value))
const filteredAllSites = computed(() => filterByKeyword(sites.value))

const installedPHPList = computed(() => phpVersions.value.filter((v) => v.installed))

const siteModalTitle = computed(() => {
  if (editingSiteID.value) {
    return `编辑${siteTypeLabels[siteType.value]}`
  }
  return modalLockedType.value ? `新建${siteTypeLabels[siteType.value]}` : '新建网站'
})

const showSiteModal = ref(false)
const editingSiteID = ref<number | null>(null)
const siteName = ref('')
const siteDomainsText = ref('')
const siteType = ref<'static' | 'proxy' | 'php' | 'java' | 'python'>('static')
const siteRootDir = ref('')
const siteUpstream = ref('http://127.0.0.1:3000')
const sitePHPVersion = ref('8.3')
const siteUserMode = ref<'auto' | 'share' | 'custom'>('auto')
const siteUserValue = ref('')
const siteFPMMaxChildren = ref<number>(10)
const siteWritableDirsText = ref('wp-content/uploads, storage, runtime')
const siteAppPort = ref<number>(8080)
const siteAppRuntime = ref('system')
const sitePythonRuntime = ref('')
const siteAppEntry = ref('app.jar')
const siteAppArgs = ref('-Xms128m -Xmx512m')
const siteAppEnv = ref('')
const siteInitPythonVenv = ref(true)
const siteCertID = ref<number>(0)
const siteForceHTTPS = ref(false)
const siteHTTP2 = ref(true)
const siteGzip = ref(true)
const siteIndexFiles = ref('index.html index.htm')
const siteCustomConfig = ref('')
const savingSite = ref(false)

const showPreviewModal = ref(false)
const previewSiteID = ref<number | null>(null)
const previewSiteName = ref('')
const previewEngine = ref('')
const previewContent = ref('')
const generatedWebContent = ref('')
const previewServiceUnit = ref('')
const generatedServiceUnit = ref('')
const webEditMode = ref<'template' | 'override'>('template')
const editCustomSnippet = ref('')
const editRawWebConfig = ref('')
const serviceEditMode = ref<'template' | 'override'>('template')
const editRawServiceUnit = ref('')
const savingRawConfig = ref(false)
const rawConfigError = ref('')

// --- App Service Logs & Control Modal (§9.3.2) ---
const showAppLogsModal = ref(false)
const activeAppSite = ref<SiteItem | null>(null)
const appLogUnit = ref('')
const appLogPath = ref('')
const appLogContent = ref('')
const loadingAppLogs = ref(false)
const controllingApp = ref(false)

// --- Site Permissions Preview & Fix Modal (§9.3.1) ---
const showPermModal = ref(false)
const permSite = ref<SiteItem | null>(null)
const permReport = ref<PermissionReportItem | null>(null)
const loadingPerm = ref(false)
const fixingPerm = ref(false)

// --- Certificates State ---
const certs = ref<CertItem[]>([])
const loadingCerts = ref(false)

const showACMEModal = ref(false)
const acmeDomainsText = ref('')
const acmeEmail = ref('')
const acmeChallenge = ref<'http-01' | 'dns-01'>('http-01')
const acmeDNSAccountID = ref<number>(0)
const acmeStaging = ref(false)

const showImportCertModal = ref(false)
const importCertName = ref('')
const importCertPEM = ref('')
const importKeyPEM = ref('')

const showSelfSignedModal = ref(false)
const selfSignedDomains = ref('')

// --- DNS Accounts State ---
const dnsAccounts = ref<DNSAccountItem[]>([])
const loadingDNS = ref(false)
const dnsName = ref('')
const dnsProvider = ref<'cloudflare' | 'webhook'>('cloudflare')
const dnsCFToken = ref('')
const dnsWebhookURL = ref('')
const dnsWebhookSecret = ref('')

const colName: DataTableColumns<SiteItem>[number] = {
  title: '名称',
  key: 'name',
  width: 150,
  ellipsis: { tooltip: true }
}

const colDomains: DataTableColumns<SiteItem>[number] = {
  title: '绑定域名',
  key: 'domains',
  width: 210,
  render: (row) =>
    h(
      NSpace,
      { size: 4 },
      {
        default: () =>
          (row.domains || []).map((d) =>
            h(NTag, { size: 'small', bordered: false, type: 'info' }, { default: () => d })
          )
      }
    )
}

const colSiteUser: DataTableColumns<SiteItem>[number] = {
  title: '运行用户',
  key: 'site_user',
  width: 135,
  ellipsis: { tooltip: true },
  render: (row) =>
    (row.site_type === 'php' || row.site_type === 'java' || row.site_type === 'python') && row.site_user
      ? h('code', { style: 'font-size: 12px' }, row.site_user)
      : h('span', { style: 'opacity: 0.45' }, '-')
}

const colHTTPS: DataTableColumns<SiteItem>[number] = {
  title: 'HTTPS',
  key: 'cert_id',
  width: 110,
  render: (row) =>
    row.cert_id > 0
      ? h(
          NTag,
          { size: 'small', type: 'success' },
          { default: () => (row.force_https ? '强制 HTTPS' : '已启用 SSL') }
        )
      : h(NTag, { size: 'small', type: 'default' }, { default: () => '仅 HTTP' })
}

const colEnabled: DataTableColumns<SiteItem>[number] = {
  title: '启用',
  key: 'enabled',
  width: 70,
  render: (row) =>
    h(NSwitch, {
      size: 'small',
      value: row.enabled,
      onUpdateValue: (val: boolean) => toggleSite(row.id, val)
    })
}

function makeActionsCol(width = 270): DataTableColumns<SiteItem>[number] {
  return {
    title: '操作',
    key: 'actions',
    width,
    render: (row) =>
      h(NSpace, { size: 4 }, () => [
        row.site_type === 'java' || row.site_type === 'python'
          ? h(
              NButton,
              { size: 'tiny', type: 'info', secondary: true, onClick: () => openAppLogs(row) },
              { default: () => '服务与日志' }
            )
          : null,
        row.site_type === 'python'
          ? h(
              NButton,
              { size: 'tiny', type: 'primary', secondary: true, onClick: () => triggerBuildVenv(row) },
              { default: () => '构建 venv' }
            )
          : null,
        h(
          NButton,
          {
            size: 'tiny',
            type: row.raw_web_config || row.raw_service_unit ? 'warning' : 'default',
            secondary: true,
            onClick: () => openPreview(row)
          },
          { default: () => (row.raw_web_config || row.raw_service_unit ? '配置文件(已接管)' : '配置文件') }
        ),
        row.site_type !== 'proxy'
          ? h(
              NButton,
              { size: 'tiny', type: 'warning', secondary: true, onClick: () => openPermModal(row) },
              { default: () => '权限修复' }
            )
          : null,
        h(
          NButton,
          { size: 'tiny', quaternary: true, onClick: () => openEditSite(row) },
          { default: () => '编辑' }
        ),
        h(
          NButton,
          { size: 'tiny', type: 'error', quaternary: true, onClick: () => deleteSite(row) },
          { default: () => '删除' }
        )
      ])
  }
}

const phpColumns: DataTableColumns<SiteItem> = [
  colName,
  colDomains,
  {
    title: 'PHP 版本',
    key: 'php_version',
    width: 105,
    render: (row) => h(NTag, { size: 'small', type: 'success' }, { default: () => `PHP ${row.php_version}` })
  },
  colSiteUser,
  { title: '网站根目录', key: 'root_dir', ellipsis: { tooltip: true } },
  colHTTPS,
  colEnabled,
  makeActionsCol(260)
]

const javaColumns: DataTableColumns<SiteItem> = [
  colName,
  colDomains,
  {
    title: 'JDK / 监听端口',
    key: 'java_runtime',
    width: 175,
    ellipsis: { tooltip: true },
    render: (row) => {
      const matched = javaRuntimes.value.find((j) => j.id === row.app_runtime || j.binary === row.app_runtime)
      const verTag = matched?.version ? `JDK ${matched.version}` : row.app_runtime || '默认 Java'
      return h(
        NTag,
        { size: 'small', type: 'warning' },
        { default: () => `${verTag} · :${row.app_port}` }
      )
    }
  },
  {
    title: 'JAR 入口',
    key: 'app_entry',
    width: 140,
    ellipsis: { tooltip: true },
    render: (row) => h('code', { style: 'font-size: 12px' }, row.app_entry || 'app.jar')
  },
  colSiteUser,
  { title: '项目根目录', key: 'root_dir', ellipsis: { tooltip: true } },
  colHTTPS,
  colEnabled,
  makeActionsCol(310)
]

const pythonColumns: DataTableColumns<SiteItem> = [
  colName,
  colDomains,
  {
    title: '运行模式 / 端口',
    key: 'py_runtime',
    width: 150,
    render: (row) =>
      h(
        NTag,
        { size: 'small', type: 'info' },
        { default: () => `${row.app_runtime || 'uvicorn'} · :${row.app_port}` }
      )
  },
  {
    title: '启动入口',
    key: 'app_entry',
    width: 145,
    ellipsis: { tooltip: true },
    render: (row) => h('code', { style: 'font-size: 12px' }, row.app_entry || 'main:app')
  },
  colSiteUser,
  { title: '项目根目录', key: 'root_dir', ellipsis: { tooltip: true } },
  colHTTPS,
  colEnabled,
  makeActionsCol(365)
]

const proxyColumns: DataTableColumns<SiteItem> = [
  colName,
  colDomains,
  {
    title: '反向代理上游目标',
    key: 'proxy_upstream',
    ellipsis: { tooltip: true },
    render: (row) => h('code', { style: 'font-size: 12px' }, row.proxy_upstream)
  },
  colHTTPS,
  colEnabled,
  makeActionsCol(195)
]

const staticColumns: DataTableColumns<SiteItem> = [
  colName,
  colDomains,
  { title: '网站根目录', key: 'root_dir', ellipsis: { tooltip: true } },
  { title: '默认首页', key: 'index_files', width: 170, ellipsis: { tooltip: true } },
  colHTTPS,
  colEnabled,
  makeActionsCol(260)
]

const allSiteColumns: DataTableColumns<SiteItem> = [
  colName,
  colDomains,
  {
    title: '类型',
    key: 'site_type',
    width: 125,
    render: (row) => {
      if (row.site_type === 'php') {
        return h(NTag, { size: 'small', type: 'success' }, { default: () => `PHP ${row.php_version}` })
      }
      if (row.site_type === 'java') {
        return h(NTag, { size: 'small', type: 'warning' }, { default: () => `Java :${row.app_port}` })
      }
      if (row.site_type === 'python') {
        return h(NTag, { size: 'small', type: 'info' }, { default: () => `Python :${row.app_port}` })
      }
      const label = row.site_type === 'proxy' ? '反向代理' : '静态站'
      return h(NTag, { size: 'small' }, { default: () => label })
    }
  },
  colSiteUser,
  {
    title: '根目录 / 上游目标',
    key: 'target',
    ellipsis: { tooltip: true },
    render: (row) => {
      if (row.site_type === 'proxy') return row.proxy_upstream
      if (row.site_type === 'java' || row.site_type === 'python') {
        return `${row.root_dir} (${row.app_entry || ''} -> 127.0.0.1:${row.app_port})`
      }
      return row.root_dir
    }
  },
  colHTTPS,
  colEnabled,
  makeActionsCol(365)
]

const certColumns: DataTableColumns<CertItem> = [
  { title: 'ID', key: 'id', width: 60 },
  { title: '名称', key: 'name', width: 160 },
  {
    title: '覆盖域名',
    key: 'domains',
    render: (row) => (row.domains || []).join(', ')
  },
  {
    title: '来源',
    key: 'source',
    width: 110,
    render: (row) => {
      const map: Record<string, string> = { acme: 'ACME 自动', custom: '手动导入', 'self-signed': '自签测试' }
      return h(NTag, { size: 'small', type: row.source === 'acme' ? 'success' : 'info' }, { default: () => map[row.source] || row.source })
    }
  },
  { title: '颁发者', key: 'issuer', width: 160, ellipsis: { tooltip: true } },
  {
    title: '有效期剩余',
    key: 'days_left',
    width: 140,
    render: (row) =>
      h(
        NTag,
        { size: 'small', type: row.days_left > 14 ? 'success' : 'warning' },
        { default: () => `${row.days_left} 天` }
      )
  },
  {
    title: '操作',
    key: 'actions',
    width: 150,
    render: (row) =>
      h(NSpace, { size: 4 }, () => [
        row.source === 'acme'
          ? h(
              NButton,
              { size: 'tiny', type: 'primary', secondary: true, onClick: () => renewCert(row.id) },
              { default: () => '续期' }
            )
          : null,
        h(
          NButton,
          { size: 'tiny', type: 'error', quaternary: true, onClick: () => deleteCert(row.id) },
          { default: () => '删除' }
        )
      ])
  }
]

const dnsColumns: DataTableColumns<DNSAccountItem> = [
  { title: 'ID', key: 'id', width: 70 },
  { title: '账户备注', key: 'name', width: 220 },
  { title: 'DNS 服务商', key: 'provider', width: 160 },
  {
    title: '创建时间',
    key: 'created_at',
    render: (row) => new Date(row.created_at).toLocaleString()
  },
  {
    title: '操作',
    key: 'actions',
    width: 100,
    render: (row) =>
      h(
        NButton,
        { size: 'tiny', type: 'error', secondary: true, onClick: () => deleteDNSAccount(row.id) },
        { default: () => '删除' }
      )
  }
]

async function loadWebServer() {
  try {
    const res = await apiRequest<{ active_engine: 'nginx' | 'caddy'; engines: WebEngineStatus[] }>(
      '/nodes/local/webserver'
    )
    activeEngine.value = res.active_engine || 'nginx'
    engines.value = res.engines || []
  } catch {
    // ignore
  }
}

const showSwitchEngineModal = ref(false)
const switchTargetEngine = ref<'nginx' | 'caddy'>('caddy')

const switchTargetName = computed(() => (switchTargetEngine.value === 'caddy' ? 'Caddy' : 'Nginx'))

const switchBlockingRawSites = computed(() => {
  return sites.value.filter((s) => {
    if (!s.enabled) return false
    const raw = (s.raw_web_config || '').trim()
    if (!raw) return false
    return switchTargetEngine.value === 'caddy' ? !raw.startsWith('{') : raw.startsWith('{')
  })
})

const switchSnippetWarningSites = computed(() => {
  if (switchTargetEngine.value !== 'caddy') return []
  return sites.value.filter((s) => s.enabled && (s.custom_config || '').trim() !== '')
})

function selectEngine(engine: 'nginx' | 'caddy') {
  if (engine === activeEngine.value) return
  const targetObj = engines.value.find((e) => e.id === engine)
  if (!targetObj?.installed) {
    message.info(`${engine.toUpperCase()} 尚未安装，请先选择版本完成安装`)
    openInstallEngineModal(engine)
    return
  }
  switchTargetEngine.value = engine
  showSwitchEngineModal.value = true
}

async function confirmSwitchEngine() {
  const engine = switchTargetEngine.value
  switchingEngine.value = true
  try {
    const res = await apiRequest<{ active_engine: 'nginx' | 'caddy'; warnings?: string[] }>('/nodes/local/webserver/select', {
      method: 'POST',
      body: JSON.stringify({ engine })
    })
    showSwitchEngineModal.value = false
    activeEngine.value = res.active_engine || engine
    message.success(`已切换至 ${engine.toUpperCase()} 并同步全部网站与证书配置`)
    if (res.warnings && res.warnings.length > 0) {
      message.warning(res.warnings.join('；'))
    }
    loadWebServer()
  } catch (err: any) {
    message.error(err?.message || '切换引擎失败')
  } finally {
    switchingEngine.value = false
  }
}

const showWebVerModal = ref(false)
const webVerTargetEngine = ref<'nginx' | 'caddy'>('nginx')
const webVerChoice = ref('')

function openInstallEngineModal(engine: 'nginx' | 'caddy') {
  webVerTargetEngine.value = engine
  const eng = engines.value.find((e) => e.id === engine)
  const opts = eng?.version_options || []
  const rec = opts.find((o) => o.recommended && o.supported) || opts.find((o) => o.supported)
  webVerChoice.value = rec?.value || 'distro'
  showWebVerModal.value = true
}

async function installEngine(engine: 'nginx' | 'caddy', version = '') {
  try {
    const res = await apiRequest<{ task_id: string }>('/nodes/local/webserver/install', {
      method: 'POST',
      body: JSON.stringify({ engine, version })
    })
    showWebVerModal.value = false
    watchTask(res.task_id, () => {
      loadWebServer()
      loadSites()
    })
  } catch (err: any) {
    message.error(err?.message || '提交安装任务失败')
  }
}

async function loadSites() {
  loadingSites.value = true
  try {
    const res = await apiRequest<{ active_engine: 'nginx' | 'caddy'; items: SiteItem[] }>('/nodes/local/sites')
    activeEngine.value = res.active_engine || 'nginx'
    sites.value = res.items || []
    if (!initialTabPicked.value) {
      initialTabPicked.value = true
      if (sites.value.length > 0 && !sites.value.some((s) => s.site_type === 'php')) {
        activeMainTab.value = sites.value[0].site_type
      }
    }
  } catch (err: any) {
    message.error(err?.message || '加载网站列表失败')
  } finally {
    loadingSites.value = false
  }
}

const runtimeInventoryColumns: DataTableColumns<RuntimeInventoryItem> = [
  {
    title: '版本 / 名称',
    key: 'version',
    width: 185,
    ellipsis: { tooltip: true },
    render: (row) =>
      h('div', [
        h('strong', row.version || row.id),
        row.installed
          ? null
          : h(NTag, { size: 'tiny', type: 'warning', style: 'margin-left: 6px' }, { default: () => '文件缺失' })
      ])
  },
  {
    title: '来源',
    key: 'source',
    width: 115,
    render: (row) => {
      const map: Record<string, { text: string; type: 'default' | 'success' | 'info' | 'warning' }> = {
        system: { text: '系统自动发现', type: 'default' },
        adoptium: { text: 'Temurin 官方', type: 'success' },
        pkg: { text: '系统软件源', type: 'info' },
        tarball: { text: '归档安装', type: 'info' },
        custom: { text: '自定义绑定', type: 'warning' }
      }
      const meta = map[row.source] || { text: row.source, type: 'default' }
      return h(NTag, { size: 'small', type: meta.type, bordered: false }, { default: () => meta.text })
    }
  },
  {
    title: '可执行文件路径',
    key: 'binary',
    ellipsis: { tooltip: true },
    render: (row) => h('code', { style: 'font-size: 12px' }, row.binary)
  },
  {
    title: '关联站点',
    key: 'site_count',
    width: 85,
    render: (row) => `${row.site_count} 个`
  },
  {
    title: '操作',
    key: 'actions',
    width: 100,
    render: (row) =>
      row.removable
        ? h(
            NButton,
            {
              size: 'tiny',
              type: 'error',
              quaternary: true,
              disabled: row.site_count > 0,
              onClick: () => removeManagedRuntime(row)
            },
            { default: () => (row.source === 'custom' ? '解绑' : '卸载') }
          )
        : h('span', { style: 'font-size: 12px; opacity: 0.45' }, '系统自带')
  }
]

const currentRuntimeList = computed(() =>
  runtimeMgrLang.value === 'java' ? javaRuntimes.value : pythonRuntimes.value
)

const currentOSPackages = computed(() =>
  runtimeMgrLang.value === 'java' ? osJavaPackages.value : osPythonPackages.value
)

async function loadCerts() {
  loadingCerts.value = true
  try {
    const res = await apiRequest<{ items: CertItem[] }>('/nodes/local/certs')
    certs.value = res.items || []
  } catch (err: any) {
    message.error(err?.message || '加载证书列表失败')
  } finally {
    loadingCerts.value = false
  }
}

async function loadDNSAccounts() {
  loadingDNS.value = true
  try {
    const res = await apiRequest<{ items: DNSAccountItem[] }>('/nodes/local/dns-accounts')
    dnsAccounts.value = res.items || []
  } catch (err: any) {
    message.error(err?.message || '加载 DNS 账户失败')
  } finally {
    loadingDNS.value = false
  }
}

async function loadPHPVersions() {
  try {
    const res = await apiRequest<PHPVersionListResponse>('/nodes/local/php/versions')
    phpVersions.value = res.items || []
  } catch {
    // ignore
  }
}

async function loadSiteUsers() {
  try {
    const res = await apiRequest<{ items: SiteUserItem[] }>('/nodes/local/site-users')
    siteUsers.value = res.items || []
  } catch {
    // ignore
  }
}

async function loadSiteRuntimes() {
  try {
    const res = await apiRequest<SiteRuntimesResponse>('/nodes/local/sites/runtimes')
    javaRuntimes.value = res.java_runtimes || []
    pythonRuntimes.value = res.python_runtimes || []
    osJavaPackages.value = res.os_java_packages || []
    osPythonPackages.value = res.os_python_packages || []
    if (res.python_modes?.length) {
      pythonModes.value = res.python_modes
    }
  } catch {
    // ignore
  }
}

async function openRuntimeManager(lang: 'java' | 'python') {
  runtimeMgrLang.value = lang
  runtimeAddTab.value = lang === 'java' ? 'adoptium' : osPythonPackages.value.length > 0 ? 'pkg' : 'custom'
  customRtName.value = ''
  customRtPath.value = ''
  tarballRtName.value = ''
  tarballRtURL.value = ''
  tarballRtSHA256.value = ''
  showRuntimeMgrModal.value = true
  await loadSiteRuntimes()
  if (lang === 'java') {
    loadingAdoptium.value = true
    try {
      const cat = await apiRequest<AdoptiumReleaseCatalog>('/nodes/local/runtimes/adoptium/releases')
      adoptiumCatalog.value = cat
      if (cat.most_recent_lts) {
        selectedAdoptiumVer.value = cat.most_recent_lts
      } else if (cat.releases?.length) {
        selectedAdoptiumVer.value = cat.releases[0]
      }
    } catch {
      // keep fallback list
    } finally {
      loadingAdoptium.value = false
    }
  }
}

async function submitInstallAdoptium() {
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
    watchTask(res.task_id, () => loadSiteRuntimes())
  } catch (err: any) {
    message.error(err?.message || '提交在线安装任务失败')
  } finally {
    submittingRuntime.value = false
  }
}

async function submitInstallOSPkg(opt: AvailableOSPackageOption) {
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
    watchTask(res.task_id, () => loadSiteRuntimes())
  } catch (err: any) {
    message.error(err?.message || '提交系统包安装失败')
  } finally {
    submittingRuntime.value = false
  }
}

async function submitRegisterCustomPath() {
  if (!customRtPath.value.trim()) {
    message.warning('请填写本地目录或可执行文件绝对路径')
    return
  }
  submittingRuntime.value = true
  try {
    await apiRequest('/nodes/local/runtimes/custom', {
      method: 'POST',
      body: JSON.stringify({
        lang: runtimeMgrLang.value,
        name: customRtName.value.trim(),
        path: customRtPath.value.trim()
      })
    })
    customRtName.value = ''
    customRtPath.value = ''
    message.success('自定义运行环境路径已验证并绑定')
    await loadSiteRuntimes()
  } catch (err: any) {
    message.error(err?.message || '绑定路径失败')
  } finally {
    submittingRuntime.value = false
  }
}

async function submitInstallTarball() {
  if (!tarballRtURL.value.trim()) {
    message.warning('请填写 .tar.gz 下载地址')
    return
  }
  submittingRuntime.value = true
  try {
    const res = await apiRequest<{ task_id: string }>('/nodes/local/runtimes/install', {
      method: 'POST',
      body: JSON.stringify({
        mode: 'tarball',
        lang: runtimeMgrLang.value,
        name: tarballRtName.value.trim(),
        url: tarballRtURL.value.trim(),
        sha256: tarballRtSHA256.value.trim()
      })
    })
    tarballRtURL.value = ''
    tarballRtSHA256.value = ''
    watchTask(res.task_id, () => loadSiteRuntimes())
  } catch (err: any) {
    message.error(err?.message || '提交归档下载任务失败')
  } finally {
    submittingRuntime.value = false
  }
}

async function removeManagedRuntime(row: RuntimeInventoryItem) {
  const actionLabel = row.source === 'custom' ? '解绑该自定义路径（不会删除磁盘上的原始目录）' : `卸载移除 ${row.label}`
  if (!window.confirm(`确认${actionLabel}吗？`)) return
  try {
    await apiRequest(`/nodes/local/runtimes/${encodeURIComponent(row.id)}`, { method: 'DELETE' })
    message.success('已移除运行环境')
    await loadSiteRuntimes()
  } catch (err: any) {
    message.error(err?.message || '移除失败')
  }
}

// --- Path Picker Modal State ---
const showPathPicker = ref(false)
const pickerTitle = ref('选择服务器目录')
const pickerInitialPath = ref('/var/www')
const pickerMode = ref<'dir' | 'file' | 'any'>('dir')
const pickerExt = ref('')
const pickerTarget = ref<'root_dir' | 'jar_entry' | 'py_entry' | 'custom_runtime'>('root_dir')

function openRootDirPicker() {
  pickerTarget.value = 'root_dir'
  pickerTitle.value = siteType.value === 'java' || siteType.value === 'python' ? '选择项目根目录' : '选择网站根目录'
  pickerMode.value = 'dir'
  pickerExt.value = ''
  pickerInitialPath.value = siteRootDir.value.trim() || '/var/www'
  showPathPicker.value = true
}

function openEntryFilePicker(kind: 'jar_entry' | 'py_entry') {
  pickerTarget.value = kind
  pickerTitle.value = kind === 'jar_entry' ? '选择项目 JAR 包文件' : '选择 Python 启动脚本文件'
  pickerMode.value = 'file'
  pickerExt.value = kind === 'jar_entry' ? '.jar' : '.py'
  pickerInitialPath.value = siteRootDir.value.trim() || '/opt'
  showPathPicker.value = true
}

function openCustomRuntimePicker() {
  pickerTarget.value = 'custom_runtime'
  pickerTitle.value = runtimeMgrLang.value === 'java' ? '选择 JAVA_HOME 目录或 bin/java' : '选择 Python 环境目录或解释器'
  pickerMode.value = 'any'
  pickerExt.value = ''
  pickerInitialPath.value = customRtPath.value.trim() || '/opt'
  showPathPicker.value = true
}

function onPathPicked(selected: string) {
  if (pickerTarget.value === 'root_dir') {
    siteRootDir.value = selected
    return
  }
  if (pickerTarget.value === 'custom_runtime') {
    customRtPath.value = selected
    return
  }
  // For JAR / Python entry file: convert to relative path under siteRootDir, or auto-fill siteRootDir if empty/outside
  const cleanRoot = siteRootDir.value.trim().replace(/\/+$/, '')
  if (cleanRoot && selected.startsWith(cleanRoot + '/')) {
    siteAppEntry.value = selected.slice(cleanRoot.length + 1)
  } else {
    const slashIdx = selected.lastIndexOf('/')
    const parentDir = slashIdx <= 0 ? '/' : selected.slice(0, slashIdx)
    const fileName = selected.slice(slashIdx + 1)
    siteRootDir.value = parentDir
    siteAppEntry.value = fileName
  }
}

function onSiteTypeChange(val: 'static' | 'proxy' | 'php' | 'java' | 'python') {
  siteType.value = val
  if (val === 'php') {
    if (!siteIndexFiles.value.includes('index.php')) {
      siteIndexFiles.value = 'index.php index.html index.htm'
    }
    const firstInstalled = phpVersions.value.find((v) => v.installed)
    if (firstInstalled) {
      sitePHPVersion.value = firstInstalled.version
    }
    if (!editingSiteID.value) {
      siteWritableDirsText.value = 'wp-content/uploads, storage, runtime'
    }
  } else if (val === 'java') {
    if (!editingSiteID.value) {
      siteAppPort.value = 8080
      siteAppRuntime.value = javaRuntimes.value[0]?.id || 'system'
      siteAppEntry.value = 'app.jar'
      siteAppArgs.value = '-Xms128m -Xmx512m'
      siteWritableDirsText.value = 'logs, uploads'
    }
  } else if (val === 'python') {
    if (!editingSiteID.value) {
      siteAppPort.value = 8000
      siteAppRuntime.value = 'uvicorn'
      sitePythonRuntime.value = pythonRuntimes.value[0]?.id || ''
      siteAppEntry.value = 'main:app'
      siteAppArgs.value = ''
      siteWritableDirsText.value = 'media, logs'
    }
  } else if (val === 'static' && siteIndexFiles.value === 'index.php index.html index.htm') {
    siteIndexFiles.value = 'index.html index.htm'
  }
}

function onPythonModeChange(mode: string) {
  siteAppRuntime.value = mode
  if (mode === 'uvicorn' && (siteAppEntry.value === 'app:app' || siteAppEntry.value === 'app.py')) {
    siteAppEntry.value = 'main:app'
  } else if (mode === 'gunicorn' && (siteAppEntry.value === 'main:app' || siteAppEntry.value === 'app.py')) {
    siteAppEntry.value = 'app:app'
  } else if (mode === 'python' && (siteAppEntry.value === 'main:app' || siteAppEntry.value === 'app:app')) {
    siteAppEntry.value = 'app.py'
  }
}

async function openCreateSite(presetType?: SiteCategory) {
  await Promise.all([loadCerts(), loadPHPVersions(), loadSiteUsers(), loadSiteRuntimes()])
  editingSiteID.value = null
  modalLockedType.value = Boolean(presetType)
  siteName.value = ''
  siteDomainsText.value = ''
  siteRootDir.value = ''
  siteUpstream.value = 'http://127.0.0.1:3000'
  const firstInstalled = phpVersions.value.find((v) => v.installed)
  sitePHPVersion.value = firstInstalled?.version || '8.3'
  siteUserMode.value = 'auto'
  siteUserValue.value = ''
  siteFPMMaxChildren.value = 10
  siteWritableDirsText.value = 'wp-content/uploads, storage, runtime'
  siteAppPort.value = 8080
  siteAppRuntime.value = javaRuntimes.value[0]?.id || 'system'
  sitePythonRuntime.value = pythonRuntimes.value[0]?.id || ''
  siteAppEntry.value = 'app.jar'
  siteAppArgs.value = '-Xms128m -Xmx512m'
  siteAppEnv.value = ''
  siteInitPythonVenv.value = true
  siteCertID.value = 0
  siteForceHTTPS.value = false
  siteHTTP2.value = true
  siteGzip.value = true
  siteIndexFiles.value = 'index.html index.htm'
  siteCustomConfig.value = ''
  onSiteTypeChange(presetType || 'php')
  showSiteModal.value = true
}

async function openEditSite(row: SiteItem) {
  await Promise.all([loadCerts(), loadPHPVersions(), loadSiteUsers(), loadSiteRuntimes()])
  editingSiteID.value = row.id
  modalLockedType.value = false
  siteName.value = row.name
  siteDomainsText.value = (row.domains || []).join('\n')
  siteType.value = row.site_type
  siteRootDir.value = row.root_dir
  siteUpstream.value = row.proxy_upstream || 'http://127.0.0.1:3000'
  sitePHPVersion.value = row.php_version || '8.3'
  if (row.site_user) {
    const inManaged = siteUsers.value.some((u) => u.username === row.site_user)
    siteUserMode.value = inManaged ? 'share' : 'custom'
    siteUserValue.value = row.site_user
  } else {
    siteUserMode.value = 'auto'
    siteUserValue.value = ''
  }
  siteFPMMaxChildren.value = row.fpm_max_children || 10
  siteWritableDirsText.value = (row.writable_dirs || []).join(', ')
  siteAppPort.value = row.app_port || (row.site_type === 'python' ? 8000 : 8080)
  siteAppRuntime.value = row.app_runtime || (row.site_type === 'python' ? 'uvicorn' : javaRuntimes.value[0]?.id || 'system')
  sitePythonRuntime.value = row.python_runtime || ''
  siteAppEntry.value = row.app_entry || (row.site_type === 'python' ? 'main:app' : 'app.jar')
  siteAppArgs.value = row.app_args || (row.site_type === 'java' ? '-Xms128m -Xmx512m' : '')
  siteAppEnv.value = row.app_env || ''
  siteInitPythonVenv.value = false
  siteCertID.value = row.cert_id || 0
  siteForceHTTPS.value = row.force_https
  siteHTTP2.value = row.http2_enabled
  siteGzip.value = row.gzip_enabled
  siteIndexFiles.value = row.index_files || (row.site_type === 'php' ? 'index.php index.html index.htm' : 'index.html index.htm')
  siteCustomConfig.value = row.custom_config || ''
  showSiteModal.value = true
}

async function submitSite() {
  savingSite.value = true
  try {
    const needsIsolatedUser = siteType.value === 'php' || siteType.value === 'java' || siteType.value === 'python'
    const isAppSite = siteType.value === 'java' || siteType.value === 'python'
    const resolvedSiteUser = needsIsolatedUser
      ? siteUserMode.value === 'auto'
        ? ''
        : siteUserValue.value.trim()
      : ''
    const payload = {
      name: siteName.value.trim(),
      domains: [siteDomainsText.value],
      site_type: siteType.value,
      root_dir: siteRootDir.value.trim(),
      proxy_upstream: siteUpstream.value.trim(),
      php_version: siteType.value === 'php' ? sitePHPVersion.value : '',
      site_user: resolvedSiteUser,
      fpm_max_children: siteType.value === 'php' ? Number(siteFPMMaxChildren.value || 10) : 10,
      writable_dirs: needsIsolatedUser && siteWritableDirsText.value.trim() ? [siteWritableDirsText.value] : [],
      app_port: isAppSite ? Number(siteAppPort.value || 0) : 0,
      app_runtime: isAppSite ? siteAppRuntime.value : '',
      python_runtime: siteType.value === 'python' ? sitePythonRuntime.value : '',
      app_entry: isAppSite ? siteAppEntry.value.trim() : '',
      app_args: isAppSite ? siteAppArgs.value.trim() : '',
      app_env: isAppSite ? siteAppEnv.value : '',
      init_python_venv: !editingSiteID.value && siteType.value === 'python' && siteInitPythonVenv.value,
      cert_id: siteCertID.value || 0,
      force_https: siteCertID.value > 0 ? siteForceHTTPS.value : false,
      http2_enabled: siteHTTP2.value,
      gzip_enabled: siteGzip.value,
      index_files: siteIndexFiles.value.trim(),
      custom_config: siteCustomConfig.value
    }
    if (editingSiteID.value) {
      await apiRequest(`/nodes/local/sites/${editingSiteID.value}`, {
        method: 'PUT',
        body: JSON.stringify(payload)
      })
      message.success('网站配置已更新并生效')
    } else {
      const res = await apiRequest<{ item: SiteItem; venv_task_id?: string }>('/nodes/local/sites', {
        method: 'POST',
        body: JSON.stringify(payload)
      })
      message.success('网站已创建并生效')
      if (activeMainTab.value !== 'all') {
        activeMainTab.value = siteType.value
      }
      if (res.venv_task_id) {
        watchTask(res.venv_task_id, () => loadSites())
      }
    }
    showSiteModal.value = false
    loadSites()
    loadSiteUsers()
  } catch (err: any) {
    message.error(err?.message || '保存网站失败')
  } finally {
    savingSite.value = false
  }
}

async function openPermModal(row: SiteItem) {
  permSite.value = row
  permReport.value = null
  showPermModal.value = true
  loadingPerm.value = true
  try {
    const res = await apiRequest<{ report: PermissionReportItem }>(
      `/nodes/local/sites/${row.id}/permissions/preview`
    )
    permReport.value = res.report
  } catch (err: any) {
    message.error(err?.message || '扫描站点目录权限失败')
  } finally {
    loadingPerm.value = false
  }
}

async function applyPermissionsFix() {
  if (!permSite.value) return
  fixingPerm.value = true
  try {
    const res = await apiRequest<{ report: PermissionReportItem }>(
      `/nodes/local/sites/${permSite.value.id}/permissions/fix`,
      { method: 'POST' }
    )
    permReport.value = res.report
    message.success(`权限与属主修复完成（共修正 ${res.report.fixed_count} 项）`)
  } catch (err: any) {
    message.error(err?.message || '权限修复失败')
  } finally {
    fixingPerm.value = false
  }
}

async function toggleSite(id: number, enabled: boolean) {
  try {
    await apiRequest(`/nodes/local/sites/${id}/toggle`, {
      method: 'POST',
      body: JSON.stringify({ enabled })
    })
    loadSites()
  } catch (err: any) {
    message.error(err?.message || '切换站点状态失败')
  }
}

function applyPreviewPayload(res: SiteConfigPreviewResponse) {
  previewEngine.value = res.engine
  previewContent.value = res.content || ''
  generatedWebContent.value = res.generated_content || res.content || ''
  editCustomSnippet.value = res.custom_config || ''
  webEditMode.value = res.web_override_active ? 'override' : 'template'
  editRawWebConfig.value = res.web_override_active ? res.raw_web_config : res.content || ''

  previewServiceUnit.value = res.service_unit || ''
  generatedServiceUnit.value = res.generated_service_unit || ''
  serviceEditMode.value = res.service_override_active ? 'override' : 'template'
  editRawServiceUnit.value = res.service_override_active
    ? res.raw_service_unit || ''
    : res.generated_service_unit || res.service_unit || ''
}

function switchWebEditMode(mode: 'template' | 'override') {
  webEditMode.value = mode
  if (mode === 'override' && !editRawWebConfig.value.trim()) {
    editRawWebConfig.value = previewContent.value || generatedWebContent.value
  }
}

function resetWebToGenerated() {
  editRawWebConfig.value = generatedWebContent.value
  webEditMode.value = 'template'
}

function switchServiceEditMode(mode: 'template' | 'override') {
  serviceEditMode.value = mode
  if (mode === 'override' && !editRawServiceUnit.value.trim()) {
    editRawServiceUnit.value = previewServiceUnit.value || generatedServiceUnit.value
  }
}

function resetServiceToGenerated() {
  editRawServiceUnit.value = generatedServiceUnit.value
  serviceEditMode.value = 'template'
}

async function openPreview(row: SiteItem) {
  rawConfigError.value = ''
  previewSiteID.value = row.id
  previewSiteName.value = row.name
  try {
    const res = await apiRequest<SiteConfigPreviewResponse>(`/nodes/local/sites/${row.id}/preview`)
    applyPreviewPayload(res)
    showPreviewModal.value = true
  } catch (err: any) {
    message.error(err?.message || '读取站点配置失败')
  }
}

async function saveSiteDirectConfig() {
  if (!previewSiteID.value) return
  savingRawConfig.value = true
  rawConfigError.value = ''
  try {
    const res = await apiRequest<SiteConfigPreviewResponse>(`/nodes/local/sites/${previewSiteID.value}/config`, {
      method: 'PUT',
      body: JSON.stringify({
        web_mode: webEditMode.value,
        custom_config: editCustomSnippet.value,
        raw_web_config: editRawWebConfig.value,
        service_mode: serviceEditMode.value,
        raw_service_unit: editRawServiceUnit.value
      })
    })
    applyPreviewPayload(res)
    message.success('配置已通过校验、写入数据库并热重载生效')
    loadSites()
  } catch (err: any) {
    rawConfigError.value = err?.message || '配置校验未通过，已自动回滚保护原运行状态'
  } finally {
    savingRawConfig.value = false
  }
}

async function openAppLogs(row: SiteItem) {
  activeAppSite.value = row
  showAppLogsModal.value = true
  await refreshAppLogs()
}

async function refreshAppLogs() {
  if (!activeAppSite.value) return
  loadingAppLogs.value = true
  try {
    const res = await apiRequest<{ unit: string; log_path: string; content: string }>(
      `/nodes/local/sites/${activeAppSite.value.id}/app/logs?lines=200`
    )
    appLogUnit.value = res.unit
    appLogPath.value = res.log_path
    appLogContent.value = res.content
  } catch (err: any) {
    message.error(err?.message || '读取应用日志失败')
  } finally {
    loadingAppLogs.value = false
  }
}

async function controlSiteApp(action: 'start' | 'stop' | 'restart') {
  if (!activeAppSite.value) return
  controllingApp.value = true
  try {
    const res = await apiRequest<{ unit: string }>(
      `/nodes/local/sites/${activeAppSite.value.id}/app/${action}`,
      { method: 'POST' }
    )
    message.success(`服务 ${res.unit} 已执行 ${action}`)
    await refreshAppLogs()
  } catch (err: any) {
    message.error(err?.message || '应用服务控制失败')
  } finally {
    controllingApp.value = false
  }
}

async function triggerBuildVenv(row: SiteItem) {
  try {
    const res = await apiRequest<{ task_id: string }>(`/nodes/local/sites/${row.id}/python/venv`, {
      method: 'POST'
    })
    watchTask(res.task_id, () => loadSites())
  } catch (err: any) {
    message.error(err?.message || '提交虚拟环境构建任务失败')
  }
}

async function deleteSite(row: SiteItem) {
  if (!window.confirm(`确认删除网站「${row.name}」吗？（默认保留网站目录下的文件）`)) return
  try {
    await apiRequest(`/nodes/local/sites/${row.id}`, { method: 'DELETE' })
    message.success('网站已删除')
    loadSites()
  } catch (err: any) {
    message.error(err?.message || '删除网站失败')
  }
}

// --- Certificate Actions ---
async function submitSelfSigned() {
  try {
    await apiRequest('/nodes/local/certs/self-signed', {
      method: 'POST',
      body: JSON.stringify({ domains: [selfSignedDomains.value] })
    })
    showSelfSignedModal.value = false
    selfSignedDomains.value = ''
    message.success('自签测试证书已生成')
    loadCerts()
  } catch (err: any) {
    message.error(err?.message || '生成失败')
  }
}

async function submitImportCert() {
  try {
    await apiRequest('/nodes/local/certs/import', {
      method: 'POST',
      body: JSON.stringify({
        name: importCertName.value.trim(),
        cert_pem: importCertPEM.value.trim(),
        key_pem: importKeyPEM.value.trim()
      })
    })
    showImportCertModal.value = false
    importCertName.value = ''
    importCertPEM.value = ''
    importKeyPEM.value = ''
    message.success('证书已验证并导入')
    loadCerts()
  } catch (err: any) {
    message.error(err?.message || '导入证书失败')
  }
}

async function submitACME() {
  try {
    const res = await apiRequest<{ task_id: string }>('/nodes/local/certs/acme', {
      method: 'POST',
      body: JSON.stringify({
        domains: [acmeDomainsText.value],
        email: acmeEmail.value.trim(),
        challenge_type: acmeChallenge.value,
        dns_account_id: acmeDNSAccountID.value,
        staging: acmeStaging.value
      })
    })
    showACMEModal.value = false
    watchTask(res.task_id, () => loadCerts())
  } catch (err: any) {
    message.error(err?.message || '提交 ACME 申请失败')
  }
}

async function renewCert(id: number) {
  try {
    const res = await apiRequest<{ task_id: string }>(`/nodes/local/certs/${id}/renew`, {
      method: 'POST'
    })
    watchTask(res.task_id, () => loadCerts())
  } catch (err: any) {
    message.error(err?.message || '提交续期失败')
  }
}

async function deleteCert(id: number) {
  if (!window.confirm('确认删除该证书吗？')) return
  try {
    await apiRequest(`/nodes/local/certs/${id}`, { method: 'DELETE' })
    message.success('证书已删除')
    loadCerts()
  } catch (err: any) {
    message.error(err?.message || '删除证书失败')
  }
}

async function createDNSAccount() {
  const creds: Record<string, string> =
    dnsProvider.value === 'cloudflare'
      ? { api_token: dnsCFToken.value.trim() }
      : { endpoint: dnsWebhookURL.value.trim(), secret: dnsWebhookSecret.value.trim() }
  try {
    await apiRequest('/nodes/local/dns-accounts', {
      method: 'POST',
      body: JSON.stringify({
        name: dnsName.value.trim(),
        provider: dnsProvider.value,
        credentials: creds
      })
    })
    dnsName.value = ''
    dnsCFToken.value = ''
    dnsWebhookURL.value = ''
    dnsWebhookSecret.value = ''
    message.success('DNS API 账户已加密保存')
    loadDNSAccounts()
  } catch (err: any) {
    message.error(err?.message || '保存失败')
  }
}

async function deleteDNSAccount(id: number) {
  try {
    await apiRequest(`/nodes/local/dns-accounts/${id}`, { method: 'DELETE' })
    message.success('已删除 DNS 账户')
    loadDNSAccounts()
  } catch (err: any) {
    message.error(err?.message || '删除失败')
  }
}

// --- External Pre-existing Web Config Discovery, In-Place Edit & Adoption (Nginx + Caddy) ---
const externalModalEngine = ref<'nginx' | 'caddy'>('nginx')
const externalFilesMap = ref<Record<'nginx' | 'caddy', ExternalNginxFileItem[]>>({
  nginx: [],
  caddy: []
})
const externalAdoptableMap = ref<Record<'nginx' | 'caddy', number>>({
  nginx: 0,
  caddy: 0
})
const loadingExternalWeb = ref(false)
const showExternalWebModal = ref(false)
const activeExtFile = ref<ExternalNginxFileItem | null>(null)
const activeExtContent = ref('')
const loadingExtFileContent = ref(false)
const savingExtFileContent = ref(false)
const extSaveError = ref('')
const selectedAdoptPaths = ref<string[]>([])
const adoptPreserveRaw = ref(true)
const adoptingExternal = ref(false)

const currentExternalFiles = computed(() => externalFilesMap.value[externalModalEngine.value] || [])
const currentExternalAdoptableCount = computed(() => externalAdoptableMap.value[externalModalEngine.value] || 0)
const externalModalEngineLabel = computed(() => (externalModalEngine.value === 'caddy' ? 'Caddy' : 'Nginx'))

async function loadExternalForEngine(engine: 'nginx' | 'caddy') {
  try {
    const res = await apiRequest<ExternalNginxListResponse>(`/nodes/local/webserver/${engine}/external`)
    externalFilesMap.value = {
      ...externalFilesMap.value,
      [engine]: res.items || []
    }
    externalAdoptableMap.value = {
      ...externalAdoptableMap.value,
      [engine]: res.adoptable_count || 0
    }
    if (externalModalEngine.value === engine) {
      const list = res.items || []
      selectedAdoptPaths.value = selectedAdoptPaths.value.filter((p) =>
        list.some((f) => f.path === p && f.adoptable)
      )
      if (activeExtFile.value) {
        const updated = list.find((f) => f.path === activeExtFile.value?.path)
        if (updated) {
          activeExtFile.value = updated
        } else {
          activeExtFile.value = null
          activeExtContent.value = ''
        }
      }
    }
  } catch {
    // ignore if none
  }
}

async function loadAllExternalConfigs() {
  loadingExternalWeb.value = true
  try {
    await Promise.all([loadExternalForEngine('nginx'), loadExternalForEngine('caddy')])
  } finally {
    loadingExternalWeb.value = false
  }
}

async function openExternalWebModal(engine: 'nginx' | 'caddy') {
  if (externalModalEngine.value !== engine) {
    activeExtFile.value = null
    activeExtContent.value = ''
    selectedAdoptPaths.value = []
    // For Nginx default preserve_raw=true (keeps multi-location/upstream); for Caddy default false so sites become engine-agnostic unless complex!
    adoptPreserveRaw.value = engine === 'nginx'
  }
  externalModalEngine.value = engine
  showExternalWebModal.value = true
  extSaveError.value = ''
  await loadExternalForEngine(engine)
  const list = currentExternalFiles.value
  if (!activeExtFile.value && list.length > 0) {
    const preferred = list.find((f) => f.adoptable) || list[0]
    await selectExternalFileForEdit(preferred)
  }
}

async function selectExternalFileForEdit(item: ExternalNginxFileItem) {
  const eng = externalModalEngine.value
  activeExtFile.value = item
  extSaveError.value = ''
  loadingExtFileContent.value = true
  try {
    const res = await apiRequest<{ content: string }>(
      `/nodes/local/webserver/${eng}/external/file?path=${encodeURIComponent(item.path)}`
    )
    activeExtContent.value = res.content || ''
  } catch (err: any) {
    message.error(err?.message || `读取外部 ${externalModalEngineLabel.value} 配置失败`)
  } finally {
    loadingExtFileContent.value = false
  }
}

async function saveExternalWebFile() {
  if (!activeExtFile.value) return
  const eng = externalModalEngine.value
  savingExtFileContent.value = true
  extSaveError.value = ''
  try {
    await apiRequest(`/nodes/local/webserver/${eng}/external/file`, {
      method: 'PUT',
      body: JSON.stringify({
        path: activeExtFile.value.path,
        content: activeExtContent.value
      })
    })
    message.success(
      eng === 'caddy'
        ? 'Caddy 配置已通过语法校验并保存'
        : 'Nginx 配置已通过 nginx -t 校验并热重载生效'
    )
    await loadExternalForEngine(eng)
  } catch (err: any) {
    extSaveError.value = err?.message || '配置语法校验未通过，已自动还原原配置文件'
  } finally {
    savingExtFileContent.value = false
  }
}

function toggleSelectAdoptPath(path: string, checked: boolean) {
  if (checked) {
    if (!selectedAdoptPaths.value.includes(path)) {
      selectedAdoptPaths.value = [...selectedAdoptPaths.value, path]
    }
  } else {
    selectedAdoptPaths.value = selectedAdoptPaths.value.filter((p) => p !== path)
  }
}

function selectAllAdoptableFiles() {
  const allAdoptable = currentExternalFiles.value.filter((f) => f.adoptable).map((f) => f.path)
  if (selectedAdoptPaths.value.length === allAdoptable.length) {
    selectedAdoptPaths.value = []
  } else {
    selectedAdoptPaths.value = allAdoptable
  }
}

async function adoptExternalFiles(paths: string[]) {
  if (!paths.length) {
    message.warning('请先勾选要纳管的配置文件')
    return
  }
  const eng = externalModalEngine.value
  adoptingExternal.value = true
  try {
    const res = await apiRequest<{
      adopted_sites_count: number
      imported_certs: number
      backup_files: string[]
      warnings?: string[]
    }>(`/nodes/local/webserver/${eng}/external/adopt`, {
      method: 'POST',
      body: JSON.stringify({
        paths,
        preserve_raw: adoptPreserveRaw.value
      })
    })
    message.success(
      `成功从 ${externalModalEngineLabel.value} 纳管 ${res.adopted_sites_count} 个站点${res.imported_certs ? `（同步导入 ${res.imported_certs} 张本地 SSL 证书）` : ''}，原配置已自动备份为 .bak`
    )
    if (res.warnings && res.warnings.length > 0) {
      message.warning(res.warnings.join('；'))
    }
    selectedAdoptPaths.value = []
    await Promise.all([loadWebServer(), loadSites(), loadCerts(), loadExternalForEngine(eng)])
    if (currentExternalFiles.value.length > 0 && !activeExtFile.value) {
      await selectExternalFileForEdit(currentExternalFiles.value[0])
    }
  } catch (err: any) {
    message.error(err?.message || '纳管失败（原配置文件已自动无损还原）')
  } finally {
    adoptingExternal.value = false
  }
}

onMounted(() => {
  loadWebServer()
  loadSites()
  loadCerts()
  loadDNSAccounts()
  loadPHPVersions()
  loadSiteUsers()
  loadSiteRuntimes()
  loadAllExternalConfigs()
})

onUnmounted(() => {
  if (taskPollTimer) window.clearInterval(taskPollTimer)
})
</script>

<template>
  <div class="zp-page">
    <PageHeader
      icon="globe"
      title="网站与证书管理"
      subtitle="按项目类型独立分栏托管，双一等 Web 引擎一键重渲染，统一签发与自动续期 SSL 证书"
    >
      <template #extra>
        <n-button size="small" secondary :loading="loadingExternalWeb" @click="loadWebServer(); loadSites(); loadAllExternalConfigs()">
          <template #icon><ZpIcon name="refresh" :size="14" /></template>
          同步状态
        </n-button>
      </template>
    </PageHeader>

    <!-- Modern Engine & Site KPI Strip -->
    <div class="zp-stat-strip">
      <div
        v-for="eng in engines"
        :key="eng.id"
        class="zp-stat-pill"
        :style="activeEngine === eng.id ? 'border-color: var(--zp-accent); background: var(--zp-bg-surface)' : ''"
      >
        <div class="zp-stat-icon" :class="activeEngine === eng.id ? '' : 'is-sky'">
          <ZpIcon name="server" :size="19" />
        </div>
        <div style="flex: 1; min-width: 0">
          <div style="display: flex; align-items: center; gap: 6px; flex-wrap: wrap">
            <strong style="font-size: 14.5px">{{ eng.name }}</strong>
            <template v-if="activeEngine === eng.id">
              <n-tag v-if="eng.installed" size="tiny" type="primary" :bordered="false">当前启用</n-tag>
              <n-tag v-else size="tiny" type="info" :bordered="false">默认引擎</n-tag>
            </template>
            <n-tag v-if="eng.installed && activeEngine === eng.id" size="tiny" :type="eng.running ? 'success' : 'warning'" :bordered="false">
              {{ eng.version || '' }} · {{ eng.running ? '运行中' : '未启动' }}
            </n-tag>
            <n-tag v-else-if="eng.installed" size="tiny" type="info" :bordered="false">
              {{ eng.version ? `${eng.version} · 待命` : '已安装 · 待命' }}
            </n-tag>
            <n-tag v-else size="tiny" :bordered="false">未安装</n-tag>
          </div>
          <div style="margin-top: 6px; display: flex; gap: 6px; flex-wrap: wrap">
            <n-button
              v-if="eng.installed && activeEngine !== eng.id"
              size="tiny"
              type="primary"
              secondary
              :loading="switchingEngine"
              @click="selectEngine(eng.id)"
            >
              切换为 {{ eng.name }}
            </n-button>
            <n-button
              v-if="!eng.installed"
              size="tiny"
              type="primary"
              secondary
              @click="openInstallEngineModal(eng.id)"
            >
              选版本安装
            </n-button>
            <n-button
              v-if="eng.installed || externalFilesMap[eng.id].length > 0"
              size="tiny"
              :type="externalAdoptableMap[eng.id] > 0 ? 'warning' : 'default'"
              secondary
              @click="openExternalWebModal(eng.id)"
            >
              本机配置{{ externalAdoptableMap[eng.id] > 0 ? ` (待纳管 ${externalAdoptableMap[eng.id]})` : externalFilesMap[eng.id].length > 0 ? ` (${externalFilesMap[eng.id].length})` : '' }}
            </n-button>
          </div>
        </div>
      </div>

      <div class="zp-stat-pill">
        <div class="zp-stat-icon is-emerald">
          <ZpIcon name="globe" :size="19" />
        </div>
        <div>
          <div class="zp-stat-label">托管项目总数</div>
          <div class="zp-stat-value">{{ sites.length }} <small style="font-size: 12px; font-weight: 500; color: var(--zp-text-muted)">个站点</small></div>
        </div>
      </div>

      <div class="zp-stat-pill">
        <div class="zp-stat-icon is-amber">
          <ZpIcon name="lock" :size="19" />
        </div>
        <div>
          <div class="zp-stat-label">SSL 证书库</div>
          <div class="zp-stat-value">{{ certs.length }} <small style="font-size: 12px; font-weight: 500; color: var(--zp-text-muted)">张托管证书</small></div>
        </div>
      </div>
    </div>

    <n-alert
      v-if="externalAdoptableMap.nginx > 0 || externalAdoptableMap.caddy > 0"
      type="info"
      style="margin-bottom: 14px"
    >
      <div style="display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap">
        <span>
          检测到本机存在未纳管的存量站点配置文件（<template v-if="externalAdoptableMap.nginx > 0">Nginx <strong>{{ externalAdoptableMap.nginx }}</strong> 个</template><template v-if="externalAdoptableMap.nginx > 0 && externalAdoptableMap.caddy > 0">、</template><template v-if="externalAdoptableMap.caddy > 0">Caddy <strong>{{ externalAdoptableMap.caddy }}</strong> 个</template>），支持直接在面板<strong>原位在线编辑</strong>或<strong>一键无损纳管进网站列表</strong>。
        </span>
        <n-space :size="8">
          <n-button
            v-if="externalAdoptableMap.nginx > 0"
            size="tiny"
            type="primary"
            secondary
            @click="openExternalWebModal('nginx')"
          >
            查看 / 纳管 Nginx ({{ externalAdoptableMap.nginx }})
          </n-button>
          <n-button
            v-if="externalAdoptableMap.caddy > 0"
            size="tiny"
            type="primary"
            secondary
            @click="openExternalWebModal('caddy')"
          >
            查看 / 纳管 Caddy ({{ externalAdoptableMap.caddy }})
          </n-button>
        </n-space>
      </div>
    </n-alert>

    <n-card size="small">
      <n-tabs v-model:value="activeMainTab" type="line" animated>
        <!-- Tab 1: PHP 项目 -->
        <n-tab-pane name="php" :tab="`PHP 项目 (${phpSites.length})`">
          <div class="zp-toolbar" style="margin-bottom: 12px">
            <n-space align="center" wrap>
              <n-button size="small" type="primary" @click="openCreateSite('php')">+ 添加 PHP 站点</n-button>
              <n-input
                v-model:value="searchKeyword"
                size="small"
                clearable
                placeholder="搜索域名 / 名称 / 目录..."
                style="width: 220px"
              />
            </n-space>
            <n-space align="center" size="small" wrap>
              <template v-if="installedPHPList.length > 0">
                <n-tag v-for="pv in installedPHPList" :key="pv.version" size="small" type="success" :bordered="false">
                  {{ pv.display_name }} 已就绪
                </n-tag>
              </template>
              <n-tag v-else size="small" type="warning" :bordered="false">
                尚未安装 PHP（可在左侧「PHP 运行时」按需安装多版本）
              </n-tag>
              <n-button size="small" @click="loadSites(); loadPHPVersions()" :loading="loadingSites">刷新</n-button>
            </n-space>
          </div>
          <n-data-table :columns="phpColumns" :data="filteredPHPSites" :loading="loadingSites" :bordered="false" size="small" />
        </n-tab-pane>

        <!-- Tab 2: Java 项目 -->
        <n-tab-pane name="java" :tab="`Java 项目 (${javaSites.length})`">
          <div class="zp-toolbar" style="margin-bottom: 12px">
            <n-space align="center" wrap>
              <n-button size="small" type="primary" @click="openCreateSite('java')">+ 添加 Java 项目</n-button>
              <n-button size="small" secondary type="warning" @click="openRuntimeManager('java')">
                JDK 版本管理 ({{ javaRuntimes.length }})
              </n-button>
              <n-input
                v-model:value="searchKeyword"
                size="small"
                clearable
                placeholder="搜索域名 / JAR / 目录..."
                style="width: 220px"
              />
            </n-space>
            <n-space align="center" size="small" wrap>
              <n-tag v-if="javaRuntimes.length > 0" size="small" type="success" :bordered="false">
                已就绪 {{ javaRuntimes.length }} 个 JDK 环境
              </n-tag>
              <n-tag v-else size="small" type="warning" :bordered="false">
                未检测到 JDK（点击左侧「JDK 版本管理」在线拉取任意版本或绑定本地目录）
              </n-tag>
              <n-button size="small" @click="loadSites(); loadSiteRuntimes()" :loading="loadingSites">刷新</n-button>
            </n-space>
          </div>
          <n-data-table :columns="javaColumns" :data="filteredJavaSites" :loading="loadingSites" :bordered="false" size="small" />
        </n-tab-pane>

        <!-- Tab 3: Python 项目 -->
        <n-tab-pane name="python" :tab="`Python 项目 (${pythonSites.length})`">
          <div class="zp-toolbar" style="margin-bottom: 12px">
            <n-space align="center" wrap>
              <n-button size="small" type="primary" @click="openCreateSite('python')">+ 添加 Python 项目</n-button>
              <n-button size="small" secondary type="info" @click="openRuntimeManager('python')">
                Python 版本管理 ({{ pythonRuntimes.length }})
              </n-button>
              <n-input
                v-model:value="searchKeyword"
                size="small"
                clearable
                placeholder="搜索域名 / 入口 / 目录..."
                style="width: 220px"
              />
            </n-space>
            <n-space align="center" size="small" wrap>
              <n-tag v-if="pythonRuntimes.length > 0" size="small" type="success" :bordered="false">
                已识别 {{ pythonRuntimes.length }} 个 Python 解释器 (支持按站点独立 .venv)
              </n-tag>
              <n-tag v-else size="small" type="warning" :bordered="false">
                未检测到 Python 3（点击左侧「Python 版本管理」安装或导入路径）
              </n-tag>
              <n-button size="small" @click="loadSites(); loadSiteRuntimes()" :loading="loadingSites">刷新</n-button>
            </n-space>
          </div>
          <n-data-table :columns="pythonColumns" :data="filteredPythonSites" :loading="loadingSites" :bordered="false" size="small" />
        </n-tab-pane>

        <!-- Tab 4: 反向代理 -->
        <n-tab-pane name="proxy" :tab="`反向代理 (${proxySites.length})`">
          <div class="zp-toolbar" style="margin-bottom: 12px">
            <n-space align="center" wrap>
              <n-button size="small" type="primary" @click="openCreateSite('proxy')">+ 添加反向代理</n-button>
              <n-input
                v-model:value="searchKeyword"
                size="small"
                clearable
                placeholder="搜索域名 / 上游地址..."
                style="width: 220px"
              />
            </n-space>
            <n-space align="center" size="small">
              <span style="font-size: 12px; color: var(--zp-text-secondary)">适用于 Node.js / Go / Docker 容器及任意 HTTP/WS 端口服务</span>
              <n-button size="small" @click="loadSites" :loading="loadingSites">刷新</n-button>
            </n-space>
          </div>
          <n-data-table :columns="proxyColumns" :data="filteredProxySites" :loading="loadingSites" :bordered="false" size="small" />
        </n-tab-pane>

        <!-- Tab 5: 纯静态站 -->
        <n-tab-pane name="static" :tab="`纯静态站 (${staticSites.length})`">
          <div class="zp-toolbar" style="margin-bottom: 12px">
            <n-space align="center" wrap>
              <n-button size="small" type="primary" @click="openCreateSite('static')">+ 添加静态网站</n-button>
              <n-input
                v-model:value="searchKeyword"
                size="small"
                clearable
                placeholder="搜索域名 / 根目录..."
                style="width: 220px"
              />
            </n-space>
            <n-button size="small" @click="loadSites" :loading="loadingSites">刷新</n-button>
          </div>
          <n-data-table :columns="staticColumns" :data="filteredStaticSites" :loading="loadingSites" :bordered="false" size="small" />
        </n-tab-pane>

        <!-- Tab 6: 全部网站汇总 -->
        <n-tab-pane name="all" :tab="`全部 (${sites.length})`">
          <div class="zp-toolbar" style="margin-bottom: 12px">
            <n-space align="center" wrap>
              <n-button size="small" type="primary" @click="openCreateSite()">+ 新建网站 (自选类型)</n-button>
              <n-input
                v-model:value="searchKeyword"
                size="small"
                clearable
                placeholder="跨全部类型搜索..."
                style="width: 220px"
              />
            </n-space>
            <n-button size="small" @click="loadSites" :loading="loadingSites">刷新</n-button>
          </div>
          <n-data-table :columns="allSiteColumns" :data="filteredAllSites" :loading="loadingSites" :bordered="false" size="small" />
        </n-tab-pane>

        <!-- Tab 7: SSL 证书管理 -->
        <n-tab-pane name="certs" :tab="`SSL 证书 (${certs.length})`">
          <div class="zp-toolbar" style="margin-bottom: 12px">
            <n-space wrap>
              <n-button size="small" type="primary" @click="loadDNSAccounts(); showACMEModal = true">
                申请 ACME 免费证书 (Let's Encrypt)
              </n-button>
              <n-button size="small" secondary @click="showImportCertModal = true">导入已有 PEM 证书</n-button>
              <n-button size="small" quaternary @click="showSelfSignedModal = true">生成自签测试证书</n-button>
            </n-space>
            <n-button size="small" @click="loadCerts" :loading="loadingCerts">刷新</n-button>
          </div>
          <n-data-table :columns="certColumns" :data="certs" :loading="loadingCerts" :bordered="false" size="small" />
        </n-tab-pane>

        <n-tab-pane name="dns" :tab="`DNS 凭据 (${dnsAccounts.length})`">
          <n-alert type="info" style="margin-bottom: 14px">
            DNS API 密钥在服务端通过 <code>secret.key</code> 派生的 AES-256-GCM 加密存储，用于自动签发和续期泛域名证书（<code>*.example.com</code>）。
          </n-alert>

          <div class="zp-toolbar" style="margin-bottom: 14px">
            <n-space align="center" wrap>
              <n-input v-model:value="dnsName" size="small" placeholder="账户备注（如 主域名 Cloudflare）" style="width: 210px" />
              <n-select
                v-model:value="dnsProvider"
                size="small"
                style="width: 150px"
                :options="[
                  { label: 'Cloudflare', value: 'cloudflare' },
                  { label: 'Webhook DNS', value: 'webhook' }
                ]"
              />
              <n-input
                v-if="dnsProvider === 'cloudflare'"
                v-model:value="dnsCFToken"
                size="small"
                type="password"
                show-password-on="click"
                placeholder="Cloudflare API Token (Zone.DNS 编辑权限)"
                style="width: 290px"
              />
              <template v-else>
                <n-input v-model:value="dnsWebhookURL" size="small" placeholder="Webhook URL" style="width: 230px" />
                <n-input v-model:value="dnsWebhookSecret" size="small" type="password" placeholder="Secret (选填)" style="width: 140px" />
              </template>
              <n-button size="small" type="primary" @click="createDNSAccount">保存凭据</n-button>
            </n-space>
          </div>

          <n-data-table :columns="dnsColumns" :data="dnsAccounts" :loading="loadingDNS" :bordered="false" size="small" />
        </n-tab-pane>
      </n-tabs>
    </n-card>

    <!-- Create / Edit Site Modal -->
    <n-modal
      v-model:show="showSiteModal"
      preset="card"
      :title="siteModalTitle"
      style="max-width: 640px"
    >
      <n-form label-placement="left" label-width="115" @submit.prevent="submitSite">
        <n-form-item v-if="!modalLockedType" label="项目类型">
          <n-select
            :value="siteType"
            :options="[
              { label: 'PHP 动态网站 (PHP-FPM 独立隔离池)', value: 'php' },
              { label: 'Java 应用项目 (JAR / Spring Boot 系统服务托管)', value: 'java' },
              { label: 'Python 应用项目 (FastAPI / Django / Flask + venv 托管)', value: 'python' },
              { label: '通用反向代理 (Node / Go / Docker / 已有端口服务)', value: 'proxy' },
              { label: '纯静态网站 (HTML / SPA)', value: 'static' }
            ]"
            @update:value="onSiteTypeChange"
          />
        </n-form-item>
        <n-form-item label="绑定域名">
          <n-input
            v-model:value="siteDomainsText"
            type="textarea"
            :rows="2"
            placeholder="每行或空格分隔多个域名，如 example.com www.example.com"
          />
        </n-form-item>
        <n-form-item label="项目备注名">
          <n-input v-model:value="siteName" placeholder="留空默认使用首个域名" />
        </n-form-item>
        <n-form-item v-if="siteType !== 'proxy'" :label="siteType === 'java' || siteType === 'python' ? '项目根目录' : '网站根目录'">
          <div class="zp-form-inline-row">
            <n-input v-model:value="siteRootDir" class="zp-flex-fill" placeholder="留空自动创建 /var/www/<域名>" />
            <n-button class="zp-flex-fixed" secondary @click="openRootDirPicker">
              <template #icon><ZpIcon name="folder" :size="15" /></template>
              选择目录
            </n-button>
          </div>
        </n-form-item>
        <n-form-item v-else label="上游目标地址">
          <n-input v-model:value="siteUpstream" placeholder="例如 http://127.0.0.1:3000" />
        </n-form-item>

        <template v-if="siteType === 'java'">
          <n-alert type="info" style="margin-bottom: 14px">
            ZeroPanel 将为该项目生成原生 <code>systemd</code> / <code>OpenRC</code> 守护服务（以独立低权限账号运行，停止或卸载面板均不会中断业务），并自动联动 {{ activeEngine.toUpperCase() }} 反向代理与 HTTPS。
          </n-alert>
          <n-form-item label="选择 JDK 环境">
            <div class="zp-form-inline-row">
              <n-select
                v-model:value="siteAppRuntime"
                class="zp-flex-fill"
                :consistent-menu-width="false"
                :options="
                  javaRuntimes.length > 0
                    ? javaRuntimes.map((j) => ({
                        label: j.label,
                        value: j.id
                      }))
                    : [{ label: '系统默认 Java (/usr/bin/java)', value: 'system' }]
                "
              />
              <n-button class="zp-flex-fixed" secondary @click="openRuntimeManager('java')">管理 JDK</n-button>
            </div>
          </n-form-item>
          <n-form-item label="JAR 相对路径">
            <div class="zp-form-inline-row">
              <n-input
                v-model:value="siteAppEntry"
                class="zp-flex-fill"
                placeholder="相对于项目根目录，例如 app.jar 或 target/demo-1.0.jar"
              />
              <n-button class="zp-flex-fixed" secondary @click="openEntryFilePicker('jar_entry')">选择 JAR</n-button>
            </div>
          </n-form-item>
          <n-form-item label="内部监听端口">
            <n-space align="center" wrap>
              <n-input-number v-model:value="siteAppPort" :min="1024" :max="65535" style="width: 150px" />
              <span style="font-size: 12px; opacity: 0.7">自动注入 <code>-Dserver.port</code>、<code>SERVER_PORT</code> 与 <code>JAVA_HOME</code></span>
            </n-space>
          </n-form-item>
          <n-form-item label="JVM 与启动参数">
            <n-input
              v-model:value="siteAppArgs"
              placeholder="-Xms128m -Xmx512m --spring.profiles.active=prod"
            />
          </n-form-item>
          <n-form-item label="环境变量">
            <n-input
              v-model:value="siteAppEnv"
              type="textarea"
              :rows="2"
              placeholder="选填，每行一个 KEY=VALUE，例如 SPRING_DATASOURCE_PASSWORD=secret"
              style="font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px"
            />
          </n-form-item>
        </template>

        <template v-if="siteType === 'python'">
          <n-alert type="info" style="margin-bottom: 14px">
            支持按站点指定不同版本的 Python 基础解释器构建独立 <code>.venv</code> 虚拟环境，并托管为原生系统服务（<code>uvicorn</code> / <code>gunicorn</code> / 脚本直启）。
          </n-alert>
          <n-form-item label="Python 解释器">
            <div class="zp-form-inline-row">
              <n-select
                v-model:value="sitePythonRuntime"
                class="zp-flex-fill"
                :consistent-menu-width="false"
                :options="[
                  { label: '自动使用系统默认 Python 3', value: '' },
                  ...pythonRuntimes.map((p) => ({
                    label: p.label,
                    value: p.id
                  }))
                ]"
              />
              <n-button class="zp-flex-fixed" secondary @click="openRuntimeManager('python')">管理版本</n-button>
            </div>
          </n-form-item>
          <n-form-item label="运行模式">
            <n-select
              :value="siteAppRuntime"
              :options="pythonModes"
              @update:value="onPythonModeChange"
            />
          </n-form-item>
          <n-form-item :label="siteAppRuntime === 'python' ? '启动脚本路径' : 'ASGI/WSGI 入口'">
            <div class="zp-form-inline-row">
              <n-input
                v-model:value="siteAppEntry"
                class="zp-flex-fill"
                :placeholder="
                  siteAppRuntime === 'gunicorn'
                    ? '例如 app:app 或 myproject.wsgi:application'
                    : siteAppRuntime === 'python'
                      ? '例如 app.py'
                      : '例如 main:app'
                "
              />
              <n-button
                v-if="siteAppRuntime === 'python'"
                class="zp-flex-fixed"
                secondary
                @click="openEntryFilePicker('py_entry')"
              >
                选择脚本
              </n-button>
            </div>
          </n-form-item>
          <n-form-item label="内部监听端口">
            <n-space align="center" wrap>
              <n-input-number v-model:value="siteAppPort" :min="1024" :max="65535" style="width: 150px" />
              <span style="font-size: 12px; opacity: 0.7">仅绑定 <code>127.0.0.1:{{ siteAppPort }}</code>，由 {{ activeEngine.toUpperCase() }} 对外反代</span>
            </n-space>
          </n-form-item>
          <n-form-item label="额外启动参数">
            <n-input
              v-model:value="siteAppArgs"
              :placeholder="siteAppRuntime === 'gunicorn' ? '例如 -w 4 --timeout 60' : '选填，例如 --workers 2'"
            />
          </n-form-item>
          <n-form-item label="环境变量">
            <n-input
              v-model:value="siteAppEnv"
              type="textarea"
              :rows="2"
              placeholder="选填，每行一个 KEY=VALUE，例如 DJANGO_SETTINGS_MODULE=config.settings"
              style="font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px"
            />
          </n-form-item>
          <n-form-item v-if="!editingSiteID" label="初始化 .venv">
            <n-space align="center">
              <n-switch v-model:value="siteInitPythonVenv" size="small" />
              <span style="font-size: 12px; opacity: 0.78">创建后自动构建 <code>.venv</code> 并安装框架与 <code>requirements.txt</code></span>
            </n-space>
          </n-form-item>
        </template>

        <template v-if="siteType === 'php'">
          <n-form-item label="PHP 版本">
            <div style="width: 100%">
              <n-select
                v-model:value="sitePHPVersion"
                :options="
                  phpVersions.filter((v) => v.installed).length > 0
                    ? phpVersions
                        .filter((v) => v.installed)
                        .map((v) => ({ label: `${v.display_name} (已安装 · FPM 隔离池)`, value: v.version }))
                    : [{ label: '暂未安装 PHP，请先前往「PHP 运行时」安装', value: sitePHPVersion, disabled: true }]
                "
              />
              <div style="margin-top: 4px; font-size: 12px; opacity: 0.7">
                编辑站点切换版本时，系统将自动销毁旧版本 FPM 池、在新版本生成 <code>ondemand</code> 池并重载 Web 服务器。
              </div>
            </div>
          </n-form-item>
        </template>

        <template v-if="siteType === 'php' || siteType === 'java' || siteType === 'python'">
          <n-form-item label="系统运行用户">
            <div style="width: 100%">
              <n-select
                v-model:value="siteUserMode"
                :options="[
                  { label: '默认独立隔离用户 (自动创建 zp_<域名>)', value: 'auto' },
                  { label: '与已有站点共享运行用户', value: 'share' },
                  { label: '指定已有非特权系统账号 (如 www)', value: 'custom' }
                ]"
              />
              <n-select
                v-if="siteUserMode === 'share'"
                v-model:value="siteUserValue"
                style="margin-top: 8px"
                placeholder="选择已创建的站点用户"
                :options="
                  siteUsers.map((u) => ({
                    label: `${u.username} (${u.managed_by_panel ? '面板托管隔离账号' : '导入账号'})`,
                    value: u.username
                  }))
                "
              />
              <n-input
                v-else-if="siteUserMode === 'custom'"
                v-model:value="siteUserValue"
                style="margin-top: 8px"
                placeholder="输入已有非特权系统用户名（严禁使用 root / nginx / www-data / caddy / zeropanel）"
              />
            </div>
          </n-form-item>

          <n-form-item v-if="siteType === 'php'" label="FPM 最大子进程">
            <n-space align="center">
              <n-input-number v-model:value="siteFPMMaxChildren" :min="1" :max="500" style="width: 140px" />
              <span style="font-size: 12px; opacity: 0.7">pm = ondemand，空闲 10s 自动退出释放内存</span>
            </n-space>
          </n-form-item>

          <n-form-item label="可写相对目录">
            <n-input
              v-model:value="siteWritableDirsText"
              placeholder="逗号分隔，如 logs, uploads, storage（SELinux Enforcing 下自动标记读写标签）"
            />
          </n-form-item>
        </template>
        <n-form-item label="SSL 证书">
          <n-select
            v-model:value="siteCertID"
            :options="[
              { label: '不启用 HTTPS (仅 HTTP)', value: 0 },
              ...certs.map((c) => ({
                label: `#${c.id} ${c.name} (${(c.domains || []).join(', ')})`,
                value: c.id
              }))
            ]"
          />
        </n-form-item>
        <n-form-item v-if="siteCertID > 0" label="HTTPS 选项">
          <n-space size="large">
            <n-space align="center" size="small">
              <n-switch v-model:value="siteForceHTTPS" size="small" />
              <span>强制跳转 HTTPS (301)</span>
            </n-space>
            <n-space align="center" size="small">
              <n-switch v-model:value="siteHTTP2" size="small" />
              <span>启用 HTTP/2</span>
            </n-space>
          </n-space>
        </n-form-item>
        <n-form-item label="开启 Gzip">
          <n-switch v-model:value="siteGzip" size="small" />
        </n-form-item>
        <n-form-item v-if="siteType === 'static' || siteType === 'php'" label="默认首页">
          <n-input v-model:value="siteIndexFiles" placeholder="index.php index.html index.htm" />
        </n-form-item>
        <n-form-item label="自定义配置片段">
          <div style="width: 100%">
            <n-input
              v-model:value="siteCustomConfig"
              type="textarea"
              :rows="3"
              placeholder="选填，Nginx server {} 自定义指令片段（请勿直接修改生成的系统配置文件，以免下次重渲染被覆盖）"
              style="font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px"
            />
          </div>
        </n-form-item>
        <n-space justify="end">
          <n-button @click="showSiteModal = false">取消</n-button>
          <n-button type="primary" :loading="savingSite" attr-type="submit">保存并应用</n-button>
        </n-space>
      </n-form>
    </n-modal>

    <!-- Dynamic JDK & Python Runtime Manager Modal (§9.3.2) -->
    <n-modal
      v-model:show="showRuntimeMgrModal"
      preset="card"
      :title="runtimeMgrLang === 'java' ? 'JDK 多版本动态管理 (自动扫描 · 在线拉取 · 自定义路径)' : 'Python 多解释器版本管理 (自动扫描 · 系统源 · 自定义路径)'"
      style="max-width: 820px"
    >
      <n-space vertical size="medium">
        <div>
          <div style="margin-bottom: 8px; font-weight: 600; font-size: 13px">
            当前节点可用环境（自动扫描 <code>/usr/lib/jvm</code>、<code>/usr/local</code>、<code>/opt</code> 及面板安装项）：
          </div>
          <n-data-table :columns="runtimeInventoryColumns" :data="currentRuntimeList" size="small" :max-height="220" />
        </div>

        <n-card size="small" title="新增或安装其他版本" embedded>
          <div class="zp-mode-grid">
            <button
              v-if="runtimeMgrLang === 'java'"
              type="button"
              class="zp-mode-card"
              :class="{ 'is-active': runtimeAddTab === 'adoptium' }"
              @click="runtimeAddTab = 'adoptium'"
            >
              <span class="zp-mode-card-icon"><ZpIcon name="globe" :size="16" /></span>
              <span>
                <div class="zp-mode-card-title">Adoptium 官方在线源</div>
                <div class="zp-mode-card-desc">拉取任意版本 JRE / JDK (含 LTS)</div>
              </span>
            </button>

            <button
              type="button"
              class="zp-mode-card"
              :class="{ 'is-active': runtimeAddTab === 'pkg' }"
              @click="runtimeAddTab = 'pkg'"
            >
              <span class="zp-mode-card-icon"><ZpIcon name="layers" :size="16" /></span>
              <span>
                <div class="zp-mode-card-title">系统软件源安装</div>
                <div class="zp-mode-card-desc">实时查询 apt / dnf / apk 仓库</div>
              </span>
            </button>

            <button
              type="button"
              class="zp-mode-card"
              :class="{ 'is-active': runtimeAddTab === 'custom' }"
              @click="runtimeAddTab = 'custom'"
            >
              <span class="zp-mode-card-icon"><ZpIcon name="folder" :size="16" /></span>
              <span>
                <div class="zp-mode-card-title">本地目录 / 归档导入</div>
                <div class="zp-mode-card-desc">绑定已有路径或下载 .tar.gz</div>
              </span>
            </button>
          </div>

          <div v-if="runtimeMgrLang === 'java' && runtimeAddTab === 'adoptium'">
            <n-space vertical size="small">
              <n-alert :type="adoptiumCatalog.online ? 'success' : 'warning'">
                <template v-if="adoptiumCatalog.online">
                  已实时同步 Eclipse Adoptium 上游可用版本列表（覆盖全部 LTS 与最新特性版，Alpine 自动匹配 <code>musl</code> 构建，强制校验官方 SHA-256 并解压至独立目录 <code>/usr/local/lib/zp-runtimes/java/</code>，不受系统老旧 apt/dnf 软件源限制）。
                </template>
                <template v-else>
                  {{ adoptiumCatalog.error_message || '当前显示内置候选版本列表；若服务器处于内网离线环境，可切换至右侧「本地目录 / 归档导入」。' }}
                </template>
              </n-alert>
              <n-space align="center" wrap>
                <span>选择大版本：</span>
                <n-select
                  v-model:value="selectedAdoptiumVer"
                  :loading="loadingAdoptium"
                  style="width: 220px"
                  :options="
                    (adoptiumCatalog.releases || []).map((v) => ({
                      label: `OpenJDK ${v}${(adoptiumCatalog.lts_releases || []).includes(v) ? ' (LTS 长期支持)' : ''}`,
                      value: v
                    }))
                  "
                />
                <span>构建形态：</span>
                <n-select
                  v-model:value="selectedAdoptiumImage"
                  style="width: 230px"
                  :options="[
                    { label: 'JRE 精简运行环境 (推荐部署 JAR)', value: 'jre' },
                    { label: '完整 JDK (含 javac / jstack 等工具)', value: 'jdk' }
                  ]"
                />
                <n-button type="primary" :loading="submittingRuntime" @click="submitInstallAdoptium">
                  下载校验并安装
                </n-button>
              </n-space>
            </n-space>
          </div>

          <div v-else-if="runtimeAddTab === 'pkg'">
            <n-space v-if="currentOSPackages.length > 0" vertical size="small">
              <div
                v-for="opt in currentOSPackages"
                :key="opt.version + opt.packages.join(',')"
                style="display: flex; justify-content: space-between; align-items: center; padding: 8px 12px; border-radius: 6px; border: 1px solid rgba(128,128,128,0.2)"
              >
                <div>
                  <strong>{{ opt.label }}</strong>
                  <span v-if="opt.repo_version" style="margin-left: 8px; font-size: 12px; opacity: 0.65">
                    仓库版本: {{ opt.repo_version }}
                  </span>
                </div>
                <n-button size="tiny" type="primary" secondary :loading="submittingRuntime" @click="submitInstallOSPkg(opt)">
                  通过包管理器安装
                </n-button>
              </div>
            </n-space>
            <n-alert v-else type="info">
              当前环境未查询到额外的发行版包管理器候选包（非 Linux 开发机或仓库缓存未初始化），可使用「Adoptium 官方在线源」或「本地目录 / 归档导入」。
            </n-alert>
          </div>

          <div v-else-if="runtimeAddTab === 'custom'">
            <n-space vertical size="medium">
              <div>
                <div style="font-size: 12px; font-weight: 600; margin-bottom: 6px">
                  方式 A：直接绑定服务器上已有的目录或可执行文件（适用于 Oracle JDK / GraalVM / Dragonwell / Conda / pyenv）
                </div>
                <n-space align="center" wrap>
                  <n-input
                    v-model:value="customRtPath"
                    style="width: 320px"
                    :placeholder="
                      runtimeMgrLang === 'java'
                        ? '输入 JAVA_HOME 或 bin/java 路径，如 /opt/graalvm-21'
                        : '输入解释器或环境目录，如 /opt/conda/bin/python3'
                    "
                  />
                  <n-button secondary @click="openCustomRuntimePicker">浏览选择</n-button>
                  <n-input v-model:value="customRtName" style="width: 180px" placeholder="备注名称 (选填)" />
                  <n-button type="primary" secondary :loading="submittingRuntime" @click="submitRegisterCustomPath">
                    校验并绑定
                  </n-button>
                </n-space>
              </div>

              <div style="border-top: 1px dashed rgba(128,128,128,0.25); padding-top: 10px">
                <div style="font-size: 12px; font-weight: 600; margin-bottom: 6px">
                  方式 B：从自定义镜像 URL 下载解压 <code>.tar.gz</code> 二进制包（支持内网软件源 / 国内镜像）
                </div>
                <n-space align="center" wrap>
                  <n-input v-model:value="tarballRtURL" style="width: 300px" placeholder="https://mirror.example.com/jdk-17.0.13_linux-x64.tar.gz" />
                  <n-input v-model:value="tarballRtSHA256" style="width: 190px" placeholder="SHA-256 校验值 (选填)" />
                  <n-input v-model:value="tarballRtName" style="width: 140px" placeholder="备注名称" />
                  <n-button type="primary" secondary :loading="submittingRuntime" @click="submitInstallTarball">
                    下载安装
                  </n-button>
                </n-space>
              </div>
            </n-space>
          </div>
        </n-card>
      </n-space>
    </n-modal>

    <!-- Engine Version Picker Modal -->
    <n-modal
      v-model:show="showWebVerModal"
      preset="card"
      :title="`选择 ${webVerTargetEngine === 'nginx' ? 'Nginx' : 'Caddy'} 安装版本`"
      style="max-width: 560px"
    >
      <n-space vertical :size="12">
        <n-select
          v-model:value="webVerChoice"
          :options="
            (engines.find((e) => e.id === webVerTargetEngine)?.version_options || []).map((o) => ({
              label: o.label,
              value: o.value,
              disabled: !o.supported
            }))
          "
        />
        <div style="font-size: 12px; color: var(--zp-text-secondary)">
          {{
            (engines.find((e) => e.id === webVerTargetEngine)?.version_options || []).find(
              (o) => o.value === webVerChoice
            )?.description || ''
          }}
        </div>
        <n-space justify="end">
          <n-button @click="showWebVerModal = false">取消</n-button>
          <n-button type="primary" @click="installEngine(webVerTargetEngine, webVerChoice)">开始安装</n-button>
        </n-space>
      </n-space>
    </n-modal>

    <!-- Editable Site Config & Service Unit Modal -->
    <n-modal
      v-model:show="showPreviewModal"
      preset="card"
      :title="`站点配置编辑与预览 — ${previewSiteName} (${previewEngine.toUpperCase()})`"
      style="max-width: 840px"
    >
      <n-space vertical :size="12">
        <n-alert v-if="rawConfigError" type="error" title="配置校验未通过（已拦截并保持旧配置正常运行）">
          {{ rawConfigError }}
        </n-alert>

        <n-tabs type="line" animated>
          <!-- Tab 1: Web Server Config -->
          <n-tab-pane
            name="web"
            :tab="`Web 虚拟主机配置 (${webEditMode === 'override' ? '整份接管中' : '自动模板 + 片段'})`"
          >
            <div class="zp-mode-grid" style="margin-top: 4px">
              <button
                type="button"
                class="zp-mode-card"
                :class="{ 'is-active': webEditMode === 'template' }"
                @click="switchWebEditMode('template')"
              >
                <span class="zp-mode-card-icon"><ZpIcon name="sparkles" :size="16" /></span>
                <span>
                  <div class="zp-mode-card-title">模板渲染 + 追加片段（推荐）</div>
                  <div class="zp-mode-card-desc">域名/端口/SSL 自动联动，附加指令嵌入 server {}</div>
                </span>
              </button>

              <button
                type="button"
                class="zp-mode-card"
                :class="{ 'is-active': webEditMode === 'override' }"
                @click="switchWebEditMode('override')"
              >
                <span class="zp-mode-card-icon"><ZpIcon name="code" :size="16" /></span>
                <span>
                  <div class="zp-mode-card-title">直接编辑整份配置（专家接管）</div>
                  <div class="zp-mode-card-desc">自由手改全部内容并存入数据库，重渲染不覆盖</div>
                </span>
              </button>
            </div>

            <template v-if="webEditMode === 'template'">
              <div style="font-size: 12px; color: var(--zp-text-secondary); margin-bottom: 6px">
                当前完整渲染结果预览：
              </div>
              <pre class="zp-log-viewer" style="max-height: 240px; margin-bottom: 12px">{{ generatedWebContent }}</pre>

              <div style="font-size: 12.5px; font-weight: 600; margin-bottom: 6px">
                追加自定义指令片段（自动嵌入虚拟主机配置内部）：
              </div>
              <n-input
                v-model:value="editCustomSnippet"
                type="textarea"
                :rows="5"
                placeholder="例如：client_max_body_size 100m;&#10;location /ws/ { ... }"
                style="font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12.5px"
              />
            </template>

            <template v-else>
              <div class="zp-toolbar" style="margin-bottom: 8px">
                <span style="font-size: 12px; color: var(--zp-text-secondary)">
                  正在直接接管整份 {{ previewEngine.toUpperCase() }} 配置（保存时自动执行语法校验，失败自动回滚）：
                </span>
                <n-button size="tiny" secondary @click="resetWebToGenerated">重置回面板自动生成模板</n-button>
              </div>
              <n-input
                v-model:value="editRawWebConfig"
                type="textarea"
                :rows="16"
                style="font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12.5px"
              />
            </template>
          </n-tab-pane>

          <!-- Tab 2: Systemd / OpenRC Service Unit (Java & Python sites) -->
          <n-tab-pane
            v-if="generatedServiceUnit || previewServiceUnit"
            name="service"
            :tab="`应用守护服务单元 (${serviceEditMode === 'override' ? '整份接管中' : '自动模板'})`"
          >
            <div class="zp-mode-grid" style="margin-top: 4px">
              <button
                type="button"
                class="zp-mode-card"
                :class="{ 'is-active': serviceEditMode === 'template' }"
                @click="switchServiceEditMode('template')"
              >
                <span class="zp-mode-card-icon"><ZpIcon name="layers" :size="16" /></span>
                <span>
                  <div class="zp-mode-card-title">面板自动生成服务单元（推荐）</div>
                  <div class="zp-mode-card-desc">随 JDK/Python 版本、端口与启动参数自动同步</div>
                </span>
              </button>

              <button
                type="button"
                class="zp-mode-card"
                :class="{ 'is-active': serviceEditMode === 'override' }"
                @click="switchServiceEditMode('override')"
              >
                <span class="zp-mode-card-icon"><ZpIcon name="code" :size="16" /></span>
                <span>
                  <div class="zp-mode-card-title">直接编辑服务单元（专家接管）</div>
                  <div class="zp-mode-card-desc">自由修改 systemd / OpenRC 参数（禁止提权为 root）</div>
                </span>
              </button>
            </div>

            <template v-if="serviceEditMode === 'template'">
              <pre class="zp-log-viewer" style="max-height: 330px">{{ generatedServiceUnit }}</pre>
            </template>

            <template v-else>
              <div class="zp-toolbar" style="margin-bottom: 8px">
                <span style="font-size: 12px; color: var(--zp-text-secondary)">
                  直接编辑系统服务单元配置（持久化至数据库）：
                </span>
                <n-button size="tiny" secondary @click="resetServiceToGenerated">重置回默认服务模板</n-button>
              </div>
              <n-input
                v-model:value="editRawServiceUnit"
                type="textarea"
                :rows="15"
                style="font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12.5px"
              />
            </template>
          </n-tab-pane>
        </n-tabs>

        <n-space justify="end">
          <n-button @click="showPreviewModal = false">关闭</n-button>
          <n-button type="primary" :loading="savingRawConfig" @click="saveSiteDirectConfig">
            校验并保存生效
          </n-button>
        </n-space>
      </n-space>
    </n-modal>

    <!-- Java / Python App Service Control & Logs Modal (§9.3.2) -->
    <n-modal
      v-model:show="showAppLogsModal"
      preset="card"
      :title="`应用守护服务与运行日志 — ${activeAppSite?.name || ''} (${appLogUnit})`"
      style="max-width: 780px"
    >
      <n-space vertical size="small">
        <n-space justify="space-between" align="center" wrap>
          <div style="font-size: 12px; opacity: 0.75">
            日志文件：<code>{{ appLogPath || '-' }}</code>
          </div>
          <n-space size="small">
            <n-button size="tiny" type="success" secondary :loading="controllingApp" @click="controlSiteApp('start')">
              启动服务
            </n-button>
            <n-button size="tiny" type="warning" secondary :loading="controllingApp" @click="controlSiteApp('restart')">
              重启服务
            </n-button>
            <n-button size="tiny" type="error" secondary :loading="controllingApp" @click="controlSiteApp('stop')">
              停止服务
            </n-button>
            <n-button size="tiny" :loading="loadingAppLogs" @click="refreshAppLogs">刷新日志</n-button>
          </n-space>
        </n-space>
        <pre
          style="max-height: 420px; overflow: auto; padding: 12px; border-radius: 8px; background: #11161d; color: #e6edf3; font-size: 12px; margin: 0"
        >{{ appLogContent }}</pre>
      </n-space>
    </n-modal>

    <!-- Site Permissions Preview & One-Click Fix Modal (§9.3.1) -->
    <n-modal
      v-model:show="showPermModal"
      preset="card"
      :title="`网站目录权限预览与修复 — ${permSite?.name || ''}`"
      style="max-width: 580px"
    >
      <n-space vertical :size="12">
        <n-alert type="info">
          一键修复会将站点目录重置为标准权限（目录 <code>0750</code>、文件 <code>0640</code>），将属主修正为站点隔离用户与当前 Web 服务器组，并自动跳过符号链接以防提权风险。
        </n-alert>

        <n-alert
          v-if="(permReport?.root_owned_files || 0) > 0"
          type="warning"
          title="检测到 root 属主文件"
        >
          站点目录下发现 <strong>{{ permReport?.root_owned_files }}</strong> 个由 <code>root</code>（如通过 SFTP/SSH）创建的文件或目录，可能导致 PHP 隔离进程池无权写入上传或缓存目录。
        </n-alert>

        <n-descriptions v-if="permReport" bordered :column="1" label-placement="left" size="small">
          <n-descriptions-item label="网站根目录"><code>{{ permReport.root_dir }}</code></n-descriptions-item>
          <n-descriptions-item label="目标运行用户"><code>{{ permReport.site_user || '(静态站点)' }}</code></n-descriptions-item>
          <n-descriptions-item label="已扫描条目数">{{ permReport.total_scanned }}</n-descriptions-item>
          <n-descriptions-item label="权限位偏差 (非 0750/0640)">
            <n-tag size="small" :type="permReport.mismatched_mode > 0 ? 'warning' : 'success'">
              {{ permReport.mismatched_mode }} 项
            </n-tag>
          </n-descriptions-item>
          <n-descriptions-item label="属主/属组偏差">
            <n-tag size="small" :type="permReport.mismatched_owner > 0 ? 'warning' : 'success'">
              {{ permReport.mismatched_owner }} 项
            </n-tag>
          </n-descriptions-item>
        </n-descriptions>
        <div v-else-if="loadingPerm" style="padding: 18px 0; text-align: center; opacity: 0.7">
          正在扫描网站目录权限状态...
        </div>

        <n-space justify="end">
          <n-button @click="showPermModal = false">关闭</n-button>
          <n-button
            type="primary"
            :loading="fixingPerm"
            :disabled="loadingPerm || !permReport"
            @click="applyPermissionsFix"
          >
            确认执行一键修复
          </n-button>
        </n-space>
      </n-space>
    </n-modal>

    <!-- ACME Request Modal -->
    <n-modal v-model:show="showACMEModal" preset="card" title="申请 ACME 免费 SSL 证书 (lego)" style="max-width: 540px">
      <n-form label-placement="left" label-width="105" @submit.prevent="submitACME">
        <n-form-item label="申请域名">
          <n-input v-model:value="acmeDomainsText" type="textarea" :rows="2" placeholder="如 example.com www.example.com 或 *.example.com" />
        </n-form-item>
        <n-form-item label="通知邮箱">
          <n-input v-model:value="acmeEmail" placeholder="admin@example.com" />
        </n-form-item>
        <n-form-item label="验证方式">
          <n-select
            v-model:value="acmeChallenge"
            :options="[
              { label: 'HTTP-01 (自动通过网站 Webroot 验证)', value: 'http-01' },
              { label: 'DNS-01 (支持 *.domain 泛域名)', value: 'dns-01' }
            ]"
          />
        </n-form-item>
        <n-form-item v-if="acmeChallenge === 'dns-01'" label="DNS API 账户">
          <n-select
            v-model:value="acmeDNSAccountID"
            :options="dnsAccounts.map((a) => ({ label: `${a.name} (${a.provider})`, value: a.id }))"
            placeholder="请先在「DNS API 凭据」页签添加账户"
          />
        </n-form-item>
        <n-form-item label="测试环境">
          <n-space align="center">
            <n-switch v-model:value="acmeStaging" size="small" />
            <span style="font-size: 12px; opacity: 0.72">使用 Let's Encrypt Staging 环境联调（不消耗正式速率配额）</span>
          </n-space>
        </n-form-item>
        <n-space justify="end">
          <n-button @click="showACMEModal = false">取消</n-button>
          <n-button type="primary" attr-type="submit">提交异步签发</n-button>
        </n-space>
      </n-form>
    </n-modal>

    <!-- Import Custom Cert Modal -->
    <n-modal v-model:show="showImportCertModal" preset="card" title="导入自定义 PEM 证书" style="max-width: 560px">
      <n-form label-placement="left" label-width="95" @submit.prevent="submitImportCert">
        <n-form-item label="备注名称">
          <n-input v-model:value="importCertName" placeholder="选填，留空自动提取主域名" />
        </n-form-item>
        <n-form-item label="证书 PEM">
          <n-input v-model:value="importCertPEM" type="textarea" :rows="5" placeholder="-----BEGIN CERTIFICATE-----" />
        </n-form-item>
        <n-form-item label="私钥 PEM">
          <n-input v-model:value="importKeyPEM" type="textarea" :rows="5" placeholder="-----BEGIN PRIVATE KEY-----" />
        </n-form-item>
        <n-space justify="end">
          <n-button @click="showImportCertModal = false">取消</n-button>
          <n-button type="primary" attr-type="submit">校验并导入</n-button>
        </n-space>
      </n-form>
    </n-modal>

    <!-- Self-Signed Cert Modal -->
    <n-modal v-model:show="showSelfSignedModal" preset="card" title="生成多域名自签测试证书" style="max-width: 460px">
      <n-form @submit.prevent="submitSelfSigned">
        <n-form-item label="域名列表">
          <n-input v-model:value="selfSignedDomains" placeholder="如 app.local *.app.local" />
        </n-form-item>
        <n-space justify="end">
          <n-button @click="showSelfSignedModal = false">取消</n-button>
          <n-button type="primary" attr-type="submit">立即生成</n-button>
        </n-space>
      </n-form>
    </n-modal>

    <!-- External Pre-existing Web Configs Modal (Nginx + Caddy: Mode A In-Place Edit & Mode B One-Click Adopt) -->
    <n-modal
      v-model:show="showExternalWebModal"
      preset="card"
      :title="`本机存量 ${externalModalEngineLabel} 配置（原位编辑 & 一键纳管）`"
      style="max-width: 980px"
    >
      <n-space vertical size="medium">
        <n-alert v-if="externalModalEngine === 'nginx'" type="info">
          扫描范围涵盖 <code>/etc/nginx/nginx.conf</code>、<code>conf.d</code>、<code>sites-enabled</code>、<code>http.d</code> 及自定义 <code>include</code> 目录。<strong>原位编辑</strong>直接修改原文件并自动执行 <code>nginx -t</code> 校验重载；<strong>一键纳管</strong>自动导入站点与本地 SSL 证书并将原外部配置改名为 <code>.bak</code> 安全备份（异常自动无损回滚）。
        </n-alert>
        <n-alert v-else type="info">
          扫描范围涵盖 <code>/etc/caddy/Caddyfile</code>、<code>conf.d</code>、<code>sites-enabled</code> 及未托管 <code>*.json</code> 配置。<strong>原位编辑</strong>自动调用 <code>caddy validate</code> 语法校验；<strong>一键纳管</strong>自动解析站点并检索 Caddy 本地已签发的 Let's Encrypt 证书导入证书库，原配置自动备份为 <code>.bak</code>（异常自动无损回滚）。
        </n-alert>

        <div
          v-if="currentExternalAdoptableCount > 0"
          style="display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; padding: 8px 12px; border-radius: 8px; background: rgba(99, 102, 241, 0.08)"
        >
          <n-space align="center" wrap>
            <n-button size="tiny" secondary @click="selectAllAdoptableFiles">
              {{ selectedAdoptPaths.length === currentExternalAdoptableCount ? '取消全选' : `全选可纳管项 (${currentExternalAdoptableCount})` }}
            </n-button>
            <n-space align="center" :size="6">
              <n-switch v-model:value="adoptPreserveRaw" size="small" />
              <span style="font-size: 12px; color: var(--zp-text-secondary)">
                {{
                  externalModalEngine === 'nginx'
                    ? '保留原完整 Nginx 指令块（推荐，100% 兼容复杂 rewrite / upstream / location）'
                    : '保留编译后的 Caddy JSON 路由对象（关闭则转为标准跨引擎模板，方便日后双向切换 Nginx）'
                }}
              </span>
            </n-space>
          </n-space>
          <n-button
            size="small"
            type="primary"
            :disabled="selectedAdoptPaths.length === 0"
            :loading="adoptingExternal"
            @click="adoptExternalFiles(selectedAdoptPaths)"
          >
            一键纳管选中配置 ({{ selectedAdoptPaths.length }})
          </n-button>
        </div>

        <div v-if="currentExternalFiles.length === 0" style="padding: 36px 12px; text-align: center; color: var(--zp-text-muted)">
          未在当前机器检测到未纳管的外部 {{ externalModalEngineLabel }} 配置文件。
        </div>

        <div
          v-else
          style="display: grid; grid-template-columns: minmax(290px, 350px) minmax(0, 1fr); gap: 14px; align-items: start"
        >
          <!-- Left: Discovered Files List -->
          <div style="max-height: 480px; overflow-y: auto; display: flex; flex-direction: column; gap: 8px; padding-right: 4px">
            <div
              v-for="item in currentExternalFiles"
              :key="item.path"
              style="padding: 10px 12px; border-radius: 10px; border: 1px solid var(--zp-border); cursor: pointer; transition: border-color 0.15s"
              :style="activeExtFile?.path === item.path ? 'border-color: var(--zp-accent); background: rgba(99,102,241,0.06)' : ''"
              @click="selectExternalFileForEdit(item)"
            >
              <div style="display: flex; justify-content: space-between; align-items: center; gap: 6px">
                <div style="display: flex; align-items: center; gap: 6px; min-width: 0">
                  <n-checkbox
                    v-if="item.adoptable"
                    :checked="selectedAdoptPaths.includes(item.path)"
                    @click.stop
                    @update:checked="(v) => toggleSelectAdoptPath(item.path, v)"
                  />
                  <code style="font-size: 12px; font-weight: 600; word-break: break-all">{{ item.path }}</code>
                </div>
                <n-tag v-if="item.is_main_config" size="tiny" type="info" :bordered="false">主配置</n-tag>
                <n-tag v-else-if="item.is_symlink" size="tiny" :bordered="false">软链</n-tag>
              </div>

              <div v-if="item.candidates && item.candidates.length > 0" style="margin-top: 6px; display: flex; flex-direction: column; gap: 4px">
                <div v-for="(cand, cIdx) in item.candidates" :key="cIdx" style="display: flex; align-items: center; gap: 5px; flex-wrap: wrap">
                  <n-tag size="tiny" type="primary" :bordered="false">
                    {{ cand.site_type === 'proxy' ? '反向代理' : cand.site_type === 'php' ? 'PHP' : '静态站' }}
                  </n-tag>
                  <n-tag v-if="cand.ssl_cert_path" size="tiny" type="success" :bordered="false">HTTPS</n-tag>
                  <span style="font-size: 12px; color: var(--zp-text-secondary)">{{ cand.domains.join(', ') }}</span>
                </div>
              </div>

              <div v-if="item.adopt_note" style="margin-top: 5px; font-size: 11.5px; color: var(--zp-text-muted)">
                {{ item.adopt_note }}
              </div>

              <div v-if="item.adoptable" style="margin-top: 8px; display: flex; justify-content: flex-end">
                <n-button
                  size="tiny"
                  type="primary"
                  secondary
                  :loading="adoptingExternal"
                  @click.stop="adoptExternalFiles([item.path])"
                >
                  一键纳管进面板
                </n-button>
              </div>
            </div>
          </div>

          <!-- Right: Mode A In-Place Editor -->
          <div style="border: 1px solid var(--zp-border); border-radius: 10px; padding: 12px">
            <template v-if="activeExtFile">
              <div style="display: flex; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 8px; flex-wrap: wrap">
                <div style="font-size: 12.5px">
                  <strong>原位编辑：</strong><code>{{ activeExtFile.path }}</code>
                  <span v-if="activeExtFile.is_symlink" style="font-size: 11.5px; color: var(--zp-text-muted); margin-left: 6px">
                    (指向 {{ activeExtFile.real_path }})
                  </span>
                </div>
                <n-space :size="8">
                  <n-button size="small" :loading="loadingExtFileContent" @click="selectExternalFileForEdit(activeExtFile)">
                    重新读取
                  </n-button>
                  <n-button size="small" type="primary" :loading="savingExtFileContent" @click="saveExternalWebFile">
                    {{ externalModalEngine === 'caddy' ? '校验语法并保存' : '校验 nginx -t 并热重载保存' }}
                  </n-button>
                </n-space>
              </div>

              <n-alert v-if="extSaveError" type="error" style="margin-bottom: 10px">
                {{ extSaveError }}
              </n-alert>

              <n-input
                v-model:value="activeExtContent"
                type="textarea"
                :rows="18"
                :disabled="loadingExtFileContent"
                style="font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; font-size: 12.5px"
                :placeholder="`${externalModalEngineLabel} 配置文件内容...`"
              />
            </template>
            <div v-else style="padding: 48px 12px; text-align: center; color: var(--zp-text-muted); font-size: 13px">
              请从左侧选择一个配置文件进行查看、原位编辑或一键纳管。
            </div>
          </div>
        </div>
      </n-space>
    </n-modal>

    <!-- Switch Web Engine Pre-check Confirmation Modal -->
    <n-modal v-model:show="showSwitchEngineModal" preset="card" :title="`切换 Web 网关引擎为 ${switchTargetName}`" style="max-width: 540px">
      <n-space vertical size="medium">
        <n-alert type="info">
          切换流程将先在隔离环境对当前 <strong>{{ sites.length }}</strong> 个站点与 <strong>{{ certs.length }}</strong> 张证书执行 <strong>{{ switchTargetName }}</strong> 配置语法预检；预检通过后再交接 <code>80/443</code> 端口并设为开机自启（后台 PHP-FPM / Java / Python 应用进程保持运行不中断，异常自动拉起原引擎回滚）。
        </n-alert>

        <n-alert v-if="switchBlockingRawSites.length > 0" type="error" title="检测到跨引擎完整配置手写覆盖">
          以下站点锁定了原引擎专属的「完整配置手写覆盖」，请先在其【配置预览】切回「标准模板生成」后再切换：
          <strong>{{ switchBlockingRawSites.map((s) => s.name).join('、') }}</strong>
        </n-alert>

        <n-alert v-if="switchSnippetWarningSites.length > 0" type="warning" title="Nginx 自定义片段兼容性提示">
          以下站点配置了 Nginx 自定义指令片段，切换至 Caddy 后标准反代/静态/HTTPS 正常生效，但该自定义片段将被忽略：
          <strong>{{ switchSnippetWarningSites.map((s) => s.name).join('、') }}</strong>
        </n-alert>

        <n-space justify="end">
          <n-button @click="showSwitchEngineModal = false">取消</n-button>
          <n-button
            type="primary"
            :loading="switchingEngine"
            :disabled="switchBlockingRawSites.length > 0"
            @click="confirmSwitchEngine"
          >
            确认预检并切换至 {{ switchTargetName }}
          </n-button>
        </n-space>
      </n-space>
    </n-modal>

    <!-- Async Task Progress Modal -->
    <n-modal v-model:show="showTaskModal" preset="card" title="异步任务执行进度" style="max-width: 680px">
      <n-space vertical size="medium">
        <n-progress
          type="line"
          :percentage="watchedTask?.progress || 0"
          :status="watchedTask?.status === 'failed' ? 'error' : watchedTask?.status === 'success' ? 'success' : 'default'"
          :processing="watchedTask?.status === 'running' || watchedTask?.status === 'pending'"
        />
        <pre
          style="max-height: 360px; overflow: auto; padding: 12px; border-radius: 8px; background: #11161d; color: #e6edf3; font-size: 12px"
        >{{ watchedTaskLogs }}</pre>
        <n-space justify="end">
          <n-button @click="showTaskModal = false">关闭窗口</n-button>
        </n-space>
      </n-space>
    </n-modal>

    <!-- Server Directory / File Picker Modal -->
    <PathPickerModal
      v-model:show="showPathPicker"
      :title="pickerTitle"
      :initial-path="pickerInitialPath"
      :mode="pickerMode"
      :file-filter-ext="pickerExt"
      @select="onPathPicked"
    />
  </div>
</template>
