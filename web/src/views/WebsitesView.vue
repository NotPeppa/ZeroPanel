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
  NTooltip,
  useMessage,
  type DataTableColumns
} from 'naive-ui'
import {
  apiRequest,
  getActiveNodeId,
  type WebEngineStatus,
  type ExternalNginxFileItem,
  type ExternalNginxListResponse,
  type SiteItem,
  type CertItem,
  type CertSyncTargetItem,
  type CertSyncResultItem,
  type ClusterNodeItem,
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
import ZpIcon, { type ZpIconName } from '../components/ZpIcon.vue'
import PathPickerModal from '../components/PathPickerModal.vue'

import { useConfirm } from '../confirm'

const message = useMessage()
const confirmDialog = useConfirm()

// --- WebServer Engine State ---
const activeEngine = ref<'nginx' | 'caddy'>('nginx')
const engines = ref<WebEngineStatus[]>([])
const loadingEngines = ref(true)
const engineCards = computed(() => (['nginx', 'caddy'] as const).map(id => ({
  id,
  name: id === 'nginx' ? 'Nginx' : 'Caddy',
  ...engines.value.find(engine => engine.id === id)
})))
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
type WorkspaceTab = 'sites' | 'certs' | 'dns'
type SiteFilterKey = 'all' | SiteCategory

const siteTypeMeta: Record<
  SiteCategory,
  { label: string; short: string; desc: string; icon: ZpIconName; tagType: 'default' | 'success' | 'info' | 'warning' | 'primary' }
> = {
  php: {
    label: 'PHP 动态网站',
    short: 'PHP',
    desc: 'WordPress / Laravel · 独立 FPM 隔离池',
    icon: 'code',
    tagType: 'success'
  },
  proxy: {
    label: '反向代理',
    short: '反向代理',
    desc: 'Node.js / Go / Docker 容器端口映射',
    icon: 'network',
    tagType: 'primary'
  },
  static: {
    label: '纯静态网站',
    short: '纯静态',
    desc: 'HTML / Vue / React SPA 高速直出',
    icon: 'globe',
    tagType: 'default'
  },
  java: {
    label: 'Java 应用项目',
    short: 'Java',
    desc: 'Spring Boot / JAR · 原生守护服务',
    icon: 'box',
    tagType: 'warning'
  },
  python: {
    label: 'Python 应用项目',
    short: 'Python',
    desc: 'FastAPI / Django / Flask + 独立 venv',
    icon: 'terminal',
    tagType: 'info'
  }
}

const siteTypeOrder: SiteCategory[] = ['php', 'proxy', 'static', 'java', 'python']

// --- Workspace & Filter State ---
const activeWorkspace = ref<WorkspaceTab>('sites')
const siteFilter = ref<SiteFilterKey>('all')
const searchKeyword = ref('')
const certSearchKeyword = ref('')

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

// --- Computed Counts & Filtered Lists ---
const phpSites = computed(() => sites.value.filter((s) => s.site_type === 'php'))
const javaSites = computed(() => sites.value.filter((s) => s.site_type === 'java'))
const pythonSites = computed(() => sites.value.filter((s) => s.site_type === 'python'))
const proxySites = computed(() => sites.value.filter((s) => s.site_type === 'proxy'))
const staticSites = computed(() => sites.value.filter((s) => s.site_type === 'static'))

const enabledSitesCount = computed(() => sites.value.filter((s) => s.enabled).length)
const httpsSitesCount = computed(() => sites.value.filter((s) => s.cert_id > 0).length)

const siteFilterOptions = computed<Array<{ key: SiteFilterKey; label: string; count: number }>>(() => [
  { key: 'all', label: '全部站点', count: sites.value.length },
  { key: 'php', label: 'PHP', count: phpSites.value.length },
  { key: 'proxy', label: '反向代理', count: proxySites.value.length },
  { key: 'static', label: '纯静态', count: staticSites.value.length },
  { key: 'java', label: 'Java', count: javaSites.value.length },
  { key: 'python', label: 'Python', count: pythonSites.value.length }
])

const displayedSites = computed(() => {
  const base =
    siteFilter.value === 'all' ? sites.value : sites.value.filter((s) => s.site_type === siteFilter.value)
  const kw = searchKeyword.value.trim().toLowerCase()
  if (!kw) return base
  return base.filter(
    (s) =>
      s.name.toLowerCase().includes(kw) ||
      (s.domains || []).some((d) => d.toLowerCase().includes(kw)) ||
      (s.root_dir || '').toLowerCase().includes(kw) ||
      (s.proxy_upstream || '').toLowerCase().includes(kw) ||
      (s.app_entry || '').toLowerCase().includes(kw)
  )
})

const installedPHPList = computed(() => phpVersions.value.filter((v) => v.installed))

// --- Create / Edit Site State ---
const showSiteModal = ref(false)
const editingSiteID = ref<number | null>(null)
const siteName = ref('')
const siteDomainsText = ref('')
const siteType = ref<SiteCategory>('php')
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

const siteModalTitle = computed(() =>
  editingSiteID.value ? `编辑站点 · ${siteName.value || siteTypeMeta[siteType.value].short}` : '创建网站或托管项目'
)

// --- Config Preview & Direct Edit State ---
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
const pipInstallInput = ref('')
const installingPip = ref(false)

const detectedMissingPythonModules = computed<string[]>(() => {
  if (activeAppSite.value?.site_type !== 'python' || !appLogContent.value) return []
  const found: string[] = []
  const seen = new Set<string>()
  const re = /ModuleNotFoundError:\s*No module named ['"]([A-Za-z0-9_.-]+)['"]/g
  let m: RegExpExecArray | null
  while ((m = re.exec(appLogContent.value)) !== null) {
    const topPkg = (m[1] || '').split('.')[0].trim()
    if (topPkg && !seen.has(topPkg)) {
      seen.add(topPkg)
      found.push(topPkg)
      if (found.length >= 5) break
    }
  }
  return found
})

// --- Site Permissions Preview & Fix Modal (§9.3.1) ---
const showPermModal = ref(false)
const permSite = ref<SiteItem | null>(null)
const permReport = ref<PermissionReportItem | null>(null)
const loadingPerm = ref(false)
const fixingPerm = ref(false)

// --- Certificates State ---
const certs = ref<CertItem[]>([])
const loadingCerts = ref(false)

const certMapById = computed(() => {
  const m = new Map<number, CertItem>()
  for (const c of certs.value) {
    m.set(c.id, c)
  }
  return m
})

const expiringSoonCertsCount = computed(() => certs.value.filter((c) => c.days_left <= 14).length)

const filteredCerts = computed(() => {
  const kw = certSearchKeyword.value.trim().toLowerCase()
  if (!kw) return certs.value
  return certs.value.filter(
    (c) =>
      c.name.toLowerCase().includes(kw) ||
      (c.issuer || '').toLowerCase().includes(kw) ||
      (c.domains || []).some((d) => d.toLowerCase().includes(kw))
  )
})

function countBoundSitesForCert(certId: number): number {
  return sites.value.filter((s) => s.cert_id === certId).length
}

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

// --- Certificate Content Update (Custom / Self-Signed) & Master -> Agent Distribution ---
const clusterRole = ref<'standalone' | 'master' | 'agent'>('standalone')
const agentNodes = ref<ClusterNodeItem[]>([])
const loadingAgentNodes = ref(false)
const canDispatchCerts = computed(() => clusterRole.value === 'master' && getActiveNodeId() === 'local')

const showUpdateCertModal = ref(false)
const updatingCert = ref(false)
const updateCertTarget = ref<CertItem | null>(null)
const updateCertName = ref('')
const updateCertPEM = ref('')
const updateKeyPEM = ref('')
const updateCertAutoSync = ref(true)

const showSyncCertModal = ref(false)
const syncingCert = ref(false)
const savingSyncTargets = ref(false)
const syncCertTarget = ref<CertItem | null>(null)
const syncSelectedNodeIDs = ref<string[]>([])
const syncCertAuto = ref(true)
const lastSyncResults = ref<CertSyncResultItem[]>([])

// --- DNS Accounts State ---
const dnsAccounts = ref<DNSAccountItem[]>([])
const loadingDNS = ref(false)
const showDNSModal = ref(false)
const savingDNS = ref(false)
const dnsName = ref('')
const dnsProvider = ref<'cloudflare' | 'webhook'>('cloudflare')
const dnsCFToken = ref('')
const dnsWebhookURL = ref('')
const dnsWebhookSecret = ref('')

// --- Unified Modern Site Table Columns ---
const siteColumns = computed<DataTableColumns<SiteItem>>(() => [
  {
    title: '站点与绑定域名',
    key: 'domains',
    minWidth: 235,
    render: (row) => {
      const doms = row.domains || []
      const primaryDom = doms[0] || row.name || '-'
      const scheme = row.cert_id > 0 ? 'https' : 'http'
      const href = primaryDom.includes('*') ? undefined : `${scheme}://${primaryDom}`
      const extraDoms = doms.slice(1)
      const showSubName = row.name && row.name !== primaryDom
      const hasRawOverride = Boolean((row.raw_web_config || '').trim() || (row.raw_service_unit || '').trim())

      return h('div', { class: 'site-cell-main' }, [
        h('div', { class: 'site-cell-domain-row' }, [
          href
            ? h(
                'a',
                {
                  href,
                  target: '_blank',
                  rel: 'noopener noreferrer',
                  class: 'site-primary-link',
                  title: `在新标签页打开 ${href}`
                },
                primaryDom
              )
            : h('span', { class: 'site-primary-text' }, primaryDom),
          extraDoms.length > 0
            ? h(
                NTooltip,
                {},
                {
                  trigger: () =>
                    h('span', { class: 'site-extra-count zp-tabular' }, `+${extraDoms.length}`),
                  default: () => extraDoms.join(' · ')
                }
              )
            : null,
          hasRawOverride
            ? h(
                NTag,
                { size: 'tiny', type: 'warning', bordered: false, round: true },
                { default: () => '自定义接管' }
              )
            : null
        ]),
        showSubName || extraDoms.length > 0
          ? h(
              'div',
              { class: 'site-cell-sub' },
              showSubName
                ? extraDoms.length > 0
                  ? `${row.name} · ${extraDoms[0]}${extraDoms.length > 1 ? ' …' : ''}`
                  : row.name
                : extraDoms.join(', ')
            )
          : null
      ])
    }
  },
  {
    title: '架构与运行环境',
    key: 'arch',
    width: 190,
    render: (row) => {
      let badgeText = siteTypeMeta[row.site_type]?.short || row.site_type
      const tagType = siteTypeMeta[row.site_type]?.tagType || 'default'
      let subDetail = ''

      if (row.site_type === 'php') {
        badgeText = `PHP ${row.php_version || '8.3'}`
        subDetail = row.site_user ? `隔离池 · ${row.site_user}` : '独立 FPM 池'
      } else if (row.site_type === 'java') {
        const matched = javaRuntimes.value.find((j) => j.id === row.app_runtime || j.binary === row.app_runtime)
        const verLabel = matched?.version ? `JDK ${matched.version}` : 'Java'
        badgeText = `${verLabel} · :${row.app_port}`
        subDetail = row.app_entry || 'app.jar'
      } else if (row.site_type === 'python') {
        badgeText = `${row.app_runtime || 'uvicorn'} · :${row.app_port}`
        subDetail = row.app_entry || 'main:app'
      } else if (row.site_type === 'proxy') {
        badgeText = '反向代理'
        subDetail = 'HTTP / WebSocket 转发'
      } else {
        badgeText = '纯静态'
        subDetail = row.index_files ? row.index_files.split(/\s+/)[0] : 'index.html'
      }

      return h('div', { class: 'site-cell-stack' }, [
        h('div', [h(NTag, { size: 'small', type: tagType, bordered: false }, { default: () => badgeText })]),
        subDetail ? h('span', { class: 'site-cell-sub zp-mono' }, subDetail) : null
      ])
    }
  },
  {
    title: '根目录 / 上游目标',
    key: 'target',
    minWidth: 215,
    render: (row) => {
      if (row.site_type === 'proxy') {
        const up = row.proxy_upstream || '-'
        return h('div', { class: 'site-target-box', title: up }, [
          h('span', { class: 'site-target-arrow' }, '→'),
          h('code', { class: 'site-target-code' }, up)
        ])
      }
      const dir = row.root_dir || '-'
      return h('div', { class: 'site-cell-stack', title: dir }, [
        h('code', { class: 'site-target-code' }, dir),
        row.site_user && row.site_type !== 'php'
          ? h('span', { class: 'site-cell-sub' }, `运行账号 · ${row.site_user}`)
          : null
      ])
    }
  },
  {
    title: 'HTTPS / 证书',
    key: 'cert_id',
    width: 138,
    render: (row) => {
      if (row.cert_id > 0) {
        const boundCert = certMapById.value.get(row.cert_id)
        const daysLeft = boundCert?.days_left
        const urgent = daysLeft !== undefined && daysLeft <= 14
        return h('div', { class: 'site-cell-stack' }, [
          h('div', [
            h(
              NTag,
              {
                size: 'small',
                type: urgent ? 'warning' : 'success',
                bordered: false
              },
              { default: () => (row.force_https ? '强制 HTTPS' : 'SSL 已开启') }
            )
          ]),
          boundCert
            ? h(
                'span',
                { class: ['site-cell-sub zp-tabular', urgent ? 'is-warn-text' : ''] },
                daysLeft !== undefined ? `剩余 ${daysLeft} 天` : boundCert.name
              )
            : null
        ])
      }
      return h(
        NTooltip,
        {},
        {
          trigger: () =>
            h(
              'span',
              {
                class: 'site-http-tag-wrap',
                onClick: () => openEditSite(row)
              },
              [
                h(
                  NTag,
                  { size: 'small', bordered: false, class: 'site-http-tag' },
                  { default: () => '仅 HTTP' }
                )
              ]
            ),
          default: () => '点击配置并绑定 SSL 证书'
        }
      )
    }
  },
  {
    title: '状态',
    key: 'enabled',
    width: 74,
    render: (row) =>
      h(NSwitch, {
        size: 'small',
        value: row.enabled,
        onUpdateValue: (val: boolean) => toggleSite(row.id, val)
      })
  },
  {
    title: '操作',
    key: 'actions',
    width: 245,
    render: (row) =>
      h('div', { class: 'row-actions' }, [
        h(
          NButton,
          { size: 'tiny', secondary: true, onClick: () => openEditSite(row) },
          { default: () => '设置' }
        ),
        h(
          NButton,
          {
            size: 'tiny',
            secondary: true,
            type: row.raw_web_config || row.raw_service_unit ? 'warning' : 'default',
            onClick: () => openPreview(row)
          },
          { default: () => '配置' }
        ),
        row.site_type === 'java' || row.site_type === 'python'
          ? h(
              NButton,
              { size: 'tiny', quaternary: true, onClick: () => openAppLogs(row) },
              { default: () => '日志' }
            )
          : null,
        row.site_type === 'python'
          ? h(
              NButton,
              { size: 'tiny', quaternary: true, onClick: () => triggerBuildVenv(row) },
              { default: () => '.venv' }
            )
          : null,
        row.site_type !== 'proxy'
          ? h(
              NButton,
              { size: 'tiny', quaternary: true, onClick: () => openPermModal(row) },
              { default: () => '权限' }
            )
          : null,
        h(
          NButton,
          { size: 'tiny', type: 'error', quaternary: true, onClick: () => deleteSite(row) },
          { default: () => '删除' }
        )
      ])
  }
])

const certColumns = computed<DataTableColumns<CertItem>>(() => [
  {
    title: '证书名称与覆盖域名',
    key: 'name',
    minWidth: 250,
    render: (row) => {
      const doms = row.domains || []
      const targets = row.sync_targets || []
      const autoCount = targets.filter((t) => t.auto_sync).length
      const failCount = targets.filter((t) => t.last_status === 'failed').length
      return h('div', { class: 'site-cell-main' }, [
        h('div', { class: 'site-cell-domain-row' }, [
          h('strong', { class: 'cert-title-text' }, row.name || doms[0] || `#${row.id}`),
          row.auto_renew && row.source === 'acme'
            ? h(NTag, { size: 'tiny', type: 'success', bordered: false }, { default: () => '自动续期' })
            : null,
          canDispatchCerts.value && targets.length > 0
            ? h(
                NTag,
                { size: 'tiny', type: failCount > 0 ? 'warning' : 'info', bordered: false },
                {
                  default: () =>
                    failCount > 0
                      ? `已关联 ${targets.length} 节点 (${failCount} 异常)`
                      : autoCount > 0
                        ? `自动分发 ${targets.length} 节点`
                        : `已分发 ${targets.length} 节点`
                }
              )
            : null
        ]),
        h(
          'div',
          { class: 'cert-domains-wrap' },
          doms.map((d) => h('code', { class: 'cert-domain-chip' }, d))
        )
      ])
    }
  },
  {
    title: '签发来源与颁发机构',
    key: 'source',
    width: 195,
    render: (row) => {
      const sourceMap: Record<string, { text: string; type: 'success' | 'info' | 'warning' | 'default' }> = {
        acme: { text: 'ACME 自动签发', type: 'success' },
        custom: { text: 'PEM 导入', type: 'info' },
        'self-signed': { text: '自签测试证书', type: 'default' },
        synced: { text: '主节点同步', type: 'warning' }
      }
      const meta = sourceMap[row.source] || { text: row.source, type: 'default' }
      return h('div', { class: 'site-cell-stack' }, [
        h('div', [h(NTag, { size: 'small', type: meta.type, bordered: false }, { default: () => meta.text })]),
        h('span', { class: 'site-cell-sub' }, row.issuer || '-')
      ])
    }
  },
  {
    title: '关联站点',
    key: 'bound_sites',
    width: 115,
    render: (row) => {
      const cnt = countBoundSitesForCert(row.id)
      return cnt > 0
        ? h(NTag, { size: 'small', type: 'primary', bordered: false }, { default: () => `${cnt} 个站点在用` })
        : h('span', { class: 'site-cell-sub' }, '暂未绑定')
    }
  },
  {
    title: '有效期与剩余天数',
    key: 'days_left',
    width: 195,
    render: (row) => {
      const days = row.days_left ?? 0
      const pct = Math.max(4, Math.min(100, Math.round((days / 90) * 100)))
      const color = days <= 7 ? 'var(--zp-rose)' : days <= 21 ? 'var(--zp-amber)' : 'var(--zp-emerald)'
      const expDate = row.not_after ? new Date(row.not_after).toLocaleDateString() : ''
      return h('div', { class: 'cert-expiry-cell zp-tabular' }, [
        h('div', { class: 'cert-expiry-top' }, [
          h('strong', { style: { color } }, days > 0 ? `剩余 ${days} 天` : '已过期'),
          expDate ? h('span', { class: 'site-cell-sub' }, `至 ${expDate}`) : null
        ]),
        h(NProgress, {
          type: 'line',
          percentage: pct,
          showIndicator: false,
          height: 5,
          borderRadius: 99,
          color
        })
      ])
    }
  },
  {
    title: '操作',
    key: 'actions',
    width: 245,
    render: (row) =>
      h('div', { class: 'row-actions' }, [
        row.source === 'acme'
          ? h(
              NButton,
              { size: 'tiny', type: 'primary', secondary: true, onClick: () => renewCert(row.id) },
              { default: () => '立即续期' }
            )
          : row.source !== 'synced'
            ? h(
                NButton,
                { size: 'tiny', type: 'info', secondary: true, onClick: () => openUpdateCertModal(row) },
                { default: () => '更新证书' }
              )
            : null,
        canDispatchCerts.value && row.source !== 'synced'
          ? h(
              NButton,
              { size: 'tiny', type: 'primary', quaternary: true, onClick: () => openSyncCertModal(row) },
              { default: () => '分发节点' }
            )
          : null,
        h(
          NButton,
          { size: 'tiny', type: 'error', quaternary: true, onClick: () => deleteCert(row.id) },
          { default: () => '删除' }
        )
      ])
  }
])

const dnsColumns: DataTableColumns<DNSAccountItem> = [
  {
    title: '凭据备注名称',
    key: 'name',
    minWidth: 200,
    render: (row) => h('strong', row.name)
  },
  {
    title: 'DNS 服务商',
    key: 'provider',
    width: 170,
    render: (row) =>
      h(
        NTag,
        { size: 'small', type: row.provider === 'cloudflare' ? 'warning' : 'info', bordered: false },
        { default: () => (row.provider === 'cloudflare' ? 'Cloudflare DNS API' : '通用 Webhook DNS') }
      )
  },
  {
    title: '存储安全保护',
    key: 'encryption',
    width: 170,
    render: () =>
      h(NTag, { size: 'small', type: 'success', bordered: false }, { default: () => 'AES-256-GCM 密封' })
  },
  {
    title: '添加时间',
    key: 'created_at',
    width: 185,
    render: (row) => h('span', { class: 'site-cell-sub zp-tabular' }, new Date(row.created_at).toLocaleString())
  },
  {
    title: '操作',
    key: 'actions',
    width: 95,
    render: (row) =>
      h(
        NButton,
        { size: 'tiny', type: 'error', quaternary: true, onClick: () => deleteDNSAccount(row.id) },
        { default: () => '删除' }
      )
  }
]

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

// --- Data Loaders ---
async function loadWebServer() {
  loadingEngines.value = true
  try {
    const res = await apiRequest<{ active_engine: 'nginx' | 'caddy'; engines: WebEngineStatus[] }>(
      '/nodes/local/webserver'
    )
    activeEngine.value = res.active_engine || 'nginx'
    engines.value = res.engines || []
  } catch {
    engines.value = []
  } finally {
    loadingEngines.value = false
  }
}

async function loadSites() {
  loadingSites.value = true
  try {
    const res = await apiRequest<{ active_engine: 'nginx' | 'caddy'; items: SiteItem[] }>('/nodes/local/sites')
    activeEngine.value = res.active_engine || 'nginx'
    sites.value = res.items || []
  } catch (err: any) {
    message.error(err?.message || '加载网站列表失败')
  } finally {
    loadingSites.value = false
  }
}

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

async function refreshAllData() {
  await Promise.all([
    loadWebServer(),
    loadSites(),
    loadCerts(),
    loadDNSAccounts(),
    loadPHPVersions(),
    loadSiteRuntimes(),
    loadAllExternalConfigs()
  ])
}

// --- Engine Switch & Install ---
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

// --- Runtime Manager ---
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
  const ok = await confirmDialog({
    title: row.source === 'custom' ? '解绑运行环境' : '卸载运行环境',
    content: `确认${actionLabel}吗？`,
    positiveText: row.source === 'custom' ? '确认解绑' : '确认卸载',
    type: 'warning'
  })
  if (!ok) return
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

function onSiteTypeChange(val: SiteCategory) {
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
  siteForceHTTPS.value = true
  siteHTTP2.value = true
  siteGzip.value = true
  siteIndexFiles.value = 'index.html index.htm'
  siteCustomConfig.value = ''
  const defaultType: SiteCategory =
    presetType || (siteFilter.value !== 'all' ? siteFilter.value : firstInstalled ? 'php' : 'proxy')
  onSiteTypeChange(defaultType)
  showSiteModal.value = true
}

async function openEditSite(row: SiteItem) {
  await Promise.all([loadCerts(), loadPHPVersions(), loadSiteUsers(), loadSiteRuntimes()])
  editingSiteID.value = row.id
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
      activeWorkspace.value = 'sites'
      if (siteFilter.value !== 'all' && siteFilter.value !== siteType.value) {
        siteFilter.value = 'all'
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
  pipInstallInput.value = ''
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

function appendMissingModuleToPip(modName: string) {
  const cur = pipInstallInput.value.trim()
  const parts = cur ? cur.split(/\s+/) : []
  if (!parts.includes(modName)) {
    parts.push(modName)
    pipInstallInput.value = parts.join(' ')
  }
}

async function installPythonPackages() {
  if (!activeAppSite.value) return
  const pkgs = pipInstallInput.value.trim()
  if (!pkgs) {
    message.warning('请输入要安装的 Python 包名（如 wxpush 或 requests>=2.31）')
    return
  }
  installingPip.value = true
  try {
    const res = await apiRequest<{ task_id: string }>(
      `/nodes/local/sites/${activeAppSite.value.id}/python/packages`,
      {
        method: 'POST',
        body: JSON.stringify({ packages: pkgs })
      }
    )
    pipInstallInput.value = ''
    watchTask(res.task_id, () => {
      loadSites()
      refreshAppLogs()
    })
  } catch (err: any) {
    message.error(err?.message || '提交依赖安装任务失败')
  } finally {
    installingPip.value = false
  }
}

async function deleteSite(row: SiteItem) {
  const deleteRoot = ref(false)
  const hasRootDir = Boolean((row.root_dir || '').trim())
  const ok = await confirmDialog({
    title: '删除网站',
    content: () =>
      h('div', { style: 'display: flex; flex-direction: column; gap: 12px; padding-top: 4px' }, [
        h('div', null, `确认删除网站「${row.name}」吗？`),
        hasRootDir
          ? h(
              'div',
              {
                style:
                  'padding: 10px 12px; border-radius: 8px; border: 1px solid var(--zp-border); background: var(--zp-surface-subtle, rgba(148,163,184,0.08))'
              },
              [
                h(
                  NCheckbox,
                  {
                    checked: deleteRoot.value,
                    'onUpdate:checked': (val: boolean) => {
                      deleteRoot.value = val
                    }
                  },
                  { default: () => '同时永久删除网站根目录文件' }
                ),
                h(
                  'div',
                  { style: 'margin-top: 6px; font-size: 12px; color: var(--zp-text-secondary); word-break: break-all' },
                  [
                    '目录路径：',
                    h('code', null, row.root_dir)
                  ]
                ),
                deleteRoot.value
                  ? h(
                      'div',
                      { style: 'margin-top: 6px; font-size: 12px; color: var(--zp-rose)' },
                      '警告：勾选后将永久清空该目录及其下所有文件，无法恢复。'
                    )
                  : null
              ]
            )
          : null
      ]),
    positiveText: '确认删除',
    type: 'error'
  })
  if (!ok) return
  try {
    const q = deleteRoot.value ? '?delete_root=1' : ''
    const res = await apiRequest<{
      deleted: boolean
      root_deleted?: boolean
      root_delete_skipped?: string
    }>(`/nodes/local/sites/${row.id}${q}`, { method: 'DELETE' })
    if (deleteRoot.value && res?.root_delete_skipped) {
      message.warning(`网站已删除，但根目录未清理：${res.root_delete_skipped}`)
    } else if (deleteRoot.value && res?.root_deleted) {
      message.success('网站及其根目录文件已删除')
    } else {
      message.success('网站已删除')
    }
    loadSites()
  } catch (err: any) {
    message.error(err?.message || '删除网站失败')
  }
}

// --- Certificate & DNS Actions ---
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
  const ok = await confirmDialog({
    title: '删除 SSL 证书',
    content: '确认删除该 SSL 证书吗？',
    positiveText: '确认删除',
    type: 'error'
  })
  if (!ok) return
  try {
    await apiRequest(`/nodes/local/certs/${id}`, { method: 'DELETE' })
    message.success('证书已删除')
    loadCerts()
  } catch (err: any) {
    message.error(err?.message || '删除证书失败')
  }
}

async function loadClusterNodesForCertSync() {
  loadingAgentNodes.value = true
  try {
    const res = await apiRequest<{ role: 'standalone' | 'master' | 'agent'; items: ClusterNodeItem[] }>('/nodes')
    clusterRole.value = res.role || 'standalone'
    agentNodes.value = (res.items || []).filter((n) => n.id !== 'local')
  } catch {
    clusterRole.value = 'standalone'
    agentNodes.value = []
  } finally {
    loadingAgentNodes.value = false
  }
}

function openUpdateCertModal(row: CertItem) {
  updateCertTarget.value = row
  updateCertName.value = row.name || ''
  updateCertPEM.value = ''
  updateKeyPEM.value = ''
  updateCertAutoSync.value = true
  showUpdateCertModal.value = true
}

async function submitUpdateCertContent() {
  if (!updateCertTarget.value) return
  if (!updateCertPEM.value.trim() || !updateKeyPEM.value.trim()) {
    message.warning('请填写新的证书 PEM 与私钥 PEM')
    return
  }
  updatingCert.value = true
  try {
    const res = await apiRequest<{
      reloaded: boolean
      reload_error?: string
      sync_results?: CertSyncResultItem[]
    }>(`/nodes/local/certs/${updateCertTarget.value.id}/content`, {
      method: 'PUT',
      body: JSON.stringify({
        name: updateCertName.value.trim(),
        cert_pem: updateCertPEM.value.trim(),
        key_pem: updateKeyPEM.value.trim(),
        auto_sync: updateCertAutoSync.value
      })
    })
    showUpdateCertModal.value = false
    const syncs = res.sync_results || []
    if (syncs.length > 0) {
      const okCnt = syncs.filter((s) => s.status === 'success').length
      const failCnt = syncs.length - okCnt
      if (failCnt > 0) {
        message.warning(`主节点证书已更新；自动下发子节点成功 ${okCnt} 台、失败 ${failCnt} 台`)
      } else {
        message.success(`主节点证书已更新，并已自动下发至 ${okCnt} 台子节点`)
      }
    } else {
      message.success(res.reload_error ? `证书已更新（本机重载提示：${res.reload_error}）` : '证书已更新并重新加载')
    }
    loadCerts()
  } catch (err: any) {
    message.error(err?.message || '更新证书失败')
  } finally {
    updatingCert.value = false
  }
}

function getSyncTargetRecord(nodeId: string): CertSyncTargetItem | undefined {
  return (syncCertTarget.value?.sync_targets || []).find((t) => t.node_id === nodeId)
}

async function openSyncCertModal(row: CertItem) {
  syncCertTarget.value = row
  const targets = row.sync_targets || []
  syncSelectedNodeIDs.value = targets.map((t) => t.node_id)
  syncCertAuto.value = targets.length === 0 ? true : targets.some((t) => t.auto_sync)
  lastSyncResults.value = []
  showSyncCertModal.value = true
  await loadClusterNodesForCertSync()
}

function toggleSyncNode(nodeId: string, checked: boolean) {
  const set = new Set(syncSelectedNodeIDs.value)
  if (checked) set.add(nodeId)
  else set.delete(nodeId)
  syncSelectedNodeIDs.value = Array.from(set)
}

function toggleSelectAllSyncNodes(selectAll: boolean) {
  syncSelectedNodeIDs.value = selectAll ? agentNodes.value.map((n) => n.id) : []
}

async function saveSyncTargetsOnly() {
  if (!syncCertTarget.value) return
  savingSyncTargets.value = true
  try {
    const res = await apiRequest<{ sync_targets: CertSyncTargetItem[] }>(
      `/nodes/local/certs/${syncCertTarget.value.id}/sync-targets`,
      {
        method: 'PUT',
        body: JSON.stringify({
          node_ids: syncSelectedNodeIDs.value,
          auto_sync: syncCertAuto.value
        })
      }
    )
    if (syncCertTarget.value) {
      syncCertTarget.value = { ...syncCertTarget.value, sync_targets: res.sync_targets || [] }
    }
    message.success('自动下发目标配置已保存')
    loadCerts()
  } catch (err: any) {
    message.error(err?.message || '保存配置失败')
  } finally {
    savingSyncTargets.value = false
  }
}

async function executeManualSyncCert() {
  if (!syncCertTarget.value) return
  if (syncSelectedNodeIDs.value.length === 0) {
    message.warning('请至少选择一个目标子节点')
    return
  }
  syncingCert.value = true
  lastSyncResults.value = []
  try {
    const res = await apiRequest<{
      results: CertSyncResultItem[]
      succeeded: number
      failed: number
      sync_targets: CertSyncTargetItem[]
    }>(`/nodes/local/certs/${syncCertTarget.value.id}/sync`, {
      method: 'POST',
      body: JSON.stringify({
        node_ids: syncSelectedNodeIDs.value,
        save_targets: true,
        auto_sync: syncCertAuto.value
      })
    })
    lastSyncResults.value = res.results || []
    if (syncCertTarget.value) {
      syncCertTarget.value = { ...syncCertTarget.value, sync_targets: res.sync_targets || [] }
    }
    if (res.failed > 0) {
      message.warning(`下发完成：成功 ${res.succeeded} 台，失败 ${res.failed} 台`)
    } else {
      message.success(`已成功下发至 ${res.succeeded} 台子节点并重载生效`)
    }
    loadCerts()
  } catch (err: any) {
    message.error(err?.message || '下发证书失败')
  } finally {
    syncingCert.value = false
  }
}

async function createDNSAccount() {
  if (!dnsName.value.trim()) {
    message.warning('请填写凭据备注名称')
    return
  }
  const creds: Record<string, string> =
    dnsProvider.value === 'cloudflare'
      ? { api_token: dnsCFToken.value.trim() }
      : { endpoint: dnsWebhookURL.value.trim(), secret: dnsWebhookSecret.value.trim() }
  savingDNS.value = true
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
    showDNSModal.value = false
    message.success('DNS API 账户已加密保存')
    loadDNSAccounts()
  } catch (err: any) {
    message.error(err?.message || '保存失败')
  } finally {
    savingDNS.value = false
  }
}

async function deleteDNSAccount(id: number) {
  const ok = await confirmDialog({
    title: '删除 DNS 验证凭据',
    content: '确认删除该 DNS 验证凭据吗？',
    positiveText: '确认删除',
    type: 'error'
  })
  if (!ok) return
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
const totalExternalAdoptable = computed(() => externalAdoptableMap.value.nginx + externalAdoptableMap.value.caddy)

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
  refreshAllData()
  loadSiteUsers()
  loadClusterNodesForCertSync()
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
      subtitle="双一等 Web 引擎无损切换，PHP / Java / Python / 反代 / 静态统一托管与 ACME 证书自动续期"
    >
      <template #extra>
        <n-space :size="8" align="center">
          <n-button
            size="small"
            secondary
            :loading="loadingEngines || loadingSites || loadingCerts || loadingDNS || loadingExternalWeb"
            @click="refreshAllData"
          >
            <template #icon><ZpIcon name="refresh" :size="14" /></template>
            刷新
          </n-button>
          <n-button
            v-if="activeWorkspace === 'sites'"
            size="small"
            type="primary"
            @click="openCreateSite(siteFilter === 'all' ? undefined : siteFilter)"
          >
            <template #icon><ZpIcon name="plus" :size="15" /></template>
            新建网站
          </n-button>
          <n-button
            v-else-if="activeWorkspace === 'certs'"
            size="small"
            type="primary"
            @click="loadDNSAccounts(); showACMEModal = true"
          >
            <template #icon><ZpIcon name="plus" :size="15" /></template>
            申请免费证书
          </n-button>
          <n-button
            v-else
            size="small"
            type="primary"
            @click="showDNSModal = true"
          >
            <template #icon><ZpIcon name="plus" :size="15" /></template>
            添加 DNS 凭据
          </n-button>
        </n-space>
      </template>
    </PageHeader>

    <!-- Redesigned Dual-Engine Workbench & Health Overview -->
    <div class="web-workbench-grid">
      <div
        v-for="eng in engineCards"
        :key="eng.id"
        class="engine-card"
        :class="{ 'is-active': eng.installed !== undefined && activeEngine === eng.id }"
      >
        <div class="engine-card-top">
          <div class="engine-brand-group">
            <div class="engine-monogram" :class="eng.id === 'nginx' ? 'is-nginx' : 'is-caddy'">
              {{ eng.id === 'nginx' ? 'N' : 'C' }}
            </div>
            <div>
              <div class="engine-title-row">
                <span class="engine-name">{{ eng.name }}</span>
                <span v-if="eng.version" class="engine-ver-chip zp-mono">v{{ eng.version.replace(/^v/i, '') }}</span>
              </div>
              <div class="engine-status-row">
                <span v-if="eng.installed === undefined" role="status">{{ loadingEngines ? '正在读取引擎状态…' : '状态不可用，请刷新重试' }}</span>
                <template v-else-if="eng.installed && activeEngine === eng.id">
                  <span class="live-dot" :class="eng.running ? 'is-up' : 'is-warn'"></span>
                  <span>{{ eng.running ? '主用网关运行中 · 接管 80/443' : '当前主用引擎 · 服务未启动' }}</span>
                </template>
                <template v-else-if="eng.installed">
                  <span class="live-dot is-standby"></span>
                  <span>已安装就绪 · 随时预检无损切换</span>
                </template>
                <template v-else>
                  <span class="live-dot is-off"></span>
                  <span>尚未安装 · 支持官方源与发行版源</span>
                </template>
              </div>
            </div>
          </div>

          <span v-if="eng.installed !== undefined && activeEngine === eng.id" class="engine-active-badge">
            {{ eng.installed ? '当前主用' : '默认首选' }}
          </span>
        </div>

        <div v-if="eng.installed !== undefined" class="engine-card-foot">
          <div class="engine-foot-left">
            <n-button
              v-if="eng.installed || externalFilesMap[eng.id].length > 0"
              size="tiny"
              :type="externalAdoptableMap[eng.id] > 0 ? 'warning' : 'default'"
              :secondary="externalAdoptableMap[eng.id] > 0"
              :quaternary="externalAdoptableMap[eng.id] === 0"
              @click="openExternalWebModal(eng.id)"
            >
              <template #icon><ZpIcon name="file" :size="13" /></template>
              本机配置
              <span v-if="externalAdoptableMap[eng.id] > 0" class="adopt-count-pill">
                待纳管 {{ externalAdoptableMap[eng.id] }}
              </span>
              <span v-else-if="externalFilesMap[eng.id].length > 0" style="margin-left: 4px; opacity: 0.7">
                ({{ externalFilesMap[eng.id].length }})
              </span>
            </n-button>
            <span v-else class="engine-foot-hint">按需一键拉取并自动注册系统服务</span>
          </div>

          <div class="engine-foot-actions">
            <n-button
              v-if="!eng.installed"
              size="tiny"
              type="primary"
              secondary
              @click="openInstallEngineModal(eng.id)"
            >
              选择版本安装
            </n-button>
            <n-button
              v-else-if="activeEngine !== eng.id"
              size="tiny"
              type="primary"
              secondary
              :loading="switchingEngine"
              @click="selectEngine(eng.id)"
            >
              切换为 {{ eng.name }}
            </n-button>
          </div>
        </div>
      </div>

      <!-- Compact Hosting & SSL Health Summary Card -->
      <div class="summary-duo-card">
        <button
          type="button"
          class="summary-row-btn"
          :class="{ 'is-selected': activeWorkspace === 'sites' }"
          @click="activeWorkspace = 'sites'"
        >
          <div class="zp-stat-icon is-emerald">
            <ZpIcon name="globe" :size="18" />
          </div>
          <div class="summary-row-meta">
            <div class="summary-row-label">托管网站项目</div>
            <div class="summary-row-sub">
              <span>{{ enabledSitesCount }} 运行中</span>
              <span>·</span>
              <span>{{ httpsSitesCount }} 已开 HTTPS</span>
            </div>
          </div>
          <div class="summary-row-num zp-tabular">{{ sites.length }}</div>
        </button>

        <div class="summary-row-divider"></div>

        <button
          type="button"
          class="summary-row-btn"
          :class="{ 'is-selected': activeWorkspace === 'certs' }"
          @click="activeWorkspace = 'certs'"
        >
          <div class="zp-stat-icon is-amber">
            <ZpIcon name="lock" :size="18" />
          </div>
          <div class="summary-row-meta">
            <div class="summary-row-label">SSL 证书与续期</div>
            <div class="summary-row-sub">
              <span v-if="expiringSoonCertsCount > 0" class="is-warn-text">{{ expiringSoonCertsCount }} 张即将到期</span>
              <span v-else>{{ certs.length > 0 ? '全部有效期内' : '支持免费自动续期' }}</span>
              <span>·</span>
              <span>{{ dnsAccounts.length }} DNS 凭据</span>
            </div>
          </div>
          <div class="summary-row-num zp-tabular">{{ certs.length }}</div>
        </button>
      </div>
    </div>

    <!-- Unmanaged Local Config Discovery Banner -->
    <div v-if="totalExternalAdoptable > 0" class="adopt-banner">
      <div class="adopt-banner-main">
        <span class="adopt-banner-icon"><ZpIcon name="sparkles" :size="16" /></span>
        <span>
          检测到本机已有未纳管的存量站点配置（<template v-if="externalAdoptableMap.nginx > 0">Nginx <strong>{{ externalAdoptableMap.nginx }}</strong> 份</template><template v-if="externalAdoptableMap.nginx > 0 && externalAdoptableMap.caddy > 0">、</template><template v-if="externalAdoptableMap.caddy > 0">Caddy <strong>{{ externalAdoptableMap.caddy }}</strong> 份</template>），可直接在面板<strong>原位在线编辑</strong>或<strong>一键导入为受管站点</strong>。
        </span>
      </div>
      <n-space :size="8">
        <n-button
          v-if="externalAdoptableMap.nginx > 0"
          size="tiny"
          type="primary"
          secondary
          @click="openExternalWebModal('nginx')"
        >
          纳管 Nginx ({{ externalAdoptableMap.nginx }})
        </n-button>
        <n-button
          v-if="externalAdoptableMap.caddy > 0"
          size="tiny"
          type="primary"
          secondary
          @click="openExternalWebModal('caddy')"
        >
          纳管 Caddy ({{ externalAdoptableMap.caddy }})
        </n-button>
      </n-space>
    </div>

    <!-- Main 3-Workspace Card -->
    <n-card size="small" class="workspace-card">
      <div class="workspace-header">
        <div class="workspace-nav" role="tablist">
          <button
            type="button"
            class="workspace-tab"
            :class="{ 'is-active': activeWorkspace === 'sites' }"
            @click="activeWorkspace = 'sites'"
          >
            <ZpIcon name="globe" :size="15" />
            <span>托管网站</span>
            <span class="workspace-count zp-tabular">{{ sites.length }}</span>
          </button>
          <button
            type="button"
            class="workspace-tab"
            :class="{ 'is-active': activeWorkspace === 'certs' }"
            @click="activeWorkspace = 'certs'"
          >
            <ZpIcon name="lock" :size="15" />
            <span>SSL 证书库</span>
            <span class="workspace-count zp-tabular">{{ certs.length }}</span>
          </button>
          <button
            type="button"
            class="workspace-tab"
            :class="{ 'is-active': activeWorkspace === 'dns' }"
            @click="activeWorkspace = 'dns'"
          >
            <ZpIcon name="key" :size="15" />
            <span>DNS 验证凭据</span>
            <span class="workspace-count zp-tabular">{{ dnsAccounts.length }}</span>
          </button>
        </div>

        <!-- Contextual Runtime Quick Controls -->
        <div v-if="activeWorkspace === 'sites'" class="workspace-runtimes">
          <span v-if="installedPHPList.length > 0" class="runtime-chip is-ready">
            PHP {{ installedPHPList.map((v) => v.version).join(' / ') }}
          </span>
          <button type="button" class="runtime-btn" @click="openRuntimeManager('java')">
            JDK 环境 ({{ javaRuntimes.length }})
          </button>
          <button type="button" class="runtime-btn" @click="openRuntimeManager('python')">
            Python 环境 ({{ pythonRuntimes.length }})
          </button>
        </div>
      </div>

      <!-- WORKSPACE 1: SITES -->
      <div v-if="activeWorkspace === 'sites'" class="workspace-body">
        <template v-if="sites.length > 0">
          <div class="filter-bar">
            <div class="filter-pills">
              <button
                v-for="opt in siteFilterOptions"
                :key="opt.key"
                type="button"
                class="filter-pill"
                :class="{ 'is-active': siteFilter === opt.key }"
                @click="siteFilter = opt.key"
              >
                <span>{{ opt.label }}</span>
                <span v-if="opt.count > 0 || opt.key === 'all'" class="filter-pill-count zp-tabular">
                  {{ opt.count }}
                </span>
              </button>
            </div>

            <div class="filter-actions">
              <n-input
                v-model:value="searchKeyword"
                size="small"
                clearable
                placeholder="搜索域名、备注、目录或上游..."
                style="width: 235px"
              />
            </div>
          </div>

          <n-data-table
            v-if="displayedSites.length > 0"
            :columns="siteColumns"
            :data="displayedSites"
            :loading="loadingSites"
            :bordered="false"
            size="small"
          />

          <!-- Filtered Empty State -->
          <div v-else class="empty-filter-box">
            <div class="empty-filter-title">
              当前筛选条件下没有匹配的网站
            </div>
            <div class="empty-filter-sub">
              您可以清空搜索词查看全部 {{ sites.length }} 个站点，或直接新建一个
              {{ siteFilter === 'all' ? '网站项目' : siteTypeMeta[siteFilter].label }}。
            </div>
            <n-space justify="center" :size="10" style="margin-top: 12px">
              <n-button size="small" secondary @click="siteFilter = 'all'; searchKeyword = ''">
                查看全部站点
              </n-button>
              <n-button
                size="small"
                type="primary"
                @click="openCreateSite(siteFilter === 'all' ? undefined : siteFilter)"
              >
                + 新建{{ siteFilter === 'all' ? '网站' : siteTypeMeta[siteFilter].short }}
              </n-button>
            </n-space>
          </div>
        </template>

        <!-- Zero-Sites Onboarding Quick-Start Showcase -->
        <div v-else class="onboarding-panel">
          <div class="onboarding-head">
            <div class="onboarding-icon">
              <ZpIcon name="globe" :size="24" />
            </div>
            <div class="onboarding-title">开始创建第一个网站或托管应用</div>
            <div class="onboarding-desc">
              选择任意项目架构一键创建，面板将自动配置 {{ activeEngine === 'caddy' ? 'Caddy' : 'Nginx' }} 虚拟主机、系统级低权限账号隔离与 HTTPS 证书联动。
            </div>
          </div>

          <div class="quickstart-grid">
            <button
              v-for="cat in siteTypeOrder"
              :key="cat"
              type="button"
              class="quickstart-tile"
              @click="openCreateSite(cat)"
            >
              <div class="quickstart-tile-icon">
                <ZpIcon :name="siteTypeMeta[cat].icon" :size="18" />
              </div>
              <div class="quickstart-tile-body">
                <div class="quickstart-tile-title">{{ siteTypeMeta[cat].label }}</div>
                <div class="quickstart-tile-desc">{{ siteTypeMeta[cat].desc }}</div>
              </div>
            </button>

            <button
              v-if="totalExternalAdoptable > 0"
              type="button"
              class="quickstart-tile is-highlight"
              @click="openExternalWebModal(externalAdoptableMap.nginx > 0 ? 'nginx' : 'caddy')"
            >
              <div class="quickstart-tile-icon">
                <ZpIcon name="sparkles" :size="18" />
              </div>
              <div class="quickstart-tile-body">
                <div class="quickstart-tile-title">导入本机存量配置 ({{ totalExternalAdoptable }})</div>
                <div class="quickstart-tile-desc">无损纳管服务器上已运行的 Nginx / Caddy 站点与证书</div>
              </div>
            </button>
          </div>
        </div>
      </div>

      <!-- WORKSPACE 2: SSL CERTIFICATES -->
      <div v-else-if="activeWorkspace === 'certs'" class="workspace-body">
        <div class="filter-bar">
          <n-space :size="8" wrap>
            <n-button size="small" type="primary" @click="loadDNSAccounts(); showACMEModal = true">
              <template #icon><ZpIcon name="sparkles" :size="14" /></template>
              申请 Let's Encrypt 免费证书
            </n-button>
            <n-button size="small" secondary @click="showImportCertModal = true">
              导入已有 PEM 证书
            </n-button>
            <n-button size="small" quaternary @click="showSelfSignedModal = true">
              生成自签测试证书
            </n-button>
          </n-space>

          <n-input
            v-if="certs.length > 0"
            v-model:value="certSearchKeyword"
            size="small"
            clearable
            placeholder="搜索证书域名或颁发机构..."
            style="width: 225px"
          />
        </div>

        <n-data-table
          v-if="filteredCerts.length > 0"
          :columns="certColumns"
          :data="filteredCerts"
          :loading="loadingCerts"
          :bordered="false"
          size="small"
        />

        <div v-else class="onboarding-panel is-compact">
          <div class="onboarding-head">
            <div class="onboarding-icon is-amber">
              <ZpIcon name="lock" :size="22" />
            </div>
            <div class="onboarding-title">
              {{ certs.length === 0 ? '证书库暂无托管的 SSL 证书' : '未找到匹配的证书' }}
            </div>
            <div class="onboarding-desc">
              支持通过 HTTP-01 自动验证签发单域名/多域名免费证书，或结合 DNS API 签发 <code>*.domain.com</code> 泛域名证书并在到期前自动续期。
            </div>
            <n-space justify="center" :size="10" style="margin-top: 14px">
              <n-button size="small" type="primary" @click="loadDNSAccounts(); showACMEModal = true">
                申请免费 ACME 证书
              </n-button>
              <n-button size="small" secondary @click="showImportCertModal = true">
                导入已有 PEM 证书
              </n-button>
            </n-space>
          </div>
        </div>
      </div>

      <!-- WORKSPACE 3: DNS ACCOUNTS -->
      <div v-else class="workspace-body">
        <div class="filter-bar">
          <div style="font-size: 12.5px; color: var(--zp-text-secondary)">
            用于自动签发与续期泛域名证书（<code>*.example.com</code>），所有 API Token 在服务端均经由 <code>secret.key</code> 进行 <strong>AES-256-GCM</strong> 密封存储。
          </div>
          <n-button size="small" type="primary" secondary @click="showDNSModal = true">
            + 添加 DNS 验证凭据
          </n-button>
        </div>

        <n-data-table
          v-if="dnsAccounts.length > 0"
          :columns="dnsColumns"
          :data="dnsAccounts"
          :loading="loadingDNS"
          :bordered="false"
          size="small"
        />

        <div v-else class="onboarding-panel is-compact">
          <div class="onboarding-head">
            <div class="onboarding-icon is-sky">
              <ZpIcon name="key" :size="22" />
            </div>
            <div class="onboarding-title">尚未配置 DNS 自动验证凭据</div>
            <div class="onboarding-desc">
              添加 Cloudflare API Token 或自定义 Webhook DNS 接口后，即可免开放 80 端口全自动申请与续期通配符证书。
            </div>
            <div style="margin-top: 14px">
              <n-button size="small" type="primary" @click="showDNSModal = true">
                + 添加首个 DNS 凭据
              </n-button>
            </div>
          </div>
        </div>
      </div>
    </n-card>

    <!-- Add DNS Account Modal -->
    <n-modal v-model:show="showDNSModal" preset="card" title="添加 DNS API 验证凭据" style="max-width: 500px" :mask-closable="false">
      <n-form label-placement="left" label-width="105" @submit.prevent="createDNSAccount">
        <n-form-item label="凭据备注名">
          <n-input v-model:value="dnsName" placeholder="如：主域名 Cloudflare" />
        </n-form-item>
        <n-form-item label="DNS 服务商">
          <n-select
            v-model:value="dnsProvider"
            :options="[
              { label: 'Cloudflare DNS (官方 API Token)', value: 'cloudflare' },
              { label: '通用 Webhook DNS 接口', value: 'webhook' }
            ]"
          />
        </n-form-item>
        <n-form-item v-if="dnsProvider === 'cloudflare'" label="API Token">
          <n-input
            v-model:value="dnsCFToken"
            type="password"
            show-password-on="click"
            placeholder="具备 Zone.DNS 编辑权限的 Cloudflare Token"
          />
        </n-form-item>
        <template v-else>
          <n-form-item label="Webhook URL">
            <n-input v-model:value="dnsWebhookURL" placeholder="https://dns-hook.internal/acme" />
          </n-form-item>
          <n-form-item label="签名密钥">
            <n-input v-model:value="dnsWebhookSecret" type="password" show-password-on="click" placeholder="选填 Secret" />
          </n-form-item>
        </template>
        <n-space justify="end">
          <n-button @click="showDNSModal = false">取消</n-button>
          <n-button type="primary" :loading="savingDNS" attr-type="submit">加密保存</n-button>
        </n-space>
      </n-form>
    </n-modal>

    <!-- Create / Edit Site Modal -->
    <n-modal
      v-model:show="showSiteModal"
      preset="card"
      :title="siteModalTitle"
      style="max-width: 680px"
      :mask-closable="false"
    >
      <n-form label-placement="left" label-width="112" @submit.prevent="submitSite">
        <!-- Visual Architecture Selector -->
        <div v-if="!editingSiteID" class="modal-arch-picker">
          <button
            v-for="cat in siteTypeOrder"
            :key="cat"
            type="button"
            class="arch-chip"
            :class="{ 'is-active': siteType === cat }"
            @click="onSiteTypeChange(cat)"
          >
            <ZpIcon :name="siteTypeMeta[cat].icon" :size="15" />
            <span>{{ siteTypeMeta[cat].short }}</span>
          </button>
        </div>

        <div class="form-section-label">基础域名与目标路径</div>
        <n-form-item label="绑定域名">
          <n-input
            v-model:value="siteDomainsText"
            type="textarea"
            :rows="2"
            placeholder="每行或空格分隔多个域名，如 example.com www.example.com"
          />
        </n-form-item>
        <n-form-item label="项目备注名">
          <n-input v-model:value="siteName" placeholder="选填，留空默认使用主域名" />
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

        <template v-if="siteType === 'java' || siteType === 'python' || siteType === 'php'">
          <div class="form-section-label">运行环境与系统级权限隔离</div>
        </template>

        <template v-if="siteType === 'java'">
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
              <span style="font-size: 12px; opacity: 0.7">自动注入 <code>-Dserver.port</code> 与 <code>JAVA_HOME</code></span>
            </n-space>
          </n-form-item>
          <n-form-item label="JVM 启动参数">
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
              placeholder="选填，每行一个 KEY=VALUE"
              style="font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px"
            />
          </n-form-item>
        </template>

        <template v-if="siteType === 'python'">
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
              <span style="font-size: 12px; opacity: 0.7">仅绑定本地 <code>127.0.0.1:{{ siteAppPort }}</code></span>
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
              placeholder="选填，每行一个 KEY=VALUE"
              style="font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px"
            />
          </n-form-item>
          <n-form-item v-if="!editingSiteID" label="初始化 .venv">
            <n-space align="center">
              <n-switch v-model:value="siteInitPythonVenv" size="small" />
              <span style="font-size: 12px; opacity: 0.78">自动创建独立 <code>.venv</code> 并安装 <code>requirements.txt</code></span>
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
                        .map((v) => ({ label: `${v.display_name} (独立 FPM 隔离池)`, value: v.version }))
                    : [{ label: '暂未安装 PHP，请先前往左侧「PHP 运行时」安装', value: sitePHPVersion, disabled: true }]
                "
              />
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
                placeholder="输入已有非特权系统用户名（禁止 root / nginx / www-data / caddy / zeropanel）"
              />
            </div>
          </n-form-item>

          <n-form-item v-if="siteType === 'php'" label="FPM 最大子进程">
            <n-space align="center">
              <n-input-number v-model:value="siteFPMMaxChildren" :min="1" :max="500" style="width: 140px" />
              <span style="font-size: 12px; opacity: 0.7">ondemand 按需唤醒，空闲自动释放内存</span>
            </n-space>
          </n-form-item>

          <n-form-item label="可写相对目录">
            <n-input
              v-model:value="siteWritableDirsText"
              placeholder="逗号分隔，如 logs, uploads, storage"
            />
          </n-form-item>
        </template>

        <div class="form-section-label">HTTPS 证书与协议优化</div>
        <n-form-item label="SSL 证书">
          <n-select
            v-model:value="siteCertID"
            :options="[
              { label: '暂不启用 HTTPS (仅 HTTP)', value: 0 },
              ...certs.map((c) => ({
                label: `#${c.id} ${c.name} (${(c.domains || []).join(', ')})`,
                value: c.id
              }))
            ]"
          />
        </n-form-item>
        <n-form-item label="传输与压缩">
          <n-space size="large" wrap>
            <n-space v-if="siteCertID > 0" align="center" size="small">
              <n-switch v-model:value="siteForceHTTPS" size="small" />
              <span>强制 HTTPS (301)</span>
            </n-space>
            <n-space v-if="siteCertID > 0" align="center" size="small">
              <n-switch v-model:value="siteHTTP2" size="small" />
              <span>HTTP/2</span>
            </n-space>
            <n-space align="center" size="small">
              <n-switch v-model:value="siteGzip" size="small" />
              <span>Gzip 压缩</span>
            </n-space>
          </n-space>
        </n-form-item>
        <n-form-item v-if="siteType === 'static' || siteType === 'php'" label="默认首页">
          <n-input v-model:value="siteIndexFiles" placeholder="index.php index.html index.htm" />
        </n-form-item>
        <n-form-item label="附加配置片段">
          <n-input
            v-model:value="siteCustomConfig"
            type="textarea"
            :rows="2"
            placeholder="选填，嵌入虚拟主机配置块内的附加指令片段"
            style="font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px"
          />
        </n-form-item>

        <n-space justify="end">
          <n-button @click="showSiteModal = false">取消</n-button>
          <n-button type="primary" :loading="savingSite" attr-type="submit">
            {{ editingSiteID ? '保存修改' : '立即创建并应用' }}
          </n-button>
        </n-space>
      </n-form>
    </n-modal>

    <!-- Dynamic JDK & Python Runtime Manager Modal (§9.3.2) -->
    <n-modal
      v-model:show="showRuntimeMgrModal"
      preset="card"
      :title="runtimeMgrLang === 'java' ? 'JDK 多版本动态管理 (自动扫描 · 在线拉取 · 自定义路径)' : 'Python 多解释器版本管理 (自动扫描 · 系统源 · 自定义路径)'"
      style="max-width: 820px"
      :mask-closable="false"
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
      :mask-closable="false"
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
      :mask-closable="false"
    >
      <n-space vertical :size="12">
        <n-alert v-if="rawConfigError" type="error" title="配置校验未通过（已拦截并保持旧配置正常运行）">
          {{ rawConfigError }}
        </n-alert>

        <n-tabs type="line" animated>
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
      :mask-closable="false"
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
        <div
          v-if="activeAppSite?.site_type === 'python'"
          style="padding: 10px 12px; border-radius: 8px; border: 1px solid var(--zp-border); background: var(--zp-surface-subtle, rgba(148,163,184,0.06))"
        >
          <n-space vertical :size="8">
            <n-space align="center" :wrap="false">
              <n-input
                v-model:value="pipInstallInput"
                size="small"
                placeholder="在 .venv 中安装依赖包（空格分隔，如 wxpush requests>=2.31）"
                @keyup.enter="installPythonPackages"
              />
              <n-button
                size="small"
                type="primary"
                secondary
                :loading="installingPip"
                @click="installPythonPackages"
              >
                pip 安装
              </n-button>
              <n-button
                size="small"
                quaternary
                @click="activeAppSite && triggerBuildVenv(activeAppSite)"
              >
                重建 .venv
              </n-button>
            </n-space>
            <div v-if="detectedMissingPythonModules.length > 0" style="font-size: 12px; display: flex; align-items: center; gap: 6px; flex-wrap: wrap">
              <span style="opacity: 0.78">日志检测到缺失模块（点击填入，若是本地 src/ 包请点“重建 .venv”）：</span>
              <n-tag
                v-for="mod in detectedMissingPythonModules"
                :key="mod"
                size="small"
                type="warning"
                style="cursor: pointer"
                @click="appendMissingModuleToPip(mod)"
              >
                + {{ mod }}
              </n-tag>
            </div>
          </n-space>
        </div>
        <pre class="zp-log-viewer" style="max-height: 420px">{{ appLogContent }}</pre>
      </n-space>
    </n-modal>

    <!-- Site Permissions Preview & One-Click Fix Modal (§9.3.1) -->
    <n-modal
      v-model:show="showPermModal"
      preset="card"
      :title="`网站目录权限预览与修复 — ${permSite?.name || ''}`"
      style="max-width: 580px"
      :mask-closable="false"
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
    <n-modal v-model:show="showACMEModal" preset="card" title="申请 ACME 免费 SSL 证书 (Let's Encrypt)" style="max-width: 540px" :mask-closable="false">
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
          <div class="zp-form-inline-row">
            <n-select
              v-model:value="acmeDNSAccountID"
              class="zp-flex-fill"
              :options="dnsAccounts.map((a) => ({ label: `${a.name} (${a.provider})`, value: a.id }))"
              placeholder="选择已配置的 DNS 验证凭据"
            />
            <n-button class="zp-flex-fixed" secondary @click="showDNSModal = true">+ 新增凭据</n-button>
          </div>
        </n-form-item>
        <n-form-item label="测试环境">
          <n-space align="center">
            <n-switch v-model:value="acmeStaging" size="small" />
            <span style="font-size: 12px; opacity: 0.72">使用 Let's Encrypt Staging 环境联调（不消耗正式配额）</span>
          </n-space>
        </n-form-item>
        <n-space justify="end">
          <n-button @click="showACMEModal = false">取消</n-button>
          <n-button type="primary" attr-type="submit">提交异步签发</n-button>
        </n-space>
      </n-form>
    </n-modal>

    <!-- Import Custom Cert Modal -->
    <n-modal v-model:show="showImportCertModal" preset="card" title="导入自定义 PEM 证书" style="max-width: 560px" :mask-closable="false">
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
    <n-modal v-model:show="showSelfSignedModal" preset="card" title="生成多域名自签测试证书" style="max-width: 460px" :mask-closable="false">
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

    <!-- Update Custom Cert PEM Modal -->
    <n-modal
      v-model:show="showUpdateCertModal"
      preset="card"
      :title="`更新证书内容：${updateCertTarget?.name || ''}`"
      style="max-width: 580px"
      :mask-closable="false"
    >
      <n-form label-placement="left" label-width="105" @submit.prevent="submitUpdateCertContent">
        <n-alert type="info" style="margin-bottom: 12px">
          原地替换当前证书文件并重载 Web 服务，已绑定的站点无需重新配置即可无缝生效。
        </n-alert>
        <n-form-item label="备注名称">
          <n-input v-model:value="updateCertName" placeholder="保持原名称或输入新名称" />
        </n-form-item>
        <n-form-item label="新证书 PEM">
          <n-input v-model:value="updateCertPEM" type="textarea" :rows="5" placeholder="-----BEGIN CERTIFICATE-----" />
        </n-form-item>
        <n-form-item label="新私钥 PEM">
          <n-input v-model:value="updateKeyPEM" type="textarea" :rows="5" placeholder="-----BEGIN PRIVATE KEY-----" />
        </n-form-item>
        <n-form-item
          v-if="canDispatchCerts && (updateCertTarget?.sync_targets?.filter((t) => t.auto_sync).length || 0) > 0"
          label="自动下发子节点"
        >
          <n-space align="center">
            <n-switch v-model:value="updateCertAutoSync" />
            <span style="font-size: 12.5px; color: var(--zp-text-secondary)">
              保存后立即自动推送至 {{ updateCertTarget?.sync_targets?.filter((t) => t.auto_sync).length }} 台关联子节点并重载
            </span>
          </n-space>
        </n-form-item>
        <n-space justify="end">
          <n-button @click="showUpdateCertModal = false">取消</n-button>
          <n-button type="primary" :loading="updatingCert" attr-type="submit">校验并更新</n-button>
        </n-space>
      </n-form>
    </n-modal>

    <!-- Master -> Agent Certificate Distribution Modal -->
    <n-modal
      v-model:show="showSyncCertModal"
      preset="card"
      :title="`分发 SSL 证书到子节点：${syncCertTarget?.name || ''}`"
      style="max-width: 640px"
      :mask-closable="false"
    >
      <n-space vertical size="medium">
        <n-alert type="info">
          支持将任意证书（ACME / PEM 导入 / 自签）下发到子节点共用。子节点收到后会幂等原地更新证书并自动重载 Web 服务，已绑定该证书的站点无需重新配置。
        </n-alert>

        <div style="display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap">
          <n-space align="center" :size="8">
            <n-switch v-model:value="syncCertAuto" />
            <span style="font-size: 13px">
              ACME 自动续期或更新证书内容时，自动同步到已选子节点
            </span>
          </n-space>
          <n-space v-if="agentNodes.length > 0" :size="6">
            <n-button size="tiny" quaternary @click="toggleSelectAllSyncNodes(true)">全选</n-button>
            <n-button size="tiny" quaternary @click="toggleSelectAllSyncNodes(false)">清空</n-button>
          </n-space>
        </div>

        <div v-if="loadingAgentNodes" style="padding: 16px 0; text-align: center; color: var(--zp-text-secondary)">
          正在加载集群子节点...
        </div>
        <div
          v-else-if="agentNodes.length === 0"
          style="padding: 18px 12px; text-align: center; border: 1px dashed var(--zp-border); border-radius: 10px; color: var(--zp-text-secondary)"
        >
          当前集群尚未接入子节点，请先前往「集群节点」添加子节点后再进行分发。
        </div>
        <div v-else style="display: flex; flex-direction: column; gap: 8px; max-height: 280px; overflow-y: auto">
          <div
            v-for="node in agentNodes"
            :key="node.id"
            style="display: flex; align-items: center; justify-content: space-between; gap: 10px; padding: 10px 12px; border: 1px solid var(--zp-border); border-radius: 10px"
          >
            <n-space align="center" :size="10">
              <n-checkbox
                :checked="syncSelectedNodeIDs.includes(node.id)"
                @update:checked="(v: boolean) => toggleSyncNode(node.id, v)"
              />
              <div>
                <div style="display: flex; align-items: center; gap: 6px; font-weight: 600; font-size: 13px">
                  <span>{{ node.name || node.hostname || node.id }}</span>
                  <n-tag size="tiny" :type="node.online ? 'success' : 'default'" :bordered="false">
                    {{ node.online ? '在线' : '离线' }}
                  </n-tag>
                </div>
                <div style="font-size: 12px; color: var(--zp-text-secondary)">
                  <code>{{ node.id }}</code>
                  <template v-if="getSyncTargetRecord(node.id)?.last_synced_at">
                    · 上次成功：{{ new Date(getSyncTargetRecord(node.id)!.last_synced_at).toLocaleString() }}
                  </template>
                </div>
                <div
                  v-if="getSyncTargetRecord(node.id)?.last_error"
                  style="font-size: 12px; color: var(--zp-rose); margin-top: 2px"
                >
                  {{ getSyncTargetRecord(node.id)?.last_error }}
                </div>
              </div>
            </n-space>
            <div>
              <n-tag
                v-if="getSyncTargetRecord(node.id)?.last_status === 'success'"
                size="small"
                type="success"
                :bordered="false"
              >
                已同步
              </n-tag>
              <n-tag
                v-else-if="getSyncTargetRecord(node.id)?.last_status === 'failed'"
                size="small"
                type="error"
                :bordered="false"
              >
                上次失败
              </n-tag>
              <n-tag v-else size="small" :bordered="false">未同步</n-tag>
            </div>
          </div>
        </div>

        <n-alert
          v-if="lastSyncResults.length > 0"
          :type="lastSyncResults.some((r) => r.status === 'failed') ? 'warning' : 'success'"
          title="本次下发结果"
        >
          <div v-for="r in lastSyncResults" :key="r.node_id" style="font-size: 12.5px; margin-top: 2px">
            <code>{{ r.node_id }}</code>：
            <span v-if="r.status === 'success'">
              同步成功（子节点证书 #{{ r.remote_cert_id }}，{{ r.reloaded ? 'Web 服务已重载' : '已落盘' }}）
              <span v-if="r.error"> — {{ r.error }}</span>
            </span>
            <span v-else style="color: var(--zp-rose)">失败：{{ r.error }}</span>
          </div>
        </n-alert>

        <n-space justify="end">
          <n-button @click="showSyncCertModal = false">关闭</n-button>
          <n-button secondary :loading="savingSyncTargets" @click="saveSyncTargetsOnly">
            仅保存自动同步配置
          </n-button>
          <n-button
            type="primary"
            :loading="syncingCert"
            :disabled="syncSelectedNodeIDs.length === 0"
            @click="executeManualSyncCert"
          >
            立即下发到所选节点 ({{ syncSelectedNodeIDs.length }})
          </n-button>
        </n-space>
      </n-space>
    </n-modal>

    <!-- External Pre-existing Web Configs Modal (Nginx + Caddy: Mode A In-Place Edit & Mode B One-Click Adopt) -->
    <n-modal
      v-model:show="showExternalWebModal"
      preset="card"
      :title="`本机存量 ${externalModalEngineLabel} 配置（原位编辑 & 一键纳管）`"
      style="max-width: 980px"
      :mask-closable="false"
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
          class="ext-adopt-bar"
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

        <div v-else class="ext-split-grid">
          <div class="ext-file-list">
            <div
              v-for="item in currentExternalFiles"
              :key="item.path"
              class="ext-file-item"
              :class="{ 'is-selected': activeExtFile?.path === item.path }"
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

          <div class="ext-editor-pane">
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
    <n-modal v-model:show="showSwitchEngineModal" preset="card" :title="`切换 Web 网关引擎为 ${switchTargetName}`" style="max-width: 540px" :mask-closable="false">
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
    <n-modal v-model:show="showTaskModal" preset="card" title="异步任务执行进度" style="max-width: 680px" :mask-closable="false">
      <n-space vertical size="medium">
        <n-progress
          type="line"
          :percentage="watchedTask?.progress || 0"
          :status="watchedTask?.status === 'failed' ? 'error' : watchedTask?.status === 'success' ? 'success' : 'default'"
          :processing="watchedTask?.status === 'running' || watchedTask?.status === 'pending'"
        />
        <pre class="zp-log-viewer" style="max-height: 360px">{{ watchedTaskLogs }}</pre>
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

<style scoped>
/* 1. Dual-Engine Workbench & Summary Duo */
.web-workbench-grid {
  display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(0, 1fr) minmax(255px, 0.88fr);
  gap: 14px;
}

@media (max-width: 1120px) {
  .web-workbench-grid {
    grid-template-columns: 1fr 1fr;
  }
  .summary-duo-card {
    grid-column: 1 / -1;
  }
}

@media (max-width: 720px) {
  .web-workbench-grid {
    grid-template-columns: 1fr;
  }
}

.engine-card {
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  padding: 15px 17px;
  border-radius: 14px;
  background: var(--zp-bg-surface);
  border: 1px solid var(--zp-border);
  box-shadow: var(--zp-shadow-sm);
  transition: border-color 0.18s ease, box-shadow 0.18s ease;
}

.engine-card:hover {
  border-color: var(--zp-border-strong);
}

.engine-card.is-active {
  border-color: var(--zp-accent);
  background:
    radial-gradient(240px 120px at 0% 0%, var(--zp-accent-soft), transparent 72%),
    var(--zp-bg-surface);
}

.engine-card-top {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 10px;
}

.engine-brand-group {
  display: flex;
  align-items: center;
  gap: 12px;
  min-width: 0;
}

.engine-monogram {
  width: 40px;
  height: 40px;
  border-radius: 11px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  font-weight: 800;
  font-size: 17px;
  letter-spacing: -0.03em;
  flex-shrink: 0;
}

.engine-monogram.is-nginx {
  background: var(--zp-emerald-soft);
  color: var(--zp-emerald);
}

.engine-monogram.is-caddy {
  background: var(--zp-sky-soft);
  color: var(--zp-sky);
}

.engine-title-row {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.engine-name {
  font-size: 15.5px;
  font-weight: 700;
  color: var(--zp-text-primary);
  letter-spacing: -0.01em;
}

.engine-ver-chip {
  font-size: 11.5px;
  padding: 1px 7px;
  border-radius: 99px;
  background: var(--zp-code-bg);
  color: var(--zp-text-secondary);
}

.engine-status-row {
  margin-top: 3px;
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 12px;
  color: var(--zp-text-secondary);
}

.live-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  flex-shrink: 0;
}

.live-dot.is-up {
  background: var(--zp-emerald);
  box-shadow: 0 0 0 3px var(--zp-emerald-soft);
}

.live-dot.is-warn {
  background: var(--zp-amber);
  box-shadow: 0 0 0 3px var(--zp-amber-soft);
}

.live-dot.is-standby {
  background: var(--zp-sky);
}

.live-dot.is-off {
  background: var(--zp-text-muted);
  opacity: 0.45;
}

.engine-active-badge {
  flex-shrink: 0;
  font-size: 11.5px;
  font-weight: 600;
  padding: 2px 9px;
  border-radius: 99px;
  background: var(--zp-accent-soft);
  color: var(--zp-accent);
}

.engine-card-foot {
  margin-top: 13px;
  padding-top: 10px;
  border-top: 1px dashed var(--zp-border);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}

.engine-foot-hint {
  font-size: 12px;
  color: var(--zp-text-muted);
}

.adopt-count-pill {
  margin-left: 5px;
  padding: 0 6px;
  border-radius: 99px;
  font-size: 11px;
  font-weight: 600;
  background: var(--zp-amber-soft);
  color: var(--zp-amber);
}

/* Summary Duo Card */
.summary-duo-card {
  display: flex;
  flex-direction: column;
  justify-content: center;
  padding: 8px 10px;
  border-radius: 14px;
  background: var(--zp-bg-surface);
  border: 1px solid var(--zp-border);
  box-shadow: var(--zp-shadow-sm);
}

.summary-row-btn {
  display: flex;
  align-items: center;
  gap: 11px;
  width: 100%;
  padding: 8px 10px;
  border: none;
  border-radius: 10px;
  background: transparent;
  color: inherit;
  cursor: pointer;
  text-align: left;
  transition: background 0.15s ease;
}

.summary-row-btn:hover {
  background: var(--zp-bg-elevated);
}

.summary-row-btn.is-selected {
  background: var(--zp-accent-soft);
}

.summary-row-divider {
  height: 1px;
  margin: 3px 10px;
  background: var(--zp-border);
}

.summary-row-meta {
  flex: 1;
  min-width: 0;
}

.summary-row-label {
  font-size: 13px;
  font-weight: 600;
  color: var(--zp-text-primary);
}

.summary-row-sub {
  margin-top: 2px;
  display: flex;
  align-items: center;
  gap: 5px;
  font-size: 11.5px;
  color: var(--zp-text-muted);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.summary-row-num {
  font-size: 21px;
  font-weight: 800;
  color: var(--zp-text-primary);
  padding-left: 6px;
}

/* Unmanaged Config Banner */
.adopt-banner {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  padding: 11px 15px;
  border-radius: 12px;
  background: var(--zp-accent-soft);
  border: 1px solid rgba(99, 102, 241, 0.24);
  font-size: 13px;
  color: var(--zp-text-primary);
}

.adopt-banner-main {
  display: flex;
  align-items: center;
  gap: 9px;
}

.adopt-banner-icon {
  color: var(--zp-accent);
  display: inline-flex;
  flex-shrink: 0;
}

/* 2. Workspace Navigation & Filter Bar */
.workspace-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  padding-bottom: 13px;
  border-bottom: 1px solid var(--zp-border);
}

.workspace-nav {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 4px;
  border-radius: 11px;
  background: var(--zp-bg-elevated);
  border: 1px solid var(--zp-border);
}

.workspace-tab {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  padding: 6px 13px;
  border: none;
  border-radius: 8px;
  background: transparent;
  color: var(--zp-text-secondary);
  font-size: 13px;
  font-weight: 600;
  cursor: pointer;
  transition: all 0.16s ease;
}

.workspace-tab:hover {
  color: var(--zp-text-primary);
}

.workspace-tab.is-active {
  background: var(--zp-bg-surface);
  color: var(--zp-accent);
  box-shadow: var(--zp-shadow-sm);
}

.workspace-count {
  padding: 1px 7px;
  border-radius: 99px;
  font-size: 11.5px;
  background: var(--zp-code-bg);
  color: var(--zp-text-secondary);
}

.workspace-tab.is-active .workspace-count {
  background: var(--zp-accent-soft);
  color: var(--zp-accent);
}

.workspace-runtimes {
  display: flex;
  align-items: center;
  gap: 7px;
  flex-wrap: wrap;
}

.runtime-chip {
  font-size: 11.5px;
  font-weight: 600;
  padding: 4px 10px;
  border-radius: 99px;
  background: var(--zp-emerald-soft);
  color: var(--zp-emerald);
}

.runtime-btn {
  font-size: 12px;
  font-weight: 500;
  padding: 4px 10px;
  border-radius: 8px;
  border: 1px solid var(--zp-border);
  background: var(--zp-bg-elevated);
  color: var(--zp-text-secondary);
  cursor: pointer;
  transition: border-color 0.15s ease, color 0.15s ease;
}

.runtime-btn:hover {
  border-color: var(--zp-accent);
  color: var(--zp-accent);
}

.workspace-body {
  padding-top: 14px;
}

.filter-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
  margin-bottom: 14px;
}

.filter-pills {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}

.filter-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 5px 12px;
  border-radius: 99px;
  border: 1px solid var(--zp-border);
  background: var(--zp-bg-surface);
  color: var(--zp-text-secondary);
  font-size: 12.5px;
  font-weight: 500;
  cursor: pointer;
  transition: all 0.15s ease;
}

.filter-pill:hover {
  border-color: var(--zp-border-strong);
  color: var(--zp-text-primary);
}

.filter-pill.is-active {
  border-color: var(--zp-accent);
  background: var(--zp-accent-soft);
  color: var(--zp-accent);
  font-weight: 600;
}

.filter-pill-count {
  font-size: 11px;
  opacity: 0.78;
}

/* 3. Refined Table Cells (:deep required for VNodes rendered inside NDataTable) */
:deep(.site-cell-main) {
  display: flex;
  flex-direction: column;
  gap: 3px;
  padding: 2px 0;
  min-width: 0;
}

:deep(.site-cell-stack) {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 3px;
  min-width: 0;
  max-width: 100%;
}

:deep(.site-cell-domain-row) {
  display: flex;
  align-items: center;
  gap: 7px;
  flex-wrap: wrap;
}

:deep(.site-primary-link) {
  font-size: 13.5px;
  font-weight: 600;
  color: var(--zp-text-primary);
  text-decoration: none;
  transition: color 0.14s ease;
}

:deep(.site-primary-link:hover) {
  color: var(--zp-accent);
  text-decoration: underline;
}

:deep(.site-primary-text),
:deep(.cert-title-text) {
  font-size: 13.5px;
  font-weight: 600;
  color: var(--zp-text-primary);
}

:deep(.site-extra-count) {
  font-size: 11px;
  font-weight: 600;
  padding: 1px 6px;
  border-radius: 99px;
  background: var(--zp-code-bg);
  color: var(--zp-text-secondary);
  cursor: default;
}

:deep(.site-cell-sub) {
  font-size: 11.5px;
  color: var(--zp-text-muted);
  line-height: 1.35;
  max-width: 100%;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.is-warn-text,
:deep(.is-warn-text) {
  color: var(--zp-amber) !important;
  font-weight: 600;
}

:deep(.site-target-box) {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  max-width: 100%;
  min-width: 0;
}

:deep(.site-target-arrow) {
  color: var(--zp-accent);
  font-weight: 700;
  font-size: 12px;
  flex-shrink: 0;
}

:deep(.site-target-code) {
  display: inline-block;
  max-width: 100%;
  font-size: 12px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  vertical-align: bottom;
}

:deep(.site-http-tag-wrap) {
  display: inline-flex;
  cursor: pointer;
}

:deep(.site-http-tag) {
  color: var(--zp-text-muted);
  transition: background-color 0.15s ease, color 0.15s ease;
}

:deep(.site-http-tag-wrap:hover .site-http-tag) {
  background-color: var(--zp-accent-soft);
  color: var(--zp-accent);
}

:deep(.row-actions) {
  display: flex;
  align-items: center;
  gap: 5px;
  flex-wrap: wrap;
}

:deep(.cert-domains-wrap) {
  display: flex;
  align-items: center;
  gap: 5px;
  flex-wrap: wrap;
  margin-top: 2px;
}

:deep(.cert-domain-chip) {
  font-size: 11.5px;
  padding: 1px 6px;
  border-radius: 5px;
}

:deep(.cert-expiry-cell) {
  display: flex;
  flex-direction: column;
  gap: 5px;
  padding-right: 12px;
}

:deep(.cert-expiry-top) {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  font-size: 12.5px;
}

/* 4. Onboarding Quick-Start & Empty States */
.onboarding-panel {
  padding: 28px 20px 22px;
  border-radius: 12px;
  background: var(--zp-bg-elevated);
  border: 1px dashed var(--zp-border-strong);
}

.onboarding-panel.is-compact {
  padding: 34px 20px;
}

.onboarding-head {
  max-width: 540px;
  margin: 0 auto;
  text-align: center;
}

.onboarding-icon {
  width: 46px;
  height: 46px;
  margin: 0 auto 12px;
  border-radius: 13px;
  display: flex;
  align-items: center;
  justify-content: center;
  background: var(--zp-accent-soft);
  color: var(--zp-accent);
}

.onboarding-icon.is-amber {
  background: var(--zp-amber-soft);
  color: var(--zp-amber);
}

.onboarding-icon.is-sky {
  background: var(--zp-sky-soft);
  color: var(--zp-sky);
}

.onboarding-title {
  font-size: 15.5px;
  font-weight: 700;
  color: var(--zp-text-primary);
}

.onboarding-desc {
  margin-top: 6px;
  font-size: 13px;
  line-height: 1.6;
  color: var(--zp-text-secondary);
}

.quickstart-grid {
  margin-top: 22px;
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(225px, 1fr));
  gap: 10px;
}

.quickstart-tile {
  display: flex;
  align-items: flex-start;
  gap: 11px;
  padding: 13px 14px;
  border-radius: 11px;
  border: 1px solid var(--zp-border);
  background: var(--zp-bg-surface);
  text-align: left;
  cursor: pointer;
  transition: border-color 0.16s ease, transform 0.16s ease, box-shadow 0.16s ease;
}

.quickstart-tile:hover {
  border-color: var(--zp-accent);
  transform: translateY(-1px);
  box-shadow: var(--zp-shadow-sm);
}

.quickstart-tile.is-highlight {
  border-color: rgba(99, 102, 241, 0.35);
  background:
    radial-gradient(180px 90px at 100% 0%, var(--zp-accent-soft), transparent 75%),
    var(--zp-bg-surface);
}

.quickstart-tile-icon {
  width: 34px;
  height: 34px;
  border-radius: 9px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
  background: var(--zp-accent-soft);
  color: var(--zp-accent);
}

.quickstart-tile-title {
  font-size: 13.5px;
  font-weight: 600;
  color: var(--zp-text-primary);
}

.quickstart-tile-desc {
  margin-top: 3px;
  font-size: 12px;
  line-height: 1.45;
  color: var(--zp-text-muted);
}

.empty-filter-box {
  padding: 36px 16px;
  text-align: center;
  border-radius: 11px;
  background: var(--zp-bg-elevated);
  border: 1px dashed var(--zp-border);
}

.empty-filter-title {
  font-size: 14px;
  font-weight: 600;
  color: var(--zp-text-primary);
}

.empty-filter-sub {
  margin-top: 5px;
  font-size: 12.5px;
  color: var(--zp-text-muted);
}

/* 5. Create Site Modal Architecture Picker & Form Sections */
.modal-arch-picker {
  display: grid;
  grid-template-columns: repeat(5, minmax(0, 1fr));
  gap: 7px;
  margin-bottom: 16px;
}

@media (max-width: 620px) {
  .modal-arch-picker {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

.arch-chip {
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 6px;
  padding: 9px 8px;
  border-radius: 9px;
  border: 1px solid var(--zp-border-strong);
  background: var(--zp-bg-elevated);
  color: var(--zp-text-secondary);
  font-size: 12.5px;
  font-weight: 600;
  cursor: pointer;
  transition: all 0.15s ease;
}

.arch-chip:hover {
  border-color: var(--zp-accent);
  color: var(--zp-text-primary);
}

.arch-chip.is-active {
  border-color: var(--zp-accent);
  background: var(--zp-accent-soft);
  color: var(--zp-accent);
  box-shadow: 0 0 0 1px var(--zp-accent) inset;
}

.form-section-label {
  font-size: 11.5px;
  font-weight: 700;
  letter-spacing: 0.03em;
  text-transform: uppercase;
  color: var(--zp-text-muted);
  margin: 6px 0 12px;
  padding-bottom: 6px;
  border-bottom: 1px solid var(--zp-border);
}

/* 6. External Config Modal Split Grid */
.ext-adopt-bar {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
  padding: 9px 13px;
  border-radius: 10px;
  background: var(--zp-accent-soft);
}

.ext-split-grid {
  display: grid;
  grid-template-columns: minmax(280px, 345px) minmax(0, 1fr);
  gap: 14px;
  align-items: start;
}

@media (max-width: 780px) {
  .ext-split-grid {
    grid-template-columns: 1fr;
  }
}

.ext-file-list {
  max-height: 480px;
  overflow-y: auto;
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding-right: 4px;
}

.ext-file-item {
  padding: 10px 12px;
  border-radius: 10px;
  border: 1px solid var(--zp-border);
  background: var(--zp-bg-surface);
  cursor: pointer;
  transition: border-color 0.15s ease, background 0.15s ease;
}

.ext-file-item:hover {
  border-color: var(--zp-border-strong);
}

.ext-file-item.is-selected {
  border-color: var(--zp-accent);
  background: var(--zp-accent-soft);
}

.ext-editor-pane {
  border: 1px solid var(--zp-border);
  border-radius: 10px;
  padding: 12px;
  background: var(--zp-bg-surface);
}
</style>
