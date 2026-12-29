<script setup lang="ts">
import { ref, computed, watch, onMounted, h } from 'vue'
import {
  NTabs,
  NTabPane,
  NCard,
  NForm,
  NFormItem,
  NInput,
  NInputNumber,
  NSwitch,
  NSelect,
  NButton,
  NSpace,
  NAlert,
  NTag,
  NDataTable,
  NModal,
  NCode,
  useMessage,
  type DataTableColumns
} from 'naive-ui'
import {
  apiRequest,
  ApiError,
  getEntryBase,
  type PanelSettings,
  type PendingStateView,
  type SessionItem,
  type APIKeyItem,
  type OIDCAdminConfig,
  type OIDCDiscoveryTestResult
} from '../api'
import LifecyclePanel from '../components/LifecyclePanel.vue'
import PageHeader from '../components/PageHeader.vue'
import ZpLogo from '../components/ZpLogo.vue'
import { setCustomPanelLogo } from '../brand'

const props = defineProps<{
  targetSubTab?: string
  subTabSeq?: number
}>()

const emit = defineEmits<{
  (e: 'pending-updated', pending: PendingStateView): void
  (e: 'totp-changed', enabled: boolean): void
  (e: 'panel-name-changed', name: string): void
}>()

const message = useMessage()
const activeSubTab = ref(props.targetSubTab || 'panel')

// --- Tab 1: Panel Settings ---
const settingsLoading = ref(false)
const savingSettings = ref(false)
let savedEndpoint: Pick<PanelSettings, 'entry' | 'port' | 'tls_mode'> | undefined
const panelName = ref('ZeroPanel')
const panelLogo = ref('')
const logoFileInputRef = ref<HTMLInputElement | null>(null)
const listen = ref('0.0.0.0')
const port = ref(9800)
const entry = ref('')
const safeMode = ref(false)
const trustLoopbackProxy = ref(false)
const tlsMode = ref('self-signed')
const domain = ref('')
const customCertPEM = ref('')
const customKeyPEM = ref('')
const ipWhitelist = ref('')
const sessionBindIP = ref(false)
const repoPolicy = ref('all')

const tlsOptions = [
  { label: '自签 HTTPS 证书 (推荐默认)', value: 'self-signed' },
  { label: '自定义 PEM 证书', value: 'custom' },
  { label: '关闭 TLS (仅内网/反代后使用)', value: 'off' }
]

const repoPolicyOptions = [
  { label: '允许官方与已授权社区源 (默认)', value: 'all' },
  { label: '仅使用发行版自带软件源 (L1 合规模式)', value: 'distro_only' }
]

async function loadPanelSettings() {
  settingsLoading.value = true
  try {
    const res = await apiRequest<PanelSettings>('/settings/panel')
    savedEndpoint = { entry: res.entry, port: res.port, tls_mode: res.tls_mode }
    panelName.value = res.panel_name || 'ZeroPanel'
    panelLogo.value = res.panel_logo || ''
    listen.value = res.listen
    port.value = res.port
    entry.value = res.entry
    safeMode.value = res.safe_mode
    trustLoopbackProxy.value = res.trust_loopback_proxy ?? false
    tlsMode.value = res.tls_mode
    domain.value = res.domain
    ipWhitelist.value = res.ip_whitelist || ''
    sessionBindIP.value = res.session_bind_ip
    repoPolicy.value = res.repo_policy || 'all'
    emit('panel-name-changed', panelName.value)
    setCustomPanelLogo(panelLogo.value)
    emit('pending-updated', res.pending)
  } catch (err: any) {
    message.error(err?.message || '读取面板设置失败')
  } finally {
    settingsLoading.value = false
  }
}

function onLogoFileSelected(ev: Event) {
  const input = ev.target as HTMLInputElement
  const file = input.files?.[0]
  input.value = ''
  if (!file) return
  if (file.size > 256 * 1024) {
    message.warning('图标文件请控制在 256 KB 以内（推荐 64×64 ~ 256×256 的 PNG、SVG 或 WebP）')
    return
  }
  const reader = new FileReader()
  reader.onload = () => {
    if (typeof reader.result === 'string') {
      panelLogo.value = reader.result
    }
  }
  reader.onerror = () => {
    message.error('读取本地图标文件失败')
  }
  reader.readAsDataURL(file)
}

function randomizeEntry() {
  const chars = 'abcdefghjkmnpqrstuvwxyz23456789'
  let out = '/'
  for (let i = 0; i < 10; i++) {
    out += chars[Math.floor(Math.random() * chars.length)]
  }
  entry.value = out
}

async function savePanelSettings() {
  savingSettings.value = true
  const previous = savedEndpoint

  try {
    const res = await apiRequest<{
      panel_name?: string
      panel_logo?: string
      pending: PendingStateView
      gateway_reloaded: boolean
      new_entry: string
      new_port: number
      new_tls_mode: string
      access_url: string
    }>('/settings/panel', {
      method: 'POST',
      body: JSON.stringify({
        panel_name: (panelName.value || '').trim(),
        panel_logo: (panelLogo.value || '').trim(),
        listen: listen.value.trim(),
        port: port.value,
        entry: entry.value.trim(),
        safe_mode: safeMode.value,
        trust_loopback_proxy: trustLoopbackProxy.value,
        tls_mode: tlsMode.value,
        domain: domain.value.trim(),
        custom_cert_pem: customCertPEM.value.trim(),
        custom_key_pem: customKeyPEM.value.trim(),
        ip_whitelist: ipWhitelist.value,
        session_bind_ip: sessionBindIP.value,
        repo_policy: repoPolicy.value
      })
    })

    if (!res.pending) throw new Error('未收到完整的保存响应')
    emit('pending-updated', res.pending)
    savedEndpoint = { entry: res.new_entry, port: res.new_port, tls_mode: res.new_tls_mode }
    const effectiveName = res.panel_name || (panelName.value || '').trim() || 'ZeroPanel'
    const effectiveLogo = res.panel_logo !== undefined ? res.panel_logo : (panelLogo.value || '').trim()
    panelName.value = effectiveName
    panelLogo.value = effectiveLogo
    emit('panel-name-changed', effectiveName)
    setCustomPanelLogo(effectiveLogo)
    if (!res.pending.active) {
      message.success('面板偏好设置已保存生效')
      return
    }

    // If entry, port, or scheme changed, navigate browser to new URL so admin confirms reachability within 60s!
    const nextProto = res.new_tls_mode === 'off' ? 'http:' : 'https:'
    if (previous && (res.new_entry !== previous.entry || res.new_port !== previous.port || (previous.tls_mode === 'off') !== (res.new_tls_mode === 'off'))) {
      const targetURL = `${nextProto}//${window.location.hostname}:${res.new_port}${res.new_entry}/`
      message.warning('访问入口或端口已变更，正在跳转至新地址进行 60 秒确认...')
      window.setTimeout(() => {
        window.location.href = targetURL
      }, 600)
      return
    }

    message.warning('新配置已临时生效，请在顶部横幅 60 秒倒计时内点击【确认保留修改】！')
  } catch (err: any) {
    // Restarting the gateway can drop the POST response after Core applied the change.
    // Reconcile with read-only requests; never replay the write or confirm on the user's behalf.
    if (!(err instanceof ApiError) || err.status >= 500) {
      for (const delay of [300, 800, 1600, 3000]) {
        await new Promise(resolve => setTimeout(resolve, delay))
        try {
          const state = await apiRequest<PanelSettings>('/settings/panel')
          if (state.pending?.active) {
            savedEndpoint = { entry: state.entry, port: state.port, tls_mode: state.tls_mode }
            emit('pending-updated', state.pending)
            message.warning('检测到待确认配置，请在顶部横幅确认保留。')
            return
          }
        } catch (readError) {
          if (readError instanceof ApiError && readError.status < 500) break
        }
      }
    }
    message.error(err?.message || '保存设置失败')
  } finally {
    savingSettings.value = false
  }
}

// --- Tab 2: 2FA ---
const totpEnabled = ref(false)
const recoveryRemaining = ref(0)
const setupSecret = ref('')
const setupURI = ref('')
const setupCode = ref('')
const recoveryCodesModal = ref(false)
const issuedRecoveryCodes = ref<string[]>([])
const loading2FA = ref(false)

async function load2FAStatus() {
  try {
    const res = await apiRequest<{ enabled: boolean; recovery_remaining: number }>('/security/2fa/status')
    totpEnabled.value = res.enabled
    recoveryRemaining.value = res.recovery_remaining
  } catch {
    // ignore
  }
}

async function begin2FASetup() {
  loading2FA.value = true
  try {
    const res = await apiRequest<{ secret: string; otpauth_uri: string }>('/security/2fa/setup', {
      method: 'POST'
    })
    setupSecret.value = res.secret
    setupURI.value = res.otpauth_uri
    setupCode.value = ''
  } catch (err: any) {
    message.error(err?.message || '初始化 2FA 失败')
  } finally {
    loading2FA.value = false
  }
}

async function confirmEnable2FA() {
  if (setupCode.value.trim().length !== 6) {
    message.warning('请输入验证器生成的 6 位数字验证码')
    return
  }
  loading2FA.value = true
  try {
    const res = await apiRequest<{ enabled: boolean; recovery_codes: string[] }>('/security/2fa/enable', {
      method: 'POST',
      body: JSON.stringify({
        secret: setupSecret.value,
        code: setupCode.value.trim()
      })
    })
    totpEnabled.value = true
    issuedRecoveryCodes.value = res.recovery_codes || []
    recoveryRemaining.value = issuedRecoveryCodes.value.length
    setupSecret.value = ''
    setupURI.value = ''
    setupCode.value = ''
    recoveryCodesModal.value = true
    emit('totp-changed', true)
    message.success('双因素认证 (2FA) 已开启')
  } catch (err: any) {
    message.error(err?.message || '验证失败')
  } finally {
    loading2FA.value = false
  }
}

async function disable2FA() {
  loading2FA.value = true
  try {
    await apiRequest('/security/2fa/disable', { method: 'POST' })
    totpEnabled.value = false
    recoveryRemaining.value = 0
    emit('totp-changed', false)
    message.success('已关闭双因素认证')
  } catch (err: any) {
    message.error(err?.message || '关闭 2FA 失败')
  } finally {
    loading2FA.value = false
  }
}

function copyText(text: string) {
  navigator.clipboard?.writeText(text).then(
    () => message.success('已复制到剪贴板'),
    () => message.info('请手动选中复制')
  )
}

// --- Tab 3: Sessions ---
const sessions = ref<SessionItem[]>([])
const loadingSessions = ref(false)

const sessionColumns: DataTableColumns<SessionItem> = [
  {
    title: '状态',
    key: 'current',
    width: 100,
    render: (row) =>
      row.current
        ? h(NTag, { size: 'small', type: 'success' }, { default: () => '当前会话' })
        : h(NTag, { size: 'small' }, { default: () => '其他设备' })
  },
  { title: '登录 IP', key: 'ip', width: 140 },
  { title: '浏览器 / 客户端', key: 'user_agent', ellipsis: { tooltip: true } },
  {
    title: '最近活跃',
    key: 'last_seen_at',
    width: 175,
    render: (row) => new Date(row.last_seen_at).toLocaleString()
  },
  {
    title: '操作',
    key: 'actions',
    width: 100,
    render: (row) =>
      row.current
        ? '-'
        : h(
            NButton,
            {
              size: 'tiny',
              type: 'error',
              secondary: true,
              onClick: () => revokeSession(row.id)
            },
            { default: () => '踢出' }
          )
  }
]

async function loadSessions() {
  loadingSessions.value = true
  try {
    const res = await apiRequest<{ items: SessionItem[] }>('/sessions')
    sessions.value = res.items || []
  } catch (err: any) {
    message.error(err?.message || '加载会话失败')
  } finally {
    loadingSessions.value = false
  }
}

async function revokeSession(id: string) {
  try {
    await apiRequest(`/sessions/${encodeURIComponent(id)}`, { method: 'DELETE' })
    message.success('已踢出该会话')
    loadSessions()
  } catch (err: any) {
    message.error(err?.message || '踢出会话失败')
  }
}

async function revokeOtherSessions() {
  try {
    const res = await apiRequest<{ revoked_count: number }>('/sessions/revoke-others', { method: 'POST' })
    message.success(`已清理 ${res.revoked_count} 个其他会话`)
    loadSessions()
  } catch (err: any) {
    message.error(err?.message || '清理会话失败')
  }
}

// --- Tab 4: AI Agent (MCP) & API Keys ---
const apiKeys = ref<APIKeyItem[]>([])
const loadingKeys = ref(false)
const newKeyName = ref('')
const newKeyScope = ref<'mcp:read' | 'mcp:ops' | '*'>('mcp:read')
const newKeyTTL = ref<number | null>(90)
const creatingKey = ref(false)
const createdPlainKey = ref('')
const createdKeyScope = ref<string>('mcp:read')
const showCreatedKeyModal = ref(false)

const keyScopeOptions = [
  { label: 'AI 只读巡检 (mcp:read · 推荐默认，仅查询与排障)', value: 'mcp:read' },
  { label: 'AI 受控运维 (mcp:ops · 允许服务/容器/建站/封禁，禁高危)', value: 'mcp:ops' },
  { label: '完全管理权限 (* · 全功能 REST API / MCP 密钥)', value: '*' }
]

const panelBaseWithEntry = computed(() => `${window.location.origin}${getEntryBase()}`)
const mcpEndpointURL = computed(() => `${panelBaseWithEntry.value}/api/v1/mcp`)

function buildMcpHttpConfig(apiKey = 'zp_live_<YOUR_API_KEY>'): string {
  return JSON.stringify(
    {
      mcpServers: {
        zeropanel: {
          type: 'http',
          url: mcpEndpointURL.value,
          headers: {
            Authorization: `Bearer ${apiKey}`
          }
        }
      }
    },
    null,
    2
  )
}

function buildMcpStdioConfig(apiKey = 'zp_live_<YOUR_API_KEY>'): string {
  const args = ['mcp', '--url', panelBaseWithEntry.value]
  if (tlsMode.value === 'self-signed') {
    args.push('--insecure')
  }
  return JSON.stringify(
    {
      mcpServers: {
        zeropanel: {
          command: 'zp',
          args,
          env: {
            ZP_API_KEY: apiKey
          }
        }
      }
    },
    null,
    2
  )
}

function renderScopeTag(scopesRaw: string) {
  const s = (scopesRaw || '*').trim()
  if (s === 'mcp:read') {
    return h(NTag, { size: 'small', type: 'success' }, { default: () => 'MCP 只读巡检' })
  }
  if (s === 'mcp:ops') {
    return h(NTag, { size: 'small', type: 'warning' }, { default: () => 'MCP 受控运维' })
  }
  if (s === '*') {
    return h(NTag, { size: 'small', type: 'error' }, { default: () => '完全权限 (*)' })
  }
  return h(NTag, { size: 'small' }, { default: () => s })
}

const apiKeyColumns: DataTableColumns<APIKeyItem> = [
  { title: 'ID', key: 'id', width: 65 },
  { title: '名称', key: 'name', width: 180 },
  {
    title: '权限档位',
    key: 'scopes',
    width: 150,
    render: (row) => renderScopeTag(row.scopes)
  },
  {
    title: '过期时间',
    key: 'expires_at',
    width: 175,
    render: (row) => (row.expires_at ? new Date(row.expires_at).toLocaleString() : '永不过期')
  },
  {
    title: '最近使用',
    key: 'last_used_at',
    width: 175,
    render: (row) => (row.last_used_at ? new Date(row.last_used_at).toLocaleString() : '尚未使用')
  },
  {
    title: '操作',
    key: 'actions',
    width: 100,
    render: (row) =>
      h(
        NButton,
        {
          size: 'tiny',
          type: 'error',
          secondary: true,
          onClick: () => deleteAPIKey(row.id)
        },
        { default: () => '吊销' }
      )
  }
]

async function loadAPIKeys() {
  loadingKeys.value = true
  try {
    const res = await apiRequest<{ items: APIKeyItem[] }>('/api-keys')
    apiKeys.value = res.items || []
  } catch (err: any) {
    message.error(err?.message || '加载 API Key 失败')
  } finally {
    loadingKeys.value = false
  }
}

async function createAPIKey() {
  if (!newKeyName.value.trim()) {
    message.warning('请输入密钥用途名称（如 Claude Code 巡检）')
    return
  }
  creatingKey.value = true
  try {
    const chosenScope = newKeyScope.value
    const res = await apiRequest<{ key: string; item: APIKeyItem }>('/api-keys', {
      method: 'POST',
      body: JSON.stringify({
        name: newKeyName.value.trim(),
        scopes: [chosenScope],
        ttl_days: newKeyTTL.value || 0
      })
    })
    createdPlainKey.value = res.key
    createdKeyScope.value = chosenScope
    showCreatedKeyModal.value = true
    newKeyName.value = ''
    loadAPIKeys()
  } catch (err: any) {
    message.error(err?.message || '创建 API Key 失败')
  } finally {
    creatingKey.value = false
  }
}

async function deleteAPIKey(id: number) {
  try {
    await apiRequest(`/api-keys/${id}`, { method: 'DELETE' })
    message.success('已吊销该 API Key')
    loadAPIKeys()
  } catch (err: any) {
    message.error(err?.message || '吊销失败')
  }
}

// --- Tab 2.5: OIDC Single Sign-On ---
const oidcLoading = ref(false)
const oidcSaving = ref(false)
const oidcTesting = ref(false)
const oidcEnabled = ref(false)
const oidcProviderName = ref('SSO 单点登录')
const oidcIssuerURL = ref('')
const oidcClientID = ref('')
const oidcClientSecret = ref('')
const oidcHasClientSecret = ref(false)
const oidcClearSecret = ref(false)
const oidcScopes = ref('openid profile email')
const oidcAllowedUsers = ref('')
const oidcAllowedGroups = ref('')
const oidcRedirectURL = ref('')
const oidcAutoRedirect = ref(false)
const oidcDisablePassword = ref(false)
const oidcInsecureSkipVerify = ref(false)
const oidcDefaultCallbackURL = ref('')
const oidcTestResult = ref<OIDCDiscoveryTestResult | null>(null)

async function loadOIDCConfig() {
  oidcLoading.value = true
  try {
    const res = await apiRequest<{ config: OIDCAdminConfig; default_callback_url: string }>('/security/oidc/config')
    const c = res.config
    oidcEnabled.value = c.enabled
    oidcProviderName.value = c.provider_name || 'SSO 单点登录'
    oidcIssuerURL.value = c.issuer_url || ''
    oidcClientID.value = c.client_id || ''
    oidcHasClientSecret.value = Boolean(c.has_client_secret)
    oidcClientSecret.value = ''
    oidcClearSecret.value = false
    oidcScopes.value = c.scopes || 'openid profile email'
    oidcAllowedUsers.value = c.allowed_users || ''
    oidcAllowedGroups.value = c.allowed_groups || ''
    oidcRedirectURL.value = c.redirect_url || ''
    oidcAutoRedirect.value = Boolean(c.auto_redirect)
    oidcDisablePassword.value = Boolean(c.disable_password_login)
    oidcInsecureSkipVerify.value = Boolean(c.insecure_skip_verify)
    oidcDefaultCallbackURL.value = res.default_callback_url || `${window.location.origin}${getEntryBase()}/api/v1/auth/oidc/callback`
  } catch (err: any) {
    message.error(err?.message || '读取 OIDC 配置失败')
  } finally {
    oidcLoading.value = false
  }
}

async function testOIDCDiscovery() {
  if (!oidcIssuerURL.value.trim()) {
    message.warning('请先填写 OIDC Issuer URL')
    return
  }
  oidcTesting.value = true
  oidcTestResult.value = null
  try {
    const res = await apiRequest<OIDCDiscoveryTestResult>('/security/oidc/test', {
      method: 'POST',
      body: JSON.stringify({
        issuer_url: oidcIssuerURL.value.trim(),
        insecure_skip_verify: oidcInsecureSkipVerify.value
      })
    })
    oidcTestResult.value = res
    message.success(`Discovery 探测成功，识别到 ${res.signing_keys_count} 个 JWKS 签名公钥`)
  } catch (err: any) {
    message.error(err?.message || '探测 OIDC Discovery 失败')
  } finally {
    oidcTesting.value = false
  }
}

async function saveOIDCConfig() {
  oidcSaving.value = true
  try {
    const res = await apiRequest<{ config: OIDCAdminConfig; default_callback_url: string }>('/security/oidc/config', {
      method: 'POST',
      body: JSON.stringify({
        enabled: oidcEnabled.value,
        provider_name: oidcProviderName.value.trim(),
        issuer_url: oidcIssuerURL.value.trim(),
        client_id: oidcClientID.value.trim(),
        client_secret: oidcClientSecret.value.trim(),
        clear_client_secret: oidcClearSecret.value,
        scopes: oidcScopes.value.trim(),
        allowed_users: oidcAllowedUsers.value,
        allowed_groups: oidcAllowedGroups.value,
        redirect_url: oidcRedirectURL.value.trim(),
        auto_redirect: oidcAutoRedirect.value,
        disable_password_login: oidcDisablePassword.value,
        insecure_skip_verify: oidcInsecureSkipVerify.value
      })
    })
    oidcHasClientSecret.value = Boolean(res.config.has_client_secret)
    oidcClientSecret.value = ''
    oidcClearSecret.value = false
    oidcDefaultCallbackURL.value = res.default_callback_url || oidcDefaultCallbackURL.value
    message.success('OIDC 单点登录配置已保存')
  } catch (err: any) {
    message.error(err?.message || '保存 OIDC 配置失败')
  } finally {
    oidcSaving.value = false
  }
}

function handleTabChange(name: string) {
  activeSubTab.value = name
  if (name === '2fa') load2FAStatus()
  if (name === 'oidc') loadOIDCConfig()
  if (name === 'sessions') loadSessions()
  if (name === 'apikeys') loadAPIKeys()
}

watch(
  () => props.subTabSeq,
  () => {
    if (props.targetSubTab) {
      handleTabChange(props.targetSubTab)
    }
  }
)

onMounted(() => {
  loadPanelSettings()
  load2FAStatus()
  if (props.targetSubTab && props.targetSubTab !== 'panel') {
    handleTabChange(props.targetSubTab)
  }
})
</script>

<template>
  <div class="zp-page">
    <PageHeader
      icon="settings"
      title="面板访问与安全基线设置"
      subtitle="配置安全入口、TLS 证书、60 秒防锁死自动回滚、TOTP 双因素认证、在线会话、API Key 及备份升级"
    />

    <n-card size="small">
      <n-tabs v-model:value="activeSubTab" type="line" animated @update:value="handleTabChange">
      <n-tab-pane name="panel" tab="面板访问与回滚保护">
        <n-alert type="info" style="margin-bottom: 16px">
          修改端口、安全入口、监听地址、TLS 或 IP 白名单后，新配置立即生效并启动 <strong>60 秒确认倒计时</strong>；若不慎将自己锁在门外，超时后将自动恢复旧配置（也可在 SSH 输入 <code>zp</code> 救援）。
        </n-alert>

        <n-form label-placement="left" label-width="150" style="max-width: 680px" @submit.prevent="savePanelSettings">
          <n-form-item label="面板显示名称">
            <n-input
              v-model:value="panelName"
              maxlength="40"
              show-count
              clearable
              placeholder="留空默认显示 ZeroPanel（实时同步至侧边栏、登录页与浏览器标签标题）"
            />
          </n-form-item>

          <n-form-item label="自定义面板图标">
            <div style="display: flex; align-items: center; gap: 12px; width: 100%; flex-wrap: wrap">
              <ZpLogo :size="38" :src="panelLogo" />
              <input
                ref="logoFileInputRef"
                type="file"
                accept="image/png,image/jpeg,image/webp,image/svg+xml,image/x-icon,image/gif,.svg,.png,.jpg,.jpeg,.webp,.ico"
                style="display: none"
                @change="onLogoFileSelected"
              />
              <n-button size="small" secondary @click="logoFileInputRef?.click()">
                {{ panelLogo.startsWith('data:image/') ? '更换本地图片' : '上传本地图标' }}
              </n-button>
              <template v-if="panelLogo.startsWith('data:image/')">
                <n-tag size="small" type="success" :bordered="false">已载入本地上传图标</n-tag>
                <n-button size="small" quaternary @click="panelLogo = ''">恢复默认图标</n-button>
              </template>
              <template v-else>
                <n-input
                  v-model:value="panelLogo"
                  size="small"
                  clearable
                  placeholder="或输入 https:// 图标图片链接（≤256KB，支持 PNG / SVG / WebP / ICO）"
                  style="flex: 1; min-width: 220px"
                />
              </template>
            </div>
          </n-form-item>

          <n-form-item label="监听地址">
            <n-input v-model:value="listen" placeholder="0.0.0.0" :disabled="safeMode" />
          </n-form-item>

          <n-form-item label="监听端口">
            <n-input-number v-model:value="port" :min="1" :max="65535" style="width: 180px" />
          </n-form-item>

          <n-form-item label="安全入口路径">
            <n-space style="width: 100%">
              <n-input v-model:value="entry" placeholder="/a8f3k2x9q7" style="width: 280px" />
              <n-button secondary @click="randomizeEntry">随机生成</n-button>
            </n-space>
          </n-form-item>

          <n-form-item label="安全模式 (仅本机)">
            <n-space align="center">
              <n-switch v-model:value="safeMode" />
              <span style="font-size: 12px; opacity: 0.7">开启后强制只监听 127.0.0.1，需通过 SSH 端口转发访问</span>
            </n-space>
          </n-form-item>

          <n-form-item label="信任本机反向代理">
            <n-space align="center">
              <n-switch v-model:value="trustLoopbackProxy" />
              <span style="font-size: 12px; opacity: 0.7">
                仅在本机反向代理会覆盖客户端转发头时开启。面板将使用转发的客户端 IP 执行白名单和访问控制。
              </span>
            </n-space>
          </n-form-item>

          <n-form-item label="HTTPS / TLS 模式">
            <n-select v-model:value="tlsMode" :options="tlsOptions" />
          </n-form-item>

          <n-alert v-if="tlsMode === 'off'" type="warning" style="margin-bottom: 16px">
            关闭 TLS 后，使用 ws:// 的集群隧道会以明文传输。网络中的第三方可能读取或篡改节点管理流量。
          </n-alert>

          <n-form-item label="面板绑定域名">
            <n-input v-model:value="domain" placeholder="选填，用于证书 SAN 与访问地址提示" />
          </n-form-item>

          <template v-if="tlsMode === 'custom'">
            <n-form-item label="自定义证书 PEM">
              <n-input v-model:value="customCertPEM" type="textarea" :rows="4" placeholder="-----BEGIN CERTIFICATE-----" />
            </n-form-item>
            <n-form-item label="自定义私钥 PEM">
              <n-input v-model:value="customKeyPEM" type="textarea" :rows="4" placeholder="-----BEGIN PRIVATE KEY-----" />
            </n-form-item>
          </template>

          <n-form-item label="IP 访问白名单">
            <n-input
              v-model:value="ipWhitelist"
              type="textarea"
              :rows="3"
              placeholder="留空不限制；支持多个 IP 或 CIDR（逗号或换行分隔，如 203.0.113.5, 10.0.0.0/8）"
            />
          </n-form-item>

          <n-form-item label="会话严格绑定 IP">
            <n-space align="center">
              <n-switch v-model:value="sessionBindIP" />
              <span style="font-size: 12px; opacity: 0.7">客户端出口 IP 变化时自动要求重新登录</span>
            </n-space>
          </n-form-item>

          <n-form-item label="软件源信任策略">
            <n-select v-model:value="repoPolicy" :options="repoPolicyOptions" />
          </n-form-item>

          <n-space justify="end">
            <n-button @click="loadPanelSettings" :loading="settingsLoading">重新加载</n-button>
            <n-button type="primary" :loading="savingSettings" attr-type="submit">应用设置</n-button>
          </n-space>
        </n-form>
      </n-tab-pane>

      <n-tab-pane name="2fa" tab="双因素认证 (2FA)">
        <div style="max-width: 620px">
          <n-space align="center" style="margin-bottom: 16px">
            <span>当前状态：</span>
            <n-tag v-if="totpEnabled" type="success">已启用 TOTP 双因素认证</n-tag>
            <n-tag v-else type="warning">未启用</n-tag>
            <span v-if="totpEnabled" style="font-size: 13px; opacity: 0.75">
              （剩余一次性恢复码：{{ recoveryRemaining }} 个）
            </span>
          </n-space>

          <template v-if="!totpEnabled">
            <p style="font-size: 13px; opacity: 0.8">
              支持 Google Authenticator、Microsoft Authenticator、1Password、Bitwarden 等标准 TOTP 验证器。密钥使用 <code>secret.key</code> 派生的 AES-256-GCM 加密存储。
            </p>
            <n-button v-if="!setupSecret" type="primary" :loading="loading2FA" @click="begin2FASetup">
              生成绑定密钥
            </n-button>

            <n-card v-else size="small" embedded style="margin-top: 12px">
              <div style="margin-bottom: 10px; font-weight: 600">步骤 1：在验证器 App 中添加以下账户密钥</div>
              <n-space align="center" style="margin-bottom: 8px">
                <n-code :code="setupSecret" />
                <n-button size="tiny" secondary @click="copyText(setupSecret)">复制密钥</n-button>
                <n-button size="tiny" quaternary @click="copyText(setupURI)">复制 otpauth 链接</n-button>
              </n-space>

              <div style="margin: 14px 0 8px; font-weight: 600">步骤 2：输入验证器显示的 6 位动态码完成激活</div>
              <n-space>
                <n-input v-model:value="setupCode" placeholder="6 位数字验证码" style="width: 200px" />
                <n-button type="primary" :loading="loading2FA" @click="confirmEnable2FA">激活 2FA</n-button>
                <n-button @click="setupSecret = ''">取消</n-button>
              </n-space>
            </n-card>
          </template>

          <template v-else>
            <n-button type="error" secondary :loading="loading2FA" @click="disable2FA">
              关闭双因素认证
            </n-button>
          </template>
        </div>
      </n-tab-pane>

      <n-tab-pane name="oidc" tab="OIDC 单点登录 (SSO)">
        <n-alert type="info" style="margin-bottom: 16px">
          原生内置标准 <strong>OpenID Connect 1.0 + PKCE (S256)</strong> 支持，兼容 Authentik、Authelia、Keycloak、Pocket ID、Casdoor、Cloudflare Access、Google Workspace、Microsoft Entra ID 等身份源。若开启仅 OIDC 登录但外部身份源故障，可随时在服务器执行 <code>sudo zp oidc off</code> 应急恢复。
        </n-alert>

        <n-card size="small" embedded style="max-width: 760px; margin-bottom: 16px">
          <div style="display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap">
            <div>
              <div style="font-size: 12.5px; font-weight: 600; margin-bottom: 4px">
                请在外部身份源 (IdP) 中配置的 Redirect / Callback URI：
              </div>
              <code style="font-size: 12.5px; word-break: break-all">{{ oidcRedirectURL.trim() || oidcDefaultCallbackURL || `${panelBaseWithEntry}/api/v1/auth/oidc/callback` }}</code>
            </div>
            <n-button
              size="tiny"
              secondary
              type="primary"
              @click="copyText(oidcRedirectURL.trim() || oidcDefaultCallbackURL || `${panelBaseWithEntry}/api/v1/auth/oidc/callback`)"
            >
              复制回调地址
            </n-button>
          </div>
        </n-card>

        <n-form label-placement="left" label-width="175" style="max-width: 760px" @submit.prevent="saveOIDCConfig">
          <n-form-item label="启用 OIDC 单点登录">
            <n-switch v-model:value="oidcEnabled" />
          </n-form-item>

          <n-form-item label="登录按钮显示名称">
            <n-input v-model:value="oidcProviderName" placeholder="如 Pocket ID / Authentik / 企业单点登录" style="width: 320px" />
          </n-form-item>

          <n-form-item label="Issuer URL (发现地址)">
            <div style="width: 100%">
              <n-space style="width: 100%">
                <n-input
                  v-model:value="oidcIssuerURL"
                  placeholder="https://auth.example.com/application/o/zeropanel/"
                  style="width: 420px; max-width: 100%"
                />
                <n-button secondary :loading="oidcTesting" @click="testOIDCDiscovery">测试连通性</n-button>
              </n-space>
              <div v-if="oidcTestResult" style="margin-top: 8px; padding: 8px 10px; border-radius: 8px; background: rgba(16,185,129,0.1); font-size: 12px; line-height: 1.6">
                <div><strong>Issuer:</strong> <code>{{ oidcTestResult.issuer }}</code>（签名公钥数：{{ oidcTestResult.signing_keys_count }}）</div>
                <div><strong>Auth Endpoint:</strong> <code>{{ oidcTestResult.authorization_endpoint }}</code></div>
                <div><strong>Token Endpoint:</strong> <code>{{ oidcTestResult.token_endpoint }}</code></div>
              </div>
            </div>
          </n-form-item>

          <n-form-item label="Client ID">
            <n-input v-model:value="oidcClientID" placeholder="在身份源创建的 OAuth2 / OIDC Client ID" />
          </n-form-item>

          <n-form-item label="Client Secret">
            <div style="width: 100%">
              <n-space align="center" style="width: 100%">
                <n-input
                  v-model:value="oidcClientSecret"
                  type="password"
                  show-password-on="click"
                  :disabled="oidcClearSecret"
                  :placeholder="oidcHasClientSecret ? '已加密存储（留空保持原密钥不变，输入新值则覆盖）' : '选填；纯 PKCE 公共客户端可留空'"
                  style="width: 420px; max-width: 100%"
                />
                <n-button
                  v-if="oidcHasClientSecret"
                  size="small"
                  :type="oidcClearSecret ? 'warning' : 'default'"
                  secondary
                  @click="oidcClearSecret = !oidcClearSecret"
                >
                  {{ oidcClearSecret ? '取消清空' : '清空已存密钥' }}
                </n-button>
              </n-space>
              <div style="margin-top: 4px; font-size: 12px; color: var(--zp-text-muted)">
                使用 <code>secret.key</code> 派生的 AES-256-GCM 加密落盘，兼容 <code>client_secret_basic</code> 与 <code>client_secret_post</code>。
              </div>
            </div>
          </n-form-item>

          <n-form-item label="请求 Scopes">
            <n-input v-model:value="oidcScopes" placeholder="openid profile email" />
          </n-form-item>

          <n-form-item label="允许登录的账号白名单">
            <div style="width: 100%">
              <n-input
                v-model:value="oidcAllowedUsers"
                type="textarea"
                :rows="2"
                placeholder="支持填写已验证邮箱 (admin@example.com)、preferred_username 或 sub ID（多个用逗号或换行分隔）"
              />
              <div style="margin-top: 4px; font-size: 12px; color: var(--zp-text-muted)">
                强烈建议配置白名单；与下方用户组白名单满足其一即可登录（两项均留空时信任私有 IdP 授权给此 Client ID 的全部账号）。
              </div>
            </div>
          </n-form-item>

          <n-form-item label="允许登录的用户组白名单">
            <n-input
              v-model:value="oidcAllowedGroups"
              placeholder="选填，匹配 groups / roles 声明（如 zeropanel-admins, infra-ops）"
            />
          </n-form-item>

          <n-form-item label="自定义回调地址覆盖">
            <n-input
              v-model:value="oidcRedirectURL"
              placeholder="默认留空自动推导；若面板部署在反向代理域名后可手动指定完整 callback URL"
            />
          </n-form-item>

          <n-form-item label="自动跳转至 OIDC">
            <n-space align="center">
              <n-switch v-model:value="oidcAutoRedirect" />
              <span style="font-size: 12px; opacity: 0.72">打开登录页直接跳转身份源（访问 <code>/login?noredirect=1</code> 可临时停留在登录页）</span>
            </n-space>
          </n-form-item>

          <n-form-item label="禁用本地密码登录">
            <n-space align="center">
              <n-switch v-model:value="oidcDisablePassword" />
              <span style="font-size: 12px; opacity: 0.72">开启后仅允许通过 OIDC 登录控制台（SSH 执行 <code>sudo zp oidc off</code> 可随时恢复）</span>
            </n-space>
          </n-form-item>

          <n-form-item label="允许内网自签 TLS 证书">
            <n-space align="center">
              <n-switch v-model:value="oidcInsecureSkipVerify" />
              <span style="font-size: 12px; opacity: 0.72">仅当自建内网 Authentik / Authelia 使用自签 HTTPS 证书时开启</span>
            </n-space>
          </n-form-item>

          <n-space justify="end">
            <n-button :loading="oidcLoading" @click="loadOIDCConfig">重新加载</n-button>
            <n-button type="primary" :loading="oidcSaving" attr-type="submit">保存 OIDC 配置</n-button>
          </n-space>
        </n-form>
      </n-tab-pane>

      <n-tab-pane name="sessions" tab="在线会话管理">
        <div class="zp-toolbar" style="margin-bottom: 12px">
          <span style="font-size: 12.5px; color: var(--zp-text-secondary)">查看当前已登录设备并可随时强制下线异常会话</span>
          <n-space>
            <n-button size="small" @click="loadSessions" :loading="loadingSessions">刷新</n-button>
            <n-button size="small" type="warning" secondary @click="revokeOtherSessions">
              踢出其他所有会话
            </n-button>
          </n-space>
        </div>
        <n-data-table :columns="sessionColumns" :data="sessions" :loading="loadingSessions" :bordered="false" size="small" />
      </n-tab-pane>

      <n-tab-pane name="apikeys" tab="AI Agent (MCP) 与 API 密钥">
        <n-alert type="info" style="margin-bottom: 14px">
          ZeroPanel 原生内置零依赖 <strong>MCP (Model Context Protocol)</strong> 服务端（端点：<code>{{ mcpEndpointURL }}</code>）及 <code>zp mcp</code> 本地桥接子命令，支持 Claude Code、Cursor、Antigravity、Cherry Studio 等 AI Agent 直接巡检或跨节点运维集群。建议为 AI 优先签发 <strong>AI 只读巡检 (mcp:read)</strong> 密钥，系统将自动拦截所有写操作及敏感凭据目录（<code>/var/lib/zeropanel</code>、<code>/etc/shadow</code>、<code>*.key</code>）。
        </n-alert>

        <div class="zp-toolbar" style="margin-bottom: 14px">
          <n-space align="center" wrap>
            <n-input v-model:value="newKeyName" size="small" placeholder="密钥名称（如 Claude Code 巡检）" style="width: 220px" />
            <n-select v-model:value="newKeyScope" size="small" :options="keyScopeOptions" style="width: 360px" />
            <n-input-number v-model:value="newKeyTTL" size="small" :min="0" :max="3650" placeholder="有效天数(0=永久)" style="width: 155px" />
            <n-button size="small" type="primary" :loading="creatingKey" @click="createAPIKey">+ 签发密钥</n-button>
          </n-space>
          <n-button size="small" @click="loadAPIKeys" :loading="loadingKeys">刷新</n-button>
        </div>

        <n-data-table :columns="apiKeyColumns" :data="apiKeys" :loading="loadingKeys" :bordered="false" size="small" />

        <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 14px; margin-top: 18px">
          <n-card size="small" embedded title="方式一：Streamable HTTP 远程直连（免装客户端二进制）">
            <div style="font-size: 12px; opacity: 0.78; margin-bottom: 8px">
              适用于支持 HTTP MCP 的客户端（若当前面板使用自签 HTTPS 证书且客户端严格校验证书，推荐使用右侧 <code>zp mcp</code> 桥接模式）：
            </div>
            <pre style="padding: 10px; border-radius: 8px; background: rgba(128,128,128,0.12); font-size: 12px; overflow-x: auto; margin: 0">{{ buildMcpHttpConfig() }}</pre>
            <n-space justify="end" style="margin-top: 8px">
              <n-button size="tiny" secondary @click="copyText(buildMcpHttpConfig())">复制 HTTP 配置模板</n-button>
            </n-space>
          </n-card>

          <n-card size="small" embedded title="方式二：zp mcp 本地 Stdio 桥接（兼容所有客户端与自签证书）">
            <div style="font-size: 12px; opacity: 0.78; margin-bottom: 8px">
              无需 Node.js / Python 运行时，本地放置 <code>zp</code> 单文件即可桥接远程面板（服务器本机也可直接运行 <code>sudo zp mcp</code> 走 Unix Socket）：
            </div>
            <pre style="padding: 10px; border-radius: 8px; background: rgba(128,128,128,0.12); font-size: 12px; overflow-x: auto; margin: 0">{{ buildMcpStdioConfig() }}</pre>
            <n-space justify="end" style="margin-top: 8px">
              <n-button size="tiny" secondary @click="copyText(buildMcpStdioConfig())">复制 Stdio 配置模板</n-button>
            </n-space>
          </n-card>
        </div>
      </n-tab-pane>

      <n-tab-pane name="lifecycle" tab="备份、更新与生命周期">
        <LifecyclePanel />
      </n-tab-pane>
    </n-tabs>

    <n-modal v-model:show="recoveryCodesModal" preset="card" title="请妥善保存一次性恢复码" style="max-width: 460px" :mask-closable="false">
      <n-alert type="warning" style="margin-bottom: 12px">
        以下 8 个恢复码<strong>仅显示这一次</strong>！当手机丢失无法获取动态验证码时，每个恢复码可替代一次验证码登录。
      </n-alert>
      <pre style="padding: 12px; border-radius: 8px; background: rgba(128,128,128,0.12); font-size: 14px; line-height: 1.7">{{ issuedRecoveryCodes.join('\n') }}</pre>
      <n-space justify="end" style="margin-top: 12px">
        <n-button secondary @click="copyText(issuedRecoveryCodes.join('\n'))">一键复制全部</n-button>
        <n-button type="primary" @click="recoveryCodesModal = false">我已安全保存</n-button>
      </n-space>
    </n-modal>

    <n-modal v-model:show="showCreatedKeyModal" preset="card" title="密钥已签发（明文仅展示这一次）" style="max-width: 680px" :mask-closable="false">
      <n-alert type="warning" style="margin-bottom: 12px">
        服务端仅存储该密钥的 SHA-256 哈希，关闭窗口后将无法再次查看完整明文。权限档位：<strong>{{ createdKeyScope }}</strong>，所有 AI 调用均独立记入面板审计日志。
      </n-alert>

      <div style="margin-bottom: 6px; font-size: 12.5px; font-weight: 600">API Key 明文：</div>
      <n-space style="margin-bottom: 14px" align="center">
        <n-input :value="createdPlainKey" readonly class="zp-mono" style="width: 480px; max-width: 100%" />
        <n-button secondary @click="copyText(createdPlainKey)">复制密钥</n-button>
      </n-space>

      <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 12px">
        <div>
          <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px">
            <span style="font-size: 12.5px; font-weight: 600">Streamable HTTP 配置 JSON</span>
            <n-button size="tiny" type="primary" secondary @click="copyText(buildMcpHttpConfig(createdPlainKey))">一键复制</n-button>
          </div>
          <pre style="padding: 10px; border-radius: 8px; background: rgba(128,128,128,0.12); font-size: 11.5px; overflow-x: auto; margin: 0">{{ buildMcpHttpConfig(createdPlainKey) }}</pre>
        </div>

        <div>
          <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px">
            <span style="font-size: 12.5px; font-weight: 600">zp mcp 本地 Stdio 配置 JSON</span>
            <n-button size="tiny" type="primary" secondary @click="copyText(buildMcpStdioConfig(createdPlainKey))">一键复制</n-button>
          </div>
          <pre style="padding: 10px; border-radius: 8px; background: rgba(128,128,128,0.12); font-size: 11.5px; overflow-x: auto; margin: 0">{{ buildMcpStdioConfig(createdPlainKey) }}</pre>
        </div>
      </div>

      <n-space justify="end" style="margin-top: 16px">
        <n-button type="primary" @click="showCreatedKeyModal = false">我已保存配置</n-button>
      </n-space>
    </n-modal>
    </n-card>
  </div>
</template>
