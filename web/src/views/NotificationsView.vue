<script setup lang="ts">
import { ref, computed, onMounted, h } from 'vue'
import {
  NCard,
  NTabs,
  NTabPane,
  NSpace,
  NButton,
  NTag,
  NSwitch,
  NDataTable,
  NModal,
  NForm,
  NFormItem,
  NInput,
  NInputNumber,
  NSelect,
  NCheckboxGroup,
  NCheckbox,
  NPopconfirm,
  NGrid,
  NGi,
  NPagination,
  NAlert,
  useMessage,
  type DataTableColumns
} from 'naive-ui'
import {
  apiRequest,
  type NotifyChannelItem,
  type AlertPolicy,
  type NodeResourceOverride,
  type ClusterNodeItem,
  type NotificationMessageItem
} from '../api'
import PageHeader from '../components/PageHeader.vue'
import ZpIcon from '../components/ZpIcon.vue'

const emit = defineEmits<{
  (e: 'unread-changed', count: number): void
}>()

const message = useMessage()
const activeSection = ref<'channels' | 'policy' | 'format' | 'messages'>('channels')

const DEFAULT_TITLE_TEMPLATE = '[ZeroPanel] {{.Title}}'
const DEFAULT_MARKDOWN_TEMPLATE =
  '### {{.Badge}} {{.Title}}\n\n- **节点**: {{.NodeDisplay}}\n- **分类**: {{.CategoryLabel}}\n- **时间**: {{.Time}}\n\n{{.Body}}'
const DEFAULT_PLAIN_TEMPLATE =
  '{{.Badge}} {{.Title}}\n节点: {{.NodeDisplay}}\n分类: {{.CategoryLabel}}\n时间: {{.Time}}\n\n{{.Body}}'

const TEMPLATE_VARS_HELP = [
  { token: '{{.Title}}', desc: '告警短标题' },
  { token: '{{.Body}}', desc: '告警详细内容' },
  { token: '{{.Badge}}', desc: '徽标 (如 ⚠️ [异常告警])' },
  { token: '{{.Emoji}}', desc: '状态图标 (🚨/⚠️/✅)' },
  { token: '{{.SeverityLabel}}', desc: '级别中文名' },
  { token: '{{.NodeDisplay}}', desc: '节点名称 + 节点 ID' },
  { token: '{{.NodeName}}', desc: '节点自定义名称' },
  { token: '{{.Hostname}}', desc: '节点名称 (兼容旧模板)' },
  { token: '{{.NodeID}}', desc: '节点 ID (如 local)' },
  { token: '{{.CategoryLabel}}', desc: '告警分类名' },
  { token: '{{.Time}}', desc: '触发时间' },
  { token: '{{.Timestamp}}', desc: 'Unix 秒级时间戳' }
]

interface ChannelMeta {
  type: NotifyChannelItem['type']
  label: string
  navLabel: string
  monogram: string
  accent: string
  shortDesc: string
  guide: string
  tagType: 'info' | 'success' | 'warning' | 'error' | 'default'
}

const CHANNEL_CATALOG: ChannelMeta[] = [
  {
    type: 'wxpusher',
    label: 'WxPusher 微信推送',
    navLabel: 'WxPusher 微信',
    monogram: 'Wx',
    accent: '#10b981',
    shortDesc: '公众号实时直达微信 (AT_xxx + UID / Topic)',
    guide: '在 WxPusher 后台创建应用获取 AT_xxx，扫码关注公众号即可获取个人 UID 或订阅主题 Topic ID。',
    tagType: 'success'
  },
  {
    type: 'telegram',
    label: 'Telegram Bot',
    navLabel: 'Telegram Bot',
    monogram: 'TG',
    accent: '#0ea5e9',
    shortDesc: 'Bot API 即时消息（支持话题与自定义反代）',
    guide: '通过 @BotFather 获取 Bot Token，支持私聊、频道群组及超级群组 Topic 话题分流。',
    tagType: 'info'
  },
  {
    type: 'feishu',
    label: '飞书群机器人',
    navLabel: '飞书机器人',
    monogram: '飞',
    accent: '#3b82f6',
    shortDesc: '群自定义机器人交互卡片（支持签名校验）',
    guide: '在飞书群设置中添加「自定义机器人」复制 Webhook 地址，支持开启签名校验密钥。',
    tagType: 'info'
  },
  {
    type: 'dingtalk',
    label: '钉钉群机器人',
    navLabel: '钉钉机器人',
    monogram: '钉',
    accent: '#2563eb',
    shortDesc: '群机器人 Markdown 推送（支持 SEC 加签）',
    guide: '在钉钉群智能群助手添加「自定义 Webhook」，推荐启用 SEC 开头的加签安全校验。',
    tagType: 'info'
  },
  {
    type: 'wecom',
    label: '企业微信机器人',
    navLabel: '企业微信机器人',
    monogram: '企',
    accent: '#14b8a6',
    shortDesc: '企微群 Webhook Markdown 告警通知',
    guide: '在企业微信内部群添加「群机器人」，填入 Webhook 地址即可实时推送 Markdown 告警。',
    tagType: 'success'
  },
  {
    type: 'bark',
    label: 'Bark (iOS 推送)',
    navLabel: 'Bark (iOS)',
    monogram: 'Bk',
    accent: '#f97316',
    shortDesc: 'Apple APNs 秒级推送（支持时效性突破静音）',
    guide: '复制 iOS Bark App 中的 Device Key，支持官方 api.day.app 或自建 Bark Server。',
    tagType: 'warning'
  },
  {
    type: 'serverchan',
    label: 'Server酱微信通知',
    navLabel: 'Server酱',
    monogram: 'SC',
    accent: '#22c55e',
    shortDesc: '自动识别 Turbo 版 SCT 与 Server酱³ sctp',
    guide: '填入 SendKey 即可使用，系统自动识别 Turbo 版 (SCT...) 与 Server酱³ (sctp...) 接口。',
    tagType: 'success'
  },
  {
    type: 'gotify',
    label: 'Gotify 自建推送',
    navLabel: 'Gotify 自建',
    monogram: 'Go',
    accent: '#8b5cf6',
    shortDesc: '自托管开源消息推送服务',
    guide: '在自建 Gotify 后台 Applications 创建应用并复制 App Token，实时推送至桌面与移动端。',
    tagType: 'default'
  },
  {
    type: 'smtp',
    label: 'SMTP 邮件告警',
    navLabel: 'SMTP 邮件',
    monogram: '✉',
    accent: '#f59e0b',
    shortDesc: '465 SSL / 587 STARTTLS 多收件人告警发信',
    guide: '支持 465 SSL/TLS 与 587 STARTTLS 协议发信，多个收件人邮箱请使用英文逗号分隔。',
    tagType: 'warning'
  },
  {
    type: 'webhook',
    label: '通用 Webhook 集成',
    navLabel: '通用 Webhook',
    monogram: '{}',
    accent: '#6366f1',
    shortDesc: '标准 JSON POST + HMAC-SHA256 签名集成',
    guide: '发送 JSON POST 请求，支持 X-ZeroPanel-Signature 签名及 PushPlus / ntfy 自定义模板。',
    tagType: 'default'
  }
]

const EVENT_CATEGORIES = [
  { value: 'website', label: '网站可用性故障 / 恢复' },
  { value: 'resource', label: '主机资源阈值 (CPU / 内存 / 磁盘 / 网络速率)' },
  { value: 'cert', label: 'SSL 证书到期与续期异常' },
  { value: 'cron', label: '系统计划任务失败 / 超时' },
  { value: 'backup', label: '面板备份生命周期' },
  { value: 'security', label: '面板登录安全与防爆破' },
  { value: 'cluster', label: '多机子节点离线 / 恢复' }
]

function channelTypeMeta(type: string): ChannelMeta {
  return (
    CHANNEL_CATALOG.find((c) => c.type === type) || {
      type: 'webhook',
      label: type,
      navLabel: type,
      monogram: '{}',
      accent: '#6366f1',
      shortDesc: '',
      guide: '',
      tagType: 'default'
    }
  )
}

// --- Channels State ---
const channels = ref<NotifyChannelItem[]>([])
const loadingChannels = ref(false)
const testingId = ref<number | null>(null)

const showChannelModal = ref(false)
const editingId = ref<number | null>(null)
const savingChannel = ref(false)
const formName = ref('')
const formType = ref<NotifyChannelItem['type']>('wxpusher')
const formEnabled = ref(true)
const formSubscribeAll = ref(true)
const formEvents = ref<string[]>(['resource', 'cert', 'cron', 'backup', 'security', 'cluster'])
const formCustomFormat = ref(false)
const formConfig = ref<Record<string, string>>({})
const formSecrets = ref<Record<string, string>>({})
const editingHints = ref<Record<string, string>>({})
const previewSeverity = ref<'warning' | 'critical' | 'recovery' | 'info'>('warning')
const clusterNodeList = ref<ClusterNodeItem[]>([])
const selectedOverrideNodeId = ref<string>('local')
const editingOverrideNodes = ref<Record<string, boolean>>({})
const savingOverrideNodeId = ref<string | null>(null)
const savedOverridesSnapshot = ref<Record<string, NodeResourceOverride>>({})
const savedGlobalPolicyJSON = ref('')

function cloneOverride(ov: NodeResourceOverride): NodeResourceOverride {
  return { ...ov }
}

function syncSelectedOverrideCandidate() {
  const nodes = clusterNodeList.value.length ? clusterNodeList.value : [{ id: 'local' } as ClusterNodeItem]
  const map = policy.value.node_overrides || {}
  const current = selectedOverrideNodeId.value
  if (current && !map[current] && nodes.some((n) => n.id === current)) {
    return
  }
  const firstUnconfigured = nodes.find((n) => !map[n.id])
  if (firstUnconfigured) {
    selectedOverrideNodeId.value = firstUnconfigured.id
  } else if (nodes.length > 0 && !nodes.some((n) => n.id === current)) {
    selectedOverrideNodeId.value = nodes[0].id
  }
}

function syncSavedPolicyBaseline() {
  const snap: Record<string, NodeResourceOverride> = {}
  for (const [nid, ov] of Object.entries(policy.value.node_overrides || {})) {
    snap[nid] = cloneOverride(ov)
  }
  savedOverridesSnapshot.value = snap
  editingOverrideNodes.value = {}
  savedGlobalPolicyJSON.value = JSON.stringify(policy.value)
  syncSelectedOverrideCandidate()
}

async function loadClusterNodesForOverrides() {
  try {
    const res = await apiRequest<{ items: ClusterNodeItem[] }>('/nodes')
    clusterNodeList.value = res.items || []
    syncSelectedOverrideCandidate()
  } catch {
    clusterNodeList.value = []
  }
}

function nodeNameById(id?: string): string {
  const nid = (id || 'local').trim() || 'local'
  const found = clusterNodeList.value.find((n) => n.id === nid)
  if (found) {
    return found.name || found.hostname || nid
  }
  return nid === 'local' ? '本机节点' : nid
}

function nodeLabelById(id: string): string {
  const found = clusterNodeList.value.find((n) => n.id === id)
  if (found) {
    return `${found.name || found.hostname || id} (${id})`
  }
  return id === 'local' ? '本机节点 (local)' : id
}

const activeChannelMeta = computed(() => channelTypeMeta(formType.value))

const overrideNodeOptions = computed(() => {
  const list = clusterNodeList.value.length
    ? clusterNodeList.value
    : ([{ id: 'local', name: '本机节点 (Local)', hostname: 'local' }] as ClusterNodeItem[])
  const map = policy.value.node_overrides || {}
  return list.map((n) => {
    const base = `${n.name || n.hostname || n.id} (${n.id})`
    return {
      label: map[n.id] ? `${base} · 已配置` : base,
      value: n.id
    }
  })
})

function isOverrideSaved(nid: string): boolean {
  return Boolean(savedOverridesSnapshot.value[nid])
}

function isOverrideDirty(nid: string): boolean {
  const cur = policy.value.node_overrides?.[nid]
  const saved = savedOverridesSnapshot.value[nid]
  if (!cur) return false
  if (!saved) return true
  return JSON.stringify(cur) !== JSON.stringify(saved)
}

function isOverrideEditing(nid: string): boolean {
  return Boolean(editingOverrideNodes.value[nid]) || !isOverrideSaved(nid)
}

function isMetricCustomized(
  kind: 'cpu' | 'mem' | 'disk' | 'tx' | 'rx',
  cfg: NodeResourceOverride
): boolean {
  const p = policy.value
  switch (kind) {
    case 'cpu':
      return (
        cfg.cpu_enabled !== p.cpu_enabled ||
        cfg.cpu_threshold !== p.cpu_threshold ||
        cfg.cpu_sustain_minutes !== p.cpu_sustain_minutes
      )
    case 'mem':
      return (
        cfg.mem_enabled !== p.mem_enabled ||
        cfg.mem_threshold !== p.mem_threshold ||
        cfg.mem_sustain_minutes !== p.mem_sustain_minutes
      )
    case 'disk':
      return cfg.disk_enabled !== p.disk_enabled || cfg.disk_threshold !== p.disk_threshold
    case 'tx':
      return (
        Boolean(cfg.net_tx_enabled) !== Boolean(p.net_tx_enabled) ||
        (Boolean(cfg.net_tx_enabled) &&
          (cfg.net_tx_threshold !== p.net_tx_threshold ||
            cfg.net_tx_sustain_minutes !== p.net_tx_sustain_minutes ||
            (cfg.net_unit || 'mbps') !== (p.net_unit || 'mbps')))
      )
    case 'rx':
      return (
        Boolean(cfg.net_rx_enabled) !== Boolean(p.net_rx_enabled) ||
        (Boolean(cfg.net_rx_enabled) &&
          (cfg.net_rx_threshold !== p.net_rx_threshold ||
            cfg.net_rx_sustain_minutes !== p.net_rx_sustain_minutes ||
            (cfg.net_unit || 'mbps') !== (p.net_unit || 'mbps')))
      )
  }
}

function addNodeOverride() {
  const nid = selectedOverrideNodeId.value.trim()
  if (!nid) return
  if (!policy.value.node_overrides) {
    policy.value.node_overrides = {}
  }
  if (policy.value.node_overrides[nid]) {
    editingOverrideNodes.value[nid] = true
    message.info(`节点「${nodeNameById(nid)}」已存在独立阈值，已展开编辑`)
    return
  }
  policy.value.node_overrides[nid] = {
    enabled: true,
    cpu_enabled: policy.value.cpu_enabled,
    cpu_threshold: policy.value.cpu_threshold,
    cpu_sustain_minutes: policy.value.cpu_sustain_minutes,
    mem_enabled: policy.value.mem_enabled,
    mem_threshold: policy.value.mem_threshold,
    mem_sustain_minutes: policy.value.mem_sustain_minutes,
    disk_enabled: policy.value.disk_enabled,
    disk_threshold: policy.value.disk_threshold,
    net_unit: policy.value.net_unit || 'mbps',
    net_tx_enabled: Boolean(policy.value.net_tx_enabled),
    net_tx_threshold: policy.value.net_tx_threshold ?? 100,
    net_tx_sustain_minutes: policy.value.net_tx_sustain_minutes ?? 3,
    net_rx_enabled: Boolean(policy.value.net_rx_enabled),
    net_rx_threshold: policy.value.net_rx_threshold ?? 100,
    net_rx_sustain_minutes: policy.value.net_rx_sustain_minutes ?? 3
  }
  editingOverrideNodes.value[nid] = true
  syncSelectedOverrideCandidate()
}

function startEditNodeOverride(nid: string) {
  editingOverrideNodes.value[nid] = true
}

function cancelEditNodeOverride(nid: string) {
  if (!policy.value.node_overrides) return
  const saved = savedOverridesSnapshot.value[nid]
  if (saved) {
    policy.value.node_overrides[nid] = cloneOverride(saved)
  } else {
    delete policy.value.node_overrides[nid]
  }
  delete editingOverrideNodes.value[nid]
  syncSelectedOverrideCandidate()
}

async function saveSingleNodeOverride(nid: string) {
  const cfg = policy.value.node_overrides?.[nid]
  if (!cfg) return
  savingOverrideNodeId.value = nid
  try {
    const res = await apiRequest<{ policy: AlertPolicy }>(
      `/notify/policy/nodes/${encodeURIComponent(nid)}`,
      {
        method: 'PUT',
        body: JSON.stringify(cfg)
      }
    )
    const normalized = normalizeLoadedPolicy(res.policy)
    const savedCfg = normalized.node_overrides?.[nid] || cloneOverride(cfg)
    if (!policy.value.node_overrides) {
      policy.value.node_overrides = {}
    }
    policy.value.node_overrides[nid] = cloneOverride(savedCfg)
    savedOverridesSnapshot.value[nid] = cloneOverride(savedCfg)
    delete editingOverrideNodes.value[nid]
    if (savedGlobalPolicyJSON.value) {
      try {
        const baseObj = JSON.parse(savedGlobalPolicyJSON.value) as AlertPolicy
        if (!baseObj.node_overrides) baseObj.node_overrides = {}
        baseObj.node_overrides[nid] = cloneOverride(savedCfg)
        savedGlobalPolicyJSON.value = JSON.stringify(baseObj)
      } catch {
        // ignore snapshot sync error
      }
    }
    syncSelectedOverrideCandidate()
    message.success(`节点「${nodeNameById(nid)}」独立告警阈值已保存生效`)
  } catch (err: any) {
    message.error(err?.message || '保存节点独立阈值失败')
  } finally {
    savingOverrideNodeId.value = null
  }
}

async function removeNodeOverride(nid: string) {
  if (!policy.value.node_overrides) return
  if (!isOverrideSaved(nid)) {
    delete policy.value.node_overrides[nid]
    delete editingOverrideNodes.value[nid]
    syncSelectedOverrideCandidate()
    return
  }
  savingOverrideNodeId.value = nid
  try {
    await apiRequest(`/notify/policy/nodes/${encodeURIComponent(nid)}`, { method: 'DELETE' })
    delete policy.value.node_overrides[nid]
    delete savedOverridesSnapshot.value[nid]
    delete editingOverrideNodes.value[nid]
    if (savedGlobalPolicyJSON.value) {
      try {
        const baseObj = JSON.parse(savedGlobalPolicyJSON.value) as AlertPolicy
        if (baseObj.node_overrides) delete baseObj.node_overrides[nid]
        savedGlobalPolicyJSON.value = JSON.stringify(baseObj)
      } catch {
        // ignore
      }
    }
    syncSelectedOverrideCandidate()
    message.success(`已移除「${nodeNameById(nid)}」独立阈值，恢复继承全局默认规则`)
  } catch (err: any) {
    message.error(err?.message || '移除节点独立阈值失败')
  } finally {
    savingOverrideNodeId.value = null
  }
}

const isGlobalPolicyDirty = computed(() => {
  return savedGlobalPolicyJSON.value !== '' && JSON.stringify(policy.value) !== savedGlobalPolicyJSON.value
})

const overrideEntries = computed(() => {
  const map = policy.value.node_overrides || {}
  return Object.keys(map).map((nid) => ({ nodeId: nid, cfg: map[nid] }))
})

const enabledChannelCount = computed(() => channels.value.filter((c) => c.enabled).length)

// --- Policy State ---
const loadingPolicy = ref(false)
const savingPolicy = ref(false)
const policy = ref<AlertPolicy>({
  enabled: true,
  cooldown_minutes: 30,
  notify_recovery: true,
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
  net_rx_sustain_minutes: 3,
  node_overrides: {},
  cert_expiry_enabled: true,
  cert_expiry_days: 14,
  cert_renew_fail_enabled: true,
  cron_fail_enabled: true,
  backup_fail_enabled: true,
  backup_success_enabled: false,
  login_lock_enabled: true,
  login_success_enabled: false,
  node_offline_enabled: true,
  title_template: DEFAULT_TITLE_TEMPLATE,
  markdown_template: DEFAULT_MARKDOWN_TEMPLATE,
  plain_template: DEFAULT_PLAIN_TEMPLATE
})

function normalizeLoadedPolicy(raw: AlertPolicy): AlertPolicy {
  const next: AlertPolicy = {
    ...raw,
    net_unit: raw.net_unit === 'mbs' ? 'mbs' : 'mbps',
    net_tx_enabled: Boolean(raw.net_tx_enabled),
    net_tx_threshold: raw.net_tx_threshold && raw.net_tx_threshold > 0 ? raw.net_tx_threshold : 100,
    net_tx_sustain_minutes: raw.net_tx_sustain_minutes && raw.net_tx_sustain_minutes >= 1 ? raw.net_tx_sustain_minutes : 3,
    net_rx_enabled: Boolean(raw.net_rx_enabled),
    net_rx_threshold: raw.net_rx_threshold && raw.net_rx_threshold > 0 ? raw.net_rx_threshold : 100,
    net_rx_sustain_minutes: raw.net_rx_sustain_minutes && raw.net_rx_sustain_minutes >= 1 ? raw.net_rx_sustain_minutes : 3
  }
  if (next.node_overrides) {
    const normalizedMap: NonNullable<AlertPolicy['node_overrides']> = {}
    for (const [nid, ov] of Object.entries(next.node_overrides)) {
      const unit = ov.net_unit === 'mbs' ? 'mbs' : 'mbps'
      const defThr = unit === 'mbs' ? 10 : 100
      normalizedMap[nid] = {
        ...ov,
        net_unit: unit,
        net_tx_enabled: Boolean(ov.net_tx_enabled),
        net_tx_threshold: ov.net_tx_threshold && ov.net_tx_threshold > 0 ? ov.net_tx_threshold : defThr,
        net_tx_sustain_minutes: ov.net_tx_sustain_minutes && ov.net_tx_sustain_minutes >= 1 ? ov.net_tx_sustain_minutes : 3,
        net_rx_enabled: Boolean(ov.net_rx_enabled),
        net_rx_threshold: ov.net_rx_threshold && ov.net_rx_threshold > 0 ? ov.net_rx_threshold : defThr,
        net_rx_sustain_minutes: ov.net_rx_sustain_minutes && ov.net_rx_sustain_minutes >= 1 ? ov.net_rx_sustain_minutes : 3
      }
    }
    next.node_overrides = normalizedMap
  }
  return next
}

function renderClientPreview(tmpl: string, fallback: string): string {
  const src = (tmpl || '').trim() || fallback
  const sevMap = {
    critical: { badge: '🚨 [严重告警]', emoji: '🚨', label: '严重告警' },
    warning: { badge: '⚠️ [异常告警]', emoji: '⚠️', label: '异常告警' },
    recovery: { badge: '✅ [故障恢复]', emoji: '✅', label: '故障恢复' },
    info: { badge: 'ℹ️ [系统通知]', emoji: 'ℹ️', label: '系统通知' }
  }[previewSeverity.value]

  const sample: Record<string, string> = {
    Badge: sevMap.badge,
    Emoji: sevMap.emoji,
    Severity: previewSeverity.value,
    SeverityLabel: sevMap.label,
    Category: 'resource',
    CategoryLabel: '资源阈值监控',
    NodeID: 'node-hk01',
    NodeName: '香港边缘节点',
    Hostname: '香港边缘节点',
    NodeDisplay: '香港边缘节点 (node-hk01)',
    Title:
      previewSeverity.value === 'recovery'
        ? 'CPU 使用率已恢复正常 (28.5%)'
        : 'CPU 使用率持续过高 (92.4%)',
    Body:
      previewSeverity.value === 'recovery'
        ? '节点 CPU 使用率已回落至 28.5%（低于告警阈值 85%）。'
        : '节点 CPU 使用率已连续 3 分钟达到 92.4%（告警阈值 85%），请检查异常高负载进程。',
    EventKey: 'resource.cpu.node-hk01',
    Time: new Date().toLocaleString('sv-SE').replace('T', ' '),
    Timestamp: String(Math.floor(Date.now() / 1000))
  }
  return src.replace(/\{\{\s*\.?([A-Za-z0-9_]+)\s*\}\}/g, (full, key) =>
    key in sample ? sample[key] : full
  )
}

const previewTitleOut = computed(() =>
  renderClientPreview(policy.value.title_template || '', DEFAULT_TITLE_TEMPLATE)
)
const previewMarkdownOut = computed(() =>
  renderClientPreview(policy.value.markdown_template || '', DEFAULT_MARKDOWN_TEMPLATE)
)
const previewPlainOut = computed(() =>
  renderClientPreview(policy.value.plain_template || '', DEFAULT_PLAIN_TEMPLATE)
)

function resetGlobalFormatDefaults() {
  policy.value.title_template = DEFAULT_TITLE_TEMPLATE
  policy.value.markdown_template = DEFAULT_MARKDOWN_TEMPLATE
  policy.value.plain_template = DEFAULT_PLAIN_TEMPLATE
}

function copyVarToken(tok: string) {
  navigator.clipboard?.writeText(tok)
  message.info(`已复制变量 ${tok}`)
}

function fillWebhookPreset(kind: 'default' | 'pushplus' | 'ntfy') {
  if (kind === 'default') {
    formConfig.value.webhook_body_template = ''
  } else if (kind === 'pushplus') {
    formConfig.value.webhook_body_template = JSON.stringify(
      {
        token: '在此填写PushPlus_Token',
        title: '{{.RenderedTitle}}',
        content: '{{.Markdown}}',
        template: 'markdown'
      },
      null,
      2
    )
  } else {
    formConfig.value.webhook_body_template = JSON.stringify(
      {
        topic: 'zeropanel-alerts',
        title: '{{.RenderedTitle}}',
        message: '{{.Plain}}',
        priority: 4
      },
      null,
      2
    )
  }
}

// --- Messages State ---
const messagesList = ref<NotificationMessageItem[]>([])
const messagesTotal = ref(0)
const unreadCount = ref(0)
const msgPage = ref(1)
const msgSize = ref(15)
const msgCategory = ref('')
const msgUnreadOnly = ref(false)
const loadingMessages = ref(false)

async function loadChannels() {
  loadingChannels.value = true
  try {
    const res = await apiRequest<{ items: NotifyChannelItem[] }>('/notify/channels')
    channels.value = res.items || []
  } catch (err: any) {
    message.error(err?.message || '加载通知渠道失败')
  } finally {
    loadingChannels.value = false
  }
}

async function loadPolicy() {
  loadingPolicy.value = true
  try {
    const res = await apiRequest<{ policy: AlertPolicy }>('/notify/policy')
    if (res.policy) {
      policy.value = normalizeLoadedPolicy(res.policy)
      syncSavedPolicyBaseline()
    }
  } catch (err: any) {
    message.error(err?.message || '加载告警策略失败')
  } finally {
    loadingPolicy.value = false
  }
}

async function savePolicy() {
  savingPolicy.value = true
  try {
    const res = await apiRequest<{ policy: AlertPolicy }>('/notify/policy', {
      method: 'PUT',
      body: JSON.stringify(policy.value)
    })
    policy.value = normalizeLoadedPolicy(res.policy)
    syncSavedPolicyBaseline()
    message.success('告警触发规则已保存生效')
  } catch (err: any) {
    message.error(err?.message || '保存告警策略失败')
  } finally {
    savingPolicy.value = false
  }
}

async function loadMessages() {
  loadingMessages.value = true
  try {
    const q = new URLSearchParams({
      page: String(msgPage.value),
      size: String(msgSize.value)
    })
    if (msgCategory.value) q.set('category', msgCategory.value)
    if (msgUnreadOnly.value) q.set('unread_only', 'true')
    const res = await apiRequest<{
      items: NotificationMessageItem[]
      total: number
      unread_count: number
    }>(`/notify/messages?${q.toString()}`)
    messagesList.value = res.items || []
    messagesTotal.value = res.total || 0
    unreadCount.value = res.unread_count || 0
    emit('unread-changed', unreadCount.value)
  } catch (err: any) {
    message.error(err?.message || '加载通知记录失败')
  } finally {
    loadingMessages.value = false
  }
}

function openCreateChannel(presetType: NotifyChannelItem['type'] = 'wxpusher') {
  editingId.value = null
  formType.value = presetType
  formName.value = channelTypeMeta(presetType).label
  formEnabled.value = true
  formSubscribeAll.value = true
  formEvents.value = EVENT_CATEGORIES.map((e) => e.value)
  formCustomFormat.value = false
  formConfig.value =
    presetType === 'smtp'
      ? { port: '465', tls_mode: 'ssl' }
      : presetType === 'bark'
        ? { server_url: 'https://api.day.app', group: 'ZeroPanel' }
        : {}
  formSecrets.value = {}
  editingHints.value = {}
  showChannelModal.value = true
}

function selectChannelTypeInModal(nextType: NotifyChannelItem['type']) {
  const prevMeta = channelTypeMeta(formType.value)
  formType.value = nextType
  if (!editingId.value && (!formName.value.trim() || formName.value === prevMeta.label)) {
    formName.value = channelTypeMeta(nextType).label
  }
  if (nextType === 'smtp' && !formConfig.value.port) {
    formConfig.value.port = '465'
    formConfig.value.tls_mode = 'ssl'
  }
  if (nextType === 'bark' && !formConfig.value.group) {
    formConfig.value.group = 'ZeroPanel'
  }
}

function openEditChannel(row: NotifyChannelItem) {
  editingId.value = row.id
  formName.value = row.name
  formType.value = row.type
  formEnabled.value = row.enabled
  const isAll = !row.events?.length || row.events.includes('*')
  formSubscribeAll.value = isAll
  formEvents.value = isAll ? EVENT_CATEGORIES.map((e) => e.value) : [...row.events]
  formConfig.value = { ...(row.config || {}) }
  formCustomFormat.value = Boolean(
    row.config?.title_template?.trim() || row.config?.body_template?.trim()
  )
  formSecrets.value = {}
  editingHints.value = { ...(row.secret_hints || {}) }
  showChannelModal.value = true
}

function secretPlaceholder(key: string, defaultText: string): string {
  if (editingId.value && editingHints.value[key]) {
    return `已加密保存 (${editingHints.value[key]})，留空则保持不变`
  }
  return defaultText
}

async function submitChannel() {
  if (!formName.value.trim()) {
    message.warning('请填写渠道名称')
    return
  }
  const eventsPayload = formSubscribeAll.value ? ['*'] : formEvents.value
  if (!formSubscribeAll.value && eventsPayload.length === 0) {
    message.warning('请至少勾选一类订阅告警事件')
    return
  }

  savingChannel.value = true
  try {
    const cfgPayload = { ...formConfig.value }
    if (!formCustomFormat.value) {
      delete cfgPayload.title_template
      delete cfgPayload.body_template
    }
    const body = JSON.stringify({
      name: formName.value.trim(),
      type: formType.value,
      enabled: formEnabled.value,
      config: cfgPayload,
      secrets: formSecrets.value,
      events: eventsPayload
    })
    if (editingId.value) {
      await apiRequest(`/notify/channels/${editingId.value}`, { method: 'PUT', body })
      message.success('通知渠道已更新')
    } else {
      await apiRequest('/notify/channels', { method: 'POST', body })
      message.success('通知渠道已添加')
    }
    showChannelModal.value = false
    await loadChannels()
  } catch (err: any) {
    message.error(err?.message || '保存通知渠道失败')
  } finally {
    savingChannel.value = false
  }
}

async function toggleChannelEnabled(row: NotifyChannelItem, val: boolean) {
  try {
    await apiRequest(`/notify/channels/${row.id}`, {
      method: 'PUT',
      body: JSON.stringify({ enabled: val })
    })
    row.enabled = val
  } catch (err: any) {
    message.error(err?.message || '切换状态失败')
  }
}

async function testChannel(row: NotifyChannelItem) {
  testingId.value = row.id
  try {
    await apiRequest(`/notify/channels/${row.id}/test`, { method: 'POST' })
    message.success(`测试通知已成功送达「${row.name}」`)
    await Promise.all([loadChannels(), loadMessages()])
  } catch (err: any) {
    message.error(err?.message || '测试发送失败')
    await Promise.all([loadChannels(), loadMessages()])
  } finally {
    testingId.value = null
  }
}

async function deleteChannel(row: NotifyChannelItem) {
  try {
    await apiRequest(`/notify/channels/${row.id}`, { method: 'DELETE' })
    message.success('通知渠道已删除')
    await loadChannels()
  } catch (err: any) {
    message.error(err?.message || '删除失败')
  }
}

async function markAllRead() {
  try {
    const res = await apiRequest<{ unread_count: number }>('/notify/messages/read', {
      method: 'POST',
      body: JSON.stringify({ all: true })
    })
    unreadCount.value = res.unread_count || 0
    emit('unread-changed', unreadCount.value)
    await loadMessages()
  } catch (err: any) {
    message.error(err?.message || '操作失败')
  }
}

async function clearAllMessages() {
  try {
    await apiRequest('/notify/messages', { method: 'DELETE' })
    message.success('通知记录已清空')
    msgPage.value = 1
    await loadMessages()
  } catch (err: any) {
    message.error(err?.message || '清空记录失败')
  }
}

function summarizeTarget(row: NotifyChannelItem): string {
  const c = row.config || {}
  const hMap = row.secret_hints || {}
  switch (row.type) {
    case 'wxpusher': {
      const parts: string[] = []
      if (c.uids) parts.push(`UID: ${c.uids}`)
      if (c.topic_ids) parts.push(`Topic: ${c.topic_ids}`)
      return parts.join(' · ') || hMap.app_token || '-'
    }
    case 'telegram':
      return `Chat: ${c.chat_id || '-'}`
    case 'smtp':
      return `${c.host || '-'}:${c.port || '465'} → ${c.to || '-'}`
    case 'bark':
      return `${c.server_url || 'https://api.day.app'} (${hMap.device_key || 'Key'})`
    case 'gotify':
      return c.server_url || '-'
    case 'serverchan':
      return hMap.sendkey || 'SendKey 已加密'
    default:
      return hMap.webhook_url || 'Webhook 已加密'
  }
}

function severityTag(sev: string) {
  switch (sev) {
    case 'critical':
      return { type: 'error' as const, text: '严重告警' }
    case 'warning':
      return { type: 'warning' as const, text: '异常警告' }
    case 'recovery':
      return { type: 'success' as const, text: '故障恢复' }
    default:
      return { type: 'info' as const, text: '系统通知' }
  }
}

function categoryText(cat: string): string {
  const map: Record<string, string> = {
    resource: '资源监控',
    website: '网站可用性',
    cert: 'SSL 证书',
    cron: '计划任务',
    backup: '面板备份',
    security: '安全审计',
    cluster: '多机集群',
    test: '连通测试'
  }
  return map[cat] || cat
}

const channelColumns: DataTableColumns<NotifyChannelItem> = [
  {
    title: '渠道名称',
    key: 'name',
    minWidth: 160,
    render: (row) => h('strong', row.name)
  },
  {
    title: '类型',
    key: 'type',
    width: 155,
    render: (row) => {
      const meta = channelTypeMeta(row.type)
      return h(NTag, { size: 'small', type: meta.tagType, bordered: false }, { default: () => meta.label })
    }
  },
  {
    title: '接收目标 / 脱敏凭据',
    key: 'target',
    minWidth: 210,
    ellipsis: { tooltip: true },
    render: (row) => h('code', { style: 'font-size: 12px' }, summarizeTarget(row))
  },
  {
    title: '订阅范围',
    key: 'events',
    width: 150,
    render: (row) => {
      if (!row.events?.length || row.events.includes('*')) {
        return h(NTag, { size: 'tiny', bordered: false, type: 'info' }, { default: () => '全部告警事件' })
      }
      return h('span', { style: 'font-size: 12px; color: var(--zp-text-secondary)' }, `${row.events.length} 类事件`)
    }
  },
  {
    title: '最近投递状态',
    key: 'last_status',
    minWidth: 175,
    ellipsis: { tooltip: true },
    render: (row) => {
      if (!row.last_status) {
        return h('span', { style: 'font-size: 12px; color: var(--zp-text-muted)' }, '尚未发送')
      }
      if (row.last_status === 'success') {
        const ts = row.last_sent_at ? new Date(row.last_sent_at).toLocaleString() : ''
        return h('span', { style: 'font-size: 12px; color: #10b981' }, `✓ 成功 (${ts})`)
      }
      return h('span', { style: 'font-size: 12px; color: #ef4444' }, `✕ 失败: ${row.last_error || '未知错误'}`)
    }
  },
  {
    title: '启用',
    key: 'enabled',
    width: 75,
    render: (row) =>
      h(NSwitch, {
        size: 'small',
        value: row.enabled,
        'onUpdate:value': (v: boolean) => toggleChannelEnabled(row, v)
      })
  },
  {
    title: '操作',
    key: 'actions',
    width: 210,
    render: (row) =>
      h(NSpace, { size: 6 }, () => [
        h(
          NButton,
          {
            size: 'tiny',
            type: 'primary',
            secondary: true,
            loading: testingId.value === row.id,
            onClick: () => testChannel(row)
          },
          { default: () => '发送测试' }
        ),
        h(
          NButton,
          { size: 'tiny', secondary: true, onClick: () => openEditChannel(row) },
          { default: () => '编辑' }
        ),
        h(
          NPopconfirm,
          { onPositiveClick: () => deleteChannel(row) },
          {
            trigger: () => h(NButton, { size: 'tiny', type: 'error', quaternary: true }, { default: () => '删除' }),
            default: () => `确认删除通知渠道「${row.name}」？`
          }
        )
      ])
  }
]

const messageColumns: DataTableColumns<NotificationMessageItem> = [
  {
    title: '级别',
    key: 'severity',
    width: 95,
    render: (row) => {
      const st = severityTag(row.severity)
      return h(NTag, { size: 'small', type: st.type, bordered: false }, { default: () => st.text })
    }
  },
  {
    title: '节点',
    key: 'node_id',
    width: 140,
    ellipsis: { tooltip: true },
    render: (row) => {
      const nid = row.node_id || 'local'
      return h(
        NTag,
        {
          size: 'tiny',
          bordered: false,
          type: nid === 'local' ? 'info' : 'warning',
          title: nodeLabelById(nid)
        },
        { default: () => nodeNameById(nid) }
      )
    }
  },
  {
    title: '分类',
    key: 'category',
    width: 95,
    render: (row) => h(NTag, { size: 'tiny', bordered: true }, { default: () => categoryText(row.category) })
  },
  {
    title: '标题与详情',
    key: 'title',
    minWidth: 280,
    render: (row) =>
      h('div', { style: 'padding: 2px 0' }, [
        h('div', { style: `font-weight: ${row.is_read ? '500' : '700'}; font-size: 13px` }, row.title),
        h(
          'div',
          { style: 'font-size: 12px; color: var(--zp-text-secondary); white-space: pre-wrap; margin-top: 2px' },
          row.body
        )
      ])
  },
  {
    title: '渠道投递回执',
    key: 'deliveries',
    minWidth: 190,
    render: (row) => {
      if (!row.deliveries?.length) {
        return h('span', { style: 'font-size: 12px; color: var(--zp-text-muted)' }, '仅站内记录')
      }
      return h(
        NSpace,
        { size: 4 },
        () =>
          row.deliveries.map((d) =>
            h(
              NTag,
              {
                size: 'tiny',
                bordered: false,
                type: d.status === 'success' ? 'success' : 'error',
                title: d.error || ''
              },
              { default: () => `${d.status === 'success' ? '✓' : '✕'} ${d.channel_name}` }
            )
          )
      )
    }
  },
  {
    title: '时间',
    key: 'created_at',
    width: 175,
    render: (row) => h('span', { class: 'zp-tabular', style: 'font-size: 12px' }, new Date(row.created_at).toLocaleString())
  }
]

onMounted(() => {
  loadChannels()
  loadPolicy()
  loadMessages()
  loadClusterNodesForOverrides()
})
</script>

<template>
  <div class="zp-page">
    <PageHeader
      icon="bell"
      tone="amber"
      title="通知与告警中心"
      subtitle="零外部依赖多渠道主动推送（WxPusher、Telegram、飞书、钉钉、企微、Bark、Server酱、Gotify、SMTP、Webhook），所有凭据均由 secret.key 加密落库"
    >
      <template #actions>
        <n-button type="primary" size="small" @click="openCreateChannel('wxpusher')">
          <template #icon><ZpIcon name="plus" :size="15" /></template>
          新增通知渠道
        </n-button>
      </template>
    </PageHeader>

    <div class="zp-stat-strip">
      <div class="zp-stat-pill">
        <div class="zp-stat-icon is-emerald"><ZpIcon name="bell" :size="18" /></div>
        <div>
          <div class="zp-stat-label">已启用推送渠道</div>
          <div class="zp-stat-value zp-tabular">{{ enabledChannelCount }} / {{ channels.length }}</div>
        </div>
      </div>

      <div class="zp-stat-pill">
        <div class="zp-stat-icon is-sky"><ZpIcon name="shield" :size="18" /></div>
        <div>
          <div class="zp-stat-label">主动告警引擎</div>
          <div class="zp-stat-value">
            {{ policy.enabled ? `运行中 · 冷却 ${policy.cooldown_minutes}m` : '已暂停' }}
          </div>
        </div>
      </div>

      <div class="zp-stat-pill">
        <div class="zp-stat-icon is-amber"><ZpIcon name="activity" :size="18" /></div>
        <div>
          <div class="zp-stat-label">未读告警消息</div>
          <div class="zp-stat-value zp-tabular">{{ unreadCount }}</div>
        </div>
      </div>
    </div>

    <n-card size="small">
      <n-tabs v-model:value="activeSection" type="line" animated>
        <!-- TAB 1: CHANNELS -->
        <n-tab-pane name="channels" tab="通知推送渠道">
          <div class="quick-add-bar">
            <span class="quick-add-label">快捷新建：</span>
            <div class="quick-add-pills">
              <button
                v-for="item in CHANNEL_CATALOG"
                :key="item.type"
                type="button"
                class="quick-add-pill"
                @click="openCreateChannel(item.type)"
              >
                <span class="ch-badge is-xs" :style="{ '--ch-color': item.accent }">{{ item.monogram }}</span>
                <span>{{ item.navLabel }}</span>
              </button>
            </div>
          </div>

          <n-data-table
            :columns="channelColumns"
            :data="channels"
            :loading="loadingChannels"
            :bordered="false"
            size="small"
          />
        </n-tab-pane>

        <!-- TAB 2: ALERT POLICY -->
        <n-tab-pane name="policy" tab="告警触发规则">
          <n-space vertical :size="14">
            <n-card size="small" embedded>
              <n-space justify="space-between" align="center" wrap>
                <n-space align="center" :size="16" wrap>
                  <n-space align="center">
                    <n-switch v-model:value="policy.enabled" />
                    <strong>启用全局主动告警推送</strong>
                  </n-space>
                  <n-space align="center">
                    <n-switch v-model:value="policy.notify_recovery" size="small" />
                    <span style="font-size: 13px">故障消除时发送恢复通知</span>
                  </n-space>
                </n-space>

                <n-space align="center">
                  <span style="font-size: 13px; color: var(--zp-text-secondary)">同事件静默冷却期：</span>
                  <n-input-number
                    v-model:value="policy.cooldown_minutes"
                    size="small"
                    :min="1"
                    :max="1440"
                    style="width: 120px"
                  >
                    <template #suffix>分钟</template>
                  </n-input-number>
                </n-space>
              </n-space>
            </n-card>

            <n-grid cols="1 m:2" responsive="screen" :x-gap="14" :y-gap="14">
              <n-gi>
                <n-card title="全局默认资源阈值基线（未单独覆盖的节点默认继承）" size="small">
                  <template #header-extra>
                    <n-select
                      v-model:value="policy.net_unit"
                      size="tiny"
                      style="width: 148px"
                      :options="[
                        { label: '速率单位: Mbps', value: 'mbps' },
                        { label: '速率单位: MB/s', value: 'mbs' }
                      ]"
                    />
                  </template>
                  <n-space vertical :size="11">
                    <div class="rule-row">
                      <n-space align="center">
                        <n-switch v-model:value="policy.cpu_enabled" size="small" />
                        <span>CPU 使用率超标</span>
                      </n-space>
                      <n-space align="center" :size="6">
                        <span class="rule-sub">≥</span>
                        <n-input-number v-model:value="policy.cpu_threshold" size="tiny" :min="10" :max="100" style="width: 82px" />
                        <span class="rule-sub">% 持续</span>
                        <n-input-number v-model:value="policy.cpu_sustain_minutes" size="tiny" :min="1" :max="60" style="width: 72px" />
                        <span class="rule-sub">分钟</span>
                      </n-space>
                    </div>

                    <div class="rule-row">
                      <n-space align="center">
                        <n-switch v-model:value="policy.mem_enabled" size="small" />
                        <span>物理内存使用率超标</span>
                      </n-space>
                      <n-space align="center" :size="6">
                        <span class="rule-sub">≥</span>
                        <n-input-number v-model:value="policy.mem_threshold" size="tiny" :min="10" :max="100" style="width: 82px" />
                        <span class="rule-sub">% 持续</span>
                        <n-input-number v-model:value="policy.mem_sustain_minutes" size="tiny" :min="1" :max="60" style="width: 72px" />
                        <span class="rule-sub">分钟</span>
                      </n-space>
                    </div>

                    <div class="rule-row">
                      <n-space align="center">
                        <n-switch v-model:value="policy.disk_enabled" size="small" />
                        <span>根分区磁盘空间告警</span>
                      </n-space>
                      <n-space align="center" :size="6">
                        <span class="rule-sub">≥</span>
                        <n-input-number v-model:value="policy.disk_threshold" size="tiny" :min="10" :max="100" style="width: 88px" />
                        <span class="rule-sub">%</span>
                      </n-space>
                    </div>

                    <div class="rule-row">
                      <n-space align="center">
                        <n-switch v-model:value="policy.net_tx_enabled" size="small" />
                        <span>出站上行速率超标 (Tx)</span>
                      </n-space>
                      <n-space align="center" :size="6">
                        <span class="rule-sub">≥</span>
                        <n-input-number
                          v-model:value="policy.net_tx_threshold"
                          size="tiny"
                          :min="0.1"
                          :max="100000"
                          :step="policy.net_unit === 'mbs' ? 1 : 10"
                          style="width: 86px"
                        />
                        <span class="rule-sub">{{ policy.net_unit === 'mbs' ? 'MB/s' : 'Mbps' }} 持续</span>
                        <n-input-number v-model:value="policy.net_tx_sustain_minutes" size="tiny" :min="1" :max="60" style="width: 70px" />
                        <span class="rule-sub">分钟</span>
                      </n-space>
                    </div>

                    <div class="rule-row">
                      <n-space align="center">
                        <n-switch v-model:value="policy.net_rx_enabled" size="small" />
                        <span>入站下行速率超标 (Rx)</span>
                      </n-space>
                      <n-space align="center" :size="6">
                        <span class="rule-sub">≥</span>
                        <n-input-number
                          v-model:value="policy.net_rx_threshold"
                          size="tiny"
                          :min="0.1"
                          :max="100000"
                          :step="policy.net_unit === 'mbs' ? 1 : 10"
                          style="width: 86px"
                        />
                        <span class="rule-sub">{{ policy.net_unit === 'mbs' ? 'MB/s' : 'Mbps' }} 持续</span>
                        <n-input-number v-model:value="policy.net_rx_sustain_minutes" size="tiny" :min="1" :max="60" style="width: 70px" />
                        <span class="rule-sub">分钟</span>
                      </n-space>
                    </div>
                  </n-space>
                </n-card>
              </n-gi>

              <n-gi>
                <n-card title="证书、任务、备份与安全事件" size="small">
                  <n-space vertical :size="11">
                    <div class="rule-row">
                      <n-space align="center">
                        <n-switch v-model:value="policy.cert_expiry_enabled" size="small" />
                        <span>SSL 证书临近过期提醒</span>
                      </n-space>
                      <n-space align="center" :size="6">
                        <span class="rule-sub">剩余 ≤</span>
                        <n-input-number v-model:value="policy.cert_expiry_days" size="tiny" :min="1" :max="90" style="width: 82px" />
                        <span class="rule-sub">天</span>
                      </n-space>
                    </div>

                    <div class="rule-row">
                      <n-space align="center">
                        <n-switch v-model:value="policy.cert_renew_fail_enabled" size="small" />
                        <span>ACME 证书自动续期失败告警</span>
                      </n-space>
                    </div>

                    <div class="rule-row">
                      <n-space align="center">
                        <n-switch v-model:value="policy.cron_fail_enabled" size="small" />
                        <span>计划任务非零退出码或超时告警</span>
                      </n-space>
                    </div>

                    <div class="rule-row">
                      <n-space align="center">
                        <n-switch v-model:value="policy.backup_fail_enabled" size="small" />
                        <span>面板备份失败告警</span>
                      </n-space>
                      <n-space align="center">
                        <n-switch v-model:value="policy.backup_success_enabled" size="small" />
                        <span class="rule-sub">备份成功也通知</span>
                      </n-space>
                    </div>

                    <div class="rule-row">
                      <n-space align="center">
                        <n-switch v-model:value="policy.login_lock_enabled" size="small" />
                        <span>连续密码错误触发防爆破锁定告警</span>
                      </n-space>
                      <n-space align="center">
                        <n-switch v-model:value="policy.login_success_enabled" size="small" />
                        <span class="rule-sub">登录成功通知</span>
                      </n-space>
                    </div>

                    <div class="rule-row">
                      <n-space align="center">
                        <n-switch v-model:value="policy.node_offline_enabled" size="small" />
                        <span>多机集群 Agent 子节点断线/重连告警</span>
                      </n-space>
                    </div>
                  </n-space>
                </n-card>
              </n-gi>
            </n-grid>

            <n-card title="单节点差异化资源阈值覆盖（主机 local / 各 Agent 子节点独立配置）" size="small">
              <template #header-extra>
                <n-space align="center" :size="8">
                  <n-select
                    v-model:value="selectedOverrideNodeId"
                    size="tiny"
                    style="width: 235px"
                    :options="overrideNodeOptions"
                  />
                  <n-button size="tiny" type="primary" secondary @click="addNodeOverride">
                    {{ policy.node_overrides?.[selectedOverrideNodeId] ? '编辑该节点阈值' : '+ 添加节点独立阈值' }}
                  </n-button>
                </n-space>
              </template>

              <div
                v-if="overrideEntries.length === 0"
                style="font-size: 12.5px; color: var(--zp-text-muted); padding: 6px 0"
              >
                当前所有节点均继承上方「全局默认资源阈值基线」。如需针对小内存 VPS、编译节点或数据库主节点设置不同阈值（或单独静默某台测试机的资源告警），可在右上角选择节点后添加。
              </div>

              <n-space v-else vertical :size="10">
                <div
                  v-for="entry in overrideEntries"
                  :key="entry.nodeId"
                  class="zp-override-card"
                  :class="{
                    'is-editing': isOverrideEditing(entry.nodeId),
                    'is-muted': !isOverrideEditing(entry.nodeId) && !entry.cfg.enabled
                  }"
                >
                  <!-- SAVED COMPACT SUMMARY VIEW -->
                  <template v-if="!isOverrideEditing(entry.nodeId)">
                    <div class="zp-override-head">
                      <n-space align="center" :size="8" wrap>
                        <strong>{{ nodeLabelById(entry.nodeId) }}</strong>
                        <n-tag
                          v-if="entry.cfg.enabled"
                          size="tiny"
                          type="success"
                          :bordered="false"
                        >
                          ✓ 已保存生效
                        </n-tag>
                        <n-tag
                          v-else
                          size="tiny"
                          type="warning"
                          :bordered="false"
                        >
                          ○ 已静默资源告警（已保存）
                        </n-tag>
                      </n-space>

                      <n-space align="center" :size="6">
                        <n-button
                          size="tiny"
                          secondary
                          :disabled="savingOverrideNodeId === entry.nodeId"
                          @click="startEditNodeOverride(entry.nodeId)"
                        >
                          修改阈值
                        </n-button>
                        <n-popconfirm @positive-click="removeNodeOverride(entry.nodeId)">
                          <template #trigger>
                            <n-button
                              size="tiny"
                              type="error"
                              quaternary
                              :loading="savingOverrideNodeId === entry.nodeId"
                            >
                              移除并恢复继承全局
                            </n-button>
                          </template>
                          确认移除「{{ nodeNameById(entry.nodeId) }}」的独立阈值并恢复继承全局默认规则？
                        </n-popconfirm>
                      </n-space>
                    </div>

                    <div v-if="entry.cfg.enabled" class="zp-override-pills">
                      <span
                        class="zp-ov-pill"
                        :class="{
                          'is-off': !entry.cfg.cpu_enabled,
                          'is-diff': isMetricCustomized('cpu', entry.cfg)
                        }"
                      >
                        <span class="zp-ov-pill-k">CPU</span>
                        <span v-if="entry.cfg.cpu_enabled" class="zp-tabular">
                          ≥ {{ entry.cfg.cpu_threshold }}% · {{ entry.cfg.cpu_sustain_minutes }}m
                        </span>
                        <span v-else>已关闭</span>
                      </span>

                      <span
                        class="zp-ov-pill"
                        :class="{
                          'is-off': !entry.cfg.mem_enabled,
                          'is-diff': isMetricCustomized('mem', entry.cfg)
                        }"
                      >
                        <span class="zp-ov-pill-k">内存</span>
                        <span v-if="entry.cfg.mem_enabled" class="zp-tabular">
                          ≥ {{ entry.cfg.mem_threshold }}% · {{ entry.cfg.mem_sustain_minutes }}m
                        </span>
                        <span v-else>已关闭</span>
                      </span>

                      <span
                        class="zp-ov-pill"
                        :class="{
                          'is-off': !entry.cfg.disk_enabled,
                          'is-diff': isMetricCustomized('disk', entry.cfg)
                        }"
                      >
                        <span class="zp-ov-pill-k">磁盘</span>
                        <span v-if="entry.cfg.disk_enabled" class="zp-tabular">
                          ≥ {{ entry.cfg.disk_threshold }}%
                        </span>
                        <span v-else>已关闭</span>
                      </span>

                      <span
                        class="zp-ov-pill"
                        :class="{
                          'is-off': !entry.cfg.net_tx_enabled,
                          'is-diff': isMetricCustomized('tx', entry.cfg)
                        }"
                      >
                        <span class="zp-ov-pill-k">上行 Tx</span>
                        <span v-if="entry.cfg.net_tx_enabled" class="zp-tabular">
                          ≥ {{ entry.cfg.net_tx_threshold }} {{ entry.cfg.net_unit === 'mbs' ? 'MB/s' : 'Mbps' }} ·
                          {{ entry.cfg.net_tx_sustain_minutes }}m
                        </span>
                        <span v-else>未开启</span>
                      </span>

                      <span
                        class="zp-ov-pill"
                        :class="{
                          'is-off': !entry.cfg.net_rx_enabled,
                          'is-diff': isMetricCustomized('rx', entry.cfg)
                        }"
                      >
                        <span class="zp-ov-pill-k">下行 Rx</span>
                        <span v-if="entry.cfg.net_rx_enabled" class="zp-tabular">
                          ≥ {{ entry.cfg.net_rx_threshold }} {{ entry.cfg.net_unit === 'mbs' ? 'MB/s' : 'Mbps' }} ·
                          {{ entry.cfg.net_rx_sustain_minutes }}m
                        </span>
                        <span v-else>未开启</span>
                      </span>
                    </div>
                  </template>

                  <!-- EDITING / UNSAVED DRAFT VIEW -->
                  <template v-else>
                    <div class="zp-override-head">
                      <n-space align="center" :size="10" wrap>
                        <strong>{{ nodeLabelById(entry.nodeId) }}</strong>
                        <n-tag
                          size="tiny"
                          :type="!isOverrideSaved(entry.nodeId) || isOverrideDirty(entry.nodeId) ? 'warning' : 'info'"
                          :bordered="false"
                        >
                          {{
                            !isOverrideSaved(entry.nodeId)
                              ? '● 新增待保存'
                              : isOverrideDirty(entry.nodeId)
                                ? '● 已修改待保存'
                                : '● 编辑中'
                          }}
                        </n-tag>
                        <n-switch v-model:value="entry.cfg.enabled" size="small" />
                        <span style="font-size: 12px; color: var(--zp-text-secondary)">
                          {{ entry.cfg.enabled ? '启用独立阈值' : '静默该节点全部资源告警' }}
                        </span>
                      </n-space>

                      <n-space align="center" :size="6">
                        <n-button
                          size="tiny"
                          :disabled="savingOverrideNodeId === entry.nodeId"
                          @click="cancelEditNodeOverride(entry.nodeId)"
                        >
                          取消
                        </n-button>
                        <n-button
                          size="tiny"
                          type="primary"
                          :loading="savingOverrideNodeId === entry.nodeId"
                          @click="saveSingleNodeOverride(entry.nodeId)"
                        >
                          保存该节点阈值
                        </n-button>
                      </n-space>
                    </div>

                    <div
                      v-if="entry.cfg.enabled"
                      style="margin-top: 12px; display: flex; flex-wrap: wrap; gap: 14px 18px; align-items: center"
                    >
                      <n-space align="center" :size="5">
                        <n-switch v-model:value="entry.cfg.cpu_enabled" size="small" />
                        <span class="rule-sub">CPU ≥</span>
                        <n-input-number v-model:value="entry.cfg.cpu_threshold" size="tiny" :min="10" :max="100" style="width: 78px" />
                        <span class="rule-sub">% 持续</span>
                        <n-input-number v-model:value="entry.cfg.cpu_sustain_minutes" size="tiny" :min="1" :max="60" style="width: 68px" />
                        <span class="rule-sub">m</span>
                      </n-space>

                      <n-space align="center" :size="5">
                        <n-switch v-model:value="entry.cfg.mem_enabled" size="small" />
                        <span class="rule-sub">内存 ≥</span>
                        <n-input-number v-model:value="entry.cfg.mem_threshold" size="tiny" :min="10" :max="100" style="width: 78px" />
                        <span class="rule-sub">% 持续</span>
                        <n-input-number v-model:value="entry.cfg.mem_sustain_minutes" size="tiny" :min="1" :max="60" style="width: 68px" />
                        <span class="rule-sub">m</span>
                      </n-space>

                      <n-space align="center" :size="5">
                        <n-switch v-model:value="entry.cfg.disk_enabled" size="small" />
                        <span class="rule-sub">磁盘 ≥</span>
                        <n-input-number v-model:value="entry.cfg.disk_threshold" size="tiny" :min="10" :max="100" style="width: 78px" />
                        <span class="rule-sub">%</span>
                      </n-space>

                      <n-space align="center" :size="5">
                        <n-select
                          v-model:value="entry.cfg.net_unit"
                          size="tiny"
                          style="width: 88px"
                          :options="[
                            { label: 'Mbps', value: 'mbps' },
                            { label: 'MB/s', value: 'mbs' }
                          ]"
                        />
                      </n-space>

                      <n-space align="center" :size="5">
                        <n-switch v-model:value="entry.cfg.net_tx_enabled" size="small" />
                        <span class="rule-sub">上行 Tx ≥</span>
                        <n-input-number
                          v-model:value="entry.cfg.net_tx_threshold"
                          size="tiny"
                          :min="0.1"
                          :max="100000"
                          :step="entry.cfg.net_unit === 'mbs' ? 1 : 10"
                          style="width: 84px"
                        />
                        <span class="rule-sub">{{ entry.cfg.net_unit === 'mbs' ? 'MB/s' : 'Mbps' }} ·</span>
                        <n-input-number v-model:value="entry.cfg.net_tx_sustain_minutes" size="tiny" :min="1" :max="60" style="width: 66px" />
                        <span class="rule-sub">m</span>
                      </n-space>

                      <n-space align="center" :size="5">
                        <n-switch v-model:value="entry.cfg.net_rx_enabled" size="small" />
                        <span class="rule-sub">下行 Rx ≥</span>
                        <n-input-number
                          v-model:value="entry.cfg.net_rx_threshold"
                          size="tiny"
                          :min="0.1"
                          :max="100000"
                          :step="entry.cfg.net_unit === 'mbs' ? 1 : 10"
                          style="width: 84px"
                        />
                        <span class="rule-sub">{{ entry.cfg.net_unit === 'mbs' ? 'MB/s' : 'Mbps' }} ·</span>
                        <n-input-number v-model:value="entry.cfg.net_rx_sustain_minutes" size="tiny" :min="1" :max="60" style="width: 66px" />
                        <span class="rule-sub">m</span>
                      </n-space>
                    </div>
                  </template>
                </div>
              </n-space>
            </n-card>

            <div style="display: flex; align-items: center; justify-content: flex-end; gap: 12px">
              <span
                v-if="isGlobalPolicyDirty"
                style="font-size: 12px; color: #f59e0b; font-weight: 500"
              >
                ● 有未保存的规则修改
              </span>
              <span
                v-else
                style="font-size: 12px; color: var(--zp-text-muted)"
              >
                ✓ 当前告警规则已保存生效
              </span>
              <n-button type="primary" :loading="savingPolicy" @click="savePolicy">
                保存告警触发规则
              </n-button>
            </div>
          </n-space>
        </n-tab-pane>

        <!-- TAB 3: MESSAGE FORMAT & LIVE PREVIEW -->
        <n-tab-pane name="format" tab="告警消息格式">
          <n-space vertical :size="14">
            <n-alert type="info">
              全局模板对所有未单独覆盖格式的通知渠道生效；若某个钉钉/飞书机器人设置了「自定义关键词」，也可在编辑该渠道时单独开启<strong>「渠道专属格式覆盖」</strong>。点击下方变量标签即可复制：
            </n-alert>

            <div style="display: flex; flex-wrap: wrap; gap: 6px">
              <n-button
                v-for="v in TEMPLATE_VARS_HELP"
                :key="v.token"
                size="tiny"
                secondary
                @click="copyVarToken(v.token)"
              >
                <code>{{ v.token }}</code>
                <span style="margin-left: 4px; opacity: 0.72">{{ v.desc }}</span>
              </n-button>
            </div>

            <n-grid cols="1 m:2" responsive="screen" :x-gap="16" :y-gap="14">
              <n-gi>
                <n-card title="全局消息模板编辑" size="small">
                  <n-form label-placement="top">
                    <n-form-item label="全局标题模板（卡片标题 / 邮件主题 / WxPusher 摘要）">
                      <n-input
                        v-model:value="policy.title_template"
                        placeholder="[ZeroPanel] {{.Title}}"
                      />
                    </n-form-item>

                    <n-form-item label="Markdown 正文模板（适用 WxPusher / 飞书 / 钉钉 / 企微 / Server酱 / Gotify）">
                      <n-input
                        v-model:value="policy.markdown_template"
                        type="textarea"
                        :rows="6"
                        style="font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12.5px"
                      />
                    </n-form-item>

                    <n-form-item label="纯文本正文模板（适用 Telegram / Bark / SMTP 邮件）">
                      <n-input
                        v-model:value="policy.plain_template"
                        type="textarea"
                        :rows="6"
                        style="font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12.5px"
                      />
                    </n-form-item>
                  </n-form>

                  <n-space justify="space-between">
                    <n-button size="small" secondary @click="resetGlobalFormatDefaults">
                      恢复默认模板
                    </n-button>
                    <n-button type="primary" size="small" :loading="savingPolicy" @click="savePolicy">
                      保存全局消息格式
                    </n-button>
                  </n-space>
                </n-card>
              </n-gi>

              <n-gi>
                <n-card title="实时渲染效果预览" size="small">
                  <template #header-extra>
                    <n-select
                      v-model:value="previewSeverity"
                      size="tiny"
                      style="width: 130px"
                      :options="[
                        { label: '⚠️ 异常告警态', value: 'warning' },
                        { label: '🚨 严重告警态', value: 'critical' },
                        { label: '✅ 故障恢复态', value: 'recovery' },
                        { label: 'ℹ️ 普通通知态', value: 'info' }
                      ]"
                    />
                  </template>

                  <n-space vertical :size="10">
                    <div>
                      <div style="font-size: 12px; color: var(--zp-text-muted); margin-bottom: 4px">渲染后标题：</div>
                      <div class="preview-box" style="font-weight: 600">{{ previewTitleOut }}</div>
                    </div>

                    <div>
                      <div style="font-size: 12px; color: var(--zp-text-muted); margin-bottom: 4px">
                        Markdown 渠道正文预览：
                      </div>
                      <pre class="preview-box">{{ previewMarkdownOut }}</pre>
                    </div>

                    <div>
                      <div style="font-size: 12px; color: var(--zp-text-muted); margin-bottom: 4px">
                        纯文本渠道正文预览：
                      </div>
                      <pre class="preview-box">{{ previewPlainOut }}</pre>
                    </div>
                  </n-space>
                </n-card>
              </n-gi>
            </n-grid>
          </n-space>
        </n-tab-pane>

        <!-- TAB 4: NOTIFICATION HISTORY -->
        <n-tab-pane name="messages" :tab="`告警与投递记录 (${messagesTotal})`">
          <div class="zp-toolbar" style="margin-bottom: 12px">
            <n-space align="center">
              <n-select
                v-model:value="msgCategory"
                size="small"
                style="width: 165px"
                :options="[
                  { label: '全部分类', value: '' },
                  { label: '资源监控', value: 'resource' },
                  { label: '网站可用性', value: 'website' },
                  { label: 'SSL 证书', value: 'cert' },
                  { label: '计划任务', value: 'cron' },
                  { label: '面板备份', value: 'backup' },
                  { label: '安全审计', value: 'security' },
                  { label: '多机集群', value: 'cluster' },
                  { label: '连通测试', value: 'test' }
                ]"
                @update:value="msgPage = 1; loadMessages()"
              />
              <n-space align="center">
                <n-switch v-model:value="msgUnreadOnly" size="small" @update:value="msgPage = 1; loadMessages()" />
                <span style="font-size: 12.5px">仅看未读</span>
              </n-space>
            </n-space>

            <n-space>
              <n-button size="small" secondary :disabled="unreadCount === 0" @click="markAllRead">
                全部标为已读
              </n-button>
              <n-popconfirm @positive-click="clearAllMessages">
                <template #trigger>
                  <n-button size="small" type="error" secondary :disabled="messagesTotal === 0">清空记录</n-button>
                </template>
                确认清空所有历史通知与投递记录？
              </n-popconfirm>
            </n-space>
          </div>

          <n-data-table
            :columns="messageColumns"
            :data="messagesList"
            :loading="loadingMessages"
            :bordered="false"
            size="small"
          />

          <div style="display: flex; justify-content: flex-end; margin-top: 14px">
            <n-pagination
              v-model:page="msgPage"
              :item-count="messagesTotal"
              :page-size="msgSize"
              @update:page="loadMessages"
            />
          </div>
        </n-tab-pane>
      </n-tabs>
    </n-card>

    <!-- Create / Edit Channel Modal (Split Workbench Redesign) -->
    <n-modal
      v-model:show="showChannelModal"
      preset="card"
      :title="editingId ? '编辑通知推送渠道' : '新增通知推送渠道'"
      :style="{ maxWidth: editingId ? '620px' : '810px', width: '94vw' }"
      :mask-closable="false"
    >
      <form class="ch-workbench" :class="{ 'is-edit': Boolean(editingId) }" @submit.prevent="submitChannel">
        <!-- Left Channel Rail -->
        <aside v-if="!editingId" class="ch-rail">
          <div class="ch-rail-caption">推送通道 ({{ CHANNEL_CATALOG.length }})</div>
          <div class="ch-rail-list">
            <button
              v-for="item in CHANNEL_CATALOG"
              :key="item.type"
              type="button"
              class="ch-rail-item"
              :class="{ 'is-active': formType === item.type }"
              @click="selectChannelTypeInModal(item.type)"
            >
              <span class="ch-badge" :style="{ '--ch-color': item.accent }">{{ item.monogram }}</span>
              <span class="ch-rail-name">{{ item.navLabel }}</span>
              <span v-if="formType === item.type" class="ch-rail-indicator" />
            </button>
          </div>
        </aside>

        <!-- Right Configuration Workbench -->
        <div class="ch-main">
          <!-- Selected Channel Banner -->
          <div class="ch-hero">
            <div class="ch-hero-info">
              <span class="ch-badge is-lg" :style="{ '--ch-color': activeChannelMeta.accent }">
                {{ activeChannelMeta.monogram }}
              </span>
              <div class="ch-hero-text">
                <div class="ch-hero-title-row">
                  <span class="ch-hero-title">{{ activeChannelMeta.label }}</span>
                  <n-select
                    v-if="editingId"
                    v-model:value="formType"
                    size="tiny"
                    style="width: 150px"
                    :options="CHANNEL_CATALOG.map((c) => ({ label: c.navLabel, value: c.type }))"
                    @update:value="selectChannelTypeInModal"
                  />
                </div>
                <div class="ch-hero-guide">{{ activeChannelMeta.guide }}</div>
              </div>
            </div>

            <label class="ch-enable-pill">
              <span>{{ formEnabled ? '已启用' : '已停用' }}</span>
              <n-switch v-model:value="formEnabled" size="small" />
            </label>
          </div>

          <!-- 1. WxPusher -->
          <div v-if="formType === 'wxpusher'" class="ch-grid">
            <div class="ch-field">
              <label class="ch-label">渠道备注名称</label>
              <n-input v-model:value="formName" size="small" placeholder="如：运维微信通知" />
            </div>
            <div class="ch-field">
              <label class="ch-label">应用 AppToken</label>
              <n-input
                v-model:value="formSecrets.app_token"
                size="small"
                type="password"
                show-password-on="click"
                :placeholder="secretPlaceholder('app_token', 'AT_xxxxxxxxxxxxxxxxxxxxxxxx')"
              />
            </div>
            <div class="ch-field is-span-2">
              <label class="ch-label">
                接收人 UID 列表
                <span class="ch-hint">支持多个逗号或换行分隔；已填 Topic ID 时可留空</span>
              </label>
              <n-input
                v-model:value="formConfig.uids"
                size="small"
                type="textarea"
                :rows="2"
                placeholder="UID_xxxxxx, UID_yyyyyy"
              />
            </div>
            <div class="ch-field">
              <label class="ch-label">主题 Topic ID <span class="ch-opt">选填</span></label>
              <n-input v-model:value="formConfig.topic_ids" size="small" placeholder="群发主题数字 ID，如 1234, 5678" />
            </div>
            <div class="ch-field">
              <label class="ch-label">卡片跳转 URL <span class="ch-opt">选填</span></label>
              <n-input v-model:value="formConfig.url" size="small" placeholder="点击微信消息卡片跳转的地址" />
            </div>
          </div>

          <!-- 2. Telegram -->
          <div v-else-if="formType === 'telegram'" class="ch-grid">
            <div class="ch-field">
              <label class="ch-label">渠道备注名称</label>
              <n-input v-model:value="formName" size="small" placeholder="如：TG 核心告警频道" />
            </div>
            <div class="ch-field">
              <label class="ch-label">Bot Token</label>
              <n-input
                v-model:value="formSecrets.bot_token"
                size="small"
                type="password"
                show-password-on="click"
                :placeholder="secretPlaceholder('bot_token', '123456789:AAH...')"
              />
            </div>
            <div class="ch-field">
              <label class="ch-label">Chat ID</label>
              <n-input v-model:value="formConfig.chat_id" size="small" placeholder="个人 ID 或群组/频道 (-100...)" />
            </div>
            <div class="ch-field">
              <label class="ch-label">话题 Thread ID <span class="ch-opt">选填</span></label>
              <n-input v-model:value="formConfig.thread_id" size="small" placeholder="超级群组 Topic ID" />
            </div>
            <div class="ch-field is-span-2">
              <label class="ch-label">API 反代地址 <span class="ch-opt">选填 · 默认 https://api.telegram.org</span></label>
              <n-input v-model:value="formConfig.api_base" size="small" placeholder="国内主机可填写自定义 Telegram API 反代域名" />
            </div>
          </div>

          <!-- 3. Feishu -->
          <div v-else-if="formType === 'feishu'" class="ch-grid">
            <div class="ch-field">
              <label class="ch-label">渠道备注名称</label>
              <n-input v-model:value="formName" size="small" placeholder="如：飞书运维值班群" />
            </div>
            <div class="ch-field">
              <label class="ch-label">签名校验密钥 <span class="ch-opt">选填</span></label>
              <n-input
                v-model:value="formSecrets.secret"
                size="small"
                type="password"
                show-password-on="click"
                :placeholder="secretPlaceholder('secret', '机器人开启「签名校验」时的密钥')"
              />
            </div>
            <div class="ch-field is-span-2">
              <label class="ch-label">飞书机器人 Webhook 地址</label>
              <n-input
                v-model:value="formSecrets.webhook_url"
                size="small"
                type="password"
                show-password-on="click"
                :placeholder="secretPlaceholder('webhook_url', 'https://open.feishu.cn/open-apis/bot/v2/hook/...')"
              />
            </div>
          </div>

          <!-- 4. DingTalk -->
          <div v-else-if="formType === 'dingtalk'" class="ch-grid">
            <div class="ch-field">
              <label class="ch-label">渠道备注名称</label>
              <n-input v-model:value="formName" size="small" placeholder="如：钉钉生产告警群" />
            </div>
            <div class="ch-field">
              <label class="ch-label">加签密钥 Secret <span class="ch-opt">选填</span></label>
              <n-input
                v-model:value="formSecrets.secret"
                size="small"
                type="password"
                show-password-on="click"
                :placeholder="secretPlaceholder('secret', '以 SEC 开头的安全加签密钥')"
              />
            </div>
            <div class="ch-field is-span-2">
              <label class="ch-label">钉钉机器人 Webhook 地址</label>
              <n-input
                v-model:value="formSecrets.webhook_url"
                size="small"
                type="password"
                show-password-on="click"
                :placeholder="secretPlaceholder('webhook_url', 'https://oapi.dingtalk.com/robot/send?access_token=...')"
              />
            </div>
          </div>

          <!-- 5. WeCom -->
          <div v-else-if="formType === 'wecom'" class="ch-grid">
            <div class="ch-field is-span-2">
              <label class="ch-label">渠道备注名称</label>
              <n-input v-model:value="formName" size="small" placeholder="如：企微运维通知群" />
            </div>
            <div class="ch-field is-span-2">
              <label class="ch-label">企业微信机器人 Webhook 地址</label>
              <n-input
                v-model:value="formSecrets.webhook_url"
                size="small"
                type="password"
                show-password-on="click"
                :placeholder="secretPlaceholder('webhook_url', 'https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=...')"
              />
            </div>
          </div>

          <!-- 6. Bark -->
          <div v-else-if="formType === 'bark'" class="ch-grid">
            <div class="ch-field">
              <label class="ch-label">渠道备注名称</label>
              <n-input v-model:value="formName" size="small" placeholder="如：个人 iPhone Bark" />
            </div>
            <div class="ch-field">
              <label class="ch-label">Device Key</label>
              <n-input
                v-model:value="formSecrets.device_key"
                size="small"
                type="password"
                show-password-on="click"
                :placeholder="secretPlaceholder('device_key', 'Bark App 中显示的设备 Key')"
              />
            </div>
            <div class="ch-field">
              <label class="ch-label">Bark 服务器地址</label>
              <n-input v-model:value="formConfig.server_url" size="small" placeholder="默认 https://api.day.app" />
            </div>
            <div class="ch-field">
              <label class="ch-label">消息分组名 <span class="ch-opt">选填</span></label>
              <n-input v-model:value="formConfig.group" size="small" placeholder="ZeroPanel" />
            </div>
          </div>

          <!-- 7. ServerChan -->
          <div v-else-if="formType === 'serverchan'" class="ch-grid">
            <div class="ch-field is-span-2">
              <label class="ch-label">渠道备注名称</label>
              <n-input v-model:value="formName" size="small" placeholder="如：Server酱微信推送" />
            </div>
            <div class="ch-field is-span-2">
              <label class="ch-label">SendKey</label>
              <n-input
                v-model:value="formSecrets.sendkey"
                size="small"
                type="password"
                show-password-on="click"
                :placeholder="secretPlaceholder('sendkey', 'SCT... (Turbo版) 或 sctp... (Server酱³)')"
              />
            </div>
          </div>

          <!-- 8. Gotify -->
          <div v-else-if="formType === 'gotify'" class="ch-grid">
            <div class="ch-field is-span-2">
              <label class="ch-label">渠道备注名称</label>
              <n-input v-model:value="formName" size="small" placeholder="如：自建 Gotify 推送" />
            </div>
            <div class="ch-field">
              <label class="ch-label">Gotify 服务地址</label>
              <n-input v-model:value="formConfig.server_url" size="small" placeholder="https://push.example.com" />
            </div>
            <div class="ch-field">
              <label class="ch-label">Application Token</label>
              <n-input
                v-model:value="formSecrets.app_token"
                size="small"
                type="password"
                show-password-on="click"
                :placeholder="secretPlaceholder('app_token', 'Gotify Application Token')"
              />
            </div>
          </div>

          <!-- 9. SMTP -->
          <div v-else-if="formType === 'smtp'" class="ch-grid">
            <div class="ch-field is-span-2">
              <label class="ch-label">渠道备注名称</label>
              <n-input v-model:value="formName" size="small" placeholder="如：企业邮箱告警发信" />
            </div>
            <div class="ch-field is-span-2">
              <label class="ch-label">SMTP 主机 · 端口 · 加密模式</label>
              <div class="ch-smtp-row">
                <n-input v-model:value="formConfig.host" size="small" placeholder="smtp.feishu.cn / smtp.qq.com" />
                <n-input v-model:value="formConfig.port" size="small" placeholder="465" />
                <n-select
                  v-model:value="formConfig.tls_mode"
                  size="small"
                  :options="[
                    { label: 'SSL/TLS (465)', value: 'ssl' },
                    { label: 'STARTTLS (587)', value: 'starttls' },
                    { label: '无加密 (25)', value: 'none' }
                  ]"
                />
              </div>
            </div>
            <div class="ch-field">
              <label class="ch-label">登录账号</label>
              <n-input v-model:value="formConfig.username" size="small" placeholder="alert@example.com" />
            </div>
            <div class="ch-field">
              <label class="ch-label">密码 / 专用授权码</label>
              <n-input
                v-model:value="formSecrets.password"
                size="small"
                type="password"
                show-password-on="click"
                :placeholder="secretPlaceholder('password', 'SMTP 密码或客户端授权码')"
              />
            </div>
            <div class="ch-field">
              <label class="ch-label">发件人 (From)</label>
              <n-input v-model:value="formConfig.from" size="small" placeholder="ZeroPanel <alert@example.com>" />
            </div>
            <div class="ch-field">
              <label class="ch-label">收件人邮箱 (To)</label>
              <n-input v-model:value="formConfig.to" size="small" placeholder="多个收件人用英文逗号分隔" />
            </div>
          </div>

          <!-- 10. Generic Webhook -->
          <div v-else class="ch-grid">
            <div class="ch-field">
              <label class="ch-label">渠道备注名称</label>
              <n-input v-model:value="formName" size="small" placeholder="如：运维平台 Webhook" />
            </div>
            <div class="ch-field">
              <label class="ch-label">HMAC-SHA256 签名密钥 <span class="ch-opt">选填</span></label>
              <n-input
                v-model:value="formSecrets.secret"
                size="small"
                type="password"
                show-password-on="click"
                :placeholder="secretPlaceholder('secret', '生成 X-ZeroPanel-Signature 请求头')"
              />
            </div>
            <div class="ch-field is-span-2">
              <label class="ch-label">Webhook POST URL</label>
              <n-input
                v-model:value="formSecrets.webhook_url"
                size="small"
                type="password"
                show-password-on="click"
                :placeholder="secretPlaceholder('webhook_url', 'https://hooks.example.com/zeropanel')"
              />
            </div>
            <div class="ch-field is-span-2">
              <label class="ch-label">自定义请求头 JSON <span class="ch-opt">选填</span></label>
              <n-input
                v-model:value="formConfig.headers_json"
                size="small"
                placeholder='如 {"Authorization": "Bearer xxx"}'
              />
            </div>
            <div class="ch-field is-span-2">
              <div class="ch-label-bar">
                <label class="ch-label" style="margin-bottom: 0">自定义 JSON 请求体 <span class="ch-opt">留空使用标准结构</span></label>
                <n-space :size="4">
                  <n-button size="tiny" quaternary @click="fillWebhookPreset('default')">默认</n-button>
                  <n-button size="tiny" secondary @click="fillWebhookPreset('pushplus')">PushPlus</n-button>
                  <n-button size="tiny" secondary @click="fillWebhookPreset('ntfy')">ntfy</n-button>
                </n-space>
              </div>
              <n-input
                v-model:value="formConfig.webhook_body_template"
                size="small"
                type="textarea"
                :rows="4"
                style="font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px"
                placeholder='支持 {{.RenderedTitle}}、{{.Body}}、{{.Markdown}}、{{.Plain}}、{{.NodeName}}、{{.NodeDisplay}}、{{.Timestamp}}'
              />
            </div>
          </div>

          <!-- Advanced Format & Event Scope Box -->
          <div class="ch-adv-box">
            <div class="ch-adv-row">
              <div class="ch-adv-meta">
                <div class="ch-adv-title">渠道专属格式覆盖</div>
                <div class="ch-adv-desc">
                  {{ formCustomFormat ? '当前使用渠道独立模板（可用于注入钉钉/飞书安全关键词）' : '继承全局「告警消息格式」模板' }}
                </div>
              </div>
              <n-switch v-model:value="formCustomFormat" size="small" />
            </div>
            <div v-if="formCustomFormat" class="ch-adv-expand">
              <n-input
                v-model:value="formConfig.title_template"
                size="small"
                placeholder="专属标题模板，如：[监控告警] {{.Title}}（留空继承全局标题）"
              />
              <n-input
                v-model:value="formConfig.body_template"
                size="small"
                type="textarea"
                :rows="3"
                style="font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px"
                placeholder="专属正文模板，支持 {{.Badge}} {{.Title}} {{.NodeDisplay}} {{.Time}} {{.Body}}"
              />
            </div>

            <div class="ch-adv-divider" />

            <div class="ch-adv-row">
              <div class="ch-adv-meta">
                <div class="ch-adv-title">订阅告警事件范围</div>
                <div class="ch-adv-desc">
                  {{ formSubscribeAll ? '接收全部类别告警事件（推荐）' : `仅推送已勾选的 ${formEvents.length} 类事件` }}
                </div>
              </div>
              <n-switch v-model:value="formSubscribeAll" size="small" />
            </div>
            <div v-if="!formSubscribeAll" class="ch-adv-expand">
              <n-checkbox-group v-model:value="formEvents">
                <div class="ch-events-grid">
                  <n-checkbox v-for="ev in EVENT_CATEGORIES" :key="ev.value" :value="ev.value" :label="ev.label" />
                </div>
              </n-checkbox-group>
            </div>
          </div>

          <!-- Modal Footer -->
          <div class="ch-footer">
            <span class="ch-sec-note">
              <ZpIcon name="shield" :size="13" />
              <span>敏感 Token 与密钥由本机 secret.key 独立加密落库</span>
            </span>
            <n-space :size="8">
              <n-button size="small" @click="showChannelModal = false">取消</n-button>
              <n-button size="small" type="primary" :loading="savingChannel" attr-type="submit">
                {{ editingId ? '保存渠道配置' : '确认添加渠道' }}
              </n-button>
            </n-space>
          </div>
        </div>
      </form>
    </n-modal>
  </div>
</template>

<style scoped>
.rule-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px;
  padding: 6px 0;
  border-bottom: 1px dashed var(--zp-border);
}

.rule-row:last-child {
  border-bottom: none;
}

.rule-sub {
  font-size: 12px;
  color: var(--zp-text-secondary);
}

.quick-add-bar {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
  margin-bottom: 14px;
  padding: 8px 10px;
  border-radius: 10px;
  background: var(--zp-bg-elevated);
  border: 1px solid var(--zp-border);
}

.quick-add-label {
  font-size: 12px;
  font-weight: 600;
  color: var(--zp-text-muted);
  margin-right: 2px;
}

.quick-add-pills {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.quick-add-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 4px 9px 4px 5px;
  border-radius: 7px;
  border: 1px solid var(--zp-border-strong);
  background: var(--zp-bg-surface);
  color: var(--zp-text-primary);
  font-size: 12px;
  font-weight: 500;
  cursor: pointer;
  transition: border-color 0.15s ease, background 0.15s ease, transform 0.12s ease;
}

.quick-add-pill:hover {
  border-color: var(--zp-accent);
  background: var(--zp-accent-soft);
}

/* Brand Monogram Badges */
.ch-badge {
  --ch-color: var(--zp-accent);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 24px;
  height: 24px;
  border-radius: 6px;
  font-size: 11px;
  font-weight: 700;
  letter-spacing: -0.02em;
  flex-shrink: 0;
  color: #ffffff;
  background: var(--ch-color);
  box-shadow: 0 1px 3px rgba(0, 0, 0, 0.18);
}

.ch-badge.is-xs {
  width: 19px;
  height: 19px;
  border-radius: 5px;
  font-size: 10px;
}

.ch-badge.is-lg {
  width: 36px;
  height: 36px;
  border-radius: 9px;
  font-size: 13.5px;
}

/* Split Workbench Modal */
.ch-workbench {
  display: grid;
  grid-template-columns: 196px minmax(0, 1fr);
  gap: 16px;
  align-items: start;
}

.ch-workbench.is-edit {
  grid-template-columns: minmax(0, 1fr);
}

.ch-rail {
  padding: 8px;
  border-radius: 11px;
  background: var(--zp-bg-elevated);
  border: 1px solid var(--zp-border);
}

.ch-rail-caption {
  font-size: 11px;
  font-weight: 600;
  color: var(--zp-text-muted);
  padding: 2px 6px 7px;
  letter-spacing: 0.02em;
}

.ch-rail-list {
  display: flex;
  flex-direction: column;
  gap: 3px;
}

.ch-rail-item {
  position: relative;
  display: flex;
  align-items: center;
  gap: 9px;
  width: 100%;
  padding: 6px 9px;
  border-radius: 8px;
  border: 1px solid transparent;
  background: transparent;
  color: var(--zp-text-secondary);
  font-size: 12.5px;
  font-weight: 500;
  text-align: left;
  cursor: pointer;
  transition: background 0.14s ease, color 0.14s ease, border-color 0.14s ease;
}

.ch-rail-item:hover {
  background: var(--zp-bg-surface);
  color: var(--zp-text-primary);
}

.ch-rail-item.is-active {
  background: var(--zp-accent-soft);
  border-color: var(--zp-accent);
  color: var(--zp-text-primary);
  font-weight: 600;
}

.ch-rail-name {
  flex: 1;
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.ch-rail-indicator {
  width: 6px;
  height: 6px;
  border-radius: 999px;
  background: var(--zp-accent);
  flex-shrink: 0;
}

.ch-main {
  display: flex;
  flex-direction: column;
  gap: 13px;
  min-width: 0;
}

.ch-hero {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 10px 13px;
  border-radius: 10px;
  background: var(--zp-bg-elevated);
  border: 1px solid var(--zp-border);
}

.ch-hero-info {
  display: flex;
  align-items: center;
  gap: 11px;
  min-width: 0;
}

.ch-hero-text {
  min-width: 0;
}

.ch-hero-title-row {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.ch-hero-title {
  font-size: 14px;
  font-weight: 700;
  color: var(--zp-text-primary);
}

.ch-hero-guide {
  font-size: 11.5px;
  color: var(--zp-text-secondary);
  margin-top: 2px;
  line-height: 1.4;
}

.ch-enable-pill {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  padding: 4px 9px;
  border-radius: 999px;
  background: var(--zp-bg-surface);
  border: 1px solid var(--zp-border);
  font-size: 12px;
  color: var(--zp-text-secondary);
  flex-shrink: 0;
  cursor: pointer;
}

.ch-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 11px 12px;
}

.ch-field {
  display: flex;
  flex-direction: column;
  min-width: 0;
}

.ch-field.is-span-2 {
  grid-column: span 2;
}

.ch-label {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
  font-size: 12px;
  font-weight: 600;
  color: var(--zp-text-primary);
  margin-bottom: 5px;
}

.ch-label-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin-bottom: 5px;
}

.ch-opt,
.ch-hint {
  font-size: 11px;
  font-weight: 400;
  color: var(--zp-text-muted);
}

.ch-smtp-row {
  display: grid;
  grid-template-columns: minmax(0, 1.8fr) 88px 138px;
  gap: 8px;
}

.ch-adv-box {
  padding: 10px 12px;
  border-radius: 10px;
  background: var(--zp-bg-elevated);
  border: 1px solid var(--zp-border);
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.ch-adv-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}

.ch-adv-meta {
  min-width: 0;
}

.ch-adv-title {
  font-size: 12.5px;
  font-weight: 600;
  color: var(--zp-text-primary);
}

.ch-adv-desc {
  font-size: 11.5px;
  color: var(--zp-text-muted);
  margin-top: 1px;
}

.ch-adv-divider {
  height: 1px;
  background: var(--zp-border);
}

.ch-adv-expand {
  display: flex;
  flex-direction: column;
  gap: 7px;
  padding-top: 2px;
}

.ch-events-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 6px 10px;
}

.ch-footer {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 10px;
  padding-top: 4px;
}

.ch-sec-note {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  font-size: 11.5px;
  color: var(--zp-text-muted);
}

@media (max-width: 680px) {
  .ch-workbench {
    grid-template-columns: minmax(0, 1fr);
  }
  .ch-rail-list {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 5px;
  }
  .ch-grid,
  .ch-events-grid,
  .ch-smtp-row {
    grid-template-columns: minmax(0, 1fr);
  }
  .ch-field.is-span-2 {
    grid-column: span 1;
  }
}

.preview-box {
  margin: 0;
  padding: 9px 11px;
  border-radius: 8px;
  background: var(--zp-bg-elevated);
  border: 1px solid var(--zp-border);
  font-size: 12px;
  line-height: 1.5;
  white-space: pre-wrap;
  word-break: break-word;
  color: var(--zp-text-primary);
}

.zp-override-card {
  padding: 11px 14px;
  border-radius: 9px;
  background: var(--zp-bg-elevated);
  border: 1px solid var(--zp-border);
  transition: border-color 0.15s ease, box-shadow 0.15s ease;
}

.zp-override-card.is-editing {
  border-color: var(--zp-accent);
  box-shadow: 0 0 0 1px rgba(99, 102, 241, 0.18);
}

.zp-override-card.is-muted {
  opacity: 0.82;
}

.zp-override-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 10px;
}

.zp-override-pills {
  margin-top: 9px;
  display: flex;
  flex-wrap: wrap;
  gap: 7px;
}

.zp-ov-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 3px 9px;
  border-radius: 6px;
  font-size: 12px;
  border: 1px solid var(--zp-border);
  background: var(--zp-bg-surface, rgba(128, 128, 128, 0.05));
  color: var(--zp-text-primary);
}

.zp-ov-pill-k {
  font-weight: 600;
  color: var(--zp-text-secondary);
}

.zp-ov-pill.is-diff {
  border-color: rgba(99, 102, 241, 0.45);
  background: rgba(99, 102, 241, 0.1);
}

.zp-ov-pill.is-diff .zp-ov-pill-k {
  color: var(--zp-accent);
}

.zp-ov-pill.is-off {
  opacity: 0.58;
  color: var(--zp-text-muted);
}
</style>
