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
  { token: '{{.NodeDisplay}}', desc: '主机名 + 节点 ID' },
  { token: '{{.Hostname}}', desc: '节点主机名' },
  { token: '{{.NodeID}}', desc: '节点 ID (如 local)' },
  { token: '{{.CategoryLabel}}', desc: '告警分类名' },
  { token: '{{.Time}}', desc: '触发时间' },
  { token: '{{.Timestamp}}', desc: 'Unix 秒级时间戳' }
]

interface ChannelMeta {
  type: NotifyChannelItem['type']
  label: string
  shortDesc: string
  tagType: 'info' | 'success' | 'warning' | 'error' | 'default'
}

const CHANNEL_CATALOG: ChannelMeta[] = [
  { type: 'wxpusher', label: 'WxPusher 微信推送', shortDesc: '公众号实时直达微信 (AT_xxx + UID / Topic)', tagType: 'success' },
  { type: 'telegram', label: 'Telegram Bot', shortDesc: 'Bot API 即时消息（支持话题与自定义反代）', tagType: 'info' },
  { type: 'feishu', label: '飞书机器人', shortDesc: '群自定义机器人交互卡片（支持签名校验）', tagType: 'info' },
  { type: 'dingtalk', label: '钉钉机器人', shortDesc: '群机器人 Markdown 推送（支持 SEC 加签）', tagType: 'info' },
  { type: 'wecom', label: '企业微信机器人', shortDesc: '企微群 Webhook Markdown 告警通知', tagType: 'success' },
  { type: 'bark', label: 'Bark (iOS)', shortDesc: 'Apple APNs 秒级推送（支持时效性突破静音）', tagType: 'warning' },
  { type: 'serverchan', label: 'Server酱', shortDesc: '自动识别 Turbo 版 SCT 与 Server酱³ sctp', tagType: 'success' },
  { type: 'gotify', label: 'Gotify 自建推送', shortDesc: '自托管开源消息推送服务', tagType: 'default' },
  { type: 'smtp', label: 'SMTP 邮件', shortDesc: '465 SSL / 587 STARTTLS 多收件人告警发信', tagType: 'warning' },
  { type: 'webhook', label: '通用 Webhook', shortDesc: '标准 JSON POST + HMAC-SHA256 签名集成', tagType: 'default' }
]

const EVENT_CATEGORIES = [
  { value: 'resource', label: '主机资源阈值 (CPU / 内存 / 磁盘)' },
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
      shortDesc: '',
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

async function loadClusterNodesForOverrides() {
  try {
    const res = await apiRequest<{ items: ClusterNodeItem[] }>('/nodes')
    clusterNodeList.value = res.items || []
  } catch {
    clusterNodeList.value = []
  }
}

function nodeLabelById(id: string): string {
  const found = clusterNodeList.value.find((n) => n.id === id)
  if (found) {
    return `${found.name || found.hostname || id} (${id})`
  }
  return id === 'local' ? '本机节点 (local)' : id
}

function addNodeOverride() {
  const nid = selectedOverrideNodeId.value.trim()
  if (!nid) return
  if (!policy.value.node_overrides) {
    policy.value.node_overrides = {}
  }
  if (policy.value.node_overrides[nid]) {
    message.info(`节点 ${nid} 已存在独立阈值配置`)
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
    disk_threshold: policy.value.disk_threshold
  }
}

function removeNodeOverride(nid: string) {
  if (!policy.value.node_overrides) return
  delete policy.value.node_overrides[nid]
}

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
    Hostname: 'hk-edge-01',
    NodeDisplay: 'hk-edge-01 (node-hk01)',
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
      policy.value = res.policy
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
    policy.value = res.policy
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
    width: 110,
    render: (row) =>
      h(
        NTag,
        { size: 'tiny', bordered: false, type: row.node_id === 'local' ? 'info' : 'warning' },
        { default: () => row.node_id || 'local' }
      )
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
          <div style="margin-bottom: 14px">
            <div style="font-size: 12px; color: var(--zp-text-muted); margin-bottom: 8px">
              快捷添加常用渠道：
            </div>
            <n-space :size="8">
              <n-button
                v-for="item in CHANNEL_CATALOG"
                :key="item.type"
                size="tiny"
                secondary
                @click="openCreateChannel(item.type)"
              >
                + {{ item.label }}
              </n-button>
            </n-space>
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
                  <n-space vertical :size="12">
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
                    style="width: 220px"
                    :options="
                      (clusterNodeList.length
                        ? clusterNodeList
                        : [{ id: 'local', name: '本机节点 (Local)', hostname: 'local' } as any]
                      ).map((n) => ({
                        label: `${n.name || n.hostname || n.id} (${n.id})`,
                        value: n.id
                      }))
                    "
                  />
                  <n-button size="tiny" type="primary" secondary @click="addNodeOverride">
                    + 添加节点独立阈值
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
                <n-card v-for="entry in overrideEntries" :key="entry.nodeId" size="small" embedded>
                  <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px">
                    <n-space align="center" :size="10">
                      <strong>{{ nodeLabelById(entry.nodeId) }}</strong>
                      <n-switch v-model:value="entry.cfg.enabled" size="small" />
                      <span style="font-size: 12px; color: var(--zp-text-secondary)">
                        {{ entry.cfg.enabled ? '独立阈值生效中' : '已静默该节点资源告警' }}
                      </span>
                    </n-space>
                    <n-button size="tiny" type="error" quaternary @click="removeNodeOverride(entry.nodeId)">
                      移除并恢复继承全局
                    </n-button>
                  </div>

                  <div
                    v-if="entry.cfg.enabled"
                    style="margin-top: 10px; display: flex; flex-wrap: wrap; gap: 16px; align-items: center"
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
                  </div>
                </n-card>
              </n-space>
            </n-card>

            <div style="display: flex; justify-content: flex-end">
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

    <!-- Create / Edit Channel Modal -->
    <n-modal
      v-model:show="showChannelModal"
      preset="card"
      :title="editingId ? '编辑通知推送渠道' : '新增通知推送渠道'"
      style="max-width: 660px"
    >
      <n-form label-placement="left" label-width="125" @submit.prevent="submitChannel">
        <div style="margin-bottom: 14px">
          <div style="font-size: 12.5px; font-weight: 600; margin-bottom: 8px">渠道类型：</div>
          <div class="channel-type-grid">
            <button
              v-for="item in CHANNEL_CATALOG"
              :key="item.type"
              type="button"
              class="channel-chip"
              :class="{ 'is-active': formType === item.type }"
              @click="selectChannelTypeInModal(item.type)"
            >
              <div class="channel-chip-title">{{ item.label }}</div>
              <div class="channel-chip-desc">{{ item.shortDesc }}</div>
            </button>
          </div>
        </div>

        <n-form-item label="渠道备注名称">
          <n-input v-model:value="formName" placeholder="如：运维微信通知 / 核心告警群" />
        </n-form-item>

        <!-- 1. WxPusher -->
        <template v-if="formType === 'wxpusher'">
          <n-alert type="info" style="margin-bottom: 12px">
            在 WxPusher 后台创建应用获取 <code>appToken (AT_xxx)</code>，用户扫码关注公众号后即可获取个人 <code>UID_xxx</code> 或订阅主题 <code>Topic ID</code>。
          </n-alert>
          <n-form-item label="应用 AppToken">
            <n-input
              v-model:value="formSecrets.app_token"
              type="password"
              show-password-on="click"
              :placeholder="secretPlaceholder('app_token', 'AT_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx')"
            />
          </n-form-item>
          <n-form-item label="接收人 UID 列表">
            <n-input
              v-model:value="formConfig.uids"
              type="textarea"
              :rows="2"
              placeholder="UID_xxxxxx, UID_yyyyyy（支持多个，用逗号或换行分隔；若已填 Topic ID 可留空）"
            />
          </n-form-item>
          <n-form-item label="主题 Topic ID">
            <n-input
              v-model:value="formConfig.topic_ids"
              placeholder="选填：群发主题数字 ID，如 1234, 5678"
            />
          </n-form-item>
          <n-form-item label="点击跳转 URL">
            <n-input v-model:value="formConfig.url" placeholder="选填：点击微信卡片跳转的链接" />
          </n-form-item>
        </template>

        <!-- 2. Telegram -->
        <template v-else-if="formType === 'telegram'">
          <n-form-item label="Bot Token">
            <n-input
              v-model:value="formSecrets.bot_token"
              type="password"
              show-password-on="click"
              :placeholder="secretPlaceholder('bot_token', '123456789:AAH...')"
            />
          </n-form-item>
          <n-form-item label="Chat ID">
            <n-input v-model:value="formConfig.chat_id" placeholder="个人 ID 或群组/频道 ID（如 -1001234567890）" />
          </n-form-item>
          <n-form-item label="话题 Thread ID">
            <n-input v-model:value="formConfig.thread_id" placeholder="选填：超级群组 Topic ID" />
          </n-form-item>
          <n-form-item label="API 反代地址">
            <n-input v-model:value="formConfig.api_base" placeholder="选填：默认 https://api.telegram.org（国内机器可填反代域名）" />
          </n-form-item>
        </template>

        <!-- 3. Feishu -->
        <template v-else-if="formType === 'feishu'">
          <n-form-item label="飞书 Webhook">
            <n-input
              v-model:value="formSecrets.webhook_url"
              type="password"
              show-password-on="click"
              :placeholder="secretPlaceholder('webhook_url', 'https://open.feishu.cn/open-apis/bot/v2/hook/...')"
            />
          </n-form-item>
          <n-form-item label="签名校验密钥">
            <n-input
              v-model:value="formSecrets.secret"
              type="password"
              show-password-on="click"
              :placeholder="secretPlaceholder('secret', '选填：开启飞书机器人「签名校验」时的密钥')"
            />
          </n-form-item>
        </template>

        <!-- 4. DingTalk -->
        <template v-else-if="formType === 'dingtalk'">
          <n-form-item label="钉钉 Webhook">
            <n-input
              v-model:value="formSecrets.webhook_url"
              type="password"
              show-password-on="click"
              :placeholder="secretPlaceholder('webhook_url', 'https://oapi.dingtalk.com/robot/send?access_token=...')"
            />
          </n-form-item>
          <n-form-item label="加签密钥 Secret">
            <n-input
              v-model:value="formSecrets.secret"
              type="password"
              show-password-on="click"
              :placeholder="secretPlaceholder('secret', '选填：以 SEC 开头的安全设置加签密钥')"
            />
          </n-form-item>
        </template>

        <!-- 5. WeCom -->
        <template v-else-if="formType === 'wecom'">
          <n-form-item label="企微 Webhook">
            <n-input
              v-model:value="formSecrets.webhook_url"
              type="password"
              show-password-on="click"
              :placeholder="secretPlaceholder('webhook_url', 'https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=...')"
            />
          </n-form-item>
        </template>

        <!-- 6. Bark -->
        <template v-else-if="formType === 'bark'">
          <n-form-item label="Device Key">
            <n-input
              v-model:value="formSecrets.device_key"
              type="password"
              show-password-on="click"
              :placeholder="secretPlaceholder('device_key', 'Bark App 中显示的设备 Key')"
            />
          </n-form-item>
          <n-form-item label="Bark 服务器">
            <n-input v-model:value="formConfig.server_url" placeholder="默认 https://api.day.app（支持自建 Bark Server）" />
          </n-form-item>
          <n-form-item label="消息分组名">
            <n-input v-model:value="formConfig.group" placeholder="ZeroPanel" />
          </n-form-item>
        </template>

        <!-- 7. ServerChan -->
        <template v-else-if="formType === 'serverchan'">
          <n-form-item label="SendKey">
            <n-input
              v-model:value="formSecrets.sendkey"
              type="password"
              show-password-on="click"
              :placeholder="secretPlaceholder('sendkey', 'SCT... (Turbo版) 或 sctp... (Server酱³)')"
            />
          </n-form-item>
        </template>

        <!-- 8. Gotify -->
        <template v-else-if="formType === 'gotify'">
          <n-form-item label="Gotify 地址">
            <n-input v-model:value="formConfig.server_url" placeholder="https://push.example.com" />
          </n-form-item>
          <n-form-item label="App Token">
            <n-input
              v-model:value="formSecrets.app_token"
              type="password"
              show-password-on="click"
              :placeholder="secretPlaceholder('app_token', 'Gotify Application Token')"
            />
          </n-form-item>
        </template>

        <!-- 9. SMTP -->
        <template v-else-if="formType === 'smtp'">
          <n-form-item label="SMTP 服务器">
            <div class="zp-form-inline-row">
              <n-input v-model:value="formConfig.host" placeholder="如 smtp.qq.com / smtp.feishu.cn" />
              <n-input v-model:value="formConfig.port" class="zp-flex-fixed" style="width: 95px" placeholder="465" />
              <n-select
                v-model:value="formConfig.tls_mode"
                class="zp-flex-fixed"
                style="width: 135px"
                :options="[
                  { label: 'SSL/TLS (465)', value: 'ssl' },
                  { label: 'STARTTLS (587)', value: 'starttls' },
                  { label: '无加密 (25)', value: 'none' }
                ]"
              />
            </div>
          </n-form-item>
          <n-form-item label="登录账号">
            <n-input v-model:value="formConfig.username" placeholder="如 alert@example.com" />
          </n-form-item>
          <n-form-item label="密码 / 授权码">
            <n-input
              v-model:value="formSecrets.password"
              type="password"
              show-password-on="click"
              :placeholder="secretPlaceholder('password', 'SMTP 密码或客户端专用授权码')"
            />
          </n-form-item>
          <n-form-item label="发件人 (From)">
            <n-input v-model:value="formConfig.from" placeholder="如 ZeroPanel <alert@example.com>" />
          </n-form-item>
          <n-form-item label="收件人邮箱 (To)">
            <n-input v-model:value="formConfig.to" placeholder="多个收件人请用英文逗号分隔" />
          </n-form-item>
        </template>

        <!-- 10. Generic Webhook -->
        <template v-else>
          <n-form-item label="Webhook URL">
            <n-input
              v-model:value="formSecrets.webhook_url"
              type="password"
              show-password-on="click"
              :placeholder="secretPlaceholder('webhook_url', 'https://hooks.example.com/zeropanel')"
            />
          </n-form-item>
          <n-form-item label="HMAC 签名密钥">
            <n-input
              v-model:value="formSecrets.secret"
              type="password"
              show-password-on="click"
              :placeholder="secretPlaceholder('secret', '选填：生成 X-ZeroPanel-Signature 请求头')"
            />
          </n-form-item>
          <n-form-item label="自定义请求头">
            <n-input
              v-model:value="formConfig.headers_json"
              placeholder='选填 JSON，如 {"Authorization": "Bearer xxx"}'
            />
          </n-form-item>
          <n-form-item label="自定义 JSON 体">
            <div style="width: 100%">
              <n-space :size="6" style="margin-bottom: 6px">
                <n-button size="tiny" secondary @click="fillWebhookPreset('default')">标准默认结构</n-button>
                <n-button size="tiny" secondary @click="fillWebhookPreset('pushplus')">PushPlus 预设</n-button>
                <n-button size="tiny" secondary @click="fillWebhookPreset('ntfy')">ntfy / 通用预设</n-button>
              </n-space>
              <n-input
                v-model:value="formConfig.webhook_body_template"
                type="textarea"
                :rows="5"
                style="font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px"
                placeholder='留空使用标准 JSON；支持 {{.RenderedTitle}}、{{.Body}}、{{.Markdown}}、{{.Plain}}、{{.Hostname}}、{{.Timestamp}}（自动安全转义换行与双引号）'
              />
            </div>
          </n-form-item>
        </template>

        <n-form-item label="渠道专属格式">
          <div style="width: 100%">
            <n-space align="center">
              <n-switch v-model:value="formCustomFormat" size="small" />
              <span style="font-size: 13px">
                {{ formCustomFormat ? '使用当前渠道独立模板（如附带钉钉/飞书安全关键词）' : '继承全局「告警消息格式」模板' }}
              </span>
            </n-space>
            <div v-if="formCustomFormat" style="margin-top: 10px">
              <n-space vertical :size="8" style="width: 100%">
                <n-input
                  v-model:value="formConfig.title_template"
                  placeholder="渠道专属标题模板，如：[监控告警] {{.Title}}（留空继承全局标题）"
                />
                <n-input
                  v-model:value="formConfig.body_template"
                  type="textarea"
                  :rows="4"
                  style="font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px"
                  placeholder="渠道专属正文模板，支持 {{.Badge}} {{.Title}} {{.NodeDisplay}} {{.Time}} {{.Body}}（留空继承全局正文）"
                />
              </n-space>
            </div>
          </div>
        </n-form-item>

        <n-form-item label="订阅告警范围">
          <n-space vertical :size="8" style="width: 100%">
            <n-space align="center">
              <n-switch v-model:value="formSubscribeAll" size="small" />
              <span style="font-size: 13px">接收全部类别告警事件（推荐）</span>
            </n-space>
            <n-checkbox-group v-if="!formSubscribeAll" v-model:value="formEvents">
              <n-space>
                <n-checkbox v-for="ev in EVENT_CATEGORIES" :key="ev.value" :value="ev.value" :label="ev.label" />
              </n-space>
            </n-checkbox-group>
          </n-space>
        </n-form-item>

        <n-space justify="end">
          <n-button @click="showChannelModal = false">取消</n-button>
          <n-button type="primary" :loading="savingChannel" attr-type="submit">
            {{ editingId ? '保存修改' : '添加渠道' }}
          </n-button>
        </n-space>
      </n-form>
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

.channel-type-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(185px, 1fr));
  gap: 8px;
}

.channel-chip {
  text-align: left;
  padding: 8px 11px;
  border-radius: 9px;
  border: 1px solid var(--zp-border-strong);
  background: var(--zp-bg-surface);
  cursor: pointer;
  transition: border-color 0.15s ease, background 0.15s ease, box-shadow 0.15s ease;
}

.channel-chip:hover {
  border-color: var(--zp-accent);
}

.channel-chip.is-active {
  border-color: var(--zp-accent);
  background: var(--zp-accent-soft);
  box-shadow: 0 0 0 1px var(--zp-accent) inset;
}

.channel-chip-title {
  font-size: 12.5px;
  font-weight: 600;
  color: var(--zp-text-primary);
}

.channel-chip.is-active .channel-chip-title {
  color: var(--zp-accent);
}

.channel-chip-desc {
  font-size: 11px;
  color: var(--zp-text-muted);
  margin-top: 2px;
  line-height: 1.3;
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
</style>
