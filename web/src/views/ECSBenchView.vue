<script setup lang="ts">
import { ref, computed, onMounted, onUnmounted, nextTick } from 'vue'
import {
  NCard,
  NGrid,
  NGi,
  NSpace,
  NButton,
  NTag,
  NSelect,
  NSwitch,
  NInput,
  NInputNumber,
  NProgress,
  NTabs,
  NTabPane,
  NModal,
  NPopconfirm,
  NAlert,
  useMessage
} from 'naive-ui'
import {
  apiRequest,
  ApiError,
  type ECSStatusResponse,
  type ECSRunOptions,
  type ECSFullReport,
  type ECSReportBrief,
  type TaskRecordItem
} from '../api'
import PageHeader from '../components/PageHeader.vue'
import ZpIcon from '../components/ZpIcon.vue'
import ChinaPingMapCard from '../components/ChinaPingMapCard.vue'

const emit = defineEmits<{
  (e: 'open-store'): void
  (e: 'open-module', tab: string): void
  (e: 'plugins-changed'): void
}>()

const message = useMessage()

const loading = ref(false)
const status = ref<ECSStatusResponse>({
  installed: false,
  version: '',
  bin_path: '',
  arch_target: '',
  supported: true,
  running: false,
  active_task_id: '',
  reports: [],
  latest_report: null
})

const installMirror = ref<'auto' | 'cdn' | 'github'>('auto')
const showAdvancedOpts = ref(false)
const startingRun = ref(false)
const cancellingRun = ref(false)

const runOpts = ref<ECSRunOptions>({
  preset: 'quick',
  basic: true,
  cpu: true,
  cpu_method: 'sysbench',
  cpu_thread: 'multi',
  memory: true,
  memory_method: 'dd',
  disk: true,
  disk_method: 'dd',
  ut: true,
  ip_version: 'auto',
  security: true,
  email: true,
  backtrace: true,
  nt3: false,
  nt3_location: 'GZ',
  nt3_type: 'ipv4',
  speed: false,
  sp_num: 2,
  ping: false,
  upload: false
})

interface PresetCardMeta {
  key: 'quick' | 'full' | 'network' | 'hardware'
  title: string
  badge: string
  desc: string
}

const PRESET_CARDS: PresetCardMeta[] = [
  {
    key: 'quick',
    title: '极速综合体检',
    badge: '约 45 秒 · 省流量',
    desc: '覆盖硬件基础、CPU 算力、快速磁盘 IO、流媒体/AI 解锁、IP 欺诈风控与回程概览，跳过大流量测速。'
  },
  {
    key: 'full',
    title: '全量深度融合测评',
    badge: '约 3–5 分钟 · 全维度',
    desc: '完整运行 Sysbench 多核、Stream 内存、FIO 4K/1M 随机读写、全平台解锁、IP 质量、三网回程带宽与全国 Ping 延迟热力地图。'
  },
  {
    key: 'network',
    title: '网络 · 解锁 · IP 纯净度专项',
    badge: '约 1 分钟 · 生产零压测',
    desc: '跳过 CPU 与磁盘重负载压测，专注检测流媒体/AI 解锁、IP 欺诈分、25 邮件端口、三网回程测速与全国 Ping 延迟地图。'
  },
  {
    key: 'hardware',
    title: '纯硬件算力与 FIO 磁盘压测',
    badge: '约 90 秒 · 内网可用',
    desc: '专注处理器单/多核跑分、内存吞吐与 FIO 多块大小随机读写 IOPS 分级，不发起外部网络探测。'
  }
]

function selectPreset(preset: PresetCardMeta['key']) {
  const keepUpload = runOpts.value.upload
  if (preset === 'quick') {
    runOpts.value = {
      preset: 'quick',
      basic: true,
      cpu: true,
      cpu_method: 'sysbench',
      cpu_thread: 'multi',
      memory: true,
      memory_method: 'dd',
      disk: true,
      disk_method: 'dd',
      ut: true,
      ip_version: 'auto',
      security: true,
      email: true,
      backtrace: true,
      nt3: false,
      nt3_location: 'GZ',
      nt3_type: 'ipv4',
      speed: false,
      sp_num: 1,
      ping: false,
      upload: keepUpload
    }
  } else if (preset === 'full') {
    runOpts.value = {
      preset: 'full',
      basic: true,
      cpu: true,
      cpu_method: 'sysbench',
      cpu_thread: 'multi',
      memory: true,
      memory_method: 'stream',
      disk: true,
      disk_method: 'fio',
      ut: true,
      ip_version: 'auto',
      security: true,
      email: true,
      backtrace: true,
      nt3: true,
      nt3_location: 'GZ',
      nt3_type: 'ipv4',
      speed: true,
      sp_num: 2,
      ping: true,
      upload: keepUpload
    }
  } else if (preset === 'network') {
    runOpts.value = {
      preset: 'network',
      basic: true,
      cpu: false,
      cpu_method: 'sysbench',
      cpu_thread: 'multi',
      memory: false,
      memory_method: 'stream',
      disk: false,
      disk_method: 'fio',
      ut: true,
      ip_version: 'auto',
      security: true,
      email: true,
      backtrace: true,
      nt3: true,
      nt3_location: 'ALL',
      nt3_type: 'ipv4',
      speed: true,
      sp_num: 2,
      ping: true,
      upload: keepUpload
    }
  } else {
    runOpts.value = {
      preset: 'hardware',
      basic: true,
      cpu: true,
      cpu_method: 'sysbench',
      cpu_thread: 'multi',
      memory: true,
      memory_method: 'stream',
      disk: true,
      disk_method: 'fio',
      ut: false,
      ip_version: 'auto',
      security: false,
      email: false,
      backtrace: false,
      nt3: false,
      nt3_location: 'GZ',
      nt3_type: 'ipv4',
      speed: false,
      sp_num: 1,
      ping: false,
      upload: keepUpload
    }
  }
}

function markCustomIfEdited() {
  runOpts.value.preset = 'custom'
}

// Active Report Display State
const activeReport = ref<ECSFullReport | null>(null)
const selectedReportId = ref<number | null>(null)
const loadingReport = ref(false)
const reportTab = ref<'insights' | 'sections' | 'raw'>('insights')
const activeSectionId = ref<string>('')

// Live Task Polling (for install / uninstall / benchmark execution)
type ECSTaskKind = 'install' | 'uninstall' | 'benchmark'
const watchedTask = ref<TaskRecordItem | null>(null)
const watchedTaskFallbackKind = ref<ECSTaskKind>('benchmark')
const watchedLogs = ref('')
const logViewerRef = ref<HTMLElement | null>(null)
let pollTimer: number | undefined

function resolveTaskKind(taskType: string, fallback: ECSTaskKind): ECSTaskKind {
  if (taskType === 'install' || taskType === 'ecs.install') return 'install'
  if (taskType === 'uninstall' || taskType === 'ecs.uninstall') return 'uninstall'
  if (taskType === 'benchmark' || taskType.startsWith('ecs.run.')) return 'benchmark'
  return fallback
}

const watchedTaskKind = computed<ECSTaskKind | null>(() => {
  if (!watchedTask.value) return null
  return resolveTaskKind(watchedTask.value.type || '', watchedTaskFallbackKind.value)
})

// External Report Paste & Interpret Modal
const showImportModal = ref(false)
const importRawText = ref('')
const importSaveToHistory = ref(true)
const analyzingExternal = ref(false)

async function fetchStatus(keepCurrentReport = false) {
  loading.value = true
  try {
    const res = await apiRequest<ECSStatusResponse>('/nodes/local/ecs/status')
    status.value = res
    if (!keepCurrentReport || !activeReport.value) {
      if (res.latest_report) {
        setDisplayedReport(res.latest_report)
      } else {
        activeReport.value = null
        selectedReportId.value = null
      }
    }
    if (res.running && res.active_task_id && res.active_task_id !== 'starting' && !pollTimer) {
      watchTask(res.active_task_id, 'benchmark')
    }
  } catch (err: any) {
    message.error(err?.message || '获取融合怪插件状态失败')
  } finally {
    loading.value = false
  }
}

function setDisplayedReport(rep: ECSFullReport) {
  activeReport.value = rep
  selectedReportId.value = rep.id || null
  const secs = rep.analysis?.sections || []
  activeSectionId.value = secs[0]?.id || ''
}

async function onSelectHistoryReport(id: number) {
  if (!id || id === activeReport.value?.id) return
  loadingReport.value = true
  try {
    const res = await apiRequest<{ report: ECSFullReport }>(`/nodes/local/ecs/reports/${id}`)
    if (res.report) {
      setDisplayedReport(res.report)
    }
  } catch (err: any) {
    message.error(err?.message || '加载历史报告失败')
  } finally {
    loadingReport.value = false
  }
}

async function deleteCurrentReport() {
  const id = activeReport.value?.id
  if (!id) return
  try {
    await apiRequest(`/nodes/local/ecs/reports/${id}`, { method: 'DELETE' })
    message.success('已删除该历史测评报告')
    activeReport.value = null
    await fetchStatus(false)
  } catch (err: any) {
    message.error(err?.message || '删除报告失败')
  }
}

function watchTask(taskId: string, kind: ECSTaskKind) {
  if (pollTimer) {
    window.clearInterval(pollTimer)
    pollTimer = undefined
  }
  watchedTaskFallbackKind.value = kind
  watchedTask.value = {
    id: taskId,
    type: kind,
    status: 'running',
    progress: 8,
    error_msg: '',
    created_at: '',
    updated_at: ''
  }
  if (!watchedLogs.value) {
    watchedLogs.value = '>>> 任务已启动，正在等待实时流输出...\n'
  }

  const poll = async () => {
    try {
      const res = await apiRequest<{ task: TaskRecordItem; logs: string }>(`/tasks/${taskId}`)
      watchedTask.value = res.task
      if (res.logs) {
        watchedLogs.value = res.logs
      }
      nextTick(() => {
        if (logViewerRef.value) {
          logViewerRef.value.scrollTop = logViewerRef.value.scrollHeight
        }
      })

      if (res.task.status === 'success' || res.task.status === 'failed' || res.task.status === 'interrupted') {
        if (pollTimer) window.clearInterval(pollTimer)
        pollTimer = undefined

        const resolvedKind = resolveTaskKind(res.task.type || '', kind)
        if (res.task.status === 'success') {
          if (resolvedKind === 'install') {
            message.success('融合怪 (goecs) 测评引擎安装成功')
            emit('plugins-changed')
          } else if (resolvedKind === 'uninstall') {
            message.success('融合怪插件已卸载')
            emit('plugins-changed')
          } else {
            message.success('测评完成！已生成智能诊断解读报告')
            reportTab.value = 'insights'
          }
          watchedTask.value = null
          await fetchStatus(false)
        } else {
          message.warning(res.task.error_msg || '任务未完成或已中止')
          watchedTask.value = null
          await fetchStatus(true)
        }
      }
    } catch {
      // ignore transient network poll error
    }
  }
  poll()
  pollTimer = window.setInterval(poll, 1200)
}

async function installEngine() {
  watchedLogs.value = ''
  try {
    const res = await apiRequest<{ task_id: string }>('/nodes/local/ecs/install', {
      method: 'POST',
      body: JSON.stringify({ mirror: installMirror.value })
    })
    watchTask(res.task_id, 'install')
  } catch (err: any) {
    message.error(err?.message || '提交安装任务失败')
  }
}

async function uninstallEngine() {
  watchedLogs.value = ''
  try {
    const res = await apiRequest<{ task_id: string }>('/nodes/local/ecs', {
      method: 'DELETE'
    })
    watchTask(res.task_id, 'uninstall')
  } catch (err: any) {
    message.error(err?.message || '提交卸载任务失败')
  }
}

async function startBenchmark() {
  startingRun.value = true
  watchedLogs.value = ''
  try {
    const res = await apiRequest<{ task_id: string }>('/nodes/local/ecs/run', {
      method: 'POST',
      body: JSON.stringify(runOpts.value)
    })
    status.value.running = true
    status.value.active_task_id = res.task_id
    watchTask(res.task_id, 'benchmark')
  } catch (err: any) {
    if (err instanceof ApiError && err.status === 409 && err.detail?.task_id) {
      message.info('已连接至当前正在执行的测评任务')
      watchTask(String(err.detail.task_id), 'benchmark')
      return
    }
    message.error(err?.message || '启动测评失败')
  } finally {
    startingRun.value = false
  }
}

async function cancelBenchmark() {
  cancellingRun.value = true
  try {
    await apiRequest('/nodes/local/ecs/cancel', { method: 'POST' })
    message.info('已发送中止指令，正在清理临时测试文件...')
  } catch (err: any) {
    message.error(err?.message || '中止任务失败')
  } finally {
    cancellingRun.value = false
  }
}

async function submitExternalReport() {
  if (importRawText.value.trim().length < 20) {
    message.warning('请粘贴完整的融合怪 (goecs / ecs.sh) 终端输出内容')
    return
  }
  analyzingExternal.value = true
  try {
    const res = await apiRequest<{
      analysis: ECSFullReport['analysis']
      raw_output: string
      saved?: ECSFullReport | null
    }>('/nodes/local/ecs/analyze', {
      method: 'POST',
      body: JSON.stringify({
        raw_output: importRawText.value,
        save: importSaveToHistory.value
      })
    })
    showImportModal.value = false
    importRawText.value = ''
    reportTab.value = 'insights'
    if (res.saved) {
      await fetchStatus(true)
      setDisplayedReport(res.saved)
      message.success('外部报告解读完成并已存入历史记录')
    } else {
      setDisplayedReport({
        id: 0,
        preset: 'import',
        options_json: '{}',
        duration_sec: res.analysis.elapsed_sec || 0,
        overall_score: res.analysis.overall_score,
        grade: res.analysis.grade,
        headline: res.analysis.headline,
        share_url: res.analysis.share_url,
        created_at: new Date().toISOString(),
        options: runOpts.value,
        analysis: res.analysis,
        raw_output: res.raw_output
      })
      message.success('外部报告智能解读完成')
    }
  } catch (err: any) {
    message.error(err?.message || '解析报告失败')
  } finally {
    analyzingExternal.value = false
  }
}

function presetLabel(p: string): string {
  const map: Record<string, string> = {
    quick: '极速体检',
    full: '全量测评',
    network: '网络/解锁专项',
    hardware: '硬件/IO压测',
    custom: '自定义测评',
    import: '外部导入'
  }
  return map[p] || p
}

function gradeTone(grade: string): { color: string; bg: string; tagType: 'success' | 'info' | 'warning' | 'error' } {
  switch (grade) {
    case 'S':
      return { color: '#10b981', bg: 'rgba(16, 185, 129, 0.14)', tagType: 'success' }
    case 'A':
      return { color: '#6366f1', bg: 'rgba(99, 102, 241, 0.14)', tagType: 'info' }
    case 'B':
      return { color: '#f59e0b', bg: 'rgba(245, 158, 11, 0.14)', tagType: 'warning' }
    default:
      return { color: '#ef4444', bg: 'rgba(239, 68, 68, 0.14)', tagType: 'error' }
  }
}

function scoreColor(score: number): string {
  if (score >= 86) return '#10b981'
  if (score >= 74) return '#6366f1'
  if (score >= 60) return '#f59e0b'
  return '#ef4444'
}

function fraudColor(fraud: number): string {
  if (fraud <= 25) return '#10b981'
  if (fraud <= 60) return '#f59e0b'
  return '#ef4444'
}

function formatMBs(mbs: number): string {
  if (!mbs || mbs <= 0) return '-'
  if (mbs >= 1024) return `${(mbs / 1024).toFixed(2)} GB/s`
  return `${mbs.toFixed(1)} MB/s`
}

function formatIOPS(iops: number): string {
  if (!iops || iops <= 0) return '-'
  if (iops >= 1000) return `${(iops / 1000).toFixed(1)}k IOPS`
  return `${Math.round(iops)} IOPS`
}

const historyOptions = computed(() =>
  (status.value.reports || []).map((r: ECSReportBrief) => ({
    label: `#${r.id} · ${r.grade}级 (${r.overall_score}分) · ${presetLabel(r.preset)} · ${new Date(r.created_at).toLocaleString()}`,
    value: r.id
  }))
)

const currentSection = computed(() => {
  const secs = activeReport.value?.analysis?.sections || []
  return secs.find((s) => s.id === activeSectionId.value) || secs[0] || null
})

function copyMarkdownSummary() {
  const rep = activeReport.value
  if (!rep) return
  const a = rep.analysis
  const lines: string[] = [
    `## 主机融合测评智能解读报告 (${a.grade} 级 · ${a.overall_score}/100 分)`,
    `> **画像摘要**：${a.headline}`,
    `> **测评时间**：${new Date(rep.created_at).toLocaleString()} · **模式**：${presetLabel(rep.preset)}`,
    '',
    `### 适用场景`,
    a.suitable_scenarios.map((s) => `- ${s}`).join('\n'),
    '',
    `### 分项评分`,
    ...a.dimensions.map((d) => `- **${d.label}**：${d.score} 分（${d.summary}）`),
    '',
    `### 核心亮点`,
    ...(a.highlights || []).map((h) => `- ${h}`)
  ]
  if (a.warnings?.length) {
    lines.push('', '### 风险与短板提示', ...a.warnings.map((w) => `- ⚠️ ${w}`))
  }
  if (a.recommendations?.length) {
    lines.push('', '### 调优与部署建议', ...a.recommendations.map((r) => `- 💡 ${r}`))
  }
  navigator.clipboard?.writeText(lines.join('\n'))
  message.success('Markdown 智能解读摘要已复制到剪贴板')
}

function copyRawOutput() {
  if (!activeReport.value?.raw_output) return
  navigator.clipboard?.writeText(activeReport.value.raw_output)
  message.success('原始测评报告已复制')
}

function downloadRawTxt() {
  const rep = activeReport.value
  if (!rep?.raw_output) return
  const blob = new Blob([rep.raw_output], { type: 'text/plain;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = `zeropanel-ecs-report-${rep.id || 'import'}.txt`
  link.click()
  URL.revokeObjectURL(url)
}

async function jumpToNetOpt() {
  try {
    await apiRequest('/nodes/local/netopt/install', {
      method: 'POST',
      body: JSON.stringify({})
    })
    emit('plugins-changed')
  } catch {
    // ignore and navigate
  }
  emit('open-module', 'netopt')
}

onMounted(() => {
  fetchStatus(false)
})

onUnmounted(() => {
  if (pollTimer) {
    window.clearInterval(pollTimer)
    pollTimer = undefined
  }
})
</script>

<template>
  <div class="zp-page">
    <PageHeader
      icon="sparkles"
      tone="amber"
      title="融合怪主机综合测评与智能解读"
      subtitle="集成 oneclickvirt/ecs (goecs) 零依赖全栈测评套件，一键完成硬件算力、FIO 存储、流媒体/AI 解锁、IP 欺诈分与三网回程诊断解读"
    >
      <template #actions>
        <n-space :size="8">
          <n-button size="small" secondary @click="showImportModal = true">
            粘贴外部报告解读
          </n-button>
          <n-button
            v-if="status.installed"
            size="small"
            quaternary
            :disabled="Boolean(watchedTask)"
            @click="installEngine"
          >
            更新 goecs 引擎
          </n-button>
          <n-popconfirm v-if="status.installed" @positive-click="uninstallEngine">
            <template #trigger>
              <n-button size="small" type="error" quaternary :disabled="Boolean(watchedTask)">卸载插件</n-button>
            </template>
            确认从当前节点卸载 goecs 二进制？（历史测评解读报告仍会保留）
          </n-popconfirm>
        </n-space>
      </template>
    </PageHeader>

    <!-- 1. Not Installed Onboarding Banner -->
    <n-card v-if="!status.installed && !watchedTask" size="small" class="ecs-onboard-card">
      <div class="ecs-onboard-row">
        <div class="ecs-onboard-info">
          <div class="ecs-onboard-title">
            <span>当前节点尚未安装 <code>goecs</code> 测评引擎</span>
            <n-tag size="tiny" type="info" :bordered="false">{{ status.arch_target || '自动识别架构' }}</n-tag>
          </div>
          <div class="ecs-onboard-desc">
            安装过程仅需数秒，自动拉取 <code>oneclickvirt/ecs</code> 官方预编译单文件并强制校验 <code>checksums.txt</code> SHA-256 指纹，不污染系统软件包环境。即使暂不安装，也可点击右上角「粘贴外部报告解读」直接分析任意融合怪测评文本。
          </div>
        </div>

        <n-space align="center" :size="8">
          <n-select
            v-model:value="installMirror"
            size="small"
            style="width: 195px"
            :options="[
              { label: '自动优选 (GitHub + 国内 CDN)', value: 'auto' },
              { label: '优先国内 CDN 加速镜像', value: 'cdn' },
              { label: '仅 GitHub 官方 Release', value: 'github' }
            ]"
          />
          <n-button type="primary" size="small" :disabled="!status.supported" @click="installEngine">
            一键安装融合怪引擎
          </n-button>
        </n-space>
      </div>
    </n-card>

    <!-- 2. Live Execution / Installation Terminal Stream Card -->
    <n-card v-if="watchedTask" size="small" class="ecs-live-card">
      <div class="ecs-live-head">
        <div class="ecs-live-title">
          <span class="ecs-pulse-dot" />
          <strong>
            {{
              watchedTaskKind === 'install'
                ? '正在下载并校验安装 goecs 引擎...'
                : watchedTaskKind === 'uninstall'
                  ? '正在卸载 goecs 插件...'
                  : '正在执行主机融合测评与实时采集...'
            }}
          </strong>
          <n-tag size="tiny" type="info" :bordered="false" class="zp-tabular">{{ watchedTask.progress }}%</n-tag>
        </div>

        <n-button
          v-if="watchedTaskKind === 'benchmark'"
          size="tiny"
          type="error"
          secondary
          :loading="cancellingRun"
          @click="cancelBenchmark"
        >
          中止测评
        </n-button>
      </div>

      <n-progress
        type="line"
        :percentage="watchedTask.progress"
        :show-indicator="false"
        processing
        style="margin: 10px 0"
      />

      <pre ref="logViewerRef" class="zp-log-viewer ecs-live-log">{{ watchedLogs }}</pre>
    </n-card>

    <!-- 3. Benchmark Preset Launcher Card (when installed & idle) -->
    <n-card v-if="status.installed && !watchedTask" size="small">
      <div class="ecs-launcher-top">
        <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap">
          <strong style="font-size: 13.5px">发起新测评</strong>
          <n-tag size="tiny" type="success" :bordered="false">
            goecs {{ status.version ? `v${status.version}` : '已就绪' }}
          </n-tag>
          <span style="font-size: 12px; color: var(--zp-text-muted)">
            默认关闭结果上传外发（隐私保护），临时压测文件在任务结束或中止后自动销毁
          </span>
        </div>

        <n-space align="center" :size="10">
          <n-button text size="tiny" type="primary" @click="showAdvancedOpts = !showAdvancedOpts">
            {{ showAdvancedOpts ? '收起参数定制' : '高级模块与参数定制' }}
          </n-button>
          <n-button type="primary" size="small" :loading="startingRun" @click="startBenchmark">
            立即开始测评
          </n-button>
        </n-space>
      </div>

      <div class="ecs-preset-grid">
        <button
          v-for="item in PRESET_CARDS"
          :key="item.key"
          type="button"
          class="ecs-preset-card"
          :class="{ 'is-active': runOpts.preset === item.key }"
          @click="selectPreset(item.key)"
        >
          <div class="ecs-preset-head">
            <span class="ecs-preset-title">{{ item.title }}</span>
            <span class="ecs-preset-badge">{{ item.badge }}</span>
          </div>
          <div class="ecs-preset-desc">{{ item.desc }}</div>
        </button>
      </div>

      <!-- Expandable Fine-Grained goecs Flags -->
      <div v-if="showAdvancedOpts" class="ecs-adv-panel">
        <div class="ecs-adv-toggles">
          <label class="ecs-chk"><n-switch v-model:value="runOpts.basic" size="small" @update:value="markCustomIfEdited" /><span>基础硬件信息</span></label>
          <label class="ecs-chk"><n-switch v-model:value="runOpts.cpu" size="small" @update:value="markCustomIfEdited" /><span>CPU 算力压测</span></label>
          <label class="ecs-chk"><n-switch v-model:value="runOpts.memory" size="small" @update:value="markCustomIfEdited" /><span>内存吞吐测试</span></label>
          <label class="ecs-chk"><n-switch v-model:value="runOpts.disk" size="small" @update:value="markCustomIfEdited" /><span>磁盘 IO 压测</span></label>
          <label class="ecs-chk"><n-switch v-model:value="runOpts.ut" size="small" @update:value="markCustomIfEdited" /><span>流媒体与 AI 解锁</span></label>
          <label class="ecs-chk"><n-switch v-model:value="runOpts.security" size="small" @update:value="markCustomIfEdited" /><span>IP 质量与欺诈分</span></label>
          <label class="ecs-chk"><n-switch v-model:value="runOpts.email" size="small" @update:value="markCustomIfEdited" /><span>邮件 25 端口检测</span></label>
          <label class="ecs-chk"><n-switch v-model:value="runOpts.backtrace" size="small" @update:value="markCustomIfEdited" /><span>上游回程快速识别</span></label>
          <label
            class="ecs-chk"
            title="依赖 NextTrace 远端地理库 (LeoMoeAPI)；若遇到 websocket: bad handshake，面板将自动切换备用通道并在持续受阻时跳过 NT3 以免卡死"
          >
            <n-switch v-model:value="runOpts.nt3" size="small" @update:value="markCustomIfEdited" />
            <span>三网详细回程路由</span>
          </label>
          <label class="ecs-chk"><n-switch v-model:value="runOpts.speed" size="small" @update:value="markCustomIfEdited" /><span>三网上下行测速</span></label>
          <label class="ecs-chk"><n-switch v-model:value="runOpts.ping" size="small" @update:value="markCustomIfEdited" /><span>三网 Ping 延迟</span></label>
          <label class="ecs-chk"><n-switch v-model:value="runOpts.upload" size="small" /><span>上传生成公开分享短链</span></label>
        </div>

        <div class="ecs-adv-selects">
          <div class="ecs-adv-field">
            <span>CPU 算法 / 线程</span>
            <n-space :size="6">
              <n-select
                v-model:value="runOpts.cpu_method"
                size="tiny"
                style="width: 112px"
                :options="[
                  { label: 'Sysbench', value: 'sysbench' },
                  { label: 'Geekbench', value: 'geekbench' }
                ]"
                @update:value="markCustomIfEdited"
              />
              <n-select
                v-model:value="runOpts.cpu_thread"
                size="tiny"
                style="width: 96px"
                :options="[
                  { label: '多核压测', value: 'multi' },
                  { label: '仅单核', value: 'single' }
                ]"
                @update:value="markCustomIfEdited"
              />
            </n-space>
          </div>

          <div class="ecs-adv-field">
            <span>内存 / 磁盘压测方法</span>
            <n-space :size="6">
              <n-select
                v-model:value="runOpts.memory_method"
                size="tiny"
                style="width: 108px"
                :options="[
                  { label: 'Stream', value: 'stream' },
                  { label: 'Sysbench', value: 'sysbench' },
                  { label: 'DD 快速', value: 'dd' }
                ]"
                @update:value="markCustomIfEdited"
              />
              <n-select
                v-model:value="runOpts.disk_method"
                size="tiny"
                style="width: 116px"
                :options="[
                  { label: 'FIO 多队列', value: 'fio' },
                  { label: 'DD 顺序读写', value: 'dd' }
                ]"
                @update:value="markCustomIfEdited"
              />
            </n-space>
          </div>

          <div class="ecs-adv-field">
            <span>三网回程目标城市</span>
            <n-select
              v-model:value="runOpts.nt3_location"
              size="tiny"
              style="width: 138px"
              :options="[
                { label: '广州 (GZ)', value: 'GZ' },
                { label: '上海 (SH)', value: 'SH' },
                { label: '北京 (BJ)', value: 'BJ' },
                { label: '成都 (CD)', value: 'CD' },
                { label: '全国四地 (ALL)', value: 'ALL' }
              ]"
              @update:value="markCustomIfEdited"
            />
          </div>

          <div class="ecs-adv-field">
            <span>每网测速节点数</span>
            <n-input-number
              v-model:value="runOpts.sp_num"
              size="tiny"
              :min="1"
              :max="4"
              style="width: 88px"
              @update:value="markCustomIfEdited"
            />
          </div>
        </div>
      </div>
    </n-card>

    <!-- 4. Diagnostic Report & Smart Interpretation Workspace -->
    <template v-if="activeReport">
      <n-card size="small">
        <!-- History Switcher & Export Toolbar -->
        <div class="ecs-report-bar">
          <n-space align="center" :size="8" wrap>
            <span style="font-size: 12.5px; font-weight: 600">测评报告档案：</span>
            <n-select
              v-if="historyOptions.length > 0"
              :value="selectedReportId"
              size="small"
              style="width: 340px; max-width: 82vw"
              :loading="loadingReport"
              :options="historyOptions"
              @update:value="onSelectHistoryReport"
            />
            <n-tag v-else size="small" type="info" :bordered="false">外部粘贴临时解读</n-tag>
            <n-tag v-if="activeReport.duration_sec > 0" size="tiny" :bordered="false" class="zp-tabular">
              耗时 {{ activeReport.duration_sec }}s
            </n-tag>
          </n-space>

          <n-space :size="6" wrap>
            <n-button size="tiny" type="primary" secondary @click="copyMarkdownSummary">
              复制 Markdown 解读摘要
            </n-button>
            <n-button size="tiny" secondary @click="downloadRawTxt">
              导出原始报告 (.txt)
            </n-button>
            <n-popconfirm v-if="activeReport.id > 0" @positive-click="deleteCurrentReport">
              <template #trigger>
                <n-button size="tiny" type="error" quaternary>删除</n-button>
              </template>
              确认删除这份历史测评报告？
            </n-popconfirm>
          </n-space>
        </div>

        <n-tabs v-model:value="reportTab" type="line" animated>
          <!-- TAB A: SMART DIAGNOSTIC INTERPRETATION -->
          <n-tab-pane name="insights" tab="✨ 智能诊断解读">
            <n-space vertical :size="14">
              <!-- Executive Grade Hero -->
              <div class="ecs-hero-panel">
                <div class="ecs-grade-box">
                  <div
                    class="ecs-grade-orb"
                    :style="{
                      color: gradeTone(activeReport.analysis.grade).color,
                      background: gradeTone(activeReport.analysis.grade).bg,
                      borderColor: gradeTone(activeReport.analysis.grade).color
                    }"
                  >
                    <span class="ecs-grade-letter">{{ activeReport.analysis.grade }}</span>
                    <span class="ecs-grade-score zp-tabular">{{ activeReport.analysis.overall_score }} 分</span>
                  </div>
                </div>

                <div class="ecs-hero-summary">
                  <div class="ecs-hero-headline">{{ activeReport.analysis.headline }}</div>
                  <div class="ecs-scenario-row">
                    <span class="ecs-scenario-label">推荐承载场景：</span>
                    <span
                      v-for="sc in activeReport.analysis.suitable_scenarios"
                      :key="sc"
                      class="ecs-scenario-pill"
                    >
                      ✓ {{ sc }}
                    </span>
                  </div>

                  <!-- Dimension Bars -->
                  <div v-if="activeReport.analysis.dimensions?.length" class="ecs-dim-grid">
                    <div v-for="dim in activeReport.analysis.dimensions" :key="dim.key" class="ecs-dim-item">
                      <div class="ecs-dim-top">
                        <span class="ecs-dim-label">{{ dim.label }}</span>
                        <span class="ecs-dim-val zp-tabular" :style="{ color: scoreColor(dim.score) }">
                          {{ dim.score }} 分
                        </span>
                      </div>
                      <div class="ecs-dim-track">
                        <div
                          class="ecs-dim-fill"
                          :style="{ width: `${dim.score}%`, background: scoreColor(dim.score) }"
                        />
                      </div>
                      <div class="ecs-dim-sub">{{ dim.summary }}</div>
                    </div>
                  </div>
                </div>
              </div>

              <!-- 3-Column Highlights / Warnings / Tuning Advice -->
              <n-grid cols="1 m:3" responsive="screen" :x-gap="12" :y-gap="12">
                <n-gi>
                  <div class="ecs-verdict-card is-good">
                    <div class="ecs-verdict-title">🟢 核心优势亮点</div>
                    <ul class="ecs-bullet-list">
                      <li v-for="(hItem, idx) in activeReport.analysis.highlights" :key="idx">{{ hItem }}</li>
                    </ul>
                  </div>
                </n-gi>

                <n-gi>
                  <div class="ecs-verdict-card" :class="activeReport.analysis.warnings?.length ? 'is-warn' : 'is-clean'">
                    <div class="ecs-verdict-title">
                      {{ activeReport.analysis.warnings?.length ? '🟠 潜在瓶颈与风控预警' : '🛡️ 风险排查结论' }}
                    </div>
                    <ul v-if="activeReport.analysis.warnings?.length" class="ecs-bullet-list">
                      <li v-for="(wItem, idx) in activeReport.analysis.warnings" :key="idx">{{ wItem }}</li>
                    </ul>
                    <div v-else class="ecs-clean-note">
                      未检出虚拟化阉割、严重磁盘限速、高危黑名单或异常风控短板，各项测试均处于健康区间。
                    </div>
                  </div>
                </n-gi>

                <n-gi>
                  <div class="ecs-verdict-card is-tip">
                    <div class="ecs-verdict-title">🟣 面板联动与调优建议</div>
                    <ul class="ecs-bullet-list">
                      <li v-for="(rItem, idx) in activeReport.analysis.recommendations" :key="idx">{{ rItem }}</li>
                    </ul>
                  </div>
                </n-gi>
              </n-grid>

              <!-- Deep-Dive 2x2 Dimension Cards -->
              <n-grid cols="1 m:2" responsive="screen" :x-gap="13" :y-gap="13">
                <!-- Card 1: Hardware & CPU -->
                <n-gi>
                  <n-card size="small" title="处理器算力与虚拟化底座">
                    <template #header-extra>
                      <n-tag size="tiny" type="info" :bordered="false">
                        {{ activeReport.analysis.hardware.cpu_tier || '基础检测' }}
                      </n-tag>
                    </template>

                    <div class="ecs-kpi-strip" v-if="activeReport.analysis.hardware.single_score || activeReport.analysis.hardware.multi_score || activeReport.analysis.hardware.mem_read_mbs">
                      <div v-if="activeReport.analysis.hardware.single_score" class="ecs-kpi-box">
                        <span class="ecs-kpi-label">单核跑分 ({{ activeReport.analysis.hardware.bench_method }})</span>
                        <strong class="ecs-kpi-num zp-tabular">{{ activeReport.analysis.hardware.single_score }}</strong>
                      </div>
                      <div v-if="activeReport.analysis.hardware.multi_score" class="ecs-kpi-box">
                        <span class="ecs-kpi-label">多核并发总分</span>
                        <strong class="ecs-kpi-num zp-tabular">{{ activeReport.analysis.hardware.multi_score }}</strong>
                      </div>
                      <div v-if="activeReport.analysis.hardware.mem_read_mbs" class="ecs-kpi-box">
                        <span class="ecs-kpi-label">内存读 / 写带宽</span>
                        <strong class="ecs-kpi-num zp-tabular" style="font-size: 13.5px">
                          {{ formatMBs(activeReport.analysis.hardware.mem_read_mbs) }} / {{ formatMBs(activeReport.analysis.hardware.mem_write_mbs) }}
                        </strong>
                      </div>
                    </div>

                    <div class="ecs-kv-grid">
                      <div v-if="activeReport.analysis.hardware.cpu_model" class="ecs-kv">
                        <span>处理器型号</span>
                        <strong>{{ activeReport.analysis.hardware.cpu_model }}</strong>
                      </div>
                      <div v-if="activeReport.analysis.hardware.cpu_cores" class="ecs-kv">
                        <span>核心 / 主频</span>
                        <strong>{{ activeReport.analysis.hardware.cpu_cores }} {{ activeReport.analysis.hardware.cpu_freq ? `· ${activeReport.analysis.hardware.cpu_freq}` : '' }}</strong>
                      </div>
                      <div v-if="activeReport.analysis.hardware.virtualization" class="ecs-kv">
                        <span>虚拟化 / AES-NI</span>
                        <strong>{{ activeReport.analysis.hardware.virtualization }} · AES {{ activeReport.analysis.hardware.aes_ni || '-' }}</strong>
                      </div>
                      <div v-if="activeReport.analysis.hardware.memory" class="ecs-kv">
                        <span>物理内存 / Swap</span>
                        <strong>{{ activeReport.analysis.hardware.memory }} · Swap {{ activeReport.analysis.hardware.swap || '无' }}</strong>
                      </div>
                      <div v-if="activeReport.analysis.hardware.tcp_cc || activeReport.analysis.hardware.kernel" class="ecs-kv">
                        <span>内核 / TCP 拥塞算法</span>
                        <div style="display: flex; align-items: center; gap: 6px; flex-wrap: wrap; justify-content: flex-end">
                          <strong>{{ activeReport.analysis.hardware.kernel || '-' }} {{ activeReport.analysis.hardware.tcp_cc ? `(${activeReport.analysis.hardware.tcp_cc})` : '' }}</strong>
                          <n-button
                            v-if="activeReport.analysis.hardware.tcp_cc && !activeReport.analysis.hardware.tcp_cc.toLowerCase().includes('bbr')"
                            size="tiny"
                            type="primary"
                            secondary
                            @click="jumpToNetOpt"
                          >
                            ⚡ 去开启 BBR 调优
                          </n-button>
                        </div>
                      </div>
                      <div v-if="activeReport.analysis.hardware.asn || activeReport.analysis.hardware.location" class="ecs-kv">
                        <span>网络归属 / 位置</span>
                        <strong>{{ activeReport.analysis.hardware.asn || '-' }} {{ activeReport.analysis.hardware.location ? `· ${activeReport.analysis.hardware.location}` : '' }}</strong>
                      </div>
                    </div>

                    <div class="ecs-card-verdict">{{ activeReport.analysis.hardware.verdict }}</div>
                  </n-card>
                </n-gi>

                <!-- Card 2: Storage & FIO -->
                <n-gi>
                  <n-card size="small" title="磁盘随机 IOPS 与顺序吞吐解读">
                    <template #header-extra>
                      <n-tag
                        size="tiny"
                        :type="activeReport.analysis.storage.tested ? 'success' : 'default'"
                        :bordered="false"
                      >
                        {{ activeReport.analysis.storage.tested ? activeReport.analysis.storage.disk_tier : '本次未测磁盘' }}
                      </n-tag>
                    </template>

                    <template v-if="activeReport.analysis.storage.tested">
                      <div class="ecs-kpi-strip">
                        <div class="ecs-kpi-box">
                          <span class="ecs-kpi-label">4K 随机总吞吐</span>
                          <strong class="ecs-kpi-num zp-tabular">{{ formatMBs(activeReport.analysis.storage.rand_4k_mbs) }}</strong>
                        </div>
                        <div class="ecs-kpi-box">
                          <span class="ecs-kpi-label">4K 随机 IOPS</span>
                          <strong class="ecs-kpi-num zp-tabular">{{ formatIOPS(activeReport.analysis.storage.rand_4k_iops) }}</strong>
                        </div>
                        <div class="ecs-kpi-box">
                          <span class="ecs-kpi-label">大块顺序峰值</span>
                          <strong class="ecs-kpi-num zp-tabular">{{ formatMBs(activeReport.analysis.storage.seq_peak_mbs) }}</strong>
                        </div>
                      </div>

                      <table v-if="activeReport.analysis.storage.metrics?.length" class="ecs-mini-table zp-tabular">
                        <thead>
                          <tr>
                            <th>块大小</th>
                            <th>读取</th>
                            <th>写入</th>
                            <th>总吞吐</th>
                            <th>总 IOPS</th>
                          </tr>
                        </thead>
                        <tbody>
                          <tr v-for="m in activeReport.analysis.storage.metrics" :key="m.block_size">
                            <td><strong>{{ m.block_size }}</strong></td>
                            <td>{{ formatMBs(m.read_mbs) }}</td>
                            <td>{{ formatMBs(m.write_mbs) }}</td>
                            <td><strong>{{ formatMBs(m.total_mbs) }}</strong></td>
                            <td>{{ formatIOPS(m.total_iops) }}</td>
                          </tr>
                        </tbody>
                      </table>

                      <div class="ecs-card-verdict">{{ activeReport.analysis.storage.verdict }}</div>
                    </template>
                    <div v-else class="ecs-empty-hint">本次测评跳过了磁盘 IO 压测模块。</div>
                  </n-card>
                </n-gi>

                <!-- Card 3: Three-Network Return Route & Speedtest -->
                <n-gi>
                  <n-card size="small" title="三网回程线路等级与实测带宽">
                    <template #header-extra>
                      <n-tag
                        size="tiny"
                        :type="activeReport.analysis.network.route_tier?.includes('精品') ? 'success' : 'info'"
                        :bordered="false"
                      >
                        {{ activeReport.analysis.network.tested ? activeReport.analysis.network.route_tier : '本次未测回程' }}
                      </n-tag>
                    </template>

                    <template v-if="activeReport.analysis.network.tested">
                      <div v-if="activeReport.analysis.network.carriers?.length" class="ecs-carrier-list">
                        <div
                          v-for="c in activeReport.analysis.network.carriers"
                          :key="c.carrier"
                          class="ecs-carrier-row"
                        >
                          <div style="display: flex; align-items: center; gap: 8px">
                            <strong>{{ c.carrier }}</strong>
                            <n-tag
                              size="tiny"
                              :bordered="false"
                              :type="c.tier === 'premium' ? 'success' : c.tier === 'detour' ? 'warning' : 'info'"
                            >
                              {{ c.line }}
                            </n-tag>
                          </div>
                          <span class="ecs-carrier-tier">
                            {{ c.tier === 'premium' ? '★ 精品低延迟' : c.tier === 'detour' ? '绕行国际路由' : '常规骨干直连' }}
                          </span>
                        </div>
                      </div>

                      <div
                        v-if="activeReport.analysis.network.peak_up_mbps || activeReport.analysis.network.peak_down_mbps"
                        class="ecs-kpi-strip"
                        style="margin-top: 10px"
                      >
                        <div class="ecs-kpi-box">
                          <span class="ecs-kpi-label">峰值上行带宽</span>
                          <strong class="ecs-kpi-num zp-tabular">{{ activeReport.analysis.network.peak_up_mbps.toFixed(1) }} Mbps</strong>
                        </div>
                        <div class="ecs-kpi-box">
                          <span class="ecs-kpi-label">峰值下行带宽</span>
                          <strong class="ecs-kpi-num zp-tabular">{{ activeReport.analysis.network.peak_down_mbps.toFixed(1) }} Mbps</strong>
                        </div>
                        <div v-if="activeReport.analysis.network.china_latency_ms && activeReport.analysis.network.china_latency_ms > 0" class="ecs-kpi-box">
                          <span class="ecs-kpi-label">回程大陆均延</span>
                          <strong class="ecs-kpi-num zp-tabular">{{ activeReport.analysis.network.china_latency_ms.toFixed(0) }} ms</strong>
                        </div>
                        <div v-else-if="activeReport.analysis.network.china_ping_avg_ms && activeReport.analysis.network.china_ping_avg_ms > 0" class="ecs-kpi-box">
                          <span class="ecs-kpi-label">全国 Ping 均延</span>
                          <strong class="ecs-kpi-num zp-tabular">{{ activeReport.analysis.network.china_ping_avg_ms }} ms</strong>
                        </div>
                        <div v-else-if="activeReport.analysis.network.best_latency_ms > 0" class="ecs-kpi-box">
                          <span class="ecs-kpi-label">最近测速延迟</span>
                          <strong class="ecs-kpi-num zp-tabular">{{ activeReport.analysis.network.best_latency_ms.toFixed(1) }} ms</strong>
                        </div>
                      </div>

                      <div
                        v-if="
                          activeReport.analysis.network.upstream_transit ||
                          activeReport.analysis.network.china_up_peak_mbps ||
                          activeReport.analysis.network.china_ping_loss_pct
                        "
                        style="display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 6px"
                      >
                        <n-tag v-if="activeReport.analysis.network.upstream_transit" size="tiny" :bordered="false">
                          上游: {{ activeReport.analysis.network.upstream_transit }}
                        </n-tag>
                        <n-tag
                          v-if="activeReport.analysis.network.china_up_peak_mbps"
                          size="tiny"
                          :bordered="false"
                          :type="activeReport.analysis.network.china_up_peak_mbps < 20 ? 'warning' : 'success'"
                        >
                          回程大陆上行峰值: {{ activeReport.analysis.network.china_up_peak_mbps.toFixed(1) }} Mbps
                        </n-tag>
                        <n-tag
                          v-if="activeReport.analysis.network.china_ping_loss_pct !== undefined && activeReport.analysis.network.china_ping_loss_pct > 0"
                          size="tiny"
                          :bordered="false"
                          :type="activeReport.analysis.network.china_ping_loss_pct >= 15 ? 'error' : 'info'"
                        >
                          全国三网超时率: {{ activeReport.analysis.network.china_ping_loss_pct }}%
                        </n-tag>
                      </div>

                      <table v-if="activeReport.analysis.network.speed_nodes?.length" class="ecs-mini-table zp-tabular">
                        <thead>
                          <tr>
                            <th>测速节点</th>
                            <th>上行 (Tx)</th>
                            <th>下行 (Rx)</th>
                            <th>延迟</th>
                          </tr>
                        </thead>
                        <tbody>
                          <tr v-for="(sn, idx) in activeReport.analysis.network.speed_nodes.slice(0, 6)" :key="idx">
                            <td>{{ sn.node }}</td>
                            <td>{{ sn.upload }}</td>
                            <td>{{ sn.download }}</td>
                            <td>{{ sn.latency }}</td>
                          </tr>
                        </tbody>
                      </table>

                      <div class="ecs-card-verdict">{{ activeReport.analysis.network.verdict }}</div>
                    </template>
                    <div v-else class="ecs-empty-hint">本次测评跳过了三网回程路由与带宽测速模块。</div>
                  </n-card>
                </n-gi>

                <!-- Card 4: IP Purity, Port 25 & Streaming / AI Unlock Matrix -->
                <n-gi>
                  <n-card size="small" title="IP 风控纯净度 · 邮局 25 端口 · 流媒体/AI 解锁">
                    <template #header-extra>
                      <n-tag
                        v-if="activeReport.analysis.security.tested"
                        size="tiny"
                        :bordered="false"
                        :type="
                          activeReport.analysis.security.risk_level?.includes('纯净') ||
                          activeReport.analysis.security.risk_level?.includes('家宽')
                            ? 'success'
                            : activeReport.analysis.security.risk_level?.includes('高')
                              ? 'error'
                              : 'info'
                        "
                      >
                        {{ activeReport.analysis.security.risk_level }}
                      </n-tag>
                    </template>

                    <div v-if="activeReport.analysis.security.tested" class="ecs-sec-box">
                      <div v-if="activeReport.analysis.security.fraud_score !== undefined" class="ecs-fraud-row">
                        <div style="display: flex; justify-content: space-between; font-size: 12px; margin-bottom: 4px">
                          <span>IP 欺诈风险分（越低越干净）</span>
                          <strong
                            class="zp-tabular"
                            :style="{ color: fraudColor(activeReport.analysis.security.fraud_score) }"
                          >
                            {{ activeReport.analysis.security.fraud_score }} / 100
                          </strong>
                        </div>
                        <div class="ecs-dim-track">
                          <div
                            class="ecs-dim-fill"
                            :style="{
                              width: `${Math.max(4, activeReport.analysis.security.fraud_score)}%`,
                              background: fraudColor(activeReport.analysis.security.fraud_score)
                            }"
                          />
                        </div>
                      </div>

                      <div class="ecs-sec-tags">
                        <n-tag v-if="activeReport.analysis.security.ip_type" size="tiny" :bordered="false">
                          属性: {{ activeReport.analysis.security.ip_type }}
                        </n-tag>
                        <n-tag
                          v-if="activeReport.analysis.security.blacklist_clean !== undefined"
                          size="tiny"
                          :bordered="false"
                          :type="activeReport.analysis.security.blacklist_clean ? 'success' : 'error'"
                        >
                          {{ activeReport.analysis.security.blacklist_clean ? '✓ 黑名单干净' : '✕ 存在黑名单记录' }}
                        </n-tag>
                        <n-tag
                          v-if="activeReport.analysis.security.bot_traffic_pct !== undefined"
                          size="tiny"
                          :bordered="false"
                          :type="activeReport.analysis.security.bot_traffic_pct >= 70 ? 'warning' : 'success'"
                        >
                          CF 同段机器人: {{ activeReport.analysis.security.bot_traffic_pct }}%
                        </n-tag>
                        <n-tag
                          v-if="activeReport.analysis.security.google_ok !== undefined"
                          size="tiny"
                          :bordered="false"
                          :type="activeReport.analysis.security.google_ok ? 'success' : 'warning'"
                        >
                          Google 搜索: {{ activeReport.analysis.security.google_ok ? '可行' : '受限 (NO)' }}
                        </n-tag>
                        <n-tag
                          v-if="activeReport.analysis.security.port25_open !== undefined"
                          size="tiny"
                          :bordered="false"
                          :type="activeReport.analysis.security.port25_open ? 'success' : 'warning'"
                        >
                          {{ activeReport.analysis.security.port25_open ? '✓ 25 邮局端口可达' : '✕ 25 端口已封禁' }}
                        </n-tag>
                      </div>
                    </div>

                    <div v-if="activeReport.analysis.unlock.tested && activeReport.analysis.unlock.items?.length" style="margin-top: 10px">
                      <div style="font-size: 12px; font-weight: 600; margin-bottom: 6px; color: var(--zp-text-secondary)">
                        流媒体与 AI 服务解锁矩阵：
                      </div>
                      <div class="ecs-unlock-grid">
                        <div
                          v-for="u in activeReport.analysis.unlock.items"
                          :key="u.name"
                          class="ecs-unlock-pill"
                          :class="`is-${u.status}`"
                          :title="u.detail"
                        >
                          <span class="ecs-unlock-name">{{ u.name }}</span>
                          <span class="ecs-unlock-badge">
                            {{
                              u.status === 'unlocked'
                                ? `✓ ${u.region || '解锁'}${u.native ? '·原生' : ''}`
                                : u.status === 'partial'
                                  ? '◐ 部分/自制'
                                  : '✕ 受限'
                            }}
                          </span>
                        </div>
                      </div>
                    </div>

                    <div
                      v-if="activeReport.analysis.security.tested || activeReport.analysis.unlock.tested"
                      class="ecs-card-verdict"
                    >
                      {{ activeReport.analysis.unlock.verdict || activeReport.analysis.security.verdict }}
                    </div>
                    <div v-else class="ecs-empty-hint">本次测评未启用流媒体解锁与 IP 质量检测。</div>
                  </n-card>
                </n-gi>
              </n-grid>

              <!-- Full-Width Nationwide China Ping Heatmap & Regional/Carrier Summary Table -->
              <n-card
                v-if="activeReport.analysis.network.ping_nodes?.length"
                size="small"
                title="全国三网 Ping 延迟热力地图与区域/运营商统计"
              >
                <template #header-extra>
                  <n-space :size="6" align="center">
                    <n-tag
                      v-if="activeReport.analysis.network.china_ping_avg_ms"
                      size="tiny"
                      type="info"
                      :bordered="false"
                      class="zp-tabular"
                    >
                      全国均延 {{ activeReport.analysis.network.china_ping_avg_ms }} ms
                    </n-tag>
                    <n-tag
                      v-if="activeReport.analysis.network.china_ping_loss_pct !== undefined && activeReport.analysis.network.china_ping_loss_pct > 0"
                      size="tiny"
                      :type="activeReport.analysis.network.china_ping_loss_pct >= 15 ? 'error' : 'warning'"
                      :bordered="false"
                      class="zp-tabular"
                    >
                      超时率 {{ activeReport.analysis.network.china_ping_loss_pct }}%
                    </n-tag>
                  </n-space>
                </template>

                <ChinaPingMapCard :nodes="activeReport.analysis.network.ping_nodes" />
              </n-card>
            </n-space>
          </n-tab-pane>

          <!-- TAB B: SECTIONED RAW DATA -->
          <n-tab-pane name="sections" :tab="`📑 分段明细 (${activeReport.analysis.sections?.length || 0})`">
            <div v-if="activeReport.analysis.sections?.length" class="ecs-sec-layout">
              <div class="ecs-sec-nav">
                <button
                  v-for="sec in activeReport.analysis.sections"
                  :key="sec.id"
                  type="button"
                  class="ecs-sec-btn"
                  :class="{ 'is-active': (currentSection?.id || '') === sec.id }"
                  @click="activeSectionId = sec.id"
                >
                  {{ sec.title }}
                </button>
              </div>
              <div class="ecs-sec-body">
                <ChinaPingMapCard
                  v-if="
                    activeReport.analysis.network.ping_nodes?.length &&
                    currentSection &&
                    (currentSection.title.toLowerCase().includes('ping') || currentSection.title.includes('延迟'))
                  "
                  :nodes="activeReport.analysis.network.ping_nodes"
                />
                <pre class="zp-log-viewer ecs-sec-viewer">{{ currentSection?.content || '' }}</pre>
              </div>
            </div>
          </n-tab-pane>

          <!-- TAB C: FULL TERMINAL REPORT -->
          <n-tab-pane name="raw" tab="🖥 完整终端报告">
            <n-space vertical :size="10">
              <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px">
                <span style="font-size: 12px; color: var(--zp-text-muted)">
                  已自动清洗 ANSI 控制符与动态进度噪声行
                  <template v-if="activeReport.share_url">
                    · 公开短链：
                    <a :href="activeReport.share_url" target="_blank" rel="noopener noreferrer">{{ activeReport.share_url }}</a>
                  </template>
                </span>
                <n-button size="tiny" secondary @click="copyRawOutput">复制完整文本</n-button>
              </div>
              <pre class="zp-log-viewer" style="max-height: 560px; overflow: auto; margin: 0">{{ activeReport.raw_output }}</pre>
            </n-space>
          </n-tab-pane>
        </n-tabs>
      </n-card>
    </template>

    <!-- Empty State when installed but no benchmark run yet -->
    <n-card v-else-if="!watchedTask && !loading" size="small">
      <div style="padding: 28px 12px; text-align: center; color: var(--zp-text-muted)">
        <ZpIcon name="sparkles" :size="28" style="opacity: 0.55; margin-bottom: 8px" />
        <div style="font-size: 13.5px; font-weight: 600; color: var(--zp-text-primary)">暂无历史测评报告</div>
        <div style="font-size: 12.5px; margin-top: 4px">
          {{
            status.installed
              ? '选择上方任一测评档位点击「立即开始测评」，或点击右上角「粘贴外部报告解读」即可生成可视化诊断报告。'
              : '可先一键安装 goecs 引擎在本节点实测，或点击右上角「粘贴外部报告解读」直接分析任意融合怪测评结果。'
          }}
        </div>
      </div>
    </n-card>

    <!-- Paste External goecs / ecs.sh Output Modal -->
    <n-modal
      v-model:show="showImportModal"
      preset="card"
      title="粘贴外部融合怪 (goecs / ecs.sh) 报告智能解读"
      style="max-width: 680px; width: 94vw"
      :mask-closable="false"
    >
      <n-space vertical :size="12">
        <n-alert type="info">
          支持将其他待购 VPS、论坛测评贴或 SSH 手动跑完的 <code>goecs</code> / <code>ecs.sh</code> 终端文本粘贴至下方，面板将自动提取硬件、FIO、流媒体解锁、欺诈分与三网回程并生成评级与避坑建议。
        </n-alert>

        <n-input
          v-model:value="importRawText"
          type="textarea"
          :rows="11"
          style="font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px"
          placeholder="在此粘贴包含「基础信息查询」「CPU 测试」「硬盘测试」「流媒体解锁」「IP质量检测」「三网回程」等任意段落的融合怪输出..."
        />

        <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px">
          <label style="display: inline-flex; align-items: center; gap: 8px; font-size: 12.5px; cursor: pointer">
            <n-switch v-model:value="importSaveToHistory" size="small" />
            <span>同时归档至当前节点的测评报告历史中</span>
          </label>

          <n-space :size="8">
            <n-button size="small" @click="showImportModal = false">取消</n-button>
            <n-button size="small" type="primary" :loading="analyzingExternal" @click="submitExternalReport">
              立即生成智能解读
            </n-button>
          </n-space>
        </div>
      </n-space>
    </n-modal>
  </div>
</template>

<style scoped>
.ecs-onboard-card {
  border: 1px solid var(--zp-accent);
  background: linear-gradient(135deg, var(--zp-accent-soft) 0%, var(--zp-bg-surface) 65%);
}

.ecs-onboard-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 14px;
}

.ecs-onboard-info {
  flex: 1;
  min-width: 260px;
}

.ecs-onboard-title {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 14px;
  font-weight: 700;
  color: var(--zp-text-primary);
}

.ecs-onboard-desc {
  font-size: 12.5px;
  color: var(--zp-text-secondary);
  margin-top: 5px;
  line-height: 1.5;
}

.ecs-live-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
}

.ecs-live-title {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 13.5px;
}

.ecs-pulse-dot {
  width: 9px;
  height: 9px;
  border-radius: 999px;
  background: #10b981;
  box-shadow: 0 0 0 4px rgba(16, 185, 129, 0.2);
}

.ecs-live-log {
  margin: 0;
  max-height: 340px;
  overflow: auto;
  font-size: 12px;
  line-height: 1.45;
}

.ecs-launcher-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 10px;
  margin-bottom: 12px;
}

.ecs-preset-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 10px;
}

.ecs-preset-card {
  text-align: left;
  padding: 11px 13px;
  border-radius: 10px;
  border: 1px solid var(--zp-border-strong);
  background: var(--zp-bg-elevated);
  cursor: pointer;
  transition: border-color 0.15s ease, background 0.15s ease, box-shadow 0.15s ease;
}

.ecs-preset-card:hover {
  border-color: var(--zp-accent);
}

.ecs-preset-card.is-active {
  border-color: var(--zp-accent);
  background: var(--zp-accent-soft);
  box-shadow: 0 0 0 1px var(--zp-accent) inset;
}

.ecs-preset-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
  margin-bottom: 5px;
}

.ecs-preset-title {
  font-size: 13px;
  font-weight: 700;
  color: var(--zp-text-primary);
}

.ecs-preset-badge {
  font-size: 11px;
  padding: 1px 7px;
  border-radius: 999px;
  background: var(--zp-bg-surface);
  border: 1px solid var(--zp-border);
  color: var(--zp-text-secondary);
  white-space: nowrap;
}

.ecs-preset-desc {
  font-size: 11.5px;
  color: var(--zp-text-secondary);
  line-height: 1.45;
}

.ecs-adv-panel {
  margin-top: 12px;
  padding: 12px;
  border-radius: 10px;
  background: var(--zp-bg-elevated);
  border: 1px solid var(--zp-border);
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.ecs-adv-toggles {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(155px, 1fr));
  gap: 8px 12px;
}

.ecs-chk {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  font-size: 12.5px;
  color: var(--zp-text-primary);
  cursor: pointer;
}

.ecs-adv-selects {
  display: flex;
  flex-wrap: wrap;
  gap: 14px 20px;
  padding-top: 10px;
  border-top: 1px dashed var(--zp-border);
}

.ecs-adv-field {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 12px;
  color: var(--zp-text-secondary);
}

.ecs-report-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 10px;
  padding-bottom: 10px;
  margin-bottom: 6px;
  border-bottom: 1px solid var(--zp-border);
}

/* Executive Hero */
.ecs-hero-panel {
  display: flex;
  align-items: stretch;
  gap: 18px;
  padding: 14px 16px;
  border-radius: 12px;
  background: var(--zp-bg-elevated);
  border: 1px solid var(--zp-border);
}

.ecs-grade-box {
  display: flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}

.ecs-grade-orb {
  width: 92px;
  height: 92px;
  border-radius: 20px;
  border: 2px solid currentColor;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
}

.ecs-grade-letter {
  font-size: 36px;
  font-weight: 800;
  line-height: 1;
}

.ecs-grade-score {
  font-size: 12.5px;
  font-weight: 700;
  margin-top: 4px;
}

.ecs-hero-summary {
  flex: 1;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.ecs-hero-headline {
  font-size: 15px;
  font-weight: 700;
  color: var(--zp-text-primary);
}

.ecs-scenario-row {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
}

.ecs-scenario-label {
  font-size: 12px;
  color: var(--zp-text-muted);
}

.ecs-scenario-pill {
  font-size: 11.5px;
  font-weight: 600;
  padding: 2px 9px;
  border-radius: 999px;
  background: var(--zp-emerald-soft);
  color: var(--zp-emerald);
}

.ecs-dim-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(175px, 1fr));
  gap: 10px;
  margin-top: 2px;
}

.ecs-dim-item {
  padding: 8px 10px;
  border-radius: 9px;
  background: var(--zp-bg-surface);
  border: 1px solid var(--zp-border);
}

.ecs-dim-top {
  display: flex;
  justify-content: space-between;
  align-items: center;
  font-size: 12px;
  font-weight: 600;
  margin-bottom: 5px;
}

.ecs-dim-track {
  height: 6px;
  border-radius: 999px;
  background: var(--zp-border);
  overflow: hidden;
}

.ecs-dim-fill {
  height: 100%;
  border-radius: 999px;
  transition: width 0.3s ease;
}

.ecs-dim-sub {
  font-size: 11px;
  color: var(--zp-text-muted);
  margin-top: 5px;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

/* 3 Verdict Cards */
.ecs-verdict-card {
  height: 100%;
  padding: 12px 14px;
  border-radius: 11px;
  border: 1px solid var(--zp-border);
  background: var(--zp-bg-elevated);
}

.ecs-verdict-card.is-good {
  border-color: rgba(16, 185, 129, 0.3);
}

.ecs-verdict-card.is-warn {
  border-color: rgba(245, 158, 11, 0.38);
}

.ecs-verdict-card.is-tip {
  border-color: rgba(99, 102, 241, 0.32);
}

.ecs-verdict-title {
  font-size: 13px;
  font-weight: 700;
  margin-bottom: 8px;
  color: var(--zp-text-primary);
}

.ecs-bullet-list {
  margin: 0;
  padding-left: 17px;
  display: flex;
  flex-direction: column;
  gap: 6px;
  font-size: 12.5px;
  color: var(--zp-text-secondary);
  line-height: 1.48;
}

.ecs-clean-note {
  font-size: 12.5px;
  color: var(--zp-text-secondary);
  line-height: 1.5;
}

/* Deep Dive Cards */
.ecs-kpi-strip {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(115px, 1fr));
  gap: 8px;
  margin-bottom: 10px;
}

.ecs-kpi-box {
  padding: 8px 10px;
  border-radius: 8px;
  background: var(--zp-bg-elevated);
  border: 1px solid var(--zp-border);
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.ecs-kpi-label {
  font-size: 11px;
  color: var(--zp-text-muted);
}

.ecs-kpi-num {
  font-size: 15px;
  color: var(--zp-text-primary);
}

.ecs-kv-grid {
  display: flex;
  flex-direction: column;
  gap: 5px;
}

.ecs-kv {
  display: flex;
  justify-content: space-between;
  align-items: baseline;
  gap: 10px;
  font-size: 12px;
  padding: 4px 0;
  border-bottom: 1px dashed var(--zp-border);
}

.ecs-kv:last-child {
  border-bottom: none;
}

.ecs-kv > span {
  color: var(--zp-text-muted);
  flex-shrink: 0;
}

.ecs-kv > strong {
  text-align: right;
  font-weight: 600;
  color: var(--zp-text-primary);
  word-break: break-word;
}

.ecs-mini-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 12px;
  margin-top: 6px;
}

.ecs-mini-table th,
.ecs-mini-table td {
  padding: 5px 7px;
  text-align: left;
  border-bottom: 1px solid var(--zp-border);
}

.ecs-mini-table th {
  font-size: 11px;
  color: var(--zp-text-muted);
  font-weight: 600;
}

.ecs-carrier-list {
  display: flex;
  flex-direction: column;
  gap: 7px;
}

.ecs-carrier-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 7px 10px;
  border-radius: 8px;
  background: var(--zp-bg-elevated);
  border: 1px solid var(--zp-border);
  font-size: 12.5px;
}

.ecs-carrier-tier {
  font-size: 11.5px;
  color: var(--zp-text-secondary);
}

.ecs-sec-box {
  padding: 9px 11px;
  border-radius: 9px;
  background: var(--zp-bg-elevated);
  border: 1px solid var(--zp-border);
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.ecs-sec-tags {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.ecs-unlock-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(145px, 1fr));
  gap: 6px;
}

.ecs-unlock-pill {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
  padding: 5px 8px;
  border-radius: 7px;
  border: 1px solid var(--zp-border);
  background: var(--zp-bg-elevated);
  font-size: 12px;
}

.ecs-unlock-pill.is-unlocked {
  border-color: rgba(16, 185, 129, 0.35);
  background: var(--zp-emerald-soft);
}

.ecs-unlock-pill.is-partial {
  border-color: rgba(245, 158, 11, 0.35);
  background: var(--zp-amber-soft);
}

.ecs-unlock-name {
  font-weight: 600;
  color: var(--zp-text-primary);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.ecs-unlock-badge {
  font-size: 11px;
  flex-shrink: 0;
  color: var(--zp-text-secondary);
}

.ecs-unlock-pill.is-unlocked .ecs-unlock-badge {
  color: var(--zp-emerald);
  font-weight: 600;
}

.ecs-unlock-pill.is-partial .ecs-unlock-badge {
  color: var(--zp-amber);
  font-weight: 600;
}

.ecs-card-verdict {
  margin-top: 10px;
  padding: 8px 10px;
  border-radius: 8px;
  background: var(--zp-accent-soft);
  color: var(--zp-text-primary);
  font-size: 12px;
  line-height: 1.5;
}

.ecs-empty-hint {
  padding: 18px 0;
  text-align: center;
  font-size: 12.5px;
  color: var(--zp-text-muted);
}

/* Sectioned Raw Output Tab */
.ecs-sec-layout {
  display: grid;
  grid-template-columns: 190px minmax(0, 1fr);
  gap: 12px;
  align-items: start;
}

.ecs-sec-nav {
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.ecs-sec-btn {
  text-align: left;
  padding: 7px 10px;
  border-radius: 8px;
  border: 1px solid var(--zp-border);
  background: var(--zp-bg-elevated);
  color: var(--zp-text-secondary);
  font-size: 12px;
  font-weight: 500;
  cursor: pointer;
}

.ecs-sec-btn.is-active {
  border-color: var(--zp-accent);
  background: var(--zp-accent-soft);
  color: var(--zp-accent);
  font-weight: 600;
}

.ecs-sec-body {
  display: flex;
  flex-direction: column;
  gap: 12px;
  min-width: 0;
}

.ecs-sec-viewer {
  margin: 0;
  max-height: 520px;
  overflow: auto;
  font-size: 12px;
}

@media (max-width: 720px) {
  .ecs-hero-panel {
    flex-direction: column;
    align-items: flex-start;
  }
  .ecs-sec-layout {
    grid-template-columns: minmax(0, 1fr);
  }
  .ecs-sec-nav {
    flex-direction: row;
    flex-wrap: wrap;
  }
}
</style>
