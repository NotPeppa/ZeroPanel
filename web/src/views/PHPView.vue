<script setup lang="ts">
import { ref, computed, onMounted, onUnmounted, h } from 'vue'
import {
  NCard,
  NSpace,
  NButton,
  NTag,
  NDataTable,
  NModal,
  NForm,
  NInput,
  NAlert,
  NDescriptions,
  NDescriptionsItem,
  NProgress,
  NPopconfirm,
  NTooltip,
  useMessage,
  type DataTableColumns
} from 'naive-ui'
import {
  apiRequest,
  ApiError,
  type PHPVersionItem,
  type PHPVersionListResponse,
  type RepoCatalogItem,
  type TaskRecordItem
} from '../api'
import PageHeader from '../components/PageHeader.vue'
import ZpIcon from '../components/ZpIcon.vue'

const message = useMessage()

const loading = ref(false)
const family = ref('')
const alpineNotice = ref(false)
const repoPolicy = ref('all')
const standardExtensions = ref<string[]>([])
const versions = ref<PHPVersionItem[]>([])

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
  taskPollTimer = window.setInterval(poll, 1000)
}

// --- L3 Repository Consent Modal (§8.1.1 & §9.3) ---
const showConsentModal = ref(false)
const consentPendingVer = ref('')
const consentRepo = ref<RepoCatalogItem | null>(null)
const consentRequiredRepos = ref<string[]>([])
const submittingConsent = ref(false)

async function fetchVersions() {
  loading.value = true
  try {
    const res = await apiRequest<PHPVersionListResponse>('/nodes/local/php/versions')
    family.value = res.family || ''
    alpineNotice.value = Boolean(res.alpine_notice)
    repoPolicy.value = res.repo_policy || 'all'
    standardExtensions.value = res.standard_extensions || []
    versions.value = res.items || []
  } catch (err: any) {
    message.error(err?.message || '加载 PHP 版本列表失败')
  } finally {
    loading.value = false
  }
}

async function installPHP(ver: string, acceptRepos: string[] = []) {
  try {
    const res = await apiRequest<{ task_id: string }>(`/nodes/local/php/${encodeURIComponent(ver)}/install`, {
      method: 'POST',
      body: JSON.stringify({ accept_repos: acceptRepos })
    })
    showConsentModal.value = false
    watchTask(res.task_id, () => fetchVersions())
  } catch (err: any) {
    if (err instanceof ApiError && err.status === 409 && err.code === 'REPO_CONSENT_REQUIRED') {
      consentPendingVer.value = ver
      consentRepo.value = (err.detail?.repo as RepoCatalogItem) || null
      consentRequiredRepos.value = (err.detail?.required_repos as string[]) || []
      showConsentModal.value = true
      return
    }
    message.error(err?.message || '提交 PHP 安装任务失败')
  }
}

async function confirmRepoConsentAndInstall() {
  if (!consentPendingVer.value) return
  submittingConsent.value = true
  try {
    const accept = consentRequiredRepos.value.length > 0
      ? consentRequiredRepos.value
      : consentRepo.value?.id
        ? [consentRepo.value.id]
        : []
    await installPHP(consentPendingVer.value, accept)
  } finally {
    submittingConsent.value = false
  }
}

async function uninstallPHP(ver: string) {
  try {
    const res = await apiRequest<{ task_id: string }>(`/nodes/local/php/${encodeURIComponent(ver)}`, {
      method: 'DELETE'
    })
    watchTask(res.task_id, () => fetchVersions())
  } catch (err: any) {
    message.error(err?.message || '卸载 PHP 失败')
  }
}

async function controlFPM(ver: string, action: 'start' | 'stop' | 'restart' | 'reload') {
  try {
    await apiRequest(`/nodes/local/php/${encodeURIComponent(ver)}/service/${action}`, {
      method: 'POST'
    })
    message.success(`PHP ${ver} FPM 服务已执行 ${action}`)
    fetchVersions()
  } catch (err: any) {
    message.error(err?.message || '服务操作失败')
  }
}

// --- Extensions Modal ---
const showExtModal = ref(false)
const activeExtRow = ref<PHPVersionItem | null>(null)

function openExtModal(row: PHPVersionItem) {
  activeExtRow.value = row
  showExtModal.value = true
}

async function toggleExtension(ext: string, installed: boolean) {
  if (!activeExtRow.value) return
  const ver = activeExtRow.value.version
  const action = installed ? 'remove' : 'install'
  try {
    const res = await apiRequest<{ task_id: string }>(`/nodes/local/php/${encodeURIComponent(ver)}/extensions`, {
      method: 'POST',
      body: JSON.stringify({ extension: ext, action })
    })
    watchTask(res.task_id, async () => {
      await fetchVersions()
      const updated = versions.value.find((v) => v.version === ver)
      if (updated) activeExtRow.value = updated
    })
  } catch (err: any) {
    message.error(err?.message || '扩展操作失败')
  }
}

// --- php.ini Drop-in Modal ---
const showINIModal = ref(false)
const iniVer = ref('')
const iniDropInPath = ref('')
const iniPairs = ref<{ key: string; val: string }[]>([])
const savingINI = ref(false)

function openINIModal(row: PHPVersionItem) {
  iniVer.value = row.version
  iniDropInPath.value = row.ini_dropin
  const entries = Object.entries(row.ini_overrides || {})
  if (entries.length === 0) {
    iniPairs.value = [
      { key: 'memory_limit', val: '256M' },
      { key: 'upload_max_filesize', val: '50M' },
      { key: 'post_max_size', val: '50M' },
      { key: 'max_execution_time', val: '120' },
      { key: 'date.timezone', val: 'Asia/Shanghai' }
    ]
  } else {
    iniPairs.value = entries.map(([key, val]) => ({ key, val }))
  }
  showINIModal.value = true
}

function addINIPair() {
  iniPairs.value.push({ key: '', val: '' })
}

function removeINIPair(idx: number) {
  iniPairs.value.splice(idx, 1)
}

async function saveINIOverrides() {
  const overrides: Record<string, string> = {}
  for (const p of iniPairs.value) {
    const k = p.key.trim()
    if (!k) continue
    overrides[k] = p.val.trim()
  }
  savingINI.value = true
  try {
    await apiRequest(`/nodes/local/php/${encodeURIComponent(iniVer.value)}/ini`, {
      method: 'PUT',
      body: JSON.stringify({ ini_overrides: overrides })
    })
    message.success(`PHP ${iniVer.value} 配置已写入并热重载 FPM`)
    showINIModal.value = false
    fetchVersions()
  } catch (err: any) {
    message.error(err?.message || '保存 php.ini 配置失败')
  } finally {
    savingINI.value = false
  }
}

const columns: DataTableColumns<PHPVersionItem> = [
  {
    title: 'PHP 版本',
    key: 'display_name',
    width: 120,
    render: (row) => h('strong', row.display_name)
  },
  {
    title: '运行状态',
    key: 'status',
    width: 160,
    render: (row) => {
      if (!row.supported && !row.installed) {
        return h(
          NTooltip,
          {},
          {
            trigger: () => h(NTag, { size: 'small', type: 'warning' }, { default: () => '当前源不支持' }),
            default: () => row.unsupported_reason || '当前系统或软件源策略不支持该版本'
          }
        )
      }
      if (!row.installed) {
        return h(NTag, { size: 'small' }, { default: () => '未安装' })
      }
      return h(
        NSpace,
        { size: 4 },
        {
          default: () => [
            h(NTag, { size: 'small', type: 'success' }, { default: () => '已安装' }),
            h(
              NTag,
              { size: 'small', type: row.running ? 'info' : 'error' },
              { default: () => (row.running ? 'FPM 运行中' : 'FPM 已停止') }
            )
          ]
        }
      )
    }
  },
  {
    title: '系统服务 / 基础包',
    key: 'fpm_service',
    width: 220,
    render: (row) =>
      h('div', [
        h('code', { style: 'font-size: 12px' }, row.fpm_service),
        h(
          'div',
          { style: 'font-size: 11px; opacity: 0.65; margin-top: 2px' },
          (row.base_packages || []).join(', ')
        )
      ])
  },
  {
    title: '关联网站',
    key: 'site_count',
    width: 100,
    render: (row) =>
      h(
        NTag,
        { size: 'small', bordered: false, type: row.site_count > 0 ? 'primary' : 'default' },
        { default: () => `${row.site_count} 个站点` }
      )
  },
  {
    title: '已装扩展',
    key: 'extensions',
    render: (row) => {
      if (!row.installed) return h('span', { style: 'opacity: 0.45; font-size: 12px' }, '-')
      if (!row.extensions || row.extensions.length === 0) {
        return h('span', { style: 'opacity: 0.55; font-size: 12px' }, '默认核心扩展')
      }
      return h(
        NSpace,
        { size: 4 },
        {
          default: () =>
            row.extensions.map((ext) =>
              h(NTag, { size: 'tiny', type: 'info', bordered: false }, { default: () => ext })
            )
        }
      )
    }
  },
  {
    title: '操作',
    key: 'actions',
    width: 340,
    render: (row) => {
      if (!row.installed) {
        return h(
          NButton,
          {
            size: 'tiny',
            type: 'primary',
            disabled: !row.supported,
            onClick: () => installPHP(row.version)
          },
          { default: () => (row.supported ? '安装版本' : '不可安装') }
        )
      }
      return h(
        NSpace,
        { size: 6 },
        {
          default: () => [
            h(
              NButton,
              { size: 'tiny', type: 'primary', secondary: true, onClick: () => openExtModal(row) },
              { default: () => '扩展管理' }
            ),
            h(
              NButton,
              { size: 'tiny', secondary: true, onClick: () => openINIModal(row) },
              { default: () => 'php.ini' }
            ),
            h(
              NButton,
              { size: 'tiny', tertiary: true, onClick: () => controlFPM(row.version, 'reload') },
              { default: () => '重载' }
            ),
            h(
              NButton,
              { size: 'tiny', tertiary: true, onClick: () => controlFPM(row.version, 'restart') },
              { default: () => '重启' }
            ),
            row.site_count > 0
              ? h(
                  NTooltip,
                  {},
                  {
                    trigger: () =>
                      h(
                        NButton,
                        { size: 'tiny', type: 'error', tertiary: true, disabled: true },
                        { default: () => '卸载' }
                      ),
                    default: () => `仍有 ${row.site_count} 个 PHP 站点正在使用此版本，请先切换站点 PHP 版本`
                  }
                )
              : h(
                  NPopconfirm,
                  { onPositiveClick: () => uninstallPHP(row.version) },
                  {
                    trigger: () =>
                      h(
                        NButton,
                        { size: 'tiny', type: 'error', tertiary: true },
                        { default: () => '卸载' }
                      ),
                    default: () => `确认卸载 ${row.display_name}？`
                  }
                )
          ]
        }
      )
    }
  }
]

const installedCount = computed(() => versions.value.filter((v) => v.installed).length)
const runningCount = computed(() => versions.value.filter((v) => v.installed && v.running).length)
const totalPHPSites = computed(() => versions.value.reduce((acc, v) => acc + (v.site_count || 0), 0))

onMounted(() => {
  fetchVersions()
})

onUnmounted(() => {
  if (taskPollTimer) window.clearInterval(taskPollTimer)
})
</script>

<template>
  <div class="zp-page">
    <PageHeader
      icon="code"
      tone="emerald"
      title="PHP 多版本共存与 FPM 隔离运行时"
      subtitle="按站点独立系统账号与 ondemand 按需进程池（空闲 10 秒自动回收 worker，零空转常驻内存）"
    >
      <template #extra>
        <n-button size="small" secondary :loading="loading" @click="fetchVersions">
          <template #icon><ZpIcon name="refresh" :size="14" /></template>
          刷新状态
        </n-button>
      </template>
    </PageHeader>

    <div class="zp-stat-strip">
      <div class="zp-stat-pill">
        <div class="zp-stat-icon is-emerald"><ZpIcon name="code" :size="19" /></div>
        <div>
          <div class="zp-stat-label">已安装 PHP 系列</div>
          <div class="zp-stat-value">{{ installedCount }} / {{ versions.length }}</div>
        </div>
      </div>
      <div class="zp-stat-pill">
        <div class="zp-stat-icon is-sky"><ZpIcon name="activity" :size="19" /></div>
        <div>
          <div class="zp-stat-label">运行中 FPM 主进程</div>
          <div class="zp-stat-value">{{ runningCount }} 个实例</div>
        </div>
      </div>
      <div class="zp-stat-pill">
        <div class="zp-stat-icon"><ZpIcon name="globe" :size="19" /></div>
        <div>
          <div class="zp-stat-label">承载 PHP 动态网站</div>
          <div class="zp-stat-value">{{ totalPHPSites }} 个站点</div>
        </div>
      </div>
    </div>

    <!-- Alpine Linux Special Support Notice (§9.3 & §16) -->
    <n-alert v-if="alpineNotice" type="info" title="Alpine Linux 多版本 PHP 支持说明">
      Alpine Linux 采用 musl libc，无 Remi / Sury 等第三方多版本社区源。ZeroPanel 直接使用 Alpine 官方
      <code>apk</code> 社区仓库提供的并存包（如 <code>php82-fpm</code>、<code>php83-fpm</code>）；已被当前发行版移除的历史旧版本（如 PHP 7.4 / 8.0）无法直接通过系统包安装。
    </n-alert>

    <n-alert v-if="repoPolicy === 'distro_only' && !alpineNotice" type="warning" title="当前已开启「仅使用发行版官方源 (distro_only)」策略">
      RHEL/Rocky/Alma (EPEL + Remi) 与 Debian/Ubuntu (Sury) 多版本 PHP 依赖 L3 社区仓库。如需安装多版本 PHP，请先前往「面板与安全设置」将软件源策略调整为允许受信任扩展源。
    </n-alert>

    <n-card size="small">
      <n-data-table :columns="columns" :data="versions" :loading="loading" :bordered="false" size="small" />
    </n-card>

    <!-- L3 Third-Party Repository Explicit Consent Modal (§8.1.1) -->
    <n-modal
      v-model:show="showConsentModal"
      preset="card"
      title="启用第三方社区软件仓库确认 (L3 信任分级)"
      style="max-width: 560px"
      :mask-closable="false"
    >
      <n-space vertical :size="12">
        <n-alert type="warning" title="首次启用 L3 社区软件源需管理员显式确认">
          安装 PHP {{ consentPendingVer }} 需要启用社区维护的多版本软件源。ZeroPanel 将严格校验内置锁定的 GPG 公钥指纹，并在审计日志中记录本次授权。
        </n-alert>

        <n-descriptions v-if="consentRepo" bordered :column="1" label-placement="left" size="small">
          <n-descriptions-item label="仓库标识">
            <code>{{ consentRepo.id }}</code> — <strong>{{ consentRepo.name }}</strong>
          </n-descriptions-item>
          <n-descriptions-item label="维护方">{{ consentRepo.maintainer }}</n-descriptions-item>
          <n-descriptions-item label="信任等级">
            <n-tag size="small" type="warning">{{ consentRepo.trust }} 社区第三方源</n-tag>
          </n-descriptions-item>
          <n-descriptions-item label="用途说明">{{ consentRepo.purpose }}</n-descriptions-item>
          <n-descriptions-item label="GPG 公钥地址">
            <code style="word-break: break-all; font-size: 12px">{{ consentRepo.gpg_url }}</code>
          </n-descriptions-item>
          <n-descriptions-item label="锁定 GPG 指纹">
            <code style="word-break: break-all; font-size: 12px; color: #18a058">{{ consentRepo.gpg_fingerprint }}</code>
          </n-descriptions-item>
          <n-descriptions-item v-if="consentRequiredRepos.length > 1" label="关联依赖源">
            {{ consentRequiredRepos.join(' + ') }}
          </n-descriptions-item>
        </n-descriptions>

        <n-space justify="end" style="margin-top: 6px">
          <n-button @click="showConsentModal = false">取消</n-button>
          <n-button type="primary" :loading="submittingConsent" @click="confirmRepoConsentAndInstall">
            确认信任该仓库并继续安装
          </n-button>
        </n-space>
      </n-space>
    </n-modal>

    <!-- PHP Extensions Modal -->
    <n-modal
      v-model:show="showExtModal"
      preset="card"
      :title="`PHP ${activeExtRow?.version || ''} 常用扩展管理`"
      style="max-width: 620px"
      :mask-closable="false"
    >
      <div style="margin-bottom: 12px; font-size: 12px; opacity: 0.75">
        所有扩展均通过发行版预编译二进制包安装（拒绝高内存开销的源码编译），安装或移除后将自动热重载对应版本的 PHP-FPM。
      </div>
      <div class="ext-grid">
        <div v-for="ext in standardExtensions" :key="ext" class="ext-item">
          <div>
            <strong>{{ ext }}</strong>
            <div style="margin-top: 4px">
              <n-tag
                v-if="activeExtRow?.extensions?.includes(ext)"
                size="tiny"
                type="success"
              >
                已安装
              </n-tag>
              <n-tag v-else size="tiny">未安装</n-tag>
            </div>
          </div>
          <n-button
            size="tiny"
            :type="activeExtRow?.extensions?.includes(ext) ? 'error' : 'primary'"
            secondary
            @click="toggleExtension(ext, Boolean(activeExtRow?.extensions?.includes(ext)))"
          >
            {{ activeExtRow?.extensions?.includes(ext) ? '移除' : '安装' }}
          </n-button>
        </div>
      </div>
    </n-modal>

    <!-- php.ini Overrides Modal -->
    <n-modal
      v-model:show="showINIModal"
      preset="card"
      :title="`PHP ${iniVer} 配置调优 (Drop-in 覆盖)`"
      style="max-width: 580px"
      :mask-closable="false"
    >
      <div style="margin-bottom: 12px; font-size: 12px; opacity: 0.75">
        配置写入路径：<code>{{ iniDropInPath }}</code>
      </div>
      <n-form size="small">
        <div v-for="(pair, idx) in iniPairs" :key="idx" style="display: flex; gap: 8px; margin-bottom: 8px">
          <n-input v-model:value="pair.key" placeholder="配置项名称 (如 upload_max_filesize)" style="flex: 1" />
          <n-input v-model:value="pair.val" placeholder="值 (如 100M)" style="flex: 1" />
          <n-button tertiary type="error" @click="removeINIPair(idx)">删除</n-button>
        </div>
        <n-space justify="space-between" style="margin-top: 12px">
          <n-button size="small" dashed @click="addINIPair">+ 新增配置项</n-button>
          <n-space>
            <n-button @click="showINIModal = false">取消</n-button>
            <n-button type="primary" :loading="savingINI" @click="saveINIOverrides">保存并重载 FPM</n-button>
          </n-space>
        </n-space>
      </n-form>
    </n-modal>

    <!-- Async Task Progress & Output Modal -->
    <n-modal v-model:show="showTaskModal" preset="card" title="后台软件包任务输出" style="max-width: 640px" :mask-closable="false">
      <n-space vertical :size="10">
        <div style="display: flex; justify-content: space-between; align-items: center">
          <span>任务 ID：<code>{{ watchedTask?.id }}</code></span>
          <n-tag
            size="small"
            :type="
              watchedTask?.status === 'success'
                ? 'success'
                : watchedTask?.status === 'failed'
                  ? 'error'
                  : 'info'
            "
          >
            {{ watchedTask?.status }}
          </n-tag>
        </div>
        <n-progress
          type="line"
          :percentage="watchedTask?.progress || 0"
          :status="watchedTask?.status === 'failed' ? 'error' : watchedTask?.status === 'success' ? 'success' : 'default'"
        />
        <pre class="zp-log-viewer" style="max-height: 260px; white-space: pre-wrap">{{ watchedTaskLogs }}</pre>
      </n-space>
    </n-modal>
  </div>
</template>

<style scoped>
.ext-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 10px;
}
.ext-item {
  border: 1px solid var(--zp-border);
  background: var(--zp-bg-elevated);
  border-radius: 9px;
  padding: 10px 14px;
  display: flex;
  align-items: center;
  justify-content: space-between;
}
</style>
