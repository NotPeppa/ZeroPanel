<script setup lang="ts">
import { ref, computed, onMounted, onUnmounted, h } from 'vue'
import {
  NCard,
  NSpace,
  NButton,
  NTag,
  NAlert,
  NDataTable,
  NInput,
  NInputNumber,
  NSwitch,
  NSelect,
  NModal,
  NProgress,
  NPopconfirm,
  useMessage,
  type DataTableColumns
} from 'naive-ui'
import {
  apiRequest,
  buildBackupDownloadURL,
  uploadBackupArchive,
  type BackupArchiveItem,
  type BackupListResponse,
  type UpdateStatusResponse,
  type UpdateCheckResponse,
  type TaskRecordItem
} from '../api'
import ZpIcon from './ZpIcon.vue'
import BackupRemoteSettings from './BackupRemoteSettings.vue'

const message = useMessage()

// --- Backups & Scheduled Backup State (§10.6) ---
const backups = ref<BackupArchiveItem[]>([])
const loadingBackups = ref(false)
const backupPassword = ref('')
const autoEnabled = ref(false)
const autoSchedule = ref('30 2 * * *')
const keepCount = ref<number>(7)
const savingSchedule = ref(false)
const fileInputRef = ref<HTMLInputElement | null>(null)
const uploadingBackup = ref(false)
const rcloneInstalled = ref(false)
const remoteTargets = ref<string[]>([])
const remote = ref('')
const remoteKeys = ref<string[]>([])
const browsingRemote = ref(false)
const listingRemote = ref(false)
async function browseRemote() {
  const target = remote.value
  browsingRemote.value = true
  listingRemote.value = true
  remoteKeys.value = []
  try {
    const res = await apiRequest<{items:string[]}>(`/lifecycle/backups/remote/${target}/list`)
    if (target === remote.value) remoteKeys.value = res.items
  } catch (err: any) { message.error(err?.message || '远端列表读取失败') }
  finally { listingRemote.value = false }
}
async function transferRemote(operation: 'upload' | 'fetch', name: string) {
  try {
    const res = await apiRequest<{task_id?:string}>(`/lifecycle/backups/remote/${remote.value}/${operation}`, {method:'POST', body:JSON.stringify({name})})
    browsingRemote.value = false
    if (res.task_id) watchTask(res.task_id, loadBackups)
    else { message.success('传输完成'); await loadBackups() }
  } catch (err: any) { message.error(err?.message || '远端传输失败') }
}

// Restore modal
const showRestoreModal = ref(false)
const restoreTarget = ref<BackupArchiveItem | null>(null)
const restorePassword = ref('')
const restoring = ref(false)

// --- Async Task Watcher ---
const showTaskModal = ref(false)
const watchedTask = ref<TaskRecordItem | null>(null)
const watchedTaskLogs = ref('')
let taskPollTimer: number | undefined

function watchTask(taskId: string, onDone?: () => void) {
  showTaskModal.value = true
  watchedTask.value = {
    id: taskId,
    type: 'panel.backup',
    status: 'pending',
    progress: 10,
    error_msg: '',
    created_at: '',
    updated_at: ''
  }
  watchedTaskLogs.value = '正在准备一致性快照与证书归档...\n'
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
          message.success('备份任务已完成')
          onDone?.()
        } else {
          message.error(res.task.error_msg || '备份任务失败')
          void loadBackups()
        }
      }
    } catch {
      // ignore transient error
    }
  }
  poll()
  taskPollTimer = window.setInterval(poll, 1000)
}

// --- Self-Update & Rollback State (§10.5) ---
const updateStatus = ref<UpdateStatusResponse | null>(null)
const updateChannel = ref<'stable' | 'beta'>('stable')
const checkingUpdate = ref(false)
const checkResult = ref<UpdateCheckResponse | null>(null)
const showUpdateModal = ref(false)
const applyingUpdate = ref(false)
const upgradePolling = ref(false)
const upgradeLiveHint = ref('')
const rollingBack = ref(false)
let upgradePollTimer: number | undefined

const hasInstallableUpdateAsset = computed(() => {
  const a = checkResult.value?.asset
  return Boolean(a?.url && a?.sha256)
})

const hasSignedUpdateAsset = computed(() => {
  const a = checkResult.value?.asset
  return Boolean(a?.url && a?.sha256 && a?.minisig)
})

function formatPublishedAt(raw?: string): string {
  if (!raw) return ''
  const d = new Date(raw)
  return Number.isNaN(d.getTime()) ? raw : d.toLocaleString()
}

// --- Uninstall State (§10.7) ---
const showUninstallModal = ref(false)
const uninstallMode = ref<'panel_only' | 'with_workloads'>('panel_only')
const uninstallCronMode = ref<'comment' | 'delete'>('comment')
const uninstallPurge = ref(false)
const uninstallRemoveSites = ref(false)
const uninstallRemoveWebRuntimes = ref(false)
const uninstallRemoveApps = ref(false)
const uninstallPurgeAppData = ref(false)
const uninstallConfirmWord = ref('')
const uninstalling = ref(false)

const hasDestructiveWorkloads = computed(() => {
  if (uninstallMode.value !== 'with_workloads') return false
  return uninstallRemoveSites.value || uninstallRemoveWebRuntimes.value || uninstallRemoveApps.value
})

const requiredConfirmWord = computed(() => (hasDestructiveWorkloads.value ? 'DESTROY' : 'UNINSTALL'))

function openUninstallModal() {
  uninstallMode.value = 'panel_only'
  uninstallCronMode.value = 'comment'
  uninstallPurge.value = false
  uninstallRemoveSites.value = false
  uninstallRemoveWebRuntimes.value = false
  uninstallRemoveApps.value = false
  uninstallPurgeAppData.value = false
  uninstallConfirmWord.value = ''
  showUninstallModal.value = true
}

function selectAllWorkloads() {
  uninstallMode.value = 'with_workloads'
  uninstallRemoveSites.value = true
  uninstallRemoveWebRuntimes.value = true
  uninstallRemoveApps.value = true
  uninstallPurgeAppData.value = true
  uninstallPurge.value = true
  uninstallCronMode.value = 'delete'
  uninstallConfirmWord.value = ''
}

async function loadBackups() {
  loadingBackups.value = true
  try {
    const res = await apiRequest<BackupListResponse>('/lifecycle/backups')
    backups.value = res.items || []
    rcloneInstalled.value = !!res.rclone_installed
    remoteTargets.value = res.remote_targets || []
    if (!remoteTargets.value.includes(remote.value)) remote.value = ''
    autoEnabled.value = res.auto_enabled
    autoSchedule.value = res.auto_schedule || '30 2 * * *'
    keepCount.value = res.keep_count || 7
  } catch (err: any) {
    message.error(err?.message || '加载备份列表失败')
  } finally {
    loadingBackups.value = false
  }
}

async function createBackupNow() {
  try {
    const res = await apiRequest<{ task_id?: string }>('/lifecycle/backups', {
      method: 'POST',
      body: JSON.stringify({
        password: backupPassword.value,
        remote: remote.value,
        keep_count: keepCount.value || 0
      })
    })
    backupPassword.value = ''
    if (res.task_id) {
      watchTask(res.task_id, () => loadBackups())
    } else {
      loadBackups()
    }
  } catch (err: any) {
    message.error(err?.message || '发起备份失败')
  }
}

async function saveBackupSchedule() {
  savingSchedule.value = true
  try {
    await apiRequest('/lifecycle/backups/schedule', {
      method: 'PUT',
      body: JSON.stringify({
        enabled: autoEnabled.value,
        schedule: autoSchedule.value.trim(),
        keep_count: Number(keepCount.value || 7)
      })
    })
    message.success('定时备份计划已保存并同步至系统 Cron')
  } catch (err: any) {
    message.error(err?.message || '保存定时备份设置失败')
  } finally {
    savingSchedule.value = false
  }
}

async function onUploadSelected(ev: Event) {
  const input = ev.target as HTMLInputElement
  const file = input.files?.[0]
  input.value = ''
  if (!file) return
  uploadingBackup.value = true
  try {
    await uploadBackupArchive(file)
    message.success(`已上传备份文件 ${file.name}`)
    loadBackups()
  } catch (err: any) {
    message.error(err?.message || '上传备份失败')
  } finally {
    uploadingBackup.value = false
  }
}

async function downloadBackup(row: BackupArchiveItem) {
  try {
    // Ensure session is reverified before navigating to attachment download (§11)
    const me = await apiRequest<{ reverified: boolean }>('/auth/me')
    if (!me.reverified) {
      // Trigger a lightweight reverified check via schedule no-op or prompt
      await apiRequest('/lifecycle/backups/schedule', {
        method: 'PUT',
        body: JSON.stringify({
          enabled: autoEnabled.value,
          schedule: autoSchedule.value,
          keep_count: keepCount.value
        })
      })
    }
    window.open(buildBackupDownloadURL(row.name), '_blank')
  } catch (err: any) {
    message.error(err?.message || '下载前二次验证未通过')
  }
}

function openRestoreModal(row: BackupArchiveItem) {
  restoreTarget.value = row
  restorePassword.value = ''
  showRestoreModal.value = true
}

async function confirmRestore() {
  if (!restoreTarget.value) return
  restoring.value = true
  try {
    await apiRequest('/lifecycle/backups/restore', {
      method: 'POST',
      body: JSON.stringify({
        name: restoreTarget.value.name,
        password: restorePassword.value
      })
    })
    showRestoreModal.value = false
    message.success('面板数据与配置已恢复，并已完成 Web / PHP-FPM / Cron 全量配置重渲染！')
    window.setTimeout(() => window.location.reload(), 800)
  } catch (err: any) {
    message.error(err?.message || '恢复备份失败')
  } finally {
    restoring.value = false
  }
}

async function deleteBackup(name: string) {
  try {
    await apiRequest(`/lifecycle/backups/${encodeURIComponent(name)}`, { method: 'DELETE' })
    message.success('已删除备份归档')
    loadBackups()
  } catch (err: any) {
    message.error(err?.message || '删除备份失败')
  }
}

async function loadUpdateStatus() {
  try {
    const res = await apiRequest<UpdateStatusResponse>('/lifecycle/update/status')
    updateStatus.value = res
    updateChannel.value = res.channel || 'stable'
  } catch {
    // ignore
  }
}

async function checkUpdates() {
  checkingUpdate.value = true
  try {
    const res = await apiRequest<UpdateCheckResponse>('/lifecycle/update/check', {
      method: 'POST',
      body: JSON.stringify({ channel: updateChannel.value })
    })
    checkResult.value = res
    upgradeLiveHint.value = ''
    if (res.has_update) {
      showUpdateModal.value = true
    } else {
      message.success(`当前版本 v${res.current_version} 已是 ${res.channel} 通道最新版本`)
    }
  } catch (err: any) {
    message.error(err?.message || '检查更新失败')
  } finally {
    checkingUpdate.value = false
  }
}

function startUpgradeStatusPolling(targetVersion: string) {
  if (upgradePollTimer) window.clearInterval(upgradePollTimer)
  upgradePolling.value = true
  const modeHint = hasSignedUpdateAsset.value ? '校验 SHA-256 与 Minisign 签名' : '通过 HTTPS 校验 SHA-256'
  upgradeLiveHint.value = `独立升级进程 (zp _upgrade) 已启动，正在下载 v${targetVersion}、${modeHint}并原子重启服务...`
  let attempts = 0

  upgradePollTimer = window.setInterval(async () => {
    attempts++
    try {
      const st = await apiRequest<UpdateStatusResponse>('/lifecycle/update/status')
      updateStatus.value = st
      const rec = st.last_upgrade_status
      if (rec?.message) {
        upgradeLiveHint.value = rec.message
      }
      if (st.current_version === targetVersion || (rec?.target_version === targetVersion && rec?.status === 'success')) {
        if (upgradePollTimer) window.clearInterval(upgradePollTimer)
        upgradePollTimer = undefined
        upgradePolling.value = false
        showUpdateModal.value = false
        message.success(`已成功升级至 v${targetVersion}，即将刷新界面...`)
        window.setTimeout(() => window.location.reload(), 900)
        return
      }
      if (rec?.target_version === targetVersion && (rec.status === 'failed' || rec.status === 'rolled_back')) {
        if (upgradePollTimer) window.clearInterval(upgradePollTimer)
        upgradePollTimer = undefined
        upgradePolling.value = false
        message.error(rec.message || '升级未通过校验或已自动回滚')
        return
      }
    } catch {
      // Service is restarting; keep polling until it comes back up
      upgradeLiveHint.value = '面板服务正在原子重启并进行 30 秒健康探活检查，请稍候...'
    }

    if (attempts >= 30) {
      if (upgradePollTimer) window.clearInterval(upgradePollTimer)
      upgradePollTimer = undefined
      upgradePolling.value = false
      loadUpdateStatus()
    }
  }, 1500)
}

async function applySignedUpdate() {
  if (!checkResult.value?.asset) return
  const targetVer = checkResult.value.latest_version
  applyingUpdate.value = true
  try {
    await apiRequest('/lifecycle/update/apply', {
      method: 'POST',
      body: JSON.stringify({
        target_version: targetVer,
        download_url: checkResult.value.asset.url,
        sha256: checkResult.value.asset.sha256,
        minisig: checkResult.value.asset.minisig
      })
    })
    startUpgradeStatusPolling(targetVer)
  } catch (err: any) {
    message.error(err?.message || '发起自更新失败')
  } finally {
    applyingUpdate.value = false
  }
}

function backupBeforeUpgrade() {
  showUpdateModal.value = false
  createBackupNow()
}

async function rollbackPrevious() {
  rollingBack.value = true
  try {
    const res = await apiRequest<{ previous_version: string }>('/lifecycle/rollback', {
      method: 'POST'
    })
    message.success(`已成功回滚至 v${res.previous_version}（含升级前数据库快照）`)
    loadUpdateStatus()
  } catch (err: any) {
    message.error(err?.message || '版本回滚失败')
  } finally {
    rollingBack.value = false
  }
}

async function confirmUninstall() {
  const expected = requiredConfirmWord.value
  if (uninstallConfirmWord.value.trim() !== expected) {
    message.warning(`请输入大写 ${expected} 以确认执行`)
    return
  }
  const withWorkloads = uninstallMode.value === 'with_workloads'
  const removeSites = withWorkloads && uninstallRemoveSites.value
  const removeWebRuntimes = withWorkloads && uninstallRemoveWebRuntimes.value
  const removeApps = withWorkloads && uninstallRemoveApps.value
  const purgeAppData = removeApps && uninstallPurgeAppData.value

  uninstalling.value = true
  try {
    await apiRequest('/lifecycle/uninstall', {
      method: 'POST',
      body: JSON.stringify({
        purge: uninstallPurge.value,
        cron_mode: uninstallCronMode.value,
        remove_sites: removeSites,
        remove_web_runtimes: removeWebRuntimes,
        remove_apps: removeApps,
        purge_app_data: purgeAppData
      })
    })
    showUninstallModal.value = false
    if (removeSites || removeWebRuntimes || removeApps) {
      message.success('面板与所选受管业务环境的停止及清理卸载指令已受理。')
    } else {
      message.success('面板卸载指令已受理，已部署的网站与业务服务将继续正常运行。')
    }
  } catch (err: any) {
    message.error(err?.message || '卸载操作失败')
  } finally {
    uninstalling.value = false
  }
}

function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB']
  let i = 0
  let v = bytes
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024
    i++
  }
  return `${v.toFixed(1)} ${units[i]}`
}

const backupColumns: DataTableColumns<BackupArchiveItem> = [
  { title: '备份归档文件', key: 'name', ellipsis: { tooltip: true } },
  {
    title: '加密状态',
    key: 'encrypted',
    width: 110,
    render: (row) =>
      row.encrypted
        ? h(NTag, { size: 'small', type: 'success' }, { default: () => '密码加密' })
        : h(NTag, { size: 'small' }, { default: () => '未加密 (.tar.gz)' })
  },
  {
    title: '体积',
    key: 'size',
    width: 100,
    render: (row) => formatBytes(row.size)
  },
  {
    title: '生成时间',
    key: 'mod_time',
    width: 180,
    render: (row) => new Date(row.mod_time).toLocaleString()
  },
  {
    title: '操作',
    key: 'actions',
    width: 210,
    render: (row) =>
      h(
        NSpace,
        { size: 6 },
        {
          default: () => [
            remote.value ? h(NButton, { size: 'tiny', secondary: true, onClick: () => transferRemote('upload', row.name) }, {default: () => '上传远端'}) : null,
            h(
              NButton,
              { size: 'tiny', secondary: true, onClick: () => downloadBackup(row) },
              { default: () => '下载' }
            ),
            h(
              NButton,
              { size: 'tiny', type: 'warning', secondary: true, onClick: () => openRestoreModal(row) },
              { default: () => '恢复' }
            ),
            h(
              NPopconfirm,
              { onPositiveClick: () => deleteBackup(row.name) },
              {
                trigger: () =>
                  h(NButton, { size: 'tiny', type: 'error', quaternary: true }, { default: () => '删除' }),
                default: () => `确认删除备份 ${row.name}？`
              }
            )
          ]
        }
      )
  }
]

onMounted(() => {
  loadBackups()
  loadUpdateStatus()
})

onUnmounted(() => {
  if (taskPollTimer) window.clearInterval(taskPollTimer)
  if (upgradePollTimer) window.clearInterval(upgradePollTimer)
})
</script>

<template>
  <n-space vertical :size="16">
    <!-- 1. Backup & Disaster Recovery (§10.6) -->
    <n-card title="面板完整备份与灾难恢复" size="small">
      <n-alert type="warning" title="密钥与安全保管提示 (含 secret.key)" style="margin-bottom: 14px">
        完整备份包含 <code>panel.db</code>（<code>VACUUM INTO</code> 一致性快照）、<code>config.toml</code>、<code>secret.key</code> 主密钥、<code>identity.key</code> 以及面板和全部网站的 SSL 证书。<strong>若 <code>secret.key</code> 丢失，数据库中的加密凭据（如 DNS API 密钥、2FA 密钥）将无法解密</strong>，请务必异地安全保管备份文件，建议开启归档密码加密。
      </n-alert>

      <div class="zp-toolbar" style="margin-bottom: 14px">
        <n-space align="center" wrap>
          <n-input
            v-model:value="backupPassword"
            type="password"
            show-password-on="click"
            size="small"
            placeholder="可选备份加密密码 (Argon2id + AES-GCM)"
            style="width: 255px"
          />
          <n-button size="small" type="primary" @click="createBackupNow">立即创建备份</n-button>
          <input
            ref="fileInputRef"
            type="file"
            accept=".gz,.enc"
            style="display: none"
            @change="onUploadSelected"
          />
          <n-button size="small" secondary :loading="uploadingBackup" @click="fileInputRef?.click()">
            上传外部备份包
          </n-button>
        </n-space>

        <n-space align="center" wrap>
          <span style="font-size: 12px; color: var(--zp-text-secondary)">定时备份：</span>
          <n-switch v-model:value="autoEnabled" size="small" />
          <n-input v-model:value="autoSchedule" size="small" placeholder="30 2 * * *" style="width: 115px" />
          <span style="font-size: 12px; color: var(--zp-text-secondary)">保留份数</span>
          <n-input-number v-model:value="keepCount" size="small" :min="1" :max="365" style="width: 88px" />
          <n-button size="small" tertiary type="primary" :loading="savingSchedule" @click="saveBackupSchedule">
            保存定时策略
          </n-button>
        </n-space>
      </div>

      <n-space align="center" wrap style="margin-bottom: 12px">
        <BackupRemoteSettings :installed="rcloneInstalled" @changed="loadBackups" />
        <span>手动备份目标</span>
        <n-select v-model:value="remote" size="small" style="width: 190px" :options="[{label:'仅保存在本地',value:''}, ...remoteTargets.map(t => ({label:'本地 + ' + t.toUpperCase(),value:t}))]" />
        <n-button size="small" :disabled="!remote || listingRemote" @click="browseRemote">浏览远端备份</n-button>
        <small v-if="!remoteTargets.length">尚未配置异地存储；支持 S3、HTTPS WebDAV 和 FTPS。</small>
      </n-space>
      <n-modal v-model:show="browsingRemote" preset="card" :title="'远端归档 · ' + remote.toUpperCase()" style="max-width: 760px" :mask-closable="false">
        <p>下载会校验 SHA-256 并导入本地，不会覆盖同名文件。需要恢复时，再从本地列表选择。</p>
        <div v-if="listingRemote">正在读取…</div>
        <div v-else-if="!remoteKeys.length">未找到 ZeroPanel 上传的归档。</div>
        <div v-else style="max-height: 55vh; overflow: auto">
          <n-space v-for="key in remoteKeys" :key="key" align="center" justify="space-between">
            <span :title="key">{{ key.slice(66) }}</span>
            <n-button size="small" @click="transferRemote('fetch',key)">下载到本地</n-button>
          </n-space>
        </div>
      </n-modal>
      <n-data-table :columns="backupColumns" :data="backups" :loading="loadingBackups" :bordered="false" size="small" />
    </n-card>

    <!-- 2. Self-Update & Rollback (§10.5) -->
    <n-card title="在线更新与上一版本回滚" size="small">
      <n-space justify="space-between" align="center" wrap>
        <n-space align="center">
          <span>当前版本：<strong>v{{ updateStatus?.current_version || '0.1.0' }}</strong></span>
          <n-select
            v-model:value="updateChannel"
            size="small"
            style="width: 165px"
            :options="[
              { label: 'Stable 稳定通道', value: 'stable' },
              { label: 'Beta 预览通道', value: 'beta' }
            ]"
          />
          <n-button size="small" type="primary" secondary :loading="checkingUpdate" @click="checkUpdates">
            检查更新
          </n-button>
          <n-button
            v-if="checkResult && !checkResult.has_update && checkResult.notes"
            size="small"
            quaternary
            @click="showUpdateModal = true"
          >
            查看当前版本说明
          </n-button>
          <span style="font-size: 12px; opacity: 0.65">（仅在手动点击时联网查询，零后台遥测）</span>
        </n-space>

        <n-popconfirm v-if="updateStatus?.rollback_ready" @positive-click="rollbackPrevious">
          <template #trigger>
            <n-button size="small" type="warning" secondary :loading="rollingBack">
              回滚至上一版本 (v{{ updateStatus.rollback_version }})
            </n-button>
          </template>
          确认将二进制文件与数据库回滚至升级前快照 v{{ updateStatus.rollback_version }}？
        </n-popconfirm>
      </n-space>

      <n-alert
        v-if="updateStatus?.last_upgrade_status"
        :type="updateStatus.last_upgrade_status.status === 'success' ? 'success' : updateStatus.last_upgrade_status.status === 'running' ? 'info' : 'warning'"
        style="margin-top: 12px"
      >
        最近升级记录：{{ updateStatus.last_upgrade_status.message }}
      </n-alert>

      <n-card v-if="checkResult?.has_update" size="small" embedded style="margin-top: 12px">
        <n-space justify="space-between" align="center" wrap>
          <n-space align="center" :size="8">
            <n-tag size="small" type="success">新版本可用</n-tag>
            <strong>v{{ checkResult.current_version }} → v{{ checkResult.latest_version }}</strong>
            <span v-if="checkResult.published_at" style="font-size: 12px; opacity: 0.7">
              ({{ formatPublishedAt(checkResult.published_at) }})
            </span>
          </n-space>
          <n-button size="small" type="primary" @click="showUpdateModal = true">
            查看更新内容与升级
          </n-button>
        </n-space>
      </n-card>
    </n-card>

    <!-- 3. Decoupled or Full Cleanup Uninstall (§10.7) -->
    <n-card title="面板卸载与业务环境清理" size="small">
      <n-space justify="space-between" align="center" :wrap="false">
        <span style="font-size: 13px; opacity: 0.82">
          默认采用业务解耦模式（仅移除面板自身，Nginx、Caddy、PHP、数据库与网站继续照常运行）；退租或重置机器时，也可在弹窗中按需勾选一并停止并删除受管业务环境。
        </span>
        <n-button size="small" type="error" secondary style="flex-shrink: 0" @click="openUninstallModal">
          卸载面板
        </n-button>
      </n-space>
    </n-card>

    <!-- Restore Confirmation Modal -->
    <n-modal v-model:show="showRestoreModal" preset="card" title="从备份归档恢复面板" style="max-width: 520px" :mask-closable="false">
      <n-space vertical :size="12">
        <n-alert type="warning">
          恢复归档 <code>{{ restoreTarget?.name }}</code> 将替换当前 <code>panel.db</code>、<code>config.toml</code>、<code>secret.key</code> 与全部证书，并立即重新渲染 Web 服务器、PHP-FPM 隔离池及系统计划任务配置。
        </n-alert>
        <n-input
          v-if="restoreTarget?.encrypted"
          v-model:value="restorePassword"
          type="password"
          show-password-on="click"
          placeholder="请输入该加密备份归档的解密密码"
        />
        <n-space justify="end">
          <n-button @click="showRestoreModal = false">取消</n-button>
          <n-button type="warning" :loading="restoring" @click="confirmRestore">确认覆盖恢复</n-button>
        </n-space>
      </n-space>
    </n-modal>

    <!-- Uninstall Modal -->
    <n-modal v-model:show="showUninstallModal" preset="card" title="卸载 ZeroPanel 面板" style="max-width: 620px" :mask-closable="false">
      <n-space vertical :size="12">
        <div>
          <div style="margin-bottom: 8px; font-size: 13px; font-weight: 600">1. 选择卸载范围：</div>
          <div class="zp-mode-grid" style="margin-bottom: 0">
            <button
              type="button"
              class="zp-mode-card"
              :class="{ 'is-active': uninstallMode === 'panel_only' }"
              @click="uninstallMode = 'panel_only'; uninstallConfirmWord = ''"
            >
              <span class="zp-mode-card-icon"><ZpIcon name="shield" :size="16" /></span>
              <div>
                <div class="zp-mode-card-title">仅卸载面板 · 保留业务（推荐）</div>
                <div class="zp-mode-card-desc">Nginx/Caddy、PHP、数据库及网站目录原样保留继续运行</div>
              </div>
            </button>

            <button
              type="button"
              class="zp-mode-card"
              :class="{ 'is-danger-active': uninstallMode === 'with_workloads' }"
              @click="uninstallMode = 'with_workloads'; uninstallConfirmWord = ''"
            >
              <span class="zp-mode-card-icon"><ZpIcon name="layers" :size="16" /></span>
              <div>
                <div class="zp-mode-card-title">连同清理受管业务环境</div>
                <div class="zp-mode-card-desc">适用于退租或重置机器：按需停止并删除网站、运行环境与数据库</div>
              </div>
            </button>
          </div>
        </div>

        <n-alert v-if="uninstallMode === 'panel_only'" type="info" title="业务连续性保护已开启（默认）">
          当前仅移除 ZeroPanel 服务、二进制与面板端口防火墙规则；Nginx、Caddy、PHP-FPM、JDK/Python、数据库及网站目录均不会被停止或删除。
        </n-alert>

        <n-card v-else size="small" embedded>
          <n-space vertical :size="10">
            <n-space justify="space-between" align="center">
              <span style="font-size: 12.5px; font-weight: 600">勾选需要一并停止并删除的受管资源：</span>
              <n-button size="tiny" type="error" secondary @click="selectAllWorkloads">
                全选清空（整机重置）
              </n-button>
            </n-space>

            <n-space align="flex-start" :wrap="false">
              <n-switch v-model:value="uninstallRemoveSites" style="margin-top: 2px; flex-shrink: 0" />
              <div>
                <div style="font-size: 13px; font-weight: 500">停止并删除全部网站及网站根目录</div>
                <div style="font-size: 12px; opacity: 0.72">
                  卸载 Java/Python 守护服务、移除虚拟主机配置、回收 <code>zp_*</code> 隔离用户，并删除各网站的根目录文件
                </div>
              </div>
            </n-space>

            <n-space align="flex-start" :wrap="false">
              <n-switch v-model:value="uninstallRemoveWebRuntimes" style="margin-top: 2px; flex-shrink: 0" />
              <div>
                <div style="font-size: 13px; font-weight: 500">停止并卸载 Nginx、Caddy、PHP-FPM 及受管 JDK/Python 环境</div>
                <div style="font-size: 12px; opacity: 0.72">
                  卸载 Web 服务器与多版本 PHP 软件包、关闭 80/443 自动规则、移除面板安装的运行时（保留手动绑定的外部目录）
                </div>
              </div>
            </n-space>

            <n-space align="flex-start" :wrap="false">
              <n-switch
                v-model:value="uninstallRemoveApps"
                style="margin-top: 2px; flex-shrink: 0"
                @update:value="(v: boolean) => { if (!v) uninstallPurgeAppData = false }"
              />
              <div style="flex: 1; min-width: 0">
                <div style="font-size: 13px; font-weight: 500">停止并卸载数据库与中间件（MySQL / MariaDB / PostgreSQL / Redis 等）</div>
                <div style="font-size: 12px; opacity: 0.72">
                  停止数据库服务并移除已安装的软件包与配置文件
                </div>
                <div
                  v-if="uninstallRemoveApps"
                  style="margin-top: 8px; padding: 8px 10px; border-radius: 8px; border: 1px dashed rgba(239, 68, 68, 0.45); background: rgba(239, 68, 68, 0.06)"
                >
                  <n-space align="center" :wrap="false">
                    <n-switch v-model:value="uninstallPurgeAppData" size="small" style="flex-shrink: 0" />
                    <span style="font-size: 12.5px; color: #ef4444; font-weight: 500">
                      同时彻底删除数据库底层数据目录（如 <code>/var/lib/mysql</code>、<code>/var/lib/postgresql</code>，不可恢复！）
                    </span>
                  </n-space>
                </div>
              </div>
            </n-space>
          </n-space>
        </n-card>

        <n-alert v-if="hasDestructiveWorkloads" type="error" title="不可逆销毁确认">
          您已勾选清理受管业务环境或数据目录，执行前请务必完成备份。为防止误操作，本次需要在下方输入大写 <code>DESTROY</code> 确认。
        </n-alert>

        <div>
          <div style="margin-bottom: 6px; font-size: 13px">2. 面板计划任务处理方式（依赖 <code>zp cron-run</code>）：</div>
          <n-select
            v-model:value="uninstallCronMode"
            :options="[
              { label: '保留但注释掉 (推荐：便于管理员后续手动迁移命令)', value: 'comment' },
              { label: '直接删除面板托管的计划任务配置', value: 'delete' }
            ]"
          />
        </div>

        <n-space align="center" :wrap="false">
          <n-switch v-model:value="uninstallPurge" style="flex-shrink: 0" />
          <span style="font-size: 13px">
            同时彻底清除 <code>/var/lib/zeropanel</code> 面板数据目录、日志与 <code>zeropanel</code> 系统账号 (<code>--purge</code>)
          </span>
        </n-space>

        <n-input
          v-model:value="uninstallConfirmWord"
          :placeholder="`请输入大写 ${requiredConfirmWord} 确认执行卸载`"
        />
        <n-space justify="end">
          <n-button @click="showUninstallModal = false">取消</n-button>
          <n-button type="error" :loading="uninstalling" @click="confirmUninstall">
            {{ hasDestructiveWorkloads ? '确认清理选中业务并卸载面板' : '确认仅卸载面板' }}
          </n-button>
        </n-space>
      </n-space>
    </n-modal>

    <!-- Update Changelog & Atomic Upgrade Confirmation Modal -->
    <n-modal
      v-model:show="showUpdateModal"
      preset="card"
      :mask-closable="false"
      :closable="!applyingUpdate && !upgradePolling"
      :title="checkResult?.has_update ? `发现新版本 v${checkResult.latest_version}` : `版本说明 v${checkResult?.latest_version || updateStatus?.current_version || ''}`"
      style="max-width: 600px"
    >
      <n-space v-if="checkResult" vertical :size="12">
        <n-space align="center" wrap :size="8">
          <n-tag size="small" :type="checkResult.has_update ? 'primary' : 'default'">
            {{ checkResult.has_update ? `v${checkResult.current_version} → v${checkResult.latest_version}` : `当前已是最新版 v${checkResult.current_version}` }}
          </n-tag>
          <n-tag size="small" :type="checkResult.channel === 'beta' ? 'warning' : 'success'">
            {{ checkResult.channel === 'beta' ? 'Beta 预览通道' : 'Stable 稳定通道' }}
          </n-tag>
          <n-tag v-if="checkResult.platform_key" size="small" :bordered="false">
            {{ checkResult.platform_key }}
          </n-tag>
          <n-tag
            v-if="checkResult.has_update && hasInstallableUpdateAsset"
            size="small"
            :type="hasSignedUpdateAsset ? 'success' : 'info'"
          >
            {{ hasSignedUpdateAsset ? 'Minisign + SHA-256 双重校验' : 'HTTPS + SHA-256 完整性校验' }}
          </n-tag>
          <span v-if="checkResult.published_at" style="font-size: 12px; opacity: 0.68">
            发布于 {{ formatPublishedAt(checkResult.published_at) }}
          </span>
        </n-space>

        <div>
          <div style="margin-bottom: 6px; font-size: 13px; font-weight: 600">更新内容（Changelog）：</div>
          <div
            style="max-height: 280px; overflow-y: auto; padding: 12px 14px; border-radius: 8px; border: 1px solid var(--zp-border, rgba(128, 128, 128, 0.2)); background: rgba(128, 128, 128, 0.06); font-size: 13px; line-height: 1.68; white-space: pre-wrap; word-break: break-word"
          >{{ checkResult.notes || '暂无详细版本更新说明。' }}</div>
        </div>

        <div
          v-if="checkResult.asset?.sha256"
          style="padding: 8px 10px; border-radius: 6px; background: rgba(128, 128, 128, 0.05); font-size: 12px; opacity: 0.82; word-break: break-all"
        >
          <strong>SHA-256：</strong><code>{{ checkResult.asset.sha256 }}</code>
        </div>

        <n-alert v-if="checkResult.has_update && hasInstallableUpdateAsset" type="info">
          升级前将自动创建 <code>panel.db</code> 一致性快照并保留上一版二进制（<code>zp.prev</code>）；重启后若 30 秒健康探活未通过将自动无损回滚。
        </n-alert>

        <n-alert v-else-if="checkResult.has_update && !hasInstallableUpdateAsset" type="warning" title="未找到当前架构对应的发布包">
          远端更新清单中暂未包含当前系统架构（<code>{{ checkResult.platform_key }}</code>）的二进制下载地址或 SHA-256 校验值。
        </n-alert>

        <n-alert v-if="upgradeLiveHint" type="info">
          {{ upgradeLiveHint }}
        </n-alert>

        <n-space justify="space-between" align="center">
          <n-button
            v-if="checkResult.has_update"
            size="small"
            secondary
            :disabled="applyingUpdate || upgradePolling"
            @click="backupBeforeUpgrade"
          >
            先创建完整备份
          </n-button>
          <span v-else />

          <n-space>
            <n-button :disabled="applyingUpdate || upgradePolling" @click="showUpdateModal = false">
              {{ checkResult.has_update ? '稍后升级' : '关闭' }}
            </n-button>
            <n-button
              v-if="checkResult.has_update"
              type="primary"
              :disabled="!hasInstallableUpdateAsset || upgradePolling"
              :loading="applyingUpdate || upgradePolling"
              @click="applySignedUpdate"
            >
              {{ hasSignedUpdateAsset ? '验签并立即升级' : '校验并立即升级' }}
            </n-button>
          </n-space>
        </n-space>
      </n-space>
    </n-modal>

    <!-- Backup Task Progress Modal -->
    <n-modal v-model:show="showTaskModal" preset="card" title="备份任务进度" style="max-width: 600px" :mask-closable="false">
      <n-space vertical :size="10">
        <n-progress
          type="line"
          :percentage="watchedTask?.progress || 0"
          :status="watchedTask?.status === 'failed' ? 'error' : watchedTask?.status === 'success' ? 'success' : 'default'"
        />
        <pre class="zp-log-viewer" style="max-height: 220px">{{ watchedTaskLogs }}</pre>
      </n-space>
    </n-modal>
  </n-space>
</template>
