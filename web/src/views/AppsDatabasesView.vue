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
  NSelect,
  NSwitch,
  NAlert,
  NProgress,
  NPopconfirm,
  useMessage,
  type DataTableColumns
} from 'naive-ui'
import {
  apiRequest,
  type AppCatalogItem,
  type DBEngineOverviewItem,
  type DatabaseItem,
  type DatabaseUserItem,
  type SQLBackupItem,
  type TaskRecordItem
} from '../api'
import PageHeader from '../components/PageHeader.vue'
import ZpIcon from '../components/ZpIcon.vue'

const emit = defineEmits<{
  (e: 'open-store'): void
}>()

const message = useMessage()

// --- Shared Async Task Watcher ---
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
  watchedTaskLogs.value = '任务已进入串行队列，正在执行...\n'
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
          message.success('任务执行成功')
          onDone?.()
        } else {
          message.error(res.task.error_msg || '任务失败（已完成逆序回滚）')
        }
      }
    } catch {
      // ignore transient error
    }
  }
  poll()
  taskPollTimer = window.setInterval(poll, 1000)
}

// --- Tab 1: App Store (YAML Recipe Engine) ---
const apps = ref<AppCatalogItem[]>([])
const loadingApps = ref(false)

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

// --- Tab 2 & 3: Databases & Users ---
const engines = ref<DBEngineOverviewItem[]>([])
const engineFilter = ref('')
const databases = ref<DatabaseItem[]>([])
const loadingDBs = ref(false)

const showCreateDBModal = ref(false)
const dbEngine = ref<'mariadb' | 'mysql' | 'postgresql'>('mariadb')
const dbName = ref('')
const dbCharset = ref('utf8mb4')
const dbRemark = ref('')
const dbCreateUser = ref(true)
const dbUsername = ref('')
const dbPassword = ref('')
const dbHost = ref('127.0.0.1')
const creatingDB = ref(false)

const dbUsers = ref<DatabaseUserItem[]>([])
const loadingUsers = ref(false)
const showCreateUserModal = ref(false)
const uEngine = ref<'mariadb' | 'mysql' | 'postgresql'>('mariadb')
const uUsername = ref('')
const uPassword = ref('')
const uHost = ref('127.0.0.1')
const uPrivileges = ref<'ALL' | 'READONLY'>('ALL')
const uDatabases = ref<string[]>([])
const creatingUser = ref(false)

// SQL Backups Modal
const showDBBackupModal = ref(false)
const backupTargetDB = ref<DatabaseItem | null>(null)
const sqlBackups = ref<SQLBackupItem[]>([])
const loadingSQLBackups = ref(false)

const redisApp = computed(() => apps.value.find((a) => a.id === 'redis') || null)
const installedSQLEngines = computed(() =>
  engines.value.filter((e) => e.installed && (e.id === 'mariadb' || e.id === 'mysql' || e.id === 'postgresql'))
)

async function loadAll() {
  await Promise.all([loadApps(), loadEngines(), loadDatabases(), loadUsers()])
}

async function loadApps() {
  loadingApps.value = true
  try {
    const res = await apiRequest<{ items: AppCatalogItem[] }>('/nodes/local/apps')
    apps.value = res.items || []
  } catch (err: any) {
    message.error(err?.message || '加载应用目录失败')
  } finally {
    loadingApps.value = false
  }
}

async function loadEngines() {
  try {
    const res = await apiRequest<{ items: DBEngineOverviewItem[] }>('/nodes/local/databases/engines')
    engines.value = res.items || []
  } catch {
    // ignore
  }
}

async function loadDatabases() {
  loadingDBs.value = true
  try {
    const q = engineFilter.value ? `?engine=${encodeURIComponent(engineFilter.value)}` : ''
    const res = await apiRequest<{ items: DatabaseItem[] }>(`/nodes/local/databases${q}`)
    databases.value = res.items || []
  } catch (err: any) {
    message.error(err?.message || '加载数据库列表失败')
  } finally {
    loadingDBs.value = false
  }
}

async function loadUsers() {
  loadingUsers.value = true
  try {
    const res = await apiRequest<{ items: DatabaseUserItem[] }>('/nodes/local/databases/users')
    dbUsers.value = res.items || []
  } catch (err: any) {
    message.error(err?.message || '加载数据库账号失败')
  } finally {
    loadingUsers.value = false
  }
}

function openInstallOrConfig(app: AppCatalogItem, mode: 'install' | 'config') {
  activeApp.value = app
  editingAppMode.value = mode
  const init: Record<string, string> = {}
  for (const p of app.params || []) {
    if (mode === 'config' && app.current_params?.[p.key] !== undefined && app.current_params[p.key] !== '') {
      init[p.key] = app.current_params[p.key]
    } else if (p.default) {
      init[p.key] = p.default
    } else if (p.options && p.options.length > 0) {
      init[p.key] = p.options[0].value
    } else {
      init[p.key] = ''
    }
  }
  appFormParams.value = init
  showAppModal.value = true
}

async function submitAppForm() {
  if (!activeApp.value) return
  savingApp.value = true
  try {
    if (editingAppMode.value === 'install') {
      const res = await apiRequest<{ task_id: string }>(
        `/nodes/local/apps/${encodeURIComponent(activeApp.value.id)}/install`,
        {
          method: 'POST',
          body: JSON.stringify({ params: appFormParams.value })
        }
      )
      showAppModal.value = false
      watchTask(res.task_id, () => loadAll())
    } else {
      await apiRequest(`/nodes/local/apps/${encodeURIComponent(activeApp.value.id)}/config`, {
        method: 'PUT',
        body: JSON.stringify({ params: appFormParams.value })
      })
      showAppModal.value = false
      message.success('应用配置已重新渲染并重启生效')
      loadAll()
    }
  } catch (err: any) {
    message.error(err?.message || '提交失败')
  } finally {
    savingApp.value = false
  }
}

async function revealAppSecrets(app: AppCatalogItem) {
  try {
    const res = await apiRequest<{ secrets: Record<string, string> }>(
      `/nodes/local/apps/${encodeURIComponent(app.id)}/secrets`
    )
    revealedAppTitle.value = `${app.name} 管理凭据`
    revealedSecrets.value = res.secrets || {}
    showSecretsModal.value = true
  } catch (err: any) {
    message.error(err?.message || '读取凭据失败')
  }
}

async function confirmUninstallApp() {
  if (!uninstallTargetApp.value) return
  const id = uninstallTargetApp.value.id
  try {
    const res = await apiRequest<{ task_id: string }>(
      `/nodes/local/apps/${encodeURIComponent(id)}?purge_data=${uninstallPurgeData.value}`,
      { method: 'DELETE' }
    )
    showUninstallAppModal.value = false
    watchTask(res.task_id, () => loadAll())
  } catch (err: any) {
    message.error(err?.message || '卸载应用失败')
  }
}

async function submitImportRecipe() {
  if (!customRecipeYAML.value.trim()) {
    message.warning('请粘贴 YAML 配方内容')
    return
  }
  importingRecipe.value = true
  try {
    const res = await apiRequest<{ id: string; name: string }>('/nodes/local/apps/recipes/import', {
      method: 'POST',
      body: JSON.stringify({
        recipe_yaml: customRecipeYAML.value,
        template_content: customTemplateContent.value
      })
    })
    showImportRecipeModal.value = false
    customRecipeYAML.value = ''
    customTemplateContent.value = ''
    message.success(`配方 ${res.name} (${res.id}) 已动态载入应用商店`)
    loadApps()
  } catch (err: any) {
    message.error(err?.message || '导入配方失败')
  } finally {
    importingRecipe.value = false
  }
}

function openCreateDB() {
  if (installedSQLEngines.value.length > 0) {
    dbEngine.value = installedSQLEngines.value[0].id as 'mariadb' | 'mysql' | 'postgresql'
  }
  dbName.value = ''
  dbCharset.value = dbEngine.value === 'postgresql' ? 'UTF8' : 'utf8mb4'
  dbRemark.value = ''
  dbCreateUser.value = true
  dbUsername.value = ''
  dbPassword.value = ''
  dbHost.value = '127.0.0.1'
  showCreateDBModal.value = true
}

async function submitCreateDB() {
  creatingDB.value = true
  try {
    const res = await apiRequest<{ item: DatabaseItem; initial_password?: string }>('/nodes/local/databases', {
      method: 'POST',
      body: JSON.stringify({
        engine: dbEngine.value,
        name: dbName.value.trim(),
        charset: dbCharset.value,
        remark: dbRemark.value.trim(),
        create_user: dbCreateUser.value,
        username: dbUsername.value.trim(),
        password: dbPassword.value.trim(),
        host: dbHost.value.trim()
      })
    })
    showCreateDBModal.value = false
    if (res.initial_password) {
      revealedAppTitle.value = `数据库 ${res.item.name} 专属账号凭据`
      revealedSecrets.value = {
        username: res.item.owner_user,
        password: res.initial_password
      }
      showSecretsModal.value = true
    } else {
      message.success(`数据库 ${res.item.name} 已创建`)
    }
    loadDatabases()
    loadUsers()
  } catch (err: any) {
    message.error(err?.message || '创建数据库失败')
  } finally {
    creatingDB.value = false
  }
}

async function deleteDatabase(row: DatabaseItem) {
  try {
    await apiRequest(`/nodes/local/databases/${row.id}`, { method: 'DELETE' })
    message.success(`已删除数据库 ${row.name}`)
    loadDatabases()
  } catch (err: any) {
    message.error(err?.message || '删除数据库失败')
  }
}

async function openDBBackups(row: DatabaseItem) {
  backupTargetDB.value = row
  showDBBackupModal.value = true
  await refreshSQLBackups()
}

async function refreshSQLBackups() {
  if (!backupTargetDB.value) return
  loadingSQLBackups.value = true
  try {
    const res = await apiRequest<{ items: SQLBackupItem[] }>(
      `/nodes/local/databases/${backupTargetDB.value.id}/backups`
    )
    sqlBackups.value = res.items || []
  } catch {
    // ignore
  } finally {
    loadingSQLBackups.value = false
  }
}

async function triggerDBBackup() {
  if (!backupTargetDB.value) return
  try {
    const res = await apiRequest<{ task_id: string }>(
      `/nodes/local/databases/${backupTargetDB.value.id}/backup`,
      { method: 'POST' }
    )
    watchTask(res.task_id, () => refreshSQLBackups())
  } catch (err: any) {
    message.error(err?.message || '发起数据库备份失败')
  }
}

async function triggerDBRestore(backupName: string) {
  if (!backupTargetDB.value) return
  try {
    const res = await apiRequest<{ task_id: string }>(
      `/nodes/local/databases/${backupTargetDB.value.id}/restore`,
      {
        method: 'POST',
        body: JSON.stringify({ backup_name: backupName })
      }
    )
    watchTask(res.task_id)
  } catch (err: any) {
    message.error(err?.message || '发起恢复失败')
  }
}

async function submitCreateUser() {
  creatingUser.value = true
  try {
    const res = await apiRequest<{ item: DatabaseUserItem; password: string }>('/nodes/local/databases/users', {
      method: 'POST',
      body: JSON.stringify({
        engine: uEngine.value,
        username: uUsername.value.trim(),
        password: uPassword.value.trim(),
        host: uHost.value.trim(),
        privileges: uPrivileges.value,
        databases: uDatabases.value
      })
    })
    showCreateUserModal.value = false
    uUsername.value = ''
    uPassword.value = ''
    uDatabases.value = []
    revealedAppTitle.value = `账号 ${res.item.username} 已创建`
    revealedSecrets.value = { username: res.item.username, password: res.password }
    showSecretsModal.value = true
    loadUsers()
  } catch (err: any) {
    message.error(err?.message || '创建数据库账号失败')
  } finally {
    creatingUser.value = false
  }
}

async function revealUserPassword(row: DatabaseUserItem) {
  try {
    const res = await apiRequest<{ password: string }>(`/nodes/local/databases/users/${row.id}/reveal`, {
      method: 'POST'
    })
    revealedAppTitle.value = `账号 ${row.username}@${row.host} 密码`
    revealedSecrets.value = { username: row.username, password: res.password }
    showSecretsModal.value = true
  } catch (err: any) {
    message.error(err?.message || '读取密码失败')
  }
}

async function resetUserPassword(row: DatabaseUserItem) {
  try {
    const res = await apiRequest<{ password: string }>(`/nodes/local/databases/users/${row.id}/password`, {
      method: 'POST',
      body: JSON.stringify({ password: '' })
    })
    revealedAppTitle.value = `账号 ${row.username} 已重置随机强密码`
    revealedSecrets.value = { username: row.username, password: res.password }
    showSecretsModal.value = true
  } catch (err: any) {
    message.error(err?.message || '重置密码失败')
  }
}

async function deleteDBUser(row: DatabaseUserItem) {
  try {
    await apiRequest(`/nodes/local/databases/users/${row.id}`, { method: 'DELETE' })
    message.success('已删除数据库账号')
    loadUsers()
  } catch (err: any) {
    message.error(err?.message || '删除账号失败')
  }
}

async function flushRedis(dbIndex: number) {
  try {
    await apiRequest('/nodes/local/redis/flush', {
      method: 'POST',
      body: JSON.stringify({ db_index: dbIndex })
    })
    message.success(dbIndex < 0 ? '已执行 Redis FLUSHALL 清空全部缓存' : `已清空 Redis DB ${dbIndex}`)
  } catch (err: any) {
    message.error(err?.message || '清空 Redis 失败')
  }
}

const dbColumns: DataTableColumns<DatabaseItem> = [
  { title: '数据库名', key: 'name', width: 180, render: (row) => h('strong', row.name) },
  {
    title: '引擎',
    key: 'engine',
    width: 115,
    render: (row) => h(NTag, { size: 'small', type: 'info' }, { default: () => row.engine })
  },
  { title: '字符集', key: 'charset', width: 110 },
  {
    title: '绑定账号',
    key: 'owner_user',
    width: 140,
    render: (row) => (row.owner_user ? h('code', row.owner_user) : '-')
  },
  { title: '备注', key: 'remark', ellipsis: { tooltip: true } },
  {
    title: '操作',
    key: 'actions',
    width: 190,
    render: (row) =>
      h(
        NSpace,
        { size: 6 },
        {
          default: () => [
            h(
              NButton,
              { size: 'tiny', type: 'primary', secondary: true, onClick: () => openDBBackups(row) },
              { default: () => '备份 / 恢复' }
            ),
            h(
              NPopconfirm,
              { onPositiveClick: () => deleteDatabase(row) },
              {
                trigger: () =>
                  h(NButton, { size: 'tiny', type: 'error', quaternary: true }, { default: () => '删除' }),
                default: () => `确认删除数据库 ${row.name}？`
              }
            )
          ]
        }
      )
  }
]

const userColumns: DataTableColumns<DatabaseUserItem> = [
  { title: '用户名', key: 'username', width: 160, render: (row) => h('code', row.username) },
  { title: '引擎', key: 'engine', width: 115 },
  { title: '授权主机', key: 'host', width: 130 },
  { title: '权限级别', key: 'privileges', width: 100 },
  {
    title: '授权数据库',
    key: 'databases',
    render: (row) => (row.databases || []).join(', ') || '-'
  },
  {
    title: '操作',
    key: 'actions',
    width: 230,
    render: (row) =>
      h(
        NSpace,
        { size: 6 },
        {
          default: () => [
            h(
              NButton,
              { size: 'tiny', secondary: true, onClick: () => revealUserPassword(row) },
              { default: () => '查看密码' }
            ),
            h(
              NPopconfirm,
              { onPositiveClick: () => resetUserPassword(row) },
              {
                trigger: () =>
                  h(NButton, { size: 'tiny', type: 'warning', secondary: true }, { default: () => '重置密码' }),
                default: () => `确认重置账号 ${row.username} 的随机密码？`
              }
            ),
            h(
              NPopconfirm,
              { onPositiveClick: () => deleteDBUser(row) },
              {
                trigger: () =>
                  h(NButton, { size: 'tiny', type: 'error', quaternary: true }, { default: () => '删除' }),
                default: () => `确认删除账号 ${row.username}？`
              }
            )
          ]
        }
      )
  }
]

onMounted(() => {
  loadAll()
})

onUnmounted(() => {
  if (taskPollTimer) window.clearInterval(taskPollTimer)
})
</script>

<template>
  <div class="zp-page">
    <PageHeader
      icon="database"
      tone="sky"
      title="数据库管理"
      subtitle="集中管理 MariaDB / MySQL / PostgreSQL / Redis 数据库实例、授权账号与 SQL 备份恢复（引擎安装与升级请前往插件商店）"
    >
      <template #extra>
        <n-button size="small" type="primary" secondary @click="emit('open-store')">前往插件商店管理数据库引擎</n-button>
        <n-button size="small" @click="loadAll">刷新</n-button>
      </template>
    </PageHeader>

    <!-- Engine & Instance Summary Strip -->
    <div v-if="engines.some((e) => e.installed)" class="zp-stat-strip">
      <div v-for="eng in engines.filter((e) => e.installed)" :key="eng.id" class="zp-stat-pill">
        <div class="zp-stat-icon" :class="eng.installed && eng.running ? 'is-emerald' : 'is-sky'">
          <ZpIcon name="database" :size="18" />
        </div>
        <div>
          <div style="display: flex; align-items: center; gap: 6px; flex-wrap: wrap">
            <strong style="font-size: 14px">{{ eng.name }}</strong>
            <n-tag v-if="eng.installed && eng.version" size="tiny" type="info" :bordered="false">
              {{ eng.params?.db_version === 'distro' ? '系统源' : `v${eng.version}` }}
            </n-tag>
            <n-tag v-if="eng.installed" size="tiny" :bordered="false" :type="eng.running ? 'success' : 'error'">
              {{ eng.running ? '运行中' : '已停止' }}
            </n-tag>
          </div>
          <div style="font-size: 12px; color: var(--zp-text-muted); margin-top: 2px">
            <span>监听 <code>{{ eng.bind }}:{{ eng.port }}</code></span>
          </div>
        </div>
      </div>
    </div>

    <n-card size="small">
      <n-tabs type="line" animated>
        <!-- Tab 1: Relational Databases -->
        <n-tab-pane name="databases" :tab="`关系型数据库 (${databases.length})`">
          <div class="zp-toolbar" style="margin-bottom: 12px">
            <n-space>
              <n-button
                size="small"
                type="primary"
                :disabled="installedSQLEngines.length === 0"
                @click="openCreateDB"
              >
                + 新建数据库
              </n-button>
              <n-select
                v-model:value="engineFilter"
                size="small"
                style="width: 175px"
                :options="[
                  { label: '全部数据库引擎', value: '' },
                  { label: 'MariaDB', value: 'mariadb' },
                  { label: 'MySQL', value: 'mysql' },
                  { label: 'PostgreSQL', value: 'postgresql' }
                ]"
                @update:value="loadDatabases"
              />
            </n-space>
            <n-button size="small" @click="loadDatabases" :loading="loadingDBs">刷新</n-button>
          </div>

          <n-alert v-if="installedSQLEngines.length === 0" type="info" style="margin-bottom: 12px">
            当前尚未安装关系型数据库引擎（如仅安装了 Redis），如需新建 SQL 数据库请前往「插件商店」安装 MariaDB、MySQL 或 PostgreSQL。
          </n-alert>

          <n-data-table :columns="dbColumns" :data="databases" :loading="loadingDBs" :bordered="false" size="small" />
        </n-tab-pane>

        <!-- Tab 3: Database Users -->
        <n-tab-pane name="users" :tab="`数据库账号 (${dbUsers.length})`">
          <div class="zp-toolbar" style="margin-bottom: 12px">
            <n-button
              size="small"
              type="primary"
              :disabled="installedSQLEngines.length === 0"
              @click="showCreateUserModal = true"
            >
              + 新建数据库账号
            </n-button>
            <n-button size="small" @click="loadUsers" :loading="loadingUsers">刷新</n-button>
          </div>
          <n-data-table :columns="userColumns" :data="dbUsers" :loading="loadingUsers" :bordered="false" size="small" />
        </n-tab-pane>

        <!-- Tab 4: Redis Instance -->
        <n-tab-pane name="redis" tab="Redis 缓存调优">
          <template v-if="redisApp?.installed">
            <div class="zp-toolbar" style="margin-bottom: 14px">
              <div>
                <strong>Redis v{{ redisApp.version }}</strong>
                <n-tag size="small" :bordered="false" :type="redisApp.running ? 'success' : 'error'" style="margin-left: 8px">
                  {{ redisApp.running ? '运行中' : '已停止' }}
                </n-tag>
                <span style="margin-left: 12px; font-size: 13px; color: var(--zp-text-secondary)">
                  监听：<code>{{ redisApp.current_params?.bind || '127.0.0.1' }}:{{ redisApp.current_params?.port || '6379' }}</code>
                  · 内存上限：<code>{{ redisApp.current_params?.maxmemory || '256mb' }}</code>
                </span>
              </div>
              <n-space>
                <n-button size="small" secondary @click="revealAppSecrets(redisApp)">查看访问密码</n-button>
                <n-button size="small" type="primary" secondary @click="openInstallOrConfig(redisApp, 'config')">
                  调整端口 / 内存 / 密码
                </n-button>
                <n-popconfirm @positive-click="flushRedis(-1)">
                  <template #trigger>
                    <n-button size="small" type="error" secondary>清空全部缓存 (FLUSHALL)</n-button>
                  </template>
                  确认清空 Redis 实例中的全部键值数据？
                </n-popconfirm>
              </n-space>
            </div>
          </template>
          <n-alert v-else type="info">
            Redis 尚未安装，请前往「插件商店」一键安装 Redis。
          </n-alert>
        </n-tab-pane>
      </n-tabs>
    </n-card>

    <!-- App Install / Config Modal -->
    <n-modal
      v-model:show="showAppModal"
      preset="card"
      :title="editingAppMode === 'install' ? `安装 ${activeApp?.name || ''}` : `调整 ${activeApp?.name || ''} 配置`"
      style="max-width: 580px"
      :mask-closable="false"
    >
      <n-form label-placement="left" label-width="145" @submit.prevent="submitAppForm">
        <n-form-item v-for="p in activeApp?.params || []" :key="p.key" :label="p.label || p.key">
          <div style="width: 100%">
            <n-select
              v-if="p.options && p.options.length > 0"
              v-model:value="appFormParams[p.key]"
              :options="p.options"
              :disabled="editingAppMode === 'config' && Boolean(p.immutable)"
            />
            <n-input
              v-else
              v-model:value="appFormParams[p.key]"
              :type="p.secret ? 'password' : 'text'"
              show-password-on="click"
              :disabled="editingAppMode === 'config' && Boolean(p.immutable)"
              :placeholder="p.secret ? '留空自动生成高强度随机密码（配置更新时留空保持原密码）' : p.default"
            />
            <div
              v-if="editingAppMode === 'config' && p.immutable"
              style="margin-top: 5px; font-size: 12px; color: var(--zp-text-muted); line-height: 1.45"
            >
              已装大版本已锁定以保护数据目录格式；如需跨大版本迁移，请先在「关系型数据库」导出 .sql.gz 备份后重装目标版本。
            </div>
            <div
              v-else-if="p.description"
              style="margin-top: 5px; font-size: 12px; color: var(--zp-text-muted); line-height: 1.45"
            >
              {{ p.description }}
            </div>
          </div>
        </n-form-item>
        <n-space justify="end">
          <n-button @click="showAppModal = false">取消</n-button>
          <n-button type="primary" :loading="savingApp" attr-type="submit">
            {{ editingAppMode === 'install' ? '开始安装' : '保存并重启服务' }}
          </n-button>
        </n-space>
      </n-form>
    </n-modal>

    <!-- Create Database Modal -->
    <n-modal v-model:show="showCreateDBModal" preset="card" title="新建数据库" style="max-width: 540px" :mask-closable="false">
      <n-form label-placement="left" label-width="120" @submit.prevent="submitCreateDB">
        <n-form-item label="数据库引擎">
          <n-select
            v-model:value="dbEngine"
            :options="
              installedSQLEngines.map((e) => ({
                label: e.version ? `${e.name} (v${e.version})` : e.name,
                value: e.id
              }))
            "
          />
        </n-form-item>
        <n-form-item label="数据库名称">
          <n-input v-model:value="dbName" placeholder="如 wordpress_prod" />
        </n-form-item>
        <n-form-item label="字符集">
          <n-select
            v-model:value="dbCharset"
            :options="
              dbEngine === 'postgresql'
                ? [{ label: 'UTF8', value: 'UTF8' }]
                : [
                    { label: 'utf8mb4 (推荐支持 Emoji)', value: 'utf8mb4' },
                    { label: 'utf8', value: 'utf8' }
                  ]
            "
          />
        </n-form-item>
        <n-form-item label="同步创建账号">
          <n-switch v-model:value="dbCreateUser" size="small" />
        </n-form-item>
        <template v-if="dbCreateUser">
          <n-form-item label="专属用户名">
            <n-input v-model:value="dbUsername" placeholder="留空默认与数据库同名" />
          </n-form-item>
          <n-form-item label="账号密码">
            <n-input
              v-model:value="dbPassword"
              type="password"
              show-password-on="click"
              placeholder="留空自动生成 18 位强密码（AES-GCM 加密存储）"
            />
          </n-form-item>
          <n-form-item label="授权来源主机">
            <n-input v-model:value="dbHost" placeholder="127.0.0.1 或 localhost 或 %" />
          </n-form-item>
        </template>
        <n-form-item label="备注">
          <n-input v-model:value="dbRemark" placeholder="选填" />
        </n-form-item>
        <n-space justify="end">
          <n-button @click="showCreateDBModal = false">取消</n-button>
          <n-button type="primary" :loading="creatingDB" attr-type="submit">立即创建</n-button>
        </n-space>
      </n-form>
    </n-modal>

    <!-- Create Standalone User Modal -->
    <n-modal v-model:show="showCreateUserModal" preset="card" title="新建数据库账号" style="max-width: 520px" :mask-closable="false">
      <n-form label-placement="left" label-width="115" @submit.prevent="submitCreateUser">
        <n-form-item label="数据库引擎">
          <n-select
            v-model:value="uEngine"
            :options="installedSQLEngines.map((e) => ({ label: e.name, value: e.id }))"
          />
        </n-form-item>
        <n-form-item label="用户名">
          <n-input v-model:value="uUsername" placeholder="如 app_reader" />
        </n-form-item>
        <n-form-item label="密码">
          <n-input v-model:value="uPassword" type="password" show-password-on="click" placeholder="留空自动生成" />
        </n-form-item>
        <n-form-item label="授权主机">
          <n-input v-model:value="uHost" placeholder="127.0.0.1" />
        </n-form-item>
        <n-form-item label="权限级别">
          <n-select
            v-model:value="uPrivileges"
            :options="[
              { label: '读写全部权限 (ALL PRIVILEGES)', value: 'ALL' },
              { label: '只读查询权限 (READONLY)', value: 'READONLY' }
            ]"
          />
        </n-form-item>
        <n-form-item label="授权数据库">
          <n-select
            v-model:value="uDatabases"
            multiple
            :options="
              databases
                .filter((d) => d.engine === uEngine)
                .map((d) => ({ label: d.name, value: d.name }))
            "
          />
        </n-form-item>
        <n-space justify="end">
          <n-button @click="showCreateUserModal = false">取消</n-button>
          <n-button type="primary" :loading="creatingUser" attr-type="submit">创建账号</n-button>
        </n-space>
      </n-form>
    </n-modal>

    <!-- SQL Backups & Restore Modal -->
    <n-modal
      v-model:show="showDBBackupModal"
      preset="card"
      :title="`SQL 备份与恢复 — ${backupTargetDB?.name || ''}`"
      style="max-width: 600px"
      :mask-closable="false"
    >
      <n-space justify="space-between" style="margin-bottom: 12px">
        <n-button size="small" type="primary" @click="triggerDBBackup">立即导出 .sql.gz 备份</n-button>
        <n-button size="small" @click="refreshSQLBackups" :loading="loadingSQLBackups">刷新</n-button>
      </n-space>
      <div v-if="sqlBackups.length === 0" style="padding: 16px 0; text-align: center; opacity: 0.65">
        暂无 SQL 备份记录
      </div>
      <div v-else>
        <div
          v-for="b in sqlBackups"
          :key="b.name"
          style="display: flex; justify-content: space-between; align-items: center; padding: 8px 0; border-bottom: 1px solid rgba(128,128,128,0.15)"
        >
          <div>
            <code>{{ b.name }}</code>
            <span style="margin-left: 10px; font-size: 12px; opacity: 0.65">
              {{ new Date(b.mod_time).toLocaleString() }}
            </span>
          </div>
          <n-popconfirm @positive-click="triggerDBRestore(b.name)">
            <template #trigger>
              <n-button size="tiny" type="warning" secondary>导入恢复</n-button>
            </template>
            确认将 {{ b.name }} 导入恢复至数据库 {{ backupTargetDB?.name }}？
          </n-popconfirm>
        </div>
      </div>
    </n-modal>

    <!-- Reveal Credentials Modal -->
    <n-modal v-model:show="showSecretsModal" preset="card" :title="revealedAppTitle" style="max-width: 480px" :mask-closable="false">
      <div v-for="(val, k) in revealedSecrets" :key="k" style="margin-bottom: 10px">
        <div style="font-size: 12px; opacity: 0.7; margin-bottom: 4px">{{ k }}</div>
        <n-input :value="val" readonly />
      </div>
      <n-space justify="end" style="margin-top: 12px">
        <n-button type="primary" @click="showSecretsModal = false">关闭</n-button>
      </n-space>
    </n-modal>

    <!-- Uninstall App Modal -->
    <n-modal v-model:show="showUninstallAppModal" preset="card" :title="`卸载 ${uninstallTargetApp?.name || ''}`" style="max-width: 460px" :mask-closable="false">
      <n-space vertical :size="12">
        <div>确认卸载 {{ uninstallTargetApp?.name }} 服务及软件包？</div>
        <n-space align="center">
          <n-switch v-model:value="uninstallPurgeData" size="small" />
          <span style="font-size: 13px">同时删除数据目录（默认保留数据目录以防误删）</span>
        </n-space>
        <n-space justify="end">
          <n-button @click="showUninstallAppModal = false">取消</n-button>
          <n-button type="error" @click="confirmUninstallApp">确认卸载</n-button>
        </n-space>
      </n-space>
    </n-modal>

    <!-- Import Custom YAML Recipe Modal -->
    <n-modal v-model:show="showImportRecipeModal" preset="card" title="导入自定义 YAML 应用配方" style="max-width: 640px" :mask-closable="false">
      <n-form @submit.prevent="submitImportRecipe">
        <n-form-item label="配方 YAML 定义">
          <n-input
            v-model:value="customRecipeYAML"
            type="textarea"
            :rows="8"
            placeholder="id: minio&#10;name: MinIO..."
            style="font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px"
          />
        </n-form-item>
        <n-form-item label="可选配置模板 (.tmpl)">
          <n-input
            v-model:value="customTemplateContent"
            type="textarea"
            :rows="4"
            placeholder="若配方使用 config.template，可在此粘贴对应 Go text/template 内容"
            style="font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px"
          />
        </n-form-item>
        <n-space justify="end">
          <n-button @click="showImportRecipeModal = false">取消</n-button>
          <n-button type="primary" :loading="importingRecipe" attr-type="submit">校验并导入配方</n-button>
        </n-space>
      </n-form>
    </n-modal>

    <!-- Async Task Progress Modal -->
    <n-modal v-model:show="showTaskModal" preset="card" title="异步安装 / 备份任务输出" style="max-width: 640px" :mask-closable="false">
      <n-space vertical :size="10">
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
