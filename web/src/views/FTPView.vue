<script setup lang="ts">
import { ref, onMounted, h } from 'vue'
import {
  NCard,
  NTabs,
  NTabPane,
  NSpace,
  NButton,
  NTag,
  NInput,
  NInputNumber,
  NSwitch,
  NDataTable,
  NAlert,
  NModal,
  NForm,
  NFormItem,
  NPopconfirm,
  useMessage,
  type DataTableColumns
} from 'naive-ui'
import {
  apiRequest,
  type FTPStatusResponse,
  type FTPServerConfig,
  type FTPUserItem
} from '../api'
import PageHeader from '../components/PageHeader.vue'
import PathPickerModal from '../components/PathPickerModal.vue'

const emit = defineEmits<{
  (e: 'open-store'): void
}>()

const message = useMessage()

const loading = ref(false)
const state = ref<FTPStatusResponse | null>(null)
const actingService = ref(false)

// Server config form
const savingCfg = ref(false)
const cfgForm = ref<FTPServerConfig>({
  port: 21,
  pasv_min_port: 39000,
  pasv_max_port: 40000,
  pasv_address: '',
  tls_enabled: true,
  require_tls: false
})

// Create / Edit FTP User modal
const showUserModal = ref(false)
const editingUser = ref<FTPUserItem | null>(null)
const uUsername = ref('')
const uPassword = ref('')
const uRootDir = ref('/var/www')
const uWritable = ref(true)
const uRemark = ref('')
const savingUser = ref(false)

// Directory picker integration
const showDirPicker = ref(false)

// Revealed password modal
const showRevealModal = ref(false)
const revealedUser = ref('')
const revealedPass = ref('')

// Logs
const logsText = ref('')
const loadingLogs = ref(false)

const userColumns: DataTableColumns<FTPUserItem> = [
  {
    title: 'FTP 用户名',
    key: 'username',
    width: 155,
    render: (row) => h('strong', row.username)
  },
  {
    title: 'Chroot 锁定目录',
    key: 'root_dir',
    render: (row) => h('code', { style: 'font-size: 12.5px' }, row.root_dir)
  },
  {
    title: '访问权限',
    key: 'writable',
    width: 105,
    render: (row) =>
      h(
        NTag,
        { size: 'small', bordered: false, type: row.writable ? 'success' : 'info' },
        { default: () => (row.writable ? '读写' : '只读') }
      )
  },
  {
    title: '允许登录',
    key: 'enabled',
    width: 100,
    render: (row) =>
      h(NSwitch, {
        size: 'small',
        value: row.enabled,
        onUpdateValue: (val: boolean) => toggleUserEnabled(row, val)
      })
  },
  {
    title: '备注',
    key: 'remark',
    width: 165,
    ellipsis: { tooltip: true }
  },
  {
    title: '操作',
    key: 'actions',
    width: 220,
    render: (row) =>
      h(NSpace, { size: 6 }, () => [
        h(
          NButton,
          { size: 'tiny', secondary: true, onClick: () => revealPassword(row) },
          { default: () => '查看密码' }
        ),
        h(
          NButton,
          { size: 'tiny', type: 'primary', secondary: true, onClick: () => openEditUser(row) },
          { default: () => '编辑 / 改密' }
        ),
        h(
          NPopconfirm,
          { onPositiveClick: () => deleteUser(row) },
          {
            trigger: () =>
              h(NButton, { size: 'tiny', type: 'error', quaternary: true }, { default: () => '删除' }),
            default: () => `确认删除 FTP 账号 ${row.username} 吗？（不会删除目录内的任何网站文件）`
          }
        )
      ])
  }
]

async function loadStatus() {
  loading.value = true
  try {
    const res = await apiRequest<FTPStatusResponse>('/nodes/local/ftp/status')
    state.value = res
    if (res.config) {
      cfgForm.value = { ...res.config }
    }
  } catch (err: any) {
    message.error(err?.message || '加载 FTP 服务状态失败')
  } finally {
    loading.value = false
  }
}

async function serviceAction(action: 'start' | 'stop' | 'restart') {
  actingService.value = true
  try {
    await apiRequest(`/nodes/local/ftp/service/${action}`, { method: 'POST' })
    message.success(`FTP 服务执行 ${action} 成功`)
    await loadStatus()
  } catch (err: any) {
    message.error(err?.message || '服务操作失败')
  } finally {
    actingService.value = false
  }
}

function openCreateUser() {
  editingUser.value = null
  uUsername.value = ''
  uPassword.value = ''
  uRootDir.value = '/var/www'
  uWritable.value = true
  uRemark.value = ''
  showUserModal.value = true
}

function openEditUser(row: FTPUserItem) {
  editingUser.value = row
  uUsername.value = row.username
  uPassword.value = ''
  uRootDir.value = row.root_dir
  uWritable.value = row.writable
  uRemark.value = row.remark || ''
  showUserModal.value = true
}

async function submitUserForm() {
  if (!uRootDir.value.trim()) {
    message.warning('请选择或输入 FTP 根目录路径')
    return
  }
  savingUser.value = true
  try {
    if (!editingUser.value) {
      if (!uUsername.value.trim()) {
        message.warning('请输入 FTP 用户名')
        savingUser.value = false
        return
      }
      const res = await apiRequest<{ item: FTPUserItem; password: string }>('/nodes/local/ftp/users', {
        method: 'POST',
        body: JSON.stringify({
          username: uUsername.value.trim(),
          password: uPassword.value.trim(),
          root_dir: uRootDir.value.trim(),
          writable: uWritable.value,
          remark: uRemark.value.trim()
        })
      })
      showUserModal.value = false
      revealedUser.value = res.item.username
      revealedPass.value = res.password
      showRevealModal.value = true
      message.success(`FTP 账号 ${res.item.username} 已创建`)
    } else {
      await apiRequest(`/nodes/local/ftp/users/${editingUser.value.id}`, {
        method: 'PUT',
        body: JSON.stringify({
          root_dir: uRootDir.value.trim(),
          writable: uWritable.value,
          password: uPassword.value.trim(),
          remark: uRemark.value.trim()
        })
      })
      showUserModal.value = false
      message.success(`FTP 账号 ${editingUser.value.username} 已更新`)
    }
    await loadStatus()
  } catch (err: any) {
    message.error(err?.message || '保存 FTP 账号失败')
  } finally {
    savingUser.value = false
  }
}

async function toggleUserEnabled(row: FTPUserItem, enabled: boolean) {
  try {
    await apiRequest(`/nodes/local/ftp/users/${row.id}`, {
      method: 'PUT',
      body: JSON.stringify({
        root_dir: row.root_dir,
        writable: row.writable,
        enabled,
        remark: row.remark
      })
    })
    row.enabled = enabled
    message.success(enabled ? `已允许 ${row.username} 登录` : `已暂停 ${row.username} 登录`)
  } catch (err: any) {
    message.error(err?.message || '切换登录状态失败')
  }
}

async function revealPassword(row: FTPUserItem) {
  try {
    const res = await apiRequest<{ username: string; password: string }>(`/nodes/local/ftp/users/${row.id}/reveal`, {
      method: 'POST'
    })
    revealedUser.value = res.username
    revealedPass.value = res.password
    showRevealModal.value = true
  } catch (err: any) {
    message.error(err?.message || '查看密码失败')
  }
}

function copyRevealedPass() {
  if (!revealedPass.value) return
  navigator.clipboard?.writeText(revealedPass.value)
  message.success('FTP 密码已复制到剪贴板')
}

async function deleteUser(row: FTPUserItem) {
  try {
    await apiRequest(`/nodes/local/ftp/users/${row.id}`, { method: 'DELETE' })
    message.success(`已删除 FTP 账号 ${row.username}`)
    await loadStatus()
  } catch (err: any) {
    message.error(err?.message || '删除 FTP 账号失败')
  }
}

async function saveConfig() {
  savingCfg.value = true
  try {
    await apiRequest('/nodes/local/ftp/config', {
      method: 'PUT',
      body: JSON.stringify(cfgForm.value)
    })
    message.success('FTP 服务配置已保存并重启生效（已自动同步系统防火墙端口）')
    await loadStatus()
  } catch (err: any) {
    message.error(err?.message || '保存 FTP 配置失败')
  } finally {
    savingCfg.value = false
  }
}

async function loadLogs() {
  loadingLogs.value = true
  try {
    const res = await apiRequest<{ logs: string }>('/nodes/local/ftp/logs')
    logsText.value = res.logs || '(暂无传输日志输出)'
  } catch (err: any) {
    message.error(err?.message || '读取日志失败')
  } finally {
    loadingLogs.value = false
  }
}

onMounted(() => {
  loadStatus()
})
</script>

<template>
  <div class="zp-page">
    <PageHeader
      icon="upload"
      tone="emerald"
      title="FTP 文件传输服务 (vsftpd)"
      subtitle="基于 vsftpd 白名单与 Chroot 目录隔离机制，所有 FTP 账号禁止 SSH 登录并支持读写分离与显式 FTPS 加密"
    >
      <template #extra>
        <template v-if="state?.installed">
          <n-tag size="small" :type="state.running ? 'success' : 'warning'" :bordered="false">
            {{ state.running ? `● 运行中 (端口 ${state.config.port})` : '○ 已停止' }}
          </n-tag>
          <n-tag size="small" :type="state.config.tls_enabled ? 'info' : 'default'" :bordered="false">
            {{ state.config.tls_enabled ? 'FTPS (TLS) 已启用' : '明文 FTP' }}
          </n-tag>
          <n-button
            v-if="!state.running"
            size="small"
            type="primary"
            :loading="actingService"
            @click="serviceAction('start')"
          >
            启动服务
          </n-button>
          <template v-else>
            <n-button size="small" secondary :loading="actingService" @click="serviceAction('restart')">重启</n-button>
            <n-button size="small" quaternary type="warning" :loading="actingService" @click="serviceAction('stop')">
              停止
            </n-button>
          </template>
        </template>
        <n-button size="small" @click="loadStatus" :loading="loading">刷新</n-button>
      </template>
    </PageHeader>

    <n-card v-if="state && !state.installed" size="small">
      <n-alert type="info" title="当前节点尚未安装 FTP 服务插件" style="margin-bottom: 14px">
        请前往「插件商店」一键安装 FTP 服务 (vsftpd)，安装后将自动配置安全白名单并放行被动传输端口。
      </n-alert>
      <n-button type="primary" @click="emit('open-store')">前往插件商店安装</n-button>
    </n-card>

    <n-card v-else-if="state?.installed" size="small">
      <n-tabs type="line" animated @update:value="(v) => v === 'logs' && loadLogs()">
        <n-tab-pane name="users" :tab="`FTP 账号管理 (${state.users.length})`">
          <n-alert type="info" style="margin-bottom: 12px">
            安全隔离：仅下方开启「允许登录」的 FTP 账号可通过 FTP 连接（<code>root</code> 与系统 SSH 用户已被白名单自动拒绝），且每个账号均被 Chroot 锁定在其指定根目录内、无 SSH Shell 权限。
          </n-alert>

          <div class="zp-toolbar" style="margin-bottom: 12px">
            <n-button size="small" type="primary" @click="openCreateUser">+ 新建 FTP 账号</n-button>
            <span style="font-size: 12px; color: var(--zp-text-muted)">
              连接端口：<code>{{ state.config.port }}</code> · 被动端口范围：<code>{{ state.config.pasv_min_port }}-{{ state.config.pasv_max_port }}</code>
            </span>
          </div>

          <n-data-table :columns="userColumns" :data="state.users" :loading="loading" :bordered="false" size="small" />
        </n-tab-pane>

        <n-tab-pane name="config" tab="服务与被动端口设置">
          <div style="max-width: 680px">
            <n-alert type="warning" style="margin-bottom: 14px">
              面板已在本机系统防火墙自动放行控制端口（<code>{{ cfgForm.port }}/tcp</code>）与被动端口区间（<code>{{ cfgForm.pasv_min_port }}-{{ cfgForm.pasv_max_port }}/tcp</code>）；若服务器部署在阿里云、腾讯云、AWS 等云平台，请同步在<strong>云安全组</strong>放行上述 TCP 端口，否则客户端列目录（PASV）会超时。
            </n-alert>

            <n-form label-placement="left" label-width="180" size="small">
              <n-form-item label="FTP 监听控制端口">
                <n-input-number v-model:value="cfgForm.port" :min="1" :max="65535" style="width: 150px" />
              </n-form-item>

              <n-form-item label="被动模式 (PASV) 端口范围">
                <n-space align="center">
                  <n-input-number v-model:value="cfgForm.pasv_min_port" :min="1024" :max="65535" style="width: 135px" />
                  <span>至</span>
                  <n-input-number v-model:value="cfgForm.pasv_max_port" :min="1024" :max="65535" style="width: 135px" />
                </n-space>
              </n-form-item>

              <n-form-item label="被动模式外网地址 (选填)">
                <div style="width: 100%">
                  <n-input
                    v-model:value="cfgForm.pasv_address"
                    clearable
                    placeholder="云服务器 1:1 NAT 下若客户端连接被动端口失败，请填公网 IP"
                  />
                </div>
              </n-form-item>

              <n-form-item label="显式 FTPS (AUTH TLS 加密)">
                <n-space align="center">
                  <n-switch v-model:value="cfgForm.tls_enabled" />
                  <span style="font-size: 12px; color: var(--zp-text-muted)">复用面板 TLS 证书支持 FileZilla / WinSCP 加密传输</span>
                </n-space>
              </n-form-item>

              <n-form-item v-if="cfgForm.tls_enabled" label="强制要求 TLS 加密连接">
                <n-space align="center">
                  <n-switch v-model:value="cfgForm.require_tls" />
                  <span style="font-size: 12px; color: var(--zp-text-muted)">开启后将拒绝不支持 TLS 的旧版明文 FTP 客户端</span>
                </n-space>
              </n-form-item>

              <n-form-item label=" ">
                <n-button type="primary" :loading="savingCfg" @click="saveConfig">保存并重启 FTP 服务</n-button>
              </n-form-item>
            </n-form>
          </div>
        </n-tab-pane>

        <n-tab-pane name="logs" tab="传输与运行日志">
          <div style="margin-bottom: 10px; display: flex; justify-content: flex-end">
            <n-button size="tiny" secondary :loading="loadingLogs" @click="loadLogs">刷新日志</n-button>
          </div>
          <pre class="zp-log-viewer" style="max-height: 440px; margin: 0; white-space: pre-wrap">{{ logsText }}</pre>
        </n-tab-pane>
      </n-tabs>
    </n-card>

    <!-- Create / Edit FTP User Modal -->
    <n-modal
      v-model:show="showUserModal"
      preset="card"
      :title="editingUser ? `编辑 FTP 账号 · ${editingUser.username}` : '新建 FTP 账号'"
      style="max-width: 540px"
      :mask-closable="false"
    >
      <n-form label-placement="left" label-width="115" size="small" @submit.prevent="submitUserForm">
        <n-form-item label="FTP 用户名">
          <n-input
            v-model:value="uUsername"
            :disabled="Boolean(editingUser)"
            placeholder="小写字母开头，如 web_upload"
          />
        </n-form-item>

        <n-form-item :label="editingUser ? '重置密码' : '登录密码'">
          <n-input
            v-model:value="uPassword"
            type="password"
            show-password-on="click"
            :placeholder="editingUser ? '留空保持原密码不变' : '留空自动生成 16 位随机强密码'"
          />
        </n-form-item>

        <n-form-item label="锁定根目录">
          <div style="display: flex; gap: 6px; width: 100%">
            <n-input v-model:value="uRootDir" placeholder="/var/www/example.com" />
            <n-button secondary @click="showDirPicker = true">选择目录</n-button>
          </div>
        </n-form-item>

        <n-form-item label="读写权限">
          <n-space align="center">
            <n-switch v-model:value="uWritable" />
            <span style="font-size: 12.5px">
              {{ uWritable ? '读写权限（允许上传、新建、重命名与删除文件）' : '只读权限（仅允许浏览与下载）' }}
            </span>
          </n-space>
        </n-form-item>

        <n-form-item label="备注说明">
          <n-input v-model:value="uRemark" placeholder="选填，如：主站前端发布专用" />
        </n-form-item>

        <n-space justify="end">
          <n-button @click="showUserModal = false">取消</n-button>
          <n-button type="primary" :loading="savingUser" attr-type="submit">
            {{ editingUser ? '保存修改' : '立即创建' }}
          </n-button>
        </n-space>
      </n-form>
    </n-modal>

    <!-- Visual Server Folder Picker -->
    <PathPickerModal
      v-model:show="showDirPicker"
      mode="dir"
      title="选择 FTP 账号锁定的根目录"
      :initial-path="uRootDir || '/var/www'"
      @select="(p) => (uRootDir = p)"
    />

    <!-- Reveal Password Modal -->
    <n-modal v-model:show="showRevealModal" preset="card" title="FTP 账号登录凭据" style="max-width: 440px" :mask-closable="false">
      <n-space vertical :size="10">
        <div style="display: flex; justify-content: space-between; align-items: center; padding: 8px 10px; border-radius: 8px; background: var(--zp-bg-elevated)">
          <span style="font-size: 12.5px; color: var(--zp-text-secondary)">用户名</span>
          <code>{{ revealedUser }}</code>
        </div>
        <div style="display: flex; justify-content: space-between; align-items: center; padding: 8px 10px; border-radius: 8px; background: var(--zp-bg-elevated)">
          <span style="font-size: 12.5px; color: var(--zp-text-secondary)">密码</span>
          <code>{{ revealedPass }}</code>
        </div>
        <n-space justify="end">
          <n-button size="small" type="primary" secondary @click="copyRevealedPass">复制密码</n-button>
          <n-button size="small" @click="showRevealModal = false">关闭</n-button>
        </n-space>
      </n-space>
    </n-modal>
  </div>
</template>
