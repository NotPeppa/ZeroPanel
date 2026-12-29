<script setup lang="ts">
import { ref, onMounted, h } from 'vue'
import {
  NCard,
  NSpace,
  NButton,
  NDataTable,
  NTag,
  NSwitch,
  NModal,
  NForm,
  NFormItem,
  NInput,
  NInputNumber,
  NSelect,
  useMessage,
  type DataTableColumns
} from 'naive-ui'
import { apiRequest, type CronJobItem, type CronRunItem } from '../api'
import PageHeader from '../components/PageHeader.vue'

import { useConfirm } from '../confirm'

const message = useMessage()
const confirmDialog = useConfirm()
const jobs = ref<CronJobItem[]>([])
const loading = ref(false)

const showEditModal = ref(false)
const editingID = ref<number | null>(null)
const formName = ref('')
const formSchedule = ref('0 2 * * *')
const formRunUser = ref('root')
const formTimeout = ref<number | null>(3600)
const formCommand = ref('')
const saving = ref(false)

const showRunsModal = ref(false)
const runsJobName = ref('')
const runs = ref<CronRunItem[]>([])
const loadingRuns = ref(false)

const schedulePresets = [
  { label: '每分钟 (* * * * *)', value: '* * * * *' },
  { label: '每 5 分钟 (*/5 * * * *)', value: '*/5 * * * *' },
  { label: '每小时整点 (0 * * * *)', value: '0 * * * *' },
  { label: '每天凌晨 02:00 (0 2 * * *)', value: '0 2 * * *' },
  { label: '每周日凌晨 03:00 (0 3 * * 0)', value: '0 3 * * 0' }
]

const columns: DataTableColumns<CronJobItem> = [
  { title: 'ID', key: 'id', width: 60 },
  { title: '任务名称', key: 'name', width: 170, ellipsis: { tooltip: true } },
  {
    title: 'Cron 表达式',
    key: 'schedule',
    width: 140,
    render: (row) => h('code', row.schedule)
  },
  { title: '执行身份', key: 'run_user', width: 105 },
  {
    title: '启用',
    key: 'enabled',
    width: 80,
    render: (row) =>
      h(NSwitch, {
        size: 'small',
        value: row.enabled,
        onUpdateValue: (val: boolean) => toggleJob(row.id, val)
      })
  },
  {
    title: '最近执行',
    key: 'last_status',
    width: 210,
    render: (row) => {
      if (!row.last_status) return '-'
      const tagType = row.last_status === 'success' ? 'success' : 'error'
      const timeStr = row.last_run_at ? new Date(row.last_run_at).toLocaleString() : ''
      return h(NSpace, { size: 6, align: 'center' }, () => [
        h(NTag, { size: 'tiny', type: tagType }, { default: () => row.last_status }),
        h('span', { style: 'font-size: 12px; opacity: 0.72' }, timeStr)
      ])
    }
  },
  { title: '执行命令', key: 'command', ellipsis: { tooltip: true } },
  {
    title: '操作',
    key: 'actions',
    width: 230,
    render: (row) =>
      h(NSpace, { size: 4 }, () => [
        h(
          NButton,
          { size: 'tiny', type: 'primary', secondary: true, onClick: () => triggerRun(row) },
          { default: () => '立即执行' }
        ),
        h(
          NButton,
          { size: 'tiny', type: 'info', quaternary: true, onClick: () => openRuns(row) },
          { default: () => '记录' }
        ),
        h(
          NButton,
          { size: 'tiny', quaternary: true, onClick: () => openEdit(row) },
          { default: () => '编辑' }
        ),
        h(
          NButton,
          { size: 'tiny', type: 'error', quaternary: true, onClick: () => deleteJob(row) },
          { default: () => '删除' }
        )
      ])
  }
]

async function fetchJobs() {
  loading.value = true
  try {
    const res = await apiRequest<{ items: CronJobItem[] }>('/nodes/local/cron')
    jobs.value = res.items || []
  } catch (err: any) {
    message.error(err?.message || '获取计划任务失败')
  } finally {
    loading.value = false
  }
}

function openCreate() {
  editingID.value = null
  formName.value = ''
  formSchedule.value = '0 2 * * *'
  formRunUser.value = 'root'
  formTimeout.value = 3600
  formCommand.value = ''
  showEditModal.value = true
}

function openEdit(row: CronJobItem) {
  editingID.value = row.id
  formName.value = row.name
  formSchedule.value = row.schedule
  formRunUser.value = row.run_user
  formTimeout.value = row.timeout_sec
  formCommand.value = row.command
  showEditModal.value = true
}

async function submitJob() {
  saving.value = true
  try {
    const payload = {
      name: formName.value.trim(),
      schedule: formSchedule.value.trim(),
      run_user: formRunUser.value.trim() || 'root',
      timeout_sec: formTimeout.value || 3600,
      command: formCommand.value.trim()
    }
    if (editingID.value) {
      await apiRequest(`/nodes/local/cron/${editingID.value}`, {
        method: 'PUT',
        body: JSON.stringify(payload)
      })
      message.success('计划任务已更新并同步至系统 Cron')
    } else {
      await apiRequest('/nodes/local/cron', {
        method: 'POST',
        body: JSON.stringify(payload)
      })
      message.success('计划任务已创建并同步至系统 Cron')
    }
    showEditModal.value = false
    fetchJobs()
  } catch (err: any) {
    message.error(err?.message || '保存失败')
  } finally {
    saving.value = false
  }
}

async function toggleJob(id: number, enabled: boolean) {
  try {
    await apiRequest(`/nodes/local/cron/${id}/toggle`, {
      method: 'POST',
      body: JSON.stringify({ enabled })
    })
    fetchJobs()
  } catch (err: any) {
    message.error(err?.message || '切换状态失败')
  }
}

async function triggerRun(row: CronJobItem) {
  message.info(`正在执行任务: ${row.name}...`)
  try {
    const res = await apiRequest<{ run: CronRunItem }>(`/nodes/local/cron/${row.id}/run`, {
      method: 'POST'
    })
    if (res.run.status === 'success') {
      message.success(`执行完成 (${res.run.duration_ms}ms)`)
    } else {
      message.warning(`执行状态: ${res.run.status} (退出码 ${res.run.exit_code})`)
    }
    fetchJobs()
  } catch (err: any) {
    message.error(err?.message || '执行失败')
  }
}

async function openRuns(row: CronJobItem) {
  runsJobName.value = row.name
  showRunsModal.value = true
  loadingRuns.value = true
  try {
    const res = await apiRequest<{ items: CronRunItem[] }>(`/nodes/local/cron/${row.id}/runs`)
    runs.value = res.items || []
  } catch (err: any) {
    message.error(err?.message || '读取执行记录失败')
  } finally {
    loadingRuns.value = false
  }
}

async function deleteJob(row: CronJobItem) {
  const ok = await confirmDialog({
    title: '删除计划任务',
    content: `确认删除计划任务「${row.name}」吗？`,
    positiveText: '确认删除',
    type: 'error'
  })
  if (!ok) return
  try {
    await apiRequest(`/nodes/local/cron/${row.id}`, { method: 'DELETE' })
    message.success('已删除并从系统 Cron 移除')
    fetchJobs()
  } catch (err: any) {
    message.error(err?.message || '删除失败')
  }
}

onMounted(() => {
  fetchJobs()
})
</script>

<template>
  <div class="zp-page">
    <PageHeader
      icon="clock"
      tone="amber"
      title="计划任务管理 (系统级 Cron 同步)"
      subtitle="任务直接落地系统原生 Cron（zp cron-run），面板停止运行亦不影响定时任务按时触发"
    >
      <template #extra>
        <n-button size="small" type="primary" @click="openCreate">+ 新建计划任务</n-button>
        <n-button size="small" @click="fetchJobs" :loading="loading">刷新</n-button>
      </template>
    </PageHeader>

    <n-card size="small">
      <n-data-table :columns="columns" :data="jobs" :loading="loading" :bordered="false" size="small" />

    <!-- Create/Edit Modal -->
    <n-modal
      v-model:show="showEditModal"
      preset="card"
      :title="editingID ? '编辑计划任务' : '新建计划任务'"
      style="max-width: 560px"
      :mask-closable="false"
    >
      <n-form label-placement="left" label-width="105" @submit.prevent="submitJob">
        <n-form-item label="任务名称">
          <n-input v-model:value="formName" placeholder="例如：每日凌晨数据库备份" />
        </n-form-item>
        <n-form-item label="快捷周期">
          <n-select
            :options="schedulePresets"
            placeholder="选择常用周期快速填入"
            @update:value="(v) => (formSchedule = v)"
          />
        </n-form-item>
        <n-form-item label="Cron 表达式">
          <n-input v-model:value="formSchedule" placeholder="分 时 日 月 周 (例如 0 2 * * *)" />
        </n-form-item>
        <n-form-item label="执行用户">
          <n-input v-model:value="formRunUser" placeholder="默认 root，或填写网站专属用户如 zp_blog" />
        </n-form-item>
        <n-form-item label="超时时间(秒)">
          <n-input-number v-model:value="formTimeout" :min="5" :max="86400" style="width: 180px" />
        </n-form-item>
        <n-form-item label="Shell 命令">
          <n-input
            v-model:value="formCommand"
            type="textarea"
            :rows="4"
            placeholder="输入要执行的命令或脚本路径"
            style="font-family: ui-monospace, SFMono-Regular, Menlo, monospace"
          />
        </n-form-item>
        <n-space justify="end">
          <n-button @click="showEditModal = false">取消</n-button>
          <n-button type="primary" :loading="saving" attr-type="submit">保存并同步</n-button>
        </n-space>
      </n-form>
    </n-modal>

    <!-- Execution Runs Modal -->
    <n-modal v-model:show="showRunsModal" preset="card" :title="`执行记录: ${runsJobName}`" style="max-width: 780px" :mask-closable="false">
      <div v-if="loadingRuns" style="padding: 20px; text-align: center">加载中...</div>
      <div v-else-if="!runs.length" style="padding: 20px; text-align: center; opacity: 0.65">暂无执行记录</div>
      <div v-else style="max-height: 500px; overflow: auto">
        <div
          v-for="r in runs"
          :key="r.id"
          style="margin-bottom: 12px; padding: 10px 12px; border-radius: 8px; border: 1px solid rgba(128,128,128,0.2)"
        >
          <n-space justify="space-between" align="center" style="margin-bottom: 6px">
            <n-space align="center" size="small">
              <n-tag size="small" :type="r.status === 'success' ? 'success' : 'error'">{{ r.status }}</n-tag>
              <span style="font-size: 12px">退出码: {{ r.exit_code }} · 耗时: {{ r.duration_ms }} ms</span>
            </n-space>
            <span style="font-size: 12px; opacity: 0.7">{{ new Date(r.started_at).toLocaleString() }}</span>
          </n-space>
          <pre class="zp-log-viewer" style="white-space: pre-wrap">{{ r.output || '(无标准输出)' }}</pre>
        </div>
      </div>
    </n-modal>
    </n-card>
  </div>
</template>
