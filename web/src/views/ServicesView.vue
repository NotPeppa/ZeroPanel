<script setup lang="ts">
import { ref, computed, onMounted, h } from 'vue'
import {
  NCard,
  NRadioGroup,
  NRadioButton,
  NSpace,
  NInput,
  NButton,
  NDataTable,
  NTag,
  NModal,
  useMessage,
  type DataTableColumns
} from 'naive-ui'
import { apiRequest, type ServiceStatusItem } from '../api'
import PageHeader from '../components/PageHeader.vue'

const message = useMessage()
const initSystem = ref('-')
const services = ref<ServiceStatusItem[]>([])
const group = ref<'all' | 'user' | 'system'>('all')
const groupNames = { all: '全部', user: '用户服务', system: '系统服务' } as const
const visibleServices = computed(() => group.value === 'all' ? services.value : services.value.filter(s => s.origin === group.value))
const searchQuery = ref('')
const loading = ref(false)

const showLogsModal = ref(false)
const logServiceName = ref('')
const logContent = ref('')
const loadingLogs = ref(false)

const columns: DataTableColumns<ServiceStatusItem> = [
  { title: '服务名称', key: 'name', width: 220, ellipsis: { tooltip: true } },
  {
    title: '运行状态',
    key: 'running',
    width: 115,
    render: (row) =>
      h(
        NTag,
        { size: 'small', type: row.running ? 'success' : 'default' },
        { default: () => (row.running ? '运行中' : '未运行') }
      )
  },
  { title: '来源', key: 'origin', width: 110, render: row => row.origin === 'user' || row.origin === 'system' ? groupNames[row.origin] : '来源未知' },
  { title: '详细状态', key: 'summary', width: 170 },
  {
    title: '服务控制',
    key: 'actions',
    render: (row) =>
      h(
        NSpace,
        { size: 4 },
        {
          default: () => [
            !row.running
              ? h(
                  NButton,
                  { size: 'tiny', type: 'primary', secondary: true, onClick: () => runAction(row.name, 'start') },
                  { default: () => '启动' }
                )
              : h(
                  NButton,
                  { size: 'tiny', type: 'warning', secondary: true, onClick: () => runAction(row.name, 'stop') },
                  { default: () => '停止' }
                ),
            h(
              NButton,
              { size: 'tiny', secondary: true, onClick: () => runAction(row.name, 'restart') },
              { default: () => '重启' }
            ),
            h(
              NButton,
              { size: 'tiny', quaternary: true, onClick: () => runAction(row.name, 'reload') },
              { default: () => '重载' }
            ),
            h(
              NButton,
              { size: 'tiny', quaternary: true, onClick: () => runAction(row.name, 'enable') },
              { default: () => '设自启' }
            ),
            h(
              NButton,
              { size: 'tiny', quaternary: true, onClick: () => runAction(row.name, 'disable') },
              { default: () => '关自启' }
            ),
            h(
              NButton,
              { size: 'tiny', type: 'info', quaternary: true, onClick: () => openLogs(row.name) },
              { default: () => '日志' }
            )
          ]
        }
      )
  }
]

async function fetchServices() {
  loading.value = true
  try {
    const q = new URLSearchParams()
    if (searchQuery.value.trim()) {
      q.set('search', searchQuery.value.trim())
    }
    const res = await apiRequest<{ init_system: string; items: ServiceStatusItem[] }>(
      `/nodes/local/services?${q.toString()}`
    )
    initSystem.value = res.init_system
    services.value = res.items || []
  } catch (err: any) {
    message.error(err?.message || '读取系统服务失败')
  } finally {
    loading.value = false
  }
}

async function runAction(name: string, action: string) {
  try {
    await apiRequest(`/nodes/local/services/${encodeURIComponent(name)}/${action}`, {
      method: 'POST'
    })
    message.success(`${name}: ${action} 执行成功`)
    fetchServices()
  } catch (err: any) {
    message.error(err?.message || '操作失败')
  }
}

async function openLogs(name: string) {
  logServiceName.value = name
  showLogsModal.value = true
  loadingLogs.value = true
  try {
    const res = await apiRequest<{ logs: string }>(
      `/nodes/local/services/${encodeURIComponent(name)}/logs?lines=150`
    )
    logContent.value = res.logs || '(暂无日志输出)'
  } catch (err: any) {
    logContent.value = err?.message || '读取日志失败'
  } finally {
    loadingLogs.value = false
  }
}

onMounted(() => {
  fetchServices()
})
</script>

<template>
  <div class="zp-page">
    <PageHeader
      icon="layers"
      title="系统守护服务管理"
      subtitle="统一适配 systemd 与 Alpine OpenRC 服务启停、开机自启与运行日志查阅"
    >
      <template #extra>
        <n-tag size="small" type="info" :bordered="false">Init 系统: {{ initSystem }}</n-tag>
      </template>
    </PageHeader>

    <n-card size="small">
      <n-radio-group v-model:value="group" size="small" aria-label="按服务来源筛选" style="margin-bottom: 12px">
        <n-radio-button v-for="(label, key) in groupNames" :key="key" :value="key">
          {{ label }} ({{ key === 'all' ? services.length : services.filter(s => s.origin === key).length }})
        </n-radio-button>
      </n-radio-group>
      <div class="zp-toolbar" style="margin-bottom: 12px">
        <n-space>
          <n-input
            v-model:value="searchQuery"
            size="small"
            placeholder="搜索服务名 (如 nginx / caddy / zp-app- / sshd)"
            style="width: 280px"
            clearable
            @keyup.enter="fetchServices"
          />
          <n-button size="small" type="primary" secondary @click="fetchServices" :loading="loading">
            搜索
          </n-button>
        </n-space>
        <n-button size="small" @click="fetchServices" :loading="loading">刷新列表</n-button>
      </div>

      <n-data-table
        :columns="columns"
        :data="visibleServices"
        :loading="loading"
        :bordered="false"
        size="small"
        :max-height="580"
      />

      <n-modal v-model:show="showLogsModal" preset="card" :title="`服务运行日志: ${logServiceName}`" style="max-width: 860px" :mask-closable="false">
        <pre class="zp-log-viewer" style="max-height: 480px">{{ loadingLogs ? '正在读取日志...' : logContent }}</pre>
        <n-space justify="end" style="margin-top: 12px">
          <n-button size="small" @click="openLogs(logServiceName)" :loading="loadingLogs">刷新日志</n-button>
          <n-button size="small" type="primary" @click="showLogsModal = false">关闭</n-button>
        </n-space>
      </n-modal>
    </n-card>
  </div>
</template>
