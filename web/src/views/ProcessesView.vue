<script setup lang="ts">
import { ref, onMounted, onUnmounted, h } from 'vue'
import {
  NCard,
  NTabs,
  NTabPane,
  NSpace,
  NInput,
  NSelect,
  NSwitch,
  NButton,
  NDataTable,
  NTag,
  useMessage,
  type DataTableColumns
} from 'naive-ui'
import { apiRequest, type ProcessItem, type PortItem } from '../api'
import PageHeader from '../components/PageHeader.vue'

import { useConfirm } from '../confirm'

const message = useMessage()
const confirmDialog = useConfirm()
const activeSubTab = ref<'procs' | 'ports'>('procs')

// Processes state
const processes = ref<ProcessItem[]>([])
const procTotal = ref(0)
const searchQuery = ref('')
const sortBy = ref<'cpu' | 'mem' | 'pid'>('cpu')
const autoRefresh = ref(false)
const loadingProcs = ref(false)

// Ports state
const ports = ref<PortItem[]>([])
const loadingPorts = ref(false)

let timer: number | undefined

const sortOptions = [
  { label: '按 CPU 排序', value: 'cpu' },
  { label: '按内存排序', value: 'mem' },
  { label: '按 PID 排序', value: 'pid' }
]

function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB']
  let i = 0
  let v = bytes
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024
    i++
  }
  return `${v.toFixed(v >= 10 || i === 0 ? 1 : 2)} ${units[i]}`
}

const procColumns: DataTableColumns<ProcessItem> = [
  { title: 'PID', key: 'pid', width: 80 },
  { title: '进程名', key: 'name', width: 150, ellipsis: { tooltip: true } },
  { title: '用户', key: 'username', width: 110, ellipsis: { tooltip: true } },
  {
    title: 'CPU %',
    key: 'cpu_percent',
    width: 90,
    render: (row) => `${row.cpu_percent.toFixed(1)}%`
  },
  {
    title: '物理内存',
    key: 'mem_rss',
    width: 115,
    render: (row) => formatBytes(row.mem_rss)
  },
  {
    title: '监听端口',
    key: 'listen_ports',
    width: 160,
    render: (row) =>
      row.listen_ports?.length
        ? h(
            NSpace,
            { size: 4 },
            {
              default: () =>
                row.listen_ports.map((p) =>
                  h(NTag, { size: 'tiny', type: 'info' }, { default: () => String(p) })
                )
            }
          )
        : '-'
  },
  { title: '启动命令', key: 'cmdline', ellipsis: { tooltip: true } },
  {
    title: '操作',
    key: 'actions',
    width: 145,
    render: (row) =>
      h(
        NSpace,
        { size: 4 },
        {
          default: () => [
            h(
              NButton,
              {
                size: 'tiny',
                type: 'warning',
                secondary: true,
                onClick: () => killProcess(row.pid, row.name, 'TERM')
              },
              { default: () => '结束' }
            ),
            h(
              NButton,
              {
                size: 'tiny',
                type: 'error',
                quaternary: true,
                onClick: () => killProcess(row.pid, row.name, 'KILL')
              },
              { default: () => '强杀' }
            )
          ]
        }
      )
  }
]

const portColumns: DataTableColumns<PortItem> = [
  {
    title: '协议',
    key: 'proto',
    width: 85,
    render: (row) =>
      h(
        NTag,
        { size: 'small', type: row.proto === 'tcp' ? 'success' : 'info' },
        { default: () => row.proto.toUpperCase() }
      )
  },
  { title: '监听地址', key: 'local_ip', width: 160 },
  {
    title: '端口号',
    key: 'port',
    width: 110,
    render: (row) => h('strong', row.port)
  },
  { title: '状态', key: 'status', width: 110 },
  { title: 'PID', key: 'pid', width: 95, render: (row) => (row.pid > 0 ? row.pid : '-') },
  { title: '所属进程', key: 'process_name', render: (row) => row.process_name || '-' },
  {
    title: '操作',
    key: 'actions',
    width: 120,
    render: (row) =>
      row.pid > 1
        ? h(
            NButton,
            {
              size: 'tiny',
              type: 'error',
              secondary: true,
              onClick: () => killProcess(row.pid, row.process_name || String(row.pid), 'TERM')
            },
            { default: () => '结束进程' }
          )
        : '-'
  }
]

async function fetchProcesses() {
  loadingProcs.value = true
  try {
    const q = new URLSearchParams({ sort: sortBy.value })
    if (searchQuery.value.trim()) {
      q.set('search', searchQuery.value.trim())
    }
    const res = await apiRequest<{ items: ProcessItem[]; total: number }>(
      `/nodes/local/processes?${q.toString()}`
    )
    processes.value = res.items || []
    procTotal.value = res.total || 0
  } catch (err: any) {
    message.error(err?.message || '获取进程列表失败')
  } finally {
    loadingProcs.value = false
  }
}

async function fetchPorts() {
  loadingPorts.value = true
  try {
    const res = await apiRequest<{ items: PortItem[] }>('/nodes/local/ports')
    ports.value = res.items || []
  } catch (err: any) {
    message.error(err?.message || '获取端口占用列表失败')
  } finally {
    loadingPorts.value = false
  }
}

async function killProcess(pid: number, name: string, signal: 'TERM' | 'KILL') {
  const actionLabel = signal === 'KILL' ? '强制杀死 (SIGKILL)' : '优雅结束 (SIGTERM)'
  const ok = await confirmDialog({
    title: '发送进程信号',
    content: `确认向进程 ${name} (PID ${pid}) 发送 ${actionLabel} 信号吗？`,
    positiveText: signal === 'KILL' ? '强制杀死' : '确认结束',
    type: signal === 'KILL' ? 'error' : 'warning'
  })
  if (!ok) {
    return
  }
  try {
    await apiRequest(`/nodes/local/processes/${pid}/kill`, {
      method: 'POST',
      body: JSON.stringify({ signal })
    })
    message.success(`已向 PID ${pid} 发送 ${signal} 信号`)
    if (activeSubTab.value === 'procs') fetchProcesses()
    else fetchPorts()
  } catch (err: any) {
    message.error(err?.message || '操作失败')
  }
}

function handleTabChange(val: string) {
  if (val === 'procs') {
    activeSubTab.value = 'procs'
    fetchProcesses()
  } else {
    activeSubTab.value = 'ports'
    fetchPorts()
  }
}

onMounted(() => {
  fetchProcesses()
  timer = window.setInterval(() => {
    if (!autoRefresh.value || document.visibilityState !== 'visible') return
    if (activeSubTab.value === 'procs') fetchProcesses()
    else fetchPorts()
  }, 5000)
})

onUnmounted(() => {
  if (timer) window.clearInterval(timer)
})
</script>

<template>
  <div class="zp-page">
    <PageHeader
      icon="activity"
      tone="sky"
      title="进程与端口占用管理"
      subtitle="实时洞察主机活跃进程资源开销与 TCP/UDP 监听套接字绑定关系"
    />

    <n-card size="small">
      <n-tabs type="line" animated @update:value="handleTabChange">
        <n-tab-pane name="procs" :tab="`系统进程 (${procTotal})`">
          <div class="zp-toolbar" style="margin-bottom: 12px">
            <n-space align="center" wrap>
              <n-input
                v-model:value="searchQuery"
                size="small"
                placeholder="搜索进程名 / PID / 用户 / 端口号"
                style="width: 250px"
                clearable
                @keyup.enter="fetchProcesses"
              />
              <n-select
                v-model:value="sortBy"
                size="small"
                :options="sortOptions"
                style="width: 145px"
                @update:value="fetchProcesses"
              />
              <n-button size="small" type="primary" secondary @click="fetchProcesses" :loading="loadingProcs">
                筛选
              </n-button>
            </n-space>

            <n-space align="center">
              <n-switch v-model:value="autoRefresh" size="small" />
              <span style="font-size: 12.5px; color: var(--zp-text-secondary)">每 5 秒自动刷新</span>
            </n-space>
          </div>

          <n-data-table
            :columns="procColumns"
            :data="processes"
            :loading="loadingProcs"
            :bordered="false"
            size="small"
            :max-height="560"
          />
        </n-tab-pane>

        <n-tab-pane name="ports" :tab="`监听端口占用 (${ports.length})`">
          <div class="zp-toolbar" style="margin-bottom: 12px">
            <span style="font-size: 12.5px; color: var(--zp-text-secondary)">显示当前所有处于 LISTEN 状态的本地网络套接字</span>
            <n-button size="small" @click="fetchPorts" :loading="loadingPorts">刷新端口列表</n-button>
          </div>
          <n-data-table
            :columns="portColumns"
            :data="ports"
            :loading="loadingPorts"
            :bordered="false"
            size="small"
            :max-height="560"
          />
        </n-tab-pane>
      </n-tabs>
    </n-card>
  </div>
</template>
