<script setup lang="ts">
import { ref, computed, onMounted } from 'vue'
import {
  NCard,
  NSpace,
  NButton,
  NTag,
  NSelect,
  NSwitch,
  NAlert,
  NPopconfirm,
  NModal,
  useMessage
} from 'naive-ui'
import {
  apiRequest,
  type NetOptStatusResponse,
  type NetOptApplyOptions,
  type NetOptSysctlItem,
  type NetOptApplyItemResult
} from '../api'
import PageHeader from '../components/PageHeader.vue'
import ZpIcon from '../components/ZpIcon.vue'

const emit = defineEmits<{
  (e: 'plugins-changed'): void
}>()

const message = useMessage()

const loading = ref(false)
const applying = ref(false)
const rollingBack = ref(false)
const previewing = ref(false)
const showConfModal = ref(false)
const previewConfText = ref('')
const lastApplyResults = ref<NetOptApplyItemResult[]>([])

const state = ref<NetOptStatusResponse>({
  installed: false,
  supported: true,
  os: 'linux',
  kernel_version: '',
  kernel_bbr_ready: true,
  virtualization: 'kvm',
  mem_total_bytes: 0,
  mem_tier: 'medium',
  auto_buffer_mb: 32,
  available_cc: ['bbr', 'cubic'],
  available_qdiscs: ['fq', 'fq_codel', 'cake', 'fq_pie', 'pfifo_fast'],
  current_cc: '',
  current_qdisc: '',
  bbr_active: false,
  config_persisted: false,
  config_path: '/etc/sysctl.d/99-zeropanel-netopt.conf',
  active_profile: '',
  has_baseline: false,
  options: {
    profile: 'cross_border',
    congestion_control: 'bbr',
    qdisc: 'fq',
    max_buffer_mb: 0,
    fastopen: 1,
    enable_conntrack: false,
    enable_limits: true
  },
  items: [],
  sockstat: {
    available: false,
    tcp_inuse: 0,
    tcp_orphan: 0,
    tcp_tw: 0,
    tcp_alloc: 0,
    tcp_mem_mb: 0
  }
})

const form = ref<NetOptApplyOptions>({
  profile: 'cross_border',
  congestion_control: 'bbr',
  qdisc: 'fq',
  max_buffer_mb: 0,
  fastopen: 1,
  enable_conntrack: false,
  enable_limits: true
})

const items = ref<NetOptSysctlItem[]>([])

interface ProfileMeta {
  key: 'bbr_standard' | 'cross_border' | 'high_concurrency'
  title: string
  badge: string
  desc: string
}

const PROFILES: ProfileMeta[] = [
  {
    key: 'bbr_standard',
    title: 'BBR 标准稳健加速',
    badge: '通用生产推荐',
    desc: '开启 BBR + FQ 公平队列调度、PMTUD 黑洞自动探测与空闲慢启动抑制，温和匹配缓冲区，适合数据库与综合业务主机。'
  },
  {
    key: 'cross_border',
    title: '跨境高延迟 · 大带宽吞吐档',
    badge: '海外 / 跨洋 VPS 推荐',
    desc: '按物理内存自适应放大 BDP 单连接最大读写窗口（16~64MB），保护 10240+ 业务端口，默认仅客户端开启 TFO 规避运营商丢包。'
  },
  {
    key: 'high_concurrency',
    title: '高并发建站 · 反向代理网关档',
    badge: 'Nginx / Caddy 入口机',
    desc: '大幅扩展 somaxconn 与 SYN 半连接队列，按内存比例扩容 TIME_WAIT 桶并开启安全出站复用，防高并发反代端口与连接耗尽。'
  }
]

function memGiBText(bytes: number): string {
  if (!bytes) return '-'
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(1)} GiB`
}

function memTierLabel(tier: string, autoMB: number): string {
  switch (tier) {
    case 'low':
      return `轻量小内存保护档 (自动上限 ${autoMB} MB)`
    case 'high':
      return `大内存高吞吐档 (自动上限 ${autoMB} MB)`
    default:
      return `标准均衡内存档 (自动上限 ${autoMB} MB)`
  }
}

function profileName(key: string): string {
  const found = PROFILES.find((p) => p.key === key)
  if (found) return found.title
  return key ? '自定义调优方案' : '尚未应用面板调优'
}

const groupedItems = computed(() => {
  const groups: Array<{ name: string; list: NetOptSysctlItem[] }> = []
  const idxMap = new Map<string, number>()
  for (const it of items.value) {
    const g = it.group || '内核网络参数'
    if (!idxMap.has(g)) {
      idxMap.set(g, groups.length)
      groups.push({ name: g, list: [] })
    }
    groups[idxMap.get(g)!].list.push(it)
  }
  return groups
})

const pendingDiffCount = computed(() =>
  items.value.filter((it) => it.supported && it.current_val !== '' && !it.in_sync).length
)

async function loadStatus() {
  loading.value = true
  try {
    const res = await apiRequest<NetOptStatusResponse>('/nodes/local/netopt/status')
    state.value = res
    form.value = { ...res.options }
    items.value = res.items || []
    await refreshPreview(true)
  } catch (err: any) {
    message.error(err?.message || '获取内核网络状态失败')
  } finally {
    loading.value = false
  }
}

async function selectProfile(key: ProfileMeta['key']) {
  form.value.profile = key
  if (key === 'high_concurrency') {
    form.value.enable_limits = true
  }
  await refreshPreview(true)
}

async function refreshPreview(silent = true) {
  previewing.value = true
  try {
    const res = await apiRequest<{
      options: NetOptApplyOptions
      items: NetOptSysctlItem[]
      config_text: string
    }>('/nodes/local/netopt/preview', {
      method: 'POST',
      body: JSON.stringify(form.value)
    })
    items.value = res.items || []
    previewConfText.value = res.config_text || ''
  } catch (err: any) {
    if (!silent) {
      message.error(err?.message || '刷新参数预览失败')
    }
  } finally {
    previewing.value = false
  }
}

async function applyTuning() {
  applying.value = true
  try {
    const res = await apiRequest<{
      applied_count: number
      skipped_count: number
      results: NetOptApplyItemResult[]
      current_cc: string
      current_qdisc: string
      items: NetOptSysctlItem[]
    }>('/nodes/local/netopt/apply', {
      method: 'POST',
      body: JSON.stringify(form.value)
    })
    lastApplyResults.value = res.results || []
    if (res.skipped_count > 0) {
      message.info(`已写入生效 ${res.applied_count} 项参数（${res.skipped_count} 项因当前内核模块未加载或容器只读自动跳过）`)
    } else {
      message.success(`调优已立即生效（共写入 ${res.applied_count} 项内核参数并持久化）`)
    }
    emit('plugins-changed')
    await loadStatus()
  } catch (err: any) {
    message.error(err?.message || '应用内核网络调优失败')
  } finally {
    applying.value = false
  }
}

async function rollbackDefaults() {
  rollingBack.value = true
  try {
    const res = await apiRequest<{ restored_count: number }>('/nodes/local/netopt/rollback', {
      method: 'POST'
    })
    lastApplyResults.value = []
    message.success(`已清理持久化调优文件并还原 ${res.restored_count} 项内核初始默认值`)
    await loadStatus()
  } catch (err: any) {
    message.error(err?.message || '回滚默认参数失败')
  } finally {
    rollingBack.value = false
  }
}

function copyConfText() {
  if (!previewConfText.value) return
  navigator.clipboard?.writeText(previewConfText.value)
  message.success('sysctl 配置内容已复制')
}

onMounted(() => {
  loadStatus()
})
</script>

<template>
  <div class="zp-page">
    <PageHeader
      icon="wifi"
      tone="sky"
      title="BBR 与内核网络协议栈调优"
      subtitle="基于节点真实物理内存自适应计算 BDP 窗口与并发队列，内置调优前内核快照备份、防业务端口冲突保护与一键无损回滚"
    >
      <template #actions>
        <n-space :size="8">
          <n-button size="small" secondary @click="showConfModal = true">
            预览 sysctl 配置文件
          </n-button>
          <n-popconfirm
            v-if="state.config_persisted || state.active_profile"
            @positive-click="rollbackDefaults"
          >
            <template #trigger>
              <n-button size="small" type="warning" secondary :loading="rollingBack">
                还原系统初始默认
              </n-button>
            </template>
            确认移除面板网络调优配置并将所有参数恢复至调优前初始基线？
          </n-popconfirm>
          <n-button size="small" quaternary :loading="loading" @click="loadStatus">
            刷新状态
          </n-button>
        </n-space>
      </template>
    </PageHeader>

    <!-- Live 3-Pill Kernel & Socket Status Strip -->
    <div class="zp-stat-strip">
      <div class="zp-stat-pill">
        <div class="zp-stat-icon" :class="state.bbr_active ? 'is-emerald' : 'is-amber'">
          <ZpIcon name="wifi" :size="18" />
        </div>
        <div>
          <div class="zp-stat-label">当前拥塞控制 / 队列算法</div>
          <div class="zp-stat-value">
            <span :style="{ color: state.bbr_active ? 'var(--zp-emerald)' : 'var(--zp-amber)' }">
              {{ state.current_cc || '未读取' }}
            </span>
            <span style="opacity: 0.6; font-weight: 500">
              / {{ state.current_qdisc || '-' }}
            </span>
          </div>
        </div>
      </div>

      <div class="zp-stat-pill">
        <div class="zp-stat-icon is-sky"><ZpIcon name="memory" :size="18" /></div>
        <div>
          <div class="zp-stat-label">内核版本 · 物理内存自适应档</div>
          <div class="zp-stat-value" style="font-size: 13.5px">
            {{ state.kernel_version || state.os }} · {{ memGiBText(state.mem_total_bytes) }}
            <span style="font-size: 11.5px; font-weight: 500; color: var(--zp-text-secondary)">
              ({{ state.virtualization }} · {{ state.auto_buffer_mb }}MB 窗口)
            </span>
          </div>
        </div>
      </div>

      <div class="zp-stat-pill">
        <div class="zp-stat-icon is-indigo"><ZpIcon name="activity" :size="18" /></div>
        <div>
          <div class="zp-stat-label">
            {{ state.sockstat?.available ? '实时 TCP 连接态势' : '当前应用调优方案' }}
          </div>
          <div v-if="state.sockstat?.available" class="zp-stat-value zp-tabular" style="font-size: 13.5px">
            活动 {{ state.sockstat.tcp_inuse }} · TW {{ state.sockstat.tcp_tw }} · 内存 {{ state.sockstat.tcp_mem_mb.toFixed(1) }} MB
          </div>
          <div v-else class="zp-stat-value" style="font-size: 13.5px">
            {{ profileName(state.active_profile) }}
          </div>
        </div>
      </div>
    </div>

    <n-alert v-if="!state.kernel_bbr_ready" type="warning">
      检测到当前节点内核版本 ({{ state.kernel_version }}) 低于 Linux 4.9，不支持原生 BBR 拥塞控制模块。
    </n-alert>

    <n-alert
      v-else-if="state.virtualization === 'openvz' || state.virtualization === 'lxc'"
      type="info"
    >
      检测到当前为 <code>{{ state.virtualization }}</code> 容器虚拟化环境：部分全局内核网络参数由宿主机锁定，应用时面板将自动逐条容错写入可用项并跳过只读项。
    </n-alert>

    <!-- Profile Selector & Fine-Grained Options Card -->
    <n-card size="small">
      <div class="no-head-bar">
        <div>
          <strong style="font-size: 14px">选择调优场景档位</strong>
          <span style="font-size: 12px; color: var(--zp-text-muted); margin-left: 8px">
            当前生效：<strong>{{ profileName(state.active_profile) }}</strong>
            <template v-if="pendingDiffCount > 0">
              · 待变更 <strong style="color: var(--zp-accent)">{{ pendingDiffCount }}</strong> 项内核参数
            </template>
          </span>
        </div>

        <n-button
          type="primary"
          size="small"
          :loading="applying"
          :disabled="!state.kernel_bbr_ready"
          @click="applyTuning"
        >
          立即写入并应用调优
        </n-button>
      </div>

      <div class="no-profile-grid">
        <button
          v-for="p in PROFILES"
          :key="p.key"
          type="button"
          class="no-profile-card"
          :class="{ 'is-active': form.profile === p.key }"
          @click="selectProfile(p.key)"
        >
          <div class="no-profile-top">
            <span class="no-profile-title">{{ p.title }}</span>
            <span class="no-profile-badge">{{ p.badge }}</span>
          </div>
          <div class="no-profile-desc">{{ p.desc }}</div>
        </button>
      </div>

      <!-- Fine-Grained Controls -->
      <div class="no-controls-box">
        <div class="no-ctrl-grid">
          <div class="no-ctrl-item">
            <label>拥塞控制算法 (本机内核支持列表)</label>
            <n-select
              v-model:value="form.congestion_control"
              size="small"
              :options="
                state.available_cc.map((c) => ({
                  label: c === 'bbr' ? 'bbr (Google BBR · 推荐)' : c,
                  value: c
                }))
              "
              @update:value="refreshPreview(true)"
            />
          </div>

          <div class="no-ctrl-item">
            <label>包队列调度器 (Qdisc)</label>
            <n-select
              v-model:value="form.qdisc"
              size="small"
              :options="[
                { label: 'fq (Fair Queue · BBR 最佳拍档)', value: 'fq' },
                { label: 'fq_codel (低延迟抗缓冲膨胀)', value: 'fq_codel' },
                { label: 'cake (现代综合队列整形)', value: 'cake' },
                { label: 'fq_pie', value: 'fq_pie' }
              ]"
              @update:value="refreshPreview(true)"
            />
          </div>

          <div class="no-ctrl-item">
            <label>单连接最大读写缓冲区上限 (BDP)</label>
            <n-select
              v-model:value="form.max_buffer_mb"
              size="small"
              :options="[
                { label: `自动按物理内存匹配 (${memTierLabel(state.mem_tier, state.auto_buffer_mb)})`, value: 0 },
                { label: '8 MB (适合 ≤1G 内存或百兆带宽)', value: 8 },
                { label: '16 MB (适合 1~2G 内存 / 500M 跨境)', value: 16 },
                { label: '32 MB (适合 2~6G 内存 / 千兆 G口跨境)', value: 32 },
                { label: '64 MB (适合 ≥8G 内存 / 2.5G~10G 万兆跨境)', value: 64 }
              ]"
              @update:value="refreshPreview(true)"
            />
          </div>

          <div class="no-ctrl-item">
            <label>TCP Fast Open (TFO 快速握手)</label>
            <n-select
              v-model:value="form.fastopen"
              size="small"
              :options="[
                { label: '1 · 仅出站客户端开启 (跨境安全推荐)', value: 1 },
                { label: '0 · 关闭 TFO (最强运营商中间盒兼容)', value: 0 },
                { label: '3 · 客户端 + 服务端双开 (内网或纯净海外链路)', value: 3 }
              ]"
              @update:value="refreshPreview(true)"
            />
          </div>
        </div>

        <div class="no-switch-row">
          <label class="no-sw">
            <n-switch v-model:value="form.enable_limits" size="small" @update:value="refreshPreview(true)" />
            <span>提升全局文件句柄上限 (<code>fs.file-max</code> + <code>limits.d</code> 安全 <code>65535 / 524288</code>，不拖慢子进程 fork)</span>
          </label>

          <label class="no-sw">
            <n-switch v-model:value="form.enable_conntrack" size="small" @update:value="refreshPreview(true)" />
            <span>同步按内存分级调优防火墙状态跟踪表 (<code>nf_conntrack_max</code>，仅模块已加载时写入)</span>
          </label>
        </div>
      </div>

      <!-- Last Apply Skipped Items Notice (if any) -->
      <div v-if="lastApplyResults.some((r) => r.status === 'skipped')" style="margin-top: 10px">
        <n-alert type="info" title="部分可选内核项在当前环境自动跳过（其余参数均已正常生效）">
          <div style="font-size: 12px; display: flex; flex-direction: column; gap: 3px">
            <div v-for="sk in lastApplyResults.filter((r) => r.status === 'skipped')" :key="sk.key">
              <code>{{ sk.key }}</code>：{{ sk.message }}
            </div>
          </div>
        </n-alert>
      </div>
    </n-card>

    <!-- Live Kernel Parameter Diff & Explanation Table -->
    <n-card size="small" title="内核参数实时对比与调优释义">
      <template #header-extra>
        <span style="font-size: 12px; color: var(--zp-text-muted)">
          持久化路径：<code>{{ state.config_path }}</code>（刻意保留内核原生 <code>tcp_mem</code> 页保护防 OOM）
        </span>
      </template>

      <div class="no-groups-wrap">
        <div v-for="grp in groupedItems" :key="grp.name" class="no-group-block">
          <div class="no-group-title">{{ grp.name }}</div>
          <div class="no-table-scroll">
            <table class="no-param-table">
              <thead>
                <tr>
                  <th style="width: 44%">参数名与调优作用</th>
                  <th style="width: 19%">当前内核实时值</th>
                  <th style="width: 21%">目标调优值</th>
                  <th style="width: 16%">初始基线备份</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="row in grp.list" :key="row.key">
                  <td>
                    <div class="no-key-row">
                      <code>{{ row.key }}</code>
                      <span class="no-key-label">{{ row.label }}</span>
                    </div>
                    <div class="no-key-desc">{{ row.description }}</div>
                  </td>
                  <td class="zp-tabular">
                    <code v-if="row.current_val">{{ row.current_val }}</code>
                    <span v-else style="font-size: 11.5px; color: var(--zp-text-muted)">待写入 / 模块未加载</span>
                  </td>
                  <td class="zp-tabular">
                    <div style="display: flex; align-items: center; gap: 6px; flex-wrap: wrap">
                      <code :class="row.in_sync ? 'is-synced-code' : 'is-target-code'">{{ row.target_val }}</code>
                      <n-tag v-if="row.in_sync" size="tiny" type="success" :bordered="false">✓ 已生效</n-tag>
                      <n-tag v-else-if="row.current_val" size="tiny" type="warning" :bordered="false">待更新</n-tag>
                    </div>
                  </td>
                  <td class="zp-tabular">
                    <span style="font-size: 12px; color: var(--zp-text-muted)">{{ row.baseline_val || '-' }}</span>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </n-card>

    <!-- Preview Generated sysctl.conf Modal -->
    <n-modal
      v-model:show="showConfModal"
      preset="card"
      title="生成的持久化 sysctl 配置文件预览"
      style="max-width: 620px; width: 94vw"
      :mask-closable="false"
    >
      <n-space vertical :size="10">
        <div style="display: flex; justify-content: space-between; align-items: center; font-size: 12px; color: var(--zp-text-secondary)">
          <span>目标路径：<code>{{ state.config_path }}</code></span>
          <n-button size="tiny" secondary @click="copyConfText">复制配置文本</n-button>
        </div>
        <pre class="zp-log-viewer" style="margin: 0; max-height: 440px; overflow: auto">{{ previewConfText }}</pre>
      </n-space>
    </n-modal>
  </div>
</template>

<style scoped>
.no-head-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 10px;
  margin-bottom: 12px;
}

.no-profile-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
  gap: 11px;
}

.no-profile-card {
  text-align: left;
  padding: 12px 14px;
  border-radius: 10px;
  border: 1px solid var(--zp-border-strong);
  background: var(--zp-bg-elevated);
  cursor: pointer;
  transition: border-color 0.15s ease, background 0.15s ease, box-shadow 0.15s ease;
}

.no-profile-card:hover {
  border-color: var(--zp-accent);
}

.no-profile-card.is-active {
  border-color: var(--zp-accent);
  background: var(--zp-accent-soft);
  box-shadow: 0 0 0 1px var(--zp-accent) inset;
}

.no-profile-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin-bottom: 6px;
}

.no-profile-title {
  font-size: 13.5px;
  font-weight: 700;
  color: var(--zp-text-primary);
}

.no-profile-badge {
  font-size: 11px;
  padding: 1px 8px;
  border-radius: 999px;
  background: var(--zp-bg-surface);
  border: 1px solid var(--zp-border);
  color: var(--zp-text-secondary);
  white-space: nowrap;
}

.no-profile-desc {
  font-size: 12px;
  color: var(--zp-text-secondary);
  line-height: 1.48;
}

.no-controls-box {
  margin-top: 13px;
  padding: 12px 14px;
  border-radius: 10px;
  background: var(--zp-bg-elevated);
  border: 1px solid var(--zp-border);
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.no-ctrl-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(230px, 1fr));
  gap: 11px 13px;
}

.no-ctrl-item {
  display: flex;
  flex-direction: column;
  gap: 5px;
}

.no-ctrl-item > label {
  font-size: 12px;
  font-weight: 600;
  color: var(--zp-text-primary);
}

.no-switch-row {
  display: flex;
  flex-wrap: wrap;
  gap: 10px 22px;
  padding-top: 10px;
  border-top: 1px dashed var(--zp-border);
}

.no-sw {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-size: 12.5px;
  color: var(--zp-text-primary);
  cursor: pointer;
}

.no-groups-wrap {
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.no-group-title {
  font-size: 12.5px;
  font-weight: 700;
  color: var(--zp-accent);
  margin-bottom: 6px;
}

.no-table-scroll {
  overflow-x: auto;
}

.no-param-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 12.5px;
}

.no-param-table th,
.no-param-table td {
  padding: 8px 10px;
  text-align: left;
  vertical-align: top;
  border-bottom: 1px solid var(--zp-border);
}

.no-param-table th {
  font-size: 11.5px;
  font-weight: 600;
  color: var(--zp-text-muted);
  background: var(--zp-bg-elevated);
}

.no-key-row {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 7px;
}

.no-key-label {
  font-size: 12px;
  font-weight: 600;
  color: var(--zp-text-primary);
}

.no-key-desc {
  font-size: 11.5px;
  color: var(--zp-text-muted);
  margin-top: 3px;
  line-height: 1.42;
}

.is-target-code {
  color: var(--zp-accent);
  font-weight: 600;
}

.is-synced-code {
  color: var(--zp-emerald);
}
</style>
