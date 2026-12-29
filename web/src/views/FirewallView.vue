<script setup lang="ts">
import { ref, computed, onMounted, h } from 'vue'
import {
  NCard,
  NTabs,
  NTabPane,
  NSpace,
  NButton,
  NInput,
  NInputNumber,
  NSelect,
  NSwitch,
  NDataTable,
  NTag,
  NAlert,
  NModal,
  NPopconfirm,
  useMessage,
  type DataTableColumns
} from 'naive-ui'
import {
  apiRequest,
  type FirewallRuleItem,
  type FirewallCandidateItem,
  type FirewallStateResponse,
  type FirewallRawResponse,
  type SELinuxStatus,
  type RepoCatalogItem
} from '../api'
import PageHeader from '../components/PageHeader.vue'
import ZpIcon from '../components/ZpIcon.vue'

import { useConfirm } from '../confirm'

const message = useMessage()
const confirmDialog = useConfirm()

// Firewall state
const fwBackend = ref('none')
const inputPolicy = ref('')
const syncWarning = ref('')
const hostOS = ref('linux')
const distroFamily = ref('')
const nodeRole = ref('standalone')
const panelPort = ref(9800)
const sshPorts = ref<number[]>([22])
const candidates = ref<FirewallCandidateItem[]>([])
const rules = ref<FirewallRuleItem[]>([])
const loadingFW = ref(false)

// Raw kernel ruleset viewer modal
const showRawModal = ref(false)
const loadingRaw = ref(false)
const rawRuleset = ref('')

// Selectable Firewall Backend Install / Switch Modal
const showBackendModal = ref(false)
const chosenBackend = ref<'ufw' | 'firewalld' | 'nftables' | 'iptables'>('ufw')
const activatingFW = ref(false)
const disablingFW = ref(false)
const activateLog = ref('')

const selectedCandidate = computed(() =>
  candidates.value.find((c) => c.id === chosenBackend.value) || null
)

// Rule form state
const ruleType = ref<'port' | 'ip'>('port')
const ruleAction = ref<'allow' | 'drop'>('allow')
const ruleProto = ref<'tcp' | 'udp' | 'tcp+udp'>('tcp')
const rulePortRange = ref('80')
const ruleSourceIP = ref('')
const ruleRemark = ref('')
const addingRule = ref(false)

// SELinux state
const selinux = ref<SELinuxStatus>({
  applicable: false,
  family: '',
  mode: 'none',
  enforcing: false,
  booleans: {}
})
const selinuxPort = ref<number | null>(8080)
const selinuxPortType = ref('http_port_t')

// Software Repo Trust state
const repoPolicy = ref('all')
const repos = ref<RepoCatalogItem[]>([])
const loadingRepos = ref(false)

function formatProtoLabel(proto: string): string {
  const p = (proto || 'tcp').toLowerCase()
  if (p === 'tcp+udp' || p === 'both' || p === 'tcp/udp') return 'TCP/UDP'
  return p.toUpperCase()
}

const fwColumns: DataTableColumns<FirewallRuleItem> = [
  { title: 'ID', key: 'id', width: 65 },
  {
    title: '类型',
    key: 'rule_type',
    width: 90,
    render: (row) => (row.rule_type === 'port' ? '端口规则' : 'IP 规则')
  },
  {
    title: '策略',
    key: 'action',
    width: 95,
    render: (row) =>
      h(
        NTag,
        { size: 'small', type: row.action === 'allow' ? 'success' : 'error' },
        { default: () => (row.action === 'allow' ? '放行' : '封禁') }
      )
  },
  {
    title: '端口 / 协议',
    key: 'port_range',
    width: 175,
    render: (row) => {
      if (row.rule_type !== 'port') return '-'
      const pLabel = formatProtoLabel(row.proto)
      return h(NSpace, { size: 6, align: 'center' }, () => [
        h('code', row.port_range),
        h(
          NTag,
          {
            size: 'tiny',
            bordered: false,
            type: pLabel === 'TCP/UDP' ? 'info' : 'default'
          },
          { default: () => pLabel }
        )
      ])
    }
  },
  {
    title: '源 IP / 网段',
    key: 'source_ip',
    width: 165,
    render: (row) => row.source_ip || '任意 (0.0.0.0/0)'
  },
  { title: '备注', key: 'remark' },
  {
    title: '操作',
    key: 'actions',
    width: 95,
    render: (row) =>
      h(
        NButton,
        { size: 'tiny', type: 'error', secondary: true, onClick: () => deleteRule(row.id) },
        { default: () => '删除' }
      )
  }
]

const repoColumns: DataTableColumns<RepoCatalogItem> = [
  {
    title: '信任级别',
    key: 'trust',
    width: 110,
    render: (row) =>
      h(
        NTag,
        { size: 'small', type: row.trust === 'L3' ? 'warning' : 'info' },
        { default: () => (row.trust === 'L2' ? 'L2 厂商官方' : 'L3 社区第三方') }
      )
  },
  { title: '仓库名称', key: 'name', width: 220 },
  { title: '维护方', key: 'maintainer', width: 170 },
  { title: '用途说明', key: 'purpose' },
  {
    title: 'GPG 指纹 (固定校验)',
    key: 'gpg_fingerprint',
    width: 185,
    ellipsis: { tooltip: true }
  },
  {
    title: '状态 / 操作',
    key: 'consented',
    width: 140,
    render: (row) => {
      if (row.blocked_by_distro_only) {
        return h(NTag, { size: 'small', type: 'error' }, { default: () => '受 L1 策略禁用' })
      }
      if (!row.applicable) {
        return h(NTag, { size: 'small' }, { default: () => '非当前发行版' })
      }
      if (row.consented) {
        return h(NTag, { size: 'small', type: 'success' }, { default: () => '已信任可用' })
      }
      return h(
        NButton,
        { size: 'tiny', type: 'primary', onClick: () => grantConsent(row) },
        { default: () => '授权启用' }
      )
    }
  }
]

async function loadFirewall(notifySynced = false) {
  loadingFW.value = true
  try {
    const res = await apiRequest<FirewallStateResponse>('/nodes/local/firewall')
    fwBackend.value = res.backend || 'none'
    inputPolicy.value = res.input_policy || ''
    syncWarning.value = res.sync_warning || ''
    hostOS.value = res.os || 'linux'
    distroFamily.value = res.distro_family || ''
    nodeRole.value = res.node_role || 'standalone'
    panelPort.value = res.panel_port || 9800
    sshPorts.value = res.ssh_ports?.length ? res.ssh_ports : [22]
    candidates.value = res.candidates || []
    rules.value = res.rules || []
    if (notifySynced) {
      message.success(`已同步本机防火墙规则（共 ${rules.value.length} 条）`)
    }
  } catch (err: any) {
    message.error(err?.message || '加载防火墙状态失败')
  } finally {
    loadingFW.value = false
  }
}

async function openRawRulesetModal() {
  showRawModal.value = true
  loadingRaw.value = true
  try {
    const res = await apiRequest<FirewallRawResponse>('/nodes/local/firewall/raw')
    rawRuleset.value = res.raw || '（当前无可展示的底层规则集输出）'
    if (res.input_policy) {
      inputPolicy.value = res.input_policy
    }
  } catch (err: any) {
    rawRuleset.value = ''
    message.error(err?.message || '读取底层规则集失败')
  } finally {
    loadingRaw.value = false
  }
}

function openBackendModal() {
  activateLog.value = ''
  const active = candidates.value.find((c) => c.active && c.supported)
  const rec = candidates.value.find((c) => c.recommended && c.supported)
  const firstSupported = candidates.value.find((c) => c.supported)
  chosenBackend.value = (active || rec || firstSupported)?.id || 'ufw'
  showBackendModal.value = true
}

async function submitActivateFirewall() {
  if (!selectedCandidate.value || !selectedCandidate.value.supported) {
    message.warning('请选择当前系统支持的防火墙类型')
    return
  }
  activatingFW.value = true
  activateLog.value = ''
  try {
    const res = await apiRequest<{ backend: string; safe_ports: number[]; log?: string }>(
      '/nodes/local/firewall/activate',
      {
        method: 'POST',
        body: JSON.stringify({ backend: chosenBackend.value })
      }
    )
    showBackendModal.value = false
    message.success(`防火墙 ${res.backend} 已启用（已自动保护放行端口: ${(res.safe_ports || []).join(', ')}/tcp）`)
    await loadFirewall()
  } catch (err: any) {
    activateLog.value = err?.detail?.log || ''
    message.error(err?.message || '安装或启用防火墙失败')
  } finally {
    activatingFW.value = false
  }
}

async function disableFirewall() {
  disablingFW.value = true
  try {
    await apiRequest('/nodes/local/firewall/disable', { method: 'POST' })
    message.success('已停用系统防火墙（规则仍保留在面板数据库中，随时可重新启用）')
    await loadFirewall()
  } catch (err: any) {
    message.error(err?.message || '停用防火墙失败')
  } finally {
    disablingFW.value = false
  }
}

async function addRule() {
  addingRule.value = true
  try {
    await apiRequest('/nodes/local/firewall/rules', {
      method: 'POST',
      body: JSON.stringify({
        rule_type: ruleType.value,
        action: ruleAction.value,
        proto: ruleProto.value,
        port_range: rulePortRange.value.trim(),
        source_ip: ruleSourceIP.value.trim(),
        remark: ruleRemark.value.trim()
      })
    })
    message.success('防火墙规则已添加')
    ruleRemark.value = ''
    loadFirewall()
  } catch (err: any) {
    message.error(err?.message || '添加规则失败')
  } finally {
    addingRule.value = false
  }
}

async function deleteRule(id: number) {
  try {
    await apiRequest(`/nodes/local/firewall/rules/${id}`, { method: 'DELETE' })
    message.success('规则已移除')
    loadFirewall()
  } catch (err: any) {
    message.error(err?.message || '删除失败')
  }
}

async function loadSELinux() {
  try {
    selinux.value = await apiRequest<SELinuxStatus>('/nodes/local/selinux')
  } catch {
    // ignore
  }
}

async function toggleSELinuxBool(name: string, value: boolean) {
  try {
    await apiRequest('/nodes/local/selinux/boolean', {
      method: 'POST',
      body: JSON.stringify({ name, value })
    })
    selinux.value.booleans[name] = value
    message.success(`已更新 SELinux 布尔值 ${name}`)
  } catch (err: any) {
    message.error(err?.message || '更新 SELinux 失败')
  }
}

async function registerSELinuxPort() {
  if (!selinuxPort.value) return
  try {
    await apiRequest('/nodes/local/selinux/port', {
      method: 'POST',
      body: JSON.stringify({
        port: selinuxPort.value,
        proto: 'tcp',
        type: selinuxPortType.value.trim()
      })
    })
    message.success('SELinux 端口类型已登记')
  } catch (err: any) {
    message.error(err?.message || '登记端口失败')
  }
}

async function loadRepos() {
  loadingRepos.value = true
  try {
    const res = await apiRequest<{ repo_policy: string; items: RepoCatalogItem[] }>('/nodes/local/repos')
    repoPolicy.value = res.repo_policy
    repos.value = res.items || []
  } catch (err: any) {
    message.error(err?.message || '加载软件源失败')
  } finally {
    loadingRepos.value = false
  }
}

async function grantConsent(repo: RepoCatalogItem) {
  const ok = await confirmDialog({
    title: '信任第三方软件仓库',
    content: `确认信任并允许使用社区第三方仓库「${repo.name}」（维护者: ${repo.maintainer}）吗？`,
    positiveText: '确认信任',
    type: 'warning'
  })
  if (!ok) {
    return
  }
  try {
    await apiRequest('/nodes/local/repos/consent', {
      method: 'POST',
      body: JSON.stringify({ repo_id: repo.id })
    })
    message.success(`已授权信任 ${repo.name}`)
    loadRepos()
  } catch (err: any) {
    message.error(err?.message || '授权失败')
  }
}

onMounted(() => {
  loadFirewall()
  loadSELinux()
  loadRepos()
})
</script>

<template>
  <div class="zp-page">
    <PageHeader
      icon="shield"
      tone="emerald"
      title="防火墙、SELinux 与软件源信任"
      subtitle="支持自主选择安装 ufw / firewalld / nftables / iptables，内置 SSH 与面板防误锁保护及 L1–L3 软件源指纹锁"
    >
      <template #extra>
        <n-tag
          size="small"
          :type="fwBackend !== 'none' ? 'success' : 'default'"
          :bordered="false"
        >
          {{ fwBackend !== 'none' ? `● 防火墙运行中: ${fwBackend}` : '○ 防火墙未启用' }}
        </n-tag>
        <n-tag
          v-if="fwBackend !== 'none' && inputPolicy"
          size="small"
          :type="inputPolicy === 'drop' ? 'info' : 'default'"
          :bordered="false"
        >
          {{ inputPolicy === 'drop' ? '入站默认: DROP (白名单)' : '入站默认: ACCEPT' }}
        </n-tag>
        <n-tag v-if="selinux.applicable" size="small" :bordered="false" :type="selinux.enforcing ? 'success' : 'warning'">
          SELinux: {{ selinux.mode }}
        </n-tag>
        <template v-if="hostOS === 'linux'">
          <n-button size="small" :type="fwBackend === 'none' ? 'primary' : 'default'" secondary @click="openBackendModal">
            {{ fwBackend === 'none' ? '安装 / 启用防火墙' : '切换防火墙类型' }}
          </n-button>
          <n-popconfirm v-if="fwBackend !== 'none'" @positive-click="disableFirewall">
            <template #trigger>
              <n-button size="small" type="warning" quaternary :loading="disablingFW">停用防火墙</n-button>
            </template>
            确认停用当前系统防火墙 ({{ fwBackend }}) 吗？（已配置规则仍保留在面板中，可随时重新启用）
          </n-popconfirm>
        </template>
      </template>
    </PageHeader>

    <n-card size="small">
      <n-tabs type="line" animated>
        <n-tab-pane name="fw" :tab="`防火墙规则 (${rules.length})`">
          <!-- Uninstalled / Inactive Firewall Guidance -->
          <n-alert
            v-if="fwBackend === 'none' && hostOS === 'linux'"
            type="warning"
            title="当前尚未启用系统防火墙"
            style="margin-bottom: 14px"
          >
            <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px">
              <span>
                您可以自主选择安装或启用 <code>ufw</code>、<code>firewalld</code>、<code>nftables</code> 或 <code>iptables</code>；启用前将自动预放行本机 SSH 端口（<code>{{ sshPorts.join(', ') }}/tcp</code>）{{ nodeRole !== 'agent' ? `与面板端口 (${panelPort}/tcp)` : '' }}。
              </span>
              <n-button size="small" type="primary" @click="openBackendModal">
                选择并安装 / 启用防火墙
              </n-button>
            </div>
          </n-alert>

          <n-alert
            v-else-if="fwBackend === 'none' && hostOS !== 'linux'"
            type="info"
            style="margin-bottom: 14px"
          >
            当前运行在非 Linux 环境（<code>{{ hostOS }}</code>），不支持安装 Linux 内核防火墙组件；开发模式下仍可正常测试 <code>TCP</code> / <code>UDP</code> / <code>TCP+UDP</code> 规则与防误锁校验。
          </n-alert>

          <n-alert v-else type="info" style="margin-bottom: 14px">
            内置防误锁保护：自动禁止封禁当前面板端口（<code>{{ panelPort }}/tcp</code>）、全局 SSH 端口（<code>{{ sshPorts.join(', ') }}/tcp</code>）与当前浏览器客户端出口 IP。
          </n-alert>

          <n-alert v-if="syncWarning" type="warning" title="底层防火墙规则同步提示" style="margin-bottom: 14px">
            {{ syncWarning }}
          </n-alert>

          <div class="zp-toolbar" style="margin-bottom: 14px">
            <n-space align="center" wrap>
              <n-select
                v-model:value="ruleType"
                size="small"
                style="width: 112px"
                :options="[
                  { label: '端口规则', value: 'port' },
                  { label: 'IP 规则', value: 'ip' }
                ]"
              />
              <n-select
                v-model:value="ruleAction"
                size="small"
                style="width: 96px"
                :options="[
                  { label: '放行', value: 'allow' },
                  { label: '封禁', value: 'drop' }
                ]"
              />
              <template v-if="ruleType === 'port'">
                <n-input v-model:value="rulePortRange" size="small" placeholder="端口如 80 或 8000-8010" style="width: 165px" />
                <n-select
                  v-model:value="ruleProto"
                  size="small"
                  style="width: 118px"
                  :options="[
                    { label: 'TCP', value: 'tcp' },
                    { label: 'UDP', value: 'udp' },
                    { label: 'TCP/UDP', value: 'tcp+udp' }
                  ]"
                />
              </template>
              <n-input v-model:value="ruleSourceIP" size="small" placeholder="源 IP/CIDR (端口规则可留空)" style="width: 195px" />
              <n-input v-model:value="ruleRemark" size="small" placeholder="备注说明" style="width: 150px" />
              <n-button size="small" type="primary" :loading="addingRule" @click="addRule">+ 添加规则</n-button>
            </n-space>

            <n-space :size="8" align="center">
              <n-button
                v-if="hostOS === 'linux' && fwBackend !== 'none'"
                size="small"
                quaternary
                :loading="loadingRaw"
                @click="openRawRulesetModal"
              >
                底层规则集
              </n-button>
              <n-button size="small" secondary :loading="loadingFW" @click="loadFirewall(true)">
                <template #icon><ZpIcon name="refresh" :size="14" /></template>
                同步系统规则
              </n-button>
            </n-space>
          </div>

          <n-data-table :columns="fwColumns" :data="rules" :loading="loadingFW" :bordered="false" size="small" />
        </n-tab-pane>

        <!-- Hidden automatically on Alpine & non-SELinux hosts per §16 -->
        <n-tab-pane v-if="selinux.applicable" name="selinux" tab="SELinux 策略">
          <div style="max-width: 640px">
            <div style="font-weight: 600; margin-bottom: 10px">常用 Web / 反代布尔值开关</div>
            <n-space vertical size="small" style="margin-bottom: 20px">
              <div
                v-for="(val, key) in selinux.booleans"
                :key="key"
                style="display: flex; justify-content: space-between; align-items: center; padding: 8px 0"
              >
                <code>{{ key }}</code>
                <n-switch :value="val" @update:value="(v) => toggleSELinuxBool(String(key), v)" />
              </div>
            </n-space>

            <div style="font-weight: 600; margin-bottom: 10px">登记自定义服务端口上下文 (semanage port)</div>
            <n-space align="center">
              <n-input-number v-model:value="selinuxPort" :min="1" :max="65535" size="small" style="width: 140px" />
              <n-input v-model:value="selinuxPortType" size="small" placeholder="如 http_port_t / redis_port_t" style="width: 210px" />
              <n-button size="small" type="primary" @click="registerSELinuxPort">登记端口</n-button>
            </n-space>
          </div>
        </n-tab-pane>

        <n-tab-pane name="repos" tab="软件源信任分级 (L1–L3)">
          <n-alert :type="repoPolicy === 'distro_only' ? 'warning' : 'info'" style="margin-bottom: 14px">
            当前软件源策略：<strong>{{ repoPolicy === 'distro_only' ? '仅使用发行版自带源 (distro_only)' : '允许厂商官方与已授权社区源 (all)' }}</strong>。L3 社区第三方仓库需在此处或首次安装时显式确认授权，且 GPG 指纹由代码强制校验。
          </n-alert>

          <n-data-table :columns="repoColumns" :data="repos" :loading="loadingRepos" :bordered="false" size="small" />
        </n-tab-pane>
      </n-tabs>
    </n-card>

    <!-- User-Selectable Firewall Backend Install / Switch Modal -->
    <n-modal
      v-model:show="showBackendModal"
      preset="card"
      title="选择要安装或启用的系统防火墙"
      style="max-width: 640px"
      :mask-closable="false"
    >
      <n-space vertical :size="12">
        <n-alert type="info">
          防失联保护：启用或切换防火墙前，面板会自动预先放行本机 SSH 端口（<code>{{ sshPorts.join(', ') }}/tcp</code>）{{ nodeRole !== 'agent' ? `、面板访问端口 (${panelPort}/tcp)` : '' }}以及面板内已保存的全部规则；若当前运行着冲突的防火墙守护进程，也会自动平稳停用后再切换。
        </n-alert>

        <div class="fw-cand-list">
          <button
            v-for="cand in candidates"
            :key="cand.id"
            type="button"
            class="fw-cand-card"
            :class="{
              'is-selected': chosenBackend === cand.id,
              'is-disabled': !cand.supported
            }"
            :disabled="!cand.supported"
            @click="cand.supported && (chosenBackend = cand.id)"
          >
            <div class="fw-cand-top">
              <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap">
                <ZpIcon name="shield" :size="16" />
                <strong style="font-size: 14px">{{ cand.name }}</strong>
                <n-tag v-if="cand.recommended && cand.supported" size="tiny" type="warning" :bordered="false">
                  当前发行版推荐
                </n-tag>
              </div>
              <n-space :size="6">
                <n-tag v-if="cand.active" size="tiny" type="success" :bordered="false">当前运行中</n-tag>
                <n-tag v-else-if="cand.installed" size="tiny" type="info" :bordered="false">已安装 · 未启用</n-tag>
                <n-tag v-else-if="cand.supported" size="tiny" :bordered="false">未安装 · 将自动安装 {{ cand.package }}</n-tag>
                <n-tag v-else size="tiny" type="error" :bordered="false">当前系统环境不支持</n-tag>
              </n-space>
            </div>
            <div class="fw-cand-desc">{{ cand.description }}</div>
          </button>
        </div>

        <pre
          v-if="activateLog"
          class="zp-log-viewer"
          style="max-height: 180px; margin: 0; white-space: pre-wrap; word-break: break-all"
        >{{ activateLog }}</pre>

        <n-space justify="end">
          <n-button @click="showBackendModal = false">取消</n-button>
          <n-button
            type="primary"
            :loading="activatingFW"
            :disabled="!selectedCandidate || !selectedCandidate.supported"
            @click="submitActivateFirewall"
          >
            {{
              selectedCandidate?.active
                ? `重新同步并应用 ${selectedCandidate.id}`
                : selectedCandidate?.installed
                  ? `立即启用 ${selectedCandidate.id}`
                  : `一键安装并启用 ${selectedCandidate?.id || ''}`
            }}
          </n-button>
        </n-space>
      </n-space>
    </n-modal>

    <!-- Live Raw Kernel Ruleset Viewer Modal -->
    <n-modal
      v-model:show="showRawModal"
      preset="card"
      :title="`当前底层内核规则集 (${fwBackend})`"
      style="max-width: 780px"
      :mask-closable="false"
    >
      <n-space vertical :size="12">
        <div style="display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap">
          <span style="font-size: 12.5px; color: var(--zp-text-secondary)">
            展示内核实时生效的原始规则集输出（自动跳过环回 <code>lo</code>、基础连接状态跟踪与容器 <code>forward/nat</code> 转发链，仅将入站端口与源 IP 规则同步至面板表格）。
          </span>
          <n-button size="tiny" secondary :loading="loadingRaw" @click="openRawRulesetModal">刷新原文</n-button>
        </div>
        <pre
          class="zp-log-viewer"
          style="max-height: 460px; margin: 0; white-space: pre; overflow: auto"
        >{{ loadingRaw ? '正在读取底层规则集...' : rawRuleset }}</pre>
      </n-space>
    </n-modal>
  </div>
</template>

<style scoped>
.fw-cand-list {
  display: flex;
  flex-direction: column;
  gap: 9px;
}

.fw-cand-card {
  width: 100%;
  text-align: left;
  padding: 12px 14px;
  border-radius: 10px;
  border: 1px solid var(--zp-border);
  background: var(--zp-bg-elevated);
  color: var(--zp-text-primary);
  cursor: pointer;
  transition: border-color 0.16s ease, background 0.16s ease;
}

.fw-cand-card:hover:not(.is-disabled) {
  border-color: var(--zp-accent);
}

.fw-cand-card.is-selected {
  border-color: var(--zp-accent);
  background: rgba(99, 102, 241, 0.08);
}

.fw-cand-card.is-disabled {
  opacity: 0.5;
  cursor: not-allowed;
}

.fw-cand-top {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
  margin-bottom: 5px;
}

.fw-cand-desc {
  font-size: 12.5px;
  color: var(--zp-text-secondary);
  line-height: 1.45;
}
</style>
