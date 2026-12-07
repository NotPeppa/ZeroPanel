<script setup lang="ts">
import { ref, computed, onMounted, h } from 'vue'
import {
  NCard,
  NGrid,
  NGi,
  NTabs,
  NTabPane,
  NSpace,
  NButton,
  NTag,
  NInput,
  NInputNumber,
  NSelect,
  NSwitch,
  NDataTable,
  NAlert,
  NForm,
  NFormItem,
  useMessage,
  type DataTableColumns
} from 'naive-ui'
import {
  apiRequest,
  type Fail2banStatusResponse,
  type Fail2banJailConfig,
  type Fail2banBannedIP
} from '../api'
import PageHeader from '../components/PageHeader.vue'

const emit = defineEmits<{
  (e: 'open-store'): void
}>()

const message = useMessage()

const loading = ref(false)
const state = ref<Fail2banStatusResponse | null>(null)
const actingService = ref(false)

// Manual ban form
const banJail = ref('sshd')
const banIPInput = ref('')
const banning = ref(false)

// Jail config form
const savingCfg = ref(false)
const cfgForm = ref<Fail2banJailConfig>({
  ignore_ip: '127.0.0.1/8 ::1',
  bantime_sec: 3600,
  findtime_sec: 600,
  maxretry: 5,
  sshd_enabled: true,
  sshd_port: '22',
  nginx_auth_enabled: false,
  nginx_botsearch_enabled: false,
  whitelist_current_ip: true
})

// Logs
const logsText = ref('')
const loadingLogs = ref(false)

const totalHistoricalBanned = computed(() =>
  (state.value?.jails || []).reduce((acc, j) => acc + (j.total_banned || 0), 0)
)

const jailSelectOptions = computed(() => {
  const names = (state.value?.jails || []).map((j) => j.name)
  if (!names.includes('sshd')) names.unshift('sshd')
  return names.map((n) => ({ label: n, value: n }))
})

const banColumns: DataTableColumns<Fail2banBannedIP> = [
  {
    title: '所属监控监狱 (Jail)',
    key: 'jail',
    width: 190,
    render: (row) => h(NTag, { size: 'small', type: 'info', bordered: false }, { default: () => row.jail })
  },
  {
    title: '被封禁源 IP',
    key: 'ip',
    render: (row) => h('code', { style: 'font-size: 13px; font-weight: 600' }, row.ip)
  },
  {
    title: '操作',
    key: 'actions',
    width: 130,
    render: (row) =>
      h(
        NButton,
        {
          size: 'tiny',
          type: 'success',
          secondary: true,
          onClick: () => unbanIP(row.jail, row.ip)
        },
        { default: () => '一键解封' }
      )
  }
]

async function loadStatus() {
  loading.value = true
  try {
    const res = await apiRequest<Fail2banStatusResponse>('/nodes/local/fail2ban/status')
    state.value = res
    if (res.config) {
      cfgForm.value = {
        ...res.config,
        whitelist_current_ip: false
      }
    }
    if (res.jails?.length && !res.jails.some((j) => j.name === banJail.value)) {
      banJail.value = res.jails[0].name
    }
  } catch (err: any) {
    message.error(err?.message || '加载 Fail2ban 状态失败')
  } finally {
    loading.value = false
  }
}

async function serviceAction(action: 'start' | 'stop' | 'restart' | 'reload') {
  actingService.value = true
  try {
    await apiRequest(`/nodes/local/fail2ban/service/${action}`, { method: 'POST' })
    message.success(`Fail2ban 服务执行 ${action} 成功`)
    await loadStatus()
  } catch (err: any) {
    message.error(err?.message || '服务操作失败')
  } finally {
    actingService.value = false
  }
}

async function submitManualBan() {
  const ip = banIPInput.value.trim()
  if (!ip) {
    message.warning('请输入要封禁的 IP 地址')
    return
  }
  banning.value = true
  try {
    await apiRequest('/nodes/local/fail2ban/ban', {
      method: 'POST',
      body: JSON.stringify({ jail: banJail.value, ip })
    })
    banIPInput.value = ''
    message.success(`已将 ${ip} 加入 ${banJail.value} 封禁列表`)
    await loadStatus()
  } catch (err: any) {
    message.error(err?.message || '手动封禁失败')
  } finally {
    banning.value = false
  }
}

async function unbanIP(jail: string, ip: string) {
  try {
    await apiRequest('/nodes/local/fail2ban/unban', {
      method: 'POST',
      body: JSON.stringify({ jail, ip })
    })
    message.success(`已解除对 ${ip} 的封禁`)
    await loadStatus()
  } catch (err: any) {
    message.error(err?.message || '解封 IP 失败')
  }
}

async function saveConfig() {
  savingCfg.value = true
  try {
    const res = await apiRequest<{ config: Fail2banJailConfig }>('/nodes/local/fail2ban/config', {
      method: 'PUT',
      body: JSON.stringify(cfgForm.value)
    })
    cfgForm.value = { ...res.config, whitelist_current_ip: false }
    message.success('防爆破策略已写入并热重载生效')
    await loadStatus()
  } catch (err: any) {
    message.error(err?.message || '保存策略失败')
  } finally {
    savingCfg.value = false
  }
}

async function loadLogs() {
  loadingLogs.value = true
  try {
    const res = await apiRequest<{ logs: string }>('/nodes/local/fail2ban/logs')
    logsText.value = res.logs || '(暂无日志输出)'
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
      icon="lock"
      tone="rose"
      title="Fail2ban 防暴力破解"
      subtitle="实时监控 SSH 与 Web 异常登录扫描，自动联动底层防火墙动态封禁恶意攻击源 IP"
    >
      <template #extra>
        <template v-if="state?.installed">
          <n-tag size="small" :type="state.running ? 'success' : 'warning'" :bordered="false">
            {{ state.running ? `● 运行中 (${state.version || 'active'})` : '○ 已停止' }}
          </n-tag>
          <n-tag size="small" type="info" :bordered="false">联动动作: {{ state.ban_action }}</n-tag>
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
            <n-button size="small" secondary :loading="actingService" @click="serviceAction('restart')">
              重启
            </n-button>
            <n-button size="small" quaternary type="warning" :loading="actingService" @click="serviceAction('stop')">
              停止
            </n-button>
          </template>
        </template>
        <n-button size="small" @click="loadStatus" :loading="loading">刷新</n-button>
      </template>
    </PageHeader>

    <n-card v-if="state && !state.installed" size="small">
      <n-alert type="info" title="当前节点尚未安装 Fail2ban 防暴力破解插件" style="margin-bottom: 14px">
        请前往「插件商店」一键安装 Fail2ban，安装后将自动配置 SSH 防爆破规则并点亮本管理页。
      </n-alert>
      <n-button type="primary" @click="emit('open-store')">前往插件商店安装</n-button>
    </n-card>

    <template v-else-if="state?.installed">
      <n-grid cols="1 s:3" responsive="screen" :x-gap="12" :y-gap="12" style="margin-bottom: 14px">
        <n-gi>
          <n-card size="small">
            <div style="font-size: 12px; color: var(--zp-text-secondary)">活动防护监狱 (Jails)</div>
            <div class="zp-tabular" style="font-size: 24px; font-weight: 800; margin-top: 4px">
              {{ state.jails.length }}
            </div>
            <div style="font-size: 12px; color: var(--zp-text-muted); margin-top: 4px">
              {{ state.jails.map((j) => j.name).join(', ') || '无活动监狱' }}
            </div>
          </n-card>
        </n-gi>
        <n-gi>
          <n-card size="small">
            <div style="font-size: 12px; color: var(--zp-text-secondary)">当前封禁中攻击 IP</div>
            <div
              class="zp-tabular"
              style="font-size: 24px; font-weight: 800; margin-top: 4px"
              :style="{ color: state.banned_ips.length > 0 ? 'var(--zp-rose)' : 'inherit' }"
            >
              {{ state.banned_ips.length }}
            </div>
            <div style="font-size: 12px; color: var(--zp-text-muted); margin-top: 4px">支持随时手动解封或追加封禁</div>
          </n-card>
        </n-gi>
        <n-gi>
          <n-card size="small">
            <div style="font-size: 12px; color: var(--zp-text-secondary)">累计拦截封禁次数</div>
            <div class="zp-tabular" style="font-size: 24px; font-weight: 800; margin-top: 4px">
              {{ totalHistoricalBanned }}
            </div>
            <div style="font-size: 12px; color: var(--zp-text-muted); margin-top: 4px">
              策略文件：<code>{{ state.config_path }}</code>
            </div>
          </n-card>
        </n-gi>
      </n-grid>

      <n-card size="small">
        <n-tabs type="line" animated @update:value="(v) => v === 'logs' && loadLogs()">
          <n-tab-pane name="bans" :tab="`封禁 IP 管理 (${state.banned_ips.length})`">
            <div v-if="state.jails.length > 0" style="display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 12px">
              <div
                v-for="j in state.jails"
                :key="j.name"
                class="zp-tabular"
                style="padding: 6px 11px; border-radius: 8px; background: var(--zp-bg-elevated); border: 1px solid var(--zp-border); font-size: 12px"
              >
                <strong>{{ j.name }}</strong>
                <span style="margin-left: 8px; color: var(--zp-text-secondary)">
                  近期失败 {{ j.currently_failed }} (累计 {{ j.total_failed }}) · 当前封禁 {{ j.currently_banned }}
                </span>
              </div>
            </div>

            <div class="zp-toolbar" style="margin-bottom: 12px">
              <n-space align="center" wrap>
                <n-select v-model:value="banJail" size="small" style="width: 165px" :options="jailSelectOptions" />
                <n-input
                  v-model:value="banIPInput"
                  size="small"
                  style="width: 220px"
                  placeholder="输入要手动封禁的 IPv4 / IPv6"
                  @keyup.enter="submitManualBan"
                />
                <n-button size="small" type="error" secondary :loading="banning" @click="submitManualBan">
                  手动封禁此 IP
                </n-button>
              </n-space>
            </div>

            <n-data-table
              :columns="banColumns"
              :data="state.banned_ips"
              :loading="loading"
              :bordered="false"
              size="small"
            />
          </n-tab-pane>

          <n-tab-pane name="config" tab="防爆破规则策略 (jail.local)">
            <div style="max-width: 680px">
              <n-alert type="info" style="margin-bottom: 14px">
                修改策略将自动写入受管配置文件 <code>{{ state.config_path }}</code> 并热重载 Fail2ban；系统会自动禁止封禁回环地址与您当前的管理 IP。
              </n-alert>

              <n-form label-placement="left" label-width="175" size="small">
                <n-form-item label="SSH 登录防爆破 (sshd)">
                  <n-space align="center">
                    <n-switch v-model:value="cfgForm.sshd_enabled" />
                    <span style="font-size: 12px; color: var(--zp-text-secondary)">保护端口：</span>
                    <n-input
                      v-model:value="cfgForm.sshd_port"
                      style="width: 145px"
                      placeholder="22 或 22,2222"
                      :disabled="!cfgForm.sshd_enabled"
                    />
                  </n-space>
                </n-form-item>

                <n-form-item label="Nginx HTTP 认证防爆破">
                  <n-space align="center">
                    <n-switch v-model:value="cfgForm.nginx_auth_enabled" />
                    <span style="font-size: 12px; color: var(--zp-text-muted)">监控 /var/log/nginx/error.log 密码试探</span>
                  </n-space>
                </n-form-item>

                <n-form-item label="Nginx 敏感路径扫描拦截">
                  <n-space align="center">
                    <n-switch v-model:value="cfgForm.nginx_botsearch_enabled" />
                    <span style="font-size: 12px; color: var(--zp-text-muted)">自动封禁高频扫描后台与漏洞路径的爬虫 IP</span>
                  </n-space>
                </n-form-item>

                <n-form-item label="检测时间窗 (findtime)">
                  <n-space align="center">
                    <n-input-number v-model:value="cfgForm.findtime_sec" :min="30" :max="86400" style="width: 140px" />
                    <span style="font-size: 12px; color: var(--zp-text-muted)">秒（例如 600 秒 = 10 分钟内累计失败）</span>
                  </n-space>
                </n-form-item>

                <n-form-item label="最大允许失败次数">
                  <n-space align="center">
                    <n-input-number v-model:value="cfgForm.maxretry" :min="1" :max="100" style="width: 140px" />
                    <span style="font-size: 12px; color: var(--zp-text-muted)">次（超过后立即触发防火墙封禁）</span>
                  </n-space>
                </n-form-item>

                <n-form-item label="封禁持续时长 (bantime)">
                  <n-space align="center" wrap>
                    <n-input-number v-model:value="cfgForm.bantime_sec" :min="-1" :max="31536000" style="width: 140px" />
                    <span style="font-size: 12px; color: var(--zp-text-muted)">秒</span>
                    <n-button size="tiny" quaternary @click="cfgForm.bantime_sec = 3600">1 小时</n-button>
                    <n-button size="tiny" quaternary @click="cfgForm.bantime_sec = 86400">24 小时</n-button>
                    <n-button size="tiny" quaternary @click="cfgForm.bantime_sec = 604800">7 天</n-button>
                    <n-button size="tiny" quaternary @click="cfgForm.bantime_sec = -1">永久 (-1)</n-button>
                  </n-space>
                </n-form-item>

                <n-form-item label="白名单免封 IP (ignoreip)">
                  <div style="width: 100%">
                    <n-input
                      v-model:value="cfgForm.ignore_ip"
                      placeholder="多个 IP 或 CIDR 用空格分隔，如 127.0.0.1/8 ::1 203.0.113.10"
                    />
                    <div style="margin-top: 6px; display: flex; align-items: center; gap: 8px">
                      <n-switch v-model:value="cfgForm.whitelist_current_ip" size="small" />
                      <span style="font-size: 12px; color: var(--zp-text-secondary)">
                        保存时自动将我当前浏览器出口 IP 追加至白名单
                      </span>
                    </div>
                  </div>
                </n-form-item>

                <n-form-item label=" ">
                  <n-button type="primary" :loading="savingCfg" @click="saveConfig">保存并热重载防爆破策略</n-button>
                </n-form-item>
              </n-form>
            </div>
          </n-tab-pane>

          <n-tab-pane name="logs" tab="运行日志">
            <div style="margin-bottom: 10px; display: flex; justify-content: flex-end">
              <n-button size="tiny" secondary :loading="loadingLogs" @click="loadLogs">刷新日志</n-button>
            </div>
            <pre class="zp-log-viewer" style="max-height: 440px; margin: 0; white-space: pre-wrap">{{ logsText }}</pre>
          </n-tab-pane>
        </n-tabs>
      </n-card>
    </template>
  </div>
</template>
