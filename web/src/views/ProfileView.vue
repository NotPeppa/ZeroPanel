<script setup lang="ts">
import { ref, computed, watch, onMounted } from 'vue'
import {
  NCard,
  NGrid,
  NGi,
  NForm,
  NFormItem,
  NInput,
  NButton,
  NSpace,
  NTag,
  useMessage
} from 'naive-ui'
import { apiRequest, type UserInfo, type SessionItem } from '../api'
import PageHeader from '../components/PageHeader.vue'
import ZpIcon from '../components/ZpIcon.vue'

const props = defineProps<{
  user: UserInfo
}>()

const emit = defineEmits<{
  (e: 'username-changed', username: string): void
  (e: 'logged-out'): void
  (e: 'open-security-tab', subTab: '2fa' | 'sessions'): void
}>()

const message = useMessage()

// --- Current Session Snapshot ---
const currentIP = ref('')
const activeSessionCount = ref(0)

async function loadSessionBrief() {
  try {
    const res = await apiRequest<{ items: SessionItem[] }>('/security/sessions')
    const list = res.items || []
    activeSessionCount.value = list.length
    const cur = list.find((s) => s.current)
    if (cur?.ip) {
      currentIP.value = cur.ip
    }
  } catch {
    // ignore background load error
  }
}

// --- Username Update ---
const accountUsername = ref(props.user.username || '')
const savingUsername = ref(false)

watch(
  () => props.user.username,
  (val) => {
    if (val) accountUsername.value = val
  }
)

const avatarInitial = computed(() => (props.user.username || 'A').slice(0, 1).toUpperCase())

async function saveAdminUsername() {
  const next = accountUsername.value.trim()
  if (next.length < 3 || next.length > 32) {
    message.warning('管理员用户名长度须在 3–32 位之间')
    return
  }
  savingUsername.value = true
  try {
    const res = await apiRequest<{ username: string; updated: boolean }>('/auth/username', {
      method: 'POST',
      body: JSON.stringify({ new_username: next })
    })
    emit('username-changed', res.username)
    message.success(`管理员用户名已更新为 ${res.username}`)
  } catch (err: any) {
    message.error(err?.message || '修改用户名失败')
  } finally {
    savingUsername.value = false
  }
}

// --- Password Update ---
const currentPassword = ref('')
const newPassword = ref('')
const confirmPassword = ref('')
const savingPassword = ref(false)

const passwordStrength = computed(() => {
  const pwd = newPassword.value
  if (!pwd) return null
  if (pwd.length < 8) {
    return { label: '长度不足 8 位', type: 'error' as const }
  }
  let kinds = 0
  if (/[a-z]/.test(pwd)) kinds++
  if (/[A-Z]/.test(pwd)) kinds++
  if (/\d/.test(pwd)) kinds++
  if (/[^A-Za-z0-9]/.test(pwd)) kinds++
  if (pwd.length >= 12 && kinds >= 3) {
    return { label: '高强度', type: 'success' as const }
  }
  if (kinds >= 2) {
    return { label: '中等强度', type: 'info' as const }
  }
  return { label: '基础强度（建议混合大小写字母与数字）', type: 'warning' as const }
})

async function saveAdminPassword() {
  if (!currentPassword.value) {
    message.warning('请输入当前登录密码')
    return
  }
  if (newPassword.value.length < 8) {
    message.warning('新密码长度至少为 8 位')
    return
  }
  if (newPassword.value !== confirmPassword.value) {
    message.warning('两次输入的新密码不一致，请核对后重试')
    return
  }
  savingPassword.value = true
  try {
    await apiRequest('/auth/password', {
      method: 'POST',
      body: JSON.stringify({
        current_password: currentPassword.value,
        new_password: newPassword.value
      })
    })
    message.success('登录密码已更新，请使用新密码重新登录')
    emit('logged-out')
  } catch (err: any) {
    message.error(err?.message || '密码修改失败')
  } finally {
    savingPassword.value = false
  }
}

onMounted(() => {
  loadSessionBrief()
})
</script>

<template>
  <div class="zp-page">
    <PageHeader
      icon="user"
      title="个人中心"
      subtitle="管理当前管理员登录用户名、密码凭据与账号安全状态"
    />

    <n-card size="small" class="profile-hero-card">
      <div class="profile-hero">
        <div class="profile-hero-left">
          <div class="profile-avatar">{{ avatarInitial }}</div>
          <div class="profile-meta">
            <div class="profile-name-row">
              <span class="profile-username">{{ props.user.username }}</span>
              <n-tag size="small" type="primary" :bordered="false">超级管理员</n-tag>
              <n-tag
                size="small"
                :type="props.user.totp_enabled ? 'success' : 'warning'"
                :bordered="false"
              >
                {{ props.user.totp_enabled ? '2FA 双因素已保护' : '未开启 2FA' }}
              </n-tag>
            </div>
            <div class="profile-sub-row">
              <span v-if="currentIP">当前登录 IP：<code>{{ currentIP }}</code></span>
              <span v-if="activeSessionCount > 0" class="zp-tabular">
                在线会话：<strong>{{ activeSessionCount }}</strong> 台设备
              </span>
              <span v-if="!currentIP && activeSessionCount === 0">
                本地管理员会话已通过安全认证
              </span>
            </div>
          </div>
        </div>

        <n-space :size="8" wrap>
          <n-button size="small" secondary @click="emit('open-security-tab', '2fa')">
            <template #icon><ZpIcon name="shield" :size="15" /></template>
            {{ props.user.totp_enabled ? '管理双因素认证' : '开启双因素认证 (2FA)' }}
          </n-button>
          <n-button size="small" secondary @click="emit('open-security-tab', 'sessions')">
            <template #icon><ZpIcon name="layers" :size="15" /></template>
            在线会话管理
          </n-button>
        </n-space>
      </div>
    </n-card>

    <n-grid cols="1 l:2" responsive="screen" :x-gap="16" :y-gap="16">
      <n-gi>
        <n-card size="small" class="profile-section-card">
          <div class="section-head">
            <div class="section-icon">
              <ZpIcon name="user" :size="18" />
            </div>
            <div>
              <div class="section-title">管理员用户名</div>
              <div class="section-desc">
                用于面板本地登录与安全审计身份归属；修改后立即生效，不会中断当前登录会话。
              </div>
            </div>
          </div>

          <n-form label-placement="top" @submit.prevent="saveAdminUsername">
            <n-form-item label="登录用户名">
              <n-input
                v-model:value="accountUsername"
                maxlength="32"
                placeholder="请输入 3–32 位字母、数字或下划线"
              />
            </n-form-item>

            <div class="section-hint">
              支持 3–32 位字母、数字或下划线；若遗忘账号名可在服务器终端执行 <code>sudo zp info</code> 查看。
            </div>

            <div class="section-actions">
              <n-button
                type="primary"
                :disabled="accountUsername.trim() === (props.user.username || '')"
                :loading="savingUsername"
                attr-type="submit"
              >
                保存用户名
              </n-button>
            </div>
          </n-form>
        </n-card>
      </n-gi>

      <n-gi>
        <n-card size="small" class="profile-section-card">
          <div class="section-head">
            <div class="section-icon is-amber">
              <ZpIcon name="key" :size="18" />
            </div>
            <div>
              <div class="section-title">修改登录密码</div>
              <div class="section-desc">
                采用 Argon2id 内存硬化哈希落盘；密码更新成功后将自动清理旧会话并跳转重新登录。
              </div>
            </div>
          </div>

          <n-form label-placement="top" @submit.prevent="saveAdminPassword">
            <n-form-item label="当前登录密码">
              <n-input
                v-model:value="currentPassword"
                type="password"
                show-password-on="click"
                placeholder="请输入当前管理员密码"
              />
            </n-form-item>

            <n-form-item label="新登录密码">
              <div style="width: 100%">
                <n-input
                  v-model:value="newPassword"
                  type="password"
                  show-password-on="click"
                  placeholder="至少 8 位，建议混合大小写字母、数字与符号"
                />
                <div v-if="passwordStrength" style="margin-top: 6px">
                  <n-tag size="tiny" :type="passwordStrength.type" :bordered="false">
                    密码强度：{{ passwordStrength.label }}
                  </n-tag>
                </div>
              </div>
            </n-form-item>

            <n-form-item label="确认新密码">
              <n-input
                v-model:value="confirmPassword"
                type="password"
                show-password-on="click"
                placeholder="请再次输入新登录密码"
              />
            </n-form-item>

            <div class="section-actions">
              <n-button type="primary" :loading="savingPassword" attr-type="submit">
                更新登录密码
              </n-button>
            </div>
          </n-form>
        </n-card>
      </n-gi>
    </n-grid>
  </div>
</template>

<style scoped>
.profile-hero-card {
  background:
    radial-gradient(280px 120px at 0% 0%, var(--zp-accent-soft), transparent 72%),
    var(--zp-bg-surface);
}

.profile-hero {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 14px;
  padding: 4px 2px;
}

.profile-hero-left {
  display: flex;
  align-items: center;
  gap: 14px;
}

.profile-avatar {
  width: 48px;
  height: 48px;
  border-radius: 13px;
  background: linear-gradient(135deg, #4f46e5 0%, #6366f1 55%, #0ea5e9 100%);
  color: #fff;
  font-size: 20px;
  font-weight: 800;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  box-shadow: 0 6px 16px rgba(79, 70, 229, 0.25);
  flex-shrink: 0;
  user-select: none;
}

.profile-meta {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.profile-name-row {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}

.profile-username {
  font-size: 17px;
  font-weight: 700;
  color: var(--zp-text-primary);
  letter-spacing: -0.01em;
}

.profile-sub-row {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 14px;
  font-size: 12.5px;
  color: var(--zp-text-secondary);
}

.profile-section-card {
  height: 100%;
}

.section-head {
  display: flex;
  align-items: flex-start;
  gap: 12px;
  margin-bottom: 16px;
  padding-bottom: 14px;
  border-bottom: 1px solid var(--zp-border);
}

.section-icon {
  width: 36px;
  height: 36px;
  border-radius: 10px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  background: var(--zp-accent-soft);
  color: var(--zp-accent);
  flex-shrink: 0;
}

.section-icon.is-amber {
  background: var(--zp-amber-soft);
  color: var(--zp-amber);
}

.section-title {
  font-size: 14.5px;
  font-weight: 700;
  color: var(--zp-text-primary);
}

.section-desc {
  margin-top: 3px;
  font-size: 12.5px;
  line-height: 1.5;
  color: var(--zp-text-muted);
}

.section-hint {
  margin-top: -4px;
  margin-bottom: 16px;
  font-size: 12px;
  line-height: 1.5;
  color: var(--zp-text-muted);
}

.section-actions {
  display: flex;
  justify-content: flex-end;
}
</style>
