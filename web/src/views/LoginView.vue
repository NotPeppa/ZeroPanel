<script setup lang="ts">
import { ref, onMounted } from 'vue'
import { useRouter } from 'vue-router'
import { NCard, NForm, NFormItem, NInput, NButton, NAlert, NSpace, NTag } from 'naive-ui'
import { apiRequest, getEntryBase, setCSRFToken, type PublicAuthProviders, type UserInfo } from '../api'
import ZpIcon from '../components/ZpIcon.vue'
import ZpLogo from '../components/ZpLogo.vue'
import { setCustomPanelLogo } from '../brand'

const props = defineProps<{
  dark?: boolean
  panelName?: string
}>()

const emit = defineEmits<{
  (e: 'logged-in', user: UserInfo): void
  (e: 'toggle-theme'): void
  (e: 'panel-name-changed', name: string): void
}>()

const router = useRouter()
const username = ref('admin')
const password = ref('')
const totpCode = ref('')
const mfaStep = ref(false)
const loading = ref(false)
const redirectOIDCLoading = ref(false)
const errorMsg = ref('')

const passwordEnabled = ref(true)
const oidcEnabled = ref(false)
const oidcProviderName = ref('SSO 单点登录')
const loadedPanelName = ref('')

function startOIDCLogin() {
  redirectOIDCLoading.value = true
  window.location.href = `${getEntryBase()}/api/v1/auth/oidc/start`
}

onMounted(async () => {
  const params = new URLSearchParams(window.location.search)
  const oidcErr = params.get('oidc_error')
  const noRedirect = params.get('noredirect') === '1'
  if (oidcErr) {
    errorMsg.value = oidcErr
  }
  try {
    const prov = await apiRequest<PublicAuthProviders>('/auth/providers', undefined, false)
    passwordEnabled.value = prov.password_enabled !== false
    oidcEnabled.value = Boolean(prov.oidc_enabled)
    oidcProviderName.value = prov.provider_name || 'SSO 单点登录'
    if (prov.panel_name) {
      loadedPanelName.value = prov.panel_name
      emit('panel-name-changed', prov.panel_name)
    }
    if (prov.panel_logo !== undefined) {
      setCustomPanelLogo(prov.panel_logo)
    }
    if (prov.oidc_enabled && prov.auto_redirect && !oidcErr && !noRedirect) {
      startOIDCLogin()
    }
  } catch {
    // fallback to standard password login
  }
})

async function onSubmit() {
  if (!username.value.trim() || !password.value) {
    errorMsg.value = '请输入管理员账号和密码'
    return
  }
  if (mfaStep.value && !totpCode.value.trim()) {
    errorMsg.value = '请输入 6 位双因素验证码或 8 位恢复码'
    return
  }
  loading.value = true
  errorMsg.value = ''
  try {
    const res = await apiRequest<{
      mfa_required?: boolean
      user?: UserInfo
      csrf_token?: string
    }>('/auth/login', {
      method: 'POST',
      body: JSON.stringify({
        username: username.value.trim(),
        password: password.value,
        totp_code: mfaStep.value ? totpCode.value.trim() : ''
      })
    })
    if (res.mfa_required) {
      mfaStep.value = true
      return
    }
    if (res.user && res.csrf_token) {
      setCSRFToken(res.csrf_token)
      emit('logged-in', res.user)
      await router.replace('/')
    }
  } catch (err: any) {
    errorMsg.value = err?.message || '登录失败'
  } finally {
    loading.value = false
  }
}
</script>

<template>
  <div class="login-shell">
    <div class="login-grid-bg" aria-hidden="true"></div>

    <div class="login-topbar">
      <n-button quaternary circle @click="emit('toggle-theme')" :title="dark ? '切换浅色模式' : '切换深色模式'">
        <ZpIcon :name="dark ? 'sun' : 'moon'" :size="18" />
      </n-button>
    </div>

    <div class="login-container">
      <div class="brand-hero">
        <ZpLogo :size="48" />
        <div>
          <div class="brand-title">
            {{ loadedPanelName || props.panelName || 'ZeroPanel' }}
            <n-tag size="tiny" type="primary" :bordered="false" round style="margin-left: 8px">
              Native Ops
            </n-tag>
          </div>
          <div class="brand-sub">零运行时依赖 · 双进程权限分离 Linux 控制台</div>
        </div>
      </div>

      <n-card class="login-card" size="large" :bordered="true">
        <div class="card-heading">
          <h3>{{ mfaStep ? '双因素安全验证' : '管理员登录' }}</h3>
          <p>{{ mfaStep ? '请输入身份验证器中的 6 位动态验证码或恢复码' : '通过加密会话连接当前服务器控制平面' }}</p>
        </div>

        <n-alert v-if="errorMsg" type="error" style="margin-bottom: 16px" :show-icon="true">
          {{ errorMsg }}
        </n-alert>

        <div v-if="oidcEnabled && !mfaStep" style="margin-bottom: 14px">
          <n-button
            :type="passwordEnabled ? 'default' : 'primary'"
            :secondary="passwordEnabled"
            size="large"
            block
            :loading="redirectOIDCLoading"
            @click="startOIDCLogin"
          >
            <template #icon><ZpIcon name="shield" :size="16" /></template>
            使用 {{ oidcProviderName }} 登录
          </n-button>

          <div
            v-if="passwordEnabled"
            style="display: flex; align-items: center; gap: 10px; margin: 16px 0 6px; font-size: 12px; color: var(--zp-text-muted)"
          >
            <span style="flex: 1; height: 1px; background: var(--zp-border)"></span>
            <span>或使用本地管理员密码</span>
            <span style="flex: 1; height: 1px; background: var(--zp-border)"></span>
          </div>
          <div v-else style="margin-top: 12px; font-size: 12px; color: var(--zp-text-muted); text-align: center; line-height: 1.5">
            当前已开启仅 OIDC 单点登录策略（本地密码登录已关闭）。
          </div>
        </div>

        <n-form v-if="passwordEnabled || mfaStep" @submit.prevent="onSubmit">
          <template v-if="!mfaStep">
            <n-form-item label="管理员账号">
              <n-input
                v-model:value="username"
                placeholder="请输入用户名"
                autocomplete="username"
                size="large"
              />
            </n-form-item>
            <n-form-item label="登录密码">
              <n-input
                v-model:value="password"
                type="password"
                show-password-on="click"
                placeholder="请输入管理员密码"
                autocomplete="current-password"
                size="large"
                @keyup.enter="onSubmit"
              />
            </n-form-item>
          </template>

          <template v-else>
            <n-form-item label="6 位 TOTP 动态码 / 8 位恢复码">
              <n-input
                v-model:value="totpCode"
                placeholder="例如 123456 或 ABCD-EFGH"
                autocomplete="one-time-code"
                size="large"
                autofocus
                @keyup.enter="onSubmit"
              />
            </n-form-item>
          </template>

          <n-space vertical size="small" style="margin-top: 6px">
            <n-button
              type="primary"
              size="large"
              block
              :loading="loading"
              attr-type="submit"
            >
              {{ mfaStep ? '完成验证并进入面板' : '安全登录控制台' }}
            </n-button>
            <n-button v-if="mfaStep" quaternary size="small" block @click="mfaStep = false; totpCode = ''">
              返回账号密码输入
            </n-button>
          </n-space>
        </n-form>

        <div class="security-badges">
          <span><ZpIcon name="shield" :size="13" /> Core / Gateway 隔离</span>
          <span><ZpIcon name="lock" :size="13" /> Argon2id + Ed25519</span>
        </div>
      </n-card>

      <div class="rescue-tip">
        忘记密码、遗失 2FA 或 OIDC 故障？通过 SSH 执行 <code>sudo zp</code>（或 <code>sudo zp oidc off</code>）即可救援。
      </div>
    </div>
  </div>
</template>

<style scoped>
.login-shell {
  position: relative;
  min-height: 100vh;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 28px 20px;
  overflow: hidden;
  background:
    radial-gradient(640px circle at 18% 18%, rgba(99, 102, 241, 0.14), transparent 60%),
    radial-gradient(580px circle at 84% 82%, rgba(14, 165, 233, 0.11), transparent 60%),
    var(--zp-bg-canvas);
}

.login-grid-bg {
  position: absolute;
  inset: 0;
  background-image:
    linear-gradient(to right, var(--zp-border) 1px, transparent 1px),
    linear-gradient(to bottom, var(--zp-border) 1px, transparent 1px);
  background-size: 40px 40px;
  mask-image: radial-gradient(ellipse at center, rgba(0, 0, 0, 0.55) 20%, transparent 75%);
  pointer-events: none;
}

.login-topbar {
  position: fixed;
  top: 18px;
  right: 22px;
  z-index: 5;
}

.login-container {
  position: relative;
  z-index: 2;
  width: 100%;
  max-width: 430px;
  display: flex;
  flex-direction: column;
  gap: 18px;
  animation: zpPageEnter 0.28s cubic-bezier(0.16, 1, 0.3, 1);
}

.brand-hero {
  display: flex;
  align-items: center;
  gap: 14px;
  padding: 0 4px;
}

.logo-mark {
  width: 46px;
  height: 46px;
  border-radius: 13px;
  background: linear-gradient(135deg, #4f46e5 0%, #6366f1 55%, #0ea5e9 100%);
  color: #fff;
  display: flex;
  align-items: center;
  justify-content: center;
  box-shadow: 0 8px 20px rgba(79, 70, 229, 0.28);
  flex-shrink: 0;
}

.brand-title {
  font-size: 21px;
  font-weight: 800;
  letter-spacing: -0.02em;
  display: flex;
  align-items: center;
  color: var(--zp-text-primary);
}

.brand-sub {
  font-size: 12.5px;
  color: var(--zp-text-secondary);
  margin-top: 2px;
}

.login-card {
  border-radius: 18px;
  box-shadow: var(--zp-shadow-md);
}

.card-heading {
  margin-bottom: 18px;
}

.card-heading h3 {
  margin: 0;
  font-size: 17px;
  font-weight: 700;
  color: var(--zp-text-primary);
}

.card-heading p {
  margin: 4px 0 0;
  font-size: 12.5px;
  color: var(--zp-text-secondary);
}

.security-badges {
  margin-top: 18px;
  padding-top: 14px;
  border-top: 1px solid var(--zp-border);
  display: flex;
  justify-content: center;
  gap: 18px;
  font-size: 12px;
  color: var(--zp-text-muted);
}

.security-badges span {
  display: inline-flex;
  align-items: center;
  gap: 5px;
}

.rescue-tip {
  font-size: 12px;
  color: var(--zp-text-secondary);
  text-align: center;
}
</style>
