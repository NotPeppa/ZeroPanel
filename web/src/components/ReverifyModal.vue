<script setup lang="ts">
import { ref, watch, onMounted, onUnmounted } from 'vue'
import { NModal, NForm, NFormItem, NInput, NButton, NSpace, NAlert } from 'naive-ui'
import { apiRequest, getEntryBase, type MeResponse, type PublicAuthProviders } from '../api'
import ZpIcon from './ZpIcon.vue'

const props = defineProps<{
  show: boolean
  totpEnabled?: boolean
}>()

const emit = defineEmits<{
  (e: 'resolved', ok: boolean): void
}>()

const password = ref('')
const totpCode = ref('')
const loading = ref(false)
const errMsg = ref('')
const oidcEnabled = ref(false)
const passwordEnabled = ref(true)
const oidcProviderName = ref('SSO 单点登录')
const waitingOIDC = ref(false)

let oidcPopup: Window | null = null
let oidcChannel: BroadcastChannel | null = null
let oidcPollTimer: number | undefined

function stopOIDCWait() {
  waitingOIDC.value = false
  if (oidcPollTimer !== undefined) {
    window.clearInterval(oidcPollTimer)
    oidcPollTimer = undefined
  }
  if (oidcPopup && !oidcPopup.closed) {
    try {
      oidcPopup.close()
    } catch {
      // ignore cross-origin close restrictions
    }
  }
  oidcPopup = null
}

function handleOIDCReverified() {
  if (!props.show) return
  stopOIDCWait()
  emit('resolved', true)
}

function onPopupMessage(ev: MessageEvent) {
  if (ev.origin !== window.location.origin) return
  if (ev.data && ev.data.type === 'zp:oidc-reverified') {
    handleOIDCReverified()
  }
}

function onStorageEvent(ev: StorageEvent) {
  if (ev.key === 'zp_oidc_reverified_ts' && ev.newValue) {
    handleOIDCReverified()
  }
}

function startOIDCReverify() {
  stopOIDCWait()
  errMsg.value = ''
  const url = `${getEntryBase()}/api/v1/auth/oidc/start?purpose=reverify`
  const w = 520
  const h = 640
  const left = Math.max(0, Math.round(window.screenX + (window.outerWidth - w) / 2))
  const top = Math.max(0, Math.round(window.screenY + (window.outerHeight - h) / 2))
  oidcPopup = window.open(url, 'zp_oidc_reverify', `width=${w},height=${h},left=${left},top=${top}`)
  waitingOIDC.value = true

  // Fallback poll: even if IdP COOP severs window.opener or blocks storage/BC,
  // detect server-side reverified=true and auto-resume without refreshing the page.
  oidcPollTimer = window.setInterval(async () => {
    if (!props.show) {
      stopOIDCWait()
      return
    }
    try {
      const me = await apiRequest<MeResponse>('/auth/me', undefined, false)
      if (me?.reverified) {
        handleOIDCReverified()
        return
      }
    } catch {
      // ignore transient error
    }
    if (oidcPopup && oidcPopup.closed) {
      waitingOIDC.value = false
      if (oidcPollTimer !== undefined) {
        window.clearInterval(oidcPollTimer)
        oidcPollTimer = undefined
      }
      oidcPopup = null
    }
  }, 1500)
}

watch(
  () => props.show,
  async (val) => {
    if (val) {
      password.value = ''
      totpCode.value = ''
      errMsg.value = ''
      stopOIDCWait()
      try {
        const prov = await apiRequest<PublicAuthProviders>('/auth/providers', undefined, false)
        oidcEnabled.value = Boolean(prov.oidc_enabled)
        passwordEnabled.value = prov.password_enabled !== false
        oidcProviderName.value = prov.provider_name || 'SSO 单点登录'
      } catch {
        // ignore
      }
    } else {
      stopOIDCWait()
    }
  }
)

onMounted(() => {
  window.addEventListener('message', onPopupMessage)
  window.addEventListener('storage', onStorageEvent)
  if (typeof BroadcastChannel !== 'undefined') {
    try {
      oidcChannel = new BroadcastChannel('zp-oidc-reverify')
      oidcChannel.onmessage = (ev) => {
        if (ev.data && ev.data.type === 'zp:oidc-reverified') {
          handleOIDCReverified()
        }
      }
    } catch {
      oidcChannel = null
    }
  }
})

onUnmounted(() => {
  stopOIDCWait()
  window.removeEventListener('message', onPopupMessage)
  window.removeEventListener('storage', onStorageEvent)
  if (oidcChannel) {
    try {
      oidcChannel.close()
    } catch {
      // ignore
    }
    oidcChannel = null
  }
})

async function submit() {
  if (!password.value && !totpCode.value.trim()) {
    errMsg.value = '请输入登录密码或双因素验证码'
    return
  }
  loading.value = true
  errMsg.value = ''
  try {
    await apiRequest(
      '/auth/reverify',
      {
        method: 'POST',
        body: JSON.stringify({
          password: password.value,
          totp_code: totpCode.value.trim()
        })
      },
      false
    )
    emit('resolved', true)
  } catch (err: any) {
    errMsg.value = err?.message || '二次验证未通过'
  } finally {
    loading.value = false
  }
}

function cancel() {
  emit('resolved', false)
}
</script>

<template>
  <n-modal
    :show="props.show"
    preset="card"
    style="max-width: 430px"
    :mask-closable="false"
    @close="cancel"
  >
    <template #header>
      <div style="display: flex; align-items: center; gap: 10px">
        <span class="zp-stat-icon is-amber" style="width: 30px; height: 30px; border-radius: 8px">
          <ZpIcon name="lock" :size="16" />
        </span>
        <span>敏感操作身份二次验证</span>
      </div>
    </template>

    <div style="font-size: 13px; color: var(--zp-text-secondary); margin-bottom: 14px; line-height: 1.55">
      此操作涉及特权系统资源或核心安全配置。请验证管理员凭据（验证通过后 <strong>10 分钟内</strong>免重复验证）。
    </div>

    <n-alert v-if="errMsg" type="error" style="margin-bottom: 12px">
      {{ errMsg }}
    </n-alert>

    <div v-if="oidcEnabled" style="margin-bottom: 14px">
      <n-button secondary type="primary" block :loading="waitingOIDC" @click="startOIDCReverify">
        {{ waitingOIDC ? `正在等待 ${oidcProviderName} 完成验证...` : `通过 ${oidcProviderName} 重新验证身份` }}
      </n-button>
    </div>

    <n-form @submit.prevent="submit">
      <n-form-item v-if="passwordEnabled" label="当前管理员密码">
        <n-input
          v-model:value="password"
          type="password"
          show-password-on="click"
          placeholder="输入登录密码验证"
          @keyup.enter="submit"
        />
      </n-form-item>
      <n-form-item v-if="props.totpEnabled" label="或者输入 6 位 TOTP 验证码">
        <n-input
          v-model:value="totpCode"
          placeholder="6 位动态验证码 / 恢复码"
          @keyup.enter="submit"
        />
      </n-form-item>
      <n-space justify="end">
        <n-button @click="cancel">取消</n-button>
        <n-button v-if="passwordEnabled || props.totpEnabled" type="primary" :loading="loading" attr-type="submit">确认授权</n-button>
      </n-space>
    </n-form>
  </n-modal>
</template>
