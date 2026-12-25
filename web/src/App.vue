<script setup lang="ts">
import { ref, computed, watch, onMounted, onUnmounted } from 'vue'
import { useRouter } from 'vue-router'
import { NConfigProvider, NDialogProvider, NGlobalStyle, NMessageProvider, darkTheme, zhCN, dateZhCN } from 'naive-ui'
import {
  apiRequest,
  setCSRFToken,
  registerReverifyPrompter,
  type MeResponse,
  type PendingStateView,
  type UserInfo
} from './api'
import { lightThemeOverrides, darkThemeOverrides } from './theme'
import { setCustomPanelLogo } from './brand'
import LoginView from './views/LoginView.vue'
import DashboardView from './views/DashboardView.vue'
import ReverifyModal from './components/ReverifyModal.vue'
import ZpLogo from './components/ZpLogo.vue'

const router = useRouter()

function detectInitialDark(): boolean {
  const saved = window.localStorage?.getItem('zp_theme')
  if (saved === 'dark') return true
  if (saved === 'light') return false
  return window.matchMedia?.('(prefers-color-scheme: dark)').matches ?? false
}

const isDark = ref(detectInitialDark())
const theme = computed(() => (isDark.value ? darkTheme : null))
const themeOverrides = computed(() => (isDark.value ? darkThemeOverrides : lightThemeOverrides))

watch(
  isDark,
  (val) => {
    document.documentElement.setAttribute('data-theme', val ? 'dark' : 'light')
    try {
      window.localStorage?.setItem('zp_theme', val ? 'dark' : 'light')
    } catch {
      // ignore storage quota errors
    }
  },
  { immediate: true }
)

const bootChecking = ref(true)
const currentUser = ref<UserInfo | null>(null)
const initialPending = ref<PendingStateView>({ active: false })
const panelName = ref('ZeroPanel')

watch(
  panelName,
  (val) => {
    document.title = (val || '').trim() || 'ZeroPanel'
  },
  { immediate: true }
)

function onPanelNameChanged(nextName: string) {
  panelName.value = (nextName || '').trim() || 'ZeroPanel'
}

// Global step-up secondary verification modal state
const showReverify = ref(false)
let reverifyResolver: ((ok: boolean) => void) | null = null

function promptReverify(): Promise<boolean> {
  return new Promise((resolve) => {
    reverifyResolver = resolve
    showReverify.value = true
  })
}

function onReverifyResolved(ok: boolean) {
  showReverify.value = false
  if (reverifyResolver) {
    const fn = reverifyResolver
    reverifyResolver = null
    fn(ok)
  }
}

async function checkSession() {
  bootChecking.value = true
  try {
    const me = await apiRequest<MeResponse>('/auth/me')
    setCSRFToken(me.csrf_token)
    currentUser.value = me.user
    initialPending.value = me.pending || { active: false }
    if (me.panel_name) {
      panelName.value = me.panel_name
    }
    setCustomPanelLogo(me.panel_logo)
    if (router.currentRoute.value.path === '/login') {
      await router.replace('/')
    }
  } catch {
    currentUser.value = null
    if (router.currentRoute.value.path !== '/login') {
      await router.replace('/login')
    }
  } finally {
    bootChecking.value = false
  }
}

function onLoggedIn(user: UserInfo) {
  currentUser.value = user
}

function onLoggedOut() {
  setCSRFToken('')
  currentUser.value = null
  router.replace('/login')
}

function onTotpChanged(enabled: boolean) {
  if (currentUser.value) {
    currentUser.value = { ...currentUser.value, totp_enabled: enabled }
  }
}

function onUsernameChanged(newUsername: string) {
  if (currentUser.value && newUsername) {
    currentUser.value = { ...currentUser.value, username: newUsername }
  }
}

onMounted(() => {
  registerReverifyPrompter(promptReverify)
  checkSession()
  window.addEventListener('zp:unauthorized', onLoggedOut)
})

onUnmounted(() => {
  registerReverifyPrompter(null)
  window.removeEventListener('zp:unauthorized', onLoggedOut)
})
</script>

<template>
  <n-config-provider
    :theme="theme"
    :theme-overrides="themeOverrides"
    :locale="zhCN"
    :date-locale="dateZhCN"
  >
    <n-global-style />
    <n-dialog-provider>
      <n-message-provider placement="top-right">
      <div v-if="bootChecking" class="boot-loader">
        <ZpLogo :size="44" />
        <div class="boot-spinner"></div>
        <span>正在连接 {{ panelName || 'ZeroPanel' }} 安全控制台...</span>
      </div>
      <DashboardView
        v-else-if="currentUser"
        :user="currentUser"
        :dark="isDark"
        :panel-name="panelName"
        :initial-pending="initialPending"
        @toggle-theme="isDark = !isDark"
        @logged-out="onLoggedOut"
        @totp-changed="onTotpChanged"
        @username-changed="onUsernameChanged"
        @panel-name-changed="onPanelNameChanged"
      />
      <LoginView
        v-else
        :dark="isDark"
        :panel-name="panelName"
        @toggle-theme="isDark = !isDark"
        @logged-in="onLoggedIn"
        @panel-name-changed="onPanelNameChanged"
      />

      <ReverifyModal
        :show="showReverify"
        :totp-enabled="currentUser?.totp_enabled"
        @resolved="onReverifyResolved"
      />
      </n-message-provider>
    </n-dialog-provider>
  </n-config-provider>
</template>

<style scoped>
.boot-loader {
  min-height: 100vh;
  display: flex;
  flex-direction: column;
  gap: 14px;
  align-items: center;
  justify-content: center;
  color: var(--zp-text-secondary);
  font-size: 13.5px;
}

.boot-spinner {
  width: 28px;
  height: 28px;
  border-radius: 50%;
  border: 2.5px solid var(--zp-accent-soft);
  border-top-color: var(--zp-accent);
  animation: zpSpin 0.75s linear infinite;
}

@keyframes zpSpin {
  to {
    transform: rotate(360deg);
  }
}
</style>
