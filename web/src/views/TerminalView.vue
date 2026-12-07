<script setup lang="ts">
import { ref, onMounted, onUnmounted } from 'vue'
import { NCard, NSpace, NButton, NInput, NSwitch, NTag, useMessage } from 'naive-ui'
import { Terminal } from '@xterm/xterm'
import { FitAddon } from '@xterm/addon-fit'
import '@xterm/xterm/css/xterm.css'
import { apiRequest, buildWSURL } from '../api'
import PageHeader from '../components/PageHeader.vue'

const message = useMessage()
const termContainer = ref<HTMLDivElement | null>(null)
const cwd = ref('')
const recordSession = ref(false)
const connected = ref(false)
const connecting = ref(false)
const detectedShell = ref('/bin/sh')

let term: Terminal | null = null
let fitAddon: FitAddon | null = null
let ws: WebSocket | null = null
let resizeObserver: ResizeObserver | null = null

function initXterm() {
  if (!termContainer.value || term) return
  term = new Terminal({
    cursorBlink: true,
    fontSize: 14,
    fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace',
    theme: {
      background: '#0b0f19',
      foreground: '#e2e8f0',
      cursor: '#6366f1'
    }
  })
  fitAddon = new FitAddon()
  term.loadAddon(fitAddon)
  term.open(termContainer.value)
  fitAddon.fit()

  term.onData((data) => {
    if (ws && ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify({ type: 'input', data }))
    }
  })

  resizeObserver = new ResizeObserver(() => {
    if (fitAddon && term) {
      fitAddon.fit()
      if (ws && ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows }))
      }
    }
  })
  resizeObserver.observe(termContainer.value)
}

async function connectTerminal() {
  if (connecting.value) return
  initXterm()
  disconnectTerminal()

  connecting.value = true
  try {
    // Verify 10m step-up secondary verification first (triggers ReverifyModal automatically if expired)
    const prep = await apiRequest<{ ready: boolean; shell: string }>('/nodes/local/terminal/prepare', {
      method: 'POST'
    })
    detectedShell.value = prep.shell || '/bin/sh'

    const cols = term?.cols || 100
    const rows = term?.rows || 30
    const q = new URLSearchParams({
      cols: String(cols),
      rows: String(rows),
      record: recordSession.value ? '1' : '0'
    })
    if (cwd.value.trim()) {
      q.set('cwd', cwd.value.trim())
    }

    const sock = new WebSocket(buildWSURL(`/nodes/local/ws/terminal?${q.toString()}`))
    sock.binaryType = 'arraybuffer'
    ws = sock

    sock.onopen = () => {
      connected.value = true
      connecting.value = false
      term?.focus()
      if (fitAddon && term) {
        fitAddon.fit()
        sock.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows }))
      }
    }

    sock.onmessage = (ev) => {
      if (!term) return
      if (ev.data instanceof ArrayBuffer) {
        term.write(new Uint8Array(ev.data))
      } else if (typeof ev.data === 'string') {
        term.write(ev.data)
      }
    }

    sock.onclose = () => {
      if (connected.value) {
        term?.writeln('\r\n\x1b[90m[会话连接已关闭]\x1b[0m')
      }
      connected.value = false
      connecting.value = false
    }

    sock.onerror = () => {
      connected.value = false
      connecting.value = false
      message.error('终端 WebSocket 连接异常')
    }
  } catch (err: any) {
    connecting.value = false
    message.error(err?.message || '开启终端失败')
  }
}

function disconnectTerminal() {
  if (ws) {
    ws.close()
    ws = null
  }
  connected.value = false
}

function clearScreen() {
  term?.clear()
}

onMounted(() => {
  initXterm()
  connectTerminal()
})

onUnmounted(() => {
  disconnectTerminal()
  resizeObserver?.disconnect()
  term?.dispose()
  term = null
})
</script>

<template>
  <div class="zp-page">
    <PageHeader
      icon="terminal"
      title="网页安全终端 (PTY + WebSocket)"
      subtitle="基于原生伪终端二进制帧实时通信，受 10 分钟二次身份验证与空闲超时策略保护"
    >
      <template #extra>
        <n-tag :type="connected ? 'success' : 'default'" :bordered="false" size="small">
          {{ connected ? `● 已连接 (${detectedShell})` : '○ 未连接' }}
        </n-tag>
      </template>
    </PageHeader>

    <n-card size="small" content-style="padding: 12px;">
      <div class="zp-toolbar" style="margin-bottom: 12px">
        <n-space align="center" wrap>
          <n-input
            v-model:value="cwd"
            size="small"
            placeholder="初始工作目录 (留空默认主目录)"
            style="width: 245px"
            :disabled="connected"
          />
          <n-space align="center" size="small">
            <n-switch v-model:value="recordSession" size="small" :disabled="connected" />
            <span style="font-size: 12.5px; color: var(--zp-text-secondary)">录制会话审计日志</span>
          </n-space>
        </n-space>

        <n-space>
          <n-button size="small" quaternary @click="clearScreen">清屏</n-button>
          <n-button
            v-if="!connected"
            size="small"
            type="primary"
            :loading="connecting"
            @click="connectTerminal"
          >
            连接终端
          </n-button>
          <n-button v-else size="small" type="error" secondary @click="disconnectTerminal">
            断开会话
          </n-button>
        </n-space>
      </div>

      <div class="term-window">
        <div class="term-chrome">
          <div class="term-dots">
            <i style="background: #ef4444"></i>
            <i style="background: #f59e0b"></i>
            <i style="background: #10b981"></i>
          </div>
          <span class="term-title">{{ detectedShell }} — {{ cwd || '~' }}</span>
          <span style="width: 44px"></span>
        </div>
        <div ref="termContainer" class="terminal-viewport"></div>
      </div>
    </n-card>
  </div>
</template>

<style scoped>
.term-window {
  border-radius: 11px;
  overflow: hidden;
  border: 1px solid rgba(148, 163, 184, 0.16);
  background: #0b0f19;
}

.term-chrome {
  height: 34px;
  padding: 0 14px;
  background: #111827;
  border-bottom: 1px solid rgba(148, 163, 184, 0.12);
  display: flex;
  align-items: center;
  justify-content: space-between;
}

.term-dots {
  display: inline-flex;
  gap: 6px;
}

.term-dots i {
  width: 10px;
  height: 10px;
  border-radius: 50%;
  display: inline-block;
}

.term-title {
  font-size: 12px;
  color: #94a3b8;
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
}

.terminal-viewport {
  width: 100%;
  height: calc(100vh - 280px);
  min-height: 410px;
  padding: 8px 10px;
  box-sizing: border-box;
  background: #0b0f19;
  overflow: hidden;
}
</style>
