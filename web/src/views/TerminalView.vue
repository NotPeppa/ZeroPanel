<script setup lang="ts">
import { ref, computed, nextTick, onMounted, onUnmounted } from 'vue'
import {
  NCard,
  NSpace,
  NButton,
  NInput,
  NSwitch,
  NTag,
  NModal,
  NSelect,
  NPopconfirm,
  useMessage
} from 'naive-ui'
import { Terminal } from '@xterm/xterm'
import { FitAddon } from '@xterm/addon-fit'
import '@xterm/xterm/css/xterm.css'
import {
  apiRequest,
  buildWSURL,
  type TerminalSnippetItem,
  type TerminalSnippetsResponse
} from '../api'
import PageHeader from '../components/PageHeader.vue'
import ZpIcon from '../components/ZpIcon.vue'

const SNIPPET_DRAWER_STORAGE_KEY = 'zp_term_snippets_open'

const DEFAULT_CATEGORIES = ['系统排查', '网络与端口', '服务与日志', 'Docker 容器', 'Web 运维', '自定义']

const message = useMessage()
const termContainer = ref<HTMLDivElement | null>(null)
const cwd = ref('')
const recordSession = ref(false)
const connected = ref(false)
const connecting = ref(false)
const detectedShell = ref('/bin/sh')

// Command Snippets State
const showSnippets = ref(readInitialDrawerOpen())
const snippets = ref<TerminalSnippetItem[]>([])
const loadingSnippets = ref(false)
const savingSnippets = ref(false)
const snippetSearch = ref('')
const activeCategory = ref('all')

// Create / Edit Snippet Modal State
const showSnippetModal = ref(false)
const editingSnippetId = ref<string | null>(null)
const snippetForm = ref<{
  title: string
  category: string
  command: string
  description: string
  auto_enter: boolean
}>({
  title: '',
  category: '自定义',
  command: '',
  description: '',
  auto_enter: true
})

let term: Terminal | null = null
let fitAddon: FitAddon | null = null
let ws: WebSocket | null = null
let resizeObserver: ResizeObserver | null = null

function readInitialDrawerOpen(): boolean {
  try {
    const raw = window.localStorage?.getItem(SNIPPET_DRAWER_STORAGE_KEY)
    if (raw === '0') return false
    if (raw === '1') return true
  } catch {
    // ignore storage errors
  }
  return true
}

function toggleSnippetsPanel() {
  showSnippets.value = !showSnippets.value
  try {
    window.localStorage?.setItem(SNIPPET_DRAWER_STORAGE_KEY, showSnippets.value ? '1' : '0')
  } catch {
    // ignore
  }
  nextTick(() => {
    requestAnimationFrame(() => fitTerminal())
  })
}

function fitTerminal() {
  if (fitAddon && term) {
    fitAddon.fit()
    if (ws && ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows }))
    }
  }
}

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
    fitTerminal()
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
      fitTerminal()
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
  term?.focus()
}

function sendCtrlC() {
  if (!ws || ws.readyState !== WebSocket.OPEN) return
  ws.send(JSON.stringify({ type: 'input', data: '\x03' }))
  term?.focus()
}

// --- Command Snippets CRUD & Execution ---

const categoryTabs = computed(() => {
  const seen = new Set<string>()
  for (const item of snippets.value) {
    if (item.category) seen.add(item.category)
  }
  return ['all', ...Array.from(seen)]
})

const categorySelectOptions = computed(() => {
  const merged = new Set<string>(DEFAULT_CATEGORIES)
  for (const item of snippets.value) {
    if (item.category) merged.add(item.category)
  }
  return Array.from(merged).map((c) => ({ label: c, value: c }))
})

const filteredSnippets = computed(() => {
  const kw = snippetSearch.value.trim().toLowerCase()
  return snippets.value.filter((item) => {
    if (activeCategory.value !== 'all' && item.category !== activeCategory.value) {
      return false
    }
    if (!kw) return true
    return (
      item.title.toLowerCase().includes(kw) ||
      item.command.toLowerCase().includes(kw) ||
      item.category.toLowerCase().includes(kw) ||
      (item.description || '').toLowerCase().includes(kw)
    )
  })
})

async function fetchSnippets() {
  loadingSnippets.value = true
  try {
    const res = await apiRequest<TerminalSnippetsResponse>('/terminal/snippets')
    snippets.value = res.items || []
  } catch (err: any) {
    message.error(err?.message || '加载快捷命令片段失败')
  } finally {
    loadingSnippets.value = false
  }
}

async function persistSnippets(nextItems: TerminalSnippetItem[], successTip?: string): Promise<boolean> {
  savingSnippets.value = true
  try {
    const res = await apiRequest<TerminalSnippetsResponse>('/terminal/snippets', {
      method: 'PUT',
      body: JSON.stringify({ items: nextItems })
    })
    snippets.value = res.items || []
    if (activeCategory.value !== 'all' && !snippets.value.some((s) => s.category === activeCategory.value)) {
      activeCategory.value = 'all'
    }
    if (successTip) {
      message.success(successTip)
    }
    return true
  } catch (err: any) {
    message.error(err?.message || '保存命令片段失败')
    return false
  } finally {
    savingSnippets.value = false
  }
}

async function restoreDefaultPresets() {
  savingSnippets.value = true
  try {
    const res = await apiRequest<TerminalSnippetsResponse>('/terminal/snippets/reset', {
      method: 'POST',
      body: JSON.stringify({ mode: 'merge' })
    })
    snippets.value = res.items || []
    message.success('已补齐内置预设命令片段（自定义片段已保留）')
  } catch (err: any) {
    message.error(err?.message || '恢复预设片段失败')
  } finally {
    savingSnippets.value = false
  }
}

function sendSnippetToTerminal(item: TerminalSnippetItem, executeNow: boolean) {
  if (!connected.value || !ws || ws.readyState !== WebSocket.OPEN) {
    message.warning('终端尚未连接，请先点击上方「连接终端」')
    return
  }
  const normalized = item.command.replace(/\r\n/g, '\n').replace(/[\r\n]+$/, '')
  if (!normalized.trim()) return

  const payload = executeNow ? `${normalized}\r` : normalized
  ws.send(JSON.stringify({ type: 'input', data: payload }))
  term?.focus()
}

function onClickSnippetCard(item: TerminalSnippetItem) {
  sendSnippetToTerminal(item, item.auto_enter)
}

function copySnippetCommand(item: TerminalSnippetItem) {
  navigator.clipboard?.writeText(item.command)
  message.success(`已复制命令：${item.title}`)
}

function openCreateSnippetModal() {
  editingSnippetId.value = null
  snippetForm.value = {
    title: '',
    category: activeCategory.value !== 'all' ? activeCategory.value : '自定义',
    command: '',
    description: '',
    auto_enter: true
  }
  showSnippetModal.value = true
}

function openEditSnippetModal(item: TerminalSnippetItem) {
  editingSnippetId.value = item.id
  snippetForm.value = {
    title: item.title,
    category: item.category || '自定义',
    command: item.command,
    description: item.description || '',
    auto_enter: item.auto_enter
  }
  showSnippetModal.value = true
}

async function saveSnippetModal() {
  const title = snippetForm.value.title.trim()
  const rawCmd = snippetForm.value.command.replace(/\r\n/g, '\n').replace(/^[\r\n]+|[\r\n]+$/g, '')
  if (!title) {
    message.warning('请填写命令片段名称')
    return
  }
  if (!rawCmd.trim()) {
    message.warning('请填写要执行的 Shell 命令')
    return
  }
  const category = (snippetForm.value.category || '').trim() || '自定义'
  const description = snippetForm.value.description.trim()

  let nextList: TerminalSnippetItem[]
  if (editingSnippetId.value) {
    nextList = snippets.value.map((s) =>
      s.id === editingSnippetId.value
        ? {
            ...s,
            title,
            category,
            command: rawCmd,
            description,
            auto_enter: snippetForm.value.auto_enter
          }
        : s
    )
  } else {
    nextList = [
      {
        id: '',
        title,
        category,
        command: rawCmd,
        description,
        auto_enter: snippetForm.value.auto_enter
      },
      ...snippets.value
    ]
  }

  const ok = await persistSnippets(nextList, editingSnippetId.value ? '命令片段已更新' : '已添加快捷命令片段')
  if (ok) {
    showSnippetModal.value = false
  }
}

async function deleteSnippet(id: string) {
  const nextList = snippets.value.filter((s) => s.id !== id)
  await persistSnippets(nextList, '已删除该命令片段')
}

onMounted(() => {
  initXterm()
  connectTerminal()
  fetchSnippets()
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

        <n-space align="center" wrap :size="8">
          <n-button
            v-if="connected"
            size="small"
            quaternary
            title="向当前终端发送 Ctrl+C (SIGINT) 中断前台命令"
            @click="sendCtrlC"
          >
            Ctrl+C 中断
          </n-button>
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
          <n-button
            size="small"
            :type="showSnippets ? 'primary' : 'default'"
            :secondary="showSnippets"
            @click="toggleSnippetsPanel"
          >
            <ZpIcon name="code" :size="14" style="margin-right: 5px" />
            命令片段 ({{ snippets.length }})
          </n-button>
        </n-space>
      </div>

      <div class="term-workspace">
        <!-- LEFT: Web PTY Terminal -->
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

        <!-- RIGHT: Quick Command Snippets Sidebar -->
        <aside v-if="showSnippets" class="snippets-sidebar">
          <div class="snippets-head">
            <div class="snippets-head-title">
              <ZpIcon name="code" :size="15" />
              <span>快捷命令片段</span>
            </div>

            <n-space :size="6" align="center">
              <n-popconfirm @positive-click="restoreDefaultPresets">
                <template #trigger>
                  <n-button size="tiny" quaternary :loading="savingSnippets">恢复预设</n-button>
                </template>
                补齐缺失的内置常用运维片段？（你创建的自定义片段会完整保留）
              </n-popconfirm>
              <n-button size="tiny" type="primary" @click="openCreateSnippetModal">
                <ZpIcon name="plus" :size="13" style="margin-right: 3px" />
                新建
              </n-button>
            </n-space>
          </div>

          <div class="snippets-filters">
            <n-input
              v-model:value="snippetSearch"
              size="small"
              clearable
              placeholder="搜索名称、命令或说明..."
            />

            <div class="snippets-cat-strip">
              <button
                v-for="cat in categoryTabs"
                :key="cat"
                type="button"
                class="snip-cat-pill"
                :class="{ 'is-active': activeCategory === cat }"
                @click="activeCategory = cat"
              >
                {{ cat === 'all' ? '全部' : cat }}
              </button>
            </div>
          </div>

          <div class="snippets-list">
            <div v-if="loadingSnippets" class="snippets-empty">正在加载命令片段...</div>
            <div v-else-if="filteredSnippets.length === 0" class="snippets-empty">
              {{ snippetSearch.trim() ? '没有匹配的命令片段' : '暂无快捷命令片段，点击右上角「新建」添加' }}
            </div>

            <div
              v-for="item in filteredSnippets"
              :key="item.id"
              class="snippet-card"
              :class="{ 'is-disabled': !connected }"
              :title="
                item.auto_enter
                  ? `点击直接回车执行：${item.command}`
                  : `点击填入终端光标处（不自动回车）：${item.command}`
              "
              @click="onClickSnippetCard(item)"
            >
              <div class="snippet-card-top">
                <div class="snippet-title-wrap">
                  <span class="snippet-title">{{ item.title }}</span>
                  <span v-if="!item.auto_enter" class="snippet-mode-tag">仅填入</span>
                </div>
                <span class="snippet-cat-badge">{{ item.category }}</span>
              </div>

              <code class="snippet-cmd-preview">{{ item.command }}</code>

              <div v-if="item.description" class="snippet-desc">{{ item.description }}</div>

              <div class="snippet-actions" @click.stop>
                <div class="snippet-run-btns">
                  <button
                    type="button"
                    class="snip-act-btn is-run"
                    :disabled="!connected"
                    title="发送命令并立即回车运行"
                    @click="sendSnippetToTerminal(item, true)"
                  >
                    ▶ 执行
                  </button>
                  <button
                    type="button"
                    class="snip-act-btn"
                    :disabled="!connected"
                    title="仅将命令填入终端命令行，不自动按回车，方便补充或修改参数"
                    @click="sendSnippetToTerminal(item, false)"
                  >
                    填入
                  </button>
                </div>

                <div class="snippet-manage-btns">
                  <button
                    type="button"
                    class="snip-icon-btn"
                    title="复制命令到剪贴板"
                    @click="copySnippetCommand(item)"
                  >
                    复制
                  </button>
                  <button
                    type="button"
                    class="snip-icon-btn"
                    title="编辑命令片段"
                    @click="openEditSnippetModal(item)"
                  >
                    编辑
                  </button>
                  <n-popconfirm @positive-click="deleteSnippet(item.id)">
                    <template #trigger>
                      <button type="button" class="snip-icon-btn is-danger" title="删除该片段">删除</button>
                    </template>
                    确认删除命令片段「{{ item.title }}」？
                  </n-popconfirm>
                </div>
              </div>
            </div>
          </div>
        </aside>
      </div>
    </n-card>

    <!-- Create / Edit Command Snippet Modal -->
    <n-modal
      v-model:show="showSnippetModal"
      preset="card"
      :title="editingSnippetId ? '编辑快捷命令片段' : '新建快捷命令片段'"
      style="max-width: 520px; width: 92vw"
      :mask-closable="false"
    >
      <n-space vertical :size="12">
        <div class="snip-form-field">
          <label class="snip-form-label">片段名称 *</label>
          <n-input
            v-model:value="snippetForm.title"
            size="small"
            maxlength="80"
            placeholder="例如：重载 Nginx 配置 / 查看指定容器日志"
          />
        </div>

        <div class="snip-form-field">
          <label class="snip-form-label">所属分类（可直接输入新分类回车）</label>
          <n-select
            v-model:value="snippetForm.category"
            size="small"
            filterable
            tag
            :options="categorySelectOptions"
            placeholder="选择或输入自定义分类"
          />
        </div>

        <div class="snip-form-field">
          <label class="snip-form-label">Shell 命令 *</label>
          <n-input
            v-model:value="snippetForm.command"
            type="textarea"
            :rows="4"
            class="zp-mono"
            style="font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12.5px"
            placeholder="输入单行或多行命令，如：nginx -t && systemctl reload nginx"
          />
        </div>

        <div class="snip-form-field">
          <label class="snip-form-label">备注说明（选填）</label>
          <n-input
            v-model:value="snippetForm.description"
            size="small"
            maxlength="200"
            placeholder="简短说明用途或参数提示"
          />
        </div>

        <label class="snip-switch-row">
          <n-switch v-model:value="snippetForm.auto_enter" size="small" />
          <div class="snip-switch-text">
            <strong>点击卡片时立即回车执行</strong>
            <span>关闭后点击卡片仅将命令填入终端光标处（适合需要手动补充文件名、IP 或服务名的命令）</span>
          </div>
        </label>

        <div style="display: flex; justify-content: flex-end; gap: 8px; margin-top: 4px">
          <n-button size="small" @click="showSnippetModal = false">取消</n-button>
          <n-button size="small" type="primary" :loading="savingSnippets" @click="saveSnippetModal">
            保存片段
          </n-button>
        </div>
      </n-space>
    </n-modal>
  </div>
</template>

<style scoped>
.term-workspace {
  display: flex;
  align-items: stretch;
  gap: 12px;
}

.term-window {
  flex: 1;
  min-width: 0;
  border-radius: 11px;
  overflow: hidden;
  border: 1px solid rgba(148, 163, 184, 0.16);
  background: #0b0f19;
  display: flex;
  flex-direction: column;
}

.term-chrome {
  height: 34px;
  padding: 0 14px;
  background: #111827;
  border-bottom: 1px solid rgba(148, 163, 184, 0.12);
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-shrink: 0;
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
  min-height: 430px;
  padding: 8px 10px;
  box-sizing: border-box;
  background: #0b0f19;
  overflow: hidden;
}

/* Right Command Snippets Sidebar */
.snippets-sidebar {
  width: 334px;
  flex-shrink: 0;
  height: calc(100vh - 246px);
  min-height: 464px;
  border-radius: 11px;
  border: 1px solid var(--zp-border-strong);
  background: var(--zp-bg-elevated);
  display: flex;
  flex-direction: column;
  overflow: hidden;
}

@media (max-width: 960px) {
  .term-workspace {
    flex-direction: column;
  }
  .snippets-sidebar {
    width: 100%;
    height: auto;
    max-height: 420px;
    min-height: 260px;
  }
}

.snippets-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 10px 12px;
  border-bottom: 1px solid var(--zp-border);
  background: var(--zp-bg-surface);
  flex-shrink: 0;
}

.snippets-head-title {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 13px;
  font-weight: 700;
  color: var(--zp-text-primary);
}

.snippets-filters {
  padding: 9px 10px 8px;
  border-bottom: 1px solid var(--zp-border);
  display: flex;
  flex-direction: column;
  gap: 7px;
  flex-shrink: 0;
}

.snippets-cat-strip {
  display: flex;
  align-items: center;
  gap: 5px;
  overflow-x: auto;
  padding-bottom: 2px;
  scrollbar-width: thin;
  scrollbar-color: var(--zp-text-muted) transparent;
}

.snippets-cat-strip::-webkit-scrollbar {
  height: 4px;
  background: transparent;
}

.snippets-cat-strip::-webkit-scrollbar-thumb {
  background: var(--zp-text-muted);
  border-radius: 999px;
}

.snippets-cat-strip::-webkit-scrollbar-button {
  display: none;
}

.snip-cat-pill {
  border: 1px solid var(--zp-border-strong);
  background: var(--zp-bg-surface);
  color: var(--zp-text-secondary);
  font-size: 11.5px;
  padding: 2px 8px;
  border-radius: 999px;
  white-space: nowrap;
  cursor: pointer;
  transition: all 0.14s ease;
}

.snip-cat-pill:hover {
  border-color: var(--zp-accent);
  color: var(--zp-text-primary);
}

.snip-cat-pill.is-active {
  background: var(--zp-accent);
  border-color: var(--zp-accent);
  color: #ffffff;
  font-weight: 600;
}

.snippets-list {
  flex: 1;
  overflow-y: auto;
  padding: 8px 10px 10px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.snippets-empty {
  padding: 28px 12px;
  text-align: center;
  font-size: 12.5px;
  color: var(--zp-text-muted);
}

.snippet-card {
  padding: 9px 10px;
  border-radius: 9px;
  border: 1px solid var(--zp-border);
  background: var(--zp-bg-surface);
  cursor: pointer;
  display: flex;
  flex-direction: column;
  gap: 6px;
  transition: border-color 0.15s ease, box-shadow 0.15s ease, transform 0.12s ease;
}

.snippet-card:hover {
  border-color: var(--zp-accent);
  box-shadow: var(--zp-shadow-sm);
}

.snippet-card.is-disabled {
  cursor: default;
}

.snippet-card-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
}

.snippet-title-wrap {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
}

.snippet-title {
  font-size: 12.5px;
  font-weight: 600;
  color: var(--zp-text-primary);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.snippet-mode-tag {
  font-size: 10.5px;
  padding: 0 5px;
  border-radius: 4px;
  background: var(--zp-amber-soft);
  color: var(--zp-amber);
  font-weight: 600;
  flex-shrink: 0;
}

.snippet-cat-badge {
  font-size: 10.5px;
  padding: 1px 6px;
  border-radius: 999px;
  background: var(--zp-bg-elevated);
  border: 1px solid var(--zp-border);
  color: var(--zp-text-muted);
  white-space: nowrap;
  flex-shrink: 0;
}

.snippet-cmd-preview {
  display: block;
  padding: 5px 7px;
  border-radius: 6px;
  background: var(--zp-code-bg);
  color: var(--zp-code-fg);
  font-size: 11.5px;
  line-height: 1.4;
  white-space: pre-wrap;
  word-break: break-all;
  display: -webkit-box;
  -webkit-line-clamp: 2;
  -webkit-box-orient: vertical;
  overflow: hidden;
}

.snippet-desc {
  font-size: 11px;
  color: var(--zp-text-muted);
  line-height: 1.35;
}

.snippet-actions {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
  padding-top: 2px;
}

.snippet-run-btns,
.snippet-manage-btns {
  display: inline-flex;
  align-items: center;
  gap: 5px;
}

.snip-act-btn {
  border: 1px solid var(--zp-border-strong);
  background: var(--zp-bg-elevated);
  color: var(--zp-text-primary);
  font-size: 11px;
  font-weight: 600;
  padding: 2px 8px;
  border-radius: 5px;
  cursor: pointer;
  transition: all 0.14s ease;
}

.snip-act-btn:hover:not(:disabled) {
  border-color: var(--zp-accent);
  color: var(--zp-accent);
}

.snip-act-btn.is-run {
  background: var(--zp-accent-soft);
  border-color: transparent;
  color: var(--zp-accent);
}

.snip-act-btn.is-run:hover:not(:disabled) {
  background: var(--zp-accent);
  color: #ffffff;
}

.snip-act-btn:disabled {
  opacity: 0.45;
  cursor: not-allowed;
}

.snip-icon-btn {
  border: none;
  background: transparent;
  color: var(--zp-text-muted);
  font-size: 11px;
  padding: 2px 4px;
  border-radius: 4px;
  cursor: pointer;
  transition: color 0.14s ease, background 0.14s ease;
}

.snip-icon-btn:hover {
  color: var(--zp-text-primary);
  background: var(--zp-bg-elevated);
}

.snip-icon-btn.is-danger:hover {
  color: var(--zp-rose);
  background: var(--zp-rose-soft);
}

/* Modal Form */
.snip-form-field {
  display: flex;
  flex-direction: column;
  gap: 5px;
}

.snip-form-label {
  font-size: 12px;
  font-weight: 600;
  color: var(--zp-text-secondary);
}

.snip-switch-row {
  display: flex;
  align-items: flex-start;
  gap: 10px;
  padding: 9px 11px;
  border-radius: 8px;
  background: var(--zp-bg-elevated);
  border: 1px solid var(--zp-border);
  cursor: pointer;
}

.snip-switch-text {
  display: flex;
  flex-direction: column;
  gap: 2px;
  font-size: 12px;
}

.snip-switch-text span {
  font-size: 11.5px;
  color: var(--zp-text-muted);
  line-height: 1.4;
}
</style>
