<script setup lang="ts">
import { ref, computed, watch, nextTick, onMounted, h } from 'vue'
import {
  NCard,
  NSpace,
  NButton,
  NInput,
  NDataTable,
  NPagination,
  NModal,
  NForm,
  NFormItem,
  NSwitch,
  NSelect,
  NTag,
  NProgress,
  useMessage,
  type DataTableColumns,
  type DataTableRowKey
} from 'naive-ui'
import {
  apiRequest,
  buildDownloadURL,
  uploadFileChunk,
  type FileEntry
} from '../api'
import PageHeader from '../components/PageHeader.vue'
import ZpIcon from '../components/ZpIcon.vue'

import { useConfirm } from '../confirm'

const message = useMessage()
const confirmDialog = useConfirm()
const currentPath = ref('/')
const pathInput = ref('/')
const searchQuery = ref('')
const items = ref<FileEntry[]>([])
const total = ref(0)
const page = ref(1)
const pageSize = ref(100)
const loading = ref(false)
const checkedKeys = ref<DataTableRowKey[]>([])

// File upload state
const fileInputRef = ref<HTMLInputElement | null>(null)
const uploading = ref(false)
const uploadPercent = ref(0)

// Modals
const showCreateModal = ref(false)
const createKind = ref<'dir' | 'file'>('dir')
const createName = ref('')

const showRenameModal = ref(false)
const renameSrc = ref('')
const renameNewName = ref('')

const showEditorModal = ref(false)
const editorPath = ref('')
const editorContent = ref('')
const editorOriginalContent = ref('')
const savingEditor = ref(false)

// Editor Find & Replace state
interface EditorMatch {
  start: number
  end: number
}

const MAX_SEARCH_MATCHES = 20000
const MAX_HIGHLIGHT_CHARS = 200000
const MAX_HIGHLIGHT_MATCHES = 1500

const editorTextareaRef = ref<HTMLTextAreaElement | null>(null)
const editorBackdropRef = ref<HTMLPreElement | null>(null)
const findInputRef = ref<{ focus: () => void; select?: () => void } | null>(null)
const replaceInputRef = ref<{ focus: () => void; select?: () => void } | null>(null)
const showFindBar = ref(false)
const showReplaceRow = ref(false)
const findQuery = ref('')
const replaceQuery = ref('')
const findMatchCase = ref(false)
const findWholeWord = ref(false)
const findUseRegex = ref(false)
const activeMatchIdx = ref(-1)
const replaceUndoStack = ref<string[]>([])

type EditorIndentMode = '2' | '4' | 'tab'
const editorIndentMode = ref<EditorIndentMode>('2')

const editorIndentUnit = computed(() => {
  if (editorIndentMode.value === 'tab') return '\t'
  if (editorIndentMode.value === '4') return '    '
  return '  '
})

const editorIndentLabel = computed(() => {
  if (editorIndentMode.value === 'tab') return 'Tab (\\t)'
  if (editorIndentMode.value === '4') return '4 空格'
  return '2 空格'
})

const editorTabSize = computed(() => (editorIndentMode.value === '2' ? 2 : 4))

function detectIndentMode(filePath: string, content: string): EditorIndentMode {
  const base = (filePath.split('/').pop() || '').toLowerCase()
  if (base === 'makefile' || base.endsWith('.mk') || base.endsWith('.go')) {
    return 'tab'
  }
  if (base.endsWith('.yml') || base.endsWith('.yaml') || base.endsWith('.json')) {
    return '2'
  }
  if (base.endsWith('.py')) {
    return '4'
  }
  if (/^\t/m.test(content)) {
    return 'tab'
  }
  if (/^    \S/m.test(content) && !/^  \S/m.test(content)) {
    return '4'
  }
  return '2'
}

function cycleIndentMode() {
  const order: EditorIndentMode[] = ['2', '4', 'tab']
  const idx = order.indexOf(editorIndentMode.value)
  editorIndentMode.value = order[(idx + 1) % order.length]
}

const editorDirty = computed(() => editorContent.value !== editorOriginalContent.value)
const editorLineCount = computed(() => (editorContent.value ? editorContent.value.split('\n').length : 1))

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}

function escapeHtml(s: string): string {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
}

function buildSearchRegex(
  query: string,
  matchCase: boolean,
  useRegex: boolean,
  wholeWord: boolean
): { regex: RegExp | null; error: string } {
  if (!query) return { regex: null, error: '' }
  let source = useRegex ? query : escapeRegExp(query)
  if (wholeWord) {
    source = `\\b(?:${source})\\b`
  }
  const flags = matchCase ? 'g' : 'gi'
  try {
    return { regex: new RegExp(source, flags), error: '' }
  } catch (err: any) {
    return { regex: null, error: err?.message || '正则表达式语法错误' }
  }
}

const editorSearchResult = computed<{ matches: EditorMatch[]; error: string; truncated: boolean }>(() => {
  const q = findQuery.value
  if (!showFindBar.value || !q) {
    return { matches: [], error: '', truncated: false }
  }
  const { regex, error } = buildSearchRegex(q, findMatchCase.value, findUseRegex.value, findWholeWord.value)
  if (error || !regex) {
    return { matches: [], error, truncated: false }
  }
  const text = editorContent.value
  const matches: EditorMatch[] = []
  let truncated = false
  let m: RegExpExecArray | null
  while ((m = regex.exec(text)) !== null) {
    if (m[0].length === 0) {
      if (regex.lastIndex >= text.length) break
      regex.lastIndex++
      continue
    }
    matches.push({ start: m.index, end: m.index + m[0].length })
    if (matches.length >= MAX_SEARCH_MATCHES) {
      truncated = true
      break
    }
  }
  return { matches, error: '', truncated }
})

const showBackdropHighlights = computed(() => {
  return (
    showFindBar.value &&
    findQuery.value.length > 0 &&
    !editorSearchResult.value.error &&
    editorSearchResult.value.matches.length > 0 &&
    editorContent.value.length <= MAX_HIGHLIGHT_CHARS &&
    editorSearchResult.value.matches.length <= MAX_HIGHLIGHT_MATCHES
  )
})

const editorHighlightHtml = computed(() => {
  if (!showBackdropHighlights.value) return ''
  const text = editorContent.value
  const matches = editorSearchResult.value.matches
  const curIdx = activeMatchIdx.value
  let out = ''
  let last = 0
  for (let i = 0; i < matches.length; i++) {
    const m = matches[i]
    if (m.start > last) {
      out += escapeHtml(text.slice(last, m.start))
    }
    const cls = i === curIdx ? 'zp-hl zp-hl-active' : 'zp-hl'
    out += `<mark class="${cls}">${escapeHtml(text.slice(m.start, m.end))}</mark>`
    last = m.end
  }
  if (last < text.length) {
    out += escapeHtml(text.slice(last))
  }
  if (text.endsWith('\n')) {
    out += '\n'
  }
  return out
})

const matchCountLabel = computed(() => {
  if (!findQuery.value) return ''
  if (editorSearchResult.value.error) return '正则错误'
  const totalMatches = editorSearchResult.value.matches.length
  if (totalMatches === 0) return '无匹配'
  const cur = activeMatchIdx.value >= 0 && activeMatchIdx.value < totalMatches ? activeMatchIdx.value + 1 : 0
  return `${cur} / ${totalMatches}${editorSearchResult.value.truncated ? '+' : ''}`
})

function syncEditorScroll() {
  const ta = editorTextareaRef.value
  const bd = editorBackdropRef.value
  if (ta && bd) {
    bd.scrollTop = ta.scrollTop
    bd.scrollLeft = ta.scrollLeft
  }
}

function scrollToMatch(match: EditorMatch, focusTextarea = false) {
  const ta = editorTextareaRef.value
  if (!ta) return
  nextTick(() => {
    const bd = editorBackdropRef.value
    const activeMark = bd?.querySelector('mark.zp-hl-active') as HTMLElement | null
    if (activeMark) {
      ta.scrollTop = Math.max(0, activeMark.offsetTop - ta.clientHeight / 3)
    } else {
      const lineIdx = editorContent.value.slice(0, match.start).split('\n').length - 1
      const lineHeight = parseFloat(window.getComputedStyle(ta).lineHeight) || 20.8
      ta.scrollTop = Math.max(0, lineIdx * lineHeight - ta.clientHeight / 3)
    }
    syncEditorScroll()
    if (focusTextarea) {
      ta.focus()
      ta.setSelectionRange(match.start, match.end)
    }
  })
}

function openFindBar(withReplace: boolean) {
  const ta = editorTextareaRef.value
  if (ta && ta.selectionEnd > ta.selectionStart) {
    const selected = editorContent.value.slice(ta.selectionStart, ta.selectionEnd)
    if (selected && !selected.includes('\n') && selected.length <= 120) {
      findQuery.value = selected
    }
  }
  showFindBar.value = true
  if (withReplace) {
    showReplaceRow.value = true
  }
  nextTick(() => {
    if (withReplace && findQuery.value) {
      replaceInputRef.value?.focus()
      replaceInputRef.value?.select?.()
    } else {
      findInputRef.value?.focus()
      findInputRef.value?.select?.()
    }
  })
}

function closeFindBar() {
  showFindBar.value = false
  nextTick(() => {
    editorTextareaRef.value?.focus()
  })
}

function findNext(focusTextarea = false) {
  const matches = editorSearchResult.value.matches
  if (!matches.length) return
  activeMatchIdx.value = activeMatchIdx.value < 0 ? 0 : (activeMatchIdx.value + 1) % matches.length
  scrollToMatch(matches[activeMatchIdx.value], focusTextarea)
}

function findPrev(focusTextarea = false) {
  const matches = editorSearchResult.value.matches
  if (!matches.length) return
  activeMatchIdx.value = activeMatchIdx.value <= 0 ? matches.length - 1 : activeMatchIdx.value - 1
  scrollToMatch(matches[activeMatchIdx.value], focusTextarea)
}

function expandRegexReplacement(template: string, match: RegExpExecArray, fullText: string): string {
  return template.replace(/\$(?:\$|&|`|'|(\d\d?)|<([^>]+)>)/g, (token, num, groupName) => {
    if (token === '$$') return '$'
    if (token === '$&') return match[0]
    if (token === '$`') return fullText.slice(0, match.index)
    if (token === "$'") return fullText.slice(match.index + match[0].length)
    if (groupName !== undefined) {
      return match.groups && groupName in match.groups ? (match.groups[groupName] ?? '') : ''
    }
    if (num !== undefined) {
      const n = Number(num)
      if (n >= 1 && n < match.length) return match[n] ?? ''
      if (num.length === 2) {
        const first = Number(num[0])
        if (first >= 1 && first < match.length) return (match[first] ?? '') + num[1]
      }
    }
    return token
  })
}

function computeReplacementAt(text: string, match: EditorMatch, compiledRegex?: RegExp | null): string {
  if (!findUseRegex.value) {
    // Literal replacement preserves $host / $1 / $$ in nginx, shell, and config files
    return replaceQuery.value
  }
  const regex =
    compiledRegex !== undefined
      ? compiledRegex
      : buildSearchRegex(findQuery.value, findMatchCase.value, true, findWholeWord.value).regex
  if (!regex) return replaceQuery.value
  regex.lastIndex = match.start
  const exec = regex.exec(text)
  if (exec && exec.index === match.start && exec[0].length === match.end - match.start) {
    return expandRegexReplacement(replaceQuery.value, exec, text)
  }
  return replaceQuery.value
}

function pushReplaceUndoSnapshot() {
  replaceUndoStack.value.push(editorContent.value)
  if (replaceUndoStack.value.length > 30) {
    replaceUndoStack.value.shift()
  }
}

function replaceCurrent() {
  const matches = editorSearchResult.value.matches
  if (!matches.length) return
  let idx = activeMatchIdx.value
  if (idx < 0 || idx >= matches.length) {
    idx = 0
  }
  const m = matches[idx]
  const text = editorContent.value
  const replacement = computeReplacementAt(text, m)
  pushReplaceUndoSnapshot()
  editorContent.value = text.slice(0, m.start) + replacement + text.slice(m.end)

  const afterPos = m.start + replacement.length
  nextTick(() => {
    const nextMatches = editorSearchResult.value.matches
    if (!nextMatches.length) {
      activeMatchIdx.value = -1
      return
    }
    const nextIdx = nextMatches.findIndex((item) => item.start >= afterPos)
    activeMatchIdx.value = nextIdx >= 0 ? nextIdx : 0
    scrollToMatch(nextMatches[activeMatchIdx.value], false)
  })
}

function replaceAll() {
  const matches = editorSearchResult.value.matches
  if (!matches.length) return
  const count = matches.length
  const text = editorContent.value
  pushReplaceUndoSnapshot()

  const compiledRegex = findUseRegex.value
    ? buildSearchRegex(findQuery.value, findMatchCase.value, true, findWholeWord.value).regex
    : null

  let out = ''
  let last = 0
  for (const m of matches) {
    out += text.slice(last, m.start)
    out += computeReplacementAt(text, m, compiledRegex)
    last = m.end
  }
  out += text.slice(last)
  editorContent.value = out
  activeMatchIdx.value = -1
  message.success(`已替换 ${count} 处匹配`)
}

function undoReplace() {
  const prev = replaceUndoStack.value.pop()
  if (prev === undefined) return
  editorContent.value = prev
  message.info('已撤销上一次替换')
}

function applyTextareaEdit(
  ta: HTMLTextAreaElement,
  replaceStart: number,
  replaceEnd: number,
  insertedText: string,
  nextSelStart: number,
  nextSelEnd: number
) {
  const prevScrollTop = ta.scrollTop
  const prevScrollLeft = ta.scrollLeft
  ta.focus()
  ta.setSelectionRange(replaceStart, replaceEnd)

  let applied = false
  try {
    if (typeof document.execCommand === 'function') {
      applied = document.execCommand('insertText', false, insertedText)
    }
  } catch {
    applied = false
  }

  if (applied) {
    editorContent.value = ta.value
  } else {
    const val = editorContent.value
    editorContent.value = val.slice(0, replaceStart) + insertedText + val.slice(replaceEnd)
  }

  nextTick(() => {
    ta.setSelectionRange(nextSelStart, nextSelEnd)
    ta.scrollTop = prevScrollTop
    ta.scrollLeft = prevScrollLeft
    syncEditorScroll()
  })
}

function handleTextareaTab(ev: KeyboardEvent) {
  if (ev.isComposing || ev.ctrlKey || ev.metaKey || ev.altKey) return
  ev.preventDefault()
  const ta = editorTextareaRef.value
  if (!ta) return

  const text = editorContent.value
  const start = ta.selectionStart
  const end = ta.selectionEnd
  const unit = editorIndentUnit.value
  const maxSpaces = editorIndentMode.value === '4' ? 4 : 2

  // Plain Tab on single cursor or single-line selection: insert indent unit
  if (!ev.shiftKey && (start === end || !text.slice(start, end).includes('\n'))) {
    const nextPos = start + unit.length
    applyTextareaEdit(ta, start, end, unit, nextPos, nextPos)
    return
  }

  // Multi-line Tab indent, or Shift+Tab outdent (single-line or multi-line)
  const blockStart = start === 0 ? 0 : text.lastIndexOf('\n', start - 1) + 1
  const effectiveEnd = end > start && text[end - 1] === '\n' ? end - 1 : end
  const nextNewline = text.indexOf('\n', effectiveEnd)
  const blockEnd = nextNewline === -1 ? text.length : nextNewline
  const block = text.slice(blockStart, blockEnd)
  const lines = block.split('\n')

  if (!ev.shiftKey) {
    const newBlock = lines.map((line) => unit + line).join('\n')
    const newStart = start + unit.length
    const newEnd = end + unit.length * lines.length
    applyTextareaEdit(ta, blockStart, blockEnd, newBlock, newStart, newEnd)
    return
  }

  let removedFirst = 0
  let removedTotal = 0
  const newLines = lines.map((line, i) => {
    let removed = 0
    if (line.startsWith('\t')) {
      removed = 1
    } else {
      let sp = 0
      while (sp < maxSpaces && line[sp] === ' ') sp++
      removed = sp
    }
    if (i === 0) removedFirst = removed
    removedTotal += removed
    return line.slice(removed)
  })

  if (removedTotal === 0) return

  const newBlock = newLines.join('\n')
  const newStart = Math.max(blockStart, start - removedFirst)
  const newEnd = Math.max(newStart, end - removedTotal)
  applyTextareaEdit(ta, blockStart, blockEnd, newBlock, newStart, newEnd)
}

function handleEditorKeydown(ev: KeyboardEvent) {
  const mod = ev.ctrlKey || ev.metaKey
  const key = ev.key.toLowerCase()
  if (mod && key === 's') {
    ev.preventDefault()
    saveEditor()
    return
  }
  if (mod && key === 'f') {
    ev.preventDefault()
    openFindBar(false)
    return
  }
  if (mod && key === 'h') {
    ev.preventDefault()
    openFindBar(true)
    return
  }
  if ((ev.key === 'F3' || (mod && key === 'g')) && showFindBar.value && findQuery.value) {
    ev.preventDefault()
    if (ev.shiftKey) {
      findPrev(false)
    } else {
      findNext(false)
    }
    return
  }
  if (ev.key === 'Escape' && showFindBar.value) {
    ev.preventDefault()
    ev.stopPropagation()
    closeFindBar()
  }
}

watch([findQuery, findMatchCase, findWholeWord, findUseRegex, showFindBar], () => {
  const matches = editorSearchResult.value.matches
  if (!showFindBar.value || !matches.length) {
    activeMatchIdx.value = -1
    return
  }
  const cursor = editorTextareaRef.value?.selectionStart ?? 0
  const nearest = matches.findIndex((m) => m.start >= cursor)
  activeMatchIdx.value = nearest >= 0 ? nearest : 0
  scrollToMatch(matches[activeMatchIdx.value], false)
})

watch(editorContent, () => {
  const matches = editorSearchResult.value.matches
  if (!matches.length) {
    activeMatchIdx.value = -1
  } else if (activeMatchIdx.value >= matches.length) {
    activeMatchIdx.value = 0
  }
})

watch(showBackdropHighlights, (visible) => {
  if (visible) {
    nextTick(syncEditorScroll)
  }
})

watch(showEditorModal, (open) => {
  if (!open) {
    showFindBar.value = false
    showReplaceRow.value = false
    activeMatchIdx.value = -1
    replaceUndoStack.value = []
  }
})

const showPermModal = ref(false)
const permTarget = ref('')
const permMode = ref('0644')
const permOwner = ref('')
const permGroup = ref('')
const permRecursive = ref(false)

const showCompressModal = ref(false)
const compressFormat = ref<'tar.gz' | 'zip'>('tar.gz')
const compressName = ref('archive.tar.gz')

const breadcrumbs = computed(() => {
  const clean = currentPath.value || '/'
  if (clean === '/') return [{ name: '/', path: '/' }]
  const parts = clean.split('/').filter(Boolean)
  const list = [{ name: '/', path: '/' }]
  let acc = ''
  for (const seg of parts) {
    acc += '/' + seg
    list.push({ name: seg, path: acc })
  }
  return list
})

function isArchiveName(name: string): boolean {
  const lower = name.toLowerCase()
  return lower.endsWith('.zip') || lower.endsWith('.tar.gz') || lower.endsWith('.tgz') || lower.endsWith('.tar')
}

function formatSize(size: number, isDir: boolean): string {
  if (isDir) return '-'
  if (size <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let i = 0
  let v = size
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024
    i++
  }
  return `${v.toFixed(v >= 10 || i === 0 ? 0 : 1)} ${units[i]}`
}

const columns: DataTableColumns<FileEntry> = [
  { type: 'selection' },
  {
    title: '名称',
    key: 'name',
    render: (row) =>
      h(
        NSpace,
        { align: 'center', size: 8 },
        {
          default: () => [
            h(ZpIcon, {
              name: row.is_dir ? 'folder' : isArchiveName(row.name) ? 'archive' : 'file',
              size: 16,
              style: row.is_dir
                ? 'color: var(--zp-accent)'
                : isArchiveName(row.name)
                  ? 'color: var(--zp-amber)'
                  : 'color: var(--zp-text-muted)'
            }),
            h(
              'a',
              {
                style: 'cursor: pointer; font-weight: 500; text-decoration: none; color: var(--zp-text-primary);',
                onClick: () => (row.is_dir ? navigateTo(row.path) : openEditor(row.path))
              },
              row.name
            ),
            row.is_symlink ? h(NTag, { size: 'tiny', type: 'warning', bordered: false }, { default: () => '软链' }) : null
          ]
        }
      )
  },
  {
    title: '大小',
    key: 'size',
    width: 100,
    render: (row) => formatSize(row.size, row.is_dir)
  },
  {
    title: '权限',
    key: 'mode_octal',
    width: 155,
    render: (row) => `${row.mode_octal} (${row.mode_str})`
  },
  {
    title: '属主:属组',
    key: 'owner',
    width: 130,
    render: (row) => `${row.owner}:${row.group}`
  },
  {
    title: '修改时间',
    key: 'mod_time',
    width: 175,
    render: (row) => new Date(row.mod_time).toLocaleString()
  },
  {
    title: '操作',
    key: 'actions',
    width: 280,
    render: (row) =>
      h(
        NSpace,
        { size: 4 },
        {
          default: () => [
            !row.is_dir
              ? h(NButton, { size: 'tiny', secondary: true, onClick: () => openEditor(row.path) }, { default: () => '编辑' })
              : null,
            !row.is_dir
              ? h(
                  NButton,
                  {
                    size: 'tiny',
                    quaternary: true,
                    tag: 'a',
                    href: buildDownloadURL('local', row.path),
                    target: '_blank'
                  } as any,
                  { default: () => '下载' }
                )
              : null,
            !row.is_dir && isArchiveName(row.name)
              ? h(NButton, { size: 'tiny', type: 'info', secondary: true, onClick: () => extractArchive(row.path) }, { default: () => '解压' })
              : null,
            h(
              NButton,
              {
                size: 'tiny',
                quaternary: true,
                onClick: () => {
                  renameSrc.value = row.path
                  renameNewName.value = row.name
                  showRenameModal.value = true
                }
              },
              { default: () => '重命名' }
            ),
            h(
              NButton,
              {
                size: 'tiny',
                quaternary: true,
                onClick: () => {
                  permTarget.value = row.path
                  permMode.value = row.mode_octal
                  permOwner.value = row.owner
                  permGroup.value = row.group
                  permRecursive.value = false
                  showPermModal.value = true
                }
              },
              { default: () => '权限' }
            ),
            h(
              NButton,
              {
                size: 'tiny',
                type: 'error',
                quaternary: true,
                onClick: () => deletePaths([row.path])
              },
              { default: () => '删除' }
            )
          ]
        }
      )
  }
]

async function fetchList() {
  loading.value = true
  try {
    const q = new URLSearchParams({
      path: currentPath.value,
      page: String(page.value),
      size: String(pageSize.value)
    })
    if (searchQuery.value.trim()) {
      q.set('search', searchQuery.value.trim())
    }
    const res = await apiRequest<{
      path: string
      items: FileEntry[]
      total: number
    }>(`/nodes/local/files/list?${q.toString()}`)
    currentPath.value = res.path
    pathInput.value = res.path
    items.value = res.items || []
    total.value = res.total || 0
    checkedKeys.value = []
  } catch (err: any) {
    message.error(err?.message || '读取目录失败')
  } finally {
    loading.value = false
  }
}

function navigateTo(target: string) {
  currentPath.value = target || '/'
  page.value = 1
  fetchList()
}

function goUp() {
  if (currentPath.value === '/' || !currentPath.value) return
  const idx = currentPath.value.lastIndexOf('/')
  navigateTo(idx <= 0 ? '/' : currentPath.value.slice(0, idx))
}

function joinPath(dir: string, name: string): string {
  return dir === '/' ? `/${name}` : `${dir}/${name}`
}

async function submitCreate() {
  const name = createName.value.trim()
  if (!name || name.includes('/')) {
    message.warning('请输入合法的名称（不含斜杠）')
    return
  }
  const target = joinPath(currentPath.value, name)
  try {
    const endpoint = createKind.value === 'dir' ? '/nodes/local/files/mkdir' : '/nodes/local/files/touch'
    await apiRequest(endpoint, {
      method: 'POST',
      body: JSON.stringify({ path: target })
    })
    showCreateModal.value = false
    createName.value = ''
    message.success('创建成功')
    fetchList()
  } catch (err: any) {
    message.error(err?.message || '创建失败')
  }
}

async function submitRename() {
  const name = renameNewName.value.trim()
  if (!name || name.includes('/')) {
    message.warning('请输入合法的新名称')
    return
  }
  const parent = renameSrc.value.slice(0, renameSrc.value.lastIndexOf('/')) || '/'
  const dst = joinPath(parent, name)
  try {
    await apiRequest('/nodes/local/files/rename', {
      method: 'POST',
      body: JSON.stringify({ src: renameSrc.value, dst })
    })
    showRenameModal.value = false
    message.success('重命名成功')
    fetchList()
  } catch (err: any) {
    message.error(err?.message || '重命名失败')
  }
}

async function openEditor(filePath: string) {
  try {
    const res = await apiRequest<{ path: string; content: string }>(
      `/nodes/local/files/content?path=${encodeURIComponent(filePath)}`
    )
    editorPath.value = res.path
    editorContent.value = res.content
    editorOriginalContent.value = res.content
    editorIndentMode.value = detectIndentMode(res.path, res.content)
    showFindBar.value = false
    showReplaceRow.value = false
    findQuery.value = ''
    replaceQuery.value = ''
    activeMatchIdx.value = -1
    replaceUndoStack.value = []
    showEditorModal.value = true
  } catch (err: any) {
    message.error(err?.message || '无法打开文件')
  }
}

async function saveEditor() {
  savingEditor.value = true
  try {
    await apiRequest('/nodes/local/files/content', {
      method: 'PUT',
      body: JSON.stringify({
        path: editorPath.value,
        content: editorContent.value
      })
    })
    editorOriginalContent.value = editorContent.value
    message.success('文件已保存')
    showEditorModal.value = false
    fetchList()
  } catch (err: any) {
    message.error(err?.message || '保存失败')
  } finally {
    savingEditor.value = false
  }
}

async function submitPermissions() {
  try {
    await apiRequest('/nodes/local/files/chmod', {
      method: 'POST',
      body: JSON.stringify({
        path: permTarget.value,
        mode: permMode.value.trim(),
        recursive: permRecursive.value
      })
    })
    if (permOwner.value.trim() || permGroup.value.trim()) {
      await apiRequest('/nodes/local/files/chown', {
        method: 'POST',
        body: JSON.stringify({
          path: permTarget.value,
          owner: permOwner.value.trim(),
          group: permGroup.value.trim(),
          recursive: permRecursive.value
        })
      }).catch(() => {
        // Non-root dev environment may not permit chown; chmod already succeeded
      })
    }
    showPermModal.value = false
    message.success('权限已更新')
    fetchList()
  } catch (err: any) {
    message.error(err?.message || '修改权限失败')
  }
}

async function deletePaths(paths: string[]) {
  if (!paths.length) return
  const ok = await confirmDialog({
    title: '永久删除文件',
    content: `确认永久删除选中的 ${paths.length} 项文件/目录吗？此操作不可恢复。`,
    positiveText: '永久删除',
    type: 'error'
  })
  if (!ok) return
  try {
    await apiRequest('/nodes/local/files/delete', {
      method: 'POST',
      body: JSON.stringify({ paths })
    })
    message.success('已删除')
    fetchList()
  } catch (err: any) {
    message.error(err?.message || '删除失败')
  }
}

async function handleFileSelected(ev: Event) {
  const input = ev.target as HTMLInputElement
  const file = input.files?.[0]
  if (!file) return

  const chunkSize = 4 * 1024 * 1024 // 4 MiB chunks
  const totalChunks = Math.max(1, Math.ceil(file.size / chunkSize))
  const uploadId = `${Date.now()}-${Math.random().toString(36).slice(2, 10)}`

  uploading.value = true
  uploadPercent.value = 0
  try {
    for (let i = 0; i < totalChunks; i++) {
      const start = i * chunkSize
      const end = Math.min(file.size, start + chunkSize)
      const blob = file.slice(start, end)
      await uploadFileChunk('local', currentPath.value, file.name, uploadId, i, totalChunks, blob)
      uploadPercent.value = Math.round(((i + 1) / totalChunks) * 100)
    }
    message.success(`上传完成: ${file.name}`)
    fetchList()
  } catch (err: any) {
    message.error(err?.message || '上传失败')
  } finally {
    uploading.value = false
    input.value = ''
  }
}

function openCompressDialog() {
  if (!checkedKeys.value.length) {
    message.warning('请先勾选要压缩的文件或目录')
    return
  }
  compressFormat.value = 'tar.gz'
  compressName.value = `archive-${Date.now()}.tar.gz`
  showCompressModal.value = true
}

async function submitCompress() {
  const outPath = joinPath(currentPath.value, compressName.value.trim())
  try {
    await apiRequest('/nodes/local/files/compress', {
      method: 'POST',
      body: JSON.stringify({
        paths: checkedKeys.value.map(String),
        output: outPath,
        format: compressFormat.value
      })
    })
    showCompressModal.value = false
    message.success('压缩完成')
    fetchList()
  } catch (err: any) {
    message.error(err?.message || '压缩失败')
  }
}

async function extractArchive(arcPath: string) {
  try {
    await apiRequest('/nodes/local/files/extract', {
      method: 'POST',
      body: JSON.stringify({
        archive: arcPath,
        dest_dir: currentPath.value
      })
    })
    message.success('解压完成')
    fetchList()
  } catch (err: any) {
    message.error(err?.message || '解压失败')
  }
}

onMounted(() => {
  fetchList()
})
</script>

<template>
  <div class="zp-page">
    <PageHeader
      icon="folder"
      title="服务器文件管理器"
      subtitle="支持在线文本编辑、4 MiB 流式分片上传、防路径穿越安全解压与细粒度权限控制"
    />

    <n-card size="small">
      <n-space vertical size="medium">
        <div class="zp-toolbar">
          <n-space align="center" size="small" wrap>
            <n-button size="small" secondary @click="goUp" :disabled="currentPath === '/'">上级目录</n-button>
            <n-input
              v-model:value="pathInput"
              size="small"
              style="width: 340px"
              placeholder="输入绝对路径回车跳转"
              @keyup.enter="navigateTo(pathInput)"
            />
            <n-button size="small" @click="navigateTo(pathInput)">跳转</n-button>
          </n-space>

          <n-space size="small">
            <n-input
              v-model:value="searchQuery"
              size="small"
              placeholder="过滤当前目录文件名"
              style="width: 190px"
              clearable
              @keyup.enter="page = 1; fetchList()"
            />
            <n-button size="small" @click="fetchList" :loading="loading">刷新</n-button>
          </n-space>
        </div>

        <div style="display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 10px">
          <div class="bc-bar">
            <template v-for="(bc, idx) in breadcrumbs" :key="bc.path">
              <span class="bc-item" @click="navigateTo(bc.path)">{{ bc.name === '/' ? '根目录' : bc.name }}</span>
              <span v-if="idx < breadcrumbs.length - 1" class="bc-sep">/</span>
            </template>
          </div>

          <n-space align="center" size="small" wrap>
            <n-button size="small" type="primary" @click="createKind = 'dir'; createName = ''; showCreateModal = true">
              + 新建目录
            </n-button>
            <n-button size="small" secondary @click="createKind = 'file'; createName = ''; showCreateModal = true">
              + 新建文件
            </n-button>
            <n-button size="small" type="info" secondary :loading="uploading" @click="fileInputRef?.click()">
              <template #icon><ZpIcon name="upload" :size="14" /></template>
              分片上传
            </n-button>
            <input ref="fileInputRef" type="file" style="display: none" @change="handleFileSelected" />
            <n-button size="small" secondary :disabled="!checkedKeys.length" @click="openCompressDialog">
              压缩 ({{ checkedKeys.length }})
            </n-button>
            <n-button
              size="small"
              type="error"
              secondary
              :disabled="!checkedKeys.length"
              @click="deletePaths(checkedKeys.map(String))"
            >
              批量删除
            </n-button>
          </n-space>
        </div>

        <n-progress v-if="uploading" type="line" :percentage="uploadPercent" processing />

        <n-data-table
          v-model:checked-row-keys="checkedKeys"
          :row-key="(r: FileEntry) => r.path"
          :columns="columns"
          :data="items"
          :loading="loading"
          :bordered="false"
          size="small"
        />

      <div style="display: flex; justify-content: flex-end">
        <n-pagination
          v-model:page="page"
          :item-count="total"
          :page-size="pageSize"
          @update:page="fetchList"
        />
      </div>
    </n-space>

    <!-- Create Modal -->
    <n-modal v-model:show="showCreateModal" preset="card" :title="createKind === 'dir' ? '新建目录' : '新建空白文件'" style="max-width: 400px" :mask-closable="false">
      <n-form @submit.prevent="submitCreate">
        <n-form-item label="名称">
          <n-input v-model:value="createName" placeholder="输入文件或目录名" autofocus />
        </n-form-item>
        <n-space justify="end">
          <n-button @click="showCreateModal = false">取消</n-button>
          <n-button type="primary" attr-type="submit">创建</n-button>
        </n-space>
      </n-form>
    </n-modal>

    <!-- Rename Modal -->
    <n-modal v-model:show="showRenameModal" preset="card" title="重命名" style="max-width: 400px" :mask-closable="false">
      <n-form @submit.prevent="submitRename">
        <n-form-item label="新名称">
          <n-input v-model:value="renameNewName" autofocus />
        </n-form-item>
        <n-space justify="end">
          <n-button @click="showRenameModal = false">取消</n-button>
          <n-button type="primary" attr-type="submit">确认</n-button>
        </n-space>
      </n-form>
    </n-modal>

    <!-- Text Editor Modal -->
    <n-modal
      v-model:show="showEditorModal"
      preset="card"
      :title="`编辑文件: ${editorPath}`"
      :close-on-esc="!showFindBar"
      style="max-width: 920px; width: 94vw"
      :mask-closable="false"
    >
      <div class="zp-editor-shell" @keydown="handleEditorKeydown">
        <!-- Find & Replace Bar -->
        <div v-if="showFindBar" class="zp-findbar">
          <div class="zp-findbar-row">
            <button
              type="button"
              class="zp-find-toggle-replace"
              :title="showReplaceRow ? '收起替换' : '展开替换'"
              @click="showReplaceRow = !showReplaceRow"
            >
              {{ showReplaceRow ? '▾' : '▸' }}
            </button>

            <n-input
              ref="findInputRef"
              v-model:value="findQuery"
              size="small"
              clearable
              placeholder="查找内容（Enter 下一个 / Shift+Enter 上一个）"
              style="flex: 1; min-width: 180px"
              @keydown.enter.exact.prevent="findNext(false)"
              @keydown.shift.enter.prevent="findPrev(false)"
            />

            <div class="zp-find-opts">
              <button
                type="button"
                class="zp-find-opt"
                :class="{ 'is-active': findMatchCase }"
                title="区分大小写"
                @click="findMatchCase = !findMatchCase"
              >
                Aa
              </button>
              <button
                type="button"
                class="zp-find-opt"
                :class="{ 'is-active': findWholeWord }"
                title="全字匹配"
                @click="findWholeWord = !findWholeWord"
              >
                W
              </button>
              <button
                type="button"
                class="zp-find-opt"
                :class="{ 'is-active': findUseRegex }"
                title="正则表达式"
                @click="findUseRegex = !findUseRegex"
              >
                .*
              </button>
            </div>

            <span
              class="zp-find-count zp-tabular"
              :class="{
                'is-error': Boolean(editorSearchResult.error) || (Boolean(findQuery) && editorSearchResult.matches.length === 0)
              }"
              :title="editorSearchResult.error || ''"
            >
              {{ matchCountLabel }}
            </span>

            <n-space :size="4">
              <n-button
                size="tiny"
                secondary
                :disabled="editorSearchResult.matches.length === 0"
                title="上一个 (Shift+Enter / Shift+F3)"
                @click="findPrev(true)"
              >
                上一个
              </n-button>
              <n-button
                size="tiny"
                secondary
                :disabled="editorSearchResult.matches.length === 0"
                title="下一个 (Enter / F3)"
                @click="findNext(true)"
              >
                下一个
              </n-button>
              <n-button size="tiny" quaternary title="关闭查找 (Esc)" @click="closeFindBar">✕</n-button>
            </n-space>
          </div>

          <div v-if="showReplaceRow" class="zp-findbar-row">
            <span class="zp-find-toggle-spacer" />
            <n-input
              ref="replaceInputRef"
              v-model:value="replaceQuery"
              size="small"
              clearable
              :placeholder="findUseRegex ? '替换为（支持 $1、$& 等正则分组）' : '替换为...'"
              style="flex: 1; min-width: 180px"
              @keydown.enter.exact.prevent="replaceCurrent"
            />
            <n-space :size="4">
              <n-button
                size="tiny"
                type="primary"
                secondary
                :disabled="editorSearchResult.matches.length === 0"
                @click="replaceCurrent"
              >
                替换
              </n-button>
              <n-button
                size="tiny"
                type="warning"
                secondary
                :disabled="editorSearchResult.matches.length === 0"
                @click="replaceAll"
              >
                全部替换
              </n-button>
              <n-button
                v-if="replaceUndoStack.length > 0"
                size="tiny"
                quaternary
                @click="undoReplace"
              >
                撤销 ({{ replaceUndoStack.length }})
              </n-button>
            </n-space>
          </div>
        </div>

        <!-- Synchronized Highlight Backdrop + Native Monospace Textarea -->
        <div class="zp-editor-stage">
          <pre
            v-if="showBackdropHighlights"
            ref="editorBackdropRef"
            class="zp-editor-backdrop"
            :style="{ tabSize: editorTabSize }"
            aria-hidden="true"
            v-html="editorHighlightHtml"
          />
          <textarea
            ref="editorTextareaRef"
            v-model="editorContent"
            class="zp-editor-textarea"
            :style="{ tabSize: editorTabSize }"
            spellcheck="false"
            @scroll="syncEditorScroll"
            @keydown.tab="handleTextareaTab"
          />
        </div>

        <n-space justify="space-between" align="center" style="margin-top: 12px" wrap>
          <n-space align="center" :size="8" wrap>
            <n-button
              size="tiny"
              secondary
              @click="showFindBar ? closeFindBar() : openFindBar(true)"
            >
              {{ showFindBar ? '收起查找替换' : '查找 / 替换' }}
            </n-button>
            <n-button
              size="tiny"
              quaternary
              title="点击切换 Tab 键缩进格式（2 空格 / 4 空格 / Tab）"
              @click="cycleIndentMode"
            >
              缩进: {{ editorIndentLabel }}
            </n-button>
            <span style="font-size: 12px; opacity: 0.68">
              共 {{ editorLineCount }} 行<template v-if="editorDirty"> · 未保存</template> · Tab/Shift+Tab 缩进 · Ctrl/⌘+F 查找 · Ctrl/⌘+S 保存
            </span>
          </n-space>
          <n-space>
            <n-button @click="showEditorModal = false">关闭</n-button>
            <n-button type="primary" :loading="savingEditor" @click="saveEditor">保存文件</n-button>
          </n-space>
        </n-space>
      </div>
    </n-modal>

    <!-- Chmod / Chown Modal -->
    <n-modal v-model:show="showPermModal" preset="card" title="修改权限与属主" style="max-width: 440px" :mask-closable="false">
      <n-form label-placement="left" label-width="95" @submit.prevent="submitPermissions">
        <n-form-item label="八进制权限">
          <n-input v-model:value="permMode" placeholder="如 0755 或 0644" />
        </n-form-item>
        <n-form-item label="属主 (User)">
          <n-input v-model:value="permOwner" placeholder="如 root 或 zp_blog" />
        </n-form-item>
        <n-form-item label="属组 (Group)">
          <n-input v-model:value="permGroup" placeholder="如 root 或 nginx" />
        </n-form-item>
        <n-form-item label="递归子目录">
          <n-switch v-model:value="permRecursive" />
        </n-form-item>
        <n-space justify="end">
          <n-button @click="showPermModal = false">取消</n-button>
          <n-button type="primary" attr-type="submit">应用</n-button>
        </n-space>
      </n-form>
    </n-modal>

    <!-- Compress Modal -->
    <n-modal v-model:show="showCompressModal" preset="card" title="创建压缩归档" style="max-width: 440px" :mask-closable="false">
      <n-form label-placement="left" label-width="90" @submit.prevent="submitCompress">
        <n-form-item label="压缩格式">
          <n-select
            v-model:value="compressFormat"
            :options="[
              { label: 'tar.gz (Linux 推荐)', value: 'tar.gz' },
              { label: 'zip', value: 'zip' }
            ]"
            @update:value="(v) => (compressName = v === 'zip' ? 'archive.zip' : 'archive.tar.gz')"
          />
        </n-form-item>
        <n-form-item label="输出文件名">
          <n-input v-model:value="compressName" />
        </n-form-item>
        <n-space justify="end">
          <n-button @click="showCompressModal = false">取消</n-button>
          <n-button type="primary" attr-type="submit">开始压缩</n-button>
        </n-space>
      </n-form>
    </n-modal>
    </n-card>
  </div>
</template>

<style scoped>
.bc-bar {
  display: inline-flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 4px;
  font-size: 12.5px;
}

.bc-item {
  cursor: pointer;
  padding: 3px 8px;
  border-radius: 6px;
  background: var(--zp-bg-elevated);
  border: 1px solid var(--zp-border);
  color: var(--zp-text-primary);
  font-weight: 500;
  transition: border-color 0.15s ease, color 0.15s ease;
}

.bc-item:hover {
  border-color: var(--zp-accent);
  color: var(--zp-accent);
}

.bc-sep {
  color: var(--zp-text-muted);
}

.zp-editor-shell {
  display: flex;
  flex-direction: column;
}

.zp-findbar {
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding: 8px 10px;
  margin-bottom: 8px;
  border-radius: 8px;
  background: var(--zp-bg-elevated);
  border: 1px solid var(--zp-border);
}

.zp-findbar-row {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.zp-find-toggle-replace {
  width: 22px;
  height: 24px;
  padding: 0;
  border: 1px solid var(--zp-border);
  border-radius: 5px;
  background: transparent;
  color: var(--zp-text-secondary);
  cursor: pointer;
  font-size: 12px;
  line-height: 1;
  display: inline-flex;
  align-items: center;
  justify-content: center;
}

.zp-find-toggle-replace:hover {
  border-color: var(--zp-accent);
  color: var(--zp-accent);
}

.zp-find-toggle-spacer {
  width: 22px;
  flex-shrink: 0;
}

.zp-find-opts {
  display: inline-flex;
  align-items: center;
  gap: 3px;
}

.zp-find-opt {
  height: 24px;
  min-width: 26px;
  padding: 0 6px;
  border: 1px solid var(--zp-border);
  border-radius: 5px;
  background: transparent;
  color: var(--zp-text-secondary);
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 11.5px;
  font-weight: 600;
  cursor: pointer;
  transition: all 0.15s ease;
}

.zp-find-opt:hover {
  border-color: var(--zp-accent);
  color: var(--zp-text-primary);
}

.zp-find-opt.is-active {
  background: var(--zp-accent);
  border-color: var(--zp-accent);
  color: #fff;
}

.zp-find-count {
  font-size: 12px;
  min-width: 54px;
  text-align: center;
  color: var(--zp-text-secondary);
}

.zp-find-count.is-error {
  color: #ef4444;
  font-weight: 500;
}

.zp-editor-stage {
  position: relative;
  border: 1px solid var(--zp-border);
  border-radius: 8px;
  background: var(--zp-bg-elevated);
  overflow: hidden;
}

.zp-editor-stage:focus-within {
  border-color: var(--zp-accent);
}

.zp-editor-backdrop,
.zp-editor-textarea {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 13px;
  line-height: 1.6;
  padding: 10px 12px;
  margin: 0;
  border: 0;
  box-sizing: border-box;
  white-space: pre-wrap;
  word-break: break-word;
  overflow-wrap: break-word;
  tab-size: 2;
  letter-spacing: normal;
  overflow-y: scroll;
  overflow-x: hidden;
}

.zp-editor-backdrop {
  position: absolute;
  inset: 0;
  pointer-events: none;
  color: transparent;
  background: transparent;
  user-select: none;
}

.zp-editor-backdrop :deep(.zp-hl) {
  background: rgba(245, 158, 11, 0.28);
  color: transparent;
  border-radius: 2px;
}

.zp-editor-backdrop :deep(.zp-hl-active) {
  background: rgba(245, 158, 11, 0.62);
  box-shadow: 0 0 0 1px rgba(245, 158, 11, 0.9);
}

.zp-editor-textarea {
  position: relative;
  z-index: 1;
  display: block;
  width: 100%;
  min-height: 440px;
  height: 55vh;
  max-height: 68vh;
  resize: vertical;
  background: transparent;
  color: var(--zp-text-primary);
  caret-color: var(--zp-text-primary);
  outline: none;
}
</style>
