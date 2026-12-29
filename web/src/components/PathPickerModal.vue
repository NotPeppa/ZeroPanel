<script setup lang="ts">
import { ref, computed, watch } from 'vue'
import { NModal, NSpace, NButton, NInput, NTag, NSwitch, NSpin, useMessage } from 'naive-ui'
import { apiRequest, type FileEntry } from '../api'
import ZpIcon from './ZpIcon.vue'

const props = withDefaults(
  defineProps<{
    show: boolean
    title?: string
    initialPath?: string
    mode?: 'dir' | 'file' | 'any'
    fileFilterExt?: string
  }>(),
  {
    title: '选择服务器目录',
    initialPath: '/',
    mode: 'dir',
    fileFilterExt: ''
  }
)

const emit = defineEmits<{
  (e: 'update:show', val: boolean): void
  (e: 'select', path: string): void
}>()

const message = useMessage()

const currentPath = ref('/')
const pathInput = ref('/')
const selectedFile = ref('')
const keyword = ref('')
const showFilesInDirMode = ref(true)
const items = ref<FileEntry[]>([])
const loading = ref(false)

const creatingDir = ref(false)
const newDirName = ref('')
const submittingMkdir = ref(false)

const quickRoots = ['/var/www', '/opt', '/srv', '/home', '/usr/local', '/']

const breadcrumbs = computed(() => {
  const clean = currentPath.value || '/'
  if (clean === '/') return [{ name: '/', path: '/' }]
  const parts = clean.split('/').filter(Boolean)
  const out = [{ name: '/', path: '/' }]
  let acc = ''
  for (const seg of parts) {
    acc += '/' + seg
    out.push({ name: seg, path: acc })
  }
  return out
})

const visibleItems = computed(() => {
  const kw = keyword.value.trim().toLowerCase()
  const ext = props.fileFilterExt.trim().toLowerCase()
  return items.value
    .filter((entry) => {
      if (props.mode === 'dir' && !showFilesInDirMode.value && !entry.is_dir) {
        return false
      }
      if (!entry.is_dir && ext && !entry.name.toLowerCase().endsWith(ext)) {
        return false
      }
      if (kw && !entry.name.toLowerCase().includes(kw)) {
        return false
      }
      return true
    })
    .sort((a, b) => {
      if (a.is_dir !== b.is_dir) return a.is_dir ? -1 : 1
      return a.name.localeCompare(b.name)
    })
})

const effectiveSelection = computed(() => {
  if (props.mode === 'file') {
    return selectedFile.value
  }
  if (props.mode === 'any' && selectedFile.value) {
    return selectedFile.value
  }
  return currentPath.value || '/'
})

async function loadPath(target: string, fallbackToRoot = false) {
  const cleanTarget = target.trim() || '/'
  loading.value = true
  try {
    const q = new URLSearchParams({
      path: cleanTarget,
      page: '1',
      size: '300'
    })
    const res = await apiRequest<{ path: string; items: FileEntry[]; total: number }>(
      `/nodes/local/files/list?${q.toString()}`
    )
    currentPath.value = res.path || '/'
    pathInput.value = currentPath.value
    items.value = res.items || []
    selectedFile.value = ''
  } catch (err: any) {
    if (fallbackToRoot && cleanTarget !== '/') {
      // Try parent directory first, then '/'
      const parentIdx = cleanTarget.lastIndexOf('/')
      const parent = parentIdx > 0 ? cleanTarget.slice(0, parentIdx) : '/'
      if (parent !== cleanTarget) {
        await loadPath(parent, true)
        return
      }
      await loadPath('/', false)
      return
    }
    message.warning(err?.message || `目录 ${cleanTarget} 不存在或无权限读取`)
  } finally {
    loading.value = false
  }
}

function goUp() {
  if (!currentPath.value || currentPath.value === '/') return
  const idx = currentPath.value.lastIndexOf('/')
  loadPath(idx <= 0 ? '/' : currentPath.value.slice(0, idx), false)
}

function onRowClick(entry: FileEntry) {
  if (entry.is_dir) {
    loadPath(entry.path, false)
    return
  }
  if (props.mode === 'file' || props.mode === 'any') {
    selectedFile.value = entry.path
  }
}

function onRowDoubleClick(entry: FileEntry) {
  if (!entry.is_dir && (props.mode === 'file' || props.mode === 'any')) {
    selectedFile.value = entry.path
    confirmSelection()
  }
}

async function createSubDir() {
  const name = newDirName.value.trim()
  if (!name || name.includes('/')) {
    message.warning('请输入合法的文件夹名称（不含 /）')
    return
  }
  submittingMkdir.value = true
  const full = currentPath.value === '/' ? `/${name}` : `${currentPath.value}/${name}`
  try {
    await apiRequest('/nodes/local/files/mkdir', {
      method: 'POST',
      body: JSON.stringify({ path: full })
    })
    newDirName.value = ''
    creatingDir.value = false
    message.success(`已创建目录 ${full}`)
    await loadPath(full, false)
  } catch (err: any) {
    message.error(err?.message || '新建目录失败')
  } finally {
    submittingMkdir.value = false
  }
}

function confirmSelection() {
  if (!effectiveSelection.value) {
    message.warning(props.mode === 'file' ? '请点击选择一个文件' : '请选择一个目录')
    return
  }
  emit('select', effectiveSelection.value)
  emit('update:show', false)
}

watch(
  () => props.show,
  (open) => {
    if (open) {
      keyword.value = ''
      creatingDir.value = false
      newDirName.value = ''
      const start = (props.initialPath || '').trim() || '/var/www'
      loadPath(start, true)
    }
  }
)
</script>

<template>
  <n-modal
    :show="props.show"
    preset="card"
    :title="props.title"
    style="max-width: 680px"
    :mask-closable="false"
    @update:show="(v) => emit('update:show', v)"
  >
    <div class="picker-body">
      <!-- Quick jump roots + New Folder toggle -->
      <div class="picker-shortcuts">
        <n-space :size="6" align="center" wrap>
          <span class="picker-hint">常用路径：</span>
          <n-button
            v-for="r in quickRoots"
            :key="r"
            size="tiny"
            :type="currentPath === r ? 'primary' : 'default'"
            :secondary="currentPath === r"
            quaternary
            @click="loadPath(r, false)"
          >
            {{ r }}
          </n-button>
        </n-space>
        <n-button size="tiny" secondary type="primary" @click="creatingDir = !creatingDir">
          <template #icon><ZpIcon name="plus" :size="13" /></template>
          新建文件夹
        </n-button>
      </div>

      <!-- Inline Mkdir Bar -->
      <div v-if="creatingDir" class="zp-form-inline-row picker-mkdir-row">
        <n-input
          v-model:value="newDirName"
          size="small"
          class="zp-flex-fill"
          placeholder="在当前目录下新建子文件夹名称，回车创建并进入"
          @keyup.enter="createSubDir"
        />
        <n-button size="small" type="primary" class="zp-flex-fixed" :loading="submittingMkdir" @click="createSubDir">
          创建并进入
        </n-button>
        <n-button size="small" class="zp-flex-fixed" @click="creatingDir = false">取消</n-button>
      </div>

      <!-- Address Bar + Up + Filter -->
      <div class="zp-form-inline-row">
        <n-button size="small" secondary class="zp-flex-fixed" :disabled="currentPath === '/'" @click="goUp">
          ↑ 上级
        </n-button>
        <n-input
          v-model:value="pathInput"
          size="small"
          class="zp-flex-fill"
          placeholder="输入目录绝对路径后按回车跳转"
          @keyup.enter="loadPath(pathInput, false)"
        />
        <n-button size="small" secondary class="zp-flex-fixed" @click="loadPath(pathInput, false)">跳转</n-button>
        <n-input
          v-model:value="keyword"
          size="small"
          clearable
          style="width: 155px; flex-shrink: 0"
          placeholder="过滤当前列表..."
        />
      </div>

      <!-- Breadcrumbs + Show Files Switch -->
      <div class="picker-crumbs-bar">
        <div class="picker-crumbs">
          <template v-for="(bc, idx) in breadcrumbs" :key="bc.path">
            <span v-if="idx > 0" class="crumb-sep">/</span>
            <span class="crumb-item" @click="loadPath(bc.path, false)">
              {{ idx === 0 ? '根目录' : bc.name }}
            </span>
          </template>
        </div>
        <n-space v-if="props.mode === 'dir'" align="center" :size="6" style="flex-shrink: 0">
          <n-switch v-model:value="showFilesInDirMode" size="small" />
          <span style="font-size: 12px; color: var(--zp-text-muted)">预览目录内文件</span>
        </n-space>
      </div>

      <!-- Directory & File List -->
      <n-spin :show="loading">
        <div class="picker-list">
          <div v-if="visibleItems.length === 0 && !loading" class="picker-empty">
            当前目录下暂无匹配条目（可直接点击下方「选择当前目录」或右上角「新建文件夹」）
          </div>
          <div
            v-for="item in visibleItems"
            :key="item.path"
            class="picker-row"
            :class="{
              'is-dir': item.is_dir,
              'is-selected': selectedFile === item.path,
              'is-readonly-file': props.mode === 'dir' && !item.is_dir
            }"
            @click="onRowClick(item)"
            @dblclick="onRowDoubleClick(item)"
          >
            <ZpIcon
              :name="item.is_dir ? 'folder' : 'file'"
              :size="16"
              :style="item.is_dir ? 'color: var(--zp-accent)' : 'color: var(--zp-text-muted)'"
            />
            <span class="picker-row-name">{{ item.name }}</span>
            <n-tag v-if="item.is_symlink" size="tiny" type="warning" :bordered="false">软链</n-tag>
            <span class="picker-row-meta">
              <template v-if="item.is_dir">目录 · 点击进入</template>
              <template v-else-if="props.mode === 'dir'">文件预览</template>
              <template v-else>点击选中</template>
            </span>
          </div>
        </div>
      </n-spin>

      <!-- Selection Summary & Confirm Footer -->
      <div class="picker-footer">
        <div class="picker-selected-box">
          <span style="color: var(--zp-text-muted); flex-shrink: 0">
            {{ props.mode === 'file' ? '已选文件：' : '目标路径：' }}
          </span>
          <code class="picker-selected-code">{{ effectiveSelection || '(尚未选择文件)' }}</code>
        </div>
        <n-space style="flex-shrink: 0">
          <n-button size="small" @click="emit('update:show', false)">取消</n-button>
          <n-button size="small" type="primary" :disabled="!effectiveSelection" @click="confirmSelection">
            {{ props.mode === 'file' ? '确认选择该文件' : '选择当前路径' }}
          </n-button>
        </n-space>
      </div>
    </div>
  </n-modal>
</template>

<style scoped>
.picker-body {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.picker-shortcuts {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}

.picker-hint {
  font-size: 12px;
  color: var(--zp-text-muted);
}

.picker-mkdir-row {
  padding: 8px 10px;
  border-radius: 8px;
  background: var(--zp-bg-elevated);
  border: 1px solid var(--zp-border);
}

.picker-crumbs-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  min-height: 24px;
}

.picker-crumbs {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 4px;
  font-size: 12.5px;
  min-width: 0;
}

.crumb-sep {
  color: var(--zp-text-muted);
  opacity: 0.6;
}

.crumb-item {
  cursor: pointer;
  color: var(--zp-accent);
  padding: 1px 5px;
  border-radius: 4px;
  transition: background 0.15s ease;
}

.crumb-item:hover {
  background: var(--zp-accent-soft);
}

.picker-list {
  height: 310px;
  overflow-y: auto;
  border: 1px solid var(--zp-border);
  border-radius: 10px;
  padding: 6px;
  background: var(--zp-bg-canvas);
}

.picker-empty {
  height: 100%;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 0 20px;
  text-align: center;
  font-size: 12.5px;
  color: var(--zp-text-muted);
}

.picker-row {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 7px 10px;
  border-radius: 7px;
  cursor: pointer;
  transition: background 0.14s ease;
  user-select: none;
}

.picker-row:hover {
  background: var(--zp-accent-soft);
}

.picker-row.is-selected {
  background: var(--zp-accent-soft);
  outline: 1px solid var(--zp-accent);
}

.picker-row.is-readonly-file {
  opacity: 0.65;
  cursor: default;
}

.picker-row.is-readonly-file:hover {
  background: transparent;
}

.picker-row-name {
  flex: 1;
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-size: 13px;
  font-weight: 500;
}

.picker-row-meta {
  flex-shrink: 0;
  font-size: 11.5px;
  color: var(--zp-text-muted);
}

.picker-footer {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding-top: 6px;
  border-top: 1px solid var(--zp-border);
}

.picker-selected-box {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
  flex: 1;
  font-size: 12.5px;
}

.picker-selected-code {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  padding: 2px 7px;
  border-radius: 5px;
  background: var(--zp-bg-elevated);
}
</style>
