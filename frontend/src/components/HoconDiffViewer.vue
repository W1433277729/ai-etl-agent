<script setup lang="ts">
import * as monaco from 'monaco-editor/editor/editor.api'
import EditorWorker from 'monaco-editor/editor/editor.worker?worker'

import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'

// Monaco 仅使用 editor API（无语言服务），一个通用 worker 即可覆盖只读渲染。
if (typeof self !== 'undefined') {
  ;(self as unknown as { MonacoEnvironment: { getWorker: () => Worker } }).MonacoEnvironment = {
    getWorker: () => new EditorWorker(),
  }
}

const props = withDefaults(
  defineProps<{
    original: string
    modified: string
    mode?: 'diff' | 'single'
    language?: string
    height?: string
    loading?: boolean
    emptyText?: string
  }>(),
  {
    mode: 'diff',
    language: 'hocon',
    height: '380px',
    loading: false,
    emptyText: '暂无可展示的 HOCON 文本',
  },
)

const host = ref<HTMLDivElement | null>(null)
const sideBySide = ref(true)
const isReady = ref(false)

let editor: monaco.editor.IStandaloneDiffEditor | monaco.editor.IStandaloneCodeEditor | null = null
let originalModel: monaco.editor.ITextModel | null = null
let modifiedModel: monaco.editor.ITextModel | null = null
let resizeObserver: ResizeObserver | null = null
let languageRegistered = false
let layoutTimer: number | undefined

const isDiff = computed(() => props.mode === 'diff')
const hasContent = computed(() =>
  isDiff.value ? Boolean(props.original || props.modified) : Boolean(props.modified),
)

const hostStyle = computed(() => ({ height: props.height }))

const COMMON_OPTIONS: monaco.editor.IStandaloneEditorConstructionOptions = {
  readOnly: true,
  domReadOnly: true,
  automaticLayout: true,
  minimap: { enabled: false },
  fontSize: 12,
  lineHeight: 20,
  fontFamily: "'JetBrains Mono', 'Cascadia Code', Consolas, monospace",
  scrollBeyondLastLine: false,
  wordWrap: 'on',
  lineNumbers: 'on',
  glyphMargin: false,
  folding: true,
  renderLineHighlight: 'none',
  overviewRulerLanes: 0,
  hideCursorInOverviewRuler: true,
  contextmenu: false,
  padding: { top: 10, bottom: 10 },
  smoothScrolling: true,
  tabSize: 2,
}

function ensureLanguage(): void {
  if (languageRegistered) {
    return
  }
  languageRegistered = true
  monaco.languages.register({ id: 'hocon' })
  const hoconLanguage: monaco.languages.IMonarchLanguage = {
    defaultToken: '',
    tokenPostfix: '.hocon',
    keywords: ['env', 'source', 'transform', 'sink', 'true', 'false', 'null'],
    attributes: [
      'job.mode',
      'job.name',
      'parallelism',
      'plugin_input',
      'plugin_output',
      'url',
      'driver',
      'user',
      'password',
      'query',
      'connection_check_timeout_sec',
      'database',
      'table',
      'generate_sink_sql',
      'schema_save_mode',
      'data_save_mode',
      'batch_size',
      'batch_interval_ms',
      'max_retries',
      'primary_keys',
    ],
    tokenizer: {
      root: [
        [/#.*$/, 'comment'],
        [/\/\/.*$/, 'comment'],
        [/"""/, { token: 'string', next: '@multiline' }],
        [/"/, { token: 'string', next: '@string' }],
        [/\$\{[A-Za-z0-9_]+\}/, 'variable'],
        [
          /[A-Za-z_][\w.-]*/,
          {
            cases: {
              '@keywords': 'keyword',
              '@attributes': 'attribute.name',
              '@default': 'identifier',
            },
          },
        ],
        [/\b\d+(\.\d+)?\b/, 'number'],
        [/[{}[\]]/, 'delimiter.bracket'],
        [/[=:,]/, 'delimiter'],
      ],
      string: [
        [/[^"]+/, 'string'],
        [/"/, { token: 'string', next: '@pop' }],
      ],
      multiline: [
        [/"""/, { token: 'string', next: '@pop' }],
        [/./, 'string'],
      ],
    },
  }
  monaco.languages.setMonarchTokensProvider('hocon', hoconLanguage)

  monaco.editor.defineTheme('etl-hocon', {
    base: 'vs',
    inherit: true,
    rules: [
      { token: 'comment', foreground: '94a3b8', fontStyle: 'italic' },
      { token: 'keyword', foreground: '1d4ed8', fontStyle: 'bold' },
      { token: 'attribute.name', foreground: '0369a1' },
      { token: 'string', foreground: '0f766e' },
      { token: 'variable', foreground: 'b45309', fontStyle: 'bold' },
      { token: 'number', foreground: 'b45309' },
      { token: 'delimiter.bracket', foreground: '64748b' },
      { token: 'delimiter', foreground: '94a3b8' },
    ],
    colors: {
      'editor.background': '#fbfdff',
      'editor.foreground': '#1e293b',
      'editorLineNumber.foreground': '#cbd5e1',
      'editorLineNumber.activeForeground': '#64748b',
      'editorGutter.background': '#f8fafc',
      'diffEditor.insertedTextBackground': '#bbf7d055',
      'diffEditor.removedTextBackground': '#fecaca55',
      'diffEditor.insertedLineBackground': '#ecfdf566',
      'diffEditor.removedLineBackground': '#fef2f266',
      'editor.selectionBackground': '#c7d2fe66',
      'editor.lineHighlightBackground': '#f1f5f9',
    },
  })
}

/**
 * Monaco 在容器尚未获得真实宽高时会按 5×5 初始化；Tab 切换或异步组件挂载时首帧尺寸可能为 0。
 * 这里按宿主元素的真实尺寸显式 layout 一次，避免编辑器塌缩成 5px。
 */
function relayoutEditor(): boolean {
  if (!editor || !host.value) return false
  const rect = host.value.getBoundingClientRect()
  if (rect.width <= 10 || rect.height <= 10) {
    return false
  }
  editor.layout({ width: rect.width, height: rect.height })
  return true
}

/**
 * Tab 切换动画期间容器尺寸仍为 0，ResizeObserver 又可能不触发；
 * 轮询等待宿主获得真实宽高后再 layout，最多重试 2 秒。
 */
function scheduleLayout(attempt = 0): void {
  if (layoutTimer !== undefined) {
    window.clearTimeout(layoutTimer)
  }
  layoutTimer = window.setTimeout(() => {
    const laidOut = relayoutEditor()
    layoutTimer = undefined
    if (!laidOut && attempt < 16) {
      scheduleLayout(attempt + 1)
    }
  }, attempt === 0 ? 100 : 120)
}

function disposeEditor(): void {
  editor?.dispose()
  editor = null
  originalModel?.dispose()
  originalModel = null
  modifiedModel?.dispose()
  modifiedModel = null
}

function buildEditor(): void {
  if (!host.value || !hasContent.value) {
    return
  }
  disposeEditor()
  ensureLanguage()

  if (isDiff.value) {
    const diffEditor = monaco.editor.createDiffEditor(host.value, {
      ...COMMON_OPTIONS,
      theme: 'etl-hocon',
      renderSideBySide: sideBySide.value,
      useInlineViewWhenSpaceIsLimited: false,
      enableSplitViewResizing: true,
      renderOverviewRuler: false,
      originalEditable: false,
      diffWordWrap: 'on',
    } as monaco.editor.IStandaloneDiffEditorConstructionOptions)
    originalModel = monaco.editor.createModel(props.original || '', props.language)
    modifiedModel = monaco.editor.createModel(props.modified || '', props.language)
    diffEditor.setModel({ original: originalModel, modified: modifiedModel })
    editor = diffEditor
  } else {
    editor = monaco.editor.create(host.value, {
      ...COMMON_OPTIONS,
      value: props.modified,
      language: props.language,
      theme: 'etl-hocon',
    })
  }
  isReady.value = true
  void nextTick(() => {
    relayoutEditor()
    scheduleLayout()
  })
}

function updateContent(): void {
  if (!editor) {
    return
  }
  if (isDiff.value) {
    originalModel?.setValue(props.original || '')
    modifiedModel?.setValue(props.modified || '')
  } else {
    ;(editor as monaco.editor.IStandaloneCodeEditor).setValue(props.modified)
  }
}

function toggleLayout(): void {
  sideBySide.value = !sideBySide.value
  if (editor && isDiff.value) {
    ;(editor as monaco.editor.IStandaloneDiffEditor).updateOptions({
      renderSideBySide: sideBySide.value,
    })
  }
}

function handleWindowResize(): void {
  scheduleLayout()
}

onMounted(async () => {
  await nextTick()
  window.addEventListener('resize', handleWindowResize)
  buildEditor()
  if (typeof ResizeObserver !== 'undefined' && host.value) {
    resizeObserver = new ResizeObserver(() => {
      relayoutEditor()
    })
    resizeObserver.observe(host.value)
  }
})

watch(
  () => [props.mode, props.language] as const,
  async () => {
    await nextTick()
    if (hasContent.value) {
      buildEditor()
    } else {
      disposeEditor()
      isReady.value = false
    }
  },
)

watch(
  () => [props.original, props.modified] as const,
  () => {
    if (hasContent.value && !editor) {
      void nextTick(() => buildEditor())
    } else if (hasContent.value) {
      updateContent()
    } else {
      disposeEditor()
      isReady.value = false
    }
  },
)

onBeforeUnmount(() => {
  window.removeEventListener('resize', handleWindowResize)
  if (layoutTimer !== undefined) {
    window.clearTimeout(layoutTimer)
  }
  resizeObserver?.disconnect()
  disposeEditor()
})
</script>

<template>
  <div class="hocon-viewer">
    <header class="hocon-head">
      <div class="hocon-title">
        <span class="hocon-dot" />
        <strong>{{ isDiff ? 'SeaTunnel HOCON 版本 Diff' : 'SeaTunnel HOCON' }}</strong>
        <el-tag size="small" type="success" effect="plain" round>只读</el-tag>
        <el-tag size="small" effect="plain" round>${SECRET_*} 占位符</el-tag>
      </div>
      <div class="hocon-actions">
        <span v-if="isDiff" class="diff-legend">
          <i class="diff-dot removed" />删除
          <i class="diff-dot added" />新增
        </span>
        <el-button v-if="isDiff" size="small" @click="toggleLayout">
          {{ sideBySide ? '内联视图' : '并排视图' }}
        </el-button>
      </div>
    </header>

    <div v-if="loading" class="hocon-loading" :style="hostStyle">
      <el-skeleton :rows="6" animated />
    </div>
    <el-empty v-else-if="!hasContent" :description="emptyText" :image-size="64" :style="hostStyle" />
    <div v-show="hasContent && !loading" ref="host" class="hocon-host" :style="hostStyle" />
    <footer v-if="isDiff && hasContent" class="hocon-foot">
      <span>左：基线版本</span>
      <span>右：目标版本</span>
      <span v-if="!isReady" class="hocon-rendering">渲染中…</span>
    </footer>
  </div>
</template>

<style scoped>
.hocon-viewer {
  min-width: 0;
  overflow: hidden;
  border: 1px solid #eef2f7;
  border-radius: 10px;
  background: #fbfdff;
}

.hocon-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  padding: 9px 12px;
  border-bottom: 1px solid #eef2f7;
  background: #fff;
}

.hocon-title {
  display: flex;
  align-items: center;
  gap: 7px;
  font-size: 12.5px;
  color: var(--app-text-strong);
}

.hocon-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: #1d4ed8;
}

.hocon-actions {
  display: flex;
  align-items: center;
  gap: 12px;
}

.diff-legend {
  display: flex;
  align-items: center;
  gap: 5px;
  font-size: 11px;
  color: var(--app-text-muted);
}

.diff-dot {
  width: 7px;
  height: 7px;
  margin-left: 6px;
  border-radius: 2px;
}

.diff-dot.removed {
  background: #fecaca;
}

.diff-dot.added {
  background: #bbf7d0;
}

.hocon-loading {
  padding: 16px;
}

.hocon-host {
  width: 100%;
}

.hocon-foot {
  display: flex;
  align-items: center;
  gap: 16px;
  padding: 7px 12px;
  border-top: 1px solid #eef2f7;
  background: #fff;
  font-size: 11px;
  color: var(--app-text-muted);
}

.hocon-rendering {
  margin-left: auto;
  color: #b45309;
}
</style>
