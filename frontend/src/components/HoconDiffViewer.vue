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
  fontSize: 11.5,
  lineHeight: 19,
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
  padding: { top: 8, bottom: 8 },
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
      { token: 'keyword', foreground: '4f46e5', fontStyle: 'bold' },
      { token: 'attribute.name', foreground: '0369a1' },
      { token: 'string', foreground: '0f766e' },
      { token: 'variable', foreground: 'b45309', fontStyle: 'bold' },
      { token: 'number', foreground: 'b45309' },
      { token: 'delimiter.bracket', foreground: '64748b' },
      { token: 'delimiter', foreground: '94a3b8' },
    ],
    colors: {
      'editor.background': '#fbfcff',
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

onMounted(async () => {
  await nextTick()
  buildEditor()
  if (typeof ResizeObserver !== 'undefined' && host.value) {
    resizeObserver = new ResizeObserver(() => {
      editor?.layout()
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
        <span class="badge badge-green">只读</span>
        <span class="badge badge-outline">${SECRET_*} 占位符</span>
      </div>
      <div class="hocon-actions">
        <span v-if="isDiff" class="diff-legend">
          <i class="diff-dot removed" />删除
          <i class="diff-dot added" />新增
        </span>
        <button v-if="isDiff" type="button" class="hocon-button" @click="toggleLayout">
          {{ sideBySide ? '内联视图' : '并排视图' }}
        </button>
      </div>
    </header>

    <div v-if="loading" class="hocon-loading" :style="hostStyle">
      <span class="hocon-spinner" />
      正在加载 HOCON 文本…
    </div>
    <div v-else-if="!hasContent" class="hocon-empty" :style="hostStyle">
      <span class="hocon-empty-glyph">
        <svg viewBox="0 0 24 24" aria-hidden="true">
          <path
            d="M5 4h14v16H5zM8 8h8M8 12h5M8 16h3"
            fill="none"
            stroke="currentColor"
            stroke-width="1.6"
            stroke-linecap="round"
          />
        </svg>
      </span>
      <p>{{ emptyText }}</p>
    </div>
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
  overflow: hidden;
  border: 1px solid var(--border);
  border-radius: 11px;
  background: #fbfcff;
}

.hocon-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
  padding: 7px 10px;
  border-bottom: 1px solid var(--border);
  background: #fff;
}

.hocon-title {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
  flex-wrap: wrap;
}

.hocon-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: #0f766e;
  box-shadow: 0 0 0 3px rgba(15, 118, 110, 0.14);
}

.hocon-title strong {
  font-size: 11px;
  color: var(--ink-800);
}

.hocon-actions {
  display: flex;
  align-items: center;
  gap: 8px;
}

.diff-legend {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  font-size: 8.5px;
  color: var(--slate-500);
}

.diff-dot {
  width: 6px;
  height: 6px;
  border-radius: 2px;
  margin-left: 4px;
}

.diff-dot.removed {
  background: #fca5a5;
}

.diff-dot.added {
  background: #86efac;
}

.hocon-button {
  border: 1px solid var(--slate-200);
  border-radius: 6px;
  background: #fff;
  color: var(--slate-600);
  font-size: 9.5px;
  font-weight: 700;
  padding: 3px 8px;
  cursor: pointer;
}

.hocon-button:hover {
  border-color: #c7d2fe;
  color: var(--brand-600);
  background: var(--brand-soft);
}

.hocon-host {
  width: 100%;
}

.hocon-loading,
.hocon-empty {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 7px;
  text-align: center;
}

.hocon-loading {
  flex-direction: row;
  font-size: 10.5px;
  color: var(--slate-500);
}

.hocon-spinner {
  width: 12px;
  height: 12px;
  border: 2px solid #c7d2fe;
  border-top-color: var(--brand);
  border-radius: 50%;
  animation: hocon-spin 0.8s linear infinite;
}

.hocon-empty p {
  max-width: 38ch;
  margin: 0;
  font-size: 10.5px;
  color: var(--slate-500);
}

.hocon-empty-glyph {
  display: grid;
  place-items: center;
  width: 40px;
  height: 40px;
  border-radius: 11px;
  background: var(--slate-100);
  color: var(--slate-500);
}

.hocon-empty-glyph svg {
  width: 21px;
  height: 21px;
}

.hocon-foot {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 4px 10px;
  border-top: 1px solid var(--border);
  background: #fff;
  font-size: 8.5px;
  color: var(--slate-400);
  font-family: var(--font-mono);
}

.hocon-rendering {
  margin-left: auto;
  color: var(--brand-600);
}

@keyframes hocon-spin {
  to {
    transform: rotate(360deg);
  }
}
</style>
