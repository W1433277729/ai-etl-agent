<script setup lang="ts">
import { storeToRefs } from 'pinia'
import {
  computed,
  defineAsyncComponent,
  onBeforeUnmount,
  onMounted,
  ref,
  watch,
} from 'vue'
import { RouterLink, useRoute } from 'vue-router'

import DagTopologyCanvas from '@/components/DagTopologyCanvas.vue'
import { useAuthStore } from '@/stores/authStore'
import {
  useStudioStore,
  type GateCheckStatus,
  type StageStatus,
} from '@/stores/studioStore'
import type { ClarificationQuestion, PiiTransform } from '@/api/studio'

// Monaco 体积较大，仅在用户切换到 HOCON / Diff Tab 时按需加载。
const HoconDiffViewer = defineAsyncComponent(
  () => import('@/components/HoconDiffViewer.vue'),
)

const route = useRoute()
const auth = useAuthStore()
const studio = useStudioStore()
const {
  datasources,
  datasourcesLoading,
  datasourcesError,
  compatibleDatasources,
  sourceDatasourceId,
  targetDatasourceId,
  pipelineName,
  requirement,
  pipeline,
  chatResponse,
  generationProvider,
  generationFallbackNote,
  isGenerating,
  isResuming,
  isInterrupted,
  clarificationRequest,
  clarificationAnswers,
  clarificationError,
  errorMessage,
  candidatePlan,
  planJson,
  hoconText,
  dag,
  gateReport,
  gateChecks,
  unmatchedGateIssues,
  stageStates,
  isFreezing,
  freezeResult,
  versions,
  versionsLoading,
  versionsError,
  diffResult,
  diffLoading,
  diffError,
  diffOriginalHocon,
  diffModifiedHocon,
  canFreeze,
  isPreparing,
  preparation,
  canPrepare,
  latestFrozenVersion,
  frozenVersionSha,
} = storeToRefs(studio)

type StudioTab = 'plan' | 'hocon' | 'mapping' | 'diff'
type ScenarioKey = 'scenario-1' | 'scenario-2'

const activeTab = ref<StudioTab>('plan')
const activeScenario = ref<ScenarioKey | null>(null)
const selectedV1 = ref('')
const selectedV2 = ref('')
const copiedKey = ref('')
const openGateKey = ref('')
let copyTimer: number | undefined

const isLlmGeneration = computed(() => generationProvider.value !== 'DETERMINISTIC')
const generationProviderLabel = computed(() =>
  isLlmGeneration.value ? generationProvider.value : '确定性规则引擎',
)

const SCENARIO_PRESETS: Record<ScenarioKey, { title: string; detail: string; prompt: string }> = {
  'scenario-1': {
    title: '场景 1 · 宽表去重同步',
    detail: 'users + orders Join，按 order_id 去重保留最新一条，写入宽表影子表',
    prompt:
      '将源端 users 与 orders 两表按 user_id 关联，按 order_id 分组、按 updated_at DESC 保留最新一条去重，同步到数仓宽表 user_orders_wide；金额为负数的记录分流到错误表，影子表原子换入正式表。',
  },
  'scenario-2': {
    title: '场景 2 · 日志清洗入库',
    detail: '日志清洗 + response_latency_ms 格式过滤，拒绝率 > 20% 触发硬中断',
    prompt:
      '将源端日志表 raw_access_logs 清洗后写入数仓日志明细表 clean_access_logs；过滤 response_latency_ms 为 TIMEOUT_CORRUPTED 的记录，脏数据附带 error_code 分流到错误表，拒绝率超过 20% 时触发运行时监督硬中断。',
  },
}

const SCENARIO_KEYS: readonly ScenarioKey[] = ['scenario-1', 'scenario-2']

const DS_TYPE_LABEL: Record<string, string> = {
  MYSQL: 'MySQL',
  POSTGRESQL: 'PostgreSQL',
  ORACLE: 'Oracle',
  DORIS: 'Doris',
  CLICKHOUSE: 'ClickHouse',
  CSV: 'CSV',
  PARQUET: 'Parquet',
  S3: 'S3',
  REST_API: 'REST API',
}

const PII_META: Record<PiiTransform, { label: string; example: string; badge: string }> = {
  NONE: { label: '不脱敏', example: '—', badge: 'badge-slate' },
  MASK_PHONE: { label: '手机号', example: '138****5678', badge: 'badge-amber' },
  MASK_ID_CARD: { label: '身份证', example: '110101********1234', badge: 'badge-red' },
  MASK_EMAIL: { label: '邮箱', example: 'a***z@example.com', badge: 'badge-amber' },
  MASK_NAME: { label: '姓名', example: '张*', badge: 'badge-amber' },
}

const canOperate = computed(() => auth.currentRole === 'MAKER')
const scenario = computed<ScenarioKey | null>(() => {
  const value = route.query.scenario
  return value === 'scenario-1' || value === 'scenario-2' ? value : null
})

const activeScenarioPreset = computed(() =>
  scenario.value ? SCENARIO_PRESETS[scenario.value] : null,
)

const sourceDatasource = computed(
  () => datasources.value.find((item) => item.id === sourceDatasourceId.value) ?? null,
)
const targetDatasource = computed(
  () => datasources.value.find((item) => item.id === targetDatasourceId.value) ?? null,
)

const selectedTabLabel = computed(() => {
  if (activeTab.value === 'plan') return 'EtlPlan JSON'
  if (activeTab.value === 'hocon') return 'SeaTunnel HOCON'
  if (activeTab.value === 'mapping') return '字段映射与 PII'
  return '版本 Diff'
})

const mappingRows = computed(() =>
  (candidatePlan.value?.field_mappings ?? []).map((mapping, index) => ({
    key: `${mapping.target_column}-${index}`,
    source: `${mapping.source_table}.${mapping.source_column}`,
    target: mapping.target_column,
    cast: mapping.cast_to ?? '—',
    expression: mapping.expression ?? '直接映射',
    pii: mapping.pii_transform,
    piiMeta: PII_META[mapping.pii_transform],
  })),
)

const dedupSummary = computed(() => {
  const dedup = candidatePlan.value?.dedup_strategy
  if (!dedup) return '未启用'
  return `${dedup.partition_keys.join(' + ')} · ${dedup.order_by_column} ${dedup.order_direction}`
})

const qualityRuleCount = computed<number | null>(() => {
  const versionId = latestFrozenVersion.value?.id
  if (!versionId) {
    return null
  }
  const detail = studio.versionDetails[versionId]
  return detail ? detail.quality_contract.rules.length : null
})

const gateIssueCount = computed(() => {
  const report = gateReport.value
  return report ? report.errors.length + report.warnings.length : 0
})

const gateBannerStatus = computed<'PASSED' | 'FAILED' | 'PENDING'>(() => {
  if (!gateReport.value) return 'PENDING'
  return gateReport.value.passed ? 'PASSED' : 'FAILED'
})

const prepareLink = computed(() =>
  preparation.value ? `/operations?prep=${preparation.value.id}` : '/operations',
)

const versionOptions = computed(() =>
  versions.value.map((version) => ({
    id: version.id,
    label: `v${version.version_no} · ${version.version_sha256.slice(0, 10)}…`,
    sha: version.version_sha256,
    createdAt: version.created_at,
  })),
)

const showDiffPlaceholder = computed(
  () => !diffLoading.value && (!diffResult.value || selectedV1.value === selectedV2.value),
)

function applyScenario(key: ScenarioKey): void {
  activeScenario.value = key
  requirement.value = SCENARIO_PRESETS[key].prompt
}

function applyScenarioKey(key: string): void {
  if (key === 'scenario-1' || key === 'scenario-2') {
    applyScenario(key)
  }
}

function onAnswerInput(slot: string, event: Event): void {
  const target = event.target as HTMLInputElement | HTMLSelectElement
  studio.setAnswer(slot, target.value)
}

function answerText(question: ClarificationQuestion): string {
  const value = clarificationAnswers.value[question.slot]
  return typeof value === 'string' ? value : ''
}

function answerBool(question: ClarificationQuestion): boolean {
  return Boolean(clarificationAnswers.value[question.slot])
}

function toggleConfirm(question: ClarificationQuestion): void {
  studio.setAnswer(question.slot, !answerBool(question))
}

function useSuggestion(question: ClarificationQuestion, option: string): void {
  studio.setAnswer(question.slot, option)
}

async function generatePlan(): Promise<void> {
  await studio.generate()
  if (chatResponse.value?.candidate_etl_plan) {
    activeTab.value = 'plan'
  }
}

async function runFreeze(): Promise<void> {
  const result = await studio.freezeVersion()
  if (result) {
    copiedKey.value = ''
  }
}

async function runPrepare(): Promise<void> {
  await studio.submitPrepare()
}

async function runAutoRepair(): Promise<void> {
  await studio.resumeClarification('RETRY_PLAN_GENERATION')
}

function ensureDiffSelection(): void {
  if (versions.value.length < 2) {
    return
  }
  if (!selectedV1.value || !selectedV2.value) {
    selectedV1.value = versions.value[1].id
    selectedV2.value = versions.value[0].id
  }
}

function toggleGateDetail(key: string): void {
  openGateKey.value = openGateKey.value === key ? '' : key
}

async function copyText(text: string, key: string): Promise<void> {
  if (!text) return
  try {
    if (!navigator.clipboard?.writeText) {
      throw new Error('clipboard unavailable')
    }
    await navigator.clipboard.writeText(text)
    copiedKey.value = key
    if (copyTimer !== undefined) {
      window.clearTimeout(copyTimer)
    }
    copyTimer = window.setTimeout(() => {
      copiedKey.value = ''
    }, 1800)
  } catch {
    copiedKey.value = ''
  }
}

function stageClass(status: StageStatus): string {
  return `stage-${status}`
}

function stageLabel(status: StageStatus): string {
  if (status === 'done') return '完成'
  if (status === 'active') return '进行中'
  if (status === 'failed') return '失败'
  return '等待'
}

function gateClass(status: GateCheckStatus): string {
  if (status === 'PASSED') return 'gate-passed'
  if (status === 'FAILED') return 'gate-failed'
  if (status === 'WARNING') return 'gate-warning'
  return 'gate-pending'
}

function gateLabel(status: GateCheckStatus): string {
  if (status === 'PASSED') return 'PASSED'
  if (status === 'FAILED') return 'FAILED'
  if (status === 'WARNING') return 'WARN'
  return 'PENDING'
}

function severityClass(severity: string): string {
  if (severity === 'P0_BLOCKED') return 'severity-p0'
  if (severity === 'WARNING') return 'severity-warn'
  return 'severity-error'
}

watch(activeTab, async (tab) => {
  if (tab === 'diff') {
    if (versions.value.length === 0) {
      await studio.loadVersions()
    }
    ensureDiffSelection()
  }
})

watch(versions, ensureDiffSelection)

watch(
  () => route.query.scenario,
  (value) => {
    if (value === 'scenario-1' || value === 'scenario-2') {
      applyScenario(value)
    }
  },
)

watch([selectedV1, selectedV2], ([v1, v2]) => {
  if (v1 && v2 && v1 !== v2) {
    void studio.loadDiff(v1, v2)
  }
})

onMounted(() => {
  void studio.loadDatasources()
  if (scenario.value) {
    applyScenario(scenario.value)
  }
})

onBeforeUnmount(() => {
  if (copyTimer !== undefined) {
    window.clearTimeout(copyTimer)
  }
})
</script>

<template>
  <div class="studio-page">
    <section class="studio-hero card">
      <div class="hero-copy">
        <p class="eyebrow">Design / Pipeline Studio</p>
        <h2>Pipeline Studio 设计与生成工作台</h2>
        <p class="hero-sub">
          从自然语言需求到不可变 <code class="code-inline">PipelineVersion</code>：
          LangGraph 澄清、DAG 拓扑、SeaTunnel HOCON 与 6 项确定性静态门禁在同一工作区联动。
        </p>
        <div class="hero-chips">
          <span class="badge badge-brand">LangGraph 状态机</span>
          <span class="badge badge-cyan">Vue Flow DAG</span>
          <span class="badge badge-teal">Monaco HOCON</span>
          <span class="badge badge-amber">Deterministic Gate</span>
          <span
            v-if="chatResponse"
            class="badge"
            :class="isLlmGeneration ? 'badge-teal' : 'badge-outline'"
            :title="
              isLlmGeneration
                ? `候选制品由 ${generationProvider} 生成；门禁仍为确定性校验`
                : '候选制品由确定性规则合成引擎生成（离线可复现）'
            "
          >
            生成引擎：{{ generationProviderLabel }}
          </span>
          <span v-if="generationFallbackNote" class="badge badge-amber">模型降级</span>
          <span v-if="pipeline" class="badge badge-outline">
            Pipeline {{ pipeline.id.slice(0, 8) }}
          </span>
        </div>
      </div>
      <div class="hero-actions">
        <RouterLink to="/datasources" class="btn">数据源资产</RouterLink>
        <RouterLink :to="prepareLink" class="btn btn-primary">审批控制台</RouterLink>
      </div>
    </section>

    <div v-if="!canOperate" class="alert alert-info">
      <svg viewBox="0 0 20 20" aria-hidden="true">
        <path d="M10 9v5m0-8h.01M18 10a8 8 0 1 1-16 0 8 8 0 0 1 16 0Z" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" />
      </svg>
      <span>
        当前为「{{ auth.roleLabel }}」视角。创建 Pipeline、运行/恢复 LangGraph、冻结版本与提交
        Prepare 均需要 MAKER；请在顶部切换至数据工程师 Alice。
      </span>
    </div>

    <div v-if="scenario && activeScenarioPreset" class="scenario-strip">
      <span class="scenario-tag">SCENARIO</span>
      <div>
        <strong>{{ activeScenarioPreset.title }}</strong>
        <p>{{ activeScenarioPreset.detail }}</p>
      </div>
      <button type="button" class="scenario-use" @click="applyScenarioKey(scenario)">
        重新填入预设
      </button>
    </div>

    <div v-if="errorMessage" class="alert alert-danger">
      <svg viewBox="0 0 20 20" aria-hidden="true">
        <path d="M10 6v5m0 3h.01M10 2.5 18 17H2L10 2.5Z" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" />
      </svg>
      <span>{{ errorMessage }}</span>
    </div>

    <div v-if="generationFallbackNote" class="alert alert-warning">
      <svg viewBox="0 0 20 20" aria-hidden="true">
        <path d="M10 3v8m0 3h.01" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" />
        <circle cx="10" cy="10" r="8" fill="none" stroke="currentColor" stroke-width="1.4" />
      </svg>
      <span>
        {{ generationFallbackNote }}；本次候选制品已回退为确定性规则引擎生成，
        门禁、冻结与四眼审批流程不受影响。
      </span>
    </div>

    <div class="studio-workspace">
      <!-- ============================ 左栏：需求与澄清 ============================ -->
      <aside class="studio-col left-col">
        <section class="panel-card card">
          <header class="panel-head">
            <div>
              <p class="panel-kicker">01 · Input</p>
              <h3>需求输入与澄清</h3>
            </div>
            <span class="badge badge-brand">Maker</span>
          </header>

          <div v-if="datasourcesError" class="alert alert-danger compact">
            <span>{{ datasourcesError }}</span>
          </div>
          <div v-if="datasources.length === 0 && !datasourcesLoading" class="inline-empty">
            <strong>尚未接入数据源</strong>
            <p>请先在数据源资产页接入源端与目标端，并完成只读元数据探查。</p>
            <RouterLink to="/datasources" class="btn btn-sm">前往数据源</RouterLink>
          </div>
          <div
            v-else-if="compatibleDatasources.length === 0 && !datasourcesLoading"
            class="inline-empty"
          >
            <strong>暂无 JDBC 数据源</strong>
            <p>
              Studio 当前 HOCON 编译器支持 MySQL / PostgreSQL / Doris / ClickHouse /
              Oracle；文件与 REST 连接器需专用执行器。
            </p>
            <RouterLink to="/datasources" class="btn btn-sm">前往数据源</RouterLink>
          </div>

          <div class="field">
            <label for="studio-name">方案名称</label>
            <input
              id="studio-name"
              v-model="pipelineName"
              class="input"
              type="text"
              maxlength="128"
              placeholder="留空自动生成"
            />
          </div>

          <div class="source-grid">
            <div class="field">
              <label for="studio-source">源端数据源</label>
              <select id="studio-source" v-model="sourceDatasourceId" class="select">
                <option value="">请选择源端</option>
                <option v-for="item in compatibleDatasources" :key="item.id" :value="item.id">
                  {{ item.name }} · {{ DS_TYPE_LABEL[item.ds_type] ?? item.ds_type }}
                </option>
              </select>
              <p v-if="sourceDatasource" class="field-hint">
                {{ DS_TYPE_LABEL[sourceDatasource.ds_type] }} ·
                {{ sourceDatasource.environment }} ·
                {{ sourceDatasource.database_name }}
              </p>
            </div>

            <div class="field">
              <label for="studio-target">目标端数据源</label>
              <select id="studio-target" v-model="targetDatasourceId" class="select">
                <option value="">请选择目标端</option>
                <option
                  v-for="item in compatibleDatasources"
                  :key="item.id"
                  :value="item.id"
                  :disabled="item.id === sourceDatasourceId"
                >
                  {{ item.name }} · {{ DS_TYPE_LABEL[item.ds_type] ?? item.ds_type }}
                </option>
              </select>
              <p v-if="targetDatasource" class="field-hint">
                {{ DS_TYPE_LABEL[targetDatasource.ds_type] }} ·
                {{ targetDatasource.environment }} ·
                {{ targetDatasource.database_name }}
              </p>
            </div>
          </div>

          <div class="field">
            <label for="studio-requirement">自然语言需求</label>
            <textarea
              id="studio-requirement"
              v-model="requirement"
              class="textarea"
              rows="5"
              maxlength="4000"
              placeholder="例如：将 users 与 orders 两表按 user_id 关联，按 order_id 去重保留 updated_at 最新一条，写入 dw_orders_wide；负数金额分流错误表。"
            />
            <div class="requirement-foot">
              <span>LangGraph 会从需求中抽取源表、去重键、Join 与写入模式</span>
              <span>{{ requirement.length }} / 4000</span>
            </div>
          </div>

          <div class="preset-grid">
            <button
              v-for="key in SCENARIO_KEYS"
              :key="key"
              type="button"
              class="preset-card"
              :class="{ active: activeScenario === key }"
              @click="applyScenarioKey(key)"
            >
              <span class="preset-tag">{{ key === 'scenario-1' ? 'S1' : 'S2' }}</span>
              <strong>{{ SCENARIO_PRESETS[key].title.replace(/^场景 [12] · /, '') }}</strong>
              <span>{{ SCENARIO_PRESETS[key].detail }}</span>
            </button>
          </div>

          <button
            type="button"
            class="btn btn-primary generate-button"
            :disabled="isGenerating || !canOperate"
            :title="canOperate ? '创建 Pipeline 并运行 LangGraph' : '需要 MAKER 角色'"
            @click="generatePlan"
          >
            <span v-if="isGenerating" class="mini-spinner light" />
            <svg v-else viewBox="0 0 24 24" aria-hidden="true">
              <path d="M5 12h14m-5-5 5 5-5 5" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" />
            </svg>
            {{ isGenerating ? 'LangGraph 运行中…' : '生成候选方案' }}
          </button>

          <div class="stage-block">
            <p class="stage-title">LangGraph 节点流转</p>
            <ol class="stage-list">
              <li
                v-for="(stage, index) in stageStates"
                :key="stage.key"
                class="stage-item"
                :class="stageClass(stage.status)"
              >
                <span class="stage-index">{{ index + 1 }}</span>
                <div class="stage-copy">
                  <strong>{{ stage.label }}</strong>
                  <span>{{ stage.detail }}</span>
                </div>
                <span class="stage-state">{{ stageLabel(stage.status) }}</span>
              </li>
            </ol>
          </div>
        </section>

        <!-- 澄清表单 -->
        <section
          v-if="isInterrupted && clarificationRequest"
          class="clarify-card card"
        >
          <header class="clarify-head">
            <span class="clarify-icon">
              <svg viewBox="0 0 20 20" aria-hidden="true">
                <path d="M10 6v5m0 3h.01M10 2.5 18 17H2L10 2.5Z" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" />
              </svg>
            </span>
            <div>
              <p class="panel-kicker">INTERRUPTED_CLARIFICATION</p>
              <h3>需要补充结构化参数</h3>
              <p class="clarify-sub">
                LangGraph 已暂停在 Checkpoint。确认后调用
                <code class="code-inline">/resume</code> 从断点恢复。
              </p>
            </div>
            <span class="badge badge-amber">{{ clarificationRequest.reason }}</span>
          </header>

          <div
            v-for="question in clarificationRequest.questions"
            :key="question.question_id"
            class="clarify-question"
          >
            <label :for="`clarify-${question.slot}`">
              {{ question.prompt }}
              <span v-if="question.required" class="required">*</span>
            </label>

            <select
              v-if="question.kind === 'SINGLE_SELECT' && question.options.length > 0"
              :id="`clarify-${question.slot}`"
              class="select"
              :value="answerText(question)"
              @change="onAnswerInput(question.slot, $event)"
            >
              <option value="">请选择…</option>
              <option v-for="option in question.options" :key="option" :value="option">
                {{ option }}
              </option>
            </select>

            <button
              v-else-if="question.kind === 'CONFIRM'"
              type="button"
              class="confirm-toggle"
              :class="{ on: answerBool(question) }"
              @click="toggleConfirm(question)"
            >
              <span class="confirm-track"><span class="confirm-knob" /></span>
              {{ answerBool(question) ? '需要启用去重' : '不需要去重' }}
            </button>

            <input
              v-else
              :id="`clarify-${question.slot}`"
              class="input"
              type="text"
              :value="answerText(question)"
              :placeholder="
                question.slot === 'source_tables' || question.slot === 'dedup_partition_keys'
                  ? '多个值用逗号分隔'
                  : '请输入…'
              "
              @input="onAnswerInput(question.slot, $event)"
            />

            <div v-if="question.options.length > 0 && question.kind === 'TEXT'" class="suggestion-row">
              <button
                v-for="option in question.options.slice(0, 8)"
                :key="option"
                type="button"
                class="suggestion-chip"
                @click="useSuggestion(question, option)"
              >
                {{ option }}
              </button>
            </div>
          </div>

          <div
            v-for="issue in clarificationRequest.gate_errors"
            :key="issue.code"
            class="clarify-gate-issue"
          >
            <span class="badge" :class="severityClass(issue.severity)">{{ issue.code }}</span>
            <span>{{ issue.message }}</span>
          </div>

          <p v-if="clarificationError" class="field-error">{{ clarificationError }}</p>

          <div class="clarify-actions">
            <button
              type="button"
              class="btn btn-primary"
              :disabled="isResuming || !canOperate"
              @click="studio.resumeClarification()"
            >
              <span v-if="isResuming" class="mini-spinner light" />
              {{ isResuming ? '恢复状态机…' : '确认并恢复执行' }}
            </button>
            <button
              type="button"
              class="btn"
              :disabled="isResuming || !canOperate"
              @click="studio.resumeClarification('ABORT')"
            >
              中止本次生成
            </button>
          </div>
        </section>
      </aside>

      <!-- ============================ 中栏：方案审查 ============================ -->
      <main class="studio-col center-col">
        <section class="card dag-card">
          <header class="panel-head compact-head">
            <div>
              <p class="panel-kicker">02 · Topology</p>
              <h3>方案配置与拓扑审查</h3>
            </div>
            <span v-if="dag" class="badge badge-green">DAG 已生成</span>
            <span v-else class="badge badge-slate">等待候选方案</span>
          </header>
          <DagTopologyCanvas :dag="dag" :loading="isGenerating" />
        </section>

        <section class="card review-card">
          <header class="review-head">
            <div class="review-tabs" role="tablist" aria-label="方案制品视图">
              <button
                type="button"
                role="tab"
                :aria-selected="activeTab === 'plan'"
                :class="{ active: activeTab === 'plan' }"
                @click="activeTab = 'plan'"
              >
                EtlPlan
              </button>
              <button
                type="button"
                role="tab"
                :aria-selected="activeTab === 'hocon'"
                :class="{ active: activeTab === 'hocon' }"
                @click="activeTab = 'hocon'"
              >
                SeaTunnel HOCON
              </button>
              <button
                type="button"
                role="tab"
                :aria-selected="activeTab === 'mapping'"
                :class="{ active: activeTab === 'mapping' }"
                @click="activeTab = 'mapping'"
              >
                字段映射与脱敏
                <span v-if="mappingRows.length">{{ mappingRows.length }}</span>
              </button>
              <button
                type="button"
                role="tab"
                :aria-selected="activeTab === 'diff'"
                :class="{ active: activeTab === 'diff' }"
                @click="activeTab = 'diff'"
              >
                版本 Diff
                <span v-if="versions.length">{{ versions.length }}</span>
              </button>
            </div>
            <span class="review-label">{{ selectedTabLabel }}</span>
          </header>

          <!-- EtlPlan -->
          <div v-if="activeTab === 'plan'" class="tab-body">
            <template v-if="candidatePlan">
              <div class="plan-summary">
                <span class="plan-chip">
                  源表 <strong>{{ candidatePlan.source_tables.length }}</strong>
                </span>
                <span class="plan-chip">
                  映射 <strong>{{ candidatePlan.field_mappings.length }}</strong>
                </span>
                <span class="plan-chip">
                  Join <strong>{{ candidatePlan.join_conditions.length }}</strong>
                </span>
                <span class="plan-chip">
                  去重 <strong>{{ dedupSummary }}</strong>
                </span>
                <span class="plan-chip">
                  写入 <strong>{{ candidatePlan.write_mode }}</strong>
                </span>
                <button
                  type="button"
                  class="copy-link"
                  @click="copyText(planJson, 'plan')"
                >
                  {{ copiedKey === 'plan' ? '已复制' : '复制 JSON' }}
                </button>
              </div>
              <pre class="json-view">{{ planJson }}</pre>
              <div class="table-summary">
                <span>目标表 <code>{{ candidatePlan.target_table }}</code></span>
                <span>影子表 <code>{{ candidatePlan.shadow_table }}</code></span>
                <span>错误表 <code>{{ candidatePlan.error_table }}</code></span>
              </div>
            </template>
            <div v-else class="tab-empty">
              <span class="tab-empty-glyph">
                <svg viewBox="0 0 24 24" aria-hidden="true">
                  <path d="M5 4h14v16H5zM8 8h8M8 12h5M8 16h3" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" />
                </svg>
              </span>
              <strong>尚未生成 EtlPlan</strong>
              <p>填写需求并点击“生成候选方案”，或先完成左侧澄清表单。</p>
            </div>
          </div>

          <!-- HOCON -->
          <div v-else-if="activeTab === 'hocon'" class="tab-body">
            <div v-if="candidatePlan" class="hocon-summary">
              <span class="badge badge-teal">只读预览</span>
              <span class="badge badge-green">凭据零明文</span>
              <span class="hocon-note">
                仅保留 <code>${SECRET_SOURCE_PASSWORD}</code> /
                <code>${SECRET_TARGET_PASSWORD}</code> 占位符
              </span>
            </div>
            <HoconDiffViewer
              mode="single"
              :original="hoconText"
              :modified="hoconText"
              height="380px"
              :empty-text="'生成候选方案后，这里会展示 SeaTunnel HOCON 高亮文本'"
            />
          </div>

          <!-- Mapping -->
          <div v-else-if="activeTab === 'mapping'" class="tab-body">
            <template v-if="candidatePlan">
              <div class="mapping-summary">
                <div class="mapping-stat">
                  <span>主键</span>
                  <strong>{{ candidatePlan.primary_keys.join(', ') || '未声明' }}</strong>
                </div>
                <div class="mapping-stat">
                  <span>去重策略</span>
                  <strong>{{ dedupSummary }}</strong>
                </div>
                <div class="mapping-stat">
                  <span>PII 豁免</span>
                  <strong>{{ candidatePlan.pii_waivers.length }} 项</strong>
                </div>
                <div class="mapping-stat">
                  <span>质量规则</span>
                  <strong>
                    {{ qualityRuleCount === null ? '—' : `${qualityRuleCount} 条` }}
                  </strong>
                </div>
              </div>
              <div class="data-table-wrap mapping-table-wrap">
                <table class="data-table mapping-table">
                  <thead>
                    <tr>
                      <th>源字段</th>
                      <th>目标字段</th>
                      <th>类型转换</th>
                      <th>脱敏策略</th>
                      <th>脱敏后示例</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr v-for="row in mappingRows" :key="row.key">
                      <td><code class="column-code">{{ row.source }}</code></td>
                      <td><code class="column-code target">{{ row.target }}</code></td>
                      <td><span class="cast-chip">{{ row.cast }}</span></td>
                      <td>
                        <span class="badge" :class="row.piiMeta.badge">
                          {{ row.piiMeta.label }}
                        </span>
                      </td>
                      <td>
                        <mark v-if="row.pii !== 'NONE'" class="masked">
                          {{ row.piiMeta.example }}
                        </mark>
                        <span v-else class="muted">原文直通</span>
                      </td>
                    </tr>
                  </tbody>
                </table>
              </div>
              <p class="mapping-foot">
                脱敏 SQL 由 <code>pii_transform</code> 确定性编译；凭据列不会进入任何样本或 HOCON 明文。
              </p>
            </template>
            <div v-else class="tab-empty">
              <strong>尚无字段映射</strong>
              <p>候选 EtlPlan 生成后，这里展示源字段 → 目标字段、类型转换与 PII 脱敏前后对照。</p>
            </div>
          </div>

          <!-- Version Diff -->
          <div v-else class="tab-body diff-body">
            <div class="diff-toolbar">
              <div class="diff-select">
                <label for="diff-v1">基线版本</label>
                <select id="diff-v1" v-model="selectedV1" class="select">
                  <option value="">请选择</option>
                  <option v-for="option in versionOptions" :key="option.id" :value="option.id">
                    {{ option.label }}
                  </option>
                </select>
              </div>
              <span class="diff-arrow">→</span>
              <div class="diff-select">
                <label for="diff-v2">目标版本</label>
                <select id="diff-v2" v-model="selectedV2" class="select">
                  <option value="">请选择</option>
                  <option v-for="option in versionOptions" :key="option.id" :value="option.id">
                    {{ option.label }}
                  </option>
                </select>
              </div>
              <button
                type="button"
                class="btn btn-sm"
                :disabled="diffLoading || !selectedV1 || !selectedV2 || selectedV1 === selectedV2"
                @click="studio.loadDiff(selectedV1, selectedV2)"
              >
                {{ diffLoading ? '对比中…' : '重新对比' }}
              </button>
            </div>

            <div v-if="versionsLoading" class="diff-loading">
              <span class="mini-spinner" /> 正在加载版本列表…
            </div>
            <div v-else-if="versionsError" class="alert alert-danger compact">
              <span>{{ versionsError }}</span>
            </div>
            <div v-else-if="versions.length < 2" class="tab-empty small-empty">
              <strong>至少需要两个不可变版本</strong>
              <p>
                当前已冻结 {{ versions.length }} 个版本。修改需求并重新冻结后，即可进行 HOCON
                与字段映射的双栏 Diff。
              </p>
            </div>
            <template v-else>
              <div v-if="diffError" class="alert alert-danger compact">
                <span>{{ diffError }}</span>
              </div>
              <div v-if="diffResult" class="diff-metrics">
                <span class="diff-metric added">新增字段 +{{ diffResult.schema_mapping.added.length }}</span>
                <span class="diff-metric removed">删除字段 −{{ diffResult.schema_mapping.removed.length }}</span>
                <span class="diff-metric changed">变更字段 {{ diffResult.schema_mapping.changed.length }}</span>
                <span class="diff-metric quality">
                  质量规则变更
                  {{
                    diffResult.quality_rules.added.length +
                    diffResult.quality_rules.removed.length +
                    diffResult.quality_rules.changed.length
                  }}
                </span>
                <span v-if="diffResult.hocon_identical" class="badge badge-green">
                  HOCON 完全一致
                </span>
              </div>
              <HoconDiffViewer
                v-if="diffResult"
                mode="diff"
                :original="diffOriginalHocon"
                :modified="diffModifiedHocon"
                height="360px"
                :loading="diffLoading"
                empty-text="版本详情尚未加载"
              />
              <div v-else-if="showDiffPlaceholder" class="tab-empty small-empty">
                <strong>选择两个版本开始对比</strong>
                <p>Diff 会同时展示 HOCON 双栏差异、字段映射变更与质量规则变更。</p>
              </div>
            </template>
          </div>
        </section>
      </main>

      <!-- ============================ 右栏：门禁与冻结 ============================ -->
      <aside class="studio-col right-col">
        <section class="card gate-card">
          <header class="panel-head">
            <div>
              <p class="panel-kicker">03 · Gate & Freeze</p>
              <h3>门禁校验与审批提交</h3>
            </div>
            <span class="gate-banner" :class="`gate-banner-${gateBannerStatus.toLowerCase()}`">
              {{ gateBannerStatus }}
            </span>
          </header>

          <div class="gate-grid">
            <article
              v-for="check in gateChecks"
              :key="check.key"
              class="gate-item"
              :class="gateClass(check.status)"
            >
              <button
                type="button"
                class="gate-row"
                :aria-expanded="openGateKey === check.key"
                @click="toggleGateDetail(check.key)"
              >
                <span class="gate-icon">
                  <svg v-if="check.status === 'PASSED'" viewBox="0 0 20 20" aria-hidden="true">
                    <path d="m5 10.5 3 3 7-7" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" />
                  </svg>
                  <svg v-else-if="check.status === 'FAILED'" viewBox="0 0 20 20" aria-hidden="true">
                    <path d="m6 6 8 8m0-8-8 8" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" />
                  </svg>
                  <svg v-else viewBox="0 0 20 20" aria-hidden="true">
                    <path d="M10 6v4m0 3h.01M18 10a8 8 0 1 1-16 0 8 8 0 0 1 16 0Z" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" />
                  </svg>
                </span>
                <span class="gate-copy">
                  <strong>{{ check.label }}</strong>
                  <span>{{ check.description }}</span>
                </span>
                <span class="gate-state">{{ gateLabel(check.status) }}</span>
                <span v-if="check.issues.length" class="gate-count">{{ check.issues.length }}</span>
              </button>
              <div v-if="openGateKey === check.key && check.issues.length" class="gate-issues">
                <p v-for="issue in check.issues" :key="`${issue.code}-${issue.location}`">
                  <span class="badge" :class="severityClass(issue.severity)">{{ issue.code }}</span>
                  <span>{{ issue.message }}</span>
                  <code v-if="issue.location">{{ issue.location }}</code>
                </p>
              </div>
            </article>
          </div>

          <div v-if="unmatchedGateIssues.length" class="unmatched-issues">
            <p class="unmatched-title">其他门禁提示 · {{ unmatchedGateIssues.length }}</p>
            <p v-for="issue in unmatchedGateIssues" :key="issue.code">
              <span class="badge badge-slate">{{ issue.code }}</span>
              {{ issue.message }}
            </p>
          </div>

          <div class="gate-foot">
            <span class="gate-issue-total">
              共 {{ gateIssueCount }} 条问题
              <template v-if="gateReport?.ast_digest">
                · AST <code>{{ gateReport.ast_digest.slice(0, 10) }}…</code>
              </template>
            </span>
            <button
              v-if="gateReport && !gateReport.passed && gateReport.can_auto_repair"
              type="button"
              class="btn btn-sm"
              :disabled="isResuming || !canOperate"
              @click="runAutoRepair"
            >
              {{ isResuming ? '修复中…' : '请求自动修复' }}
            </button>
          </div>

          <button
            type="button"
            class="btn btn-primary freeze-button"
            :disabled="!canFreeze || !canOperate"
            :title="
              canFreeze
                ? '计算 Canonical JSON SHA256 并冻结不可变版本'
                : '6 项门禁全部 PASSED 后才允许冻结'
            "
            @click="runFreeze"
          >
            <span v-if="isFreezing" class="mini-spinner light" />
            <svg v-else viewBox="0 0 24 24" aria-hidden="true">
              <path d="M12 3v18M3 12h18M6 6l12 12M18 6 6 18" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" />
            </svg>
            {{ isFreezing ? '正在冻结…' : '冻结生成不可变版本 (SHA256)' }}
          </button>

          <div v-if="freezeResult" class="freeze-result">
            <div class="freeze-result-head">
              <span class="badge badge-green">VERSION FROZEN</span>
              <span class="freeze-version">v{{ freezeResult.version_no }}</span>
            </div>
            <p class="fingerprint-label">version_sha256</p>
            <code class="fingerprint">{{ freezeResult.version_sha256 }}</code>
            <div class="freeze-meta">
              <span>ledger seq <strong>#{{ freezeResult.ledger_seq_no }}</strong></span>
              <span>ledger hash <code>{{ freezeResult.ledger_hash.slice(0, 12) }}…</code></span>
            </div>
            <button
              type="button"
              class="copy-link"
              @click="copyText(freezeResult.version_sha256, 'sha')"
            >
              {{ copiedKey === 'sha' ? '已复制 SHA256' : '复制完整指纹' }}
            </button>
          </div>

          <div v-else-if="frozenVersionSha" class="freeze-preview">
            <p class="fingerprint-label">最近冻结版本</p>
            <code class="fingerprint">{{ frozenVersionSha }}</code>
          </div>

          <div v-else class="freeze-placeholder">
            <span class="lock-glyph">
              <svg viewBox="0 0 20 20" aria-hidden="true">
                <path d="M6 9V7a4 4 0 0 1 8 0v2m-9 0h10v7H5V9Z" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round" />
              </svg>
            </span>
            <p>门禁全部 PASSED 后，冻结为不可变 PipelineVersion 并写入证据账本。</p>
          </div>

          <button
            type="button"
            class="btn prepare-button"
            :disabled="!canPrepare || !canOperate"
            :title="
              canPrepare
                ? '提交 Prepare 审批申请，进入四眼审批'
                : '请先冻结不可变版本'
            "
            @click="runPrepare"
          >
            <span v-if="isPreparing" class="mini-spinner" />
            {{ isPreparing ? '提交中…' : '提交 Prepare 审批申请' }}
          </button>

          <div v-if="preparation" class="prepare-result">
            <span class="badge badge-amber">FROZEN_PENDING_APPROVAL</span>
            <p>
              准备单 <code>{{ preparation.id.slice(0, 8) }}…</code> 已生成，风险等级
              <strong>{{ preparation.pdp_risk_level }}</strong>。
            </p>
            <RouterLink :to="prepareLink" class="prepare-link">
              前往审批控制台 →
            </RouterLink>
          </div>

          <p v-else-if="freezeResult" class="prepare-hint">
            版本已冻结，可提交 Prepare 生成准备单并进入四眼审批。
          </p>
        </section>

        <section class="card safety-card">
          <header>
            <span class="safety-icon">
              <svg viewBox="0 0 20 20" aria-hidden="true">
                <path d="M10 2.5 17 6v4.5c0 4-2.8 6.7-7 8-4.2-1.3-7-4-7-8V6l7-3.5Z" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round" />
                <path d="m7 10 2 2 4-4" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" />
              </svg>
            </span>
            <div>
              <strong>冻结即不可变</strong>
              <p>版本指纹覆盖 EtlPlan / HOCON / 质量契约 / 监督预算 / Schema 映射。</p>
            </div>
          </header>
          <ul>
            <li>Canonical JSON SHA256 冻结</li>
            <li>证据账本链式哈希 + Ed25519</li>
            <li>Prepare 阶段零外部副作用</li>
            <li>四眼审批全部在提交后执行</li>
          </ul>
        </section>
      </aside>
    </div>
  </div>
</template>

<style scoped>
.studio-page {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.studio-hero {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 22px;
  padding: 20px 22px;
  background: linear-gradient(120deg, #ffffff 0%, #fbfbff 55%, #f4f5ff 100%);
}

.hero-copy {
  max-width: 900px;
}

.studio-hero h2 {
  margin: 0 0 5px;
  font-size: 20px;
  font-weight: 800;
  letter-spacing: -0.02em;
  color: var(--ink-900);
}

.hero-sub {
  margin: 0;
  font-size: 12px;
  line-height: 1.65;
  color: var(--slate-600);
}

.hero-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 5px;
  margin-top: 10px;
}

.hero-actions {
  display: flex;
  gap: 8px;
  flex: none;
  padding-top: 4px;
}

.scenario-strip {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 9px 13px;
  border: 1px solid #c7d2fe;
  border-radius: 11px;
  background: linear-gradient(120deg, #eef2ff, #f5f3ff);
}

.scenario-strip > div {
  flex: 1;
  min-width: 0;
}

.scenario-strip strong {
  font-size: 11.5px;
  color: var(--ink-900);
}

.scenario-strip p {
  margin: 1px 0 0;
  font-size: 10px;
  color: var(--slate-600);
}

.scenario-tag {
  font-family: var(--font-mono);
  font-size: 8.5px;
  font-weight: 800;
  letter-spacing: 0.08em;
  color: #fff;
  background: var(--brand);
  padding: 3px 7px;
  border-radius: 5px;
}

.scenario-use {
  border: 1px solid #c7d2fe;
  border-radius: 7px;
  background: #fff;
  color: var(--brand-600);
  font-size: 10px;
  font-weight: 700;
  padding: 4px 9px;
  cursor: pointer;
  white-space: nowrap;
}

.studio-workspace {
  display: grid;
  grid-template-columns: 330px minmax(0, 1fr) 358px;
  gap: 12px;
  align-items: start;
}

.studio-col {
  display: flex;
  flex-direction: column;
  gap: 12px;
  min-width: 0;
}

.panel-card {
  padding: 14px 15px;
}

.panel-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 8px;
  margin-bottom: 11px;
}

.panel-kicker {
  margin: 0 0 2px;
  font-size: 8.5px;
  font-weight: 800;
  letter-spacing: 0.12em;
  text-transform: uppercase;
  color: var(--brand);
}

.panel-head h3 {
  margin: 0;
  font-size: 13px;
  font-weight: 800;
  color: var(--ink-900);
}

.compact-head {
  margin-bottom: 9px;
}

.source-grid {
  display: grid;
  grid-template-columns: 1fr;
  gap: 9px;
}

.field {
  margin-bottom: 9px;
}

.field:last-child {
  margin-bottom: 0;
}

.generate-button {
  width: 100%;
  margin-top: 2px;
}

.mini-spinner {
  width: 11px;
  height: 11px;
  border: 2px solid #c7d2fe;
  border-top-color: var(--brand);
  border-radius: 50%;
  animation: studio-spin 0.8s linear infinite;
  flex: none;
}

.mini-spinner.light {
  border-color: rgba(255, 255, 255, 0.45);
  border-top-color: #fff;
}

.preset-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 6px;
  margin: 4px 0 10px;
}

.preset-card {
  position: relative;
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 2px;
  padding: 8px 9px;
  border: 1px solid var(--slate-200);
  border-radius: 9px;
  background: var(--slate-50);
  text-align: left;
  cursor: pointer;
  transition:
    border-color 0.15s ease,
    background 0.15s ease;
}

.preset-card:hover,
.preset-card.active {
  border-color: #c7d2fe;
  background: #f8f9ff;
}

.preset-card strong {
  font-size: 10px;
  color: var(--ink-800);
}

.preset-card > span:last-child {
  font-size: 8.5px;
  line-height: 1.4;
  color: var(--slate-500);
}

.preset-tag {
  font-family: var(--font-mono);
  font-size: 7.5px;
  font-weight: 800;
  color: var(--brand-600);
  background: var(--brand-soft);
  border-radius: 3px;
  padding: 0 4px;
}

.requirement-foot {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin-top: 4px;
  font-size: 8.5px;
  color: var(--slate-400);
}

.stage-block {
  margin-top: 13px;
  padding-top: 11px;
  border-top: 1px dashed var(--slate-200);
}

.stage-title {
  margin: 0 0 7px;
  font-size: 9px;
  font-weight: 800;
  letter-spacing: 0.06em;
  text-transform: uppercase;
  color: var(--slate-500);
}

.stage-list {
  display: flex;
  flex-direction: column;
  gap: 3px;
  margin: 0;
  padding: 0;
  list-style: none;
}

.stage-item {
  display: flex;
  align-items: center;
  gap: 7px;
  padding: 5px 7px;
  border-radius: 7px;
  background: var(--slate-50);
  border: 1px solid transparent;
}

.stage-item.stage-active {
  border-color: #c7d2fe;
  background: #f8f9ff;
}

.stage-item.stage-done {
  background: #f0fdf4;
}

.stage-item.stage-failed {
  background: #fef2f2;
}

.stage-index {
  display: grid;
  place-items: center;
  width: 18px;
  height: 18px;
  flex: none;
  border-radius: 5px;
  font-family: var(--font-mono);
  font-size: 8px;
  font-weight: 800;
  color: var(--slate-500);
  background: #fff;
  border: 1px solid var(--slate-200);
}

.stage-active .stage-index {
  color: var(--brand-600);
  border-color: #c7d2fe;
}

.stage-done .stage-index {
  color: #15803d;
  border-color: #bbf7d0;
}

.stage-failed .stage-index {
  color: #b91c1c;
  border-color: #fecaca;
}

.stage-copy {
  display: flex;
  flex-direction: column;
  min-width: 0;
  line-height: 1.25;
}

.stage-copy strong {
  font-size: 9.5px;
  color: var(--ink-800);
}

.stage-copy span {
  overflow: hidden;
  font-size: 8px;
  color: var(--slate-500);
  text-overflow: ellipsis;
  white-space: nowrap;
}

.stage-state {
  margin-left: auto;
  font-size: 7.5px;
  font-weight: 700;
  color: var(--slate-400);
  white-space: nowrap;
}

.stage-active .stage-state {
  color: var(--brand-600);
}

.stage-done .stage-state {
  color: #15803d;
}

.stage-failed .stage-state {
  color: #b91c1c;
}

/* ------------------------------------------------------------------ clarify */
.clarify-card {
  padding: 14px 15px;
  border-color: #fde68a;
  background: linear-gradient(160deg, #fffdf6, #fffaf0);
}

.clarify-head {
  display: flex;
  align-items: flex-start;
  gap: 8px;
  margin-bottom: 10px;
}

.clarify-icon {
  display: grid;
  place-items: center;
  width: 27px;
  height: 27px;
  flex: none;
  border-radius: 8px;
  background: #fef3c7;
  color: #b45309;
}

.clarify-icon svg {
  width: 15px;
  height: 15px;
}

.clarify-head > div {
  min-width: 0;
  flex: 1;
}

.clarify-head h3 {
  margin: 0;
  font-size: 12px;
  font-weight: 800;
  color: var(--ink-900);
}

.clarify-sub {
  margin: 2px 0 0;
  font-size: 9.5px;
  line-height: 1.45;
  color: var(--slate-500);
}

.clarify-question {
  display: flex;
  flex-direction: column;
  gap: 4px;
  margin-bottom: 9px;
}

.clarify-question > label {
  font-size: 10px;
  font-weight: 700;
  color: var(--slate-600);
}

.required {
  color: var(--red);
}

.confirm-toggle {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  padding: 5px 8px;
  border: 1px solid var(--slate-200);
  border-radius: 8px;
  background: #fff;
  font-size: 10px;
  color: var(--slate-600);
  cursor: pointer;
  text-align: left;
}

.confirm-track {
  position: relative;
  width: 26px;
  height: 14px;
  border-radius: 999px;
  background: var(--slate-300);
  transition: background 0.15s ease;
}

.confirm-knob {
  position: absolute;
  top: 2px;
  left: 2px;
  width: 10px;
  height: 10px;
  border-radius: 50%;
  background: #fff;
  transition: transform 0.15s ease;
}

.confirm-toggle.on .confirm-track {
  background: var(--brand);
}

.confirm-toggle.on .confirm-knob {
  transform: translateX(12px);
}

.suggestion-row {
  display: flex;
  flex-wrap: wrap;
  gap: 3px;
}

.suggestion-chip {
  border: 1px solid var(--slate-200);
  border-radius: 999px;
  background: #fff;
  color: var(--slate-600);
  font-size: 8.5px;
  padding: 2px 6px;
  cursor: pointer;
}

.suggestion-chip:hover {
  border-color: #c7d2fe;
  color: var(--brand-600);
  background: var(--brand-soft);
}

.clarify-gate-issue {
  display: flex;
  align-items: flex-start;
  gap: 5px;
  margin-bottom: 5px;
  font-size: 9px;
  color: #b45309;
}

.clarify-actions {
  display: flex;
  gap: 6px;
  flex-wrap: wrap;
  margin-top: 10px;
}

.clarify-actions .btn {
  flex: 1;
}

/* ----------------------------------------------------------------- dag/tabs */
.dag-card {
  padding: 13px 14px;
}

.review-card {
  overflow: hidden;
}

.review-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 9px 12px;
  border-bottom: 1px solid var(--border);
  background: linear-gradient(120deg, #fff, #fbfcff);
  flex-wrap: wrap;
}

.review-tabs {
  display: flex;
  align-items: center;
  gap: 2px;
  flex-wrap: wrap;
}

.review-tabs button {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  border: 1px solid transparent;
  border-radius: 7px;
  background: transparent;
  color: var(--slate-500);
  font-size: 10px;
  font-weight: 700;
  padding: 5px 8px;
  cursor: pointer;
}

.review-tabs button:hover {
  background: var(--slate-100);
}

.review-tabs button.active {
  background: var(--brand-soft);
  border-color: #c7d2fe;
  color: var(--brand-600);
}

.review-tabs button span {
  font-size: 8px;
  background: #fff;
  border-radius: 999px;
  padding: 0 4px;
  color: var(--slate-500);
}

.review-tabs button.active span {
  color: var(--brand-600);
}

.review-label {
  font-family: var(--font-mono);
  font-size: 8.5px;
  color: var(--slate-400);
}

.tab-body {
  padding: 12px 13px 14px;
  min-height: 260px;
}

.plan-summary {
  display: flex;
  align-items: center;
  gap: 5px;
  flex-wrap: wrap;
  margin-bottom: 8px;
}

.plan-chip {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 3px 7px;
  border: 1px solid var(--slate-200);
  border-radius: 6px;
  background: var(--slate-50);
  font-size: 9px;
  color: var(--slate-500);
}

.plan-chip strong {
  color: var(--ink-800);
  font-weight: 700;
}

.copy-link {
  margin-left: auto;
  border: none;
  background: transparent;
  color: var(--brand-600);
  font-size: 9px;
  font-weight: 700;
  cursor: pointer;
  padding: 2px 4px;
}

.copy-link:hover {
  text-decoration: underline;
}

.json-view {
  max-height: 420px;
  margin: 0;
  overflow: auto;
  padding: 11px 13px;
  border: 1px solid var(--border);
  border-radius: 9px;
  background: #fbfcff;
  font-family: var(--font-mono);
  font-size: 9.5px;
  line-height: 1.6;
  color: #334155;
}

.table-summary {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  margin-top: 8px;
  font-size: 9px;
  color: var(--slate-500);
}

.table-summary code {
  font-size: 9px;
  color: var(--brand-600);
  background: var(--brand-soft);
  border-radius: 3px;
  padding: 0 3px;
}

.hocon-summary {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
  margin-bottom: 7px;
}

.hocon-note {
  font-size: 8.5px;
  color: var(--slate-500);
}

.hocon-note code {
  font-size: 8.5px;
  color: #b45309;
  background: #fef3c7;
  border-radius: 3px;
  padding: 0 3px;
}

.mapping-summary {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 6px;
  margin-bottom: 9px;
}

.mapping-stat {
  display: flex;
  flex-direction: column;
  gap: 1px;
  padding: 6px 8px;
  border: 1px solid var(--border);
  border-radius: 7px;
  background: var(--slate-50);
}

.mapping-stat span {
  font-size: 8px;
  font-weight: 700;
  letter-spacing: 0.04em;
  text-transform: uppercase;
  color: var(--slate-400);
}

.mapping-stat strong {
  overflow: hidden;
  font-size: 9.5px;
  color: var(--ink-800);
  text-overflow: ellipsis;
  white-space: nowrap;
}

.mapping-table-wrap {
  max-height: 370px;
}

.mapping-table td {
  white-space: nowrap;
}

.column-code {
  font-family: var(--font-mono);
  font-size: 9px;
  color: var(--ink-700);
  background: var(--slate-50);
  border: 1px solid var(--slate-200);
  border-radius: 4px;
  padding: 1px 4px;
}

.column-code.target {
  color: var(--brand-600);
  background: var(--brand-soft);
  border-color: #dbe2ff;
}

.cast-chip {
  font-family: var(--font-mono);
  font-size: 8.5px;
  color: var(--slate-500);
}

.mapping-foot {
  margin: 8px 0 0;
  font-size: 8.5px;
  line-height: 1.5;
  color: var(--slate-500);
}

.mapping-foot code {
  font-size: 8.5px;
  color: var(--brand-600);
}

/* -------------------------------------------------------------------- diff */
.diff-toolbar {
  display: flex;
  align-items: flex-end;
  gap: 7px;
  flex-wrap: wrap;
  margin-bottom: 9px;
}

.diff-select {
  display: flex;
  flex-direction: column;
  gap: 3px;
  flex: 1 1 170px;
}

.diff-select label {
  font-size: 8.5px;
  font-weight: 700;
  color: var(--slate-500);
}

.diff-select .select {
  padding: 5px 7px;
  font-size: 10px;
}

.diff-arrow {
  padding-bottom: 7px;
  color: var(--slate-400);
  font-size: 12px;
}

.diff-metrics {
  display: flex;
  flex-wrap: wrap;
  gap: 5px;
  margin-bottom: 8px;
}

.diff-metric {
  font-size: 8.5px;
  font-weight: 700;
  padding: 2px 6px;
  border-radius: 4px;
}

.diff-metric.added {
  color: #15803d;
  background: #dcfce7;
}

.diff-metric.removed {
  color: #b91c1c;
  background: #fee2e2;
}

.diff-metric.changed {
  color: #b45309;
  background: #fef3c7;
}

.diff-metric.quality {
  color: #4338ca;
  background: var(--brand-soft);
}

.diff-loading {
  display: flex;
  align-items: center;
  gap: 7px;
  padding: 22px;
  justify-content: center;
  font-size: 10px;
  color: var(--slate-500);
}

/* ----------------------------------------------------------------- gate */
.gate-card {
  padding: 14px 15px;
}

.gate-banner {
  padding: 2px 8px;
  border-radius: 999px;
  font-family: var(--font-mono);
  font-size: 8.5px;
  font-weight: 800;
  letter-spacing: 0.04em;
}

.gate-banner-passed {
  color: #15803d;
  background: #dcfce7;
}

.gate-banner-failed {
  color: #b91c1c;
  background: #fee2e2;
}

.gate-banner-pending {
  color: var(--slate-500);
  background: var(--slate-100);
}

.gate-grid {
  display: flex;
  flex-direction: column;
  gap: 3px;
}

.gate-item {
  border: 1px solid transparent;
  border-radius: 8px;
  overflow: hidden;
}

.gate-item.gate-passed {
  background: #f0fdf4;
}

.gate-item.gate-failed {
  background: #fef2f2;
}

.gate-item.gate-warning {
  background: #fffbeb;
}

.gate-item.gate-pending {
  background: var(--slate-50);
}

.gate-row {
  display: flex;
  align-items: center;
  gap: 6px;
  width: 100%;
  padding: 6px 8px;
  border: none;
  background: transparent;
  cursor: pointer;
  text-align: left;
}

.gate-icon {
  display: grid;
  place-items: center;
  width: 17px;
  height: 17px;
  flex: none;
  border-radius: 50%;
  background: #fff;
  color: #15803d;
}

.gate-failed .gate-icon {
  color: #b91c1c;
}

.gate-warning .gate-icon {
  color: #b45309;
}

.gate-pending .gate-icon {
  color: var(--slate-400);
}

.gate-icon svg {
  width: 11px;
  height: 11px;
}

.gate-copy {
  display: flex;
  flex-direction: column;
  min-width: 0;
  line-height: 1.25;
}

.gate-copy strong {
  font-size: 9.5px;
  color: var(--ink-800);
}

.gate-copy span {
  overflow: hidden;
  font-size: 7.8px;
  color: var(--slate-500);
  text-overflow: ellipsis;
  white-space: nowrap;
}

.gate-state {
  margin-left: auto;
  font-family: var(--font-mono);
  font-size: 7.5px;
  font-weight: 700;
  color: var(--slate-400);
}

.gate-passed .gate-state {
  color: #15803d;
}

.gate-failed .gate-state {
  color: #b91c1c;
}

.gate-warning .gate-state {
  color: #b45309;
}

.gate-count {
  display: inline-grid;
  place-items: center;
  min-width: 14px;
  height: 14px;
  padding: 0 3px;
  border-radius: 999px;
  background: rgba(15, 23, 42, 0.08);
  font-size: 7.5px;
  font-weight: 800;
  color: var(--slate-600);
}

.gate-issues {
  display: flex;
  flex-direction: column;
  gap: 4px;
  padding: 0 8px 7px 31px;
}

.gate-issues p {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 4px;
  margin: 0;
  font-size: 8px;
  line-height: 1.45;
  color: var(--slate-600);
}

.gate-issues code {
  font-size: 7.5px;
  color: var(--slate-400);
}

.severity-p0,
.severity-error {
  background: #fee2e2 !important;
  color: #b91c1c !important;
}

.severity-warn {
  background: #fef3c7 !important;
  color: #b45309 !important;
}

.unmatched-issues {
  margin-top: 7px;
  padding: 7px 8px;
  border: 1px dashed var(--slate-200);
  border-radius: 7px;
  background: var(--slate-50);
}

.unmatched-title {
  margin: 0 0 3px;
  font-size: 8px;
  font-weight: 800;
  color: var(--slate-500);
}

.unmatched-issues p {
  display: flex;
  align-items: flex-start;
  gap: 4px;
  margin: 2px 0 0;
  font-size: 8px;
  line-height: 1.4;
  color: var(--slate-600);
}

.gate-foot {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
  flex-wrap: wrap;
  margin-top: 8px;
  padding-top: 8px;
  border-top: 1px dashed var(--slate-200);
}

.gate-issue-total {
  font-size: 8px;
  color: var(--slate-400);
}

.gate-issue-total code {
  font-size: 8px;
  color: var(--slate-500);
}

.freeze-button,
.prepare-button {
  width: 100%;
  margin-top: 9px;
}

.freeze-button svg {
  width: 13px;
  height: 13px;
}

.freeze-result {
  margin-top: 10px;
  padding: 10px;
  border: 1px solid #bbf7d0;
  border-radius: 9px;
  background: linear-gradient(160deg, #f0fdf4, #f7fefb);
}

.freeze-result-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
}

.freeze-version {
  font-family: var(--font-mono);
  font-size: 10px;
  font-weight: 800;
  color: #15803d;
}

.fingerprint-label {
  margin: 7px 0 3px;
  font-size: 8px;
  font-weight: 700;
  letter-spacing: 0.06em;
  text-transform: uppercase;
  color: var(--slate-400);
}

.fingerprint {
  display: block;
  padding: 5px 7px;
  border: 1px solid #bbf7d0;
  border-radius: 6px;
  background: #fff;
  font-family: var(--font-mono);
  font-size: 8.5px;
  line-height: 1.5;
  color: #115e59;
  word-break: break-all;
}

.freeze-meta {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-top: 5px;
  font-size: 8px;
  color: var(--slate-500);
}

.freeze-meta code {
  font-size: 8px;
  color: var(--slate-600);
}

.freeze-result .copy-link {
  margin: 5px 0 0;
  padding: 0;
  font-size: 8.5px;
}

.freeze-preview {
  margin-top: 9px;
  padding: 8px 9px;
  border: 1px solid var(--slate-200);
  border-radius: 8px;
  background: var(--slate-50);
}

.freeze-placeholder {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-top: 9px;
  padding: 8px 9px;
  border: 1px dashed var(--slate-200);
  border-radius: 8px;
  background: var(--slate-50);
}

.freeze-placeholder p {
  margin: 0;
  font-size: 8.5px;
  line-height: 1.45;
  color: var(--slate-500);
}

.lock-glyph {
  display: grid;
  place-items: center;
  width: 24px;
  height: 24px;
  flex: none;
  border-radius: 7px;
  background: #fff;
  color: var(--slate-400);
}

.lock-glyph svg {
  width: 13px;
  height: 13px;
}

.prepare-result {
  margin-top: 9px;
  padding: 9px;
  border: 1px solid #fde68a;
  border-radius: 8px;
  background: #fffbeb;
}

.prepare-result p {
  margin: 4px 0 0;
  font-size: 8.5px;
  line-height: 1.45;
  color: #92400e;
}

.prepare-result code {
  font-size: 8.5px;
}

.prepare-link {
  display: inline-block;
  margin-top: 4px;
  font-size: 8.5px;
  font-weight: 700;
  color: #b45309;
}

.prepare-hint {
  margin: 6px 0 0;
  font-size: 8.5px;
  color: var(--slate-400);
}

.safety-card {
  padding: 13px 14px;
  background: linear-gradient(160deg, #f8faff, #f3f5ff);
  border-color: #dbe2ff;
}

.safety-card header {
  display: flex;
  align-items: flex-start;
  gap: 7px;
}

.safety-icon {
  display: grid;
  place-items: center;
  width: 26px;
  height: 26px;
  flex: none;
  border-radius: 8px;
  background: #fff;
  color: #0f766e;
}

.safety-icon svg {
  width: 14px;
  height: 14px;
}

.safety-card strong {
  font-size: 10px;
  color: var(--ink-800);
}

.safety-card p {
  margin: 2px 0 0;
  font-size: 8.5px;
  line-height: 1.45;
  color: var(--slate-500);
}

.safety-card ul {
  display: grid;
  gap: 3px;
  margin: 8px 0 0;
  padding: 0;
  list-style: none;
}

.safety-card li {
  position: relative;
  padding-left: 9px;
  font-size: 8.5px;
  color: var(--slate-600);
}

.safety-card li::before {
  content: '';
  position: absolute;
  left: 0;
  top: 5px;
  width: 3px;
  height: 3px;
  border-radius: 50%;
  background: #6366f1;
}

/* ------------------------------------------------------------------ misc */
.tab-empty {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 5px;
  min-height: 230px;
  padding: 20px;
  text-align: center;
  color: var(--slate-500);
}

.tab-empty strong {
  font-size: 11.5px;
  color: var(--ink-800);
}

.tab-empty p {
  max-width: 44ch;
  margin: 0;
  font-size: 9.5px;
  line-height: 1.55;
}

.tab-empty-glyph {
  display: grid;
  place-items: center;
  width: 38px;
  height: 38px;
  border-radius: 10px;
  background: var(--brand-soft);
  color: var(--brand-600);
}

.tab-empty-glyph svg {
  width: 20px;
  height: 20px;
}

.small-empty {
  min-height: 150px;
}

.inline-empty {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 4px;
  margin-bottom: 9px;
  padding: 8px 9px;
  border: 1px dashed var(--slate-200);
  border-radius: 8px;
  background: var(--slate-50);
}

.inline-empty strong {
  font-size: 9.5px;
  color: var(--ink-800);
}

.inline-empty p {
  margin: 0;
  font-size: 8.5px;
  line-height: 1.45;
  color: var(--slate-500);
}

.alert.compact {
  padding: 7px 9px;
  font-size: 9.5px;
  margin-bottom: 8px;
}

.muted {
  color: var(--slate-300);
}

@keyframes studio-spin {
  to {
    transform: rotate(360deg);
  }
}

@media (max-width: 1420px) {
  .studio-workspace {
    grid-template-columns: 310px minmax(0, 1fr) 330px;
  }
}

@media (max-width: 1360px) {
  .studio-workspace {
    grid-template-columns: 320px minmax(0, 1fr);
  }

  .right-col {
    grid-column: span 2;
    display: grid;
    grid-template-columns: 1fr 1fr;
  }
}

@media (max-width: 900px) {
  .studio-workspace,
  .right-col {
    grid-template-columns: 1fr;
  }

  .right-col {
    grid-column: span 1;
  }

  .studio-hero {
    flex-direction: column;
    gap: 12px;
  }

  .mapping-summary {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }

  .preset-grid {
    grid-template-columns: 1fr;
  }
}
</style>
