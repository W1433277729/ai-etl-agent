<script setup lang="ts">
import { storeToRefs } from 'pinia'
import {
  computed,
  defineAsyncComponent,
  onBeforeUnmount,
  onMounted,
  reactive,
  ref,
  watch,
} from 'vue'
import { RouterLink, useRoute } from 'vue-router'
import { ElMessage, ElMessageBox } from 'element-plus'
import {
  CircleCheck,
  CircleClose,
  Clock,
  CopyDocument,
  Lock,
  MagicStick,
  Warning,
} from '@element-plus/icons-vue'

import DagTopologyCanvas from '@/components/DagTopologyCanvas.vue'
import { useAuthStore } from '@/stores/authStore'
import {
  useStudioStore,
  type GateCheckStatus,
  type StageStatus,
} from '@/stores/studioStore'
import { studioApi, type ClarificationQuestion, type PipelineListItem, type PiiTransform } from '@/api/studio'
import { tagType } from '@/utils/tags'
import { scheduleApi, type PipelineSchedule } from '@/api/schedules'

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

const pipelines = ref<PipelineListItem[]>([])
const selectedPipelineId = ref('')

const schedules = ref<PipelineSchedule[]>([])
const scheduleLoading = ref(false)
const scheduleBusy = ref(false)
const scheduleForm = reactive({
  cron_expression: '0 2 * * *',
  timezone: 'Asia/Shanghai',
  enabled: true,
})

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

function setAnswerValue(slot: string, value: string): void {
  studio.setAnswer(slot, value)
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
    void loadPipelines()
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

function stageLabel(status: StageStatus): string {
  if (status === 'done') return '完成'
  if (status === 'active') return '进行中'
  if (status === 'failed') return '失败'
  return '等待'
}

function stageTag(status: StageStatus): 'success' | 'primary' | 'danger' | 'info' {
  if (status === 'done') return 'success'
  if (status === 'active') return 'primary'
  if (status === 'failed') return 'danger'
  return 'info'
}

function gateLabel(status: GateCheckStatus): string {
  if (status === 'PASSED') return 'PASSED'
  if (status === 'FAILED') return 'FAILED'
  if (status === 'WARNING') return 'WARN'
  return 'PENDING'
}

function gateTag(status: GateCheckStatus): 'success' | 'danger' | 'warning' | 'info' {
  if (status === 'PASSED') return 'success'
  if (status === 'FAILED') return 'danger'
  if (status === 'WARNING') return 'warning'
  return 'info'
}

function gateIcon(status: GateCheckStatus) {
  if (status === 'PASSED') return CircleCheck
  if (status === 'FAILED') return CircleClose
  if (status === 'WARNING') return Warning
  return Clock
}

function severityTag(severity: string): 'danger' | 'warning' | 'info' {
  if (severity === 'P0_BLOCKED') return 'danger'
  if (severity === 'WARNING') return 'warning'
  return 'danger'
}

async function loadPipelines(): Promise<void> {
  try {
    pipelines.value = (await studioApi.listPipelines()).items
    if (pipeline.value) {
      selectedPipelineId.value = pipeline.value.id
    }
  } catch {
    pipelines.value = []
  }
}

async function onPipelineSelect(pipelineId: string): Promise<void> {
  const target = pipelines.value.find((item) => item.id === pipelineId)
  if (!target) return
  await studio.openPipeline(target)
  ElMessage.success(`已打开「${target.name}」`)
}

async function loadSchedules(): Promise<void> {
  const pipelineId = pipeline.value?.id
  if (!pipelineId) {
    schedules.value = []
    return
  }
  scheduleLoading.value = true
  try {
    schedules.value = (await scheduleApi.list(pipelineId)).items
  } catch {
    schedules.value = []
  } finally {
    scheduleLoading.value = false
  }
}

async function saveSchedule(): Promise<void> {
  const pipelineId = pipeline.value?.id
  if (!pipelineId) {
    ElMessage.warning('请先生成候选方案并冻结版本')
    return
  }
  if (!scheduleForm.cron_expression.trim()) {
    ElMessage.warning('请输入 Cron 表达式')
    return
  }
  scheduleBusy.value = true
  try {
    const existing = schedules.value[0]
    if (existing) {
      await scheduleApi.update(existing.id, {
        cron_expression: scheduleForm.cron_expression.trim(),
        timezone: scheduleForm.timezone,
        enabled: scheduleForm.enabled,
      })
    } else {
      await scheduleApi.create(pipelineId, {
        cron_expression: scheduleForm.cron_expression.trim(),
        timezone: scheduleForm.timezone,
        enabled: scheduleForm.enabled,
        pipeline_version_id: latestFrozenVersion.value?.id ?? null,
      })
    }
    ElMessage.success('调度策略已保存')
    await loadSchedules()
  } catch (error) {
    ElMessage.error(error instanceof Error ? error.message : '调度策略保存失败')
  } finally {
    scheduleBusy.value = false
  }
}

async function deleteSchedule(schedule: PipelineSchedule): Promise<void> {
  try {
    await ElMessageBox.confirm('确认删除该调度策略？', '删除调度', {
      type: 'warning',
      confirmButtonText: '删除',
      cancelButtonText: '取消',
    })
  } catch {
    return
  }
  try {
    await scheduleApi.remove(schedule.id)
    ElMessage.success('调度策略已删除')
    await loadSchedules()
  } catch (error) {
    ElMessage.error(error instanceof Error ? error.message : '删除失败')
  }
}

watch(pipeline, (value) => {
  selectedPipelineId.value = value?.id ?? ''
  void loadSchedules()
})

watch(pipelines, () => {
  if (pipeline.value) selectedPipelineId.value = pipeline.value.id
})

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
  void loadPipelines()
  void loadSchedules()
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
  <div class="page studio-page">
    <section class="page-hero">
      <div class="page-hero__body">
        <div class="page-hero__eyebrow">
          <el-icon><MagicStick /></el-icon>
          <span>Design · Pipeline Studio</span>
        </div>
        <h1>Pipeline Studio 设计与生成工作台</h1>
        <p>
          从自然语言需求到不可变 <code class="code-inline">PipelineVersion</code>：
          LangGraph 澄清、DAG 拓扑、SeaTunnel HOCON 与 6 项确定性静态门禁在同一工作区联动。
        </p>
        <div class="hero-tags">
          <el-tag size="small" effect="plain" round>LangGraph 状态机</el-tag>
          <el-tag size="small" type="info" effect="plain" round>Vue Flow DAG</el-tag>
          <el-tag size="small" type="success" effect="plain" round>Monaco HOCON</el-tag>
          <el-tag size="small" type="warning" effect="plain" round>Deterministic Gate</el-tag>
          <el-tag
            v-if="chatResponse"
            size="small"
            :type="isLlmGeneration ? 'success' : 'info'"
            effect="plain"
            round
            :title="
              isLlmGeneration
                ? `候选制品由 ${generationProvider} 生成；门禁仍为确定性校验`
                : '候选制品由确定性规则合成引擎生成（离线可复现）'
            "
          >
            生成引擎：{{ generationProviderLabel }}
          </el-tag>
          <el-tag v-if="generationFallbackNote" size="small" type="warning" effect="plain" round>
            模型降级
          </el-tag>
          <el-tag v-if="pipeline" size="small" type="info" effect="plain" round>
            Pipeline {{ pipeline.id.slice(0, 8) }}
          </el-tag>
        </div>
      </div>
      <div class="page-hero__actions">
        <RouterLink to="/datasources">
          <el-button>数据源资产</el-button>
        </RouterLink>
        <RouterLink :to="prepareLink">
          <el-button type="primary">审批控制台</el-button>
        </RouterLink>
      </div>
    </section>

    <el-alert
      v-if="!canOperate"
      type="info"
      show-icon
      :closable="false"
      title="当前视角只读"
      :description="`当前为「${auth.roleLabel}」视角。创建 Pipeline、运行/恢复 LangGraph、冻结版本与提交 Prepare 均需要 MAKER；请在顶部切换至数据工程师 Alice。`"
    />

    <div v-if="scenario && activeScenarioPreset" class="scenario-strip">
      <el-tag size="small" type="info" effect="plain">SCENARIO</el-tag>
      <div>
        <strong>{{ activeScenarioPreset.title }}</strong>
        <p>{{ activeScenarioPreset.detail }}</p>
      </div>
      <el-button link type="primary" @click="applyScenarioKey(scenario)">重新填入预设</el-button>
    </div>

    <el-alert v-if="errorMessage" type="error" show-icon :closable="false" :title="errorMessage" />

    <el-alert
      v-if="generationFallbackNote"
      type="warning"
      show-icon
      :closable="false"
      :title="generationFallbackNote"
      description="本次候选制品已回退为确定性规则引擎生成，门禁、冻结与四眼审批流程不受影响。"
    />

    <div class="studio-workspace">
      <!-- ============================ 左栏：需求与澄清 ============================ -->
      <aside class="studio-col studio-col--left">
        <el-card shadow="never">
          <template #header>
            <div class="panel-head">
              <div>
                <p class="panel-kicker">01 · Input</p>
                <h3>需求输入与澄清</h3>
              </div>
              <el-tag size="small" effect="plain" round>Maker</el-tag>
            </div>
          </template>

          <div v-if="pipelines.length" class="pipeline-picker">
            <el-select
              v-model="selectedPipelineId"
              filterable
              size="small"
              placeholder="打开历史 Pipeline"
              style="flex: 1"
              @change="onPipelineSelect"
            >
              <el-option
                v-for="item in pipelines"
                :key="item.id"
                :label="`${item.name} · ${item.status} · ${item.version_total} 个版本`"
                :value="item.id"
              />
            </el-select>
            <el-button size="small" text @click="loadPipelines">刷新</el-button>
          </div>

          <el-alert
            v-if="datasourcesError"
            type="error"
            show-icon
            :closable="false"
            :title="datasourcesError"
          />

          <el-empty
            v-if="datasources.length === 0 && !datasourcesLoading"
            description="尚未接入数据源"
            :image-size="64"
          >
            <p class="inline-empty-text">
              请先在数据源资产页接入源端与目标端，并完成只读元数据探查。
            </p>
            <RouterLink to="/datasources">
              <el-button size="small">前往数据源</el-button>
            </RouterLink>
          </el-empty>
          <el-empty
            v-else-if="compatibleDatasources.length === 0 && !datasourcesLoading"
            description="暂无 JDBC 数据源"
            :image-size="64"
          >
            <p class="inline-empty-text">
              Studio 当前 HOCON 编译器支持 MySQL / PostgreSQL / Doris / ClickHouse / Oracle；
              文件与 REST 连接器需专用执行器。
            </p>
            <RouterLink to="/datasources">
              <el-button size="small">前往数据源</el-button>
            </RouterLink>
          </el-empty>

          <el-form label-position="top" class="studio-form">
            <el-form-item label="方案名称">
              <el-input
                v-model="pipelineName"
                maxlength="128"
                placeholder="留空自动生成"
              />
            </el-form-item>

            <div class="source-grid">
              <el-form-item label="源端数据源">
                <el-select v-model="sourceDatasourceId" placeholder="请选择源端" style="width: 100%">
                  <el-option
                    v-for="item in compatibleDatasources"
                    :key="item.id"
                    :value="item.id"
                    :label="`${item.name} · ${DS_TYPE_LABEL[item.ds_type] ?? item.ds_type}`"
                  />
                </el-select>
                <p v-if="sourceDatasource" class="field-hint">
                  {{ DS_TYPE_LABEL[sourceDatasource.ds_type] }} ·
                  {{ sourceDatasource.environment }} · {{ sourceDatasource.database_name }}
                </p>
              </el-form-item>

              <el-form-item label="目标端数据源">
                <el-select v-model="targetDatasourceId" placeholder="请选择目标端" style="width: 100%">
                  <el-option
                    v-for="item in compatibleDatasources"
                    :key="item.id"
                    :value="item.id"
                    :label="`${item.name} · ${DS_TYPE_LABEL[item.ds_type] ?? item.ds_type}`"
                    :disabled="item.id === sourceDatasourceId"
                  />
                </el-select>
                <p v-if="targetDatasource" class="field-hint">
                  {{ DS_TYPE_LABEL[targetDatasource.ds_type] }} ·
                  {{ targetDatasource.environment }} · {{ targetDatasource.database_name }}
                </p>
              </el-form-item>
            </div>

            <el-form-item label="自然语言需求">
              <el-input
                v-model="requirement"
                type="textarea"
                :rows="5"
                maxlength="4000"
                placeholder="例如：将 users 与 orders 两表按 user_id 关联，按 order_id 去重保留 updated_at 最新一条，写入 dw_orders_wide；负数金额分流错误表。"
              />
              <div class="requirement-foot">
                <span>LangGraph 会从需求中抽取源表、去重键、Join 与写入模式</span>
                <span>{{ requirement.length }} / 4000</span>
              </div>
            </el-form-item>
          </el-form>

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

          <el-button
            type="primary"
            class="generate-button"
            :loading="isGenerating"
            :disabled="!canOperate"
            :title="canOperate ? '创建 Pipeline 并运行 LangGraph' : '需要 MAKER 角色'"
            @click="generatePlan"
          >
            <el-icon v-if="!isGenerating"><MagicStick /></el-icon>
            {{ isGenerating ? 'LangGraph 运行中…' : '生成候选方案' }}
          </el-button>

          <div class="stage-block">
            <p class="stage-title">LangGraph 节点流转</p>
            <ol class="stage-list">
              <li v-for="(stage, index) in stageStates" :key="stage.key" class="stage-item">
                <span class="stage-index" :class="`is-${stage.status}`">{{ index + 1 }}</span>
                <div class="stage-copy">
                  <strong>{{ stage.label }}</strong>
                  <span>{{ stage.detail }}</span>
                </div>
                <el-tag size="small" :type="stageTag(stage.status)" effect="plain" round>
                  {{ stageLabel(stage.status) }}
                </el-tag>
              </li>
            </ol>
          </div>
        </el-card>

        <!-- 澄清表单 -->
        <el-card v-if="isInterrupted && clarificationRequest" shadow="never" class="clarify-card">
          <template #header>
            <div class="panel-head">
              <div>
                <p class="panel-kicker">INTERRUPTED_CLARIFICATION</p>
                <h3>需要补充结构化参数</h3>
              </div>
              <el-tag size="small" type="warning" effect="plain" round>
                {{ clarificationRequest.reason }}
              </el-tag>
            </div>
          </template>

          <p class="clarify-sub">
            LangGraph 已暂停在 Checkpoint。确认后调用
            <code class="code-inline">/resume</code> 从断点恢复。
          </p>

          <el-form label-position="top" class="clarify-form">
            <el-form-item
              v-for="question in clarificationRequest.questions"
              :key="question.question_id"
              :label="question.prompt"
              :required="question.required"
            >
              <el-select
                v-if="question.kind === 'SINGLE_SELECT' && question.options.length > 0"
                :model-value="answerText(question)"
                placeholder="请选择…"
                style="width: 100%"
                @update:model-value="setAnswerValue(question.slot, String($event))"
              >
                <el-option
                  v-for="option in question.options"
                  :key="option"
                  :label="option"
                  :value="option"
                />
              </el-select>

              <el-switch
                v-else-if="question.kind === 'CONFIRM'"
                :model-value="answerBool(question)"
                inline-prompt
                active-text="需要去重"
                inactive-text="不需要"
                @change="toggleConfirm(question)"
              />

              <el-input
                v-else
                :model-value="answerText(question)"
                :placeholder="
                  question.slot === 'source_tables' || question.slot === 'dedup_partition_keys'
                    ? '多个值用逗号分隔'
                    : '请输入…'
                "
                @update:model-value="setAnswerValue(question.slot, String($event))"
              />

              <div v-if="question.options.length > 0 && question.kind === 'TEXT'" class="suggestion-row">
                <el-button
                  v-for="option in question.options.slice(0, 8)"
                  :key="option"
                  size="small"
                  @click="useSuggestion(question, option)"
                >
                  {{ option }}
                </el-button>
              </div>
            </el-form-item>
          </el-form>

          <div
            v-for="issue in clarificationRequest.gate_errors"
            :key="issue.code"
            class="clarify-gate-issue"
          >
            <el-tag size="small" :type="severityTag(issue.severity)" effect="plain">
              {{ issue.code }}
            </el-tag>
            <span>{{ issue.message }}</span>
          </div>

          <p v-if="clarificationError" class="field-error">{{ clarificationError }}</p>

          <div class="clarify-actions">
            <el-button
              type="primary"
              :loading="isResuming"
              :disabled="!canOperate"
              @click="studio.resumeClarification()"
            >
              {{ isResuming ? '恢复状态机…' : '确认并恢复执行' }}
            </el-button>
            <el-button :disabled="isResuming || !canOperate" @click="studio.resumeClarification('ABORT')">
              中止本次生成
            </el-button>
          </div>
        </el-card>
      </aside>

      <!-- ============================ 中栏：方案审查 ============================ -->
      <main class="studio-col studio-col--center">
        <el-card shadow="never" class="dag-card">
          <template #header>
            <div class="panel-head">
              <div>
                <p class="panel-kicker">02 · Topology</p>
                <h3>方案配置与拓扑审查</h3>
              </div>
              <el-tag v-if="dag" size="small" type="success" effect="plain" round>DAG 已生成</el-tag>
              <el-tag v-else size="small" type="info" effect="plain" round>等待候选方案</el-tag>
            </div>
          </template>
          <div class="dag-body">
            <DagTopologyCanvas :dag="dag" :loading="isGenerating" />
          </div>
        </el-card>

        <el-card shadow="never" class="review-card">
          <el-tabs v-model="activeTab" class="review-tabs">
            <el-tab-pane name="plan">
              <template #label>
                EtlPlan
              </template>
              <template v-if="candidatePlan">
                <div class="plan-summary">
                  <el-tag size="small" effect="plain" round>
                    源表 <strong>{{ candidatePlan.source_tables.length }}</strong>
                  </el-tag>
                  <el-tag size="small" effect="plain" round>
                    映射 <strong>{{ candidatePlan.field_mappings.length }}</strong>
                  </el-tag>
                  <el-tag size="small" effect="plain" round>
                    Join <strong>{{ candidatePlan.join_conditions.length }}</strong>
                  </el-tag>
                  <el-tag size="small" effect="plain" round>
                    去重 <strong>{{ dedupSummary }}</strong>
                  </el-tag>
                  <el-tag size="small" effect="plain" round>
                    写入 <strong>{{ candidatePlan.write_mode }}</strong>
                  </el-tag>
                  <el-button size="small" @click="copyText(planJson, 'plan')">
                    <el-icon><CopyDocument /></el-icon>
                    {{ copiedKey === 'plan' ? '已复制' : '复制 JSON' }}
                  </el-button>
                </div>
                <pre class="json-view">{{ planJson }}</pre>
                <div class="table-summary">
                  <span>目标表 <code>{{ candidatePlan.target_table }}</code></span>
                  <span>影子表 <code>{{ candidatePlan.shadow_table }}</code></span>
                  <span>错误表 <code>{{ candidatePlan.error_table }}</code></span>
                </div>
              </template>
              <el-empty v-else description="尚未生成 EtlPlan" :image-size="72">
                <p class="inline-empty-text">
                  填写需求并点击“生成候选方案”，或先完成左侧澄清表单。
                </p>
              </el-empty>
            </el-tab-pane>

            <el-tab-pane name="hocon">
              <template #label>
                SeaTunnel HOCON
              </template>
              <div v-if="candidatePlan" class="hocon-summary">
                <el-tag size="small" type="success" effect="plain" round>只读预览</el-tag>
                <el-tag size="small" type="success" effect="plain" round>凭据零明文</el-tag>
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
            </el-tab-pane>

            <el-tab-pane name="mapping">
              <template #label>
                字段映射与脱敏
                <el-badge v-if="mappingRows.length" :value="mappingRows.length" type="primary" />
              </template>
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
                    <strong>{{ qualityRuleCount === null ? '—' : `${qualityRuleCount} 条` }}</strong>
                  </div>
                </div>
                <el-table :data="mappingRows" size="small" border>
                  <el-table-column label="源字段" min-width="190">
                    <template #default="{ row }"><code>{{ row.source }}</code></template>
                  </el-table-column>
                  <el-table-column label="目标字段" min-width="150">
                    <template #default="{ row }">
                      <code class="target-code">{{ row.target }}</code>
                    </template>
                  </el-table-column>
                  <el-table-column label="类型转换" min-width="130">
                    <template #default="{ row }">
                      <el-tag size="small" type="info" effect="plain">{{ row.cast }}</el-tag>
                    </template>
                  </el-table-column>
                  <el-table-column label="脱敏策略" width="120">
                    <template #default="{ row }">
                      <el-tag size="small" :type="tagType(row.piiMeta.badge)" effect="plain">
                        {{ row.piiMeta.label }}
                      </el-tag>
                    </template>
                  </el-table-column>
                  <el-table-column label="脱敏后示例" min-width="160">
                    <template #default="{ row }">
                      <mark v-if="row.pii !== 'NONE'" class="masked">{{ row.piiMeta.example }}</mark>
                      <span v-else class="muted-text">原文直通</span>
                    </template>
                  </el-table-column>
                </el-table>
                <p class="mapping-foot">
                  脱敏 SQL 由 <code>pii_transform</code> 确定性编译；凭据列不会进入任何样本或 HOCON 明文。
                </p>
              </template>
              <el-empty v-else description="尚无字段映射" :image-size="72">
                <p class="inline-empty-text">
                  候选 EtlPlan 生成后，这里展示源字段 → 目标字段、类型转换与 PII 脱敏前后对照。
                </p>
              </el-empty>
            </el-tab-pane>

            <el-tab-pane name="diff">
              <template #label>
                版本 Diff
                <el-badge v-if="versions.length" :value="versions.length" type="info" />
              </template>
              <div class="diff-toolbar">
                <div class="diff-select">
                  <label>基线版本</label>
                  <el-select v-model="selectedV1" placeholder="请选择" style="width: 100%">
                    <el-option
                      v-for="option in versionOptions"
                      :key="option.id"
                      :value="option.id"
                      :label="option.label"
                    />
                  </el-select>
                </div>
                <span class="diff-arrow">→</span>
                <div class="diff-select">
                  <label>目标版本</label>
                  <el-select v-model="selectedV2" placeholder="请选择" style="width: 100%">
                    <el-option
                      v-for="option in versionOptions"
                      :key="option.id"
                      :value="option.id"
                      :label="option.label"
                    />
                  </el-select>
                </div>
                <el-button
                  size="small"
                  :loading="diffLoading"
                  :disabled="!selectedV1 || !selectedV2 || selectedV1 === selectedV2"
                  @click="studio.loadDiff(selectedV1, selectedV2)"
                >
                  重新对比
                </el-button>
              </div>

              <el-skeleton v-if="versionsLoading" :rows="3" animated class="diff-loading" />
              <el-alert
                v-else-if="versionsError"
                type="error"
                show-icon
                :closable="false"
                :title="versionsError"
              />
              <el-empty
                v-else-if="versions.length < 2"
                description="至少需要两个不可变版本"
                :image-size="72"
              >
                <p class="inline-empty-text">
                  当前已冻结 {{ versions.length }} 个版本。修改需求并重新冻结后，即可进行 HOCON
                  与字段映射的双栏 Diff。
                </p>
              </el-empty>
              <template v-else>
                <el-alert
                  v-if="diffError"
                  type="error"
                  show-icon
                  :closable="false"
                  :title="diffError"
                />
                <div v-if="diffResult" class="diff-metrics">
                  <el-tag size="small" type="success" effect="plain">
                    新增字段 +{{ diffResult.schema_mapping.added.length }}
                  </el-tag>
                  <el-tag size="small" type="danger" effect="plain">
                    删除字段 −{{ diffResult.schema_mapping.removed.length }}
                  </el-tag>
                  <el-tag size="small" type="warning" effect="plain">
                    变更字段 {{ diffResult.schema_mapping.changed.length }}
                  </el-tag>
                  <el-tag size="small" type="info" effect="plain">
                    质量规则变更
                    {{
                      diffResult.quality_rules.added.length +
                      diffResult.quality_rules.removed.length +
                      diffResult.quality_rules.changed.length
                    }}
                  </el-tag>
                  <el-tag v-if="diffResult.hocon_identical" size="small" type="success" effect="plain">
                    HOCON 完全一致
                  </el-tag>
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
                <el-empty
                  v-else-if="showDiffPlaceholder"
                  description="选择两个版本开始对比"
                  :image-size="72"
                >
                  <p class="inline-empty-text">
                    Diff 会同时展示 HOCON 双栏差异、字段映射变更与质量规则变更。
                  </p>
                </el-empty>
              </template>
            </el-tab-pane>
          </el-tabs>
        </el-card>
      </main>

      <!-- ============================ 右栏：门禁与冻结 ============================ -->
      <aside class="studio-col studio-col--right">
        <el-card shadow="never" class="gate-card">
          <template #header>
            <div class="panel-head">
              <div>
                <p class="panel-kicker">03 · Gate & Freeze</p>
                <h3>门禁校验与审批提交</h3>
              </div>
              <el-tag
                size="small"
                :type="
                  gateBannerStatus === 'PASSED'
                    ? 'success'
                    : gateBannerStatus === 'FAILED'
                      ? 'danger'
                      : 'info'
                "
                effect="dark"
                round
              >
                {{ gateBannerStatus }}
              </el-tag>
            </div>
          </template>

          <div class="gate-grid">
            <article
              v-for="check in gateChecks"
              :key="check.key"
              class="gate-item"
              :class="`is-${check.status.toLowerCase()}`"
            >
              <button
                type="button"
                class="gate-row"
                :aria-expanded="openGateKey === check.key"
                @click="toggleGateDetail(check.key)"
              >
                <span class="gate-icon">
                  <el-icon><component :is="gateIcon(check.status)" /></el-icon>
                </span>
                <span class="gate-copy">
                  <strong>{{ check.label }}</strong>
                  <span>{{ check.description }}</span>
                </span>
                <el-tag size="small" :type="gateTag(check.status)" effect="plain" round>
                  {{ gateLabel(check.status) }}
                </el-tag>
                <el-badge v-if="check.issues.length" :value="check.issues.length" type="warning" />
              </button>
              <div v-if="openGateKey === check.key && check.issues.length" class="gate-issues">
                <p v-for="issue in check.issues" :key="`${issue.code}-${issue.location}`">
                  <el-tag size="small" :type="severityTag(issue.severity)" effect="plain">
                    {{ issue.code }}
                  </el-tag>
                  <span>{{ issue.message }}</span>
                  <code v-if="issue.location">{{ issue.location }}</code>
                </p>
              </div>
            </article>
          </div>

          <div v-if="unmatchedGateIssues.length" class="unmatched-issues">
            <p class="unmatched-title">其他门禁提示 · {{ unmatchedGateIssues.length }}</p>
            <p v-for="issue in unmatchedGateIssues" :key="issue.code">
              <el-tag size="small" type="info" effect="plain">{{ issue.code }}</el-tag>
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
            <el-button
              v-if="gateReport && !gateReport.passed && gateReport.can_auto_repair"
              size="small"
              :loading="isResuming"
              :disabled="!canOperate"
              @click="runAutoRepair"
            >
              {{ isResuming ? '修复中…' : '请求自动修复' }}
            </el-button>
          </div>

          <el-button
            type="primary"
            class="freeze-button"
            :loading="isFreezing"
            :disabled="!canFreeze || !canOperate"
            :title="
              canFreeze
                ? '计算 Canonical JSON SHA256 并冻结不可变版本'
                : '6 项门禁全部 PASSED 后才允许冻结'
            "
            @click="runFreeze"
          >
            {{ isFreezing ? '正在冻结…' : '冻结生成不可变版本 (SHA256)' }}
          </el-button>

          <div v-if="freezeResult" class="freeze-result">
            <div class="freeze-result__head">
              <el-tag size="small" type="success" effect="plain" round>VERSION FROZEN</el-tag>
              <span class="freeze-version">v{{ freezeResult.version_no }}</span>
            </div>
            <p class="fingerprint-label">version_sha256</p>
            <code class="fingerprint">{{ freezeResult.version_sha256 }}</code>
            <div class="freeze-meta">
              <span>ledger seq <strong>#{{ freezeResult.ledger_seq_no }}</strong></span>
              <span>ledger hash <code>{{ freezeResult.ledger_hash.slice(0, 12) }}…</code></span>
            </div>
            <el-button size="small" link type="primary" @click="copyText(freezeResult.version_sha256, 'sha')">
              {{ copiedKey === 'sha' ? '已复制 SHA256' : '复制完整指纹' }}
            </el-button>
          </div>

          <div v-else-if="frozenVersionSha" class="freeze-preview">
            <p class="fingerprint-label">最近冻结版本</p>
            <code class="fingerprint">{{ frozenVersionSha }}</code>
          </div>

          <div v-else class="freeze-placeholder">
            <span class="lock-glyph"><el-icon><Lock /></el-icon></span>
            <p>门禁全部 PASSED 后，冻结为不可变 PipelineVersion 并写入证据账本。</p>
          </div>

          <el-button
            class="prepare-button"
            :loading="isPreparing"
            :disabled="!canPrepare || !canOperate"
            :title="canPrepare ? '提交 Prepare 审批申请，进入四眼审批' : '请先冻结不可变版本'"
            @click="runPrepare"
          >
            {{ isPreparing ? '提交中…' : '提交 Prepare 审批申请' }}
          </el-button>

          <div v-if="preparation" class="prepare-result">
            <el-tag size="small" type="warning" effect="plain" round>FROZEN_PENDING_APPROVAL</el-tag>
            <p>
              准备单 <code>{{ preparation.id.slice(0, 8) }}…</code> 已生成，风险等级
              <strong>{{ preparation.pdp_risk_level }}</strong>。
            </p>
            <RouterLink :to="prepareLink" class="prepare-link">前往审批控制台 →</RouterLink>
          </div>

          <p v-else-if="freezeResult" class="prepare-hint">
            版本已冻结，可提交 Prepare 生成准备单并进入四眼审批。
          </p>
        </el-card>

        <el-card shadow="never" class="schedule-card">
          <template #header>
            <div class="panel-head">
              <div>
                <p class="panel-kicker">04 · Schedule</p>
                <h3>调度策略</h3>
              </div>
              <el-tag size="small" :type="schedules.length ? 'success' : 'info'" effect="plain" round>
                {{ schedules.length ? (schedules[0].enabled ? '已启用' : '已停用') : '未配置' }}
              </el-tag>
            </div>
          </template>

          <el-form label-position="top" class="schedule-form">
            <el-form-item label="Cron 表达式">
              <el-input v-model="scheduleForm.cron_expression" placeholder="0 2 * * *" />
            </el-form-item>
            <el-form-item label="时区">
              <el-select v-model="scheduleForm.timezone" style="width: 100%">
                <el-option label="Asia/Shanghai" value="Asia/Shanghai" />
                <el-option label="UTC" value="UTC" />
              </el-select>
            </el-form-item>
            <el-form-item label="启用">
              <el-switch v-model="scheduleForm.enabled" />
            </el-form-item>
          </el-form>

          <div class="schedule-actions">
            <el-button type="primary" :loading="scheduleBusy" :disabled="!pipeline" @click="saveSchedule">
              保存调度策略
            </el-button>
            <el-button
              v-if="schedules.length"
              text
              type="danger"
              @click="deleteSchedule(schedules[0])"
            >
              删除
            </el-button>
          </div>

          <div v-if="schedules.length" class="schedule-current">
            <span>当前策略</span>
            <code>{{ schedules[0].cron_expression }}</code>
            <span>{{ schedules[0].timezone }}</span>
            <el-button
              size="small"
              text
              :loading="scheduleLoading"
              @click="loadSchedules"
            >
              刷新
            </el-button>
          </div>
          <p class="schedule-hint">
            一期仅持久化调度策略与冻结版本绑定；自动执行需服务账号审批链路启用后生效。
          </p>
        </el-card>

        <el-card shadow="never" class="safety-card">
          <div class="safety-head">
            <span class="safety-icon"><el-icon><Lock /></el-icon></span>
            <div>
              <strong>冻结即不可变</strong>
              <p>版本指纹覆盖 EtlPlan / HOCON / 质量契约 / 监督预算 / Schema 映射。</p>
            </div>
          </div>
          <ul class="safety-list">
            <li><el-icon><CircleCheck /></el-icon> Canonical JSON SHA256 冻结</li>
            <li><el-icon><CircleCheck /></el-icon> 证据账本链式哈希 + Ed25519</li>
            <li><el-icon><CircleCheck /></el-icon> Prepare 阶段零外部副作用</li>
            <li><el-icon><CircleCheck /></el-icon> 四眼审批全部在提交后执行</li>
          </ul>
        </el-card>
      </aside>
    </div>
  </div>
</template>

<style scoped>
.hero-tags {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-top: 12px;
}

.scenario-strip {
  display: flex;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
  padding: 12px 16px;
  border: 1px solid #dbe4ff;
  border-radius: 12px;
  background: #f8faff;
}

.scenario-strip div {
  min-width: 0;
  flex: 1;
}

.scenario-strip strong {
  font-size: 13px;
  color: var(--app-text-strong);
}

.scenario-strip p {
  margin: 2px 0 0;
  font-size: 11.5px;
  color: var(--app-text-muted);
}

.studio-workspace {
  display: grid;
  grid-template-columns: minmax(300px, 340px) minmax(0, 1fr) minmax(300px, 360px);
  gap: 14px;
  align-items: start;
}

.studio-col {
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.panel-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 10px;
}

.panel-kicker {
  margin: 0 0 2px;
  font-size: 10px;
  font-weight: 700;
  letter-spacing: 1.1px;
  text-transform: uppercase;
  color: #94a3b8;
}

.panel-head h3 {
  margin: 0;
  font-size: 14px;
  font-weight: 650;
  color: var(--app-text-strong);
}

.pipeline-picker {
  display: flex;
  align-items: center;
  gap: 6px;
  margin-bottom: 12px;
}

.studio-form :deep(.el-form-item) {
  margin-bottom: 14px;
}

.source-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 0 10px;
}

.field-hint {
  margin: 4px 0 0;
  font-size: 10.5px;
  line-height: 1.5;
  color: var(--app-text-muted);
}

.requirement-foot {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  width: 100%;
  margin-top: 4px;
  font-size: 10.5px;
  color: #94a3b8;
}

.requirement-foot span:first-child {
  min-width: 0;
  overflow: hidden;
  white-space: nowrap;
  text-overflow: ellipsis;
}

.requirement-foot span:last-child {
  flex-shrink: 0;
  white-space: nowrap;
}

.preset-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 8px;
  margin-bottom: 12px;
}

.preset-card {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 3px;
  padding: 10px 11px;
  border: 1px solid var(--app-border);
  border-radius: 10px;
  background: #fff;
  text-align: left;
  cursor: pointer;
  transition:
    border-color 0.16s ease,
    background 0.16s ease;
}

.preset-card:hover {
  border-color: #bcd0fb;
  background: #fbfdff;
}

.preset-card.active {
  border-color: #1d4ed8;
  background: #f5f8ff;
  box-shadow: 0 0 0 3px rgba(29, 78, 216, 0.08);
}

.preset-tag {
  font-size: 9.5px;
  font-weight: 800;
  letter-spacing: 0.5px;
  color: #1d4ed8;
}

.preset-card strong {
  font-size: 11.5px;
  color: var(--app-text-strong);
}

.preset-card > span:last-child {
  font-size: 10px;
  line-height: 1.5;
  color: var(--app-text-muted);
}

.generate-button,
.freeze-button,
.prepare-button {
  width: 100%;
}

.generate-button {
  margin-bottom: 16px;
}

.stage-block {
  padding-top: 12px;
  border-top: 1px solid #eef2f7;
}

.stage-title {
  margin: 0 0 8px;
  font-size: 11px;
  font-weight: 650;
  color: var(--app-text-muted);
}

.stage-list {
  display: flex;
  flex-direction: column;
  gap: 6px;
  margin: 0;
  padding: 0;
  list-style: none;
}

.stage-item {
  display: flex;
  align-items: center;
  gap: 9px;
  padding: 7px 9px;
  border: 1px solid #eef2f7;
  border-radius: 8px;
  background: #fbfdff;
}

.stage-index {
  display: grid;
  place-items: center;
  width: 20px;
  height: 20px;
  flex-shrink: 0;
  border-radius: 50%;
  background: #f1f5f9;
  color: #64748b;
  font-size: 10px;
  font-weight: 700;
}

.stage-index.is-done {
  background: #dcfce7;
  color: #15803d;
}

.stage-index.is-active {
  background: #dbe4ff;
  color: #1d4ed8;
}

.stage-index.is-failed {
  background: #fee2e2;
  color: #b91c1c;
}

.stage-copy {
  display: flex;
  flex-direction: column;
  min-width: 0;
  flex: 1;
  line-height: 1.3;
}

.stage-copy strong {
  font-size: 11.5px;
  color: var(--app-text-strong);
}

.stage-copy span {
  font-size: 10px;
  color: var(--app-text-muted);
}

.clarify-sub {
  margin: 0 0 12px;
  font-size: 11.5px;
  line-height: 1.65;
  color: var(--app-text-muted);
}

.clarify-form :deep(.el-form-item) {
  margin-bottom: 14px;
}

.suggestion-row {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin-top: 6px;
}

.clarify-gate-issue {
  display: flex;
  align-items: flex-start;
  gap: 8px;
  padding: 8px 0;
  font-size: 11.5px;
  color: var(--app-text-muted);
  border-top: 1px dashed #eef2f7;
}

.field-error {
  margin: 0 0 8px;
  font-size: 11.5px;
  font-weight: 600;
  color: #dc2626;
}

.clarify-actions {
  display: flex;
  gap: 8px;
  flex-wrap: wrap;
}

.dag-card :deep(.el-card__body) {
  padding: 0;
}

.review-card :deep(.el-card__body) {
  padding: 6px 18px 18px;
}

.review-tabs :deep(.el-tabs__header) {
  margin-bottom: 14px;
}

.review-tabs :deep(.el-tabs__item) {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}

.plan-summary,
.hocon-summary,
.diff-metrics {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  margin-bottom: 10px;
}

.hocon-note {
  font-size: 11px;
  color: var(--app-text-muted);
}

.json-view {
  max-height: 400px;
  margin: 0;
  padding: 14px 16px;
  overflow: auto;
  border: 1px solid #eef2f7;
  border-radius: 10px;
  background: #fbfdff;
  color: #1e293b;
  font-size: 11.5px;
  line-height: 1.65;
}

.table-summary {
  display: flex;
  flex-wrap: wrap;
  gap: 8px 18px;
  margin-top: 10px;
  font-size: 11.5px;
  color: var(--app-text-muted);
}

.mapping-summary {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 10px;
  margin-bottom: 12px;
}

.mapping-stat {
  display: flex;
  flex-direction: column;
  padding: 10px 12px;
  border: 1px solid #eef2f7;
  border-radius: 9px;
  background: #fbfdff;
}

.mapping-stat span {
  font-size: 10.5px;
  color: var(--app-text-muted);
}

.mapping-stat strong {
  margin-top: 2px;
  font-size: 12.5px;
  color: var(--app-text-strong);
  word-break: break-all;
}

.target-code {
  color: #1d4ed8;
}

.mapping-foot {
  margin: 10px 0 0;
  font-size: 11px;
  color: var(--app-text-muted);
}

.diff-toolbar {
  display: flex;
  align-items: flex-end;
  gap: 10px;
  flex-wrap: wrap;
  margin-bottom: 12px;
}

.diff-select {
  display: flex;
  flex-direction: column;
  gap: 4px;
  width: 240px;
}

.diff-select label {
  font-size: 11px;
  font-weight: 600;
  color: var(--app-text-muted);
}

.diff-arrow {
  padding-bottom: 7px;
  color: #94a3b8;
}

.diff-loading {
  padding: 8px 0;
}

.inline-empty-text {
  margin: 0 0 12px;
  max-width: 46ch;
  font-size: 11.5px;
  line-height: 1.6;
  color: var(--app-text-muted);
}

.gate-grid {
  display: flex;
  flex-direction: column;
  gap: 7px;
}

.gate-item {
  border: 1px solid #eef2f7;
  border-radius: 9px;
  overflow: hidden;
  background: #fff;
}

.gate-item.is-failed {
  border-color: #fecaca;
  background: #fffafa;
}

.gate-item.is-warning {
  border-color: #fde68a;
  background: #fffdf5;
}

.gate-row {
  display: flex;
  align-items: center;
  gap: 9px;
  width: 100%;
  padding: 9px 10px;
  border: none;
  background: transparent;
  text-align: left;
  cursor: pointer;
}

.gate-icon {
  display: grid;
  place-items: center;
  width: 24px;
  height: 24px;
  flex-shrink: 0;
  border-radius: 6px;
  background: #f1f5f9;
  color: #64748b;
}

.is-passed .gate-icon {
  background: #dcfce7;
  color: #15803d;
}

.is-failed .gate-icon {
  background: #fee2e2;
  color: #b91c1c;
}

.is-warning .gate-icon {
  background: #fef3c7;
  color: #b45309;
}

.gate-copy {
  display: flex;
  flex-direction: column;
  min-width: 0;
  flex: 1;
  line-height: 1.3;
}

.gate-copy strong {
  font-size: 11.5px;
  color: var(--app-text-strong);
}

.gate-copy span {
  font-size: 10px;
  color: var(--app-text-muted);
}

.gate-issues {
  padding: 4px 10px 9px 43px;
  border-top: 1px dashed #eef2f7;
}

.gate-issues p {
  display: flex;
  align-items: flex-start;
  gap: 6px;
  flex-wrap: wrap;
  margin: 6px 0 0;
  font-size: 10.5px;
  line-height: 1.5;
  color: var(--app-text-muted);
}

.unmatched-issues {
  margin-top: 10px;
  padding: 9px 10px;
  border: 1px dashed #e2e8f0;
  border-radius: 8px;
}

.unmatched-title {
  margin: 0 0 6px;
  font-size: 10.5px;
  font-weight: 650;
  color: var(--app-text-muted);
}

.unmatched-issues p {
  display: flex;
  gap: 6px;
  flex-wrap: wrap;
  margin: 4px 0 0;
  font-size: 10.5px;
  color: var(--app-text-muted);
}

.gate-foot {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
  margin: 12px 0;
  font-size: 11px;
  color: var(--app-text-muted);
}

.freeze-button {
  margin-bottom: 12px;
}

.freeze-result {
  padding: 12px;
  border: 1px solid #bbf7d0;
  border-radius: 10px;
  background: #f6fef9;
}

.freeze-result__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.freeze-version {
  font-size: 13px;
  font-weight: 700;
  color: var(--app-text-strong);
}

.fingerprint-label {
  margin: 8px 0 3px;
  font-size: 10px;
  font-weight: 650;
  letter-spacing: 0.6px;
  color: var(--app-text-muted);
}

.fingerprint {
  display: block;
  padding: 6px 8px;
  border-radius: 6px;
  background: #fff;
  border: 1px solid #e2e8f0;
  color: #334155;
  font-size: 10.5px;
  word-break: break-all;
}

.freeze-meta {
  display: flex;
  flex-wrap: wrap;
  gap: 6px 14px;
  margin: 8px 0;
  font-size: 10.5px;
  color: var(--app-text-muted);
}

.freeze-preview {
  margin-bottom: 12px;
}

.freeze-placeholder {
  display: flex;
  align-items: flex-start;
  gap: 8px;
  padding: 10px;
  margin-bottom: 12px;
  border: 1px dashed #e2e8f0;
  border-radius: 9px;
  background: #fbfdff;
}

.lock-glyph {
  display: grid;
  place-items: center;
  width: 24px;
  height: 24px;
  flex-shrink: 0;
  border-radius: 6px;
  background: #f1f5f9;
  color: #64748b;
}

.freeze-placeholder p {
  margin: 0;
  font-size: 10.5px;
  line-height: 1.6;
  color: var(--app-text-muted);
}

.prepare-result {
  margin-top: 12px;
  padding: 11px 12px;
  border: 1px solid #fde68a;
  border-radius: 9px;
  background: #fffdf5;
}

.prepare-result p {
  margin: 6px 0;
  font-size: 11px;
  line-height: 1.6;
  color: var(--app-text-muted);
}

.prepare-link {
  font-size: 11.5px;
  font-weight: 600;
}

.prepare-hint {
  margin: 10px 0 0;
  font-size: 11px;
  color: var(--app-text-muted);
}

.schedule-form :deep(.el-form-item) {
  margin-bottom: 10px;
}

.schedule-actions {
  display: flex;
  align-items: center;
  gap: 8px;
}

.schedule-current {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
  margin-top: 10px;
  padding: 8px 10px;
  border-radius: 8px;
  background: #f8fafc;
  font-size: 11px;
  color: var(--app-text-muted);
}

.schedule-current code {
  color: var(--app-text-strong);
}

.schedule-hint {
  margin: 10px 0 0;
  font-size: 10.5px;
  line-height: 1.6;
  color: #94a3b8;
}

.safety-head {
  display: flex;
  align-items: flex-start;
  gap: 9px;
}

.safety-icon {
  display: grid;
  place-items: center;
  width: 30px;
  height: 30px;
  flex-shrink: 0;
  border-radius: 8px;
  background: #effbf6;
  color: #0f766e;
}

.safety-head strong {
  font-size: 12.5px;
  color: var(--app-text-strong);
}

.safety-head p {
  margin: 2px 0 0;
  font-size: 10.5px;
  line-height: 1.55;
  color: var(--app-text-muted);
}

.safety-list {
  display: flex;
  flex-direction: column;
  gap: 6px;
  margin: 12px 0 0;
  padding: 0;
  list-style: none;
}

.safety-list li {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 11px;
  color: var(--app-text-muted);
}

.safety-list .el-icon {
  color: #16a34a;
}

@media (max-width: 1500px) {
  .studio-workspace {
    grid-template-columns: minmax(280px, 320px) minmax(0, 1fr);
  }

  .studio-col--right {
    grid-column: span 2;
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

@media (max-width: 1100px) {
  .studio-workspace {
    grid-template-columns: 1fr;
  }

  .studio-col--right {
    grid-column: span 1;
    grid-template-columns: 1fr;
  }

  .mapping-summary {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

@media (max-width: 720px) {
  .source-grid,
  .preset-grid,
  .mapping-summary {
    grid-template-columns: 1fr;
  }

  .diff-select {
    width: 100%;
  }
}
</style>
