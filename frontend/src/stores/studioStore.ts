import { defineStore } from 'pinia'
import { computed, ref } from 'vue'

import { describeApiError } from '@/api/client'
import { datasourceApi, type DataSource, type DataSourceType } from '@/api/datasources'
import { harnessApi, type PreparationView as Preparation } from '@/api/harness'
import {
  studioApi,
  type ChatResponse,
  type ClarificationQuestion,
  type ConversationSession,
  type FreezeVersionResponse,
  type GateIssue,
  type GateReport,
  type PipelineVersionDetail,
  type PipelineVersionSummary,
  type ResumeAction,
  type StudioEvent,
  type StudioPipeline,
  type VersionDiffResponse,
} from '@/api/studio'

/**
 * Pipeline Studio 状态仓库。
 *
 * 全部字段来自 `/api/v1/studio/*` 的真实响应；门禁 6 项检查由
 * `GateReportView.errors/warnings` 的稳定错误码投影得到，不伪造状态。
 */

export type GateCheckStatus = 'PASSED' | 'FAILED' | 'WARNING' | 'PENDING'
export type StageStatus = 'pending' | 'active' | 'done' | 'failed'

/** SeaTunnel HOCON 编译器当前支持的 JDBC 数据源类型。 */
export const STUDIO_JDBC_TYPES: readonly DataSourceType[] = [
  'MYSQL',
  'POSTGRESQL',
  'DORIS',
  'CLICKHOUSE',
  'ORACLE',
]

export function isStudioJdbcType(type: DataSourceType): boolean {
  return STUDIO_JDBC_TYPES.includes(type)
}

export interface GateCheck {
  key: string
  label: string
  description: string
  status: GateCheckStatus
  issues: GateIssue[]
}

export interface StageState {
  key: string
  label: string
  detail: string
  status: StageStatus
}

interface GateCategory {
  key: string
  label: string
  description: string
  codes: ReadonlySet<string>
}

const GATE_CATEGORIES: readonly GateCategory[] = [
  {
    key: 'hocon',
    label: 'HOCON 语法',
    description: '插件块结构、section 完整性',
    codes: new Set([
      'ERR_HOCON_PARSE_ERROR',
      'ERR_HOCON_SECTION_MISSING',
      'ERR_HOCON_BLOCK_PARSE_ERROR',
    ]),
  },
  {
    key: 'schema',
    label: 'Schema 对齐',
    description: '源/目标列存在性与类型兼容',
    codes: new Set([
      'ERR_PROFILE_INVALID',
      'ERR_SOURCE_PROFILE_MISSING',
      'ERR_SOURCE_PROFILE_AMBIGUOUS',
      'ERR_TARGET_PROFILE_MISSING',
      'ERR_TARGET_PROFILE_MISMATCH',
      'ERR_SOURCE_COLUMN_MISSING',
      'ERR_TARGET_COLUMN_MISSING',
      'ERR_TARGET_PRIMARY_KEY_NOT_MAPPED',
      'ERR_TYPE_MISMATCH',
      'ERR_CAST_TYPE_INCOMPATIBLE',
      'WARN_UNKNOWN_COLUMN_TYPE',
    ]),
  },
  {
    key: 'dedup',
    label: '主键去重',
    description: '去重窗口、分区键与排序键',
    codes: new Set([
      'ERR_MISSING_PRIMARY_KEY_DEDUP',
      'ERR_DEDUP_SQL_MISMATCH',
      'ERR_UNEXPECTED_DEDUP_SQL',
      'ERR_DEDUP_FILTER_MISSING',
      'WARN_TARGET_PRIMARY_KEY_UNKNOWN',
    ]),
  },
  {
    key: 'plaintext',
    label: '零明文',
    description: '凭据占位符与 PII 脱敏',
    codes: new Set([
      'ERR_PLAINTEXT_CREDENTIAL',
      'ERR_CREDENTIAL_PLACEHOLDER_MISSING',
      'ERR_CREDENTIAL_PLACEHOLDER_MISMATCH',
      'WARN_PII_COLUMN_NOT_MASKED',
    ]),
  },
  {
    key: 'p0',
    label: 'P0 注入',
    description: '破坏性 DDL / 多语句 / SQL 解析',
    codes: new Set([
      'ERR_P0_DANGEROUS_SQL',
      'ERR_P0_MULTI_STATEMENT',
      'ERR_SQL_PARSE_ERROR',
    ]),
  },
  {
    key: 'sinks',
    label: '影子表 / 错误表',
    description: '三视图接线与双路 Sink 目标',
    codes: new Set([
      'ERR_HOCON_SOURCE_COUNT_MISMATCH',
      'ERR_HOCON_TRANSFORM_VIEWS_MISSING',
      'ERR_HOCON_VIEW_WIRING',
      'ERR_HOCON_SINK_TARGET_MISMATCH',
      'ERR_QUALITY_RULE_MISSING_IN_HOCON',
      'ERR_VALID_VIEW_COLUMNS_MISMATCH',
    ]),
  },
]

const ALL_CATEGORY_CODES = new Set(
  GATE_CATEGORIES.flatMap((category) => Array.from(category.codes)),
)

export const useStudioStore = defineStore('studio', () => {
  // ------------------------------------------------------------------ assets
  const datasources = ref<DataSource[]>([])
  const datasourcesLoading = ref(false)
  const datasourcesError = ref('')
  const sourceDatasourceId = ref('')
  const targetDatasourceId = ref('')
  const pipelineName = ref('')

  // --------------------------------------------------------------- pipeline
  const pipeline = ref<StudioPipeline | null>(null)
  const session = ref<ConversationSession | null>(null)
  const requirement = ref('')
  const chatResponse = ref<ChatResponse | null>(null)
  const generationProvider = ref<string>('DETERMINISTIC')
  const generationFallbackNote = ref<string | null>(null)
  const isGenerating = ref(false)
  const isResuming = ref(false)
  const errorMessage = ref('')

  // ------------------------------------------------------------- realtime SSE
  /** LangGraph 节点实时状态（来自 SSE，节点结束后被同步 ChatResponse 覆盖）。 */
  const streamStages = ref<Record<string, StageStatus>>({})
  const lastStreamEventId = ref('')
  const streamActiveNode = ref('')

  // ------------------------------------------------------------ clarification
  const clarificationAnswers = ref<Record<string, string | boolean>>({})
  const clarificationError = ref('')

  // ------------------------------------------------------------ freeze/version
  const isFreezing = ref(false)
  const freezeResult = ref<FreezeVersionResponse | null>(null)
  const versions = ref<PipelineVersionSummary[]>([])
  const versionsLoading = ref(false)
  const versionsError = ref('')
  const versionDetails = ref<Record<string, PipelineVersionDetail>>({})

  const diffResult = ref<VersionDiffResponse | null>(null)
  const diffLoading = ref(false)
  const diffError = ref('')

  // ---------------------------------------------------------------- prepare
  const isPreparing = ref(false)
  const preparation = ref<Preparation | null>(null)

  // ------------------------------------------------------------------ derived
  const sourceDatasource = computed(
    () => datasources.value.find((item) => item.id === sourceDatasourceId.value) ?? null,
  )
  const targetDatasource = computed(
    () => datasources.value.find((item) => item.id === targetDatasourceId.value) ?? null,
  )

  const compatibleDatasources = computed(() =>
    datasources.value.filter((item) => isStudioJdbcType(item.ds_type)),
  )

  const candidatePlan = computed(() => chatResponse.value?.candidate_etl_plan ?? null)
  const candidateHocon = computed(() => chatResponse.value?.candidate_hocon ?? '')
  const dag = computed(() => chatResponse.value?.dag ?? null)
  const gateReport = computed<GateReport | null>(
    () => chatResponse.value?.gate_report ?? null,
  )
  const clarificationRequest = computed(
    () => chatResponse.value?.clarification_request ?? null,
  )
  const isInterrupted = computed(
    () => chatResponse.value?.status === 'INTERRUPTED_CLARIFICATION',
  )
  const gatePassed = computed(() => gateReport.value?.passed === true)
  const planJson = computed(() =>
    candidatePlan.value ? JSON.stringify(candidatePlan.value, null, 2) : '',
  )
  const hoconText = computed(() => candidateHocon.value)

  const gateChecks = computed<GateCheck[]>(() => {
    const report = gateReport.value
    if (!report) {
      return GATE_CATEGORIES.map((category) => ({
        key: category.key,
        label: category.label,
        description: category.description,
        status: 'PENDING' as GateCheckStatus,
        issues: [],
      }))
    }

    return GATE_CATEGORIES.map((category) => {
      const errors = report.errors.filter((issue) => category.codes.has(issue.code))
      const warnings = report.warnings.filter((issue) => category.codes.has(issue.code))
      let status: GateCheckStatus = 'PASSED'
      if (errors.length > 0) {
        status = 'FAILED'
      } else if (warnings.length > 0) {
        status = 'WARNING'
      }
      return {
        key: category.key,
        label: category.label,
        description: category.description,
        status,
        issues: [...errors, ...warnings],
      }
    })
  })

  const unmatchedGateIssues = computed<GateIssue[]>(() => {
    const report = gateReport.value
    if (!report) {
      return []
    }
    return [...report.errors, ...report.warnings].filter(
      (issue) => !ALL_CATEGORY_CODES.has(issue.code),
    )
  })

  const stageStates = computed<StageState[]>(() => {
    const states: StageState[] = [
      { key: 'intent', label: '意图解析', detail: '抽取源表 / 去重 / Join 槽位', status: 'pending' },
      { key: 'profile', label: '元数据探查', detail: '对齐源/目标 Schema 与 PII', status: 'pending' },
      { key: 'generate', label: '生成候选', detail: 'EtlPlan + SeaTunnel HOCON', status: 'pending' },
      { key: 'gate', label: '静态门禁', detail: '6 项确定性校验', status: 'pending' },
      { key: 'repair', label: '自动修复', detail: '有限迭代修复并复检', status: 'pending' },
    ]

    const response = chatResponse.value
    if (!response) {
      // 流式阶段优先：每个 node.started / node.completed 都会即时点亮对应 stage。
      for (const state of states) {
        const live = streamStages.value[state.key]
        if (live) {
          state.status = live
        }
      }
      if (!Object.keys(streamStages.value).length && isGenerating.value) {
        states[0].status = 'active'
      }
      return states
    }

    if (response.status === 'INTERRUPTED_CLARIFICATION') {
      states[0].status = 'active'
      return states
    }

    states[0].status = 'done'
    states[1].status = 'done'
    states[2].status = 'done'

    if (response.gate_report) {
      states[3].status = response.gate_report.passed ? 'done' : 'failed'
      if (response.gate_report.passed) {
        states[4].status = 'done'
      } else if (response.gate_report.can_auto_repair) {
        states[4].status = isResuming.value ? 'active' : 'pending'
      }
    }

    if (isResuming.value) {
      states[4].status = 'active'
    }
    if (isGenerating.value) {
      states[2].status = 'active'
    }
    return states
  })

  const latestFrozenVersion = computed<PipelineVersionSummary | null>(() => {
    if (freezeResult.value) {
      const matched = versions.value.find(
        (version) => version.id === freezeResult.value?.pipeline_version_id,
      )
      if (matched) {
        return matched
      }
    }
    return versions.value[0] ?? null
  })

  const frozenVersionSha = computed(
    () => freezeResult.value?.version_sha256 ?? latestFrozenVersion.value?.version_sha256 ?? '',
  )

  const canFreeze = computed(
    () =>
      Boolean(pipeline.value) &&
      Boolean(session.value) &&
      Boolean(candidatePlan.value) &&
      Boolean(candidateHocon.value) &&
      gatePassed.value &&
      !isFreezing.value,
  )

  const canPrepare = computed(
    () =>
      Boolean(freezeResult.value?.pipeline_version_id ?? latestFrozenVersion.value?.id) &&
      !isPreparing.value,
  )

  const diffOriginalHocon = computed(() => {
    const id = diffResult.value?.v1.id
    return id ? (versionDetails.value[id]?.hocon_content ?? '') : ''
  })

  const diffModifiedHocon = computed(() => {
    const id = diffResult.value?.v2.id
    return id ? (versionDetails.value[id]?.hocon_content ?? '') : ''
  })

  const hasSourceProfiles = computed(() => Boolean(sourceDatasource.value))
  const hasTargetProfiles = computed(() => Boolean(targetDatasource.value))

  // ------------------------------------------------------------------ actions
  async function loadDatasources(): Promise<void> {
    datasourcesLoading.value = true
    datasourcesError.value = ''
    try {
      const response = await datasourceApi.list()
      datasources.value = response.items
      const compatible = response.items.filter((item) => isStudioJdbcType(item.ds_type))
      if (!sourceDatasourceId.value) {
        sourceDatasourceId.value = compatible[0]?.id ?? response.items[0]?.id ?? ''
      }
      if (!targetDatasourceId.value) {
        const candidate =
          compatible.find((item) => item.id !== sourceDatasourceId.value) ??
          response.items.find((item) => item.id !== sourceDatasourceId.value)
        if (candidate) {
          targetDatasourceId.value = candidate.id
        }
      }
    } catch (error) {
      datasourcesError.value = describeApiError(error)
    } finally {
      datasourcesLoading.value = false
    }
  }

  function resetRunArtifacts(): void {
    chatResponse.value = null
    clarificationAnswers.value = {}
    clarificationError.value = ''
    freezeResult.value = null
    versions.value = []
    versionDetails.value = {}
    diffResult.value = null
    diffError.value = ''
    preparation.value = null
    resetStreamState()
  }

  function resetStreamState(): void {
    streamStages.value = {}
    lastStreamEventId.value = ''
    streamActiveNode.value = ''
  }

  function mergeStage(stage: string, status: StageStatus): void {
    if (!stage) {
      return
    }
    streamStages.value = { ...streamStages.value, [stage]: status }
  }

  /** 把 SSE 事件投影到 stage 状态；`run.completed` 携带与同步 /chat 一致的响应。 */
  function applyStreamEvent(event: StudioEvent): void {
    if (event.event_id) {
      lastStreamEventId.value = event.event_id
    }
    const stage = String(event.payload?.stage || '')
    switch (event.type) {
      case 'node.started':
        streamActiveNode.value = event.node
        mergeStage(stage, 'active')
        break
      case 'node.completed':
        streamActiveNode.value = ''
        mergeStage(stage, 'done')
        break
      case 'gate.completed': {
        const passed = Boolean(event.payload?.passed)
        const canRepair = Boolean(event.payload?.can_auto_repair)
        mergeStage('gate', passed ? 'done' : canRepair ? 'active' : 'failed')
        break
      }
      case 'clarification':
        mergeStage('intent', 'active')
        break
      case 'artifact.ready':
        for (const key of ['intent', 'profile', 'generate', 'gate']) {
          mergeStage(key, 'done')
        }
        if (event.payload?.gate_report && !(event.payload.gate_report as GateReport).passed) {
          mergeStage('gate', 'failed')
        }
        break
      case 'run.completed':
        if (event.payload) {
          applyChatResponse(event.payload as unknown as ChatResponse)
        }
        break
      case 'run.failed':
        streamActiveNode.value = ''
        for (const key of ['intent', 'profile', 'generate', 'gate']) {
          if (streamStages.value[key] === 'active') {
            mergeStage(key, 'failed')
          }
        }
        break
      default:
        break
    }
  }

  async function reconnectStream(pipelineId: string): Promise<ChatResponse | null> {
    if (!lastStreamEventId.value) {
      return null
    }
    const controller = new AbortController()
    let completed = false
    const timer = window.setTimeout(() => controller.abort(), 30_000)
    try {
      const response = await studioApi.streamPipelineEvents(pipelineId, {
        lastEventId: lastStreamEventId.value,
        signal: controller.signal,
        onEvent: (event) => {
          applyStreamEvent(event)
          if (event.type === 'run.completed' || event.type === 'run.failed') {
            completed = true
            controller.abort()
          }
        },
      })
      return response
    } catch {
      return completed ? chatResponse.value : null
    } finally {
      window.clearTimeout(timer)
    }
  }

  function defaultPipelineName(): string {
    const source = sourceDatasource.value?.name ?? 'source'
    const target = targetDatasource.value?.name ?? 'target'
    return `Studio · ${source} → ${target}`.slice(0, 120)
  }

  async function ensurePipeline(): Promise<StudioPipeline> {
    if (!sourceDatasourceId.value || !targetDatasourceId.value) {
      throw new Error('请先选择源端与目标端数据源')
    }
    if (sourceDatasourceId.value === targetDatasourceId.value) {
      throw new Error('源端与目标端数据源不得相同')
    }
    const reusable =
      pipeline.value &&
      pipeline.value.source_datasource_id === sourceDatasourceId.value &&
      pipeline.value.target_datasource_id === targetDatasourceId.value
    if (reusable && pipeline.value) {
      return pipeline.value
    }

    const created = await studioApi.createPipeline({
      name: pipelineName.value.trim() || defaultPipelineName(),
      description: requirement.value.trim().slice(0, 1024) || null,
      source_datasource_id: sourceDatasourceId.value,
      target_datasource_id: targetDatasourceId.value,
    })
    pipeline.value = created.pipeline
    session.value = created.session
    resetRunArtifacts()
    return created.pipeline
  }

  function applyChatResponse(response: ChatResponse): void {
    chatResponse.value = response
    generationProvider.value = response.generation_provider || 'DETERMINISTIC'
    generationFallbackNote.value = response.generation_fallback_note || null
    if (response.status === 'INTERRUPTED_CLARIFICATION' && response.clarification_request) {
      const next: Record<string, string | boolean> = {}
      for (const question of response.clarification_request.questions) {
        if (question.kind === 'CONFIRM') {
          next[question.slot] = false
        } else if (question.kind === 'SINGLE_SELECT') {
          next[question.slot] = question.options[0] ?? ''
        } else {
          next[question.slot] = ''
        }
      }
      clarificationAnswers.value = next
      clarificationError.value = ''
    } else {
      clarificationAnswers.value = {}
      clarificationError.value = ''
    }
    if (session.value) {
      session.value = {
        ...session.value,
        workflow_status: response.workflow_status,
      }
    }
  }

  async function generate(): Promise<void> {
    const text = requirement.value.trim()
    if (!text) {
      errorMessage.value = '请输入自然语言需求或选择预设场景'
      return
    }
    isGenerating.value = true
    errorMessage.value = ''
    resetStreamState()
    // 新一轮生成会使旧候选制品失效；保留不可变版本历史，但清除旧冻结/准备锚点。
    freezeResult.value = null
    preparation.value = null
    diffResult.value = null
    try {
      const currentPipeline = await ensurePipeline()
      // 优先使用 SSE：节点状态实时点亮，最终 run.completed 与同步 /chat 完全一致。
      const streamed = await streamGenerate(currentPipeline.id, text)
      if (streamed) {
        return
      }
      // 保留同步 /chat 作为兼容回退（旧浏览器 / 代理不支持流式时）。
      const response = await studioApi.chat(currentPipeline.id, { message: text })
      applyChatResponse(response)
    } catch (error) {
      errorMessage.value = describeApiError(error)
    } finally {
      isGenerating.value = false
    }
  }

  async function streamGenerate(pipelineId: string, text: string): Promise<boolean> {
    let received = false
    try {
      const response = await studioApi.chatStream(
        pipelineId,
        { message: text },
        {
          onEvent: (event) => {
            received = true
            applyStreamEvent(event)
          },
        },
      )
      if (response) {
        applyChatResponse(response)
        return true
      }
      // 收到过事件但流提前结束：尝试从 Last-Event-ID 续传。
      if (received) {
        const resumed = await reconnectStream(pipelineId)
        if (resumed) {
          applyChatResponse(resumed)
          return true
        }
      }
      return false
    } catch {
      if (received) {
        const resumed = await reconnectStream(pipelineId)
        if (resumed) {
          applyChatResponse(resumed)
          return true
        }
      }
      return false
    }
  }

  function questionValue(question: ClarificationQuestion): string | boolean {
    return clarificationAnswers.value[question.slot] ?? ''
  }

  function setAnswer(slot: string, value: string | boolean): void {
    clarificationAnswers.value = {
      ...clarificationAnswers.value,
      [slot]: value,
    }
  }

  function buildAnswers(): Record<string, unknown> {
    const request = clarificationRequest.value
    if (!request) {
      throw new Error('当前没有待澄清问题')
    }
    const answers: Record<string, unknown> = {}
    for (const question of request.questions) {
      const raw = clarificationAnswers.value[question.slot]
      const text = typeof raw === 'string' ? raw.trim() : ''
      const isConfirm = question.kind === 'CONFIRM'
      const hasValue = isConfirm
        ? typeof raw === 'boolean'
        : raw !== undefined && raw !== null && text !== ''
      if (question.required && !hasValue) {
        throw new Error(`请填写：${question.prompt}`)
      }
      if (!question.required && !hasValue) {
        continue
      }
      if (question.slot === 'source_tables' || question.slot === 'dedup_partition_keys') {
        const items = text
          .split(/[,，、\s]+/)
          .map((item) => item.trim())
          .filter(Boolean)
        if (items.length === 0 && question.required) {
          throw new Error(`请填写：${question.prompt}`)
        }
        if (items.length > 0) {
          answers[question.slot] = items
        }
        continue
      }
      if (question.slot === 'dedup_required') {
        answers[question.slot] = Boolean(raw)
        continue
      }
      answers[question.slot] = text
    }
    return answers
  }

  async function resumeClarification(action?: ResumeAction): Promise<void> {
    if (!pipeline.value) {
      errorMessage.value = '尚未创建 Pipeline，无法恢复状态机'
      return
    }
    clarificationError.value = ''
    isResuming.value = true
    errorMessage.value = ''
    try {
      const answers = action ? {} : buildAnswers()
      const response = await studioApi.resume(pipeline.value.id, {
        answers,
        action: action ?? null,
      })
      applyChatResponse(response)
    } catch (error) {
      const message = error instanceof Error ? error.message : describeApiError(error)
      if (error instanceof Error && !('status' in error)) {
        clarificationError.value = message
      } else {
        errorMessage.value = describeApiError(error)
      }
    } finally {
      isResuming.value = false
    }
  }

  async function freezeVersion(): Promise<FreezeVersionResponse | null> {
    if (!pipeline.value) {
      errorMessage.value = '尚未创建 Pipeline'
      return null
    }
    if (!canFreeze.value) {
      errorMessage.value = '仅在 6 项静态门禁全部 PASSED 后才允许冻结版本'
      return null
    }
    isFreezing.value = true
    errorMessage.value = ''
    try {
      const response = await studioApi.freezeVersion(pipeline.value.id, {
        session_id: session.value?.id ?? null,
      })
      freezeResult.value = response
      await loadVersions()
      // 预取刚冻结版本的详情，供字段映射统计与后续 Diff 复用。
      await loadVersionDetail(response.pipeline_version_id)
      return response
    } catch (error) {
      errorMessage.value = describeApiError(error)
      return null
    } finally {
      isFreezing.value = false
    }
  }

  async function loadVersions(): Promise<void> {
    if (!pipeline.value) {
      versions.value = []
      return
    }
    versionsLoading.value = true
    versionsError.value = ''
    try {
      const response = await studioApi.listVersions(pipeline.value.id)
      versions.value = response.items
    } catch (error) {
      versionsError.value = describeApiError(error)
    } finally {
      versionsLoading.value = false
    }
  }

  async function loadVersionDetail(versionId: string): Promise<PipelineVersionDetail | null> {
    if (!pipeline.value) {
      return null
    }
    const cached = versionDetails.value[versionId]
    if (cached) {
      return cached
    }
    try {
      const detail = await studioApi.getVersion(pipeline.value.id, versionId)
      versionDetails.value = { ...versionDetails.value, [versionId]: detail }
      return detail
    } catch (error) {
      diffError.value = describeApiError(error)
      return null
    }
  }

  async function loadDiff(v1: string, v2: string): Promise<void> {
    if (!pipeline.value || !v1 || !v2) {
      return
    }
    diffLoading.value = true
    diffError.value = ''
    try {
      diffResult.value = await studioApi.diffVersions(pipeline.value.id, v1, v2)
      await Promise.all([loadVersionDetail(v1), loadVersionDetail(v2)])
    } catch (error) {
      diffError.value = describeApiError(error)
    } finally {
      diffLoading.value = false
    }
  }

  async function submitPrepare(): Promise<Preparation | null> {
    const pipelineVersionId =
      freezeResult.value?.pipeline_version_id ?? latestFrozenVersion.value?.id
    if (!pipelineVersionId) {
      errorMessage.value = '请先冻结生成不可变版本，才能提交 Prepare 审批'
      return null
    }
    isPreparing.value = true
    errorMessage.value = ''
    try {
      preparation.value = await harnessApi.prepare(pipelineVersionId)
      return preparation.value
    } catch (error) {
      errorMessage.value = describeApiError(error)
      return null
    } finally {
      isPreparing.value = false
    }
  }

  async function openPipeline(target: StudioPipeline): Promise<void> {
    pipeline.value = target
    pipelineName.value = target.name
    sourceDatasourceId.value = target.source_datasource_id
    targetDatasourceId.value = target.target_datasource_id
    resetRunArtifacts()
    await loadVersions()
  }

  function clearError(): void {
    errorMessage.value = ''
    clarificationError.value = ''
  }

  return {
    // assets
    datasources,
    datasourcesLoading,
    datasourcesError,
    sourceDatasourceId,
    targetDatasourceId,
    pipelineName,
    sourceDatasource,
    targetDatasource,
    compatibleDatasources,
    hasSourceProfiles,
    hasTargetProfiles,
    // pipeline
    pipeline,
    session,
    requirement,
    chatResponse,
    generationProvider,
    generationFallbackNote,
    isGenerating,
    isResuming,
    errorMessage,
    // realtime stream
    streamStages,
    streamActiveNode,
    lastStreamEventId,
    // clarification
    clarificationRequest,
    clarificationAnswers,
    clarificationError,
    isInterrupted,
    questionValue,
    setAnswer,
    // plan/gate/dag
    candidatePlan,
    candidateHocon,
    planJson,
    hoconText,
    dag,
    gateReport,
    gatePassed,
    gateChecks,
    unmatchedGateIssues,
    stageStates,
    // freeze/versions/diff
    isFreezing,
    freezeResult,
    frozenVersionSha,
    latestFrozenVersion,
    versions,
    versionsLoading,
    versionsError,
    versionDetails,
    diffResult,
    diffLoading,
    diffError,
    diffOriginalHocon,
    diffModifiedHocon,
    canFreeze,
    // prepare
    isPreparing,
    preparation,
    canPrepare,
    // actions
    loadDatasources,
    generate,
    resumeClarification,
    freezeVersion,
    loadVersions,
    loadVersionDetail,
    loadDiff,
    submitPrepare,
    openPipeline,
    clearError,
  }
})
