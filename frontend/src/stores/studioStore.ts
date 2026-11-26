import { defineStore } from 'pinia'
import { computed, ref } from 'vue'

import { approvalsApi, type ApprovalView } from '@/api/approvals'
import { describeApiError } from '@/api/client'
import { datasourceApi, type DataSource, type DataSourceType } from '@/api/datasources'
import { executionApi, type TriggerExecutionResponse } from '@/api/executions'
import {
  studioApi,
  type ChatResponse,
  type ConversationSession,
  type FreezeVersionResponse,
  type GateIssue,
  type GateReport,
  type PipelineVersionDetail,
  type PipelineVersionSummary,
  type ResumeAction,
  type StudioPipeline,
  type VersionDiffResponse,
} from '@/api/studio'
import {
  useStudioStream,
  type StageState,
  type StageStatus,
} from '@/composables/useStudioStream'

export type GateCheckStatus = 'PASSED' | 'FAILED' | 'WARNING' | 'PENDING'
export type { StageState, StageStatus }

/** SeaTunnel HOCON 编译器当前支持的 JDBC 数据源类型。 */
export const STUDIO_JDBC_TYPES: readonly DataSourceType[] = ['MYSQL', 'POSTGRESQL', 'DORIS']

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
  const datasources = ref<DataSource[]>([])
  const datasourcesLoading = ref(false)
  const datasourcesError = ref('')
  const sourceDatasourceId = ref('')
  const targetDatasourceId = ref('')
  const pipelineName = ref('')

  const pipeline = ref<StudioPipeline | null>(null)
  const session = ref<ConversationSession | null>(null)
  const requirement = ref('')
  const chatResponse = ref<ChatResponse | null>(null)
  const generationProvider = ref<string>('DETERMINISTIC')
  const generationFallbackNote = ref<string | null>(null)
  const isGenerating = ref(false)
  const isResuming = ref(false)
  const errorMessage = ref('')

  const clarificationAnswers = ref<Record<string, string | boolean>>({})
  const clarificationError = ref('')

  const isFreezing = ref(false)
  const freezeResult = ref<FreezeVersionResponse | null>(null)
  const versions = ref<PipelineVersionSummary[]>([])
  const versionsLoading = ref(false)
  const versionsError = ref('')
  const versionDetails = ref<Record<string, PipelineVersionDetail>>({})

  const diffResult = ref<VersionDiffResponse | null>(null)
  const diffLoading = ref(false)
  const diffError = ref('')

  const isSubmittingApproval = ref(false)
  const approval = ref<ApprovalView | null>(null)
  const isTriggeringRun = ref(false)
  const triggeredRun = ref<TriggerExecutionResponse | null>(null)

  const {
    streamStages,
    lastStreamEventId,
    streamActiveNode,
    resetStreamState,
    streamGenerate,
  } = useStudioStream(applyChatResponse)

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
  const gateReport = computed<GateReport | null>(() => chatResponse.value?.gate_report ?? null)
  const clarificationRequest = computed(() => chatResponse.value?.clarification_request ?? null)
  const isInterrupted = computed(() => chatResponse.value?.status === 'INTERRUPTED_CLARIFICATION')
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
      const status: GateCheckStatus =
        errors.length > 0 ? 'FAILED' : warnings.length > 0 ? 'WARNING' : 'PASSED'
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
    if (!report) return []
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
      for (const state of states) {
        const live = streamStages.value[state.key]
        if (live) state.status = live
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
    if (isResuming.value) states[4].status = 'active'
    if (isGenerating.value) states[2].status = 'active'
    return states
  })

  const latestFrozenVersion = computed<PipelineVersionSummary | null>(() => {
    if (freezeResult.value) {
      const matched = versions.value.find(
        (version) => version.id === freezeResult.value?.pipeline_version_id,
      )
      if (matched) return matched
    }
    return versions.value[0] ?? null
  })

  const frozenVersionId = computed(
    () => freezeResult.value?.pipeline_version_id ?? latestFrozenVersion.value?.id ?? '',
  )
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
  const canSubmitApproval = computed(
    () => Boolean(frozenVersionId.value) && !isSubmittingApproval.value,
  )
  const canTriggerDevRun = computed(
    () =>
      Boolean(frozenVersionId.value) &&
      targetDatasource.value?.environment === 'DEV' &&
      !isTriggeringRun.value,
  )
  const diffOriginalHocon = computed(() => {
    const id = diffResult.value?.v1.id
    return id ? (versionDetails.value[id]?.hocon_content ?? '') : ''
  })
  const diffModifiedHocon = computed(() => {
    const id = diffResult.value?.v2.id
    return id ? (versionDetails.value[id]?.hocon_content ?? '') : ''
  })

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
        if (candidate) targetDatasourceId.value = candidate.id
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
    approval.value = null
    triggeredRun.value = null
    resetStreamState()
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
    const source = sourceDatasource.value?.name ?? 'source'
    const target = targetDatasource.value?.name ?? 'target'
    const created = await studioApi.createPipeline({
      name: pipelineName.value.trim() || `Studio · ${source} → ${target}`.slice(0, 120),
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
        if (question.kind === 'CONFIRM') next[question.slot] = false
        else if (question.kind === 'SINGLE_SELECT') next[question.slot] = question.options[0] ?? ''
        else next[question.slot] = ''
      }
      clarificationAnswers.value = next
    } else {
      clarificationAnswers.value = {}
    }
    clarificationError.value = ''
    if (session.value) {
      session.value = { ...session.value, workflow_status: response.workflow_status }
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
    freezeResult.value = null
    approval.value = null
    triggeredRun.value = null
    diffResult.value = null
    try {
      const currentPipeline = await ensurePipeline()
      const streamed = await streamGenerate(currentPipeline.id, text)
      if (streamed) return
      const response = await studioApi.chat(currentPipeline.id, { message: text })
      applyChatResponse(response)
    } catch (error) {
      errorMessage.value = describeApiError(error)
    } finally {
      isGenerating.value = false
    }
  }

  function setAnswer(slot: string, value: string | boolean): void {
    clarificationAnswers.value = { ...clarificationAnswers.value, [slot]: value }
  }

  function buildAnswers(): Record<string, unknown> {
    const request = clarificationRequest.value
    if (!request) throw new Error('当前没有待澄清问题')
    const answers: Record<string, unknown> = {}
    for (const question of request.questions) {
      const raw = clarificationAnswers.value[question.slot]
      const text = typeof raw === 'string' ? raw.trim() : ''
      const hasValue =
        question.kind === 'CONFIRM'
          ? typeof raw === 'boolean'
          : raw !== undefined && raw !== null && text !== ''
      if (question.required && !hasValue) {
        throw new Error(`请填写：${question.prompt}`)
      }
      if (!question.required && !hasValue) continue
      if (question.slot === 'source_tables' || question.slot === 'dedup_partition_keys') {
        const items = text
          .split(/[,，、\s]+/)
          .map((item) => item.trim())
          .filter(Boolean)
        if (items.length === 0 && question.required) {
          throw new Error(`请填写：${question.prompt}`)
        }
        if (items.length > 0) answers[question.slot] = items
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
      if (error instanceof Error && !('status' in error)) {
        clarificationError.value = error.message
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
      versions.value = (await studioApi.listVersions(pipeline.value.id)).items
    } catch (error) {
      versionsError.value = describeApiError(error)
    } finally {
      versionsLoading.value = false
    }
  }

  async function loadVersionDetail(versionId: string): Promise<PipelineVersionDetail | null> {
    if (!pipeline.value) return null
    const cached = versionDetails.value[versionId]
    if (cached) return cached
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
    if (!pipeline.value || !v1 || !v2) return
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

  async function submitApproval(comment?: string): Promise<ApprovalView | null> {
    if (!frozenVersionId.value) {
      errorMessage.value = '请先冻结生成不可变版本，才能提交发布审批'
      return null
    }
    isSubmittingApproval.value = true
    errorMessage.value = ''
    try {
      approval.value = await approvalsApi.create({
        pipeline_version_id: frozenVersionId.value,
        comment: comment?.trim() || null,
      })
      return approval.value
    } catch (error) {
      errorMessage.value = describeApiError(error)
      return null
    } finally {
      isSubmittingApproval.value = false
    }
  }

  async function triggerDevExecution(): Promise<TriggerExecutionResponse | null> {
    if (!frozenVersionId.value) {
      errorMessage.value = '请先冻结不可变版本'
      return null
    }
    isTriggeringRun.value = true
    errorMessage.value = ''
    try {
      triggeredRun.value = await executionApi.trigger({
        pipeline_version_id: frozenVersionId.value,
      })
      return triggeredRun.value
    } catch (error) {
      errorMessage.value = describeApiError(error)
      return null
    } finally {
      isTriggeringRun.value = false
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

  return {
    datasources,
    datasourcesLoading,
    datasourcesError,
    sourceDatasourceId,
    targetDatasourceId,
    pipelineName,
    sourceDatasource,
    targetDatasource,
    compatibleDatasources,
    pipeline,
    session,
    requirement,
    chatResponse,
    generationProvider,
    generationFallbackNote,
    isGenerating,
    isResuming,
    errorMessage,
    streamStages,
    streamActiveNode,
    lastStreamEventId,
    clarificationRequest,
    clarificationAnswers,
    clarificationError,
    isInterrupted,
    setAnswer,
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
    isFreezing,
    freezeResult,
    frozenVersionId,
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
    isSubmittingApproval,
    approval,
    canSubmitApproval,
    isTriggeringRun,
    triggeredRun,
    canTriggerDevRun,
    loadDatasources,
    generate,
    resumeClarification,
    freezeVersion,
    loadVersions,
    loadVersionDetail,
    loadDiff,
    submitApproval,
    triggerDevExecution,
    openPipeline,
  }
})
