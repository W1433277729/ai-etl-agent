import { apiClient, getActiveProjectId, getStoredToken } from '@/api/client'

/**
 * Pipeline Studio API 强类型客户端。
 *
 * 契约来源（逐字段对齐）：
 * - `backend/app/api/v1/studio.py`
 * - `backend/app/schemas/studio.py`
 * - `backend/app/schemas/etl_plan.py`
 *
 * 路由前缀：`/api/v1/studio`
 */

// ---------------------------------------------------------------------------
// 枚举与基础状态
// ---------------------------------------------------------------------------
export type PipelineStatus =
  | 'DRAFT'
  | 'VERSION_FROZEN'
  | 'IN_APPROVAL'
  | 'ACTIVE'
  | 'ARCHIVED'

export type ConversationWorkflowStatus =
  | 'RUNNING'
  | 'INTERRUPTED_CLARIFICATION'
  | 'GATE_FAILED'
  | 'COMPLETED'

export type ChatStatus =
  | 'INTERRUPTED_CLARIFICATION'
  | 'COMPLETED'
  | 'GATE_FAILED'
  | 'RUNNING'

export type GateSeverity = 'P0_BLOCKED' | 'ERROR' | 'WARNING'
export type ClarificationKind = 'TEXT' | 'SINGLE_SELECT' | 'CONFIRM'
export type ResumeAction = 'RETRY_PLAN_GENERATION' | 'ABORT'

// ---------------------------------------------------------------------------
// Pipeline / Session
// ---------------------------------------------------------------------------
export interface StudioPipeline {
  id: string
  tenant_id: string
  name: string
  description: string | null
  source_datasource_id: string
  target_datasource_id: string
  current_version_id: string | null
  created_by: string
  status: PipelineStatus
  created_at: string
  updated_at: string
}

export interface PipelineListItem extends StudioPipeline {
  project_id: string | null
  current_version_sha256: string | null
  version_total: number
}

export interface PipelineListResponse {
  items: PipelineListItem[]
  total: number
}

export interface ConversationSession {
  id: string
  pipeline_id: string
  langgraph_thread_id: string
  maker_id: string
  workflow_status: ConversationWorkflowStatus | string
  pending_clarification: Record<string, unknown> | null
  created_at: string
  updated_at: string
}

export interface CreatePipelineRequest {
  name: string
  description?: string | null
  source_datasource_id: string
  target_datasource_id: string
}

export interface CreatePipelineResponse {
  pipeline: StudioPipeline
  session: ConversationSession
}

// ---------------------------------------------------------------------------
// Gate / Clarification
// ---------------------------------------------------------------------------
export interface GateIssue {
  code: string
  message: string
  severity: GateSeverity | string
  location: string
  repairable: boolean
}

export interface GateReport {
  passed: boolean
  errors: GateIssue[]
  warnings: GateIssue[]
  ast_digest: string
  can_auto_repair: boolean
}

export interface ClarificationQuestion {
  question_id: string
  slot: string
  prompt: string
  kind: ClarificationKind
  options: string[]
  required: boolean
}

export interface ClarificationRequest {
  request_id: string
  reason: string
  questions: ClarificationQuestion[]
  gate_errors: GateIssue[]
}

// ---------------------------------------------------------------------------
// DAG
// ---------------------------------------------------------------------------
export type DagNodeKind = 'SOURCE' | 'TRANSFORM' | 'SINK' | 'ERROR_SINK'

export interface DagNode {
  id: string
  label: string
  kind: DagNodeKind
  data: Record<string, unknown>
}

export interface DagEdge {
  id: string
  source: string
  target: string
  label: string
}

export interface DagGraph {
  nodes: DagNode[]
  edges: DagEdge[]
}

// ---------------------------------------------------------------------------
// EtlPlan / QualityContract / SupervisionContract（etl_plan.py）
// ---------------------------------------------------------------------------
export type JoinType = 'INNER' | 'LEFT' | 'RIGHT' | 'FULL'
export type WriteMode = 'SHADOW_ATOMIC_SWAP' | 'APPEND'
export type PiiTransform =
  | 'NONE'
  | 'MASK_PHONE'
  | 'MASK_ID_CARD'
  | 'MASK_EMAIL'
  | 'MASK_NAME'
export type JsonValueKind = 'STRING' | 'NUMBER' | 'BOOLEAN'

export interface JoinClause {
  left_table: string
  left_column: string
  right_table: string
  right_column: string
  join_type: JoinType
  extra_predicates: string[]
}

export interface DedupStrategy {
  partition_keys: string[]
  order_by_column: string
  order_direction: 'ASC' | 'DESC'
}

export interface PiiWaiver {
  source_table: string
  column: string
  justification: string
  declared_by_role: 'APPROVER' | 'ADMIN' | 'DATA_APPROVER' | 'SECURITY_APPROVER'
}

export interface FieldMapping {
  source_table: string
  source_column: string
  target_column: string
  cast_to: string | null
  expression: string | null
  pii_transform: PiiTransform
  json_value_kind: JsonValueKind
}

export interface EtlPlan {
  source_tables: string[]
  join_conditions: JoinClause[]
  dedup_strategy: DedupStrategy | null
  field_mappings: FieldMapping[]
  target_table: string
  shadow_table: string
  error_table: string
  primary_keys: string[]
  write_mode: WriteMode
  pii_waivers: PiiWaiver[]
}

export interface QualityRule {
  rule_id: string
  column: string
  sql_predicate: string
  error_code: string
  description: string
}

export interface QualityContract {
  rules: QualityRule[]
  max_rejection_rate: number
}

export interface RuntimeSupervisionContract {
  max_read_rows: number
  max_write_bytes: number
  max_execution_seconds: number
  max_amplification_ratio: number
  max_rejection_rate: number
}

// ---------------------------------------------------------------------------
// Chat / Resume
// ---------------------------------------------------------------------------
export interface ChatRequest {
  message: string
}

export interface ChatResponse {
  status: ChatStatus
  pipeline_id: string
  session_id: string
  thread_id: string
  workflow_status: ConversationWorkflowStatus | string
  /** 候选制品来源：`DETERMINISTIC` 或具体 LLM 客户端类名。 */
  generation_provider: string
  /** LLM 不可用/输出非法时的确定性回退说明。 */
  generation_fallback_note: string | null
  clarification_request: ClarificationRequest | null
  candidate_etl_plan: EtlPlan | null
  candidate_hocon: string | null
  dag: DagGraph | null
  gate_report: GateReport | null
  specialist_trace?: Record<string, unknown>[]
}

export interface ResumeRequest {
  answers: Record<string, unknown>
  action?: ResumeAction | null
}

// ---------------------------------------------------------------------------
// 实时事件流（SSE）
// ---------------------------------------------------------------------------
export type StudioEventType =
  | 'node.started'
  | 'node.completed'
  | 'clarification'
  | 'gate.completed'
  | 'artifact.ready'
  | 'run.completed'
  | 'run.failed'

export interface StudioEvent {
  event_id: string
  type: StudioEventType | string
  node: string
  status: string
  payload: Record<string, unknown>
  timestamp: string
}

interface StreamCallbacks {
  onEvent(event: StudioEvent): void
  signal?: AbortSignal
  lastEventId?: string | null
}

function apiBase(): string {
  return (apiClient.defaults.baseURL || '/api/v1').replace(/\/+$/, '')
}

function streamHeaders(lastEventId?: string | null): Record<string, string> {
  const headers: Record<string, string> = {
    Accept: 'text/event-stream',
    'Content-Type': 'application/json',
  }
  const token = getStoredToken()
  if (token) {
    headers.Authorization = `Bearer ${token}`
  }
  const projectId = getActiveProjectId()
  if (projectId) {
    headers['X-Project-Id'] = projectId
  }
  if (lastEventId) {
    headers['Last-Event-ID'] = lastEventId
  }
  return headers
}

/** 解析单个 SSE 帧（``id:`` / ``event:`` / ``data:``）。 */
export function parseSseFrame(frame: string): StudioEvent | null {
  let data = ''
  for (const line of frame.replace(/\r\n/g, '\n').split('\n')) {
    if (line.startsWith('data:')) {
      data += (data ? '\n' : '') + line.slice(5).trimStart()
    }
  }
  if (!data) {
    return null
  }
  try {
    const parsed = JSON.parse(data) as StudioEvent
    if (parsed && typeof parsed.type === 'string') {
      return parsed
    }
  } catch {
    // 心跳/注释帧或半包数据：交由调用方继续读取。
  }
  return null
}

async function consumeEventStream(
  response: Response,
  onEvent: (event: StudioEvent) => void,
): Promise<ChatResponse | null> {
  if (!response.body) {
    throw new Error('当前浏览器不支持流式响应')
  }
  const reader = response.body.getReader()
  const decoder = new TextDecoder()
  let buffer = ''
  let finalResponse: ChatResponse | null = null
  let failure: string | null = null
  for (;;) {
    const { value, done } = await reader.read()
    if (done) {
      break
    }
    buffer += decoder.decode(value, { stream: true })
    let boundary = buffer.indexOf('\n\n')
    while (boundary >= 0) {
      const frame = buffer.slice(0, boundary)
      buffer = buffer.slice(boundary + 2)
      const event = parseSseFrame(frame)
      if (event) {
        onEvent(event)
        if (event.type === 'run.completed' && event.payload) {
          finalResponse = event.payload as unknown as ChatResponse
        } else if (event.type === 'run.failed') {
          failure = String(event.payload?.error_code || 'GRAPH_EXECUTION_FAILED')
        }
      }
      boundary = buffer.indexOf('\n\n')
    }
  }
  if (failure) {
    throw new Error(`STREAM_RUN_FAILED:${failure}`)
  }
  return finalResponse
}

// ---------------------------------------------------------------------------
// Immutable PipelineVersion / Diff
// ---------------------------------------------------------------------------
export interface FreezeVersionRequest {
  session_id?: string | null
}

export interface FreezeVersionResponse {
  pipeline_version_id: string
  version_no: number
  version_sha256: string
  gate_status: 'PASSED'
  ledger_seq_no: number
  ledger_hash: string
}

export interface PipelineVersionSummary {
  id: string
  pipeline_id: string
  version_no: number
  version_sha256: string
  gate_status: string
  created_by: string
  created_at: string
}

export interface SchemaColumn {
  name: string
  type: string
}

export interface SchemaMappingSnapshot {
  source_columns: SchemaColumn[]
  target_columns: SchemaColumn[]
  primary_keys: string[]
  field_mappings: FieldMapping[]
}

export interface PipelineVersionDetail extends PipelineVersionSummary {
  etl_plan: EtlPlan
  hocon_content: string
  quality_contract: QualityContract
  supervision_contract: RuntimeSupervisionContract
  schema_mapping: SchemaMappingSnapshot
  gate_report: GateReport
}

export interface PipelineVersionListResponse {
  items: PipelineVersionSummary[]
  total: number
}

export interface MappingChange {
  target_column: string
  before: FieldMapping | null
  after: FieldMapping | null
}

export interface SchemaMappingDiff {
  added: FieldMapping[]
  removed: FieldMapping[]
  changed: MappingChange[]
}

export interface QualityRuleChange {
  rule_id: string
  before: QualityRule | null
  after: QualityRule | null
}

export interface QualityRulesDiff {
  added: QualityRule[]
  removed: QualityRule[]
  changed: QualityRuleChange[]
}

export interface VersionDiffResponse {
  pipeline_id: string
  v1: PipelineVersionSummary
  v2: PipelineVersionSummary
  schema_mapping: SchemaMappingDiff
  quality_rules: QualityRulesDiff
  hocon_diff: string[]
  hocon_identical: boolean
}

// ---------------------------------------------------------------------------
// API
// ---------------------------------------------------------------------------
export const studioApi = {
  async listPipelines(): Promise<PipelineListResponse> {
    const { data } = await apiClient.get<PipelineListResponse>('/studio/pipelines')
    return data
  },

  async createPipeline(payload: CreatePipelineRequest): Promise<CreatePipelineResponse> {
    const { data } = await apiClient.post<CreatePipelineResponse>('/studio/pipelines', payload)
    return data
  },

  async chat(pipelineId: string, payload: ChatRequest): Promise<ChatResponse> {
    const { data } = await apiClient.post<ChatResponse>(
      `/studio/pipelines/${pipelineId}/chat`,
      payload,
    )
    return data
  },

  /**
   * 流式运行 LangGraph：`fetch + ReadableStream` 解析 `text/event-stream`。
   *
   * 原生 `EventSource` 无法携带 Authorization 头，因此这里显式使用 fetch；
   * 返回 `run.completed` 事件中的完整 `ChatResponse`，与同步 `/chat` 一致。
   */
  async chatStream(
    pipelineId: string,
    payload: ChatRequest,
    callbacks: StreamCallbacks,
  ): Promise<ChatResponse | null> {
    const response = await fetch(
      `${apiBase()}/studio/pipelines/${pipelineId}/chat/stream`,
      {
        method: 'POST',
        headers: streamHeaders(callbacks.lastEventId),
        body: JSON.stringify(payload),
        signal: callbacks.signal,
      },
    )
    if (!response.ok) {
      throw new Error(`STREAM_HTTP_${response.status}`)
    }
    return consumeEventStream(response, callbacks.onEvent)
  },

  /**
   * 断线续传：从 `Last-Event-ID` 之后回放事件并继续跟随。
   *
   * 调用方需要通过 `AbortSignal` 控制跟随时长；收到 `run.completed` /
   * `run.failed` 后应立即 abort，避免长连接悬挂。
   */
  async streamPipelineEvents(
    pipelineId: string,
    callbacks: StreamCallbacks,
  ): Promise<ChatResponse | null> {
    const response = await fetch(
      `${apiBase()}/studio/pipelines/${pipelineId}/events`,
      {
        method: 'GET',
        headers: streamHeaders(callbacks.lastEventId),
        signal: callbacks.signal,
      },
    )
    if (!response.ok) {
      throw new Error(`EVENTS_HTTP_${response.status}`)
    }
    return consumeEventStream(response, callbacks.onEvent)
  },

  async resume(pipelineId: string, payload: ResumeRequest): Promise<ChatResponse> {
    const { data } = await apiClient.post<ChatResponse>(
      `/studio/pipelines/${pipelineId}/resume`,
      payload,
    )
    return data
  },

  async freezeVersion(
    pipelineId: string,
    payload: FreezeVersionRequest = {},
  ): Promise<FreezeVersionResponse> {
    const { data } = await apiClient.post<FreezeVersionResponse>(
      `/studio/pipelines/${pipelineId}/freeze-version`,
      payload,
    )
    return data
  },

  async listVersions(pipelineId: string): Promise<PipelineVersionListResponse> {
    const { data } = await apiClient.get<PipelineVersionListResponse>(
      `/studio/pipelines/${pipelineId}/versions`,
    )
    return data
  },

  async getVersion(pipelineId: string, versionId: string): Promise<PipelineVersionDetail> {
    const { data } = await apiClient.get<PipelineVersionDetail>(
      `/studio/pipelines/${pipelineId}/versions/${versionId}`,
    )
    return data
  },

  async diffVersions(
    pipelineId: string,
    v1: string,
    v2: string,
  ): Promise<VersionDiffResponse> {
    const { data } = await apiClient.get<VersionDiffResponse>(
      `/studio/pipelines/${pipelineId}/versions/diff`,
      { params: { v1, v2 } },
    )
    return data
  },
}
