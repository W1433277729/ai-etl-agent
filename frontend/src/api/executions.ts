import { apiClient } from '@/api/client'

/**
 * 运行中心 / 执行监控 API。
 *
 * 契约来源：
 * - `项目分析及任务.md` T5.4 与 `ExecutionDetailResponse` 字段清单
 * - `backend/app/models/execution.py`（ExecutionRun / QualityReport 字段）
 *
 * 说明：后端 T5.3/T5.4 由另一终端并行交付；本客户端对列表响应兼容
 * `ExecutionRun[]` 与 `{ items, total }` 两种包装，并容忍 Decimal 以字符串返回。
 */

export type ExecutionStatus =
  | 'QUEUED'
  | 'STARTING'
  | 'RUNNING_SHADOW'
  | 'VERIFYING_QUALITY'
  | 'SWAPPING_ATOMIC'
  | 'SUCCEEDED'
  | 'ABORTED_BY_SUPERVISOR'
  | 'FAILED_ENGINE'
  | 'ROLLING_BACK'
  | 'ROLLED_BACK'

export type NumericValue = number | string | null

export interface ExecutionRun {
  id: string
  tenant_id: string
  pipeline_version_id: string
  preparation_id: string
  capability_jti: string
  operator_id: string
  engine_job_id: string | null
  status: ExecutionStatus
  read_rows: number
  valid_write_rows: number
  error_redirect_rows: number
  write_bytes: number
  avg_throughput_rps: NumericValue
  amplification_ratio: NumericValue
  rejection_rate: NumericValue
  root_cause_diagnosis_json: Record<string, unknown> | null
  started_at: string | null
  finished_at: string | null
  paused?: boolean
  created_at: string
  updated_at: string
  // 列表接口可能补充的展示字段（可选）。
  pipeline_name?: string | null
  version_sha256?: string | null
  version_no?: number | null
}

export interface QualityReport {
  id: string
  execution_run_id: string
  total_read_rows: number
  valid_rows: number
  error_rows: number
  rejection_rate: NumericValue
  error_code_distribution: Record<string, number>
  violated_samples_masked: Record<string, unknown>[]
  swap_executed: boolean
  created_at: string
}

/** T5.2 结构化根因诊断（字段与任务卡一致）。 */
export interface RootCauseDiagnosis {
  breach_type: string
  summary_zh: string
  dominant_error_code: string | null
  rejection_rate_actual: NumericValue
  threshold_limit: NumericValue
  violated_column: string | null
  sample_corrupted_values_masked: Record<string, unknown>[]
  remediation_suggestions: string[]
  // RootCauseDiagnoser 额外字段。
  error_code_distribution?: Record<string, number>
  total_error_rows?: number
  total_read_rows?: number | null
  engine_error?: string | null
  error_table?: string
  pii_masked?: boolean
  generated_at?: string
  breach_detail?: string | null
  amplification_ratio_actual?: NumericValue
}

/** 实时指标序列（后端若返回则直接使用；否则前端轮询累积）。 */
export interface ExecutionMetricPoint {
  elapsed_seconds?: number
  read_rows?: number
  valid_write_rows?: number
  error_redirect_rows?: number
  write_bytes?: number
  avg_throughput_rps?: NumericValue
  rejection_rate?: NumericValue
  amplification_ratio?: NumericValue
  recorded_at?: string
}

export interface ExecutionDetailResponse {
  run: ExecutionRun
  quality_report: QualityReport | null
  root_cause_diagnosis: RootCauseDiagnosis | null
  target_table_row_count: number | null
  shadow_table_row_count: number | null
  error_table_row_count: number | null
  /** 最新累计指标快照（Redis Hash `etl:run:{run_id}:metrics` 或 execution_runs 行）。 */
  live_metrics?: Record<string, number> | null
  /** 真实 micro-batch 采样序列（Redis List `etl:run:{run_id}:series`，后端已降级兜底）。 */
  metrics_series: ExecutionMetricPoint[]
}

export interface ExecutionListResponse {
  items: ExecutionRun[]
  total: number
}

/**
 * 中断 / 回滚动作的响应。
 *
 * 后端两个端点返回的字段是超集关系：
 * - `POST /executions/{run_id}/abort` -> `AbortExecutionResponse`
 * - `POST /executions/{run_id}/rollback` -> `RollbackExecutionResponse`
 * 这里按并集建模，未返回的字段为 `undefined`。
 */
export interface ExecutionActionResponse {
  run: ExecutionRun
  ledger_hash: string | null
  quality_report?: QualityReport | null
  root_cause_diagnosis?: RootCauseDiagnosis | null
  swap_executed?: boolean
  capability_jti?: string
  cleaned_shadow_rows?: number
  shadow_rows_before?: number | null
  shadow_rows_after?: number | null
  target_rows_before?: number | null
  target_rows_after?: number | null
  target_intact?: boolean
}

export const ACTIVE_EXECUTION_STATUSES: ReadonlySet<ExecutionStatus> = new Set([
  'QUEUED',
  'STARTING',
  'RUNNING_SHADOW',
  'VERIFYING_QUALITY',
  'SWAPPING_ATOMIC',
  'ROLLING_BACK',
])

export const TERMINAL_EXECUTION_STATUSES: ReadonlySet<ExecutionStatus> = new Set([
  'SUCCEEDED',
  'ABORTED_BY_SUPERVISOR',
  'FAILED_ENGINE',
  'ROLLED_BACK',
])

export function toNumber(value: NumericValue | undefined): number {
  if (value === null || value === undefined || value === '') {
    return 0
  }
  const parsed = typeof value === 'number' ? value : Number(value)
  return Number.isFinite(parsed) ? parsed : 0
}

function normalizeExecutionList(
  payload: ExecutionRun[] | ExecutionListResponse,
): ExecutionListResponse {
  if (Array.isArray(payload)) {
    return { items: payload, total: payload.length }
  }
  return {
    items: Array.isArray(payload.items) ? payload.items : [],
    total: typeof payload.total === 'number' ? payload.total : payload.items?.length ?? 0,
  }
}

export interface ExecutionLogEntry {
  timestamp: string
  level: string
  message: string
}

export interface ExecutionLogResponse {
  run_id: string
  items: ExecutionLogEntry[]
}

export const executionApi = {
  async list(): Promise<ExecutionListResponse> {
    const { data } = await apiClient.get<ExecutionRun[] | ExecutionListResponse>('/executions')
    return normalizeExecutionList(data)
  },

  async get(runId: string): Promise<ExecutionDetailResponse> {
    const { data } = await apiClient.get<ExecutionDetailResponse>(`/executions/${runId}`)
    return data
  },

  async abort(runId: string, reason?: string): Promise<ExecutionActionResponse> {
    const { data } = await apiClient.post<ExecutionActionResponse>(
      `/executions/${runId}/abort`,
      reason ? { reason } : undefined,
    )
    return data
  },

  async pause(runId: string): Promise<{ run: ExecutionRun; paused: boolean }> {
    const { data } = await apiClient.post<{ run: ExecutionRun; paused: boolean }>(
      `/executions/${runId}/pause`,
    )
    return data
  },

  async resume(runId: string): Promise<{ run: ExecutionRun; paused: boolean }> {
    const { data } = await apiClient.post<{ run: ExecutionRun; paused: boolean }>(
      `/executions/${runId}/resume`,
    )
    return data
  },

  async logs(runId: string): Promise<ExecutionLogResponse> {
    const { data } = await apiClient.get<ExecutionLogResponse>(`/executions/${runId}/logs`)
    return data
  },

  async rollback(runId: string, reason?: string): Promise<ExecutionActionResponse> {
    const { data } = await apiClient.post<ExecutionActionResponse>(
      `/executions/${runId}/rollback`,
      reason ? { reason } : undefined,
    )
    return data
  },
}
