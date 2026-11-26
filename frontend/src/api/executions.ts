import { apiClient } from '@/api/client'

/**
 * 运行中心 / 执行监控 API。
 *
 * 契约来源：
 * - `backend/app/api/v1/executions.py`
 * - `backend/app/schemas/execution.py`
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

export interface TriggerExecutionRequest {
  pipeline_version_id: string
  approval_id?: string | null
}

export interface ExecutionRun {
  id: string
  tenant_id: string
  pipeline_id?: string | null
  pipeline_name?: string | null
  pipeline_version_id: string
  version_sha256?: string | null
  approval_id?: string | null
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
  started_at: string | null
  finished_at: string | null
  paused?: boolean
  created_at: string
  updated_at: string
}

export interface TriggerExecutionResponse {
  run: ExecutionRun
  audit_log_id: string
  dispatched: boolean
}

export interface QualityReport {
  id: string | null
  execution_run_id: string
  total_read_rows: number
  valid_rows: number
  error_rows: number
  rejection_rate: NumericValue
  error_code_distribution: Record<string, number>
  violated_samples_masked: Record<string, unknown>[]
  swap_executed: boolean
  created_at: string | null
}

export type AiAnalysisStatus = 'SKIPPED' | 'PENDING' | 'COMPLETED' | 'FAILED'

export interface RootCauseDiagnosis {
  breach_type: string
  summary_zh: string
  dominant_error_code: string | null
  rejection_rate_actual: NumericValue
  threshold_limit: NumericValue
  violated_column: string | null
  sample_corrupted_values_masked: Record<string, unknown>[]
  remediation_suggestions: string[]
  error_code_distribution?: Record<string, number>
  total_error_rows?: number
  total_read_rows?: number | null
  engine_error?: string | null
  error_table?: string
  pii_masked?: boolean
  generated_at?: string
  ai_enhanced?: boolean
  ai_analysis_status?: AiAnalysisStatus
  suggested_etl_plan_patch?: Record<string, unknown> | null
}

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
  live_metrics?: Record<string, number> | null
  metrics_series: ExecutionMetricPoint[]
}

export interface ExecutionListResponse {
  items: ExecutionRun[]
  total: number
}

export interface ExecutionActionResponse {
  run: ExecutionRun
  audit_log_id?: string | null
  quality_report?: QualityReport | null
  root_cause_diagnosis?: RootCauseDiagnosis | null
  swap_executed?: boolean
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
  async trigger(payload: TriggerExecutionRequest): Promise<TriggerExecutionResponse> {
    const { data } = await apiClient.post<TriggerExecutionResponse>('/executions', payload)
    return data
  },

  async list(
    options: { status?: ExecutionStatus; limit?: number; offset?: number } = {},
  ): Promise<ExecutionListResponse> {
    const { data } = await apiClient.get<ExecutionListResponse>('/executions', {
      params: {
        limit: options.limit ?? 50,
        offset: options.offset ?? 0,
        ...(options.status ? { status: options.status } : {}),
      },
    })
    return data
  },

  async get(runId: string): Promise<ExecutionDetailResponse> {
    const { data } = await apiClient.get<ExecutionDetailResponse>(`/executions/${runId}`)
    return data
  },

  async abort(runId: string, reason = '人工紧急中断'): Promise<ExecutionActionResponse> {
    const { data } = await apiClient.post<ExecutionActionResponse>(
      `/executions/${runId}/abort`,
      { reason },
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
