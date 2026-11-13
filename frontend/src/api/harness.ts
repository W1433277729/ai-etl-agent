import { apiClient } from '@/api/client'
import type { RuntimeSupervisionContract } from '@/api/studio'

/**
 * Harness 审批与 Commit API。
 *
 * 契约来源（逐字段对齐）：
 * - `backend/app/schemas/harness.py`
 * - `项目分析及任务.md` T4.2 / T4.3 / T4.4 / T4.5
 * - `backend/app/models/harness.py`
 *
 * 安全约定：响应只包含准备单事实、审批槽位与账本锚点，
 * 不包含 Capability Token 明文或任何凭据。
 */

export type RiskLevel = 'P0_BLOCKED' | 'P1_LOW' | 'P2_MEDIUM' | 'P3_HIGH'
export type PreparationStatus =
  | 'DRAFT'
  | 'FROZEN_PENDING_APPROVAL'
  | 'PARTIALLY_APPROVED'
  | 'FULLY_APPROVED'
  | 'REJECTED'
  | 'COMMITTED'
  | 'EXPIRED'
export type ApprovalSlotType = 'DATA_REVIEW' | 'SECURITY_REVIEW'
export type ApprovalDecision = 'PENDING' | 'APPROVED' | 'REJECTED'
export type ApprovalDecisionInput = 'APPROVED' | 'REJECTED'
export type RoleName = 'MAKER' | 'DATA_APPROVER' | 'SECURITY_APPROVER' | 'OPERATOR' | 'AUDITOR'
export type SensitivityLevel = 'L1_PUBLIC' | 'L2_INTERNAL' | 'L3_CONFIDENTIAL' | 'L4_RESTRICTED'
export type Environment = 'DEV' | 'STAGING' | 'PROD'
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

export interface ApprovalSlotView {
  id: string
  slot_type: ApprovalSlotType
  required_role: RoleName
  approver_id: string | null
  decision: ApprovalDecision
  comment: string | null
  decided_at: string | null
  signature_hash: string | null
}

export interface PreparationView {
  id: string
  tenant_id: string
  pipeline_id: string | null
  pipeline_version_id: string
  maker_id: string
  status: PreparationStatus
  pdp_risk_level: RiskLevel
  preparation_fingerprint: string
  environment: Environment
  data_sensitivity_level: SensitivityLevel
  resource_scope: Record<string, unknown>
  budget_quota: Partial<RuntimeSupervisionContract> & Record<string, unknown>
  rollback_plan: Record<string, unknown>
  secret_refs: string[]
  estimated_impact_rows: number
  pdp_rationale: string[]
  approval_slots: ApprovalSlotView[]
  expires_at: string
  created_at: string
  can_commit: boolean
}

export interface PreparationListResponse {
  items: PreparationView[]
  total: number
}

export interface PrepareRequest {
  pipeline_version_id: string
  expires_in_minutes?: number
  justification?: string | null
}

export interface ApprovalDecisionRequest {
  slot_type: ApprovalSlotType
  decision: ApprovalDecisionInput
  comment: string
}

export interface CommitRequest {
  comment?: string | null
}

export interface CommitExecutionResponse {
  execution_run_id: string
  preparation_id: string
  capability_jti: string
  outbox_event_id: string
  ledger_hash: string
  preparation_fingerprint: string
  artifact_sha256: string
  preparation_status: PreparationStatus
  execution_status: ExecutionStatus
  capability_expires_at: string
}

export interface LedgerVerificationReport {
  tenant_id: string
  total_blocks: number
  is_valid: boolean
  head_hash: string
  broken_at_seq_no: number | null
  error_detail: string | null
}

/** `GET /harness/ledger` 的单区块视图（`EvidenceLedgerEntryView`）。 */
export interface EvidenceLedgerEntry {
  id: string | null
  tenant_id: string
  seq_no: number
  prev_hash: string
  current_hash: string
  timestamp_iso: string
  timestamp_text: string
  actor_id: string
  event_type: string
  artifact_hash: string
  payload: Record<string, unknown>
  ed25519_signature: string
}

export interface LedgerListResponse {
  tenant_id: string
  items: EvidenceLedgerEntry[]
  total: number
}

/** 列表响应兼容数组与 `{ items, total }` 两种后端包装。 */
function normalizePreparationList(
  payload: PreparationView[] | PreparationListResponse,
): PreparationListResponse {
  if (Array.isArray(payload)) {
    return { items: payload, total: payload.length }
  }
  return {
    items: Array.isArray(payload.items) ? payload.items : [],
    total: typeof payload.total === 'number' ? payload.total : payload.items?.length ?? 0,
  }
}

export const harnessApi = {
  async prepare(
    pipelineVersionId: string,
    options: { expiresInMinutes?: number; justification?: string } = {},
  ): Promise<PreparationView> {
    const body: PrepareRequest = {
      pipeline_version_id: pipelineVersionId,
      expires_in_minutes: options.expiresInMinutes ?? 60,
      justification: options.justification ?? null,
    }
    const { data } = await apiClient.post<PreparationView>('/harness/prepare', body)
    return data
  },

  async listPreparations(
    options: { status?: PreparationStatus; limit?: number; offset?: number } = {},
  ): Promise<PreparationListResponse> {
    const { data } = await apiClient.get<PreparationView[] | PreparationListResponse>(
      '/harness/preparations',
      {
        params: {
          limit: options.limit ?? 200,
          offset: options.offset ?? 0,
          ...(options.status ? { status: options.status } : {}),
        },
      },
    )
    return normalizePreparationList(data)
  },

  async getPreparation(preparationId: string): Promise<PreparationView> {
    const { data } = await apiClient.get<PreparationView>(
      `/harness/preparations/${preparationId}`,
    )
    return data
  },

  async approve(
    preparationId: string,
    payload: ApprovalDecisionRequest,
  ): Promise<PreparationView> {
    const { data } = await apiClient.post<PreparationView>(
      `/harness/preparations/${preparationId}/approve`,
      payload,
    )
    return data
  },

  async commit(preparationId: string, comment?: string): Promise<CommitExecutionResponse> {
    const body: CommitRequest = { comment: comment ?? null }
    const { data } = await apiClient.post<CommitExecutionResponse>(
      `/harness/preparations/${preparationId}/commit`,
      body,
    )
    return data
  },

  async listLedger(
    options: { limit?: number; offset?: number } = {},
  ): Promise<LedgerListResponse> {
    const { data } = await apiClient.get<LedgerListResponse>('/harness/ledger', {
      params: {
        limit: options.limit ?? 200,
        offset: options.offset ?? 0,
      },
    })
    return data
  },

  async verifyLedger(): Promise<LedgerVerificationReport> {
    // 全链逐块重算 SHA256 + Ed25519 验签，长账本可能超过默认 20s。
    const { data } = await apiClient.post<LedgerVerificationReport>(
      '/harness/ledger/verify',
      {},
      { timeout: 120_000 },
    )
    return data
  },
}
