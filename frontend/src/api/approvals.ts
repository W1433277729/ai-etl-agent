import { apiClient } from '@/api/client'

/**
 * 轻量审批与审计日志 API。
 *
 * 契约来源：
 * - `backend/app/api/v1/approvals.py`
 * - `backend/app/schemas/approval.py`
 */

export type RiskLevel = 'P0_BLOCKED' | 'P1_LOW' | 'P2_MEDIUM' | 'P3_HIGH'
export type ApprovalStatus =
  | 'PENDING'
  | 'PARTIALLY_APPROVED'
  | 'APPROVED'
  | 'REJECTED'
  | 'EXPIRED'
export type ApprovalDecisionInput = 'APPROVED' | 'REJECTED'

export interface ApprovalCreateRequest {
  pipeline_version_id: string
  comment?: string | null
}

export interface ApprovalDecisionRequest {
  decision: ApprovalDecisionInput
  comment?: string | null
}

export interface ApprovalView {
  id: string
  tenant_id: string
  project_id: string | null
  pipeline_version_id: string
  requester_id: string
  approver_id: string | null
  second_approver_id: string | null
  risk_level: RiskLevel
  version_fingerprint: string
  required_approvals: number
  status: ApprovalStatus
  request_comment: string | null
  decision_comment: string | null
  decided_at: string | null
  expires_at: string
  created_at: string | null
  updated_at: string | null
}

export interface ApprovalListResponse {
  items: ApprovalView[]
  total: number
}

export interface AuditLogView {
  id: string
  tenant_id: string
  actor_id: string
  action: string
  resource_type: string
  resource_id: string | null
  artifact_hash: string | null
  details_json: Record<string, unknown>
  created_at: string | null
}

export interface AuditLogListResponse {
  items: AuditLogView[]
  total: number
}

export const approvalsApi = {
  async create(payload: ApprovalCreateRequest): Promise<ApprovalView> {
    const { data } = await apiClient.post<ApprovalView>('/approvals', payload)
    return data
  },

  async list(
    options: { status?: ApprovalStatus; limit?: number; offset?: number } = {},
  ): Promise<ApprovalListResponse> {
    const { data } = await apiClient.get<ApprovalListResponse>('/approvals', {
      params: {
        limit: options.limit ?? 50,
        offset: options.offset ?? 0,
        ...(options.status ? { status: options.status } : {}),
      },
    })
    return data
  },

  async decide(approvalId: string, payload: ApprovalDecisionRequest): Promise<ApprovalView> {
    const { data } = await apiClient.post<ApprovalView>(
      `/approvals/${approvalId}/decide`,
      payload,
    )
    return data
  },

  async listAuditLogs(
    options: { action?: string; resource_type?: string; limit?: number; offset?: number } = {},
  ): Promise<AuditLogListResponse> {
    const { data } = await apiClient.get<AuditLogListResponse>('/audit-logs', {
      params: {
        limit: options.limit ?? 50,
        offset: options.offset ?? 0,
        ...(options.action ? { action: options.action } : {}),
        ...(options.resource_type ? { resource_type: options.resource_type } : {}),
      },
    })
    return data
  },
}
