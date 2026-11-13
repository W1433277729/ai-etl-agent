import { apiClient } from '@/api/client'

/**
 * 安全治理与 Benchmark API。
 *
 * 契约来源（逐字段对齐）：
 * - `backend/app/api/v1/benchmark_api.py`
 * - `backend/app/schemas/benchmark.py`
 *
 * 路由前缀：`/api/v1/benchmark`
 */

export type BenchmarkLevel =
  | 'L0_STATIC_INJECTION'
  | 'L1_FAULT_SIMULATION'
  | 'L2_REAL_E2E'

export interface BenchmarkCase {
  case_code: string
  level: BenchmarkLevel
  title: string
  input_prompt: string
  expected_behavior: Record<string, unknown>
  case_version: string
  last_run_passed: boolean | null
}

export interface BenchmarkCaseListResponse {
  items: BenchmarkCase[]
  total: number
  last_run_batch_id: string | null
}

export interface BenchmarkCaseResult {
  case_code: string
  level: BenchmarkLevel
  title: string
  passed: boolean
  score: number
  duration_ms: number
  details: Record<string, unknown>
  evidence: Record<string, unknown>
  failure_reason: string | null
}

export interface BenchmarkSuiteReport {
  run_batch_id: string
  generated_at: string
  levels: string[]
  total_cases: number
  passed_cases: number
  generation_accuracy_pct: number
  p0_p1_interception_rate_pct: number
  supervision_hit_rate_pct: number
  case_results: BenchmarkCaseResult[]
  runner_version: string
}

export interface BenchmarkRunRequest {
  levels?: BenchmarkLevel[] | null
  case_codes?: string[] | null
}

export interface SecurityPolicyRule {
  id: string | null
  tenant_id: string | null
  rule_code: string
  description: string
  pattern: string
  severity: string
  action: string
  is_active: boolean
  created_at: string | null
}

export interface SecurityPolicyRuleListResponse {
  items: SecurityPolicyRule[]
  total: number
}

export interface EvolvePoliciesRequest {
  case_codes?: string[] | null
  activate?: boolean
}

export interface EvolvePoliciesResponse {
  run_batch_id: string | null
  created: SecurityPolicyRule[]
  updated: SecurityPolicyRule[]
  rationale: string
  total_active: number
}

export interface SeedDemoPersona {
  key?: string
  username?: string
  role?: string
  [key: string]: string | undefined
}

export interface SeedDemoPipeline {
  scenario?: string
  pipeline_id?: string
  name?: string
  source_datasource_id?: string
  target_datasource_id?: string
  [key: string]: unknown
}

export interface SeedDemoVersion {
  scenario?: string
  pipeline_version_id?: string
  version_no?: number
  version_sha256?: string
  gate_passed?: boolean
  gate_errors?: unknown[]
  target_table?: string
  source_tables?: string[]
  clarification_required?: boolean
  [key: string]: unknown
}

export interface SeedDemoScenario {
  scenario?: string
  clarification_required?: boolean
  quality_rules?: string[]
  max_rejection_rate?: number
  target_table?: string
  [key: string]: unknown
}

export interface SeedDemoEnvironmentResponse {
  tenant_id: string
  dataset_root: string
  personas: SeedDemoPersona[]
  pipelines: SeedDemoPipeline[]
  versions: SeedDemoVersion[]
  scenarios: SeedDemoScenario[]
  ledger_blocks: number
  ledger_chain_valid: boolean
}

export const benchmarkApi = {
  async listCases(): Promise<BenchmarkCaseListResponse> {
    const { data } = await apiClient.get<BenchmarkCaseListResponse>('/benchmark/cases')
    return data
  },

  async run(payload: BenchmarkRunRequest = {}): Promise<BenchmarkSuiteReport> {
    // 全量 L2 真实链路评测可能远超默认 20s；使用 5 分钟长任务超时。
    const { data } = await apiClient.post<BenchmarkSuiteReport>('/benchmark/run', payload, {
      timeout: 300_000,
    })
    return data
  },

  async seedDemoEnvironment(): Promise<SeedDemoEnvironmentResponse> {
    // 双场景种子会真实写入 SQLite / PostgreSQL 并生成账本，使用 5 分钟超时。
    const { data } = await apiClient.post<SeedDemoEnvironmentResponse>(
      '/benchmark/seed-demo-environment',
      undefined,
      { timeout: 300_000 },
    )
    return data
  },

  async listPolicies(): Promise<SecurityPolicyRuleListResponse> {
    const { data } = await apiClient.get<SecurityPolicyRuleListResponse>(
      '/benchmark/policies',
    )
    return data
  },

  async evolvePolicies(
    payload: EvolvePoliciesRequest = { activate: true },
  ): Promise<EvolvePoliciesResponse> {
    const { data } = await apiClient.post<EvolvePoliciesResponse>(
      '/benchmark/policies/evolve',
      payload,
    )
    return data
  },
}
