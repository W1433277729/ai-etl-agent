import axios, { type AxiosError, type AxiosInstance } from 'axios'

/**
 * 强类型 API 客户端。
 *
 * 后端契约来源（100% 对齐）：
 * - `backend/app/api/v1/auth.py` + `backend/app/schemas/auth.py`
 * - `backend/app/api/v1/overview.py`（OverviewSummaryResponse）
 * - `backend/app/schemas/datasource.py`
 *
 * 安全约定：JWT 仅保存在 localStorage，所有请求统一附加 Bearer；
 * 响应体永不含密码 / 密文 / nonce，前端也不缓存任何一次性 `raw_secret`。
 */

// ---------------------------------------------------------------------------
// 全局枚举（与 backend/app/models/enums.py 逐值对齐）
// ---------------------------------------------------------------------------
export const ROLE_VALUES = ['DEVELOPER', 'APPROVER', 'ADMIN'] as const
export type RoleEnum = (typeof ROLE_VALUES)[number]

export const SENSITIVITY_VALUES = [
  'L1_PUBLIC',
  'L2_INTERNAL',
  'L3_CONFIDENTIAL',
  'L4_RESTRICTED',
] as const
export type SensitivityLevel = (typeof SENSITIVITY_VALUES)[number]

// ---------------------------------------------------------------------------
// 认证契约（schemas/auth.py）
// ---------------------------------------------------------------------------
export interface LoginRequest {
  username: string
  password: string
}

/** POST /api/v1/auth/login -> TokenResponse */
export interface TokenResponse {
  access_token: string
  token_type: string
  user_id: string
  tenant_id: string
  roles: RoleEnum[]
  display_name: string
  project_id?: string | null
}

/** GET /api/v1/auth/me -> UserProfileResponse */
export interface UserProfile {
  user_id: string
  tenant_id: string
  username: string
  display_name: string
  roles: RoleEnum[]
  project_id?: string | null
}

/** GET /api/v1/auth/demo-personas -> DemoPersonaResponse[]（永不含密码） */
export interface DemoPersona {
  username: string
  display_name: string
  user_id: string
  tenant_id: string
  roles: RoleEnum[]
}

// ---------------------------------------------------------------------------
// 总览契约（api/v1/overview.py -> OverviewSummaryResponse）
// ---------------------------------------------------------------------------
export interface OverviewSummary {
  tenant_id: string
  datasource_total: number
  datasource_type_distribution: Record<string, number>
  datasource_environment_distribution: Record<string, number>
  pipeline_total: number
  pending_approval_total: number
  execution_total: number
  execution_status_distribution: Record<string, number>
  /** 0 ~ 1 之间的小数；展示时再换算百分比。 */
  execution_success_rate: number
  metadata_profile_total: number
  generated_at: string
}

// ---------------------------------------------------------------------------
// Token 存取（仅浏览器端）
// ---------------------------------------------------------------------------
export const ACCESS_TOKEN_STORAGE_KEY = 'etl_agent.access_token'
export const ACTIVE_PROJECT_STORAGE_KEY = 'etl_agent.active_project'
export const UNAUTHORIZED_EVENT = 'etl:unauthorized'

// localStorage 在隐私模式 / 沙箱 iframe 中可能不可写；内存副本保证当前会话仍可鉴权。
let memoryToken: string | null = null

export function getStoredToken(): string | null {
  if (memoryToken) {
    return memoryToken
  }
  try {
    return window.localStorage.getItem(ACCESS_TOKEN_STORAGE_KEY)
  } catch {
    return null
  }
}

export function setStoredToken(token: string): void {
  memoryToken = token
  try {
    window.localStorage.setItem(ACCESS_TOKEN_STORAGE_KEY, token)
  } catch {
    // 降级为纯内存会话，不打断登录流程。
  }
}

let memoryProjectId: string | null = null

export function getActiveProjectId(): string | null {
  if (memoryProjectId) return memoryProjectId
  try {
    return window.localStorage.getItem(ACTIVE_PROJECT_STORAGE_KEY)
  } catch {
    return null
  }
}

export function setActiveProjectId(projectId: string | null): void {
  memoryProjectId = projectId
  try {
    if (projectId) {
      window.localStorage.setItem(ACTIVE_PROJECT_STORAGE_KEY, projectId)
    } else {
      window.localStorage.removeItem(ACTIVE_PROJECT_STORAGE_KEY)
    }
  } catch {
    /* 忽略存储失败 */
  }
}

export function clearStoredToken(): void {
  memoryToken = null
  try {
    window.localStorage.removeItem(ACCESS_TOKEN_STORAGE_KEY)
  } catch {
    // 忽略隐私模式下的存储异常。
  }
}

// ---------------------------------------------------------------------------
// 错误归一
// ---------------------------------------------------------------------------
interface ApiErrorBody {
  detail?: unknown
  /** Harness 安全内核错误契约：`{"error_code": "...", "message": "..."}`。 */
  error_code?: unknown
  message?: unknown
}

export class ApiError extends Error {
  readonly status: number | null
  readonly detail: string

  constructor(message: string, status: number | null, detail: string) {
    super(message)
    this.name = 'ApiError'
    this.status = status
    this.detail = detail
  }
}

const ERROR_CODE_MESSAGES: Record<string, string> = {
  AUTH_INVALID_CREDENTIALS: '演示账号或密码不正确',
  AUTH_TOKEN_EXPIRED: 'JWT 已过期，请在顶部重新切换演示角色',
  AUTH_INVALID_TOKEN: 'JWT 无效，请重新登录',
  AUTH_MISSING_BEARER_TOKEN: '缺少 Bearer 令牌，请先切换演示角色完成登录',
  DEMO_AUTH_DISABLED_IN_PRODUCTION: '生产环境已禁用演示账号登录',
  DATASOURCE_NOT_FOUND: '数据源不存在或不属于当前租户',
  RBAC_INSUFFICIENT_ROLE: '当前角色缺少该操作所需权限',
  RBAC_INSUFFICIENT_APPROVAL_ROLE: '当前角色不具备审批权限（需要 APPROVER 或 ADMIN）',
  RBAC_DEVELOPER_ROLE_REQUIRED: '当前操作需要 DEVELOPER 或 ADMIN 角色',
  RBAC_OPERATOR_ROLE_REQUIRED: '当前运维控制需要 DEVELOPER 或 ADMIN 角色',
  SOD_VIOLATION_SELF_APPROVAL_FORBIDDEN: '四眼拦截：提交人不得审批自己的审批单',
  SOD_VIOLATION_DUAL_SLOT_SAME_PERSON_FORBIDDEN:
    '四眼拦截：同一审批人不得对高风险审批单重复审批',
  EXTRA_PARAMS_CONTAINS_CREDENTIAL: '扩展参数中禁止出现密码 / Token 等凭据字段',
  SECRET_STORAGE_FAILED: '受管凭据加密落库失败',
  SECRET_RESOLUTION_FAILED: '受管凭据解析失败',
  METADATA_TABLE_NOT_FOUND: '目标表不存在或当前账号不可见',
  EXPLORATION_REQUEST_INVALID: '只读探查请求参数不合法',
  EXPLORER_DRIVER_UNAVAILABLE: '后端缺少该数据源驱动依赖',
  DATASOURCE_UNREACHABLE: '数据源网络不可达或拒绝连接',
  SOD_VIOLATION: '四眼职责分离校验拦截',
  // Studio / LangGraph
  PIPELINE_NOT_FOUND: 'Pipeline 不存在或不属于当前租户',
  CONVERSATION_SESSION_NOT_FOUND: '对话会话不存在，请重新生成方案',
  SOURCE_METADATA_PROFILE_MISSING: '源端数据源尚未生成元数据快照，请先在数据源页执行只读探查',
  TARGET_METADATA_PROFILE_MISSING: '目标端数据源尚未生成元数据快照，请先在数据源页执行只读探查',
  TARGET_TABLE_AMBIGUOUS: '目标数据源存在多张候选表，请在需求中明确目标表名',
  GATE_NOT_PASSED: '静态门禁尚未全部通过，禁止冻结版本',
  GATE_REVALIDATION_FAILED: '冻结前门禁复核失败，请修复候选方案后重试',
  CANDIDATE_ARTIFACT_MISSING: '候选 EtlPlan / 质量契约缺失，请重新生成方案',
  CANDIDATE_SUPERVISION_MISSING: '候选运行时监督契约缺失，请重新生成方案',
  CANDIDATE_HOCON_MISSING: '候选 HOCON 文本缺失，请重新生成方案',
  CANDIDATE_ARTIFACT_INVALID: '候选制品结构不合法，请重新生成方案',
  GRAPH_EXECUTION_FAILED: 'LangGraph 执行失败（异常原文已脱敏），请检查控制面日志',
  UNSUPPORTED_SOURCE_DATASOURCE_TYPE: '源端数据源类型暂不支持 SeaTunnel JDBC 编译，请改用 MySQL / PostgreSQL / Doris',
  UNSUPPORTED_TARGET_DATASOURCE_TYPE: '目标端数据源类型暂不支持 SeaTunnel JDBC 编译，请改用 MySQL / PostgreSQL / Doris',
  MISSING_DATASOURCE_ATTRIBUTE: '数据源缺少 JDBC 编译所需属性（host / port / database / username）',
  INVALID_DATASOURCE_TYPE: '数据源类型不是合法枚举值',
  PIPELINE_VERSION_NOT_FOUND: '不可变版本不存在',
  VERSION_HASH_CONFLICT: '版本 SHA256 冲突，禁止覆盖不可变制品',
  VERSION_FREEZE_CONFLICT: '版本冻结并发冲突，请刷新后重试',
  // Approvals / Executions
  APPROVAL_NOT_FOUND: '审批单不存在或不属于当前租户',
  APPROVAL_ALREADY_PENDING: '该版本已存在待处理的审批单',
  APPROVAL_ALREADY_CLOSED: '审批单已终态关闭，无法再次决策',
  APPROVAL_EXPIRED: '审批单已过期，请重新提交审批',
  APPROVAL_NOT_APPROVED: '审批单尚未通过，禁止触发运行',
  APPROVAL_REQUIRED_FOR_NON_DEV: '非 DEV 环境必须关联已通过的审批单才可触发运行',
  PDP_BLOCKED_P0: '触发 P0 安全策略阻断，禁止提交审批或执行',
  EXECUTION_RUN_NOT_FOUND: '运行实例不存在或不属于当前租户',
  EXECUTION_NOT_ABORTABLE: '运行实例当前不处于可中断状态',
  EXECUTION_NOT_ROLLBACKABLE: '当前运行状态不满足受管回滚条件',
  EXECUTION_NOT_RUNNING: '运行实例当前未处于运行中，无法暂停或恢复',
  INTERNAL_SERVER_ERROR: '控制面内部错误（响应已脱敏）',
}

function normalizeDetail(body: unknown): string {
  if (!body || typeof body !== 'object') {
    return ''
  }
  const errorCode = (body as ApiErrorBody).error_code
  if (typeof errorCode === 'string' && errorCode) {
    return errorCode
  }
  const detail = (body as ApiErrorBody).detail
  if (typeof detail === 'string') {
    return detail
  }
  if (Array.isArray(detail)) {
    return detail
      .map((item) => {
        if (item && typeof item === 'object' && 'msg' in item) {
          return String((item as { msg: unknown }).msg)
        }
        return typeof item === 'string' ? item : JSON.stringify(item)
      })
      .filter(Boolean)
      .join('；')
  }
  if (detail === undefined || detail === null) {
    return ''
  }
  return String(detail)
}

function normalizeMessage(body: unknown): string {
  if (!body || typeof body !== 'object') {
    return ''
  }
  const message = (body as ApiErrorBody).message
  return typeof message === 'string' ? message : ''
}

/** 把任意异常翻译为可展示的中文提示，绝不回显后端异常堆栈。 */
export function describeApiError(error: unknown): string {
  if (error instanceof ApiError) {
    const mapped = ERROR_CODE_MESSAGES[error.detail]
    if (mapped) {
      return mapped
    }
    if (error.status === 401) {
      return '登录状态已失效，请在顶部切换演示角色重新签发 JWT'
    }
    if (error.status === 403) {
      return '当前角色无权执行该操作（已触发服务端 RBAC / SoD 拦截）'
    }
    if (error.status === 422) {
      return error.detail || '请求参数校验失败'
    }
    if (error.detail) {
      return error.detail
    }
    if (
      error.status === null &&
      /network error|failed to fetch|load failed/i.test(error.message)
    ) {
      return '无法连接控制面 FastAPI（请确认 8000 端口已启动，且 Vite /api 代理可用）'
    }
    return error.message || '请求失败'
  }
  if (error instanceof Error) {
    return error.message
  }
  return '未知错误'
}

// ---------------------------------------------------------------------------
// Axios 实例
// ---------------------------------------------------------------------------
const apiBaseURL = (import.meta.env.VITE_API_BASE_URL || '/api/v1').replace(/\/+$/, '')

export const apiClient: AxiosInstance = axios.create({
  baseURL: apiBaseURL,
  timeout: 20_000,
  headers: {
    Accept: 'application/json',
    'Content-Type': 'application/json',
  },
})

apiClient.interceptors.request.use((config) => {
  const token = getStoredToken()
  if (token) {
    config.headers.set('Authorization', `Bearer ${token}`)
  }
  const projectId = getActiveProjectId()
  if (projectId) {
    config.headers.set('X-Project-Id', projectId)
  }
  return config
})

apiClient.interceptors.response.use(
  (response) => response,
  (error: unknown) => {
    if (axios.isAxiosError<ApiErrorBody>(error)) {
      const axiosError: AxiosError<ApiErrorBody> = error
      const status = axiosError.response?.status ?? null
      const detail = normalizeDetail(axiosError.response?.data)
      const serverMessage = normalizeMessage(axiosError.response?.data)
      if (status === 401) {
        clearStoredToken()
        if (typeof window !== 'undefined') {
          window.dispatchEvent(new CustomEvent(UNAUTHORIZED_EVENT))
        }
      }
      const message = serverMessage || detail || axiosError.message || '请求失败'
      return Promise.reject(new ApiError(message, status, detail))
    }
    if (error instanceof Error) {
      return Promise.reject(error)
    }
    return Promise.reject(new ApiError('请求失败', null, ''))
  },
)

// ---------------------------------------------------------------------------
// Auth API
// ---------------------------------------------------------------------------
export const authApi = {
  async login(payload: LoginRequest): Promise<TokenResponse> {
    const { data } = await apiClient.post<TokenResponse>('/auth/login', payload)
    return data
  },

  async me(): Promise<UserProfile> {
    const { data } = await apiClient.get<UserProfile>('/auth/me')
    return data
  },

  async demoPersonas(): Promise<DemoPersona[]> {
    const { data } = await apiClient.get<DemoPersona[]>('/auth/demo-personas')
    return data
  },
}

// ---------------------------------------------------------------------------
// Overview API
// ---------------------------------------------------------------------------
export const overviewApi = {
  async getSummary(): Promise<OverviewSummary> {
    const { data } = await apiClient.get<OverviewSummary>('/overview/summary')
    return data
  },
}
