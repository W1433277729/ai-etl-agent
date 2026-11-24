import { defineStore } from 'pinia'
import { computed, ref } from 'vue'

import {
  authApi,
  clearStoredToken,
  describeApiError,
  getStoredToken,
  setActiveProjectId,
  setStoredToken,
  type RoleEnum,
  type UserProfile,
} from '@/api/client'

/**
 * 演示角色目录。
 *
 * 五个账号与 `backend/app/core/security.py::_DEMO_PERSONA_SPECS` 完全一致：
 * - maker_alice / checker_data_bob / checker_sec_charlie / operator_dave / auditor_eve
 *
 * 密码仅用于本地演示的一键切换；生产环境后端会直接 403 禁用 demo 登录。
 */
export type PersonaKey = 'maker' | 'checker1' | 'checker2' | 'operator' | 'auditor'

export interface PersonaDefinition {
  key: PersonaKey
  username: string
  role: RoleEnum
  roleLabel: string
  shortLabel: string
  name: string
  initials: string
  accent: string
  responsibility: string
}

export const DEMO_PERSONA_PASSWORD = 'Demo#2026' // noqa: S105 - 仅本地演示账号，生产环境禁用
const PERSONA_STORAGE_KEY = 'etl_agent.demo_persona'

export const PERSONA_CATALOG: readonly PersonaDefinition[] = [
  {
    key: 'maker',
    username: 'maker_alice',
    role: 'MAKER',
    roleLabel: '数据工程师',
    shortLabel: 'Maker',
    name: 'Alice',
    initials: 'AL',
    accent: '#4f46e5',
    responsibility: '数据源接入 · 只读探查 · Pipeline 方案设计',
  },
  {
    key: 'checker1',
    username: 'checker_data_bob',
    role: 'DATA_APPROVER',
    roleLabel: '数据审批人',
    shortLabel: 'Checker 1',
    name: 'Bob',
    initials: 'BO',
    accent: '#0284c7',
    responsibility: '四眼审批 · 数据槽位（DATA_REVIEW）',
  },
  {
    key: 'checker2',
    username: 'checker_sec_charlie',
    role: 'SECURITY_APPROVER',
    roleLabel: '安全审批人',
    shortLabel: 'Checker 2',
    name: 'Charlie',
    initials: 'CH',
    accent: '#0f766e',
    responsibility: '四眼审批 · 安全槽位（SECURITY_REVIEW）',
  },
  {
    key: 'operator',
    username: 'operator_dave',
    role: 'OPERATOR',
    roleLabel: '系统操作员',
    shortLabel: 'Operator',
    name: 'Dave',
    initials: 'DA',
    accent: '#b45309',
    responsibility: '连通性测试 · Commit 签发 · 受管回滚',
  },
  {
    key: 'auditor',
    username: 'auditor_eve',
    role: 'AUDITOR',
    roleLabel: '审计人员',
    shortLabel: 'Auditor',
    name: 'Eve',
    initials: 'EV',
    accent: '#7c3aed',
    responsibility: '证据账本验真 · 只读审计',
  },
]

export interface RoleMeta {
  label: string
  description: string
  permissions: string[]
  tone: 'brand' | 'cyan' | 'teal' | 'amber' | 'violet'
}

export const ROLE_META: Record<RoleEnum, RoleMeta> = {
  MAKER: {
    label: '数据工程师',
    description: '负责数据源接入、只读元数据探查与 ETL 方案设计',
    permissions: ['数据源创建', '只读探查', '方案设计', '冻结版本'],
    tone: 'brand',
  },
  DATA_APPROVER: {
    label: '数据审批人',
    description: '四眼原则中的数据审批槽位，禁止自批与兼任安全槽位',
    permissions: ['数据审批槽位', '审批历史'],
    tone: 'cyan',
  },
  SECURITY_APPROVER: {
    label: '安全审批人',
    description: '四眼原则中的安全审批槽位，同时管理安全策略',
    permissions: ['安全审批槽位', '策略管理', 'Benchmark'],
    tone: 'teal',
  },
  OPERATOR: {
    label: '系统操作员',
    description: '唯一可执行 Commit、签发单次令牌与受管回滚的角色',
    permissions: ['连通性测试', 'Commit 签发', '受管回滚'],
    tone: 'amber',
  },
  AUDITOR: {
    label: '审计人员',
    description: '只读审计视角，可验真证据账本与评测结果',
    permissions: ['账本验真', '只读审计', 'Benchmark 查看'],
    tone: 'violet',
  },
}

const ROLE_PRIORITY: readonly RoleEnum[] = [
  'MAKER',
  'DATA_APPROVER',
  'SECURITY_APPROVER',
  'OPERATOR',
  'AUDITOR',
]

function primaryRole(roles: readonly RoleEnum[]): RoleEnum | null {
  for (const role of ROLE_PRIORITY) {
    if (roles.includes(role)) {
      return role
    }
  }
  return roles[0] ?? null
}

function readPreferredPersona(): PersonaDefinition {
  try {
    const stored = window.localStorage.getItem(PERSONA_STORAGE_KEY)
    const matched = PERSONA_CATALOG.find((persona) => persona.key === stored)
    if (matched) {
      return matched
    }
  } catch {
    // 隐私模式下 localStorage 不可用时回退默认 Maker 视角。
  }
  return PERSONA_CATALOG[0]
}

function persistPreferredPersona(key: PersonaKey): void {
  try {
    window.localStorage.setItem(PERSONA_STORAGE_KEY, key)
  } catch {
    // 忽略存储异常。
  }
}

function resolvePersona(profile: UserProfile): PersonaDefinition {
  const byUsername = PERSONA_CATALOG.find((persona) => persona.username === profile.username)
  if (byUsername) {
    return byUsername
  }
  const role = primaryRole(profile.roles)
  return PERSONA_CATALOG.find((persona) => persona.role === role) ?? PERSONA_CATALOG[0]
}

export const useAuthStore = defineStore('auth', () => {
  const currentUser = ref<UserProfile | null>(null)
  const activePersonaKey = ref<PersonaKey>(readPreferredPersona().key)
  const isSwitching = ref(false)
  const isBootstrapping = ref(false)
  const authError = ref('')
  const lastLoginAt = ref<string | null>(null)
  const bootstrapped = ref(false)

  const activePersona = computed<PersonaDefinition>(
    () =>
      PERSONA_CATALOG.find((persona) => persona.key === activePersonaKey.value) ??
      PERSONA_CATALOG[0],
  )

  /** 契约字段：当前用户（GET /api/v1/auth/me 的真实响应）。 */
  const currentProfile = computed<UserProfile | null>(() => currentUser.value)

  /** 契约字段：当前主角色。 */
  const currentRole = computed<RoleEnum | null>(
    () => primaryRole(currentUser.value?.roles ?? []),
  )

  const roleMeta = computed<RoleMeta | null>(() => {
    const role = currentRole.value
    return role ? ROLE_META[role] : null
  })

  const roleLabel = computed(() => roleMeta.value?.label ?? '未登录')

  const permissionChips = computed<string[]>(() => roleMeta.value?.permissions ?? [])

  const isAuthenticated = computed(() => currentUser.value !== null)

  const displayName = computed(
    () => currentUser.value?.display_name ?? activePersona.value.name,
  )

  const tenantShort = computed(() => {
    const tenant = currentUser.value?.tenant_id
    return tenant ? tenant.slice(0, 8) : '--------'
  })

  function applyProfile(profile: UserProfile): void {
    currentUser.value = profile
    const persona = resolvePersona(profile)
    activePersonaKey.value = persona.key
    persistPreferredPersona(persona.key)
    if (profile.project_id) {
      setActiveProjectId(profile.project_id)
    }
  }

  /** 真实账号登录（登录页调用）。 */
  async function login(username: string, password: string): Promise<UserProfile> {
    isSwitching.value = true
    authError.value = ''
    try {
      const token = await authApi.login({ username, password })
      setStoredToken(token.access_token)
      const profile = await authApi.me()
      applyProfile(profile)
      lastLoginAt.value = new Date().toISOString()
      return profile
    } catch (error) {
      clearStoredToken()
      currentUser.value = null
      authError.value = describeApiError(error)
      throw error
    } finally {
      isSwitching.value = false
    }
  }

  /** 退出登录：清空 JWT 与项目上下文。 */
  function logout(): void {
    clearStoredToken()
    setActiveProjectId(null)
    currentUser.value = null
    authError.value = ''
    lastLoginAt.value = null
  }

  /**
   * 切换演示角色：调用 `/api/v1/auth/login` 重新签发 JWT，再用 `/auth/me`
   * 校验令牌并同步真实用户画像（角色、租户、展示名）。
   */
  async function switchPersona(personaKey: string): Promise<UserProfile> {
    const persona = PERSONA_CATALOG.find((item) => item.key === personaKey)
    if (!persona) {
      throw new Error(`未知演示角色：${personaKey}`)
    }

    isSwitching.value = true
    authError.value = ''
    try {
      const token = await authApi.login({
        username: persona.username,
        password: DEMO_PERSONA_PASSWORD,
      })
      setStoredToken(token.access_token)
      const profile = await authApi.me()
      applyProfile(profile)
      lastLoginAt.value = new Date().toISOString()
      return profile
    } catch (error) {
      clearStoredToken()
      currentUser.value = null
      authError.value = describeApiError(error)
      throw error
    } finally {
      isSwitching.value = false
    }
  }

  /**
   * 首屏引导：优先复用未过期的 JWT，其次按上次选择的演示角色自动登录。
   * 全程静默失败并写入 `authError`，不打断页面渲染。
   */
  async function bootstrap(): Promise<void> {
    if (bootstrapped.value) {
      return
    }
    bootstrapped.value = true
    isBootstrapping.value = true
    authError.value = ''

    try {
      if (getStoredToken()) {
        try {
          const profile = await authApi.me()
          applyProfile(profile)
          lastLoginAt.value = new Date().toISOString()
          return
        } catch {
          clearStoredToken()
        }
      }
    } catch (error) {
      authError.value = describeApiError(error)
    } finally {
      isBootstrapping.value = false
    }
  }

  function clearAuthError(): void {
    authError.value = ''
  }

  return {
    // 契约字段
    currentUser,
    currentRole,
    currentProfile,
    switchPersona,
    // 状态
    activePersona,
    activePersonaKey,
    isSwitching,
    isBootstrapping,
    bootstrapped,
    authError,
    lastLoginAt,
    // 派生
    roleMeta,
    roleLabel,
    permissionChips,
    isAuthenticated,
    displayName,
    tenantShort,
    // 方法
    bootstrap,
    login,
    logout,
    clearAuthError,
  }
})
