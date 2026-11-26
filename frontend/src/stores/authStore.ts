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
 * 4 个账号与 `backend/app/core/security.py::_DEMO_PERSONA_SPECS` 完全一致：
 * - dev_alice (DEVELOPER) / approver_bob (APPROVER) / approver_charlie (APPROVER) / admin_dave (ADMIN)
 *
 * 密码仅用于本地演示的一键切换；生产环境后端会直接 403 禁用 demo 登录。
 */
export type PersonaKey = 'developer' | 'approver1' | 'approver2' | 'admin'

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
    key: 'developer',
    username: 'dev_alice',
    role: 'DEVELOPER',
    roleLabel: '开发工程师',
    shortLabel: 'Developer',
    name: 'Alice',
    initials: 'AL',
    accent: '#4f46e5',
    responsibility: '数据源接入 · 只读探查 · Pipeline 设计 · 触发运行',
  },
  {
    key: 'approver1',
    username: 'approver_bob',
    role: 'APPROVER',
    roleLabel: '审批人 Bob',
    shortLabel: 'Approver 1',
    name: 'Bob',
    initials: 'BO',
    accent: '#0284c7',
    responsibility: '发布审批 · 独立决策 · 禁止自批',
  },
  {
    key: 'approver2',
    username: 'approver_charlie',
    role: 'APPROVER',
    roleLabel: '审批人 Charlie',
    shortLabel: 'Approver 2',
    name: 'Charlie',
    initials: 'CH',
    accent: '#0f766e',
    responsibility: '高风险双人审批第二审批人 · 独立决策',
  },
  {
    key: 'admin',
    username: 'admin_dave',
    role: 'ADMIN',
    roleLabel: '平台管理员',
    shortLabel: 'Admin',
    name: 'Dave',
    initials: 'DA',
    accent: '#b45309',
    responsibility: '全局治理 · 审批与运维控制 · 用户与项目权限管理',
  },
]

export interface RoleMeta {
  label: string
  description: string
  permissions: string[]
  tone: 'brand' | 'cyan' | 'teal' | 'amber' | 'violet'
}

export const ROLE_META: Record<RoleEnum, RoleMeta> = {
  DEVELOPER: {
    label: '开发工程师',
    description: '负责数据源接入、只读探查、Pipeline 设计与运行触发/中断/回滚',
    permissions: ['数据源管理', '只读探查', 'Studio 设计', '提交审批', '触发运行'],
    tone: 'brand',
  },
  APPROVER: {
    label: '审批人',
    description: '负责高/中风险流水线发布审批，强制禁止自批与同一人重复审批',
    permissions: ['审批队列', '独立批准/驳回', '审计日志'],
    tone: 'cyan',
  },
  ADMIN: {
    label: '平台管理员',
    description: '拥有全局组织权限管理、发布审批与运行中断/回滚能力',
    permissions: ['用户与项目管理', '发布审批', '触发/中断/回滚', '审计日志'],
    tone: 'amber',
  },
}

const ROLE_PRIORITY: readonly RoleEnum[] = ['ADMIN', 'DEVELOPER', 'APPROVER']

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
