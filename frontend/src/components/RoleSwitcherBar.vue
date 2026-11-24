<script setup lang="ts">
import { computed } from 'vue'
import { ElMessage } from 'element-plus'
import { useRouter } from 'vue-router'
import {
  ArrowDown,
  DataLine,
  Refresh,
  SwitchButton,
} from '@element-plus/icons-vue'

import {
  PERSONA_CATALOG,
  ROLE_META,
  useAuthStore,
  type PersonaDefinition,
} from '@/stores/authStore'
import { useProjectStore } from '@/stores/projectStore'

const emit = defineEmits<{
  (
    event: 'demo-action',
    action: 'reset' | 'scenario-1' | 'scenario-2' | 'seed-demo',
  ): void
}>()

const props = withDefaults(
  defineProps<{
    demoSeeding?: boolean
  }>(),
  { demoSeeding: false },
)

const auth = useAuthStore()
const projectStore = useProjectStore()
const router = useRouter()

const canSeedDemo = computed(() => {
  const role = auth.currentRole
  return role === 'MAKER' || role === 'OPERATOR' || role === 'SECURITY_APPROVER'
})

const activeMeta = computed(() =>
  auth.currentRole ? ROLE_META[auth.currentRole] : null,
)

const initials = computed(() => auth.displayName.slice(0, 1) || 'U')
const currentRoleShort = computed(() => auth.activePersona?.shortLabel ?? '演示账号')

function isActive(persona: PersonaDefinition): boolean {
  return (
    auth.activePersonaKey === persona.key ||
    auth.currentUser?.username === persona.username
  )
}

async function selectPersona(command: string): Promise<void> {
  if (auth.isSwitching || !command) return
  const persona = PERSONA_CATALOG.find((item) => item.key === command)
  if (!persona || isActive(persona)) return
  try {
    await auth.switchPersona(persona.key)
    await projectStore.loadProjects(auth.currentUser?.project_id ?? null)
    ElMessage.success(`已切换为「${auth.displayName} · ${auth.roleLabel}」视角`)
  } catch {
    ElMessage.error(auth.authError || '角色切换失败，请确认控制面已启动')
  }
}

function onDemoCommand(command: string): void {
  if (command === 'reset' || command === 'scenario-1' || command === 'scenario-2' || command === 'seed-demo') {
    emit('demo-action', command)
    return
  }
  if (command === 'logout') {
    projectStore.reset()
    auth.logout()
    ElMessage.success('已退出登录')
    void router.replace({ name: 'login' })
  }
}

function onProjectChange(projectId: string): void {
  projectStore.switchProject(projectId)
  ElMessage.success(`已切换到「${projectStore.activeProject?.name ?? '项目'}」`)
  window.setTimeout(() => window.location.reload(), 250)
}
</script>

<template>
  <div class="role-actions">
    <el-select
      v-if="projectStore.projects.length > 0"
      :model-value="projectStore.activeProjectId ?? ''"
      size="small"
      class="project-select"
      placeholder="选择项目"
      @change="onProjectChange"
    >
      <el-option
        v-for="project in projectStore.projects"
        :key="project.id"
        :label="`${project.name} · ${project.code}`"
        :value="project.id"
      />
    </el-select>
    <el-tag v-if="activeMeta" size="small" effect="plain" round class="role-actions__role">
      {{ activeMeta.label }}
    </el-tag>
    <el-tag size="small" type="info" effect="plain" round class="role-actions__tenant">
      租户 {{ auth.tenantShort }}
    </el-tag>

    <el-dropdown trigger="click" :disabled="auth.isSwitching" @command="selectPersona">
      <el-button class="role-actions__switch" :loading="auth.isSwitching">
        <el-icon><SwitchButton /></el-icon>
        <span class="role-actions__label">切换演示角色</span>
        <el-icon class="el-icon--right"><ArrowDown /></el-icon>
      </el-button>
      <template #dropdown>
        <el-dropdown-menu class="persona-menu">
          <el-dropdown-item
            v-for="persona in PERSONA_CATALOG"
            :key="persona.key"
            :command="persona.key"
            :disabled="isActive(persona)"
          >
            <div class="persona-option">
              <span class="persona-option__dot" :style="{ background: persona.accent }" />
              <div class="persona-option__meta">
                <strong>{{ persona.roleLabel }}</strong>
                <span>{{ persona.initials }} · {{ persona.name }} · {{ persona.username }}</span>
              </div>
              <span v-if="isActive(persona)" class="persona-option__active">当前</span>
            </div>
          </el-dropdown-item>
        </el-dropdown-menu>
      </template>
    </el-dropdown>

    <el-dropdown trigger="click" @command="onDemoCommand">
      <el-button class="role-actions__demo">
        <el-icon><DataLine /></el-icon>
        <span class="role-actions__label">演示数据</span>
        <el-icon class="el-icon--right"><ArrowDown /></el-icon>
      </el-button>
      <template #dropdown>
        <el-dropdown-menu>
          <el-dropdown-item command="reset">
            <el-icon><Refresh /></el-icon>
            一键重置演示会话
          </el-dropdown-item>
          <el-dropdown-item command="scenario-1" divided>场景 1 · 订单去重同步</el-dropdown-item>
          <el-dropdown-item command="scenario-2">场景 2 · 脏数据硬中断</el-dropdown-item>
          <el-dropdown-item
            command="seed-demo"
            divided
            :disabled="props.demoSeeding || !canSeedDemo"
          >
            <el-icon><DataLine /></el-icon>
            {{ props.demoSeeding ? '正在初始化…' : '初始化双场景演示数据' }}
          </el-dropdown-item>
        </el-dropdown-menu>
      </template>
    </el-dropdown>

    <el-dropdown trigger="click" @command="onDemoCommand">
      <div class="user-chip">
        <el-avatar :size="34" class="user-chip__avatar">{{ initials }}</el-avatar>
        <div class="user-chip__meta">
          <strong>{{ auth.displayName }}</strong>
          <span>{{ currentRoleShort }} · {{ auth.roleLabel }}</span>
        </div>
        <el-icon class="user-chip__arrow"><ArrowDown /></el-icon>
      </div>
      <template #dropdown>
        <el-dropdown-menu>
          <el-dropdown-item disabled>
            {{ auth.currentUser?.username ?? '未登录' }} · 租户 {{ auth.tenantShort }}
          </el-dropdown-item>
          <el-dropdown-item command="reset" divided>
            <el-icon><Refresh /></el-icon>
            重新签发当前身份 JWT
          </el-dropdown-item>
          <el-dropdown-item command="logout">
            <el-icon><SwitchButton /></el-icon>
            退出登录
          </el-dropdown-item>
        </el-dropdown-menu>
      </template>
    </el-dropdown>

  </div>
</template>

<style scoped>
.role-actions {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-shrink: 0;
  position: relative;
  flex-wrap: wrap;
  justify-content: flex-end;
}

.project-select {
  width: 190px;
}

.role-actions__role {
  border-color: #dbe4ff;
  color: var(--app-primary);
  background: var(--app-primary-soft);
  font-weight: 600;
}

.role-actions__tenant {
  color: #64748b;
}

.role-actions__switch {
  --el-button-bg-color: #ffffff;
  --el-button-border-color: #dbe4ff;
  color: var(--app-primary);
  font-weight: 500;
}

.role-actions__demo {
  font-weight: 500;
}

.role-actions__label {
  margin: 0 4px;
}

.persona-menu {
  min-width: 268px;
}

.persona-option {
  display: flex;
  align-items: center;
  gap: 10px;
  min-width: 230px;
  padding: 3px 0;
}

.persona-option__dot {
  width: 9px;
  height: 9px;
  flex-shrink: 0;
  border-radius: 50%;
}

.persona-option__meta {
  display: flex;
  flex-direction: column;
  line-height: 1.35;
  flex: 1;
}

.persona-option__meta strong {
  font-size: 13px;
  color: var(--app-text-strong);
}

.persona-option__meta span {
  font-size: 11.5px;
  color: var(--app-text-muted);
}

.persona-option__active {
  font-size: 11px;
  color: var(--app-primary);
}

.user-chip {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 4px 8px;
  border-radius: 10px;
  cursor: pointer;
  transition: background 0.16s ease;
}

.user-chip:hover {
  background: #f1f5f9;
}

.user-chip__avatar {
  background: linear-gradient(135deg, #3b82f6, #1d4ed8);
  color: #fff;
  font-weight: 600;
}

.user-chip__meta {
  display: flex;
  flex-direction: column;
  line-height: 1.25;
}

.user-chip__meta strong {
  font-size: 13px;
  color: var(--app-text-strong);
}

.user-chip__meta span {
  font-size: 11px;
  color: var(--app-text-muted);
}

.user-chip__arrow {
  color: #94a3b8;
}


@media (max-width: 1360px) {
  .role-actions__role,
  .role-actions__tenant {
    display: none;
  }

  .project-select {
    width: 150px;
  }
}

@media (max-width: 1100px) {
  .user-chip__meta {
    display: none;
  }
}

@media (max-width: 900px) {
  .role-actions__label {
    display: none;
  }
}

@media (max-width: 720px) {
  .role-actions__demo {
    display: none;
  }
}
</style>
