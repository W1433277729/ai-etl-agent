<script setup lang="ts">
import { computed, onMounted, reactive, ref, watch } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import {
  Delete,
  Edit,
  Key,
  Plus,
  Refresh,
  User,
} from '@element-plus/icons-vue'

import { describeApiError, type RoleEnum } from '@/api/client'
import { userApi, type UserAdminView } from '@/api/users'
import { projectApi, type ProjectMemberView } from '@/api/projects'
import { useAuthStore } from '@/stores/authStore'
import { useProjectStore } from '@/stores/projectStore'

const auth = useAuthStore()
const projectStore = useProjectStore()

const ROLE_LABELS: Record<RoleEnum, string> = {
  MAKER: '数据工程师',
  DATA_APPROVER: '数据审批人',
  SECURITY_APPROVER: '安全审批人',
  OPERATOR: '系统操作员',
  AUDITOR: '审计人员',
}

const ROLE_OPTIONS = (Object.keys(ROLE_LABELS) as RoleEnum[]).map((role) => ({
  value: role,
  label: ROLE_LABELS[role],
}))

function roleLabel(role: RoleEnum): string {
  return ROLE_LABELS[role] ?? role
}

const users = ref<UserAdminView[]>([])
const usersLoading = ref(false)
const usersError = ref('')
const members = ref<ProjectMemberView[]>([])
const membersLoading = ref(false)
const membersError = ref('')
const activeTab = ref<'users' | 'members'>('users')
const selectedProjectId = ref<string>(projectStore.activeProjectId ?? '')

const canManage = computed(() => auth.currentRole === 'SECURITY_APPROVER')

const createOpen = ref(false)
const createBusy = ref(false)
const createError = ref('')
const createForm = reactive({
  username: '',
  email: '',
  display_name: '',
  password: '',
  roles: ['MAKER'] as RoleEnum[],
})

const roleDialogOpen = ref(false)
const roleBusy = ref(false)
const roleTarget = ref<UserAdminView | null>(null)
const roleSelection = ref<RoleEnum[]>([])

const memberDialogOpen = ref(false)
const memberBusy = ref(false)
const memberTargetId = ref('')
const memberRoles = ref<RoleEnum[]>(['MAKER'])

const projectDialogOpen = ref(false)
const projectBusy = ref(false)
const projectForm = reactive({ name: '', code: '', description: '' })

function errorText(error: unknown): string {
  return error instanceof Error ? describeApiError(error) : String(error)
}

async function loadUsers(): Promise<void> {
  usersLoading.value = true
  usersError.value = ''
  try {
    users.value = (await userApi.list()).items
  } catch (error) {
    usersError.value = errorText(error)
  } finally {
    usersLoading.value = false
  }
}

async function loadMembers(): Promise<void> {
  if (!selectedProjectId.value) {
    members.value = []
    return
  }
  membersLoading.value = true
  membersError.value = ''
  try {
    members.value = (await projectApi.listMembers(selectedProjectId.value)).items
  } catch (error) {
    membersError.value = errorText(error)
  } finally {
    membersLoading.value = false
  }
}

async function loadAll(): Promise<void> {
  await Promise.all([loadUsers(), projectStore.loadProjects()])
  if (!selectedProjectId.value) {
    selectedProjectId.value =
      projectStore.activeProjectId ?? projectStore.projects[0]?.id ?? ''
  }
  await loadMembers()
}

function openCreate(): void {
  const random = Math.random().toString(36).slice(2, 8)
  createForm.username = ''
  createForm.email = ''
  createForm.display_name = ''
  createForm.password = ''
  createForm.roles = ['MAKER']
  createError.value = ''
  createOpen.value = true
  void random
}

async function submitCreate(): Promise<void> {
  if (!createForm.username.trim() || !createForm.email.trim() || !createForm.password) {
    createError.value = '用户名、邮箱与密码均为必填'
    return
  }
  createBusy.value = true
  createError.value = ''
  try {
    await userApi.create({
      username: createForm.username.trim(),
      email: createForm.email.trim(),
      display_name: createForm.display_name.trim() || createForm.username.trim(),
      password: createForm.password,
      roles: createForm.roles,
    })
    ElMessage.success('用户已创建')
    createOpen.value = false
    await loadUsers()
  } catch (error) {
    createError.value = errorText(error)
  } finally {
    createBusy.value = false
  }
}

async function toggleActive(row: UserAdminView, value: boolean): Promise<void> {
  try {
    await userApi.update(row.id, { is_active: value })
    ElMessage.success(value ? '账号已启用' : '账号已停用')
    await loadUsers()
  } catch (error) {
    ElMessage.error(errorText(error))
  }
}

function openRoles(row: UserAdminView): void {
  roleTarget.value = row
  roleSelection.value = [...row.roles]
  roleDialogOpen.value = true
}

async function submitRoles(): Promise<void> {
  if (!roleTarget.value) return
  roleBusy.value = true
  try {
    await userApi.updateRoles(roleTarget.value.id, roleSelection.value)
    ElMessage.success('角色已更新')
    roleDialogOpen.value = false
    await loadUsers()
  } catch (error) {
    ElMessage.error(errorText(error))
  } finally {
    roleBusy.value = false
  }
}

async function resetPassword(row: UserAdminView): Promise<void> {
  try {
    const result = await ElMessageBox.prompt(
      `为 ${row.username} 设置新密码（至少 8 位）`,
      '重置密码',
      {
        confirmButtonText: '确认重置',
        cancelButtonText: '取消',
        inputType: 'password',
        inputPattern: /^.{8,}$/,
        inputErrorMessage: '密码至少 8 位',
      },
    )
    await userApi.resetPassword(row.id, result.value)
    ElMessage.success('密码已重置')
  } catch (error) {
    if (error !== 'cancel') ElMessage.error(errorText(error))
  }
}

function openMemberDialog(): void {
  memberTargetId.value = ''
  memberRoles.value = ['MAKER']
  memberDialogOpen.value = true
}

async function submitMember(): Promise<void> {
  if (!selectedProjectId.value || !memberTargetId.value) {
    ElMessage.warning('请选择项目与用户')
    return
  }
  memberBusy.value = true
  try {
    await projectApi.upsertMember(
      selectedProjectId.value,
      memberTargetId.value,
      memberRoles.value,
    )
    ElMessage.success('项目成员已更新')
    memberDialogOpen.value = false
    await loadMembers()
  } catch (error) {
    ElMessage.error(errorText(error))
  } finally {
    memberBusy.value = false
  }
}

async function removeMember(row: ProjectMemberView): Promise<void> {
  try {
    await ElMessageBox.confirm(
      `确认将 ${row.display_name} 从当前项目移除？`,
      '移除项目成员',
      { type: 'warning', confirmButtonText: '移除', cancelButtonText: '取消' },
    )
  } catch {
    return
  }
  try {
    await projectApi.removeMember(selectedProjectId.value, row.user_id)
    ElMessage.success('成员已移除')
    await loadMembers()
  } catch (error) {
    ElMessage.error(errorText(error))
  }
}

async function createProject(): Promise<void> {
  if (!projectForm.name.trim() || !projectForm.code.trim()) {
    ElMessage.warning('项目名称与编码必填')
    return
  }
  projectBusy.value = true
  try {
    const created = await projectApi.create({
      name: projectForm.name.trim(),
      code: projectForm.code.trim(),
      description: projectForm.description.trim() || null,
    })
    ElMessage.success(`项目「${created.name}」已创建`)
    projectDialogOpen.value = false
    projectForm.name = ''
    projectForm.code = ''
    projectForm.description = ''
    await projectStore.loadProjects(created.id)
    selectedProjectId.value = created.id
    await loadMembers()
  } catch (error) {
    ElMessage.error(errorText(error))
  } finally {
    projectBusy.value = false
  }
}

const availableMemberUsers = computed(() =>
  users.value.filter(
    (user) => !members.value.some((member) => member.user_id === user.id),
  ),
)

watch(activeTab, (tab) => {
  if (tab === 'members') void loadMembers()
})

watch(selectedProjectId, () => {
  if (activeTab.value === 'members') void loadMembers()
})

onMounted(() => {
  void loadAll()
})
</script>

<template>
  <div class="page access-page">
    <section class="page-hero">
      <div class="page-hero__body">
        <div class="page-hero__eyebrow">
          <el-icon><User /></el-icon>
          <span>Settings · Access Control</span>
        </div>
        <h1>组织与权限</h1>
        <p>
          管理租户用户账号、角色绑定与项目成员。用户角色决定其可执行的工作台操作；
          项目成员关系决定资源可见范围。
        </p>
        <div class="hero-tags">
          <el-tag size="small" effect="plain" round>{{ users.length }} 个账号</el-tag>
          <el-tag size="small" type="info" effect="plain" round>
            {{ projectStore.projects.length }} 个项目
          </el-tag>
          <el-tag
            size="small"
            :type="canManage ? 'success' : 'warning'"
            effect="plain"
            round
          >
            {{ canManage ? '可管理' : '只读视角' }}
          </el-tag>
        </div>
      </div>
      <div class="page-hero__actions">
        <el-button :loading="usersLoading" @click="loadAll">
          <el-icon><Refresh /></el-icon>
          刷新
        </el-button>
        <el-button v-if="canManage" type="primary" @click="openCreate">
          <el-icon><Plus /></el-icon>
          新建用户
        </el-button>
      </div>
    </section>

    <el-alert
      v-if="!canManage"
      type="info"
      show-icon
      :closable="false"
      title="当前角色为只读"
      description="仅 SECURITY_APPROVER（安全审批人）可创建用户、分配角色或管理项目成员。"
    />

    <el-tabs v-model="activeTab" class="access-tabs">
      <el-tab-pane label="用户账号" name="users">
        <el-alert v-if="usersError" type="error" show-icon :closable="false" :title="usersError" />
        <el-card shadow="never">
          <el-table v-loading="usersLoading" :data="users" row-key="id" size="small">
            <el-table-column label="用户" min-width="190">
              <template #default="{ row }">
                <div class="user-cell">
                  <el-avatar :size="30" class="user-avatar">
                    {{ row.display_name.slice(0, 1) }}
                  </el-avatar>
                  <div>
                    <strong>{{ row.display_name }}</strong>
                    <span>{{ row.username }}</span>
                  </div>
                </div>
              </template>
            </el-table-column>
            <el-table-column prop="email" label="邮箱" min-width="180" />
            <el-table-column label="角色" min-width="220">
              <template #default="{ row }">
                <div class="role-tags">
                  <el-tag
                    v-for="role in row.roles"
                    :key="role"
                    size="small"
                    effect="plain"
                    round
                  >
                    {{ roleLabel(role) }}
                  </el-tag>
                  <span v-if="row.roles.length === 0" class="muted-text">未绑定角色</span>
                </div>
              </template>
            </el-table-column>
            <el-table-column label="状态" width="100">
              <template #default="{ row }">
                <el-switch
                  :model-value="row.is_active"
                  :disabled="!canManage || row.id === auth.currentUser?.user_id"
                  @change="(value: boolean) => toggleActive(row, value)"
                />
              </template>
            </el-table-column>
            <el-table-column label="操作" width="180" fixed="right">
              <template #default="{ row }">
                <el-button size="small" text type="primary" :disabled="!canManage" @click="openRoles(row)">
                  <el-icon><Edit /></el-icon>
                  角色
                </el-button>
                <el-button size="small" text :disabled="!canManage" @click="resetPassword(row)">
                  <el-icon><Key /></el-icon>
                  重置密码
                </el-button>
              </template>
            </el-table-column>
          </el-table>
        </el-card>
      </el-tab-pane>

      <el-tab-pane label="项目成员" name="members">
        <el-card shadow="never" class="member-toolbar">
          <div class="toolbar-row">
            <div class="toolbar-left">
              <el-select
                v-model="selectedProjectId"
                placeholder="选择项目"
                style="width: 240px"
              >
                <el-option
                  v-for="project in projectStore.projects"
                  :key="project.id"
                  :label="`${project.name} · ${project.code}`"
                  :value="project.id"
                />
              </el-select>
              <el-tag v-if="projectStore.activeProject" size="small" effect="plain" round>
                当前项目：{{ projectStore.activeProject.name }}
              </el-tag>
            </div>
            <div class="toolbar-right">
              <el-button v-if="canManage" size="small" @click="projectDialogOpen = true">
                <el-icon><Plus /></el-icon>
                新建项目
              </el-button>
              <el-button v-if="canManage" type="primary" size="small" @click="openMemberDialog">
                <el-icon><Plus /></el-icon>
                添加成员
              </el-button>
            </div>
          </div>
        </el-card>

        <el-alert v-if="membersError" type="error" show-icon :closable="false" :title="membersError" />
        <el-card shadow="never">
          <el-table v-loading="membersLoading" :data="members" row-key="user_id" size="small">
            <el-table-column prop="display_name" label="成员" min-width="160" />
            <el-table-column prop="username" label="用户名" min-width="140" />
            <el-table-column prop="email" label="邮箱" min-width="180" />
            <el-table-column label="角色" min-width="240">
              <template #default="{ row }">
                <el-tag
                  v-for="role in row.roles"
                  :key="role"
                  size="small"
                  effect="plain"
                  round
                  class="role-tag"
                >
                  {{ roleLabel(role) }}
                </el-tag>
              </template>
            </el-table-column>
            <el-table-column label="操作" width="110" fixed="right">
              <template #default="{ row }">
                <el-button
                  size="small"
                  text
                  type="danger"
                  :disabled="!canManage || row.user_id === auth.currentUser?.user_id"
                  @click="removeMember(row)"
                >
                  <el-icon><Delete /></el-icon>
                  移除
                </el-button>
              </template>
            </el-table-column>
          </el-table>
        </el-card>
      </el-tab-pane>
    </el-tabs>

    <!-- 新建用户 -->
    <el-dialog v-model="createOpen" title="新建用户" width="520px" :close-on-click-modal="false">
      <el-form label-position="top">
        <div class="form-grid">
          <el-form-item label="用户名" required>
            <el-input v-model="createForm.username" maxlength="64" placeholder="例如 zhangsan" />
          </el-form-item>
          <el-form-item label="显示名" required>
            <el-input v-model="createForm.display_name" maxlength="128" placeholder="例如 张三" />
          </el-form-item>
        </div>
        <el-form-item label="邮箱" required>
          <el-input v-model="createForm.email" maxlength="255" placeholder="name@example.com" />
        </el-form-item>
        <el-form-item label="初始密码" required>
          <el-input v-model="createForm.password" type="password" show-password placeholder="至少 8 位" />
        </el-form-item>
        <el-form-item label="角色" required>
          <el-checkbox-group v-model="createForm.roles">
            <el-checkbox v-for="role in ROLE_OPTIONS" :key="role.value" :value="role.value">
              {{ role.label }}
            </el-checkbox>
          </el-checkbox-group>
        </el-form-item>
        <el-alert v-if="createError" type="error" show-icon :closable="false" :title="createError" />
      </el-form>
      <template #footer>
        <el-button :disabled="createBusy" @click="createOpen = false">取消</el-button>
        <el-button type="primary" :loading="createBusy" @click="submitCreate">创建用户</el-button>
      </template>
    </el-dialog>

    <!-- 角色编辑 -->
    <el-dialog v-model="roleDialogOpen" title="编辑用户角色" width="460px">
      <p v-if="roleTarget" class="dialog-note">
        用户：<strong>{{ roleTarget.display_name }}</strong>（{{ roleTarget.username }}）
      </p>
      <el-checkbox-group v-model="roleSelection" class="role-checkboxes">
        <el-checkbox v-for="role in ROLE_OPTIONS" :key="role.value" :value="role.value">
          {{ role.label }}
        </el-checkbox>
      </el-checkbox-group>
      <template #footer>
        <el-button :disabled="roleBusy" @click="roleDialogOpen = false">取消</el-button>
        <el-button type="primary" :loading="roleBusy" @click="submitRoles">保存角色</el-button>
      </template>
    </el-dialog>

    <!-- 添加项目成员 -->
    <el-dialog v-model="memberDialogOpen" title="添加项目成员" width="480px">
      <el-form label-position="top">
        <el-form-item label="用户" required>
          <el-select v-model="memberTargetId" filterable placeholder="选择用户" style="width: 100%">
            <el-option
              v-for="user in availableMemberUsers"
              :key="user.id"
              :label="`${user.display_name} · ${user.username}`"
              :value="user.id"
            />
          </el-select>
        </el-form-item>
        <el-form-item label="项目角色" required>
          <el-checkbox-group v-model="memberRoles">
            <el-checkbox v-for="role in ROLE_OPTIONS" :key="role.value" :value="role.value">
              {{ role.label }}
            </el-checkbox>
          </el-checkbox-group>
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button :disabled="memberBusy" @click="memberDialogOpen = false">取消</el-button>
        <el-button type="primary" :loading="memberBusy" @click="submitMember">保存成员</el-button>
      </template>
    </el-dialog>

    <!-- 新建项目 -->
    <el-dialog v-model="projectDialogOpen" title="新建项目" width="480px">
      <el-form label-position="top">
        <el-form-item label="项目名称" required>
          <el-input v-model="projectForm.name" maxlength="128" placeholder="例如 订单域数据集成" />
        </el-form-item>
        <el-form-item label="项目编码" required>
          <el-input v-model="projectForm.code" maxlength="64" placeholder="orders-domain" />
        </el-form-item>
        <el-form-item label="描述">
          <el-input v-model="projectForm.description" type="textarea" :rows="3" maxlength="1024" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button :disabled="projectBusy" @click="projectDialogOpen = false">取消</el-button>
        <el-button type="primary" :loading="projectBusy" @click="createProject">创建项目</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<style scoped>
.hero-tags {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-top: 12px;
}

.access-tabs :deep(.el-tabs__header) {
  margin-bottom: 14px;
}

.user-cell {
  display: flex;
  align-items: center;
  gap: 9px;
}

.user-avatar {
  background: linear-gradient(135deg, #3b82f6, #1d4ed8);
  color: #fff;
  font-weight: 600;
}

.user-cell div {
  display: flex;
  flex-direction: column;
  line-height: 1.3;
}

.user-cell strong {
  font-size: 12.5px;
  color: var(--app-text-strong);
}

.user-cell span {
  font-size: 10.5px;
  color: var(--app-text-muted);
}

.role-tags {
  display: flex;
  flex-wrap: wrap;
  gap: 5px;
}

.role-tag {
  margin: 0 5px 5px 0;
}

.member-toolbar {
  margin-bottom: 12px;
}

.toolbar-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
}

.toolbar-left,
.toolbar-right {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.form-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 0 12px;
}

.dialog-note {
  margin: 0 0 12px;
  font-size: 12.5px;
  color: var(--app-text-muted);
}

.role-checkboxes {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.muted-text {
  color: #94a3b8;
}

@media (max-width: 720px) {
  .form-grid {
    grid-template-columns: 1fr;
  }
}
</style>
