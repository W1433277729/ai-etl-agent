<script setup lang="ts">
import { computed, ref, watch, type Component } from 'vue'
import { RouterView, useRoute, useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'
import zhCn from 'element-plus/es/locale/lang/zh-cn'
import { DataBoard, Connection, MagicStick, Monitor, Expand, Fold, Setting } from '@element-plus/icons-vue'

import RoleSwitcherBar from '@/components/RoleSwitcherBar.vue'
import { useAuthStore } from '@/stores/authStore'
import { useProjectStore } from '@/stores/projectStore'

interface NavItem {
  path: string
  label: string
  caption: string
  icon: Component
}

const navItems: NavItem[] = [
  { path: '/overview', label: '总览工作台', caption: '资产与运行态势', icon: DataBoard },
  { path: '/datasources', label: '数据源与资产', caption: '接入与元数据探查', icon: Connection },
  { path: '/studio', label: 'Pipeline Studio', caption: '设计与门禁校验', icon: MagicStick },
  { path: '/operations', label: '运行中心', caption: '审批与执行监控', icon: Monitor },
  { path: '/users', label: '组织与权限', caption: '用户 · 角色 · 项目成员', icon: Setting },
]

const SIDEBAR_STORAGE_KEY = 'etl-agent:sidebar-collapsed'
const isDev = import.meta.env.DEV
const route = useRoute()
const router = useRouter()
const auth = useAuthStore()
const projectStore = useProjectStore()
const isAuthPage = computed(() => route.name === 'login')
const collapsed = ref<boolean>(readCollapsed())
const mobileNavOpen = ref(false)
const activeMenu = computed(() => route.path)
const currentNav = computed(() => navItems.find((item) => item.path === route.path))

function readCollapsed(): boolean {
  try {
    return window.localStorage.getItem(SIDEBAR_STORAGE_KEY) === '1'
  } catch {
    return false
  }
}

function toggleSidebar(): void {
  if (window.innerWidth <= 900) {
    mobileNavOpen.value = !mobileNavOpen.value
    return
  }
  collapsed.value = !collapsed.value
  try {
    window.localStorage.setItem(SIDEBAR_STORAGE_KEY, collapsed.value ? '1' : '0')
  } catch {
    /* 忽略存储失败 */
  }
}

async function handleDemoAction(action: 'reset' | 'scenario-1' | 'scenario-2'): Promise<void> {
  if (action === 'reset') {
    try {
      await auth.switchPersona(auth.activePersonaKey)
      ElMessage.success(`演示会话已重置，当前身份：${auth.displayName}（${auth.roleLabel}）。`)
    } catch {
      ElMessage.error(auth.authError || '无法连接控制面，请确认 FastAPI 已在 8000 端口启动。')
    }
    return
  }
  const label = action === 'scenario-1' ? '场景 1 · 订单去重同步' : '场景 2 · 脏数据硬中断'
  await router.push({ path: '/studio', query: { scenario: action } })
  ElMessage.info(`已进入${label}入口，场景参数已带入 Pipeline Studio。`)
}

function handleLogout(): void {
  projectStore.reset()
  auth.logout()
  ElMessage.success('已退出登录')
  void router.replace({ name: 'login' })
}

watch(() => route.fullPath, () => { mobileNavOpen.value = false })
watch(
  () => auth.isAuthenticated,
  (authenticated) => {
    if (authenticated) void projectStore.loadProjects(auth.currentUser?.project_id ?? null)
    else projectStore.reset()
  },
  { immediate: true },
)
</script>

<template>
  <el-config-provider :locale="zhCn">
    <RouterView v-if="isAuthPage" />
    <div v-else class="app-shell" :class="{ 'is-collapsed': collapsed }">
      <aside class="app-sidebar" :class="{ 'is-open': mobileNavOpen }">
        <div class="app-brand">
          <div class="app-brand__logo">ETL</div>
          <div v-if="!collapsed" class="app-brand__text">
            <strong>ETL-Agent</strong>
            <span>DATA INTEGRATION · 2.8</span>
          </div>
        </div>

        <el-menu
          :default-active="activeMenu"
          :collapse="collapsed"
          :collapse-transition="false"
          router
          class="app-menu"
        >
          <el-menu-item v-for="item in navItems" :key="item.path" :index="item.path">
            <el-icon><component :is="item.icon" /></el-icon>
            <template #title>
              <div class="app-menu__text">
                <span class="app-menu__title">{{ item.label }}</span>
                <span class="app-menu__subtitle">{{ item.caption }}</span>
              </div>
            </template>
          </el-menu-item>
        </el-menu>

        <div class="app-sidebar__footer">
          <div v-if="!collapsed" class="app-sidebar__hint">
            <span
              class="app-sidebar__dot"
              :class="{ 'is-pending': auth.isBootstrapping, 'is-offline': !auth.isAuthenticated && !auth.isBootstrapping }"
            />
            {{
              auth.isBootstrapping ? '正在连接控制面…' : auth.isAuthenticated ? '控制面已认证 · 轻量治理' : '控制面未连接'
            }}
          </div>
        </div>
      </aside>

      <button v-if="mobileNavOpen" type="button" class="app-scrim" aria-label="关闭导航" @click="mobileNavOpen = false" />

      <div class="app-main">
        <header class="app-header">
          <div class="app-header__left">
            <el-button text circle class="app-header__toggle" @click="toggleSidebar">
              <el-icon :size="19"><Expand v-if="collapsed" /><Fold v-else /></el-icon>
            </el-button>
            <div class="app-header__titles">
              <el-breadcrumb separator="/" class="app-header__breadcrumb">
                <el-breadcrumb-item :to="{ path: '/' }">ETL-Agent</el-breadcrumb-item>
                <el-breadcrumb-item>{{ currentNav?.label ?? route.meta.title }}</el-breadcrumb-item>
              </el-breadcrumb>
              <h1>{{ route.meta.title }}</h1>
              <p class="app-header__subtitle">{{ route.meta.subtitle }}</p>
            </div>
          </div>

          <RoleSwitcherBar v-if="isDev" @demo-action="handleDemoAction" />
          <div v-else class="app-header__user-fallback">
            <span>{{ auth.displayName }} · {{ auth.roleLabel }}</span>
            <el-button size="small" @click="handleLogout">退出</el-button>
          </div>
        </header>

        <main class="app-content">
          <RouterView v-slot="{ Component }">
            <Transition name="app-fade" mode="out-in">
              <component :is="Component" />
            </Transition>
          </RouterView>
        </main>
      </div>
    </div>
  </el-config-provider>
</template>
