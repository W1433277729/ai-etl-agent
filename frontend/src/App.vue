<script setup lang="ts">
import { computed, ref, watch, type Component } from 'vue'
import { RouterView, useRoute, useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'
import zhCn from 'element-plus/es/locale/lang/zh-cn'
import {
  DataBoard,
  Connection,
  MagicStick,
  Monitor,
  Lock,
  Expand,
  Fold,
  Setting,
} from '@element-plus/icons-vue'

import RoleSwitcherBar from '@/components/RoleSwitcherBar.vue'
import { benchmarkApi } from '@/api/benchmark'
import { describeApiError } from '@/api/client'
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
  { path: '/benchmark', label: '安全治理', caption: '账本与 Benchmark', icon: Lock },
  { path: '/users', label: '组织与权限', caption: '用户 · 角色 · 项目成员', icon: Setting },
]

const SIDEBAR_STORAGE_KEY = 'etl-agent:sidebar-collapsed'

const route = useRoute()
const router = useRouter()
const auth = useAuthStore()
const projectStore = useProjectStore()
const isAuthPage = computed(() => route.name === 'login')

const collapsed = ref<boolean>(readCollapsed())
const mobileNavOpen = ref(false)
const demoSeeding = ref(false)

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

async function handleDemoAction(
  action: 'reset' | 'scenario-1' | 'scenario-2' | 'seed-demo',
): Promise<void> {
  if (action === 'seed-demo') {
    const allowedRoles = ['MAKER', 'OPERATOR', 'SECURITY_APPROVER']
    if (!auth.currentRole || !allowedRoles.includes(auth.currentRole)) {
      ElMessage.warning('仅 Maker / Operator / Security Approver 可初始化双场景演示环境。')
      return
    }
    demoSeeding.value = true
    try {
      const result = await benchmarkApi.seedDemoEnvironment()
      ElMessage.success(
        `演示数据已初始化：${result.pipelines.length} 个 Pipeline、` +
          `${result.versions.length} 个冻结版本、${result.ledger_blocks} 个账本区块；` +
          `全链验真${result.ledger_chain_valid ? '通过' : '失败'}。`,
      )
      window.dispatchEvent(new CustomEvent('etl:demo-seeded', { detail: result }))
    } catch (error) {
      ElMessage.error(describeApiError(error))
    } finally {
      demoSeeding.value = false
    }
    return
  }

  if (action === 'reset') {
    try {
      await auth.switchPersona(auth.activePersonaKey)
      ElMessage.success(`演示会话已重置，当前身份：${auth.displayName}（${auth.roleLabel}）。`)
    } catch {
      ElMessage.error(auth.authError || '无法连接控制面，请确认 FastAPI 已在 8000 端口启动。')
    }
    return
  }

  const scenarioLabel = action === 'scenario-1' ? '场景 1 · 订单去重同步' : '场景 2 · 脏数据硬中断'
  await router.push({ path: '/studio', query: { scenario: action } })
  ElMessage.info(`已进入${scenarioLabel}入口，场景参数已带入 Pipeline Studio。`)
}

watch(
  () => route.fullPath,
  () => {
    mobileNavOpen.value = false
  },
)

watch(
  () => auth.isAuthenticated,
  (authenticated) => {
    if (authenticated) {
      void projectStore.loadProjects(auth.currentUser?.project_id ?? null)
    } else {
      projectStore.reset()
    }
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
              auth.isBootstrapping
                ? '正在连接控制面…'
                : auth.isAuthenticated
                  ? '控制面已认证 · 安全内核常开'
                  : '控制面未连接'
            }}
          </div>
        </div>
      </aside>

      <button
        v-if="mobileNavOpen"
        type="button"
        class="app-scrim"
        aria-label="关闭导航"
        @click="mobileNavOpen = false"
      />

      <div class="app-main">
        <header class="app-header">
          <div class="app-header__left">
            <el-button text circle class="app-header__toggle" @click="toggleSidebar">
              <el-icon :size="19">
                <Expand v-if="collapsed" />
                <Fold v-else />
              </el-icon>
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

          <RoleSwitcherBar :demo-seeding="demoSeeding" @demo-action="handleDemoAction" />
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

<style>
/* ==========================================================================
   全局设计系统：对齐知识库平台工作台（Element Plus · 深蓝侧边栏 · 品牌蓝）
   ========================================================================== */
:root {
  --app-primary: #1d4ed8;
  --app-primary-soft: #eff4ff;
  --app-text-strong: #0f172a;
  --app-text: #334155;
  --app-text-muted: #64748b;
  --app-border: #e2e8f0;
  --app-surface: #ffffff;
  --app-bg: #f5f7fb;
  --app-radius-lg: 16px;
  --app-radius-md: 10px;
  --app-shadow-card: 0 12px 36px rgba(15, 23, 42, 0.08);
  --app-sidebar-width: 244px;
  --app-sidebar-collapsed-width: 68px;

  --el-color-primary: #1d4ed8;
  --el-color-primary-light-3: #4f7bf0;
  --el-color-primary-light-5: #7b9cf4;
  --el-color-primary-light-7: #a9bef8;
  --el-color-primary-light-8: #c3d2fa;
  --el-color-primary-light-9: #e1e9fd;
  --el-color-primary-dark-2: #173fae;
  --el-border-radius-base: 8px;
  --el-border-radius-small: 6px;
  --el-font-family: 'Inter', 'PingFang SC', 'Microsoft YaHei', system-ui, -apple-system,
    'Segoe UI', sans-serif;
  --el-text-color-primary: var(--app-text-strong);
  --el-text-color-regular: var(--app-text);
  --el-border-color: var(--app-border);
  --el-border-color-light: #e8edf5;
  --el-bg-color-page: var(--app-bg);
}

*,
*::before,
*::after {
  box-sizing: border-box;
}

html,
body,
#app {
  height: 100%;
  margin: 0;
  padding: 0;
}

body {
  background: var(--app-bg);
  color: var(--app-text);
  font-family: var(--el-font-family);
  font-size: 14px;
  line-height: 1.6;
  -webkit-font-smoothing: antialiased;
  text-rendering: optimizeLegibility;
}

a {
  color: var(--app-primary);
  text-decoration: none;
}

code,
kbd,
pre {
  font-family: 'JetBrains Mono', 'Cascadia Code', 'SFMono-Regular', Consolas, monospace;
}

::selection {
  background: rgba(29, 78, 216, 0.16);
}

::-webkit-scrollbar {
  width: 8px;
  height: 8px;
}

::-webkit-scrollbar-thumb {
  background: #cbd5e1;
  border-radius: 999px;
}

::-webkit-scrollbar-thumb:hover {
  background: #94a3b8;
}

::-webkit-scrollbar-track {
  background: transparent;
}

/* ------------------------------------------------------------------ shell */
.app-shell {
  display: flex;
  min-height: 100vh;
  background: var(--app-bg);
}

.app-sidebar {
  position: sticky;
  top: 0;
  display: flex;
  flex-direction: column;
  width: var(--app-sidebar-width);
  height: 100vh;
  flex-shrink: 0;
  background: linear-gradient(180deg, #0b1b3a 0%, #0e2350 55%, #0b1b3a 100%);
  color: #e2e8f0;
  transition: width 0.2s ease;
  overflow: hidden;
  z-index: 40;
}

.app-shell.is-collapsed .app-sidebar {
  width: var(--app-sidebar-collapsed-width);
}

.app-brand {
  display: flex;
  align-items: center;
  gap: 12px;
  height: 68px;
  padding: 0 16px;
  border-bottom: 1px solid rgba(148, 163, 184, 0.16);
  flex-shrink: 0;
}

.app-brand__logo {
  display: grid;
  place-items: center;
  width: 36px;
  height: 36px;
  flex-shrink: 0;
  border-radius: 10px;
  background: linear-gradient(135deg, #3b82f6, #1d4ed8);
  box-shadow: 0 6px 16px rgba(37, 99, 235, 0.45);
  font-size: 11px;
  font-weight: 800;
  letter-spacing: 0.5px;
  color: #fff;
}

.app-brand__text {
  display: flex;
  flex-direction: column;
  line-height: 1.25;
  white-space: nowrap;
}

.app-brand__text strong {
  font-size: 15px;
  letter-spacing: 0.3px;
  color: #fff;
}

.app-brand__text span {
  font-size: 10px;
  color: #8fa3c7;
  letter-spacing: 1.1px;
}

.app-menu {
  flex: 1;
  padding: 14px 0;
  border-right: none;
  background: transparent;
  --el-menu-bg-color: transparent;
  --el-menu-text-color: #c3cfe6;
  --el-menu-hover-bg-color: rgba(148, 163, 184, 0.12);
  --el-menu-active-color: #ffffff;
}

.app-menu .el-menu-item {
  height: 58px;
  margin: 4px 10px;
  border-radius: 10px;
  line-height: normal;
  transition: background 0.18s ease;
}

.app-menu .el-menu-item.is-active {
  background: linear-gradient(90deg, rgba(37, 99, 235, 0.95), rgba(29, 78, 216, 0.6));
  box-shadow: 0 8px 20px rgba(29, 78, 216, 0.35);
}

.app-menu .el-menu-item .el-icon {
  margin-right: 10px;
}

.is-collapsed .app-menu .el-menu-item {
  margin: 4px 8px;
  justify-content: center;
}

.is-collapsed .app-menu .el-menu-item .el-icon {
  margin-right: 0;
}

.app-menu__text {
  display: flex;
  flex-direction: column;
  gap: 2px;
  line-height: 1.3;
}

.app-menu__title {
  font-size: 14px;
  font-weight: 600;
}

.app-menu__subtitle {
  font-size: 11px;
  color: #8fa3c7;
}

.app-menu .el-menu-item.is-active .app-menu__subtitle {
  color: #dbeafe;
}

.app-sidebar__footer {
  padding: 14px 16px 20px;
  border-top: 1px solid rgba(148, 163, 184, 0.14);
  flex-shrink: 0;
}

.app-sidebar__hint {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 11.5px;
  color: #93a6c9;
  white-space: nowrap;
}

.app-sidebar__dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: #34d399;
  box-shadow: 0 0 0 4px rgba(52, 211, 153, 0.16);
  flex-shrink: 0;
}

.app-sidebar__dot.is-pending {
  background: #fbbf24;
  box-shadow: 0 0 0 4px rgba(251, 191, 36, 0.16);
}

.app-sidebar__dot.is-offline {
  background: #64748b;
  box-shadow: 0 0 0 4px rgba(100, 116, 139, 0.16);
}

.app-scrim {
  position: fixed;
  inset: 0;
  z-index: 35;
  border: none;
  background: rgba(15, 23, 42, 0.45);
  backdrop-filter: blur(2px);
}

.app-main {
  display: flex;
  flex: 1;
  min-width: 0;
  flex-direction: column;
}

.app-header {
  position: sticky;
  top: 0;
  z-index: 20;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  min-height: 76px;
  padding: 10px 24px;
  border-bottom: 1px solid var(--app-border);
  background: rgba(255, 255, 255, 0.9);
  backdrop-filter: blur(12px);
}

.app-header__left {
  display: flex;
  align-items: center;
  gap: 12px;
  min-width: 0;
}

.app-header__toggle {
  color: var(--app-text-muted);
  flex-shrink: 0;
}

.app-header__titles {
  display: flex;
  min-width: 0;
  flex-direction: column;
  gap: 1px;
}

.app-header__breadcrumb {
  font-size: 11.5px;
}

.app-header__titles h1 {
  margin: 0;
  font-size: 18px;
  font-weight: 650;
  letter-spacing: -0.2px;
  color: var(--app-text-strong);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.app-header__subtitle {
  margin: 0;
  font-size: 11.5px;
  color: var(--app-text-muted);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.app-content {
  flex: 1;
  min-width: 0;
  padding: 20px 24px 32px;
}

/* ------------------------------------------------------- shared utilities */
.page {
  display: flex;
  flex-direction: column;
  gap: 16px;
  min-width: 0;
}

.page-hero {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 18px;
  padding: 20px 22px;
  border: 1px solid var(--app-border);
  border-radius: var(--app-radius-lg);
  background:
    radial-gradient(120% 180% at 100% 0%, rgba(59, 130, 246, 0.13), transparent 58%),
    linear-gradient(120deg, #ffffff 0%, #f8faff 100%);
  box-shadow: 0 8px 26px rgba(15, 23, 42, 0.05);
}

.page-hero__body {
  min-width: 0;
}

.page-hero__eyebrow {
  display: flex;
  align-items: center;
  gap: 6px;
  margin-bottom: 7px;
  font-size: 10.5px;
  font-weight: 700;
  letter-spacing: 1.4px;
  text-transform: uppercase;
  color: #7c93b8;
}

.page-hero h1 {
  margin: 0 0 5px;
  font-size: 21px;
  font-weight: 700;
  letter-spacing: -0.3px;
  color: var(--app-text-strong);
}

.page-hero p {
  margin: 0;
  max-width: 820px;
  font-size: 12.5px;
  line-height: 1.75;
  color: var(--app-text-muted);
}

.page-hero__actions {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-shrink: 0;
  flex-wrap: wrap;
  justify-content: flex-end;
}

.section-head {
  display: flex;
  align-items: flex-end;
  justify-content: space-between;
  gap: 14px;
  flex-wrap: wrap;
  margin-bottom: 12px;
}

.section-head h2 {
  margin: 0;
  font-size: 16px;
  font-weight: 700;
  color: var(--app-text-strong);
}

.section-head p {
  margin: 2px 0 0;
  font-size: 12px;
  color: var(--app-text-muted);
}

.section-actions {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
}

.metric-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 12px;
}

.metric-card {
  position: relative;
  display: flex;
  min-width: 0;
  flex-direction: column;
  padding: 15px 16px;
  overflow: hidden;
  border: 1px solid var(--app-border);
  border-radius: 13px;
  background: #fff;
  box-shadow: 0 6px 18px rgba(15, 23, 42, 0.04);
  transition:
    transform 0.18s ease,
    box-shadow 0.18s ease;
}

.metric-card::after {
  content: '';
  position: absolute;
  left: 0;
  top: 0;
  width: 3px;
  height: 100%;
  background: var(--metric-accent, var(--app-primary));
  opacity: 0.85;
}

.metric-card:hover {
  transform: translateY(-2px);
  box-shadow: 0 12px 28px rgba(15, 23, 42, 0.09);
}

.metric-card__top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.metric-card__label {
  overflow: hidden;
  white-space: nowrap;
  text-overflow: ellipsis;
  font-size: 12px;
  font-weight: 600;
  color: var(--app-text-muted);
}

.metric-card__icon {
  display: grid;
  place-items: center;
  width: 28px;
  height: 28px;
  flex-shrink: 0;
  border-radius: 8px;
  background: var(--metric-bg, var(--app-primary-soft));
  color: var(--metric-accent, var(--app-primary));
}

.metric-card__value {
  margin: 8px 0 2px;
  font-size: 25px;
  font-weight: 700;
  letter-spacing: -0.6px;
  color: var(--app-text-strong);
  font-variant-numeric: tabular-nums;
  line-height: 1.2;
}

.metric-card__hint {
  overflow: hidden;
  white-space: nowrap;
  text-overflow: ellipsis;
  font-size: 11px;
  color: #94a3b8;
}

.code-inline {
  padding: 1px 6px;
  border-radius: 5px;
  background: #f1f5f9;
  color: #334155;
  font-size: 11.5px;
  word-break: break-all;
}

.mono-text {
  font-family: 'JetBrains Mono', 'Cascadia Code', Consolas, monospace;
  font-size: 11.5px;
}

mark.masked {
  padding: 0 4px;
  border-radius: 4px;
  color: #92400e;
  font-family: 'JetBrains Mono', 'Cascadia Code', Consolas, monospace;
  font-weight: 700;
  background: linear-gradient(180deg, transparent 54%, #fde68a 54%);
}

.muted-text {
  color: #94a3b8;
}

.card-panel {
  border: 1px solid var(--app-border);
  border-radius: var(--app-radius-lg);
  background: #fff;
  box-shadow: 0 8px 26px rgba(15, 23, 42, 0.05);
}

.card-panel__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 15px 18px;
  border-bottom: 1px solid #eef2f7;
}

.card-panel__head h3 {
  margin: 0;
  font-size: 14px;
  font-weight: 650;
  color: var(--app-text-strong);
}

.card-panel__head p {
  margin: 2px 0 0;
  font-size: 11.5px;
  color: var(--app-text-muted);
}

.card-panel__body {
  padding: 16px 18px;
}

.chart-canvas {
  width: 100%;
  height: 240px;
}

.text-danger {
  color: #dc2626;
}

.text-success {
  color: #16a34a;
}

.text-warning {
  color: #b45309;
}

/* ------------------------------------------------- Elements tweaks */
.el-card {
  border-radius: var(--app-radius-lg);
  border-color: var(--app-border);
  box-shadow: 0 8px 26px rgba(15, 23, 42, 0.05);
}

.el-card__header {
  padding: 14px 18px;
  border-bottom-color: #eef2f7;
}

.el-table th.el-table__cell {
  background: #f8fafc;
  color: #64748b;
  font-size: 12px;
  font-weight: 600;
}

.el-table {
  --el-table-border-color: #eef2f7;
  --el-table-header-bg-color: #f8fafc;
  font-size: 12.5px;
}

.el-tabs__item {
  font-size: 13px;
}

.el-drawer__header {
  margin-bottom: 0;
  padding: 18px 22px;
  border-bottom: 1px solid #eef2f7;
}

.el-drawer__body {
  padding: 20px 22px;
}

.el-drawer__footer {
  border-top: 1px solid #eef2f7;
  padding: 14px 22px;
}

.el-descriptions__label {
  font-weight: 600;
  color: #64748b;
}

/* --------------------------------------------------------- transitions */
.app-fade-enter-active,
.app-fade-leave-active {
  transition:
    opacity 0.18s ease,
    transform 0.18s ease;
}

.app-fade-enter-from {
  opacity: 0;
  transform: translateY(6px);
}

.app-fade-leave-to {
  opacity: 0;
  transform: translateY(-4px);
}

/* --------------------------------------------------------- responsive */
@media (max-width: 1200px) {
  .metric-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

@media (max-width: 900px) {
  .app-sidebar {
    position: fixed;
    left: 0;
    top: 0;
    transform: translateX(-104%);
    transition:
      transform 0.22s ease,
      width 0.2s ease;
    box-shadow: 24px 0 60px -30px rgba(15, 23, 42, 0.6);
  }

  .app-sidebar.is-open {
    transform: translateX(0);
  }

  .app-shell.is-collapsed .app-sidebar {
    width: var(--app-sidebar-width);
  }

  .app-header {
    padding: 10px 16px;
  }

  .app-content {
    padding: 16px 14px 26px;
  }

  .app-header__subtitle {
    display: none;
  }
}

@media (max-width: 720px) {
  .app-header {
    min-height: 64px;
    padding: 8px 12px;
    gap: 8px;
  }

  .app-header__breadcrumb {
    display: none;
  }

  .app-header__titles h1 {
    font-size: 16px;
  }

  .page-hero {
    flex-direction: column;
    gap: 14px;
  }

  .page-hero__actions {
    width: 100%;
    justify-content: flex-start;
  }

  .metric-grid {
    grid-template-columns: 1fr;
  }
}
</style>
