import { createRouter, createWebHistory, type RouteRecordRaw } from 'vue-router'

import { useAuthStore } from '@/stores/authStore'

declare module 'vue-router' {
  interface RouteMeta {
    title: string
    subtitle: string
    eyebrow: string
  }
}

const routes: RouteRecordRaw[] = [
  {
    path: '/login',
    name: 'login',
    component: () => import('@/views/LoginView.vue'),
    meta: {
      title: '登录',
      subtitle: '使用真实账号或演示角色进入控制台',
      eyebrow: 'Account / Sign in',
    },
  },
  {
    path: '/',
    redirect: '/overview',
  },
  {
    path: '/users',
    name: 'users',
    component: () => import('@/views/UserManagementView.vue'),
    meta: {
      title: '组织与权限',
      subtitle: '用户账号、角色绑定与项目成员管理',
      eyebrow: 'Settings / Access Control',
    },
  },
  {
    path: '/overview',
    name: 'overview',
    component: () => import('@/views/OverviewDashboard.vue'),
    meta: {
      title: '总览工作台',
      subtitle: '资产、待办门禁与运行态势一屏总览',
      eyebrow: 'Control Plane / Overview',
    },
  },
  {
    path: '/datasources',
    name: 'datasources',
    component: () => import('@/views/DatasourceAssetView.vue'),
    meta: {
      title: '数据源与资产管理',
      subtitle: '异构数据源接入、受管 secret:// 凭据与只读元数据探查',
      eyebrow: 'Assets / Datasources',
    },
  },
  {
    path: '/studio',
    name: 'studio',
    component: () => import('@/views/PipelineStudioView.vue'),
    meta: {
      title: 'Pipeline Studio',
      subtitle: 'LangGraph 澄清、DAG 拓扑审查与 SeaTunnel HOCON 冻结',
      eyebrow: 'Design / Pipeline Studio',
    },
  },
  {
    path: '/operations',
    name: 'operations',
    component: () => import('@/views/OperationsApprovalCenter.vue'),
    meta: {
      title: '运行中心与审批控制台',
      subtitle: '四眼审批、实时运行时监督、质量诊断与受管回滚',
      eyebrow: 'Runtime / Operations',
    },
  },
  {
    path: '/benchmark',
    name: 'benchmark',
    component: () => import('@/views/SecurityBenchmarkView.vue'),
    meta: {
      title: '安全治理与 Benchmark',
      subtitle: '证据账本全链验真与 L0 / L1 / L2 分层评测大盘',
      eyebrow: 'Governance / Benchmark',
    },
  },
  {
    path: '/:pathMatch(.*)*',
    redirect: '/overview',
  },
]

const router = createRouter({
  history: createWebHistory(import.meta.env.BASE_URL),
  routes,
  scrollBehavior: () => ({ top: 0 }),
})

router.beforeEach(async (to) => {
  const auth = useAuthStore()
  if (!auth.bootstrapped) {
    await auth.bootstrap()
  }
  if (to.name === 'login') {
    return auth.isAuthenticated ? { path: '/overview' } : true
  }
  if (!auth.isAuthenticated) {
    return { name: 'login', query: { redirect: to.fullPath } }
  }
  return true
})

router.afterEach((to) => {
  const title = to.meta.title ? `${to.meta.title} · ETL-Agent 控制台` : 'ETL-Agent 控制台'
  document.title = title
})

export default router
