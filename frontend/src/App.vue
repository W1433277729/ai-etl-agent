<script setup lang="ts">
import { onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue'
import { RouterLink, RouterView, useRoute, useRouter } from 'vue-router'

import RoleSwitcherBar from '@/components/RoleSwitcherBar.vue'
import { benchmarkApi } from '@/api/benchmark'
import { describeApiError } from '@/api/client'
import { useAuthStore } from '@/stores/authStore'

interface NavItem {
  path: string
  label: string
  caption: string
  icon: string
}

const navItems: NavItem[] = [
  {
    path: '/overview',
    label: '总览工作台',
    caption: 'Asset posture',
    icon: 'M3 3h7v7H3zM14 3h7v7h-7zM14 14h7v7h-7zM3 14h7v7H3z',
  },
  {
    path: '/datasources',
    label: '数据源与资产',
    caption: 'Datasources',
    icon: 'M12 3c4.97 0 9 1.34 9 3s-4.03 3-9 3-9-1.34-9-3 4.03-3 9-3zM3 6v6c0 1.66 4.03 3 9 3s9-1.34 9-3V6M3 12v6c0 1.66 4.03 3 9 3s9-1.34 9-3v-6',
  },
  {
    path: '/studio',
    label: 'Pipeline Studio',
    caption: 'Design & gate',
    icon: 'M4 5h16v14H4zM8 9l3 3-3 3M13 15h4',
  },
  {
    path: '/operations',
    label: '运行中心',
    caption: 'Approvals & runs',
    icon: 'M12 8v4l3 2M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0z',
  },
  {
    path: '/benchmark',
    label: '安全治理',
    caption: 'Ledger & benchmark',
    icon: 'M12 3l7 4v5c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V7l7-4zM9 12l2 2 4-4',
  },
]

const route = useRoute()
const router = useRouter()
const auth = useAuthStore()
const mobileNavOpen = ref(false)
const demoSeeding = ref(false)

type ToastTone = 'success' | 'info' | 'warning' | 'danger'

const toast = reactive<{
  visible: boolean
  tone: ToastTone
  title: string
  message: string
}>({
  visible: false,
  tone: 'info',
  title: '',
  message: '',
})

let toastTimer: number | undefined

function showToast(tone: ToastTone, title: string, message: string): void {
  toast.tone = tone
  toast.title = title
  toast.message = message
  toast.visible = true
  if (toastTimer !== undefined) {
    window.clearTimeout(toastTimer)
  }
  toastTimer = window.setTimeout(() => {
    toast.visible = false
  }, 5600)
}

async function handleDemoAction(
  action: 'reset' | 'scenario-1' | 'scenario-2' | 'seed-demo',
): Promise<void> {
  if (action === 'seed-demo') {
    const allowedRoles = ['MAKER', 'OPERATOR', 'SECURITY_APPROVER']
    if (!auth.currentRole || !allowedRoles.includes(auth.currentRole)) {
      showToast(
        'warning',
        '权限不足',
        '仅 Maker / Operator / Security Approver 可初始化双场景演示环境。',
      )
      return
    }
    demoSeeding.value = true
    try {
      const result = await benchmarkApi.seedDemoEnvironment()
      showToast(
        'success',
        '双场景演示数据已初始化',
        `生成 ${result.pipelines.length} 个 Pipeline、${result.versions.length} 个冻结版本、` +
          `${result.ledger_blocks} 个证据账本区块；全链验真` +
          `${result.ledger_chain_valid ? '通过' : '失败'}。`,
      )
      window.dispatchEvent(
        new CustomEvent('etl:demo-seeded', { detail: result }),
      )
    } catch (error) {
      showToast('danger', '演示数据初始化失败', describeApiError(error))
    } finally {
      demoSeeding.value = false
    }
    return
  }

  if (action === 'reset') {
    try {
      await auth.switchPersona(auth.activePersonaKey)
      showToast(
        'success',
        '演示会话已重置',
        `已重新签发 JWT，当前身份：${auth.displayName}（${auth.roleLabel}）。`,
      )
    } catch {
      showToast(
        'danger',
        '重置失败',
        auth.authError || '无法连接控制面，请确认 FastAPI 已在 8000 端口启动。',
      )
    }
    return
  }

  const scenarioLabel = action === 'scenario-1' ? '场景 1 · 订单去重同步' : '场景 2 · 脏数据硬中断'
  await router.push({ path: '/studio', query: { scenario: action } })
  showToast(
    'info',
    `已进入${scenarioLabel}入口`,
    '场景参数已带入 Pipeline Studio；方案生成与静态门禁将在该工作台完成。',
  )
}

watch(
  () => route.fullPath,
  () => {
    mobileNavOpen.value = false
  },
)

onMounted(() => {
  void auth.bootstrap()
})

onBeforeUnmount(() => {
  if (toastTimer !== undefined) {
    window.clearTimeout(toastTimer)
  }
})
</script>

<template>
  <div class="app-shell">
    <aside class="sidebar" :class="{ open: mobileNavOpen }">
      <div class="brand">
        <div class="brand-mark" aria-hidden="true">
          <svg viewBox="0 0 32 32">
            <path d="M16 4 27 10v12L16 28 5 22V10L16 4Z" fill="none" stroke="currentColor" stroke-width="1.7" />
            <path d="m11 13 5-3 5 3v6l-5 3-5-3v-6Z" fill="currentColor" opacity="0.85" />
          </svg>
        </div>
        <div class="brand-copy">
          <strong>ETL-Agent</strong>
          <span>Data Integration Platform</span>
        </div>
      </div>
      <span class="brand-badge">2.8 · Control Plane</span>

      <nav class="nav" aria-label="主导航">
        <p class="nav-section">工作台</p>
        <RouterLink
          v-for="(item, index) in navItems"
          :key="item.path"
          :to="item.path"
          class="nav-link"
          active-class="is-active"
        >
          <span class="nav-icon">
            <svg viewBox="0 0 24 24" aria-hidden="true">
              <path
                :d="item.icon"
                fill="none"
                stroke="currentColor"
                stroke-width="1.7"
                stroke-linecap="round"
                stroke-linejoin="round"
              />
            </svg>
          </span>
          <span class="nav-copy">
            <span class="nav-label">{{ item.label }}</span>
            <span class="nav-caption">{{ item.caption }}</span>
          </span>
          <span class="nav-index">0{{ index + 1 }}</span>
        </RouterLink>
      </nav>

      <div class="sidebar-card">
        <div class="sidebar-card-head">
          <svg viewBox="0 0 20 20" aria-hidden="true">
            <path
              d="M10 2.5 17 6v4.5c0 4-2.8 6.7-7 8-4.2-1.3-7-4-7-8V6l7-3.5Z"
              fill="none"
              stroke="currentColor"
              stroke-width="1.5"
              stroke-linejoin="round"
            />
            <path
              d="m7 10 2 2 4-4"
              fill="none"
              stroke="currentColor"
              stroke-width="1.5"
              stroke-linecap="round"
              stroke-linejoin="round"
            />
          </svg>
          安全内核常开
        </div>
        <ul>
          <li>Ed25519 单次 Capability</li>
          <li>四眼 SoD 硬约束</li>
          <li>零明文 secret:// 凭据</li>
          <li>Evidence Ledger 链式哈希</li>
        </ul>
      </div>

      <footer class="sidebar-foot">
        <span class="foot-state">
          <span
            class="foot-dot"
            :class="{ online: auth.isAuthenticated, pending: auth.isBootstrapping }"
          />
          {{
            auth.isBootstrapping
              ? '正在认证…'
              : auth.isAuthenticated
                ? '控制面已认证'
                : '控制面未连接'
          }}
        </span>
        <span class="foot-version">v0.1.0</span>
      </footer>
    </aside>

    <button
      v-if="mobileNavOpen"
      type="button"
      class="sidebar-scrim"
      aria-label="关闭导航"
      @click="mobileNavOpen = false"
    />

    <div class="main-area">
      <header class="topbar">
        <div class="topbar-left">
          <button
            type="button"
            class="mobile-menu"
            aria-label="打开导航"
            @click="mobileNavOpen = !mobileNavOpen"
          >
            <svg viewBox="0 0 24 24" aria-hidden="true">
              <path
                d="M4 7h16M4 12h16M4 17h16"
                fill="none"
                stroke="currentColor"
                stroke-width="1.8"
                stroke-linecap="round"
              />
            </svg>
          </button>
          <div class="breadcrumb">
            <span>ETL-Agent</span>
            <span class="crumb-sep">/</span>
            <span>{{ route.meta.eyebrow }}</span>
          </div>
          <h1>{{ route.meta.title }}</h1>
          <p class="page-subtitle">{{ route.meta.subtitle }}</p>
        </div>

        <div class="topbar-right">
          <div class="control-chip">
            <span
              class="control-dot"
              :class="{ online: auth.isAuthenticated, pending: auth.isBootstrapping }"
            />
            <div>
              <strong>{{
                auth.isAuthenticated
                  ? '控制面已认证'
                  : auth.isBootstrapping
                    ? '正在认证'
                    : '控制面未连接'
              }}</strong>
              <small>FastAPI · /api/v1</small>
            </div>
          </div>
          <div class="tenant-card">
            <span>TENANT</span>
            <code>{{ auth.tenantShort }}</code>
          </div>
        </div>
      </header>

      <RoleSwitcherBar
        :demo-seeding="demoSeeding"
        @demo-action="handleDemoAction"
      />

      <main class="page-content">
        <RouterView v-slot="{ Component }">
          <Transition name="page" mode="out-in">
            <component :is="Component" />
          </Transition>
        </RouterView>
      </main>
    </div>

    <Transition name="toast">
      <div
        v-if="toast.visible"
        class="toast"
        :class="`toast-${toast.tone}`"
        role="status"
        aria-live="polite"
      >
        <span class="toast-glyph" aria-hidden="true">
          <svg v-if="toast.tone === 'success'" viewBox="0 0 20 20">
            <path d="m5 10.5 3 3 7-7" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" />
          </svg>
          <svg v-else-if="toast.tone === 'danger'" viewBox="0 0 20 20">
            <path d="M10 6v5m0 3h.01M10 2.5 18 17H2L10 2.5Z" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" />
          </svg>
          <svg v-else viewBox="0 0 20 20">
            <path d="M10 9v5m0-8h.01M18 10a8 8 0 1 1-16 0 8 8 0 0 1 16 0Z" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" />
          </svg>
        </span>
        <div class="toast-copy">
          <strong>{{ toast.title }}</strong>
          <p>{{ toast.message }}</p>
        </div>
        <button type="button" class="toast-close" aria-label="关闭提示" @click="toast.visible = false">
          ×
        </button>
      </div>
    </Transition>
  </div>
</template>

<style>
/* ==========================================================================
   2.8 ETL-Agent 控制台设计系统（全局）
   ========================================================================== */
:root {
  --ink-900: #0b1220;
  --ink-800: #111c33;
  --ink-700: #1e293b;
  --slate-600: #475569;
  --slate-500: #64748b;
  --slate-400: #94a3b8;
  --slate-300: #cbd5e1;
  --slate-200: #e2e8f0;
  --slate-100: #f1f5f9;
  --slate-50: #f8fafc;

  --surface: #ffffff;
  --bg: #f4f6fb;
  --border: #e5e9f2;

  --brand: #4f46e5;
  --brand-600: #4338ca;
  --brand-soft: #eef2ff;

  --cyan: #0ea5e9;
  --teal: #0d9488;
  --amber: #d97706;
  --red: #dc2626;
  --green: #16a34a;
  --violet: #7c3aed;

  --radius: 16px;
  --radius-sm: 10px;
  --shadow-sm: 0 1px 2px rgba(15, 23, 42, 0.04), 0 6px 18px -12px rgba(15, 23, 42, 0.18);
  --shadow-md: 0 12px 36px -18px rgba(15, 23, 42, 0.32);

  --font-sans: 'Inter', 'PingFang SC', 'Microsoft YaHei', 'Segoe UI', system-ui, -apple-system,
    sans-serif;
  --font-mono: 'JetBrains Mono', 'Cascadia Code', 'SFMono-Regular', Consolas, monospace;
}

*,
*::before,
*::after {
  box-sizing: border-box;
}

html,
body,
#app {
  min-height: 100%;
}

body {
  margin: 0;
  font-family: var(--font-sans);
  font-size: 14px;
  line-height: 1.5;
  color: var(--ink-700);
  background: var(--bg);
  -webkit-font-smoothing: antialiased;
  text-rendering: optimizeLegibility;
}

button,
input,
select,
textarea {
  font: inherit;
}

a {
  color: inherit;
  text-decoration: none;
}

code,
kbd,
pre {
  font-family: var(--font-mono);
}

::selection {
  background: rgba(79, 70, 229, 0.16);
}

::-webkit-scrollbar {
  width: 10px;
  height: 10px;
}

::-webkit-scrollbar-track {
  background: transparent;
}

::-webkit-scrollbar-thumb {
  background: #cbd5e1;
  border-radius: 999px;
  border: 2px solid var(--bg);
}

/* ------------------------------------------------------------------ layout */
.app-shell {
  display: flex;
  min-height: 100vh;
}

.sidebar {
  position: sticky;
  top: 0;
  display: flex;
  flex-direction: column;
  flex: none;
  width: 248px;
  height: 100vh;
  padding: 22px 16px 16px;
  color: #cbd5e1;
  background:
    radial-gradient(circle at 18% 0%, rgba(79, 70, 229, 0.34), transparent 42%),
    linear-gradient(180deg, #0b1220 0%, #111c33 100%);
  overflow-y: auto;
  z-index: 40;
}

.brand {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 0 6px;
}

.brand-mark {
  display: grid;
  place-items: center;
  width: 38px;
  height: 38px;
  border-radius: 11px;
  color: #c7d2fe;
  background: rgba(99, 102, 241, 0.18);
  border: 1px solid rgba(129, 140, 248, 0.32);
}

.brand-mark svg {
  width: 26px;
  height: 26px;
}

.brand-copy {
  display: flex;
  flex-direction: column;
  line-height: 1.25;
}

.brand-copy strong {
  font-size: 16px;
  font-weight: 800;
  letter-spacing: 0.01em;
  color: #f8fafc;
}

.brand-copy span {
  font-size: 9.5px;
  letter-spacing: 0.08em;
  text-transform: uppercase;
  color: #818cf8;
}

.brand-badge {
  align-self: flex-start;
  margin: 14px 6px 4px;
  padding: 3px 8px;
  border-radius: 999px;
  font-size: 9.5px;
  font-weight: 700;
  letter-spacing: 0.08em;
  color: #a5b4fc;
  background: rgba(79, 70, 229, 0.14);
  border: 1px solid rgba(129, 140, 248, 0.22);
}

.nav {
  margin-top: 20px;
}

.nav-section {
  margin: 0 0 8px 10px;
  font-size: 9.5px;
  font-weight: 700;
  letter-spacing: 0.16em;
  text-transform: uppercase;
  color: #64748b;
}

.nav-link {
  position: relative;
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 9px 10px;
  margin-bottom: 3px;
  border-radius: 10px;
  color: #94a3b8;
  transition:
    background 0.16s ease,
    color 0.16s ease;
}

.nav-link:hover {
  background: rgba(148, 163, 184, 0.09);
  color: #e2e8f0;
}

.nav-link.is-active {
  background: linear-gradient(90deg, rgba(79, 70, 229, 0.3), rgba(79, 70, 229, 0.12));
  color: #eef2ff;
  box-shadow: inset 0 0 0 1px rgba(129, 140, 248, 0.24);
}

.nav-link.is-active::before {
  content: '';
  position: absolute;
  left: -16px;
  top: 50%;
  transform: translateY(-50%);
  width: 3px;
  height: 20px;
  border-radius: 0 3px 3px 0;
  background: #818cf8;
}

.nav-icon {
  display: grid;
  place-items: center;
  width: 26px;
  height: 26px;
  border-radius: 8px;
  background: rgba(148, 163, 184, 0.08);
  flex: none;
}

.nav-link.is-active .nav-icon {
  color: #c7d2fe;
  background: rgba(129, 140, 248, 0.18);
}

.nav-icon svg {
  width: 16px;
  height: 16px;
}

.nav-copy {
  display: flex;
  flex-direction: column;
  min-width: 0;
  line-height: 1.25;
}

.nav-label {
  font-size: 12.5px;
  font-weight: 600;
  white-space: nowrap;
}

.nav-caption {
  font-size: 9.5px;
  color: #64748b;
  letter-spacing: 0.02em;
}

.nav-link.is-active .nav-caption {
  color: #a5b4fc;
}

.nav-index {
  margin-left: auto;
  font-family: var(--font-mono);
  font-size: 9px;
  color: #475569;
}

.nav-link.is-active .nav-index {
  color: #818cf8;
}

.sidebar-card {
  margin-top: auto;
  padding: 12px;
  border-radius: 12px;
  background: rgba(15, 23, 42, 0.5);
  border: 1px solid rgba(148, 163, 184, 0.12);
}

.sidebar-card-head {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 10.5px;
  font-weight: 700;
  letter-spacing: 0.03em;
  color: #a5b4fc;
}

.sidebar-card-head svg {
  width: 14px;
  height: 14px;
}

.sidebar-card ul {
  margin: 8px 0 0;
  padding: 0;
  list-style: none;
  display: grid;
  gap: 4px;
}

.sidebar-card li {
  position: relative;
  padding-left: 10px;
  font-size: 10px;
  color: #94a3b8;
  letter-spacing: 0.01em;
}

.sidebar-card li::before {
  content: '';
  position: absolute;
  left: 0;
  top: 7px;
  width: 3px;
  height: 3px;
  border-radius: 50%;
  background: #6366f1;
}

.sidebar-foot {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin-top: 10px;
  padding: 8px 6px 0;
  border-top: 1px solid rgba(148, 163, 184, 0.12);
  font-size: 9.5px;
  color: #64748b;
}

.foot-state {
  display: inline-flex;
  align-items: center;
  gap: 5px;
}

.foot-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: #64748b;
}

.foot-dot.online {
  background: #22c55e;
  box-shadow: 0 0 0 3px rgba(34, 197, 94, 0.16);
}

.foot-dot.pending {
  background: #f59e0b;
  animation: pulse-dot 1.2s ease-in-out infinite;
}

.foot-version {
  font-family: var(--font-mono);
}

.sidebar-scrim {
  position: fixed;
  inset: 0;
  z-index: 35;
  border: none;
  background: rgba(15, 23, 42, 0.45);
  backdrop-filter: blur(2px);
}

.main-area {
  display: flex;
  flex: 1;
  flex-direction: column;
  min-width: 0;
}

.topbar {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 18px;
  padding: 22px 28px 12px;
}

.topbar-left {
  min-width: 0;
}

.breadcrumb {
  display: flex;
  align-items: center;
  gap: 7px;
  font-size: 10.5px;
  font-weight: 600;
  letter-spacing: 0.06em;
  text-transform: uppercase;
  color: var(--slate-500);
}

.crumb-sep {
  color: var(--slate-300);
}

.topbar h1 {
  margin: 5px 0 2px;
  font-size: 22px;
  font-weight: 800;
  letter-spacing: -0.015em;
  color: var(--ink-900);
}

.page-subtitle {
  margin: 0;
  font-size: 12px;
  color: var(--slate-500);
}

.topbar-right {
  display: flex;
  align-items: center;
  gap: 8px;
  flex: none;
}

.control-chip {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 7px 11px;
  border-radius: 11px;
  background: var(--surface);
  border: 1px solid var(--border);
  box-shadow: var(--shadow-sm);
}

.control-chip div {
  display: flex;
  flex-direction: column;
  line-height: 1.2;
}

.control-chip strong {
  font-size: 11px;
  color: var(--ink-700);
}

.control-chip small {
  font-size: 9px;
  color: var(--slate-400);
  font-family: var(--font-mono);
}

.control-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  background: var(--slate-300);
}

.control-dot.online {
  background: #22c55e;
  box-shadow: 0 0 0 3px rgba(34, 197, 94, 0.14);
}

.control-dot.pending {
  background: #f59e0b;
  animation: pulse-dot 1.2s ease-in-out infinite;
}

.tenant-card {
  display: flex;
  flex-direction: column;
  gap: 2px;
  padding: 6px 10px;
  border-radius: 11px;
  background: var(--surface);
  border: 1px solid var(--border);
  box-shadow: var(--shadow-sm);
}

.tenant-card span {
  font-size: 8.5px;
  font-weight: 700;
  letter-spacing: 0.12em;
  color: var(--slate-400);
}

.tenant-card code {
  font-size: 11px;
  color: var(--ink-700);
}

.mobile-menu {
  display: none;
  align-items: center;
  justify-content: center;
  width: 34px;
  height: 34px;
  margin-bottom: 6px;
  border: 1px solid var(--border);
  border-radius: 9px;
  background: var(--surface);
  color: var(--ink-700);
  cursor: pointer;
}

.mobile-menu svg {
  width: 18px;
  height: 18px;
}

.page-content {
  width: 100%;
  max-width: 1560px;
  margin: 0 auto;
  padding: 20px 28px 52px;
}

/* ---------------------------------------------------------------- utilities */
.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  box-shadow: var(--shadow-sm);
}

.card-pad {
  padding: 18px 20px;
}

.section-head {
  display: flex;
  align-items: flex-end;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  margin-bottom: 12px;
}

.section-title {
  margin: 0;
  font-size: 15px;
  font-weight: 800;
  letter-spacing: -0.01em;
  color: var(--ink-900);
}

.section-sub {
  margin: 3px 0 0;
  font-size: 11.5px;
  color: var(--slate-500);
}

.eyebrow {
  margin: 0 0 4px;
  font-size: 10px;
  font-weight: 700;
  letter-spacing: 0.14em;
  text-transform: uppercase;
  color: var(--brand);
}

.btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 6px;
  padding: 8px 13px;
  border: 1px solid var(--slate-200);
  border-radius: 9px;
  background: var(--surface);
  color: var(--ink-700);
  font-size: 12px;
  font-weight: 600;
  white-space: nowrap;
  cursor: pointer;
  transition:
    border-color 0.15s ease,
    color 0.15s ease,
    background 0.15s ease,
    transform 0.15s ease;
}

.btn:hover:not(:disabled) {
  border-color: #c7d2fe;
  background: #fafaff;
  color: var(--brand-600);
}

.btn:active:not(:disabled) {
  transform: translateY(1px);
}

.btn:disabled {
  opacity: 0.48;
  cursor: not-allowed;
}

.btn-primary {
  border-color: transparent;
  background: linear-gradient(135deg, #4f46e5, #4338ca);
  color: #fff;
  box-shadow: 0 8px 18px -10px rgba(79, 70, 229, 0.8);
}

.btn-primary:hover:not(:disabled) {
  border-color: transparent;
  background: linear-gradient(135deg, #4338ca, #3730a3);
  color: #fff;
}

.btn-ghost {
  border-color: transparent;
  background: transparent;
  color: var(--slate-600);
}

.btn-ghost:hover:not(:disabled) {
  background: var(--slate-100);
  color: var(--ink-700);
}

.btn-sm {
  padding: 5px 9px;
  font-size: 11px;
  border-radius: 7px;
}

.btn svg {
  width: 14px;
  height: 14px;
}

.badge {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 2px 7px;
  border-radius: 999px;
  font-size: 10px;
  font-weight: 700;
  line-height: 1.6;
  white-space: nowrap;
  background: var(--slate-100);
  color: var(--slate-600);
  border: 1px solid transparent;
}

.badge-brand {
  background: var(--brand-soft);
  color: var(--brand-600);
}

.badge-cyan {
  background: #e0f2fe;
  color: #0369a1;
}

.badge-teal {
  background: #ccfbf1;
  color: #0f766e;
}

.badge-green {
  background: #dcfce7;
  color: #15803d;
}

.badge-amber {
  background: #fef3c7;
  color: #b45309;
}

.badge-red {
  background: #fee2e2;
  color: #b91c1c;
}

.badge-violet {
  background: #f3e8ff;
  color: #6d28d9;
}

.badge-slate {
  background: var(--slate-100);
  color: var(--slate-600);
}

.badge-outline {
  background: transparent;
  border-color: var(--slate-200);
  color: var(--slate-600);
}

.alert {
  display: flex;
  align-items: flex-start;
  gap: 8px;
  padding: 10px 13px;
  border-radius: 10px;
  font-size: 12px;
  font-weight: 500;
  border: 1px solid transparent;
}

.alert-danger {
  background: #fef2f2;
  border-color: #fecaca;
  color: #b91c1c;
}

.alert-warning {
  background: #fffbeb;
  border-color: #fde68a;
  color: #92400e;
}

.alert-info {
  background: #eff6ff;
  border-color: #bfdbfe;
  color: #1d4ed8;
}

.field {
  display: flex;
  flex-direction: column;
  gap: 5px;
}

.field > label {
  font-size: 11px;
  font-weight: 700;
  color: var(--slate-600);
}

.field > label .required {
  color: var(--red);
}

.input,
.select,
.textarea {
  width: 100%;
  padding: 8px 10px;
  border: 1px solid var(--slate-200);
  border-radius: 8px;
  background: var(--surface);
  color: var(--ink-700);
  font-size: 12.5px;
  outline: none;
  transition:
    border-color 0.15s ease,
    box-shadow 0.15s ease;
}

.input:focus,
.select:focus,
.textarea:focus {
  border-color: #a5b4fc;
  box-shadow: 0 0 0 3px rgba(79, 70, 229, 0.12);
}

.input::placeholder,
.textarea::placeholder {
  color: var(--slate-400);
}

.textarea {
  resize: vertical;
  min-height: 74px;
  font-family: var(--font-mono);
  font-size: 11.5px;
  line-height: 1.5;
}

.field-hint {
  font-size: 10.5px;
  color: var(--slate-500);
}

.field-error {
  font-size: 10.5px;
  color: var(--red);
  font-weight: 600;
}

.data-table-wrap {
  overflow: auto;
  border: 1px solid var(--border);
  border-radius: 11px;
}

.data-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 12px;
}

.data-table th {
  padding: 9px 11px;
  text-align: left;
  font-size: 10px;
  font-weight: 700;
  letter-spacing: 0.06em;
  text-transform: uppercase;
  color: var(--slate-500);
  background: var(--slate-50);
  border-bottom: 1px solid var(--border);
  white-space: nowrap;
}

.data-table td {
  padding: 9px 11px;
  border-bottom: 1px solid #eef2f7;
  color: var(--ink-700);
  vertical-align: top;
}

.data-table tbody tr:last-child td {
  border-bottom: none;
}

.data-table tbody tr:hover {
  background: #fbfcff;
}

.code-inline {
  font-family: var(--font-mono);
  font-size: 11px;
  padding: 1px 5px;
  border-radius: 5px;
  background: var(--slate-100);
  color: var(--ink-700);
  word-break: break-all;
}

.secret-uri {
  font-family: var(--font-mono);
  font-size: 10.5px;
  padding: 2px 6px;
  border-radius: 6px;
  background: var(--brand-soft);
  color: var(--brand-600);
  word-break: break-all;
}

mark.masked {
  padding: 0 3px;
  border-radius: 3px;
  color: #92400e;
  font-family: var(--font-mono);
  font-weight: 700;
  background: linear-gradient(180deg, transparent 54%, #fde68a 54%);
}

.empty-state {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 8px;
  padding: 46px 20px;
  text-align: center;
  color: var(--slate-500);
}

.empty-state strong {
  font-size: 14px;
  color: var(--ink-700);
}

.empty-state p {
  margin: 0;
  font-size: 11.5px;
  max-width: 44ch;
}

.empty-glyph {
  display: grid;
  place-items: center;
  width: 48px;
  height: 48px;
  border-radius: 14px;
  background: var(--brand-soft);
  color: var(--brand);
  margin-bottom: 2px;
}

.empty-glyph svg {
  width: 24px;
  height: 24px;
}

.skeleton {
  position: relative;
  overflow: hidden;
  background: #eef2f7;
  border-radius: 8px;
}

.skeleton::after {
  content: '';
  position: absolute;
  inset: 0;
  transform: translateX(-100%);
  background: linear-gradient(90deg, transparent, rgba(255, 255, 255, 0.7), transparent);
  animation: shimmer 1.3s infinite;
}

.spin {
  animation: spin 0.9s linear infinite;
}

/* -------------------------------------------------------------------- toast */
.toast {
  position: fixed;
  right: 22px;
  bottom: 22px;
  z-index: 120;
  display: flex;
  align-items: flex-start;
  gap: 10px;
  width: min(390px, calc(100vw - 32px));
  padding: 12px 13px;
  border-radius: 13px;
  background: var(--surface);
  border: 1px solid var(--border);
  box-shadow: 0 22px 50px -20px rgba(15, 23, 42, 0.42);
}

.toast-glyph {
  display: grid;
  place-items: center;
  width: 28px;
  height: 28px;
  border-radius: 9px;
  flex: none;
  background: var(--brand-soft);
  color: var(--brand-600);
}

.toast-glyph svg {
  width: 16px;
  height: 16px;
}

.toast-success .toast-glyph {
  background: #dcfce7;
  color: #15803d;
}

.toast-danger .toast-glyph {
  background: #fee2e2;
  color: #b91c1c;
}

.toast-warning .toast-glyph {
  background: #fef3c7;
  color: #b45309;
}

.toast-copy {
  min-width: 0;
  flex: 1;
}

.toast-copy strong {
  display: block;
  font-size: 12.5px;
  color: var(--ink-900);
}

.toast-copy p {
  margin: 2px 0 0;
  font-size: 11.5px;
  color: var(--slate-600);
  line-height: 1.45;
}

.toast-close {
  border: none;
  background: transparent;
  color: var(--slate-400);
  font-size: 17px;
  line-height: 1;
  cursor: pointer;
  padding: 0 2px;
}

/* --------------------------------------------------------------- animations */
@keyframes shimmer {
  100% {
    transform: translateX(100%);
  }
}

@keyframes spin {
  to {
    transform: rotate(360deg);
  }
}

@keyframes pulse-dot {
  0%,
  100% {
    opacity: 1;
  }
  50% {
    opacity: 0.35;
  }
}

.page-enter-active,
.page-leave-active {
  transition:
    opacity 0.16s ease,
    transform 0.16s ease;
}

.page-enter-from,
.page-leave-to {
  opacity: 0;
  transform: translateY(5px);
}

.toast-enter-active,
.toast-leave-active {
  transition:
    opacity 0.2s ease,
    transform 0.2s ease;
}

.toast-enter-from,
.toast-leave-to {
  opacity: 0;
  transform: translateY(10px);
}

/* --------------------------------------------------------------- responsive */
@media (max-width: 1024px) {
  .sidebar {
    position: fixed;
    left: 0;
    top: 0;
    transform: translateX(-104%);
    transition: transform 0.22s ease;
    box-shadow: 24px 0 60px -30px rgba(15, 23, 42, 0.6);
  }

  .sidebar.open {
    transform: translateX(0);
  }

  .mobile-menu {
    display: inline-flex;
  }

  .topbar {
    padding: 16px 18px 10px;
  }

  .page-content {
    padding: 16px 18px 40px;
  }
}

@media (max-width: 720px) {
  .topbar {
    flex-direction: column;
  }

  .topbar-right {
    width: 100%;
    justify-content: space-between;
  }

  .tenant-card {
    display: none;
  }

  .topbar h1 {
    font-size: 19px;
  }

  .toast {
    right: 12px;
    bottom: 12px;
  }
}
</style>
