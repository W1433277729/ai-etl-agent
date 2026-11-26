<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch, type Component } from 'vue'
import { RouterLink } from 'vue-router'
import {
  CircleCheck,
  Clock,
  Connection,
  DataLine,
  Lock,
  MagicStick,
  Refresh,
} from '@element-plus/icons-vue'

import { describeApiError, overviewApi, type OverviewSummary } from '@/api/client'
import OverviewChartsGrid from '@/components/OverviewChartsGrid.vue'
import OverviewKpiCards from '@/components/OverviewKpiCards.vue'
import { useAuthStore } from '@/stores/authStore'

const auth = useAuthStore()

const summary = ref<OverviewSummary | null>(null)
const loading = ref(true)
const refreshing = ref(false)
const errorMessage = ref('')
const lastUpdatedAt = ref<Date | null>(null)
const autoRefresh = ref(true)

let refreshTimer: number | undefined

// ---------------------------------------------------------------------------
// 展示字典
// ---------------------------------------------------------------------------
const TYPE_LABELS: Record<string, string> = {
  MYSQL: 'MySQL',
  POSTGRESQL: 'PostgreSQL',
  DORIS: 'Apache Doris',
  CSV: 'CSV 文件',
  PARQUET: 'Parquet 文件',
}

const ENVIRONMENT_META: Record<string, { label: string; color: string }> = {
  DEV: { label: 'DEV 开发', color: '#94a3b8' },
  STAGING: { label: 'STAGING 预发', color: '#f59e0b' },
  PROD: { label: 'PROD 生产', color: '#1d4ed8' },
}

const STATUS_ORDER = [
  'QUEUED',
  'STARTING',
  'RUNNING_SHADOW',
  'VERIFYING_QUALITY',
  'SWAPPING_ATOMIC',
  'SUCCEEDED',
  'ABORTED_BY_SUPERVISOR',
  'FAILED_ENGINE',
  'ROLLING_BACK',
  'ROLLED_BACK',
] as const

const STATUS_META: Record<string, { label: string; color: string }> = {
  QUEUED: { label: '排队中', color: '#94a3b8' },
  STARTING: { label: '启动中', color: '#38bdf8' },
  RUNNING_SHADOW: { label: '影子表写入', color: '#0ea5e9' },
  VERIFYING_QUALITY: { label: '质量校验', color: '#4f7bf0' },
  SWAPPING_ATOMIC: { label: '原子 Swap', color: '#8b5cf6' },
  SUCCEEDED: { label: '成功', color: '#16a34a' },
  ABORTED_BY_SUPERVISOR: { label: '监督硬中断', color: '#dc2626' },
  FAILED_ENGINE: { label: '引擎失败', color: '#ef4444' },
  ROLLING_BACK: { label: '回滚中', color: '#f59e0b' },
  ROLLED_BACK: { label: '已回滚', color: '#64748b' },
}

// ---------------------------------------------------------------------------
// 派生指标
// ---------------------------------------------------------------------------
const greeting = computed(() => {
  const hour = new Date().getHours()
  if (hour < 6) return '凌晨好'
  if (hour < 12) return '上午好'
  if (hour < 14) return '午间好'
  if (hour < 18) return '下午好'
  return '晚上好'
})

const datasourceTotal = computed(() => summary.value?.datasource_total ?? 0)
const pipelineTotal = computed(() => summary.value?.pipeline_total ?? 0)
const pendingApprovalTotal = computed(() => summary.value?.pending_approval_total ?? 0)
const executionTotal = computed(() => summary.value?.execution_total ?? 0)
const metadataProfileTotal = computed(() => summary.value?.metadata_profile_total ?? 0)

const successCount = computed(
  () => summary.value?.execution_status_distribution.SUCCEEDED ?? 0,
)

const successRatePct = computed(() => {
  const rate = summary.value?.execution_success_rate ?? 0
  return Math.min(100, Math.max(0, rate * 100))
})

const successRateText = computed(() => `${successRatePct.value.toFixed(1)}%`)

const typeEntries = computed(() =>
  Object.entries(summary.value?.datasource_type_distribution ?? {})
    .map(([key, value]) => ({
      key,
      label: TYPE_LABELS[key] ?? key,
      value,
    }))
    .filter((entry) => entry.value > 0)
    .sort((left, right) => right.value - left.value),
)

const environmentEntries = computed(() => {
  const distribution = summary.value?.datasource_environment_distribution ?? {}
  return ['DEV', 'STAGING', 'PROD'].map((key) => ({
    key,
    label: ENVIRONMENT_META[key]?.label ?? key,
    color: ENVIRONMENT_META[key]?.color ?? '#94a3b8',
    value: distribution[key] ?? 0,
  }))
})

const statusEntries = computed(() => {
  const distribution = summary.value?.execution_status_distribution ?? {}
  return STATUS_ORDER.map((key) => ({
    key,
    label: STATUS_META[key]?.label ?? key,
    color: STATUS_META[key]?.color ?? '#94a3b8',
    value: distribution[key] ?? 0,
  })).filter((entry) => entry.value > 0)
})

const generatedAtText = computed(() => formatDateTime(summary.value?.generated_at))

const lastUpdatedText = computed(() => {
  if (!lastUpdatedAt.value) return '尚未同步'
  return lastUpdatedAt.value.toLocaleTimeString('zh-CN', { hour12: false })
})

interface QuickLink {
  to: string
  kicker: string
  title: string
  description: string
  metric: string
  action: string
  tone: 'brand' | 'amber' | 'cyan' | 'teal'
  icon: Component
}

const quickLinks = computed<QuickLink[]>(() => [
  {
    to: '/studio',
    kicker: 'DESIGN',
    title: 'Pipeline Studio',
    description: '自然语言澄清、DAG 拓扑审查、确定性门禁与 SHA256 版本冻结。',
    metric: '6 项静态门禁',
    action: '开始设计',
    tone: 'brand',
    icon: MagicStick,
  },
  {
    to: '/operations',
    kicker: 'RUNTIME',
    title: '待办审批',
    description: '轻量发布审批、运行时监督、质量诊断与受管回滚操作台。',
    metric: `${pendingApprovalTotal.value} 张待审批单`,
    action: '进入审批',
    tone: 'amber',
    icon: Clock,
  },
  {
    to: '/datasources',
    kicker: 'ASSETS',
    title: '数据源资产',
    description: '5 类数据源接入、受管 secret:// 凭据与只读元数据探查。',
    metric: `${datasourceTotal.value} 个已接入数据源`,
    action: '管理资产',
    tone: 'cyan',
    icon: Connection,
  },
  {
    to: '/users',
    kicker: 'ACCESS',
    title: '组织与权限',
    description: '租户用户账号、3 角色绑定（DEVELOPER / APPROVER / ADMIN）与项目成员管理。',
    metric: `${metadataProfileTotal.value} 份元数据快照`,
    action: '管理权限',
    tone: 'teal',
    icon: Lock,
  },
])

const approvalFlow = [
  { title: 'Developer 冻结版本', detail: '静态门禁全通过后生成不可变 SHA256 版本', tag: 'Freeze' },
  { title: 'PDP 风险评级', detail: '确定性评估 P0~P3 风险并推导所需审批人数', tag: 'PDP' },
  { title: 'Approver 独立审批', detail: '禁止自批 · P3 高风险强制双人独立审批', tag: 'SoD' },
  { title: '触发运行与监控', detail: 'DEV 免审直跑或凭审批单触发执行与回滚', tag: 'Execute' },
]

const guardrails = [
  { title: '受管凭据', detail: 'AES-256-GCM 加密，响应零明文' },
  { title: '只读探查', detail: '会话级 READ ONLY · 5 秒超时 · LIMIT 10' },
  { title: 'SoD 防自批', detail: '禁止自批 · 高风险双人独立审批' },
  { title: '影子表 Swap', detail: '质量契约分流 · 原子 Swap · 运行熔断' },
]

// ---------------------------------------------------------------------------
// 数据加载
// ---------------------------------------------------------------------------
async function loadSummary(silent = false): Promise<void> {
  if (silent) {
    if (refreshing.value) return
    refreshing.value = true
  } else {
    loading.value = true
  }
  errorMessage.value = ''
  try {
    summary.value = await overviewApi.getSummary()
    lastUpdatedAt.value = new Date()
  } catch (error) {
    errorMessage.value = describeApiError(error)
  } finally {
    loading.value = false
    refreshing.value = false
  }
}

function toggleAutoRefresh(): void {
  autoRefresh.value = !autoRefresh.value
}

function scheduleAutoRefresh(): void {
  if (refreshTimer !== undefined) {
    window.clearInterval(refreshTimer)
    refreshTimer = undefined
  }
  if (autoRefresh.value) {
    refreshTimer = window.setInterval(() => {
      void loadSummary(true)
    }, 60_000)
  }
}

watch(autoRefresh, scheduleAutoRefresh)

onMounted(async () => {
  await loadSummary()
  scheduleAutoRefresh()
})

onBeforeUnmount(() => {
  if (refreshTimer !== undefined) {
    window.clearInterval(refreshTimer)
  }
})

// ---------------------------------------------------------------------------
// 格式化
// ---------------------------------------------------------------------------
function formatDateTime(value: string | null | undefined): string {
  if (!value) return '—'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return value
  return date.toLocaleString('zh-CN', {
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  })
}
</script>

<template>
  <div class="page overview-page">
    <section class="page-hero">
      <div class="page-hero__body">
        <div class="page-hero__eyebrow">
          <el-icon><DataLine /></el-icon>
          <span>Control Plane · Tenant Posture</span>
        </div>
        <h1>{{ greeting }}，{{ auth.displayName }}</h1>
        <p>
          当前以 <strong>{{ auth.roleLabel }}</strong> 视角查看租户资产与运行态势。所有指标由
          <code class="code-inline">/api/v1/overview/summary</code>
          实时聚合，不返回任何凭据或业务明细。
        </p>
        <div class="hero-tags">
          <el-tag size="small" effect="plain" round>{{ auth.roleLabel }}</el-tag>
          <el-tag size="small" type="success" effect="plain" round>零明文凭据</el-tag>
          <el-tag size="small" type="info" effect="plain" round>租户 {{ auth.tenantShort }}</el-tag>
          <span class="hero-time">生成于 {{ generatedAtText }}</span>
        </div>
      </div>
      <div class="page-hero__actions">
        <el-button :loading="refreshing" @click="loadSummary(true)">
          <el-icon><Refresh /></el-icon>
          刷新指标
        </el-button>
        <RouterLink to="/datasources">
          <el-button type="primary">接入数据源</el-button>
        </RouterLink>
      </div>
    </section>

    <div class="sync-note">
      <span class="sync-note__dot" :class="{ 'is-active': autoRefresh }" />
      <span>{{ autoRefresh ? '指标每 60 秒自动刷新' : '自动刷新已暂停' }}</span>
      <span class="sync-note__sep">·</span>
      <span>最近同步 {{ lastUpdatedText }}</span>
      <el-button link type="primary" size="small" @click="toggleAutoRefresh">
        {{ autoRefresh ? '暂停' : '恢复' }}
      </el-button>
    </div>

    <el-alert
      v-if="errorMessage"
      type="error"
      show-icon
      :closable="false"
      title="总览指标加载失败"
      :description="errorMessage"
    >
      <template #default>
        <div class="alert-line">
          <span>总览指标加载失败：{{ errorMessage }}</span>
          <el-button link type="danger" size="small" @click="loadSummary()">重试</el-button>
        </div>
      </template>
    </el-alert>

    <OverviewKpiCards
      :loading="loading"
      :has-summary="Boolean(summary)"
      :datasource-total="datasourceTotal"
      :type-count="typeEntries.length"
      :active-environment-count="environmentEntries.filter((e) => e.value > 0).length"
      :pipeline-total="pipelineTotal"
      :metadata-profile-total="metadataProfileTotal"
      :pending-approval-total="pendingApprovalTotal"
      :execution-total="executionTotal"
      :success-count="successCount"
      :success-rate-pct="successRatePct"
      :success-rate-text="successRateText"
    />

    <template v-if="summary">
      <OverviewChartsGrid
        :datasource-total="datasourceTotal"
        :execution-total="executionTotal"
        :success-rate-text="successRateText"
        :type-entries="typeEntries"
        :environment-entries="environmentEntries"
        :status-entries="statusEntries"
      />

      <el-card shadow="never" class="approval-card">
        <div class="approval-copy">
          <h2>待审批门禁概况</h2>
          <p>
            当前有 <strong>{{ pendingApprovalTotal }}</strong> 张审批单等待独立审批。
            服务端在行级锁内强制校验禁止自批与高风险双人审批，DEV 环境支持免审直跑。
          </p>
          <RouterLink to="/operations">
            <el-button type="primary">处理 {{ pendingApprovalTotal }} 张待审批</el-button>
          </RouterLink>
        </div>
        <ol class="approval-flow">
          <li v-for="(step, index) in approvalFlow" :key="step.title">
            <span class="approval-flow__index">{{ String(index + 1).padStart(2, '0') }}</span>
            <div class="approval-flow__copy">
              <strong>{{ step.title }}</strong>
              <span>{{ step.detail }}</span>
            </div>
            <el-tag size="small" effect="plain" round>{{ step.tag }}</el-tag>
          </li>
        </ol>
      </el-card>

      <section>
        <div class="section-head">
          <div>
            <h2>快捷导航</h2>
            <p>直达设计、审批、资产与治理工作台</p>
          </div>
        </div>
        <div class="quick-grid">
          <RouterLink
            v-for="link in quickLinks"
            :key="link.to"
            :to="link.to"
            class="quick-card"
            :class="`tone-${link.tone}`"
          >
            <span class="quick-card__icon">
              <el-icon :size="18"><component :is="link.icon" /></el-icon>
            </span>
            <span class="quick-card__kicker">{{ link.kicker }}</span>
            <strong>{{ link.title }}</strong>
            <p>{{ link.description }}</p>
            <span class="quick-card__foot">
              <span>{{ link.metric }}</span>
              <span>{{ link.action }} →</span>
            </span>
          </RouterLink>
        </div>
      </section>

      <div class="guardrail-strip">
        <span class="guardrail-strip__label">
          <el-icon><CircleCheck /></el-icon>
          平台红线已启用
        </span>
        <div v-for="guardrail in guardrails" :key="guardrail.title" class="guardrail-item">
          <el-icon><CircleCheck /></el-icon>
          <div>
            <strong>{{ guardrail.title }}</strong>
            <span>{{ guardrail.detail }}</span>
          </div>
        </div>
      </div>
    </template>

    <el-empty v-else-if="!loading" description="暂无总览数据">
      <p class="empty-hint">控制面返回空聚合结果。请确认已登录且当前租户已接入数据源。</p>
      <el-button type="primary" @click="loadSummary()">重新加载</el-button>
    </el-empty>
  </div>
</template>

<style scoped>
.overview-page {
  max-width: 100%;
}

.hero-tags {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  margin-top: 12px;
}

.hero-time {
  font-size: 11.5px;
  color: #94a3b8;
}

.sync-note {
  display: flex;
  align-items: center;
  gap: 7px;
  padding: 0 4px;
  margin-top: -6px;
  font-size: 12px;
  color: var(--app-text-muted);
}

.sync-note__dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: #cbd5e1;
}

.sync-note__dot.is-active {
  background: #22c55e;
  box-shadow: 0 0 0 3px rgba(34, 197, 94, 0.14);
}

.sync-note__sep {
  color: #cbd5e1;
}

.alert-line {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
}

.approval-card :deep(.el-card__body) {
  display: grid;
  grid-template-columns: minmax(0, 0.9fr) minmax(0, 1.6fr);
  gap: 24px;
  padding: 22px;
}

.approval-copy {
  display: flex;
  flex-direction: column;
  justify-content: center;
}

.approval-copy h2 {
  margin: 0;
  font-size: 17px;
  font-weight: 700;
  color: var(--app-text-strong);
}

.approval-copy p {
  margin: 8px 0 16px;
  font-size: 12.5px;
  line-height: 1.7;
  color: var(--app-text-muted);
}

.approval-copy strong {
  color: #b45309;
}

.approval-flow {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px;
  margin: 0;
  padding: 0;
  list-style: none;
}

.approval-flow li {
  display: flex;
  align-items: flex-start;
  gap: 10px;
  padding: 12px 13px;
  border: 1px solid #eef2f7;
  border-radius: 11px;
  background: #fbfdff;
}

.approval-flow__index {
  display: grid;
  place-items: center;
  width: 26px;
  height: 26px;
  flex-shrink: 0;
  border-radius: 7px;
  background: var(--app-primary-soft);
  color: var(--app-primary);
  font-size: 10.5px;
  font-weight: 700;
}

.approval-flow__copy {
  display: flex;
  flex-direction: column;
  min-width: 0;
  flex: 1;
}

.approval-flow__copy strong {
  font-size: 12.5px;
  color: var(--app-text-strong);
}

.approval-flow__copy span {
  margin-top: 2px;
  font-size: 11px;
  line-height: 1.5;
  color: var(--app-text-muted);
}

.quick-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 12px;
}

.quick-card {
  display: flex;
  flex-direction: column;
  padding: 16px 17px;
  border: 1px solid var(--app-border);
  border-radius: 13px;
  background: #fff;
  box-shadow: 0 6px 18px rgba(15, 23, 42, 0.04);
  transition:
    transform 0.18s ease,
    box-shadow 0.18s ease,
    border-color 0.18s ease;
}

.quick-card:hover {
  transform: translateY(-2px);
  border-color: #d7dcf8;
  box-shadow: 0 12px 28px rgba(15, 23, 42, 0.09);
}

.quick-card__icon {
  display: grid;
  place-items: center;
  width: 34px;
  height: 34px;
  margin-bottom: 10px;
  border-radius: 9px;
  background: var(--app-primary-soft);
  color: var(--app-primary);
}

.quick-card.tone-amber .quick-card__icon {
  background: #fffbeb;
  color: #b45309;
}

.quick-card.tone-cyan .quick-card__icon {
  background: #f0f9ff;
  color: #0369a1;
}

.quick-card.tone-teal .quick-card__icon {
  background: #effbf6;
  color: #0f766e;
}

.quick-card__kicker {
  font-size: 10px;
  font-weight: 700;
  letter-spacing: 1.2px;
  color: #94a3b8;
}

.quick-card strong {
  margin-top: 2px;
  font-size: 14px;
  font-weight: 700;
  color: var(--app-text-strong);
}

.quick-card p {
  margin: 5px 0 12px;
  font-size: 11.5px;
  line-height: 1.65;
  color: var(--app-text-muted);
}

.quick-card__foot {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin-top: auto;
  padding-top: 9px;
  border-top: 1px solid #f1f5f9;
  font-size: 11px;
  font-weight: 600;
  color: var(--app-primary);
}

.quick-card__foot span:last-child {
  color: #94a3b8;
  font-weight: 500;
}

.guardrail-strip {
  display: flex;
  align-items: center;
  gap: 20px;
  flex-wrap: wrap;
  padding: 14px 18px;
  border: 1px dashed #d7dcf0;
  border-radius: 13px;
  background: rgba(255, 255, 255, 0.65);
}

.guardrail-strip__label {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 11.5px;
  font-weight: 650;
  color: var(--app-text);
  white-space: nowrap;
}

.guardrail-strip__label .el-icon {
  color: #16a34a;
}

.guardrail-item {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 170px;
}

.guardrail-item .el-icon {
  color: #0f766e;
}

.guardrail-item div {
  display: flex;
  flex-direction: column;
  line-height: 1.35;
}

.guardrail-item strong {
  font-size: 11.5px;
  color: var(--app-text-strong);
}

.guardrail-item span {
  font-size: 10.5px;
  color: var(--app-text-muted);
}

.empty-hint {
  margin: 0 0 12px;
  font-size: 12.5px;
  color: var(--app-text-muted);
}

@media (max-width: 1200px) {
  .quick-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }

  .approval-card :deep(.el-card__body) {
    grid-template-columns: 1fr;
  }
}

@media (max-width: 760px) {
  .quick-grid,
  .approval-flow {
    grid-template-columns: 1fr;
  }
}
</style>
