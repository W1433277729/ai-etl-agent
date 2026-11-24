<script setup lang="ts">
import * as echarts from 'echarts'
import type { ECharts, EChartsOption } from 'echarts'
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch, type Component } from 'vue'
import { RouterLink } from 'vue-router'
import {
  CircleCheck,
  Clock,
  Coin,
  Connection,
  DataLine,
  Lock,
  MagicStick,
  Refresh,
  TrendCharts,
} from '@element-plus/icons-vue'

import { describeApiError, overviewApi, type OverviewSummary } from '@/api/client'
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
  ORACLE: 'Oracle',
  DORIS: 'Apache Doris',
  CLICKHOUSE: 'ClickHouse',
  CSV: 'CSV 文件',
  PARQUET: 'Parquet 文件',
  S3: 'S3 对象存储',
  REST_API: 'REST API',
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

const PALETTE = [
  '#1d4ed8',
  '#0ea5e9',
  '#0f766e',
  '#f59e0b',
  '#ec4899',
  '#8b5cf6',
  '#22c55e',
  '#ef4444',
  '#64748b',
]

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
    description: '四眼审批槽位、运行时监督、质量诊断与受管回滚操作台。',
    metric: `${pendingApprovalTotal.value} 张待审批准备单`,
    action: '进入审批',
    tone: 'amber',
    icon: Clock,
  },
  {
    to: '/datasources',
    kicker: 'ASSETS',
    title: '数据源资产',
    description: '异构数据源接入、受管 secret:// 凭据与只读元数据探查。',
    metric: `${datasourceTotal.value} 个已接入数据源`,
    action: '管理资产',
    tone: 'cyan',
    icon: Connection,
  },
  {
    to: '/benchmark',
    kicker: 'GOVERNANCE',
    title: '安全治理',
    description: '证据账本全链验真、L0 / L1 / L2 评测与安全策略受控进化。',
    metric: `${metadataProfileTotal.value} 份元数据快照`,
    action: '查看治理',
    tone: 'teal',
    icon: Lock,
  },
])

const approvalFlow = [
  { title: 'Maker 冻结准备单', detail: '静态门禁全通过后写入不可变版本', tag: 'Preparation' },
  { title: 'Checker 1 数据审批', detail: 'DATA_REVIEW 槽位独立决策', tag: 'DATA_REVIEW' },
  { title: 'Checker 2 安全审批', detail: 'SECURITY_REVIEW 槽位独立决策', tag: 'SECURITY_REVIEW' },
  { title: 'Operator Commit', detail: '签发 Ed25519 单次令牌并投递 Outbox', tag: '300s TTL' },
]

const guardrails = [
  { title: '受管凭据', detail: 'AES-256-GCM / Vault KV v2，响应零明文' },
  { title: '只读探查', detail: '会话级 READ ONLY · 5 秒超时 · LIMIT 10' },
  { title: '四眼 SoD', detail: 'Maker ≠ Checker 1 ≠ Checker 2 · 禁止自批' },
  { title: '单次令牌', detail: 'Ed25519 · 300 秒 TTL · Replay Guard' },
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

// ---------------------------------------------------------------------------
// ECharts
// ---------------------------------------------------------------------------
const typeChartEl = ref<HTMLDivElement | null>(null)
const environmentChartEl = ref<HTMLDivElement | null>(null)
const statusChartEl = ref<HTMLDivElement | null>(null)

let typeChart: ECharts | null = null
let environmentChart: ECharts | null = null
let statusChart: ECharts | null = null
let resizeObserver: ResizeObserver | null = null

function initCharts(): void {
  if (typeChartEl.value && !typeChart) {
    typeChart = echarts.init(typeChartEl.value, undefined, { renderer: 'canvas' })
  }
  if (environmentChartEl.value && !environmentChart) {
    environmentChart = echarts.init(environmentChartEl.value, undefined, { renderer: 'canvas' })
  }
  if (statusChartEl.value && !statusChart) {
    statusChart = echarts.init(statusChartEl.value, undefined, { renderer: 'canvas' })
  }

  if (resizeObserver) {
    resizeObserver.disconnect()
  }
  if (typeof ResizeObserver === 'undefined') {
    return
  }
  resizeObserver = new ResizeObserver(() => {
    typeChart?.resize()
    environmentChart?.resize()
    statusChart?.resize()
  })
  for (const element of [typeChartEl.value, environmentChartEl.value, statusChartEl.value]) {
    if (element) {
      resizeObserver.observe(element)
    }
  }
}

function renderTypeChart(): void {
  if (!typeChart) return
  const entries = typeEntries.value
  const hasData = entries.length > 0

  const option: EChartsOption = {
    tooltip: {
      trigger: 'item',
      backgroundColor: 'rgba(15, 23, 42, 0.92)',
      borderWidth: 0,
      padding: [7, 10],
      textStyle: { color: '#f8fafc', fontSize: 12 },
      formatter: hasData ? '{b}<br/>{c} 个数据源 · {d}%' : '',
    },
    legend: {
      show: hasData,
      bottom: 0,
      left: 'center',
      icon: 'circle',
      itemWidth: 8,
      itemHeight: 8,
      itemGap: 14,
      textStyle: { color: '#64748b', fontSize: 11 },
    },
    series: [
      hasData
        ? {
            type: 'pie',
            radius: ['48%', '70%'],
            center: ['50%', '42%'],
            padAngle: 2,
            avoidLabelOverlap: true,
            itemStyle: {
              borderRadius: 5,
              borderColor: '#ffffff',
              borderWidth: 2,
            },
            label: { show: false },
            emphasis: {
              scale: true,
              scaleSize: 6,
              label: {
                show: true,
                position: 'center',
                formatter: '{b}\n{d}%',
                fontSize: 12,
                fontWeight: 700,
                color: '#1e293b',
                lineHeight: 18,
              },
            },
            data: entries.map((entry, index) => ({
              name: entry.label,
              value: entry.value,
              itemStyle: { color: PALETTE[index % PALETTE.length] },
            })),
          }
        : {
            type: 'pie',
            radius: ['48%', '70%'],
            center: ['50%', '42%'],
            silent: true,
            label: {
              show: true,
              position: 'center',
              formatter: '暂无数据',
              color: '#94a3b8',
              fontSize: 12,
            },
            data: [{ value: 1, itemStyle: { color: '#eef2f7' } }],
          },
    ],
  }
  typeChart.setOption(option, true)
}

function renderEnvironmentChart(): void {
  if (!environmentChart) return
  const entries = environmentEntries.value
  const option: EChartsOption = {
    grid: { left: 6, right: 12, top: 30, bottom: 4, containLabel: true },
    tooltip: {
      trigger: 'axis',
      axisPointer: { type: 'shadow' },
      backgroundColor: 'rgba(15, 23, 42, 0.92)',
      borderWidth: 0,
      padding: [7, 10],
      textStyle: { color: '#f8fafc', fontSize: 12 },
      formatter: '{b}<br/>{c} 个数据源',
    },
    xAxis: {
      type: 'category',
      data: entries.map((entry) => entry.label),
      axisLine: { lineStyle: { color: '#e2e8f0' } },
      axisTick: { show: false },
      axisLabel: { color: '#64748b', fontSize: 11 },
    },
    yAxis: {
      type: 'value',
      minInterval: 1,
      splitLine: { lineStyle: { color: '#eef2f7' } },
      axisLabel: { color: '#94a3b8', fontSize: 11 },
    },
    series: [
      {
        type: 'bar',
        barWidth: 30,
        itemStyle: { borderRadius: [6, 6, 0, 0] },
        label: {
          show: true,
          position: 'top',
          color: '#475569',
          fontSize: 11,
          fontWeight: 600,
        },
        data: entries.map((entry) => ({
          value: entry.value,
          itemStyle: { color: entry.color },
        })),
      },
    ],
  }
  environmentChart.setOption(option, true)
}

function renderStatusChart(): void {
  if (!statusChart) return
  const entries = statusEntries.value
  const hasData = entries.length > 0
  const option: EChartsOption = {
    grid: { left: 6, right: 44, top: 8, bottom: 6, containLabel: true },
    tooltip: {
      trigger: 'axis',
      axisPointer: { type: 'shadow' },
      backgroundColor: 'rgba(15, 23, 42, 0.92)',
      borderWidth: 0,
      padding: [7, 10],
      textStyle: { color: '#f8fafc', fontSize: 12 },
      formatter: '{b}<br/>{c} 次运行',
    },
    xAxis: {
      type: 'value',
      minInterval: 1,
      splitLine: { lineStyle: { color: '#eef2f7' } },
      axisLabel: { color: '#94a3b8', fontSize: 11 },
    },
    yAxis: {
      type: 'category',
      data: hasData ? entries.map((entry) => entry.label).reverse() : ['暂无运行记录'],
      axisLine: { show: false },
      axisTick: { show: false },
      axisLabel: { color: '#475569', fontSize: 11 },
    },
    series: [
      {
        type: 'bar',
        barWidth: 16,
        itemStyle: { borderRadius: [0, 5, 5, 0] },
        label: {
          show: hasData,
          position: 'right',
          color: '#475569',
          fontSize: 11,
          fontWeight: 600,
        },
        data: hasData
          ? entries
              .map((entry) => ({
                value: entry.value,
                itemStyle: { color: entry.color },
              }))
              .reverse()
          : [{ value: 0, itemStyle: { color: '#eef2f7' } }],
      },
    ],
  }
  statusChart.setOption(option, true)
}

function renderCharts(): void {
  if (!summary.value) return
  renderTypeChart()
  renderEnvironmentChart()
  renderStatusChart()
}

watch(
  summary,
  async () => {
    await nextTick()
    initCharts()
    renderCharts()
  },
  { deep: true },
)

onMounted(async () => {
  await nextTick()
  initCharts()
  await loadSummary()
  renderCharts()
  scheduleAutoRefresh()
})

onBeforeUnmount(() => {
  if (refreshTimer !== undefined) {
    window.clearInterval(refreshTimer)
  }
  resizeObserver?.disconnect()
  typeChart?.dispose()
  environmentChart?.dispose()
  statusChart?.dispose()
  typeChart = null
  environmentChart = null
  statusChart = null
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

    <div v-if="loading && !summary" class="metric-grid">
      <div v-for="index in 4" :key="index" class="metric-card">
        <el-skeleton :rows="2" animated />
      </div>
    </div>

    <template v-if="summary">
      <section class="metric-grid">
        <article class="metric-card" style="--metric-accent: #1d4ed8; --metric-bg: #eff4ff">
          <div class="metric-card__top">
            <span class="metric-card__label">数据源连接数</span>
            <span class="metric-card__icon"><el-icon><Coin /></el-icon></span>
          </div>
          <strong class="metric-card__value">{{ datasourceTotal }}</strong>
          <span class="metric-card__hint">
            {{ typeEntries.length }} 类 · {{ environmentEntries.filter((e) => e.value > 0).length }} 套环境
          </span>
        </article>

        <article class="metric-card" style="--metric-accent: #0ea5e9; --metric-bg: #f0f9ff">
          <div class="metric-card__top">
            <span class="metric-card__label">Pipeline 数量</span>
            <span class="metric-card__icon"><el-icon><MagicStick /></el-icon></span>
          </div>
          <strong class="metric-card__value">{{ pipelineTotal }}</strong>
          <span class="metric-card__hint">{{ metadataProfileTotal }} 份脱敏元数据快照可用于 Schema 对齐</span>
        </article>

        <article class="metric-card" style="--metric-accent: #b45309; --metric-bg: #fffbeb">
          <div class="metric-card__top">
            <span class="metric-card__label">待审批门禁</span>
            <span class="metric-card__icon"><el-icon><Clock /></el-icon></span>
          </div>
          <strong class="metric-card__value">{{ pendingApprovalTotal }}</strong>
          <span class="metric-card__hint">待审批 / 部分通过准备单，需四眼独立审批</span>
        </article>

        <article class="metric-card" style="--metric-accent: #16a34a; --metric-bg: #ecfdf5">
          <div class="metric-card__top">
            <span class="metric-card__label">运行成功率</span>
            <span class="metric-card__icon"><el-icon><TrendCharts /></el-icon></span>
          </div>
          <div class="success-row">
            <strong class="metric-card__value">{{ successRateText }}</strong>
            <el-progress
              type="circle"
              :percentage="successRatePct"
              :width="52"
              :stroke-width="6"
              :format="() => `${successCount}/${executionTotal}`"
            />
          </div>
          <span class="metric-card__hint">SUCCEEDED / 全部执行记录；硬中断与失败均计入分母</span>
        </article>
      </section>

      <section>
        <div class="section-head">
          <div>
            <h2>核心资源分布</h2>
            <p>数据源类型、部署环境与执行状态均由同一个聚合接口返回</p>
          </div>
          <el-tag size="small" effect="plain" round>ECharts · 实时聚合</el-tag>
        </div>

        <div class="chart-grid">
          <el-card shadow="never" class="chart-card">
            <template #header>
              <div class="chart-card__head">
                <div>
                  <h3>数据源类型分布</h3>
                  <p>异构接入类型占比</p>
                </div>
                <strong class="chart-card__value">{{ datasourceTotal }}</strong>
              </div>
            </template>
            <div ref="typeChartEl" class="chart-canvas" role="img" aria-label="数据源类型分布饼图" />
          </el-card>

          <el-card shadow="never" class="chart-card">
            <template #header>
              <div class="chart-card__head">
                <div>
                  <h3>部署环境分布</h3>
                  <p>DEV / STAGING / PROD</p>
                </div>
                <el-tag size="small" effect="plain" round>Environment</el-tag>
              </div>
            </template>
            <div
              ref="environmentChartEl"
              class="chart-canvas"
              role="img"
              aria-label="数据源部署环境柱状图"
            />
          </el-card>

          <el-card shadow="never" class="chart-card">
            <template #header>
              <div class="chart-card__head">
                <div>
                  <h3>执行状态分布</h3>
                  <p>{{ executionTotal }} 次物理运行</p>
                </div>
                <el-tag size="small" type="success" effect="plain" round>{{ successRateText }}</el-tag>
              </div>
            </template>
            <div ref="statusChartEl" class="chart-canvas" role="img" aria-label="执行状态分布条形图" />
          </el-card>
        </div>
      </section>

      <el-card shadow="never" class="approval-card">
        <div class="approval-copy">
          <h2>待审批门禁概况</h2>
          <p>
            当前有 <strong>{{ pendingApprovalTotal }}</strong> 张准备单等待四眼审批。
            服务端在行级锁内强制校验 Maker ≠ Checker 1 ≠ Checker 2，且仅 OPERATOR 可 Commit。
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

.success-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}

.chart-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 12px;
}

.chart-card :deep(.el-card__body) {
  padding: 12px 14px 10px;
}

.chart-card :deep(.el-card__header) {
  padding: 13px 16px;
}

.chart-card__head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 10px;
}

.chart-card__head h3 {
  margin: 0;
  font-size: 13.5px;
  font-weight: 650;
  color: var(--app-text-strong);
}

.chart-card__head p {
  margin: 2px 0 0;
  font-size: 11.5px;
  color: var(--app-text-muted);
}

.chart-card__value {
  font-size: 22px;
  font-weight: 700;
  line-height: 1;
  color: var(--app-text-strong);
  font-variant-numeric: tabular-nums;
}

.chart-canvas {
  height: 224px;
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

@media (max-width: 1400px) {
  .chart-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }

  .chart-card:last-child {
    grid-column: span 2;
  }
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
  .chart-grid {
    grid-template-columns: 1fr;
  }

  .chart-card:last-child {
    grid-column: span 1;
  }

  .quick-grid,
  .approval-flow {
    grid-template-columns: 1fr;
  }
}
</style>
