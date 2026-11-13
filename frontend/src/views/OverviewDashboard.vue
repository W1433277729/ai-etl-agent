<script setup lang="ts">
import * as echarts from 'echarts'
import type { ECharts, EChartsOption } from 'echarts'
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch, type CSSProperties } from 'vue'
import { RouterLink } from 'vue-router'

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
  PROD: { label: 'PROD 生产', color: '#4f46e5' },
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
  VERIFYING_QUALITY: { label: '质量校验', color: '#6366f1' },
  SWAPPING_ATOMIC: { label: '原子 Swap', color: '#8b5cf6' },
  SUCCEEDED: { label: '成功', color: '#16a34a' },
  ABORTED_BY_SUPERVISOR: { label: '监督硬中断', color: '#dc2626' },
  FAILED_ENGINE: { label: '引擎失败', color: '#ef4444' },
  ROLLING_BACK: { label: '回滚中', color: '#f59e0b' },
  ROLLED_BACK: { label: '已回滚', color: '#64748b' },
}

const PALETTE = [
  '#4f46e5',
  '#0ea5e9',
  '#0d9488',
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

const ringStyle = computed<CSSProperties>(() => ({
  background: `conic-gradient(#4f46e5 ${successRatePct.value}%, #eef2ff 0deg)`,
}))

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

const quickLinks = computed(() => [
  {
    to: '/studio',
    kicker: 'DESIGN',
    title: 'Pipeline Studio',
    description: '自然语言澄清、DAG 拓扑审查、确定性门禁与 SHA256 版本冻结。',
    metric: '6 项静态门禁',
    action: '开始设计',
    tone: 'brand',
    icon: 'M4 5h16v14H4zM8 9l3 3-3 3M13 15h4',
  },
  {
    to: '/operations',
    kicker: 'RUNTIME',
    title: '待办审批',
    description: '四眼审批槽位、运行时监督、质量诊断与受管回滚操作台。',
    metric: `${pendingApprovalTotal.value} 张待审批准备单`,
    action: '进入审批',
    tone: 'amber',
    icon: 'M12 8v4l3 2M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0z',
  },
  {
    to: '/datasources',
    kicker: 'ASSETS',
    title: '数据源资产',
    description: '异构数据源接入、受管 secret:// 凭据与只读元数据探查。',
    metric: `${datasourceTotal.value} 个已接入数据源`,
    action: '管理资产',
    tone: 'cyan',
    icon: 'M12 3c4.97 0 9 1.34 9 3s-4.03 3-9 3-9-1.34-9-3 4.03-3 9-3zM3 6v6c0 1.66 4.03 3 9 3s9-1.34 9-3V6M3 12v6c0 1.66 4.03 3 9 3s9-1.34 9-3v-6',
  },
  {
    to: '/benchmark',
    kicker: 'GOVERNANCE',
    title: '安全治理',
    description: '证据账本全链验真、L0 / L1 / L2 评测与安全策略受控进化。',
    metric: `${metadataProfileTotal.value} 份元数据快照`,
    action: '查看治理',
    tone: 'teal',
    icon: 'M12 3l7 4v5c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V7l7-4zM9 12l2 2 4-4',
  },
])

const guardrails = [
  {
    title: '受管凭据',
    detail: 'AES-256-GCM / Vault KV v2，响应零明文',
  },
  {
    title: '只读探查',
    detail: '会话级 READ ONLY · 5 秒超时 · LIMIT 10',
  },
  {
    title: '四眼 SoD',
    detail: 'Maker ≠ Checker 1 ≠ Checker 2 · 禁止自批',
  },
  {
    title: '单次令牌',
    detail: 'Ed25519 · 300 秒 TTL · Replay Guard',
  },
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
      backgroundColor: '#0f172a',
      borderWidth: 0,
      padding: [7, 10],
      textStyle: { color: '#f8fafc', fontSize: 11 },
      formatter: hasData ? '{b}<br/>{c} 个数据源 · {d}%' : '',
    },
    legend: {
      show: hasData,
      bottom: 0,
      left: 'center',
      icon: 'circle',
      itemWidth: 7,
      itemHeight: 7,
      itemGap: 12,
      textStyle: { color: '#475569', fontSize: 10.5 },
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
                fontSize: 11,
                fontWeight: 700,
                color: '#1e293b',
                lineHeight: 16,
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
              fontSize: 11,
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
    grid: { left: 6, right: 12, top: 28, bottom: 4, containLabel: true },
    tooltip: {
      trigger: 'axis',
      axisPointer: { type: 'shadow' },
      backgroundColor: '#0f172a',
      borderWidth: 0,
      padding: [7, 10],
      textStyle: { color: '#f8fafc', fontSize: 11 },
      formatter: '{b}<br/>{c} 个数据源',
    },
    xAxis: {
      type: 'category',
      data: entries.map((entry) => entry.label),
      axisLine: { lineStyle: { color: '#e2e8f0' } },
      axisTick: { show: false },
      axisLabel: { color: '#64748b', fontSize: 10 },
    },
    yAxis: {
      type: 'value',
      minInterval: 1,
      splitLine: { lineStyle: { color: '#eef2f7' } },
      axisLabel: { color: '#94a3b8', fontSize: 10 },
    },
    series: [
      {
        type: 'bar',
        barWidth: 28,
        itemStyle: { borderRadius: [6, 6, 0, 0] },
        label: {
          show: true,
          position: 'top',
          color: '#475569',
          fontSize: 10.5,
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
    grid: { left: 6, right: 40, top: 8, bottom: 6, containLabel: true },
    tooltip: {
      trigger: 'axis',
      axisPointer: { type: 'shadow' },
      backgroundColor: '#0f172a',
      borderWidth: 0,
      padding: [7, 10],
      textStyle: { color: '#f8fafc', fontSize: 11 },
      formatter: '{b}<br/>{c} 次运行',
    },
    xAxis: {
      type: 'value',
      minInterval: 1,
      splitLine: { lineStyle: { color: '#eef2f7' } },
      axisLabel: { color: '#94a3b8', fontSize: 10 },
    },
    yAxis: {
      type: 'category',
      data: hasData ? entries.map((entry) => entry.label).reverse() : ['暂无运行记录'],
      axisLine: { show: false },
      axisTick: { show: false },
      axisLabel: { color: '#475569', fontSize: 10.5 },
    },
    series: [
      {
        type: 'bar',
        barWidth: 14,
        itemStyle: { borderRadius: [0, 5, 5, 0] },
        label: {
          show: hasData,
          position: 'right',
          color: '#475569',
          fontSize: 10,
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
  <div class="overview-view">
    <section class="hero card">
      <div class="hero-glow" aria-hidden="true" />
      <div class="hero-main">
        <p class="eyebrow">Control Plane / Tenant Posture</p>
        <h2>{{ greeting }}，{{ auth.displayName }}</h2>
        <p class="hero-sub">
          当前以
          <strong>{{ auth.roleLabel }}</strong>
          视角查看租户资产与运行态势。所有指标均由
          <code class="code-inline">/api/v1/overview/summary</code>
          实时聚合，不返回任何凭据或业务明细。
        </p>
        <div class="hero-chips">
          <span class="badge badge-brand">{{ auth.roleLabel }}</span>
          <span class="badge badge-green">零明文凭据</span>
          <span class="badge badge-outline">租户 {{ auth.tenantShort }}</span>
          <span class="badge badge-slate">生成于 {{ generatedAtText }}</span>
        </div>
      </div>
      <div class="hero-actions">
        <button
          type="button"
          class="btn"
          :disabled="refreshing"
          title="重新拉取总览聚合指标"
          @click="loadSummary(true)"
        >
          <svg :class="{ spin: refreshing }" viewBox="0 0 24 24" aria-hidden="true">
            <path
              d="M20 11a8 8 0 1 0-2.3 5.7M20 5v6h-6"
              fill="none"
              stroke="currentColor"
              stroke-width="1.8"
              stroke-linecap="round"
              stroke-linejoin="round"
            />
          </svg>
          {{ refreshing ? '同步中…' : '刷新指标' }}
        </button>
        <RouterLink to="/datasources" class="btn btn-primary">
          接入数据源
          <svg viewBox="0 0 24 24" aria-hidden="true">
            <path
              d="M5 12h14m-5-5 5 5-5 5"
              fill="none"
              stroke="currentColor"
              stroke-width="1.9"
              stroke-linecap="round"
              stroke-linejoin="round"
            />
          </svg>
        </RouterLink>
      </div>
    </section>

    <div class="sync-strip">
      <span class="sync-dot" :class="{ active: autoRefresh }" />
      <span>{{ autoRefresh ? '指标每 60 秒自动刷新' : '自动刷新已暂停' }}</span>
      <span class="sync-sep">·</span>
      <span>最近同步 {{ lastUpdatedText }}</span>
      <button type="button" class="sync-toggle" @click="toggleAutoRefresh">
        {{ autoRefresh ? '暂停' : '恢复' }}
      </button>
    </div>

    <div v-if="errorMessage" class="alert alert-danger overview-alert">
      <svg viewBox="0 0 20 20" aria-hidden="true">
        <path
          d="M10 6v5m0 3h.01M10 2.5 18 17H2L10 2.5Z"
          fill="none"
          stroke="currentColor"
          stroke-width="1.6"
          stroke-linecap="round"
          stroke-linejoin="round"
        />
      </svg>
      <div>
        <strong>总览指标加载失败：</strong>{{ errorMessage }}
        <button type="button" class="alert-retry" @click="loadSummary()">重试</button>
      </div>
    </div>

    <div v-if="loading && !summary" class="kpi-grid">
      <div v-for="index in 4" :key="index" class="card kpi-skeleton">
        <span class="skeleton" style="width: 42%; height: 11px" />
        <span class="skeleton" style="width: 58%; height: 30px; margin-top: 14px" />
        <span class="skeleton" style="width: 76%; height: 10px; margin-top: 14px" />
      </div>
    </div>

    <template v-if="summary">
      <div class="kpi-grid">
        <article class="kpi-card card accent-brand">
          <header class="kpi-head">
            <span class="kpi-icon">
              <svg viewBox="0 0 24 24" aria-hidden="true">
                <path
                  d="M12 3c4.97 0 9 1.34 9 3s-4.03 3-9 3-9-1.34-9-3 4.03-3 9-3zM3 6v6c0 1.66 4.03 3 9 3s9-1.34 9-3V6M3 12v6c0 1.66 4.03 3 9 3s9-1.34 9-3v-6"
                  fill="none"
                  stroke="currentColor"
                  stroke-width="1.6"
                  stroke-linecap="round"
                />
              </svg>
            </span>
            <span class="kpi-label">数据源连接数</span>
            <span class="kpi-tag">{{ typeEntries.length }} 类</span>
          </header>
          <div class="kpi-value-row">
            <strong class="kpi-value">{{ datasourceTotal }}</strong>
            <span class="kpi-unit">个</span>
          </div>
          <p class="kpi-caption">
            {{ environmentEntries.filter((entry) => entry.value > 0).length }} 套环境 ·
            API 响应仅暴露 <code class="code-inline">secret://</code> 引用
          </p>
          <RouterLink to="/datasources" class="kpi-link">管理数据源 →</RouterLink>
        </article>

        <article class="kpi-card card accent-cyan">
          <header class="kpi-head">
            <span class="kpi-icon">
              <svg viewBox="0 0 24 24" aria-hidden="true">
                <path
                  d="M4 5h16v14H4zM8 9l3 3-3 3M13 15h4"
                  fill="none"
                  stroke="currentColor"
                  stroke-width="1.6"
                  stroke-linecap="round"
                  stroke-linejoin="round"
                />
              </svg>
            </span>
            <span class="kpi-label">Pipeline 数量</span>
            <span class="kpi-tag">Design</span>
          </header>
          <div class="kpi-value-row">
            <strong class="kpi-value">{{ pipelineTotal }}</strong>
            <span class="kpi-unit">条</span>
          </div>
          <p class="kpi-caption">
            已有 <strong>{{ metadataProfileTotal }}</strong> 份脱敏元数据快照可用于 Schema 对齐
          </p>
          <RouterLink to="/studio" class="kpi-link">进入 Pipeline Studio →</RouterLink>
        </article>

        <article class="kpi-card card accent-amber">
          <header class="kpi-head">
            <span class="kpi-icon">
              <svg viewBox="0 0 24 24" aria-hidden="true">
                <path
                  d="M12 8v4l3 2M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0z"
                  fill="none"
                  stroke="currentColor"
                  stroke-width="1.6"
                  stroke-linecap="round"
                />
              </svg>
            </span>
            <span class="kpi-label">待审批门禁</span>
            <span class="kpi-tag">SoD</span>
          </header>
          <div class="kpi-value-row">
            <strong class="kpi-value">{{ pendingApprovalTotal }}</strong>
            <span class="kpi-unit">张</span>
          </div>
          <p class="kpi-caption">
            FROZEN_PENDING_APPROVAL + PARTIALLY_APPROVED 准备单，需四眼独立审批
          </p>
          <RouterLink to="/operations" class="kpi-link">前往审批控制台 →</RouterLink>
        </article>

        <article class="kpi-card card accent-green">
          <header class="kpi-head">
            <span class="kpi-icon">
              <svg viewBox="0 0 24 24" aria-hidden="true">
                <path
                  d="M4 19V9m5 10V5m5 14v-7m5 7V3"
                  fill="none"
                  stroke="currentColor"
                  stroke-width="1.8"
                  stroke-linecap="round"
                />
              </svg>
            </span>
            <span class="kpi-label">运行成功率</span>
            <span class="kpi-tag">{{ executionTotal }} 次</span>
          </header>
          <div class="kpi-value-row">
            <strong class="kpi-value">{{ successRateText }}</strong>
            <span class="kpi-ring" :style="ringStyle" aria-hidden="true">
              <span>{{ successCount }}/{{ executionTotal }}</span>
            </span>
          </div>
          <p class="kpi-caption">
            成功率 = SUCCEEDED / 全部执行记录；硬中断与失败状态均计入分母
          </p>
          <RouterLink to="/operations" class="kpi-link">查看运行监控 →</RouterLink>
        </article>
      </div>

      <section class="chart-section">
        <div class="section-head">
          <div>
            <p class="eyebrow">Resource Topology</p>
            <h2 class="section-title">核心资源分布</h2>
            <p class="section-sub">数据源类型、部署环境与执行状态均由同一个聚合接口返回</p>
          </div>
          <span class="badge badge-outline">ECharts · 实时聚合</span>
        </div>

        <div class="chart-grid">
          <article class="card chart-card">
            <header class="chart-head">
              <div>
                <h3>数据源类型分布</h3>
                <p>异构接入类型占比</p>
              </div>
              <span class="chart-count">{{ datasourceTotal }}</span>
            </header>
            <div ref="typeChartEl" class="chart-canvas" role="img" aria-label="数据源类型分布饼图" />
            <div v-if="typeEntries.length === 0" class="chart-empty">尚未接入任何数据源</div>
          </article>

          <article class="card chart-card">
            <header class="chart-head">
              <div>
                <h3>部署环境分布</h3>
                <p>DEV / STAGING / PROD</p>
              </div>
              <span class="badge badge-cyan">Environment</span>
            </header>
            <div
              ref="environmentChartEl"
              class="chart-canvas"
              role="img"
              aria-label="数据源部署环境柱状图"
            />
            <div v-if="datasourceTotal === 0" class="chart-empty">暂无环境数据</div>
          </article>

          <article class="card chart-card">
            <header class="chart-head">
              <div>
                <h3>执行状态分布</h3>
                <p>{{ executionTotal }} 次物理运行</p>
              </div>
              <span class="badge badge-green">{{ successRateText }}</span>
            </header>
            <div ref="statusChartEl" class="chart-canvas" role="img" aria-label="执行状态分布条形图" />
            <div v-if="statusEntries.length === 0" class="chart-empty">尚无执行记录</div>
          </article>
        </div>
      </section>

      <section class="card approval-overview">
        <div class="approval-copy">
          <p class="eyebrow">Four-Eyes Gate</p>
          <h2 class="section-title">待审批门禁概况</h2>
          <p class="section-sub">
            当前有 <strong>{{ pendingApprovalTotal }}</strong> 张准备单等待四眼审批。
            服务端在行级锁内强制校验 Maker ≠ Checker 1 ≠ Checker 2，且仅 OPERATOR 可 Commit。
          </p>
          <RouterLink to="/operations" class="btn btn-primary approval-cta">
            处理 {{ pendingApprovalTotal }} 张待审批
            <svg viewBox="0 0 24 24" aria-hidden="true">
              <path
                d="M5 12h14m-5-5 5 5-5 5"
                fill="none"
                stroke="currentColor"
                stroke-width="1.9"
                stroke-linecap="round"
                stroke-linejoin="round"
              />
            </svg>
          </RouterLink>
        </div>
        <ol class="approval-flow">
          <li class="flow-step">
            <span class="flow-index">01</span>
            <div>
              <strong>Maker 冻结准备单</strong>
              <p>静态门禁全通过后写入不可变版本</p>
            </div>
            <span class="flow-badge badge-slate">Preparation</span>
          </li>
          <li class="flow-step">
            <span class="flow-index">02</span>
            <div>
              <strong>Checker 1 数据审批</strong>
              <p>DATA_REVIEW 槽位独立决策</p>
            </div>
            <span class="flow-badge badge-cyan">DATA_REVIEW</span>
          </li>
          <li class="flow-step">
            <span class="flow-index">03</span>
            <div>
              <strong>Checker 2 安全审批</strong>
              <p>SECURITY_REVIEW 槽位独立决策</p>
            </div>
            <span class="flow-badge badge-teal">SECURITY_REVIEW</span>
          </li>
          <li class="flow-step">
            <span class="flow-index">04</span>
            <div>
              <strong>Operator Commit</strong>
              <p>签发 Ed25519 单次令牌并投递 Outbox</p>
            </div>
            <span class="flow-badge badge-amber">300s TTL</span>
          </li>
        </ol>
      </section>

      <section class="quick-section">
        <div class="section-head">
          <div>
            <p class="eyebrow">Shortcuts</p>
            <h2 class="section-title">快捷导航</h2>
            <p class="section-sub">直达设计、审批、资产与治理工作台</p>
          </div>
        </div>
        <div class="quick-grid">
          <RouterLink
            v-for="link in quickLinks"
            :key="link.to"
            :to="link.to"
            class="quick-card card"
            :class="`tone-${link.tone}`"
          >
            <span class="quick-icon">
              <svg viewBox="0 0 24 24" aria-hidden="true">
                <path
                  :d="link.icon"
                  fill="none"
                  stroke="currentColor"
                  stroke-width="1.7"
                  stroke-linecap="round"
                  stroke-linejoin="round"
                />
              </svg>
            </span>
            <span class="quick-kicker">{{ link.kicker }}</span>
            <strong class="quick-title">{{ link.title }}</strong>
            <p class="quick-desc">{{ link.description }}</p>
            <span class="quick-foot">
              <span class="quick-metric">{{ link.metric }}</span>
              <span class="quick-action">{{ link.action }} →</span>
            </span>
          </RouterLink>
        </div>
      </section>

      <section class="guardrail-strip">
        <div class="guardrail-label">
          <span class="guardrail-dot" />
          平台红线已启用
        </div>
        <div
          v-for="guardrail in guardrails"
          :key="guardrail.title"
          class="guardrail-item"
        >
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
          <div>
            <strong>{{ guardrail.title }}</strong>
            <span>{{ guardrail.detail }}</span>
          </div>
        </div>
      </section>
    </template>

    <div v-else-if="!loading" class="card empty-state">
      <span class="empty-glyph">
        <svg viewBox="0 0 24 24" aria-hidden="true">
          <path
            d="M4 19V9m5 10V5m5 14v-7m5 7V3"
            fill="none"
            stroke="currentColor"
            stroke-width="1.7"
            stroke-linecap="round"
          />
        </svg>
      </span>
      <strong>暂无总览数据</strong>
      <p>控制面返回空聚合结果。请确认已登录且当前租户已接入数据源。</p>
      <button type="button" class="btn btn-primary" @click="loadSummary()">重新加载</button>
    </div>
  </div>
</template>

<style scoped>
.overview-view {
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.hero {
  position: relative;
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 24px;
  padding: 22px 24px;
  overflow: hidden;
  background:
    linear-gradient(120deg, #ffffff 0%, #fbfbff 52%, #f3f4ff 100%);
}

.hero-glow {
  position: absolute;
  right: -60px;
  top: -90px;
  width: 280px;
  height: 280px;
  border-radius: 50%;
  background: radial-gradient(circle, rgba(79, 70, 229, 0.16), transparent 68%);
  pointer-events: none;
}

.hero-main {
  max-width: 820px;
  min-width: 0;
}

.hero h2 {
  margin: 0 0 6px;
  font-size: 21px;
  font-weight: 800;
  letter-spacing: -0.02em;
  color: var(--ink-900);
}

.hero-sub {
  margin: 0;
  font-size: 12.5px;
  line-height: 1.65;
  color: var(--slate-600);
}

.hero-sub strong {
  color: var(--brand-600);
}

.hero-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 5px;
  margin-top: 12px;
}

.hero-actions {
  display: flex;
  align-items: center;
  gap: 8px;
  flex: none;
  padding-top: 6px;
}

.sync-strip {
  display: flex;
  align-items: center;
  gap: 6px;
  padding: 0 4px;
  font-size: 10.5px;
  color: var(--slate-500);
}

.sync-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--slate-300);
}

.sync-dot.active {
  background: #22c55e;
  box-shadow: 0 0 0 3px rgba(34, 197, 94, 0.14);
}

.sync-sep {
  color: var(--slate-300);
}

.sync-toggle {
  border: none;
  background: transparent;
  color: var(--brand-600);
  font-size: 10.5px;
  font-weight: 700;
  cursor: pointer;
  padding: 0 2px;
}

.overview-alert {
  align-items: center;
  justify-content: space-between;
}

.overview-alert > svg {
  width: 16px;
  height: 16px;
  flex: none;
}

.alert-retry {
  margin-left: 10px;
  border: none;
  background: transparent;
  color: #b91c1c;
  font-size: 11px;
  font-weight: 800;
  text-decoration: underline;
  cursor: pointer;
}

.kpi-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 12px;
}

.kpi-card {
  position: relative;
  display: flex;
  flex-direction: column;
  padding: 15px 16px 13px;
  overflow: hidden;
}

.kpi-card::before {
  content: '';
  position: absolute;
  left: 0;
  top: 0;
  bottom: 0;
  width: 3px;
}

.accent-brand::before {
  background: linear-gradient(180deg, #6366f1, #4338ca);
}

.accent-cyan::before {
  background: linear-gradient(180deg, #38bdf8, #0284c7);
}

.accent-amber::before {
  background: linear-gradient(180deg, #fbbf24, #d97706);
}

.accent-green::before {
  background: linear-gradient(180deg, #4ade80, #16a34a);
}

.kpi-head {
  display: flex;
  align-items: center;
  gap: 7px;
}

.kpi-icon {
  display: grid;
  place-items: center;
  width: 27px;
  height: 27px;
  border-radius: 8px;
  background: var(--slate-100);
  color: var(--slate-600);
  flex: none;
}

.accent-brand .kpi-icon {
  background: var(--brand-soft);
  color: var(--brand-600);
}

.accent-cyan .kpi-icon {
  background: #e0f2fe;
  color: #0369a1;
}

.accent-amber .kpi-icon {
  background: #fef3c7;
  color: #b45309;
}

.accent-green .kpi-icon {
  background: #dcfce7;
  color: #15803d;
}

.kpi-icon svg {
  width: 15px;
  height: 15px;
}

.kpi-label {
  font-size: 11.5px;
  font-weight: 700;
  color: var(--slate-600);
}

.kpi-tag {
  margin-left: auto;
  font-size: 9.5px;
  font-weight: 700;
  color: var(--slate-400);
  background: var(--slate-50);
  border: 1px solid var(--slate-200);
  padding: 1px 6px;
  border-radius: 999px;
  white-space: nowrap;
}

.kpi-value-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  margin-top: 8px;
}

.kpi-value {
  font-size: 30px;
  font-weight: 800;
  letter-spacing: -0.03em;
  line-height: 1;
  color: var(--ink-900);
  font-variant-numeric: tabular-nums;
}

.kpi-unit {
  align-self: flex-end;
  margin-bottom: 2px;
  font-size: 10.5px;
  font-weight: 600;
  color: var(--slate-400);
  margin-right: auto;
}

.kpi-ring {
  position: relative;
  display: grid;
  place-items: center;
  width: 48px;
  height: 48px;
  border-radius: 50%;
  flex: none;
}

.kpi-ring::before {
  content: '';
  position: absolute;
  inset: 5px;
  border-radius: 50%;
  background: #fff;
}

.kpi-ring span {
  position: relative;
  z-index: 1;
  font-size: 8.5px;
  font-weight: 800;
  color: var(--slate-600);
  font-variant-numeric: tabular-nums;
}

.kpi-caption {
  margin: 9px 0 0;
  font-size: 10.5px;
  line-height: 1.55;
  color: var(--slate-500);
}

.kpi-caption strong {
  color: var(--ink-700);
}

.kpi-link {
  margin-top: auto;
  padding-top: 9px;
  font-size: 10.5px;
  font-weight: 700;
  color: var(--brand-600);
}

.kpi-link:hover {
  text-decoration: underline;
}

.kpi-skeleton {
  display: flex;
  flex-direction: column;
  padding: 18px;
  min-height: 138px;
}

.chart-section {
  margin-top: 2px;
}

.chart-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 12px;
}

.chart-card {
  position: relative;
  padding: 14px 15px 10px;
  min-width: 0;
}

.chart-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 8px;
}

.chart-head h3 {
  margin: 0;
  font-size: 12.5px;
  font-weight: 800;
  color: var(--ink-900);
}

.chart-head p {
  margin: 2px 0 0;
  font-size: 10px;
  color: var(--slate-400);
}

.chart-count {
  font-size: 22px;
  font-weight: 800;
  line-height: 1;
  color: var(--ink-900);
  font-variant-numeric: tabular-nums;
}

.chart-canvas {
  width: 100%;
  height: 218px;
  margin-top: 4px;
}

.chart-empty {
  position: absolute;
  left: 0;
  right: 0;
  top: 52%;
  text-align: center;
  font-size: 10.5px;
  color: var(--slate-400);
  pointer-events: none;
}

.approval-overview {
  display: grid;
  grid-template-columns: minmax(0, 0.9fr) minmax(0, 1.6fr);
  gap: 22px;
  padding: 20px 22px;
  background:
    linear-gradient(120deg, #ffffff 0%, #fbfcff 60%, #f6f7ff 100%);
}

.approval-copy {
  display: flex;
  flex-direction: column;
  justify-content: center;
  min-width: 0;
}

.approval-copy .section-sub {
  margin-top: 6px;
  line-height: 1.65;
}

.approval-copy .section-sub strong {
  color: var(--amber);
}

.approval-cta {
  align-self: flex-start;
  margin-top: 14px;
}

.approval-flow {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 8px;
  margin: 0;
  padding: 0;
  list-style: none;
}

.flow-step {
  display: flex;
  align-items: flex-start;
  gap: 9px;
  padding: 10px 11px;
  border: 1px solid var(--border);
  border-radius: 11px;
  background: #fff;
}

.flow-index {
  font-family: var(--font-mono);
  font-size: 9.5px;
  font-weight: 700;
  color: var(--brand-600);
  background: var(--brand-soft);
  border-radius: 5px;
  padding: 2px 5px;
  flex: none;
}

.flow-step div {
  min-width: 0;
}

.flow-step strong {
  display: block;
  font-size: 11px;
  color: var(--ink-800);
}

.flow-step p {
  margin: 2px 0 0;
  font-size: 9.5px;
  line-height: 1.45;
  color: var(--slate-500);
}

.flow-badge {
  margin-left: auto;
  flex: none;
  font-size: 8px;
}

.quick-section {
  margin-top: 2px;
}

.quick-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 12px;
}

.quick-card {
  display: flex;
  flex-direction: column;
  padding: 14px 15px;
  transition:
    transform 0.16s ease,
    box-shadow 0.16s ease,
    border-color 0.16s ease;
}

.quick-card:hover {
  transform: translateY(-2px);
  border-color: #d7dcf8;
  box-shadow: var(--shadow-md);
}

.quick-icon {
  display: grid;
  place-items: center;
  width: 32px;
  height: 32px;
  border-radius: 9px;
  margin-bottom: 8px;
  background: var(--brand-soft);
  color: var(--brand-600);
}

.quick-card.tone-amber .quick-icon {
  background: #fef3c7;
  color: #b45309;
}

.quick-card.tone-cyan .quick-icon {
  background: #e0f2fe;
  color: #0369a1;
}

.quick-card.tone-teal .quick-icon {
  background: #ccfbf1;
  color: #0f766e;
}

.quick-icon svg {
  width: 17px;
  height: 17px;
}

.quick-kicker {
  font-size: 8.5px;
  font-weight: 800;
  letter-spacing: 0.12em;
  color: var(--slate-400);
}

.quick-title {
  margin-top: 2px;
  font-size: 13px;
  font-weight: 800;
  color: var(--ink-900);
}

.quick-desc {
  margin: 4px 0 10px;
  font-size: 10.5px;
  line-height: 1.55;
  color: var(--slate-500);
}

.quick-foot {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin-top: auto;
  padding-top: 8px;
  border-top: 1px solid var(--slate-100);
}

.quick-metric {
  font-size: 9.5px;
  font-weight: 700;
  color: var(--brand-600);
}

.quick-action {
  font-size: 9.5px;
  font-weight: 700;
  color: var(--slate-400);
}

.guardrail-strip {
  display: flex;
  align-items: center;
  gap: 18px;
  flex-wrap: wrap;
  padding: 12px 18px;
  border: 1px dashed #d7dcf0;
  border-radius: 13px;
  background: rgba(255, 255, 255, 0.6);
}

.guardrail-label {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 10px;
  font-weight: 800;
  letter-spacing: 0.04em;
  color: var(--slate-600);
  white-space: nowrap;
}

.guardrail-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: #22c55e;
  box-shadow: 0 0 0 3px rgba(34, 197, 94, 0.14);
}

.guardrail-item {
  display: flex;
  align-items: center;
  gap: 7px;
  min-width: 150px;
}

.guardrail-item svg {
  width: 16px;
  height: 16px;
  color: #0f766e;
  flex: none;
}

.guardrail-item div {
  display: flex;
  flex-direction: column;
  line-height: 1.3;
}

.guardrail-item strong {
  font-size: 10px;
  color: var(--ink-700);
}

.guardrail-item span {
  font-size: 9px;
  color: var(--slate-500);
}

@media (max-width: 1400px) {
  .chart-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }

  .chart-card:last-child {
    grid-column: span 2;
  }

  .chart-card:last-child .chart-canvas {
    height: 190px;
  }
}

@media (max-width: 1200px) {
  .kpi-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }

  .quick-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }

  .approval-overview {
    grid-template-columns: 1fr;
    gap: 16px;
  }
}

@media (max-width: 760px) {
  .hero {
    flex-direction: column;
    gap: 14px;
  }

  .hero-actions {
    width: 100%;
  }

  .chart-grid {
    grid-template-columns: 1fr;
  }

  .chart-card:last-child {
    grid-column: span 1;
  }

  .kpi-grid,
  .quick-grid,
  .approval-flow {
    grid-template-columns: 1fr;
  }
}
</style>
