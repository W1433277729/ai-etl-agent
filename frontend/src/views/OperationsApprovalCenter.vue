<script setup lang="ts">
import * as echarts from 'echarts'
import type { ECharts, EChartsOption } from 'echarts'
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { RouterLink, useRoute } from 'vue-router'

import PreparationApprovalCard from '@/components/PreparationApprovalCard.vue'
import { ApiError, describeApiError } from '@/api/client'
import {
  harnessApi,
  type ApprovalDecisionInput,
  type ApprovalSlotType,
  type CommitExecutionResponse,
  type PreparationView,
  type RiskLevel,
} from '@/api/harness'
import {
  ACTIVE_EXECUTION_STATUSES,
  executionApi,
  toNumber,
  type ExecutionDetailResponse,
  type ExecutionRun,
  type ExecutionStatus,
  type RootCauseDiagnosis,
} from '@/api/executions'
import { useAuthStore } from '@/stores/authStore'

const auth = useAuthStore()
const route = useRoute()

interface SodError {
  code: string
  message: string
}

interface NoticeState {
  tone: 'success' | 'info'
  text: string
}

interface ThroughputPoint {
  label: string
  throughput: number
  read: number
  valid: number
  error: number
}

const RISK_META: Record<RiskLevel, { label: string; badge: string }> = {
  P0_BLOCKED: { label: 'P0 阻断', badge: 'badge-red' },
  P1_LOW: { label: 'P1 低风险', badge: 'badge-green' },
  P2_MEDIUM: { label: 'P2 中高风险', badge: 'badge-amber' },
  P3_HIGH: { label: 'P3 高风险', badge: 'badge-red' },
}

const PREP_STATUS_META: Record<string, { label: string; badge: string }> = {
  DRAFT: { label: 'DRAFT', badge: 'badge-slate' },
  FROZEN_PENDING_APPROVAL: { label: '待审批', badge: 'badge-amber' },
  PARTIALLY_APPROVED: { label: '部分通过', badge: 'badge-cyan' },
  FULLY_APPROVED: { label: '双槽通过', badge: 'badge-green' },
  REJECTED: { label: '已驳回', badge: 'badge-red' },
  COMMITTED: { label: '已 Commit', badge: 'badge-brand' },
  EXPIRED: { label: '已过期', badge: 'badge-slate' },
}

const STATUS_META: Record<ExecutionStatus, { label: string; badge: string; color: string }> = {
  QUEUED: { label: '排队中', badge: 'badge-slate', color: '#94a3b8' },
  STARTING: { label: '启动中', badge: 'badge-cyan', color: '#38bdf8' },
  RUNNING_SHADOW: { label: '影子表写入', badge: 'badge-cyan', color: '#0ea5e9' },
  VERIFYING_QUALITY: { label: '质量校验', badge: 'badge-brand', color: '#6366f1' },
  SWAPPING_ATOMIC: { label: '原子 Swap', badge: 'badge-violet', color: '#8b5cf6' },
  SUCCEEDED: { label: '成功', badge: 'badge-green', color: '#16a34a' },
  ABORTED_BY_SUPERVISOR: { label: '监督硬中断', badge: 'badge-red', color: '#dc2626' },
  FAILED_ENGINE: { label: '引擎失败', badge: 'badge-red', color: '#ef4444' },
  ROLLING_BACK: { label: '回滚中', badge: 'badge-amber', color: '#f59e0b' },
  ROLLED_BACK: { label: '已回滚', badge: 'badge-slate', color: '#64748b' },
}

const MAIN_STEPS: Array<{ status: ExecutionStatus; label: string; detail: string }> = [
  { status: 'QUEUED', label: 'QUEUED', detail: 'Outbox 已投递' },
  { status: 'STARTING', label: 'STARTING', detail: 'Worker 验签并物化凭据' },
  { status: 'RUNNING_SHADOW', label: 'RUNNING_SHADOW', detail: '影子表写入 + 错误分流' },
  { status: 'VERIFYING_QUALITY', label: 'VERIFYING_QUALITY', detail: '质量契约与拒绝率校验' },
  { status: 'SWAPPING_ATOMIC', label: 'SWAPPING_ATOMIC', detail: '原子 Swap 发布' },
  { status: 'SUCCEEDED', label: 'SUCCEEDED', detail: '正式表已发布' },
]

const STATUS_STEP_INDEX: Record<ExecutionStatus, number> = {
  QUEUED: 0,
  STARTING: 1,
  RUNNING_SHADOW: 2,
  VERIFYING_QUALITY: 3,
  SWAPPING_ATOMIC: 4,
  SUCCEEDED: 5,
  ABORTED_BY_SUPERVISOR: 3,
  FAILED_ENGINE: 2,
  ROLLING_BACK: 3,
  ROLLED_BACK: 3,
}

// --------------------------------------------------------------- preparation
const preparations = ref<PreparationView[]>([])
const selectedPrepId = ref('')
const selectedPreparation = ref<PreparationView | null>(null)
const prepLoading = ref(true)
const prepError = ref('')
const actionError = ref('')
const sodError = ref<SodError | null>(null)
const approvalBusySlot = ref<ApprovalSlotType | null>(null)
const commitBusy = ref(false)
const commitResult = ref<CommitExecutionResponse | null>(null)
const notice = ref<NoticeState | null>(null)

// ----------------------------------------------------------------- execution
const executions = ref<ExecutionRun[]>([])
const executionsLoading = ref(true)
const executionsError = ref('')
const selectedRunId = ref('')
const executionDetail = ref<ExecutionDetailResponse | null>(null)
const detailLoading = ref(false)
const detailError = ref('')
const aborting = ref(false)
const rollingBack = ref(false)
const polling = ref(false)
const throughputHistory = ref<ThroughputPoint[]>([])
const executionSection = ref<HTMLElement | null>(null)

let pollTimer: number | undefined
let pollInFlight = false

// ------------------------------------------------------------------- derived
const currentRole = computed(() => auth.currentRole)
const isOperator = computed(() => currentRole.value === 'OPERATOR')

const pendingPrepCount = computed(
  () =>
    preparations.value.filter(
      (item) =>
        item.status === 'FROZEN_PENDING_APPROVAL' ||
        item.status === 'PARTIALLY_APPROVED',
    ).length,
)

const fullyApprovedCount = computed(
  () => preparations.value.filter((item) => item.status === 'FULLY_APPROVED').length,
)

const activeExecutionCount = computed(
  () => executions.value.filter((item) => ACTIVE_EXECUTION_STATUSES.has(item.status)).length,
)

const run = computed<ExecutionRun | null>(() => executionDetail.value?.run ?? null)
const quality = computed(() => executionDetail.value?.quality_report ?? null)
const statusMeta = computed(() =>
  run.value ? STATUS_META[run.value.status] : STATUS_META.QUEUED,
)
const isActive = computed(() => (run.value ? ACTIVE_EXECUTION_STATUSES.has(run.value.status) : false))

const rejectionPct = computed(() => toNumber(run.value?.rejection_rate) * 100)
const amplification = computed(() => toNumber(run.value?.amplification_ratio))
const throughput = computed(() => toNumber(run.value?.avg_throughput_rps))

const relatedPreparation = computed(() => {
  if (!run.value) return null
  return (
    preparations.value.find((item) => item.id === run.value?.preparation_id) ??
    (selectedPreparation.value?.id === run.value.preparation_id
      ? selectedPreparation.value
      : null)
  )
})

const maxRejectionPct = computed(() => {
  const value = relatedPreparation.value?.budget_quota?.max_rejection_rate
  return value === undefined || value === null ? 20 : Number(value) * 100
})

const canAbort = computed(
  () => isOperator.value && isActive.value && run.value !== null && !aborting.value,
)
const canRollback = computed(
  () =>
    isOperator.value &&
    run.value !== null &&
    (run.value.status === 'ABORTED_BY_SUPERVISOR' ||
      run.value.status === 'FAILED_ENGINE') &&
    !rollingBack.value,
)

const stepper = computed(() => {
  if (!run.value) return []
  const currentIndex = STATUS_STEP_INDEX[run.value.status]
  const failed = ['ABORTED_BY_SUPERVISOR', 'FAILED_ENGINE', 'ROLLING_BACK', 'ROLLED_BACK'].includes(
    run.value.status,
  )
  return MAIN_STEPS.map((step, index) => {
    let state: 'done' | 'active' | 'failed' | 'pending' = 'pending'
    if (run.value?.status === 'SUCCEEDED') {
      state = 'done'
    } else if (failed) {
      if (index < currentIndex) state = 'done'
      else if (index === currentIndex) state = 'failed'
    } else if (index < currentIndex) {
      state = 'done'
    } else if (index === currentIndex) {
      state = 'active'
    }
    return { ...step, index, state }
  })
})

const branchState = computed(() => {
  const status = run.value?.status
  if (status === 'ABORTED_BY_SUPERVISOR') {
    return { label: 'ABORTED_BY_SUPERVISOR', detail: 'RuntimeSupervisor 硬中断', tone: 'danger' }
  }
  if (status === 'FAILED_ENGINE') {
    return { label: 'FAILED_ENGINE', detail: 'SeaTunnel 引擎异常终止', tone: 'danger' }
  }
  if (status === 'ROLLING_BACK') {
    return { label: 'ROLLING_BACK', detail: '受管回滚执行中', tone: 'warning' }
  }
  if (status === 'ROLLED_BACK') {
    return { label: 'ROLLED_BACK', detail: '影子表脏数据已清理', tone: 'neutral' }
  }
  return null
})

const diagnosis = computed<RootCauseDiagnosis | null>(() => {
  if (!executionDetail.value) return null
  const direct = executionDetail.value.root_cause_diagnosis
  if (direct) return direct
  const raw = executionDetail.value.run.root_cause_diagnosis_json
  if (!raw) return null
  return raw as unknown as RootCauseDiagnosis
})

const errorCodes = computed(() => {
  const distribution = quality.value?.error_code_distribution ?? {}
  const total = Object.values(distribution).reduce((sum, value) => sum + value, 0)
  return Object.entries(distribution)
    .map(([code, count]) => ({
      code,
      count,
      pct: total > 0 ? (count / total) * 100 : 0,
    }))
    .sort((left, right) => right.count - left.count)
})

const sampleRows = computed(() => (quality.value?.violated_samples_masked ?? []).slice(0, 5))

const sampleColumns = computed<string[]>(() => {
  const columns: string[] = []
  for (const row of sampleRows.value) {
    for (const key of Object.keys(row)) {
      if (!columns.includes(key)) columns.push(key)
    }
  }
  return columns
})

const durationText = computed(() => {
  if (!run.value?.started_at) return '—'
  const start = new Date(run.value.started_at).getTime()
  const end = run.value.finished_at
    ? new Date(run.value.finished_at).getTime()
    : Date.now()
  if (Number.isNaN(start) || Number.isNaN(end) || end < start) return '—'
  const seconds = Math.floor((end - start) / 1000)
  if (seconds < 60) return `${seconds}s`
  return `${Math.floor(seconds / 60)}m ${seconds % 60}s`
})

const showDiagnosis = computed(
  () =>
    Boolean(diagnosis.value) ||
    run.value?.status === 'ABORTED_BY_SUPERVISOR' ||
    run.value?.status === 'FAILED_ENGINE',
)

// -------------------------------------------------------------------- helpers
function riskMeta(level: RiskLevel): { label: string; badge: string } {
  return RISK_META[level]
}

function prepStatusMeta(status: string): { label: string; badge: string } {
  return PREP_STATUS_META[status] ?? { label: status, badge: 'badge-slate' }
}

function shortId(value: string | null | undefined): string {
  return value ? `${value.slice(0, 8)}…` : '—'
}

function formatNumber(value: number | null | undefined): string {
  if (value === null || value === undefined) return '—'
  return new Intl.NumberFormat('zh-CN').format(value)
}

function formatPercent(value: number): string {
  return `${value.toFixed(value >= 10 ? 0 : 1)}%`
}

function formatBytes(value: number | null | undefined): string {
  if (value === null || value === undefined) return '—'
  if (value < 1024) return `${value} B`
  const units = ['KB', 'MB', 'GB', 'TB']
  let size = value / 1024
  let index = 0
  while (size >= 1024 && index < units.length - 1) {
    size /= 1024
    index += 1
  }
  return `${size.toFixed(size >= 10 ? 0 : 1)} ${units[index]}`
}

function isMasked(value: unknown): boolean {
  return typeof value === 'string' && value.includes('*')
}

function cellText(value: unknown): string {
  if (value === null || value === undefined) return 'NULL'
  if (typeof value === 'object') return JSON.stringify(value)
  return String(value)
}

function showNotice(tone: NoticeState['tone'], text: string): void {
  notice.value = { tone, text }
}

function securityErrorHandler(error: unknown): void {
  const message = describeApiError(error)
  if (error instanceof ApiError && error.detail.startsWith('SOD_VIOLATION')) {
    sodError.value = {
      code: error.detail,
      message: error.message || message,
    }
    actionError.value = ''
    return
  }
  sodError.value = null
  actionError.value =
    error instanceof ApiError ? error.message || message : message
}

// --------------------------------------------------------------- load & select
async function loadPreparations(preferredId?: string): Promise<void> {
  prepLoading.value = true
  prepError.value = ''
  try {
    const response = await harnessApi.listPreparations()
    preparations.value = response.items
    const queryId =
      typeof route.query.prep === 'string' ? route.query.prep : undefined
    const target =
      preferredId ??
      (queryId && response.items.some((item) => item.id === queryId) ? queryId : undefined) ??
      selectedPrepId.value ??
      response.items[0]?.id
    if (target) {
      await selectPreparation(target)
    } else {
      selectedPreparation.value = null
      selectedPrepId.value = ''
    }
  } catch (error) {
    prepError.value = describeApiError(error)
  } finally {
    prepLoading.value = false
  }
}

async function selectPreparation(prepId: string): Promise<void> {
  selectedPrepId.value = prepId
  actionError.value = ''
  sodError.value = null
  commitResult.value = null
  const fromList = preparations.value.find((item) => item.id === prepId)
  if (fromList) {
    selectedPreparation.value = fromList
  }
  try {
    const detail = await harnessApi.getPreparation(prepId)
    selectedPreparation.value = detail
    applyPreparation(detail)
  } catch (error) {
    if (!fromList) {
      prepError.value = describeApiError(error)
    }
  }
}

function applyPreparation(updated: PreparationView): void {
  selectedPreparation.value = updated
  preparations.value = preparations.value.map((item) =>
    item.id === updated.id ? updated : item,
  )
}

async function handleApprove(payload: {
  slotType: ApprovalSlotType
  decision: ApprovalDecisionInput
  comment: string
}): Promise<void> {
  if (!selectedPreparation.value) return
  approvalBusySlot.value = payload.slotType
  sodError.value = null
  actionError.value = ''
  try {
    const updated = await harnessApi.approve(selectedPreparation.value.id, {
      slot_type: payload.slotType,
      decision: payload.decision,
      comment: payload.comment,
    })
    applyPreparation(updated)
    showNotice(
      'success',
      `${payload.slotType} 已${payload.decision === 'APPROVED' ? '通过' : '驳回'}，审批决策已写入证据账本。`,
    )
  } catch (error) {
    securityErrorHandler(error)
  } finally {
    approvalBusySlot.value = null
  }
}

async function handleCommit(): Promise<void> {
  if (!selectedPreparation.value) return
  commitBusy.value = true
  sodError.value = null
  actionError.value = ''
  try {
    const result = await harnessApi.commit(selectedPreparation.value.id)
    commitResult.value = result
    showNotice(
      'success',
      `Commit 成功：已签发 Ed25519 单次令牌并创建 ExecutionRun ${shortId(result.execution_run_id)}。`,
    )
    const refreshed = await harnessApi.getPreparation(selectedPreparation.value.id)
    applyPreparation(refreshed)
    await loadExecutions(result.execution_run_id)
    await nextTick()
    executionSection.value?.scrollIntoView({ behavior: 'smooth', block: 'start' })
  } catch (error) {
    securityErrorHandler(error)
  } finally {
    commitBusy.value = false
  }
}

async function loadExecutions(preferredId?: string): Promise<void> {
  executionsLoading.value = true
  executionsError.value = ''
  try {
    const response = await executionApi.list()
    executions.value = response.items
    const queryId = typeof route.query.run === 'string' ? route.query.run : undefined
    const target =
      preferredId ??
      (queryId && response.items.some((item) => item.id === queryId) ? queryId : undefined) ??
      selectedRunId.value ??
      response.items[0]?.id
    if (target) {
      await selectExecution(target)
    } else {
      executionDetail.value = null
      selectedRunId.value = ''
    }
  } catch (error) {
    executionsError.value = describeApiError(error)
  } finally {
    executionsLoading.value = false
  }
}

async function selectExecution(runId: string): Promise<void> {
  selectedRunId.value = runId
  stopPolling()
  executionDetail.value = null
  detailError.value = ''
  throughputHistory.value = []
  await refreshExecution(runId)
}

async function refreshExecution(runId: string, silent = false): Promise<void> {
  if (pollInFlight) return
  pollInFlight = true
  if (!silent) {
    detailLoading.value = true
  }
  detailError.value = ''
  try {
    const detail = await executionApi.get(runId)
    executionDetail.value = detail
    executions.value = executions.value.map((item) =>
      item.id === detail.run.id ? detail.run : item,
    )
    appendHistory(detail)
    await nextTick()
    initCharts()
    renderCharts()
    if (ACTIVE_EXECUTION_STATUSES.has(detail.run.status)) {
      startPolling(runId)
    } else {
      stopPolling()
    }
  } catch (error) {
    if (!silent) {
      detailError.value = describeApiError(error)
    }
  } finally {
    detailLoading.value = false
    pollInFlight = false
  }
}

function appendHistory(detail: ExecutionDetailResponse): void {
  const series = detail.metrics_series ?? detail.realtime_metrics
  if (series && series.length > 0) {
    throughputHistory.value = series.slice(-40).map((point, index) => ({
      label:
        point.recorded_at !== undefined
          ? new Date(point.recorded_at).toLocaleTimeString('zh-CN', { hour12: false })
          : `${index + 1}`,
      throughput: toNumber(point.avg_throughput_rps),
      read: point.read_rows ?? 0,
      valid: point.valid_write_rows ?? 0,
      error: point.error_redirect_rows ?? 0,
    }))
    return
  }
  const point: ThroughputPoint = {
    label: new Date().toLocaleTimeString('zh-CN', { hour12: false }),
    throughput: toNumber(detail.run.avg_throughput_rps),
    read: detail.run.read_rows,
    valid: detail.run.valid_write_rows,
    error: detail.run.error_redirect_rows,
  }
  const next = [...throughputHistory.value, point]
  throughputHistory.value = next.slice(-30)
}

function startPolling(runId: string): void {
  stopPolling()
  polling.value = true
  pollTimer = window.setInterval(() => {
    void refreshExecution(runId, true)
  }, 3000)
}

function stopPolling(): void {
  if (pollTimer !== undefined) {
    window.clearInterval(pollTimer)
    pollTimer = undefined
  }
  polling.value = false
}

async function abortRun(): Promise<void> {
  if (!run.value || !canAbort.value) return
  aborting.value = true
  detailError.value = ''
  try {
    await executionApi.abort(run.value.id, 'OPERATOR 人工紧急中断')
    showNotice('info', '已提交人工硬中断请求，等待 Worker 停止作业。')
    await refreshExecution(run.value.id)
  } catch (error) {
    detailError.value = describeApiError(error)
  } finally {
    aborting.value = false
  }
}

async function rollbackRun(): Promise<void> {
  if (!run.value || !canRollback.value) return
  rollingBack.value = true
  detailError.value = ''
  try {
    await executionApi.rollback(run.value.id, '清理影子表脏数据')
    showNotice('success', '受管回滚已触发，正在清理影子表脏数据并校验正式表完整性。')
    await refreshExecution(run.value.id)
    await loadPreparations(selectedPrepId.value)
  } catch (error) {
    detailError.value = describeApiError(error)
  } finally {
    rollingBack.value = false
  }
}

// --------------------------------------------------------------------- charts
const throughputEl = ref<HTMLDivElement | null>(null)
const diversionEl = ref<HTMLDivElement | null>(null)
let throughputChart: ECharts | null = null
let diversionChart: ECharts | null = null
let resizeObserver: ResizeObserver | null = null

function initCharts(): void {
  if (throughputChart && throughputChart.getDom() !== throughputEl.value) {
    throughputChart.dispose()
    throughputChart = null
  }
  if (diversionChart && diversionChart.getDom() !== diversionEl.value) {
    diversionChart.dispose()
    diversionChart = null
  }
  if (throughputEl.value && !throughputChart) {
    throughputChart = echarts.init(throughputEl.value)
  }
  if (diversionEl.value && !diversionChart) {
    diversionChart = echarts.init(diversionEl.value)
  }
  if (resizeObserver) {
    resizeObserver.disconnect()
  }
  if (typeof ResizeObserver === 'undefined') return
  resizeObserver = new ResizeObserver(() => {
    throughputChart?.resize()
    diversionChart?.resize()
  })
  for (const element of [throughputEl.value, diversionEl.value]) {
    if (element) resizeObserver.observe(element)
  }
}

function renderCharts(): void {
  if (throughputChart) {
    const points = throughputHistory.value
    const option: EChartsOption = {
      grid: { left: 8, right: 14, top: 26, bottom: 6, containLabel: true },
      tooltip: {
        trigger: 'axis',
        backgroundColor: '#0f172a',
        borderWidth: 0,
        padding: [6, 9],
        textStyle: { color: '#f8fafc', fontSize: 10 },
        formatter: '{b}<br/>吞吐 <b>{c}</b> rows/s',
      },
      xAxis: {
        type: 'category',
        boundaryGap: false,
        data: points.map((point) => point.label),
        axisLine: { lineStyle: { color: '#e2e8f0' } },
        axisTick: { show: false },
        axisLabel: { color: '#94a3b8', fontSize: 9, hideOverlap: true },
      },
      yAxis: {
        type: 'value',
        minInterval: 1,
        splitLine: { lineStyle: { color: '#eef2f7' } },
        axisLabel: { color: '#94a3b8', fontSize: 9 },
      },
      series: [
        {
          type: 'line',
          smooth: true,
          showSymbol: false,
          data: points.map((point) => point.throughput),
          lineStyle: { color: '#4f46e5', width: 2 },
          itemStyle: { color: '#4f46e5' },
          areaStyle: {
            color: {
              type: 'linear',
              x: 0,
              y: 0,
              x2: 0,
              y2: 1,
              colorStops: [
                { offset: 0, color: 'rgba(79,70,229,0.22)' },
                { offset: 1, color: 'rgba(79,70,229,0.01)' },
              ],
            },
          },
        },
      ],
    }
    throughputChart.setOption(option, true)
  }

  if (diversionChart) {
    const current = run.value
    const option: EChartsOption = {
      grid: { left: 8, right: 12, top: 26, bottom: 6, containLabel: true },
      tooltip: {
        trigger: 'axis',
        axisPointer: { type: 'shadow' },
        backgroundColor: '#0f172a',
        borderWidth: 0,
        padding: [6, 9],
        textStyle: { color: '#f8fafc', fontSize: 10 },
        formatter: '{b}<br/><b>{c}</b> 行',
      },
      xAxis: {
        type: 'category',
        data: ['读取行数', '有效写入', '错误分流'],
        axisLine: { lineStyle: { color: '#e2e8f0' } },
        axisTick: { show: false },
        axisLabel: { color: '#64748b', fontSize: 9 },
      },
      yAxis: {
        type: 'value',
        minInterval: 1,
        splitLine: { lineStyle: { color: '#eef2f7' } },
        axisLabel: { color: '#94a3b8', fontSize: 9 },
      },
      series: [
        {
          type: 'bar',
          barWidth: 34,
          itemStyle: { borderRadius: [6, 6, 0, 0] },
          label: {
            show: true,
            position: 'top',
            color: '#475569',
            fontSize: 9,
            fontWeight: 700,
          },
          data: [
            { value: current?.read_rows ?? 0, itemStyle: { color: '#94a3b8' } },
            { value: current?.valid_write_rows ?? 0, itemStyle: { color: '#10b981' } },
            { value: current?.error_redirect_rows ?? 0, itemStyle: { color: '#ef4444' } },
          ],
        },
      ],
    }
    diversionChart.setOption(option, true)
  }
}

watch(executionDetail, async () => {
  await nextTick()
  initCharts()
  renderCharts()
})

// ------------------------------------------------------------------- lifecycle
onMounted(async () => {
  await Promise.all([loadPreparations(), loadExecutions()])
})

onBeforeUnmount(() => {
  stopPolling()
  resizeObserver?.disconnect()
  throughputChart?.dispose()
  diversionChart?.dispose()
  throughputChart = null
  diversionChart = null
})
</script>

<template>
  <div class="ops-page">
    <section class="ops-hero card">
      <div class="hero-copy">
        <p class="eyebrow">Runtime / Operations</p>
        <h2>运行中心与审批控制台</h2>
        <p class="hero-sub">
          四眼职责分离审批、Ed25519 单次令牌 Commit、实时运行时监督与可解释根因诊断。
          当前身份：<strong>{{ auth.displayName }}</strong>（{{ auth.roleLabel }}）。
        </p>
        <div class="hero-chips">
          <span class="badge badge-amber">SoD 硬约束</span>
          <span class="badge badge-brand">Ed25519 300s</span>
          <span class="badge badge-cyan">RuntimeSupervisor</span>
          <span class="badge badge-teal">Managed Rollback</span>
        </div>
      </div>
      <div class="hero-actions">
        <RouterLink to="/studio" class="btn">Pipeline Studio</RouterLink>
        <RouterLink to="/overview" class="btn">返回总览</RouterLink>
      </div>
    </section>

    <div v-if="notice" class="notice-banner" :class="`notice-${notice.tone}`">
      <svg viewBox="0 0 20 20" aria-hidden="true">
        <path d="m5 10.5 3 3 7-7" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" />
      </svg>
      <span>{{ notice.text }}</span>
      <button type="button" aria-label="关闭提示" @click="notice = null">×</button>
    </div>

    <div v-if="actionError" class="alert alert-danger">
      <svg viewBox="0 0 20 20" aria-hidden="true">
        <path d="M10 6v5m0 3h.01M10 2.5 18 17H2L10 2.5Z" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" />
      </svg>
      <span>{{ actionError }}</span>
    </div>

    <div class="ops-kpis">
      <article class="ops-kpi card">
        <span>待四眼审批</span>
        <strong>{{ pendingPrepCount }}</strong>
        <small>准备单待 Checker 1 / Checker 2 独立决策</small>
      </article>
      <article class="ops-kpi card">
        <span>双槽已通过</span>
        <strong>{{ fullyApprovedCount }}</strong>
        <small>等待 OPERATOR Commit 签发单次令牌</small>
      </article>
      <article class="ops-kpi card">
        <span>运行中作业</span>
        <strong>{{ activeExecutionCount }}</strong>
        <small>每 3 秒轮询运行详情与吞吐指标</small>
      </article>
      <article class="ops-kpi card">
        <span>当前执行拒绝率</span>
        <strong :class="{ 'kpi-danger': rejectionPct > maxRejectionPct }">
          {{ run ? formatPercent(rejectionPct) : '—' }}
        </strong>
        <small>阈值 {{ formatPercent(maxRejectionPct) }} · 超限触发硬中断</small>
      </article>
    </div>

    <!-- ============================== 审批区 ============================== -->
    <section class="console-section">
      <header class="console-head">
        <div>
          <p class="eyebrow">Four-Eyes Approval</p>
          <h2 class="section-title">准备单与四眼审批</h2>
          <p class="section-sub">准备单冻结事实、PDP 风险、预算配额与双槽独立审批</p>
        </div>
        <button type="button" class="btn btn-sm" :disabled="prepLoading" @click="loadPreparations()">
          <svg :class="{ spin: prepLoading }" viewBox="0 0 24 24" aria-hidden="true">
            <path d="M20 11a8 8 0 1 0-2.3 5.7M20 5v6h-6" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" />
          </svg>
          刷新准备单
        </button>
      </header>

      <div v-if="prepError" class="alert alert-danger">
        <svg viewBox="0 0 20 20" aria-hidden="true">
          <path d="M10 6v5m0 3h.01M10 2.5 18 17H2L10 2.5Z" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" />
        </svg>
        <span>{{ prepError }}（Harness API 由 T4.5 交付，若尚未挂载请稍后刷新）</span>
      </div>

      <div class="console-grid">
        <aside class="queue-card card">
          <header class="queue-head">
            <strong>准备单队列</strong>
            <span class="badge badge-outline">{{ preparations.length }}</span>
          </header>
          <div v-if="prepLoading" class="queue-loading">
            <span class="mini-spinner" /> 正在加载准备单…
          </div>
          <div v-else-if="preparations.length === 0" class="queue-empty">
            <strong>暂无准备单</strong>
            <p>在 Pipeline Studio 冻结版本后提交 Prepare，准备单会出现在这里。</p>
            <RouterLink to="/studio" class="btn btn-sm">前往 Studio</RouterLink>
          </div>
          <div v-else class="queue-list">
            <button
              v-for="item in preparations"
              :key="item.id"
              type="button"
              class="queue-item"
              :class="{ active: selectedPrepId === item.id }"
              @click="selectPreparation(item.id)"
            >
              <div class="queue-item-top">
                <span class="badge" :class="riskMeta(item.pdp_risk_level).badge">
                  {{ riskMeta(item.pdp_risk_level).label }}
                </span>
                <span class="badge" :class="prepStatusMeta(item.status).badge">
                  {{ prepStatusMeta(item.status).label }}
                </span>
              </div>
              <strong class="queue-id">{{ shortId(item.id) }}</strong>
              <span class="queue-meta">
                Maker {{ shortId(item.maker_id) }} · {{ item.environment }} ·
                {{ item.approval_slots.length }} 槽位
              </span>
              <span class="queue-expire">
                {{ new Date(item.expires_at).toLocaleString('zh-CN', { hour12: false }) }}
              </span>
            </button>
          </div>
        </aside>

        <div class="prep-main">
          <PreparationApprovalCard
            v-if="selectedPreparation"
            :preparation="selectedPreparation"
            :current-role="currentRole"
            :approval-busy-slot="approvalBusySlot"
            :commit-busy="commitBusy"
            :sod-error="sodError"
            @approve="handleApprove"
            @commit="handleCommit"
          />
          <div v-else class="card empty-state prep-empty">
            <span class="empty-glyph">
              <svg viewBox="0 0 24 24" aria-hidden="true">
                <path d="M4 5h16v14H4zM8 9h8M8 13h5" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" />
              </svg>
            </span>
            <strong>请选择一张准备单</strong>
            <p>左侧队列展示当前租户的全部 Preparation，选择后可查看冻结事实与审批槽位。</p>
          </div>

          <div v-if="commitResult" class="commit-result card">
            <header>
              <span class="badge badge-brand">COMMIT SUCCEEDED</span>
              <span class="capability-ttl">Ed25519 单次令牌 · 300s TTL</span>
            </header>
            <div class="commit-grid">
              <div>
                <span>execution_run_id</span>
                <code>{{ commitResult.execution_run_id }}</code>
              </div>
              <div>
                <span>capability_jti</span>
                <code>{{ commitResult.capability_jti }}</code>
              </div>
              <div>
                <span>outbox_event_id</span>
                <code>{{ commitResult.outbox_event_id }}</code>
              </div>
              <div>
                <span>ledger_hash</span>
                <code>{{ commitResult.ledger_hash }}</code>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>

    <!-- ============================== 执行区 ============================== -->
    <section ref="executionSection" class="console-section">
      <header class="console-head">
        <div>
          <p class="eyebrow">Runtime Supervision</p>
          <h2 class="section-title">执行监控与质量诊断</h2>
          <p class="section-sub">状态步进、吞吐曲线、有效 / 错误分流、错误码分布与受管回滚</p>
        </div>
        <div class="console-head-actions">
          <span v-if="polling" class="polling-chip"><span class="polling-dot" /> 实时轮询 3s</span>
          <button type="button" class="btn btn-sm" :disabled="executionsLoading" @click="loadExecutions()">
            刷新运行
          </button>
        </div>
      </header>

      <div v-if="executionsError" class="alert alert-danger">
        <svg viewBox="0 0 20 20" aria-hidden="true">
          <path d="M10 6v5m0 3h.01M10 2.5 18 17H2L10 2.5Z" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" />
        </svg>
        <span>{{ executionsError }}（Executions API 由 T5.4 交付，若尚未挂载请稍后刷新）</span>
      </div>

      <div class="console-grid">
        <aside class="queue-card card">
          <header class="queue-head">
            <strong>运行实例</strong>
            <span class="badge badge-outline">{{ executions.length }}</span>
          </header>
          <div v-if="executionsLoading" class="queue-loading">
            <span class="mini-spinner" /> 正在加载运行列表…
          </div>
          <div v-else-if="executions.length === 0" class="queue-empty">
            <strong>暂无运行实例</strong>
            <p>双槽审批通过并由 Operator Commit 后，ExecutionRun 会自动出现在这里。</p>
          </div>
          <div v-else class="queue-list">
            <button
              v-for="item in executions"
              :key="item.id"
              type="button"
              class="queue-item run-item"
              :class="{ active: selectedRunId === item.id }"
              @click="selectExecution(item.id)"
            >
              <div class="queue-item-top">
                <span class="badge" :class="STATUS_META[item.status].badge">
                  {{ STATUS_META[item.status].label }}
                </span>
                <span class="run-id">{{ shortId(item.id) }}</span>
              </div>
              <strong class="run-title">
                {{ item.pipeline_name || `Run ${shortId(item.id)}` }}
              </strong>
              <span class="queue-meta">
                版本 {{ item.version_sha256 ? `${item.version_sha256.slice(0, 10)}…` : '—' }} ·
                有效 {{ formatNumber(item.valid_write_rows) }} · 错误
                {{ formatNumber(item.error_redirect_rows) }}
              </span>
              <span class="queue-expire">
                拒绝率 {{ formatPercent(toNumber(item.rejection_rate) * 100) }}
              </span>
            </button>
          </div>
        </aside>

        <div class="exec-main">
          <div v-if="detailLoading && !executionDetail" class="card exec-loading">
            <span class="mini-spinner" /> 正在加载运行详情…
          </div>

          <div v-else-if="!executionDetail" class="card empty-state exec-empty">
            <span class="empty-glyph">
              <svg viewBox="0 0 24 24" aria-hidden="true">
                <path d="M12 8v4l3 2M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0z" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" />
              </svg>
            </span>
            <strong>请选择一次运行实例</strong>
            <p>运行详情将展示实时指标、质量报告、错误码分布与根因诊断。</p>
          </div>

          <template v-else>
            <div class="exec-header card">
              <div class="exec-title">
                <span class="exec-status-dot" :style="{ background: statusMeta.color }" />
                <div>
                  <h3>
                    {{ run?.pipeline_name || `ExecutionRun ${shortId(run?.id)}` }}
                  </h3>
                  <p>
                    <code>{{ shortId(run?.id) }}</code> ·
                    版本 <code>{{ run?.version_sha256?.slice(0, 10) || shortId(run?.pipeline_version_id) }}</code> ·
                    Operator <code>{{ shortId(run?.operator_id) }}</code>
                  </p>
                </div>
              </div>
              <div class="exec-actions">
                <span class="badge" :class="statusMeta.badge">{{ statusMeta.label }}</span>
                <button
                  v-if="canAbort"
                  type="button"
                  class="btn btn-sm btn-danger-outline"
                  :disabled="aborting"
                  @click="abortRun"
                >
                  {{ aborting ? '中断中…' : '人工紧急中断' }}
                </button>
                <button
                  type="button"
                  class="btn btn-sm"
                  :disabled="detailLoading"
                  @click="refreshExecution(selectedRunId)"
                >
                  刷新
                </button>
              </div>
            </div>

            <div v-if="detailError" class="alert alert-danger">
              <span>{{ detailError }}</span>
            </div>

            <!-- stepper -->
            <div class="stepper card">
              <ol class="step-list">
                <li
                  v-for="step in stepper"
                  :key="step.status"
                  class="step-item"
                  :class="`step-${step.state}`"
                >
                  <span class="step-dot">
                    <svg v-if="step.state === 'done'" viewBox="0 0 20 20" aria-hidden="true">
                      <path d="m5 10.5 3 3 7-7" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" />
                    </svg>
                    <svg v-else-if="step.state === 'failed'" viewBox="0 0 20 20" aria-hidden="true">
                      <path d="m6 6 8 8m0-8-8 8" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" />
                    </svg>
                    <span v-else>{{ step.index + 1 }}</span>
                  </span>
                  <div class="step-copy">
                    <strong>{{ step.label }}</strong>
                    <span>{{ step.detail }}</span>
                  </div>
                </li>
              </ol>
              <div v-if="branchState" class="branch-step" :class="`branch-${branchState.tone}`">
                <span class="branch-arrow">↳</span>
                <strong>{{ branchState.label }}</strong>
                <span>{{ branchState.detail }}</span>
              </div>
            </div>

            <!-- metrics -->
            <div class="metrics-grid">
              <article class="metric card">
                <span>读取行数</span>
                <strong>{{ formatNumber(run?.read_rows) }}</strong>
                <small>read_rows</small>
              </article>
              <article class="metric card">
                <span>有效写入</span>
                <strong class="metric-green">{{ formatNumber(run?.valid_write_rows) }}</strong>
                <small>valid_write_rows</small>
              </article>
              <article class="metric card">
                <span>错误分流</span>
                <strong class="metric-red">{{ formatNumber(run?.error_redirect_rows) }}</strong>
                <small>error_redirect_rows</small>
              </article>
              <article class="metric card">
                <span>拒绝率</span>
                <strong :class="{ 'metric-red': rejectionPct > maxRejectionPct }">
                  {{ formatPercent(rejectionPct) }}
                </strong>
                <small>阈值 {{ formatPercent(maxRejectionPct) }}</small>
              </article>
              <article class="metric card">
                <span>输出放大比</span>
                <strong>{{ amplification ? `${amplification.toFixed(2)}x` : '—' }}</strong>
                <small>amplification_ratio</small>
              </article>
              <article class="metric card">
                <span>平均吞吐</span>
                <strong>{{ throughput ? formatNumber(Math.round(throughput)) : '—' }}</strong>
                <small>rows/s</small>
              </article>
              <article class="metric card">
                <span>写入字节</span>
                <strong>{{ formatBytes(run?.write_bytes) }}</strong>
                <small>write_bytes</small>
              </article>
              <article class="metric card">
                <span>执行时长</span>
                <strong>{{ durationText }}</strong>
                <small>{{ run?.engine_job_id || 'engine job —' }}</small>
              </article>
            </div>

            <!-- charts -->
            <div class="chart-grid">
              <article class="card chart-card">
                <header class="chart-head">
                  <div>
                    <h3>实时吞吐量</h3>
                    <p>本地轮询采样 · {{ throughputHistory.length }} 点</p>
                  </div>
                  <span class="badge badge-brand">rows/s</span>
                </header>
                <div ref="throughputEl" class="chart-canvas" role="img" aria-label="实时吞吐量曲线" />
              </article>
              <article class="card chart-card">
                <header class="chart-head">
                  <div>
                    <h3>有效 / 错误分流</h3>
                    <p>读取 vs 影子表写入 vs 错误表</p>
                  </div>
                  <span class="badge badge-green">{{ formatPercent(100 - rejectionPct) }} 有效</span>
                </header>
                <div ref="diversionEl" class="chart-canvas" role="img" aria-label="有效与错误分流行数对比图" />
              </article>
            </div>

            <!-- table counts -->
            <div class="table-counts">
              <div class="count-card card">
                <span>正式表行数</span>
                <strong>{{ formatNumber(executionDetail?.target_table_row_count) }}</strong>
              </div>
              <div class="count-card card">
                <span>影子表行数</span>
                <strong>{{ formatNumber(executionDetail?.shadow_table_row_count) }}</strong>
              </div>
              <div class="count-card card">
                <span>错误表行数</span>
                <strong class="metric-red">{{ formatNumber(executionDetail?.error_table_row_count) }}</strong>
              </div>
              <div class="count-card card">
                <span>原子 Swap</span>
                <strong>{{ quality?.swap_executed ? '已执行' : '未执行' }}</strong>
              </div>
            </div>

            <!-- quality -->
            <div class="quality-grid">
              <section class="card panel">
                <header class="panel-head">
                  <h3>错误码分布</h3>
                  <span class="badge badge-outline">{{ errorCodes.length }} 类</span>
                </header>
                <div v-if="errorCodes.length === 0" class="panel-empty">暂无错误分流记录</div>
                <table v-else class="data-table">
                  <thead>
                    <tr>
                      <th>ErrorCode</th>
                      <th>行数</th>
                      <th>占比</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr v-for="row in errorCodes" :key="row.code">
                      <td><code class="error-code">{{ row.code }}</code></td>
                      <td>{{ formatNumber(row.count) }}</td>
                      <td>
                        <div class="pct-cell">
                          <span class="pct-bar"><i :style="{ width: `${row.pct}%` }" /></span>
                          <span>{{ row.pct.toFixed(1) }}%</span>
                        </div>
                      </td>
                    </tr>
                  </tbody>
                </table>
              </section>

              <section class="card panel">
                <header class="panel-head">
                  <h3>脱敏违规样本</h3>
                  <span class="badge badge-amber">已脱敏</span>
                </header>
                <div v-if="sampleRows.length === 0" class="panel-empty">暂无违规样本</div>
                <div v-else class="data-table-wrap sample-wrap">
                  <table class="data-table sample-table">
                    <thead>
                      <tr>
                        <th v-for="column in sampleColumns" :key="column">{{ column }}</th>
                      </tr>
                    </thead>
                    <tbody>
                      <tr v-for="(row, index) in sampleRows" :key="index">
                        <td
                          v-for="column in sampleColumns"
                          :key="column"
                          :class="{ 'cell-masked': isMasked(row[column]) }"
                        >
                          <mark v-if="isMasked(row[column])" class="masked">
                            {{ cellText(row[column]) }}
                          </mark>
                          <span v-else>{{ cellText(row[column]) }}</span>
                        </td>
                      </tr>
                    </tbody>
                  </table>
                </div>
              </section>
            </div>

            <!-- root cause -->
            <section v-if="showDiagnosis" class="root-cause">
              <header class="root-head">
                <span class="root-icon">
                  <svg viewBox="0 0 24 24" aria-hidden="true">
                    <path d="M12 9v4m0 4h.01M10.3 3.9 2.6 17.2A2 2 0 0 0 4.3 20h15.4a2 2 0 0 0 1.7-2.8L13.7 3.9a2 2 0 0 0-3.4 0Z" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" />
                  </svg>
                </span>
                <div>
                  <p class="root-kicker">Root Cause Diagnosis</p>
                  <h3>可解释根因诊断</h3>
                  <p class="root-sub">
                    {{
                      diagnosis?.summary_zh ||
                      '运行时监督触发硬中断，禁止进入原子 Swap；请检查错误码分布与违规样本。'
                    }}
                  </p>
                </div>
                <span class="badge badge-red">
                  {{ diagnosis?.breach_type || run?.status }}
                </span>
              </header>

              <div class="root-grid">
                <div class="root-metric">
                  <span>实际拒绝率</span>
                  <strong>{{ formatPercent(toNumber(diagnosis?.rejection_rate_actual) * 100) }}</strong>
                  <small>阈值 {{ formatPercent(toNumber(diagnosis?.threshold_limit) * 100) }}</small>
                </div>
                <div class="root-metric">
                  <span>主导错误码</span>
                  <strong class="error-code">{{ diagnosis?.dominant_error_code || '—' }}</strong>
                  <small>来自错误表聚合</small>
                </div>
                <div class="root-metric">
                  <span>违规列</span>
                  <strong>{{ diagnosis?.violated_column || '—' }}</strong>
                  <small>质量契约定位</small>
                </div>
                <div class="root-metric">
                  <span>受影响行数</span>
                  <strong>
                    {{ formatNumber(diagnosis?.total_error_rows ?? run?.error_redirect_rows) }}
                  </strong>
                  <small>error_redirect_rows</small>
                </div>
              </div>

              <div v-if="diagnosis?.engine_error" class="root-engine-error">
                <span class="root-suggestion-label">引擎异常（已脱敏）</span>
                <code>{{ diagnosis.engine_error }}</code>
              </div>

              <div v-if="diagnosis?.remediation_suggestions?.length" class="root-suggestions">
                <span class="root-suggestion-label">修复建议</span>
                <ul>
                  <li v-for="(suggestion, index) in diagnosis.remediation_suggestions" :key="index">
                    {{ suggestion }}
                  </li>
                </ul>
              </div>

              <div v-if="diagnosis?.sample_corrupted_values_masked?.length" class="root-samples">
                <span class="root-suggestion-label">样本已脱敏</span>
                <div class="sample-chips">
                  <code
                    v-for="(sample, index) in diagnosis.sample_corrupted_values_masked.slice(0, 6)"
                    :key="index"
                  >
                    {{ cellText(sample) }}
                  </code>
                </div>
              </div>

              <footer class="root-actions">
                <div class="root-action-copy">
                  <strong>受管回滚 · 清理影子表脏数据</strong>
                  <p>
                    {{
                      canRollback
                        ? '当前为 OPERATOR，可签发一次 rollback Capability 并执行受管回滚。'
                        : currentRole !== 'OPERATOR'
                          ? '仅系统操作员 Dave（OPERATOR）可触发受管回滚。'
                          : '当前状态不满足回滚条件（需 ABORTED_BY_SUPERVISOR / FAILED_ENGINE）。'
                    }}
                  </p>
                </div>
                <button
                  type="button"
                  class="btn rollback-button"
                  :disabled="!canRollback"
                  @click="rollbackRun"
                >
                  <span v-if="rollingBack" class="mini-spinner" />
                  {{ rollingBack ? '回滚中…' : '一键触发受管回滚' }}
                </button>
              </footer>
            </section>
          </template>
        </div>
      </div>
    </section>
  </div>
</template>

<style scoped>
.ops-page {
  display: flex;
  flex-direction: column;
  gap: 13px;
}

.ops-hero {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 22px;
  padding: 20px 22px;
  background: linear-gradient(120deg, #ffffff 0%, #fffdf8 55%, #fff8ec 100%);
}

.hero-copy {
  max-width: 880px;
}

.ops-hero h2 {
  margin: 0 0 5px;
  font-size: 20px;
  font-weight: 800;
  letter-spacing: -0.02em;
  color: var(--ink-900);
}

.hero-sub {
  margin: 0;
  font-size: 12px;
  line-height: 1.65;
  color: var(--slate-600);
}

.hero-sub strong {
  color: var(--amber);
}

.hero-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 5px;
  margin-top: 10px;
}

.hero-actions {
  display: flex;
  gap: 8px;
  flex: none;
  padding-top: 4px;
}

.notice-banner {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 9px 12px;
  border-radius: 9px;
  border: 1px solid #bbf7d0;
  background: #f0fdf4;
  color: #15803d;
  font-size: 11px;
  font-weight: 600;
}

.notice-banner svg {
  width: 15px;
  height: 15px;
  flex: none;
}

.notice-banner button {
  margin-left: auto;
  border: none;
  background: transparent;
  color: inherit;
  font-size: 16px;
  cursor: pointer;
}

.ops-kpis {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 10px;
}

.ops-kpi {
  display: flex;
  flex-direction: column;
  gap: 1px;
  padding: 11px 13px;
}

.ops-kpi > span {
  font-size: 8.5px;
  font-weight: 700;
  letter-spacing: 0.06em;
  text-transform: uppercase;
  color: var(--slate-400);
}

.ops-kpi strong {
  font-size: 22px;
  font-weight: 800;
  letter-spacing: -0.03em;
  color: var(--ink-900);
  font-variant-numeric: tabular-nums;
}

.ops-kpi strong.kpi-danger {
  color: var(--red);
}

.ops-kpi small {
  font-size: 8.5px;
  line-height: 1.4;
  color: var(--slate-500);
}

.console-section {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.console-head {
  display: flex;
  align-items: flex-end;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
}

.console-head-actions {
  display: flex;
  align-items: center;
  gap: 6px;
}

.polling-chip {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 3px 8px;
  border-radius: 999px;
  background: #ecfdf5;
  border: 1px solid #d1fae5;
  color: #047857;
  font-size: 8.5px;
  font-weight: 700;
}

.polling-dot {
  width: 5px;
  height: 5px;
  border-radius: 50%;
  background: #22c55e;
  animation: ops-pulse 1.2s ease-in-out infinite;
}

.console-grid {
  display: grid;
  grid-template-columns: 280px minmax(0, 1fr);
  gap: 10px;
  align-items: start;
}

.queue-card {
  overflow: hidden;
}

.queue-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 9px 11px;
  border-bottom: 1px solid var(--border);
  background: var(--slate-50);
}

.queue-head strong {
  font-size: 10px;
  font-weight: 800;
  color: var(--ink-800);
}

.queue-loading,
.queue-empty {
  display: flex;
  flex-direction: column;
  gap: 5px;
  padding: 16px 12px;
  font-size: 9.5px;
  color: var(--slate-500);
}

.queue-loading {
  flex-direction: row;
  align-items: center;
}

.queue-empty strong {
  font-size: 10.5px;
  color: var(--ink-800);
}

.queue-empty p {
  margin: 0;
  font-size: 9px;
  line-height: 1.45;
}

.queue-list {
  display: flex;
  flex-direction: column;
  max-height: 660px;
  overflow-y: auto;
}

.queue-item {
  display: flex;
  flex-direction: column;
  gap: 2px;
  padding: 8px 10px;
  border: none;
  border-bottom: 1px solid var(--slate-100);
  background: transparent;
  text-align: left;
  cursor: pointer;
  transition: background 0.14s ease;
}

.queue-item:hover {
  background: #fafbff;
}

.queue-item.active {
  background: var(--brand-soft);
  box-shadow: inset 3px 0 0 var(--brand);
}

.queue-item-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 5px;
}

.queue-id {
  font-family: var(--font-mono);
  font-size: 9px;
  color: var(--slate-600);
}

.queue-meta,
.queue-expire {
  overflow: hidden;
  font-size: 8px;
  color: var(--slate-500);
  text-overflow: ellipsis;
  white-space: nowrap;
}

.queue-expire {
  font-family: var(--font-mono);
  color: var(--slate-400);
}

.run-id {
  margin-left: auto;
  font-family: var(--font-mono);
  font-size: 8px;
  color: var(--slate-400);
}

.run-title {
  overflow: hidden;
  font-size: 9.5px;
  color: var(--ink-800);
  text-overflow: ellipsis;
  white-space: nowrap;
}

.prep-main,
.exec-main {
  display: flex;
  flex-direction: column;
  gap: 9px;
  min-width: 0;
}

.prep-empty,
.exec-empty {
  padding: 55px 18px;
}

.commit-result {
  padding: 11px 13px;
  border-color: #dbe2ff;
  background: linear-gradient(120deg, #f8faff, #f5f3ff);
}

.commit-result header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}

.capability-ttl {
  font-family: var(--font-mono);
  font-size: 8px;
  color: var(--brand-600);
}

.commit-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 6px;
  margin-top: 8px;
}

.commit-grid > div {
  display: flex;
  flex-direction: column;
  gap: 1px;
  min-width: 0;
}

.commit-grid span {
  font-size: 7.5px;
  font-weight: 700;
  letter-spacing: 0.04em;
  text-transform: uppercase;
  color: var(--slate-400);
}

.commit-grid code {
  overflow: hidden;
  font-size: 8.5px;
  color: var(--brand-600);
  text-overflow: ellipsis;
  white-space: nowrap;
}

.exec-loading {
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 8px;
  padding: 60px 18px;
  font-size: 10px;
  color: var(--slate-500);
}

.exec-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
  padding: 11px 13px;
}

.exec-title {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
}

.exec-status-dot {
  width: 8px;
  height: 8px;
  flex: none;
  border-radius: 50%;
  box-shadow: 0 0 0 3px rgba(79, 70, 229, 0.12);
}

.exec-title h3 {
  margin: 0;
  font-size: 12px;
  font-weight: 800;
  color: var(--ink-900);
}

.exec-title p {
  margin: 1px 0 0;
  font-size: 8.5px;
  color: var(--slate-500);
}

.exec-title code {
  font-size: 8px;
  color: var(--brand-600);
}

.exec-actions {
  display: flex;
  align-items: center;
  gap: 5px;
  flex-wrap: wrap;
}

.btn-danger-outline {
  border-color: #fecaca;
  color: #b91c1c;
}

.btn-danger-outline:hover:not(:disabled) {
  border-color: #f87171;
  background: #fef2f2;
  color: #991b1b;
}

/* stepper */
.stepper {
  padding: 11px 13px;
}

.step-list {
  display: flex;
  align-items: flex-start;
  gap: 0;
  margin: 0;
  padding: 0;
  list-style: none;
  overflow-x: auto;
}

.step-item {
  position: relative;
  display: flex;
  align-items: flex-start;
  gap: 6px;
  flex: 1;
  min-width: 120px;
  padding-right: 12px;
}

.step-item::after {
  content: '';
  position: absolute;
  top: 11px;
  right: 4px;
  width: 10px;
  height: 1px;
  background: var(--slate-200);
}

.step-item:last-child::after {
  display: none;
}

.step-dot {
  display: grid;
  place-items: center;
  width: 22px;
  height: 22px;
  flex: none;
  border-radius: 50%;
  border: 1px solid var(--slate-200);
  background: #fff;
  color: var(--slate-400);
  font-family: var(--font-mono);
  font-size: 8px;
  font-weight: 800;
}

.step-dot svg {
  width: 12px;
  height: 12px;
}

.step-done .step-dot {
  border-color: #bbf7d0;
  background: #dcfce7;
  color: #15803d;
}

.step-active .step-dot {
  border-color: #c7d2fe;
  background: var(--brand);
  color: #fff;
  box-shadow: 0 0 0 3px rgba(79, 70, 229, 0.14);
}

.step-failed .step-dot {
  border-color: #fecaca;
  background: #fee2e2;
  color: #b91c1c;
}

.step-copy {
  display: flex;
  flex-direction: column;
  min-width: 0;
}

.step-copy strong {
  font-family: var(--font-mono);
  font-size: 7.5px;
  color: var(--slate-500);
  white-space: nowrap;
}

.step-copy span {
  overflow: hidden;
  font-size: 7.5px;
  color: var(--slate-400);
  text-overflow: ellipsis;
  white-space: nowrap;
}

.step-done .step-copy strong {
  color: #15803d;
}

.step-active .step-copy strong {
  color: var(--brand-600);
}

.step-failed .step-copy strong {
  color: #b91c1c;
}

.branch-step {
  display: flex;
  align-items: center;
  gap: 6px;
  margin-top: 8px;
  padding: 5px 8px;
  border-radius: 7px;
  font-size: 8.5px;
}

.branch-danger {
  background: #fef2f2;
  border: 1px solid #fecaca;
  color: #b91c1c;
}

.branch-warning {
  background: #fffbeb;
  border: 1px solid #fde68a;
  color: #b45309;
}

.branch-neutral {
  background: var(--slate-50);
  border: 1px solid var(--slate-200);
  color: var(--slate-600);
}

.branch-arrow {
  font-family: var(--font-mono);
  font-size: 11px;
}

.branch-step strong {
  font-family: var(--font-mono);
  font-size: 8px;
}

/* metrics */
.metrics-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 7px;
}

.metric {
  display: flex;
  flex-direction: column;
  gap: 1px;
  padding: 8px 10px;
}

.metric > span {
  font-size: 7.5px;
  font-weight: 700;
  letter-spacing: 0.05em;
  text-transform: uppercase;
  color: var(--slate-400);
}

.metric strong {
  font-size: 16px;
  font-weight: 800;
  letter-spacing: -0.02em;
  color: var(--ink-900);
  font-variant-numeric: tabular-nums;
}

.metric small {
  overflow: hidden;
  font-family: var(--font-mono);
  font-size: 7.5px;
  color: var(--slate-400);
  text-overflow: ellipsis;
  white-space: nowrap;
}

.metric-green {
  color: #15803d !important;
}

.metric-red {
  color: var(--red) !important;
}

/* charts */
.chart-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 8px;
}

.chart-card {
  padding: 9px 11px 5px;
}

.chart-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 8px;
}

.chart-head h3 {
  margin: 0;
  font-size: 10px;
  font-weight: 800;
  color: var(--ink-900);
}

.chart-head p {
  margin: 1px 0 0;
  font-size: 8px;
  color: var(--slate-400);
}

.chart-canvas {
  width: 100%;
  height: 190px;
}

.table-counts {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 7px;
}

.count-card {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 8px 10px;
}

.count-card span {
  font-size: 8.5px;
  color: var(--slate-500);
}

.count-card strong {
  font-size: 13px;
  font-weight: 800;
  color: var(--ink-900);
  font-variant-numeric: tabular-nums;
}

/* quality */
.quality-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 8px;
}

.panel {
  padding: 10px 11px;
  min-width: 0;
}

.panel-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin-bottom: 7px;
}

.panel-head h3 {
  margin: 0;
  font-size: 10px;
  font-weight: 800;
  color: var(--ink-900);
}

.panel-empty {
  padding: 18px 8px;
  text-align: center;
  font-size: 9px;
  color: var(--slate-400);
}

.error-code {
  font-family: var(--font-mono);
  font-size: 8.5px;
  font-weight: 700;
  color: #b91c1c;
  background: #fef2f2;
  border-radius: 3px;
  padding: 0 4px;
}

.pct-cell {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 110px;
}

.pct-bar {
  flex: 1;
  height: 5px;
  border-radius: 999px;
  background: var(--slate-100);
  overflow: hidden;
}

.pct-bar i {
  display: block;
  height: 100%;
  border-radius: 999px;
  background: linear-gradient(90deg, #f87171, #dc2626);
}

.pct-cell > span:last-child {
  font-family: var(--font-mono);
  font-size: 8px;
  color: var(--slate-500);
  width: 38px;
  text-align: right;
}

.sample-wrap {
  max-height: 190px;
  border: none;
}

.sample-table {
  width: max-content;
  min-width: 100%;
}

.sample-table td,
.sample-table th {
  font-size: 8px;
  padding: 5px 7px;
  white-space: nowrap;
}

.cell-masked {
  background: #fffbeb;
}

/* root cause */
.root-cause {
  padding: 13px 14px;
  border: 1.5px solid #fca5a5;
  border-radius: 12px;
  background: linear-gradient(150deg, #fff7f7, #fff1f2);
  box-shadow: 0 12px 28px -24px rgba(185, 28, 28, 0.7);
}

.root-head {
  display: flex;
  align-items: flex-start;
  gap: 9px;
}

.root-icon {
  display: grid;
  place-items: center;
  width: 30px;
  height: 30px;
  flex: none;
  border-radius: 8px;
  background: #fee2e2;
  color: #b91c1c;
}

.root-icon svg {
  width: 17px;
  height: 17px;
}

.root-head > div {
  flex: 1;
  min-width: 0;
}

.root-kicker {
  margin: 0;
  font-family: var(--font-mono);
  font-size: 7.5px;
  font-weight: 800;
  letter-spacing: 0.1em;
  text-transform: uppercase;
  color: #b91c1c;
}

.root-head h3 {
  margin: 0;
  font-size: 12.5px;
  font-weight: 800;
  color: #7f1d1d;
}

.root-sub {
  margin: 2px 0 0;
  font-size: 9px;
  line-height: 1.55;
  color: #991b1b;
}

.root-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 6px;
  margin-top: 10px;
}

.root-metric {
  display: flex;
  flex-direction: column;
  gap: 1px;
  padding: 7px 9px;
  border: 1px solid #fecaca;
  border-radius: 7px;
  background: #fff;
}

.root-metric > span {
  font-size: 7.5px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: #b91c1c;
}

.root-metric strong {
  overflow: hidden;
  font-size: 12px;
  font-weight: 800;
  color: #7f1d1d;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.root-metric small {
  font-size: 7.5px;
  color: #b91c1c;
}

.root-suggestions {
  margin-top: 8px;
  padding: 8px 9px;
  border: 1px solid #fecaca;
  border-radius: 7px;
  background: rgba(255, 255, 255, 0.7);
}

.root-engine-error {
  margin-top: 8px;
  padding: 8px 9px;
  border: 1px solid #fecaca;
  border-radius: 7px;
  background: #fff;
}

.root-engine-error code {
  display: block;
  max-height: 90px;
  margin-top: 3px;
  overflow: auto;
  font-family: var(--font-mono);
  font-size: 8px;
  line-height: 1.45;
  color: #7f1d1d;
  word-break: break-all;
}

.root-suggestion-label {
  font-size: 7.5px;
  font-weight: 800;
  letter-spacing: 0.06em;
  text-transform: uppercase;
  color: #b91c1c;
}

.root-suggestions ul {
  display: grid;
  gap: 2px;
  margin: 4px 0 0;
  padding-left: 13px;
}

.root-suggestions li {
  font-size: 8.5px;
  line-height: 1.45;
  color: #7f1d1d;
}

.root-samples {
  margin-top: 7px;
}

.sample-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 4px;
  margin-top: 4px;
}

.sample-chips code {
  padding: 2px 5px;
  border: 1px solid #fecaca;
  border-radius: 4px;
  background: #fff;
  font-family: var(--font-mono);
  font-size: 8px;
  color: #b91c1c;
}

.root-actions {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
  margin-top: 10px;
  padding-top: 9px;
  border-top: 1px dashed #fecaca;
}

.root-action-copy strong {
  font-size: 9.5px;
  color: #7f1d1d;
}

.root-action-copy p {
  margin: 1px 0 0;
  font-size: 8px;
  color: #b91c1c;
}

.rollback-button {
  border-color: #b91c1c;
  background: #b91c1c;
  color: #fff;
}

.rollback-button:hover:not(:disabled) {
  border-color: #991b1b;
  background: #991b1b;
  color: #fff;
}

.mini-spinner {
  width: 11px;
  height: 11px;
  border: 2px solid #c7d2fe;
  border-top-color: var(--brand);
  border-radius: 50%;
  animation: ops-spin 0.8s linear infinite;
  flex: none;
}

.mini-spinner.light {
  border-color: rgba(255, 255, 255, 0.45);
  border-top-color: #fff;
}

@keyframes ops-spin {
  to {
    transform: rotate(360deg);
  }
}

@keyframes ops-pulse {
  0%,
  100% {
    opacity: 1;
  }
  50% {
    opacity: 0.3;
  }
}

@media (max-width: 1240px) {
  .console-grid {
    grid-template-columns: 240px minmax(0, 1fr);
  }

  .ops-kpis {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }

  .metrics-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

@media (max-width: 900px) {
  .console-grid {
    grid-template-columns: 1fr;
  }

  .queue-list {
    max-height: 260px;
  }

  .chart-grid,
  .quality-grid {
    grid-template-columns: 1fr;
  }

  .root-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }

  .ops-hero {
    flex-direction: column;
    gap: 12px;
  }
}

@media (max-width: 620px) {
  .ops-kpis,
  .metrics-grid,
  .table-counts,
  .root-grid,
  .commit-grid {
    grid-template-columns: 1fr;
  }

  .console-head {
    align-items: flex-start;
    flex-direction: column;
  }
}
</style>
