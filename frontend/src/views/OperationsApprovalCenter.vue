<script setup lang="ts">
import * as echarts from 'echarts'
import type { ECharts, EChartsOption } from 'echarts'
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { RouterLink, useRoute } from 'vue-router'
import {
  CircleCheck,
  CircleClose,
  Lock,
  Monitor,
  Refresh,
  Warning,
} from '@element-plus/icons-vue'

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
  type ExecutionLogEntry,
  type ExecutionStatus,
  type RootCauseDiagnosis,
} from '@/api/executions'
import { useAuthStore } from '@/stores/authStore'
import { tagType } from '@/utils/tags'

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
  VERIFYING_QUALITY: { label: '质量校验', badge: 'badge-brand', color: '#4f7bf0' },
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
const pausing = ref(false)
const logs = ref<ExecutionLogEntry[]>([])
const logsLoading = ref(false)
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

function mediumId(value: string | null | undefined): string {
  return value ? `${value.slice(0, 16)}${value.length > 16 ? '…' : ''}` : '—'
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
      (selectedPrepId.value || undefined) ??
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
      (selectedRunId.value || undefined) ??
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
  logs.value = []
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
    void loadLogs(detail.run.id)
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
  const series = detail.metrics_series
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

async function loadLogs(runId: string): Promise<void> {
  logsLoading.value = true
  try {
    logs.value = (await executionApi.logs(runId)).items
  } catch {
    logs.value = []
  } finally {
    logsLoading.value = false
  }
}

async function pauseRun(): Promise<void> {
  if (!run.value) return
  pausing.value = true
  try {
    await executionApi.pause(run.value.id)
    showNotice('info', '已请求暂停，执行将在当前批次边界暂停。')
    await refreshExecution(run.value.id)
  } catch (error) {
    detailError.value = describeApiError(error)
  } finally {
    pausing.value = false
  }
}

async function resumeRun(): Promise<void> {
  if (!run.value) return
  pausing.value = true
  try {
    await executionApi.resume(run.value.id)
    showNotice('success', '已恢复执行。')
    await refreshExecution(run.value.id)
  } catch (error) {
    detailError.value = describeApiError(error)
  } finally {
    pausing.value = false
  }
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
      grid: { left: 8, right: 14, top: 28, bottom: 6, containLabel: true },
      tooltip: {
        trigger: 'axis',
        backgroundColor: 'rgba(15, 23, 42, 0.92)',
        borderWidth: 0,
        padding: [6, 9],
        textStyle: { color: '#f8fafc', fontSize: 11 },
        formatter: '{b}<br/>吞吐 <b>{c}</b> rows/s',
      },
      xAxis: {
        type: 'category',
        boundaryGap: false,
        data: points.map((point) => point.label),
        axisLine: { lineStyle: { color: '#e2e8f0' } },
        axisTick: { show: false },
        axisLabel: { color: '#94a3b8', fontSize: 10, hideOverlap: true },
      },
      yAxis: {
        type: 'value',
        minInterval: 1,
        splitLine: { lineStyle: { color: '#eef2f7' } },
        axisLabel: { color: '#94a3b8', fontSize: 10 },
      },
      series: [
        {
          type: 'line',
          smooth: true,
          showSymbol: false,
          data: points.map((point) => point.throughput),
          lineStyle: { color: '#1d4ed8', width: 2.2 },
          itemStyle: { color: '#1d4ed8' },
          areaStyle: {
            color: {
              type: 'linear',
              x: 0,
              y: 0,
              x2: 0,
              y2: 1,
              colorStops: [
                { offset: 0, color: 'rgba(29,78,216,0.22)' },
                { offset: 1, color: 'rgba(29,78,216,0.01)' },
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
      grid: { left: 8, right: 12, top: 28, bottom: 6, containLabel: true },
      tooltip: {
        trigger: 'axis',
        axisPointer: { type: 'shadow' },
        backgroundColor: 'rgba(15, 23, 42, 0.92)',
        borderWidth: 0,
        padding: [6, 9],
        textStyle: { color: '#f8fafc', fontSize: 11 },
        formatter: '{b}<br/><b>{c}</b> 行',
      },
      xAxis: {
        type: 'category',
        data: ['读取行数', '有效写入', '错误分流'],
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
          barWidth: 36,
          itemStyle: { borderRadius: [6, 6, 0, 0] },
          label: {
            show: true,
            position: 'top',
            color: '#475569',
            fontSize: 10,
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
  <div class="page ops-page">
    <section class="page-hero">
      <div class="page-hero__body">
        <div class="page-hero__eyebrow">
          <el-icon><Monitor /></el-icon>
          <span>Runtime · Operations</span>
        </div>
        <h1>运行中心与审批控制台</h1>
        <p>
          四眼职责分离审批、Ed25519 单次令牌 Commit、实时运行时监督与可解释根因诊断。
          当前身份：<strong>{{ auth.displayName }}</strong>（{{ auth.roleLabel }}）。
        </p>
        <div class="hero-tags">
          <el-tag size="small" type="warning" effect="plain" round>SoD 硬约束</el-tag>
          <el-tag size="small" effect="plain" round>Ed25519 300s</el-tag>
          <el-tag size="small" type="info" effect="plain" round>RuntimeSupervisor</el-tag>
          <el-tag size="small" type="success" effect="plain" round>Managed Rollback</el-tag>
        </div>
      </div>
      <div class="page-hero__actions">
        <RouterLink to="/studio">
          <el-button>Pipeline Studio</el-button>
        </RouterLink>
        <RouterLink to="/overview">
          <el-button>返回总览</el-button>
        </RouterLink>
      </div>
    </section>

    <el-alert
      v-if="notice"
      :type="notice.tone === 'success' ? 'success' : 'info'"
      show-icon
      :title="notice.text"
      @close="notice = null"
    />

    <el-alert
      v-if="actionError"
      type="error"
      show-icon
      :closable="false"
      :title="actionError"
    />

    <section class="metric-grid">
      <article class="metric-card" style="--metric-accent: #b45309; --metric-bg: #fffbeb">
        <div class="metric-card__top">
          <span class="metric-card__label">待四眼审批</span>
          <span class="metric-card__icon"><el-icon><Lock /></el-icon></span>
        </div>
        <strong class="metric-card__value">{{ pendingPrepCount }}</strong>
        <span class="metric-card__hint">准备单待 Checker 1 / Checker 2 独立决策</span>
      </article>
      <article class="metric-card" style="--metric-accent: #16a34a; --metric-bg: #ecfdf5">
        <div class="metric-card__top">
          <span class="metric-card__label">双槽已通过</span>
          <span class="metric-card__icon"><el-icon><CircleCheck /></el-icon></span>
        </div>
        <strong class="metric-card__value">{{ fullyApprovedCount }}</strong>
        <span class="metric-card__hint">等待 OPERATOR Commit 签发单次令牌</span>
      </article>
      <article class="metric-card" style="--metric-accent: #1d4ed8; --metric-bg: #eff4ff">
        <div class="metric-card__top">
          <span class="metric-card__label">运行中作业</span>
          <span class="metric-card__icon"><el-icon><Monitor /></el-icon></span>
        </div>
        <strong class="metric-card__value">{{ activeExecutionCount }}</strong>
        <span class="metric-card__hint">每 3 秒轮询运行详情与吞吐指标</span>
      </article>
      <article class="metric-card" style="--metric-accent: #dc2626; --metric-bg: #fef2f2">
        <div class="metric-card__top">
          <span class="metric-card__label">当前执行拒绝率</span>
          <span class="metric-card__icon"><el-icon><Warning /></el-icon></span>
        </div>
        <strong class="metric-card__value" :class="{ 'text-danger': rejectionPct > maxRejectionPct }">
          {{ run ? formatPercent(rejectionPct) : '—' }}
        </strong>
        <span class="metric-card__hint">阈值 {{ formatPercent(maxRejectionPct) }} · 超限触发硬中断</span>
      </article>
    </section>

    <!-- ============================== 审批区 ============================== -->
    <section>
      <div class="section-head">
        <div>
          <h2>准备单与四眼审批</h2>
          <p>准备单冻结事实、PDP 风险、预算配额与双槽独立审批</p>
        </div>
        <el-button size="small" :loading="prepLoading" @click="loadPreparations()">
          <el-icon><Refresh /></el-icon>
          刷新准备单
        </el-button>
      </div>

      <el-alert
        v-if="prepError"
        type="error"
        show-icon
        :closable="false"
        :title="`${prepError}（Harness API 由 T4.5 交付，若尚未挂载请稍后刷新）`"
      />

      <div class="console-grid">
        <el-card shadow="never" class="queue-card">
          <template #header>
            <div class="queue-head">
              <strong>准备单队列</strong>
              <el-tag size="small" effect="plain" round>{{ preparations.length }}</el-tag>
            </div>
          </template>
          <el-skeleton v-if="prepLoading" :rows="4" animated />
          <el-empty v-else-if="preparations.length === 0" description="暂无准备单" :image-size="64">
            <p class="queue-empty-hint">
              在 Pipeline Studio 冻结版本后提交 Prepare，准备单会出现在这里。
            </p>
            <RouterLink to="/studio">
              <el-button size="small">前往 Studio</el-button>
            </RouterLink>
          </el-empty>
          <div v-else class="queue-list">
            <button
              v-for="item in preparations"
              :key="item.id"
              type="button"
              class="queue-item"
              :class="{ active: selectedPrepId === item.id }"
              @click="selectPreparation(item.id)"
            >
              <div class="queue-item__top">
                <el-tag size="small" :type="tagType(riskMeta(item.pdp_risk_level).badge)" effect="plain" round>
                  {{ riskMeta(item.pdp_risk_level).label }}
                </el-tag>
                <el-tag
                  size="small"
                  :type="tagType(prepStatusMeta(item.status).badge)"
                  effect="plain"
                  round
                >
                  {{ prepStatusMeta(item.status).label }}
                </el-tag>
              </div>
              <strong class="queue-id">{{ mediumId(item.id) }}</strong>
              <span class="queue-meta">
                Maker {{ shortId(item.maker_id) }} · {{ item.environment }} ·
                {{ item.approval_slots.length }} 槽位
              </span>
              <span class="queue-expire">
                {{ new Date(item.expires_at).toLocaleString('zh-CN', { hour12: false }) }}
              </span>
            </button>
          </div>
        </el-card>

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
          <el-empty v-else description="请选择一张准备单" :image-size="72">
            <p class="queue-empty-hint">左侧队列展示当前租户的全部 Preparation，选择后可查看冻结事实与审批槽位。</p>
          </el-empty>

          <el-card v-if="commitResult" shadow="never" class="commit-result">
            <template #header>
              <div class="commit-result__head">
                <el-tag size="small" effect="plain" round>COMMIT SUCCEEDED</el-tag>
                <span class="commit-ttl">Ed25519 单次令牌 · 300s TTL</span>
              </div>
            </template>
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
          </el-card>
        </div>
      </div>
    </section>

    <!-- ============================== 执行区 ============================== -->
    <section ref="executionSection">
      <div class="section-head">
        <div>
          <h2>执行监控与质量诊断</h2>
          <p>状态步进、吞吐曲线、有效 / 错误分流、错误码分布与受管回滚</p>
        </div>
        <div class="section-actions">
          <el-tag v-if="polling" size="small" type="success" effect="plain" round>
            实时轮询 3s
          </el-tag>
          <el-button size="small" :loading="executionsLoading" @click="loadExecutions()">
            刷新运行
          </el-button>
        </div>
      </div>

      <el-alert
        v-if="executionsError"
        type="error"
        show-icon
        :closable="false"
        :title="`${executionsError}（Executions API 由 T5.4 交付，若尚未挂载请稍后刷新）`"
      />

      <div class="console-grid">
        <el-card shadow="never" class="queue-card">
          <template #header>
            <div class="queue-head">
              <strong>运行实例</strong>
              <el-tag size="small" effect="plain" round>{{ executions.length }}</el-tag>
            </div>
          </template>
          <el-skeleton v-if="executionsLoading" :rows="4" animated />
          <el-empty v-else-if="executions.length === 0" description="暂无运行实例" :image-size="64">
            <p class="queue-empty-hint">双槽审批通过并由 Operator Commit 后，ExecutionRun 会自动出现在这里。</p>
          </el-empty>
          <div v-else class="queue-list">
            <button
              v-for="item in executions"
              :key="item.id"
              type="button"
              class="queue-item"
              :class="{ active: selectedRunId === item.id }"
              @click="selectExecution(item.id)"
            >
              <div class="queue-item__top">
                <el-tag size="small" :type="tagType(STATUS_META[item.status].badge)" effect="plain" round>
                  {{ STATUS_META[item.status].label }}
                </el-tag>
                <span class="run-id">{{ shortId(item.id) }}</span>
              </div>
              <strong class="queue-id">{{ item.pipeline_name || `Run ${shortId(item.id)}` }}</strong>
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
        </el-card>

        <div class="exec-main">
          <el-card v-if="detailLoading && !executionDetail" shadow="never">
            <el-skeleton :rows="5" animated />
          </el-card>

          <el-empty v-else-if="!executionDetail" description="请选择一次运行实例" :image-size="72">
            <p class="queue-empty-hint">运行详情将展示实时指标、质量报告、错误码分布与根因诊断。</p>
          </el-empty>

          <template v-else>
            <el-card shadow="never" class="exec-header">
              <div class="exec-title">
                <span class="exec-status-dot" :style="{ background: statusMeta.color }" />
                <div>
                  <h3>{{ run?.pipeline_name || `ExecutionRun ${shortId(run?.id)}` }}</h3>
                  <p>
                    <code>{{ shortId(run?.id) }}</code> ·
                    版本 <code>{{ run?.version_sha256?.slice(0, 10) || shortId(run?.pipeline_version_id) }}</code> ·
                    Operator <code>{{ shortId(run?.operator_id) }}</code>
                  </p>
                </div>
              </div>
              <div class="exec-actions">
                <el-tag size="small" :type="tagType(statusMeta.badge)" effect="plain" round>
                  {{ statusMeta.label }}
                </el-tag>
                <el-tag v-if="run?.paused" size="small" type="warning" effect="plain" round>
                  已暂停
                </el-tag>
                <el-button
                  v-if="isActive && isOperator"
                  size="small"
                  :loading="pausing"
                  @click="run?.paused ? resumeRun() : pauseRun()"
                >
                  {{ run?.paused ? '恢复执行' : '暂停执行' }}
                </el-button>
                <el-button
                  v-if="canAbort"
                  size="small"
                  type="danger"
                  plain
                  :loading="aborting"
                  @click="abortRun"
                >
                  人工紧急中断
                </el-button>
                <el-button size="small" :loading="detailLoading" @click="refreshExecution(selectedRunId)">
                  刷新
                </el-button>
              </div>
            </el-card>

            <el-alert
              v-if="detailError"
              type="error"
              show-icon
              :closable="false"
              :title="detailError"
            />

            <!-- stepper -->
            <el-card shadow="never" class="stepper-card">
              <ol class="step-list">
                <li
                  v-for="step in stepper"
                  :key="step.status"
                  class="step-item"
                  :class="`step-${step.state}`"
                >
                  <span class="step-dot">
                    <el-icon v-if="step.state === 'done'"><CircleCheck /></el-icon>
                    <el-icon v-else-if="step.state === 'failed'"><CircleClose /></el-icon>
                    <span v-else>{{ step.index + 1 }}</span>
                  </span>
                  <div class="step-copy">
                    <strong>{{ step.label }}</strong>
                    <span>{{ step.detail }}</span>
                  </div>
                </li>
              </ol>
              <el-alert
                v-if="branchState"
                class="branch-step"
                :type="
                  branchState.tone === 'danger'
                    ? 'error'
                    : branchState.tone === 'warning'
                      ? 'warning'
                      : 'info'
                "
                show-icon
                :closable="false"
                :title="`${branchState.label} · ${branchState.detail}`"
              />
            </el-card>

            <!-- metrics -->
            <div class="exec-metrics">
              <article class="mini-metric">
                <span>读取行数</span>
                <strong>{{ formatNumber(run?.read_rows) }}</strong>
                <small>read_rows</small>
              </article>
              <article class="mini-metric">
                <span>有效写入</span>
                <strong class="text-success">{{ formatNumber(run?.valid_write_rows) }}</strong>
                <small>valid_write_rows</small>
              </article>
              <article class="mini-metric">
                <span>错误分流</span>
                <strong class="text-danger">{{ formatNumber(run?.error_redirect_rows) }}</strong>
                <small>error_redirect_rows</small>
              </article>
              <article class="mini-metric">
                <span>拒绝率</span>
                <strong :class="{ 'text-danger': rejectionPct > maxRejectionPct }">
                  {{ formatPercent(rejectionPct) }}
                </strong>
                <small>阈值 {{ formatPercent(maxRejectionPct) }}</small>
              </article>
              <article class="mini-metric">
                <span>输出放大比</span>
                <strong>{{ amplification ? `${amplification.toFixed(2)}x` : '—' }}</strong>
                <small>amplification_ratio</small>
              </article>
              <article class="mini-metric">
                <span>平均吞吐</span>
                <strong>{{ throughput ? formatNumber(Math.round(throughput)) : '—' }}</strong>
                <small>rows/s</small>
              </article>
              <article class="mini-metric">
                <span>写入字节</span>
                <strong>{{ formatBytes(run?.write_bytes) }}</strong>
                <small>write_bytes</small>
              </article>
              <article class="mini-metric">
                <span>执行时长</span>
                <strong>{{ durationText }}</strong>
                <small>{{ run?.engine_job_id || 'engine job —' }}</small>
              </article>
            </div>

            <!-- charts -->
            <div class="chart-grid">
              <el-card shadow="never">
                <template #header>
                  <div class="chart-head">
                    <div>
                      <h3>实时吞吐量</h3>
                      <p>本地轮询采样 · {{ throughputHistory.length }} 点</p>
                    </div>
                    <el-tag size="small" effect="plain" round>rows/s</el-tag>
                  </div>
                </template>
                <div ref="throughputEl" class="chart-canvas" role="img" aria-label="实时吞吐量曲线" />
              </el-card>
              <el-card shadow="never">
                <template #header>
                  <div class="chart-head">
                    <div>
                      <h3>有效 / 错误分流</h3>
                      <p>读取 vs 影子表写入 vs 错误表</p>
                    </div>
                    <el-tag size="small" type="success" effect="plain" round>
                      {{ formatPercent(100 - rejectionPct) }} 有效
                    </el-tag>
                  </div>
                </template>
                <div ref="diversionEl" class="chart-canvas" role="img" aria-label="有效与错误分流行数对比图" />
              </el-card>
            </div>

            <!-- runtime logs -->
            <el-card shadow="never">
              <template #header>
                <div class="chart-head">
                  <div>
                    <h3>运行日志</h3>
                    <p>批次边界与引擎/监督事件 · 最近 {{ logs.length }} 条</p>
                  </div>
                  <el-button size="small" text :loading="logsLoading" @click="run && loadLogs(run.id)">
                    刷新日志
                  </el-button>
                </div>
              </template>
              <div v-if="logs.length === 0" class="log-empty">暂无运行日志</div>
              <div v-else class="log-list">
                <div v-for="(entry, index) in logs" :key="index" class="log-entry">
                  <span class="log-time">{{ new Date(entry.timestamp).toLocaleTimeString('zh-CN', { hour12: false }) }}</span>
                  <el-tag
                    size="small"
                    :type="entry.level === 'ERROR' ? 'danger' : entry.level === 'WARNING' ? 'warning' : 'info'"
                    effect="plain"
                  >
                    {{ entry.level }}
                  </el-tag>
                  <span class="log-message">{{ entry.message }}</span>
                </div>
              </div>
            </el-card>

            <!-- table counts -->
            <div class="table-counts">
              <div class="count-card">
                <span>正式表行数</span>
                <strong>{{ formatNumber(executionDetail?.target_table_row_count) }}</strong>
              </div>
              <div class="count-card">
                <span>影子表行数</span>
                <strong>{{ formatNumber(executionDetail?.shadow_table_row_count) }}</strong>
              </div>
              <div class="count-card">
                <span>错误表行数</span>
                <strong class="text-danger">{{ formatNumber(executionDetail?.error_table_row_count) }}</strong>
              </div>
              <div class="count-card">
                <span>原子 Swap</span>
                <strong>{{ quality?.swap_executed ? '已执行' : '未执行' }}</strong>
              </div>
            </div>

            <!-- quality -->
            <div class="quality-grid">
              <el-card shadow="never">
                <template #header>
                  <div class="chart-head">
                    <h3>错误码分布</h3>
                    <el-tag size="small" effect="plain" round>{{ errorCodes.length }} 类</el-tag>
                  </div>
                </template>
                <el-table v-if="errorCodes.length > 0" :data="errorCodes" size="small">
                  <el-table-column label="ErrorCode" min-width="130">
                    <template #default="{ row }">
                      <code class="error-code">{{ row.code }}</code>
                    </template>
                  </el-table-column>
                  <el-table-column label="行数" width="80">
                    <template #default="{ row }">{{ formatNumber(row.count) }}</template>
                  </el-table-column>
                  <el-table-column label="占比" min-width="110">
                    <template #default="{ row }">
                      <div class="pct-cell">
                        <el-progress :percentage="row.pct" :stroke-width="6" :show-text="false" />
                        <span>{{ row.pct.toFixed(1) }}%</span>
                      </div>
                    </template>
                  </el-table-column>
                </el-table>
                <el-empty v-else description="暂无错误分流记录" :image-size="56" />
              </el-card>

              <el-card shadow="never">
                <template #header>
                  <div class="chart-head">
                    <h3>脱敏违规样本</h3>
                    <el-tag size="small" type="warning" effect="plain" round>已脱敏</el-tag>
                  </div>
                </template>
                <el-table
                  v-if="sampleRows.length > 0"
                  :data="sampleRows"
                  size="small"
                  border
                >
                  <el-table-column v-for="column in sampleColumns" :key="column" :min-width="120">
                    <template #header><code>{{ column }}</code></template>
                    <template #default="{ row }">
                      <mark v-if="isMasked(row[column])" class="masked">{{ cellText(row[column]) }}</mark>
                      <span v-else>{{ cellText(row[column]) }}</span>
                    </template>
                  </el-table-column>
                </el-table>
                <el-empty v-else description="暂无违规样本" :image-size="56" />
              </el-card>
            </div>

            <!-- root cause -->
            <el-card v-if="showDiagnosis" shadow="never" class="root-cause">
              <template #header>
                <div class="root-head">
                  <span class="root-icon"><el-icon><Warning /></el-icon></span>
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
                  <el-tag size="small" type="danger" effect="plain" round>
                    {{ diagnosis?.breach_type || run?.status }}
                  </el-tag>
                </div>
              </template>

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
                  <strong>{{ formatNumber(diagnosis?.total_error_rows ?? run?.error_redirect_rows) }}</strong>
                  <small>error_redirect_rows</small>
                </div>
              </div>

              <div v-if="diagnosis?.engine_error" class="root-engine-error">
                <span class="root-label">引擎异常（已脱敏）</span>
                <code>{{ diagnosis.engine_error }}</code>
              </div>

              <div v-if="diagnosis?.remediation_suggestions?.length" class="root-suggestions">
                <span class="root-label">修复建议</span>
                <ul>
                  <li v-for="(suggestion, index) in diagnosis.remediation_suggestions" :key="index">
                    {{ suggestion }}
                  </li>
                </ul>
              </div>

              <div v-if="diagnosis?.sample_corrupted_values_masked?.length" class="root-samples">
                <span class="root-label">样本已脱敏</span>
                <div class="sample-chips">
                  <el-tag
                    v-for="(sample, index) in diagnosis.sample_corrupted_values_masked.slice(0, 6)"
                    :key="index"
                    size="small"
                    type="warning"
                    effect="plain"
                  >
                    {{ cellText(sample) }}
                  </el-tag>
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
                <el-button
                  type="danger"
                  plain
                  :loading="rollingBack"
                  :disabled="!canRollback"
                  @click="rollbackRun"
                >
                  {{ rollingBack ? '回滚中…' : '一键触发受管回滚' }}
                </el-button>
              </footer>
            </el-card>
          </template>
        </div>
      </div>
    </section>
  </div>
</template>

<style scoped>
.hero-tags {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-top: 12px;
}

.console-grid {
  display: grid;
  grid-template-columns: minmax(270px, 320px) minmax(0, 1fr);
  gap: 14px;
  align-items: start;
  margin-top: 12px;
}

.queue-card :deep(.el-card__body) {
  padding: 8px;
}

.queue-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  font-size: 13px;
  color: var(--app-text-strong);
}

.queue-list {
  display: flex;
  flex-direction: column;
  gap: 7px;
  max-height: 560px;
  overflow-y: auto;
}

.queue-item {
  display: flex;
  flex-direction: column;
  gap: 3px;
  padding: 10px 11px;
  border: 1px solid #eef2f7;
  border-radius: 9px;
  background: #fff;
  text-align: left;
  cursor: pointer;
  transition:
    border-color 0.16s ease,
    background 0.16s ease;
}

.queue-item:hover {
  border-color: #c3d2fa;
  background: #fbfdff;
}

.queue-item.active {
  border-color: #1d4ed8;
  background: #f5f8ff;
  box-shadow: 0 0 0 3px rgba(29, 78, 216, 0.08);
}

.queue-item__top {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}

.run-id {
  margin-left: auto;
  font-family: 'JetBrains Mono', Consolas, monospace;
  font-size: 10px;
  color: #94a3b8;
}

.queue-id {
  font-size: 12px;
  color: var(--app-text-strong);
  word-break: break-all;
}

.queue-meta {
  font-size: 10.5px;
  color: var(--app-text-muted);
}

.queue-expire {
  font-size: 10px;
  color: #94a3b8;
}

.queue-empty-hint {
  margin: 0 0 12px;
  max-width: 46ch;
  font-size: 11.5px;
  line-height: 1.6;
  color: var(--app-text-muted);
}

.prep-main,
.exec-main {
  display: flex;
  flex-direction: column;
  gap: 14px;
  min-width: 0;
}

.commit-result__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
}

.commit-ttl {
  font-size: 11px;
  color: var(--app-text-muted);
}

.commit-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px;
}

.commit-grid div {
  display: flex;
  flex-direction: column;
  gap: 3px;
}

.commit-grid span {
  font-size: 10.5px;
  color: var(--app-text-muted);
}

.commit-grid code {
  padding: 5px 7px;
  border-radius: 6px;
  background: #f8fafc;
  color: #334155;
  font-size: 10.5px;
  word-break: break-all;
}

.exec-header :deep(.el-card__body) {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 14px;
  flex-wrap: wrap;
  padding: 15px 18px;
}

.exec-title {
  display: flex;
  align-items: flex-start;
  gap: 10px;
}

.exec-status-dot {
  width: 9px;
  height: 9px;
  margin-top: 6px;
  border-radius: 50%;
  box-shadow: 0 0 0 3px rgba(29, 78, 216, 0.12);
}

.exec-title h3 {
  margin: 0;
  font-size: 15px;
  font-weight: 650;
  color: var(--app-text-strong);
}

.exec-title p {
  margin: 3px 0 0;
  font-size: 11px;
  color: var(--app-text-muted);
}

.exec-actions {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.stepper-card :deep(.el-card__body) {
  padding: 16px 18px;
}

.step-list {
  display: grid;
  grid-template-columns: repeat(6, minmax(0, 1fr));
  gap: 10px;
  margin: 0;
  padding: 0;
  list-style: none;
}

.step-item {
  position: relative;
  display: flex;
  flex-direction: column;
  gap: 5px;
  padding-top: 4px;
}

.step-dot {
  display: grid;
  place-items: center;
  width: 26px;
  height: 26px;
  border-radius: 50%;
  background: #f1f5f9;
  color: #94a3b8;
  font-size: 11px;
  font-weight: 700;
}

.step-done .step-dot {
  background: #dcfce7;
  color: #15803d;
}

.step-active .step-dot {
  background: #dbe4ff;
  color: #1d4ed8;
  box-shadow: 0 0 0 4px rgba(29, 78, 216, 0.1);
}

.step-failed .step-dot {
  background: #fee2e2;
  color: #b91c1c;
}

.step-copy {
  display: flex;
  flex-direction: column;
  line-height: 1.35;
}

.step-copy strong {
  font-size: 10.5px;
  color: var(--app-text-strong);
}

.step-copy span {
  font-size: 10px;
  color: var(--app-text-muted);
}

.branch-step {
  margin-top: 12px;
}

.exec-metrics {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 10px;
}

.mini-metric {
  display: flex;
  flex-direction: column;
  padding: 12px 14px;
  border: 1px solid var(--app-border);
  border-radius: 11px;
  background: #fff;
  box-shadow: 0 6px 18px rgba(15, 23, 42, 0.04);
}

.mini-metric span {
  font-size: 11px;
  color: var(--app-text-muted);
}

.mini-metric strong {
  margin: 3px 0 1px;
  font-size: 19px;
  font-weight: 700;
  color: var(--app-text-strong);
  font-variant-numeric: tabular-nums;
}

.mini-metric small {
  font-size: 10px;
  color: #94a3b8;
}

.chart-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px;
}

.chart-grid :deep(.el-card__body) {
  padding: 10px 14px;
}

.chart-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 10px;
}

.chart-head h3 {
  margin: 0;
  font-size: 13.5px;
  font-weight: 650;
  color: var(--app-text-strong);
}

.chart-head p {
  margin: 2px 0 0;
  font-size: 11px;
  color: var(--app-text-muted);
}

.chart-canvas {
  height: 230px;
}

.log-list {
  display: flex;
  flex-direction: column;
  gap: 6px;
  max-height: 260px;
  overflow-y: auto;
  padding: 4px 2px;
}

.log-entry {
  display: flex;
  align-items: flex-start;
  gap: 8px;
  font-size: 11.5px;
  line-height: 1.55;
  color: var(--app-text-muted);
}

.log-time {
  flex-shrink: 0;
  font-family: 'JetBrains Mono', Consolas, monospace;
  font-size: 10.5px;
  color: #94a3b8;
}

.log-message {
  min-width: 0;
  word-break: break-word;
}

.log-empty {
  padding: 18px 4px;
  font-size: 12px;
  color: #94a3b8;
  text-align: center;
}

.table-counts {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 10px;
}

.count-card {
  display: flex;
  flex-direction: column;
  padding: 12px 14px;
  border: 1px solid var(--app-border);
  border-radius: 10px;
  background: #fff;
}

.count-card span {
  font-size: 11px;
  color: var(--app-text-muted);
}

.count-card strong {
  margin-top: 2px;
  font-size: 18px;
  font-weight: 700;
  color: var(--app-text-strong);
}

.quality-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px;
}

.error-code {
  color: #b91c1c;
  font-size: 11px;
}

.pct-cell {
  display: flex;
  align-items: center;
  gap: 8px;
}

.pct-cell .el-progress {
  flex: 1;
  min-width: 52px;
}

.pct-cell span {
  width: 42px;
  font-size: 10.5px;
  color: var(--app-text-muted);
  text-align: right;
}

.root-head {
  display: flex;
  align-items: flex-start;
  gap: 10px;
}

.root-icon {
  display: grid;
  place-items: center;
  width: 32px;
  height: 32px;
  flex-shrink: 0;
  border-radius: 8px;
  background: #fef2f2;
  color: #b91c1c;
}

.root-kicker {
  margin: 0 0 1px;
  font-size: 10px;
  font-weight: 700;
  letter-spacing: 1px;
  color: #94a3b8;
}

.root-head h3 {
  margin: 0;
  font-size: 14px;
  font-weight: 650;
  color: var(--app-text-strong);
}

.root-sub {
  margin: 3px 0 0;
  font-size: 11.5px;
  line-height: 1.6;
  color: var(--app-text-muted);
}

.root-head .el-tag {
  margin-left: auto;
  flex-shrink: 0;
}

.root-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 10px;
  margin-bottom: 12px;
}

.root-metric {
  display: flex;
  flex-direction: column;
  padding: 11px 13px;
  border: 1px solid #fecaca;
  border-radius: 9px;
  background: #fffafa;
}

.root-metric span {
  font-size: 10.5px;
  color: var(--app-text-muted);
}

.root-metric strong {
  margin: 2px 0;
  font-size: 16px;
  font-weight: 700;
  color: var(--app-text-strong);
}

.root-metric strong.error-code {
  font-size: 12px;
  line-height: 1.45;
  word-break: break-all;
}

.root-metric small {
  font-size: 10px;
  color: #94a3b8;
}

.root-engine-error,
.root-suggestions,
.root-samples {
  display: flex;
  flex-direction: column;
  gap: 5px;
  padding: 10px 0;
  border-top: 1px dashed #eef2f7;
}

.root-label {
  font-size: 10.5px;
  font-weight: 650;
  color: var(--app-text-muted);
}

.root-engine-error code {
  padding: 6px 8px;
  border-radius: 6px;
  background: #f8fafc;
  font-size: 11px;
  word-break: break-all;
}

.root-suggestions ul {
  margin: 0;
  padding-left: 18px;
  font-size: 11.5px;
  line-height: 1.7;
  color: var(--app-text-muted);
}

.sample-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.root-actions {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 14px;
  flex-wrap: wrap;
  padding-top: 12px;
  border-top: 1px solid #eef2f7;
}

.root-action-copy strong {
  font-size: 12px;
  color: var(--app-text-strong);
}

.root-action-copy p {
  margin: 2px 0 0;
  font-size: 11px;
  color: var(--app-text-muted);
}

@media (max-width: 1400px) {
  .step-list {
    grid-template-columns: repeat(3, minmax(0, 1fr));
    row-gap: 14px;
  }
}

@media (max-width: 1200px) {
  .console-grid {
    grid-template-columns: 1fr;
  }

  .queue-list {
    max-height: 300px;
  }

  .exec-metrics,
  .root-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }

  .chart-grid,
  .quality-grid {
    grid-template-columns: 1fr;
  }
}

@media (max-width: 760px) {
  .step-list,
  .exec-metrics,
  .table-counts,
  .root-grid,
  .commit-grid {
    grid-template-columns: 1fr;
  }

  .root-head {
    flex-wrap: wrap;
  }

  .root-head .el-tag {
    margin-left: 42px;
  }
}
</style>
