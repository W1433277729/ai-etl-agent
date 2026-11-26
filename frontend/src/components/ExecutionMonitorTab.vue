<script setup lang="ts">
import * as echarts from 'echarts'
import type { ECharts, EChartsOption } from 'echarts'
import { computed, nextTick, onBeforeUnmount, ref, watch } from 'vue'
import { CircleCheck, CircleClose } from '@element-plus/icons-vue'

import {
  ACTIVE_EXECUTION_STATUSES,
  toNumber,
  type ExecutionDetailResponse,
  type ExecutionLogEntry,
  type ExecutionRun,
  type ExecutionStatus,
} from '@/api/executions'
import type { RoleEnum } from '@/api/client'
import type { ThroughputPoint } from '@/composables/useExecutionPolling'
import { tagType } from '@/utils/tags'

const props = defineProps<{
  executions: ExecutionRun[]
  executionsLoading: boolean
  executionsError: string
  selectedRunId: string
  detail: ExecutionDetailResponse | null
  detailLoading: boolean
  detailError: string
  polling: boolean
  pausing: boolean
  aborting: boolean
  logs: ExecutionLogEntry[]
  logsLoading: boolean
  throughputHistory: ThroughputPoint[]
  currentRole: RoleEnum | null
}>()

const emit = defineEmits<{
  (event: 'refresh-list'): void
  (event: 'select', runId: string): void
  (event: 'refresh-detail'): void
  (event: 'pause'): void
  (event: 'resume'): void
  (event: 'abort'): void
  (event: 'open-diagnosis'): void
  (event: 'refresh-logs'): void
}>()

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
  { status: 'QUEUED', label: 'QUEUED', detail: '任务已入队' },
  { status: 'STARTING', label: 'STARTING', detail: 'Worker 物化受管凭据' },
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

const run = computed(() => props.detail?.run ?? null)
const quality = computed(() => props.detail?.quality_report ?? null)
const isOperator = computed(
  () => props.currentRole === 'DEVELOPER' || props.currentRole === 'ADMIN',
)
const isActive = computed(() =>
  run.value ? ACTIVE_EXECUTION_STATUSES.has(run.value.status) : false,
)
const statusMeta = computed(() =>
  run.value ? STATUS_META[run.value.status] : STATUS_META.QUEUED,
)
const canAbort = computed(() => isOperator.value && isActive.value && !props.aborting)

const rejectionPct = computed(() => toNumber(run.value?.rejection_rate) * 100)
const amplification = computed(() => toNumber(run.value?.amplification_ratio))
const throughput = computed(() => toNumber(run.value?.avg_throughput_rps))

const durationText = computed(() => {
  if (!run.value?.started_at) return '—'
  const start = new Date(run.value.started_at).getTime()
  const end = run.value.finished_at ? new Date(run.value.finished_at).getTime() : Date.now()
  if (Number.isNaN(start) || Number.isNaN(end) || end < start) return '—'
  const seconds = Math.floor((end - start) / 1000)
  return seconds < 60 ? `${seconds}s` : `${Math.floor(seconds / 60)}m ${seconds % 60}s`
})

const stepper = computed(() => {
  if (!run.value) return []
  const currentIndex = STATUS_STEP_INDEX[run.value.status]
  const failed = ['ABORTED_BY_SUPERVISOR', 'FAILED_ENGINE', 'ROLLING_BACK', 'ROLLED_BACK'].includes(
    run.value.status,
  )
  return MAIN_STEPS.map((step, index) => {
    let state: 'done' | 'active' | 'failed' | 'pending' = 'pending'
    if (run.value?.status === 'SUCCEEDED') state = 'done'
    else if (failed) {
      if (index < currentIndex) state = 'done'
      else if (index === currentIndex) state = 'failed'
    } else if (index < currentIndex) state = 'done'
    else if (index === currentIndex) state = 'active'
    return { ...step, index, state }
  })
})

const branchState = computed(() => {
  const status = run.value?.status
  if (status === 'ABORTED_BY_SUPERVISOR') {
    return { label: 'ABORTED_BY_SUPERVISOR', detail: 'RuntimeSupervisor 硬中断', tone: 'error' as const }
  }
  if (status === 'FAILED_ENGINE') {
    return { label: 'FAILED_ENGINE', detail: 'SeaTunnel 引擎异常终止', tone: 'error' as const }
  }
  if (status === 'ROLLING_BACK') {
    return { label: 'ROLLING_BACK', detail: '受管回滚执行中', tone: 'warning' as const }
  }
  if (status === 'ROLLED_BACK') {
    return { label: 'ROLLED_BACK', detail: '影子表脏数据已清理', tone: 'info' as const }
  }
  return null
})

// Charts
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
  resizeObserver?.disconnect()
  if (typeof ResizeObserver === 'undefined') return
  resizeObserver = new ResizeObserver(() => {
    throughputChart?.resize()
    diversionChart?.resize()
  })
  for (const el of [throughputEl.value, diversionEl.value]) {
    if (el) resizeObserver.observe(el)
  }
}

function renderCharts(): void {
  if (throughputChart) {
    const points = props.throughputHistory
    const option: EChartsOption = {
      grid: { left: 8, right: 14, top: 28, bottom: 6, containLabel: true },
      tooltip: { trigger: 'axis' },
      xAxis: {
        type: 'category',
        boundaryGap: false,
        data: points.map((point) => point.label),
        axisLabel: { color: '#94a3b8', fontSize: 10, hideOverlap: true },
      },
      yAxis: { type: 'value', minInterval: 1, axisLabel: { color: '#94a3b8', fontSize: 10 } },
      series: [
        {
          type: 'line',
          smooth: true,
          showSymbol: false,
          data: points.map((point) => point.throughput),
          lineStyle: { color: '#1d4ed8', width: 2.2 },
          itemStyle: { color: '#1d4ed8' },
        },
      ],
    }
    throughputChart.setOption(option, true)
  }

  if (diversionChart) {
    const current = run.value
    const option: EChartsOption = {
      grid: { left: 8, right: 12, top: 28, bottom: 6, containLabel: true },
      tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
      xAxis: {
        type: 'category',
        data: ['读取行数', '有效写入', '错误分流'],
        axisLabel: { color: '#64748b', fontSize: 10 },
      },
      yAxis: { type: 'value', minInterval: 1, axisLabel: { color: '#94a3b8', fontSize: 10 } },
      series: [
        {
          type: 'bar',
          barWidth: 36,
          itemStyle: { borderRadius: [6, 6, 0, 0] },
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

watch(
  () => [props.detail, props.throughputHistory] as const,
  async () => {
    await nextTick()
    initCharts()
    renderCharts()
  },
  { deep: true },
)

onBeforeUnmount(() => {
  resizeObserver?.disconnect()
  throughputChart?.dispose()
  diversionChart?.dispose()
})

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
</script>

<template>
  <section class="exec-tab">
    <div class="section-head">
      <div>
        <h2>执行监控与质量诊断</h2>
        <p>状态步进、吞吐曲线、有效 / 错误分流、运行日志与受管回滚</p>
      </div>
      <div class="section-actions">
        <el-tag v-if="polling" size="small" type="success" effect="plain" round>实时轮询 3s</el-tag>
        <el-button size="small" :loading="executionsLoading" @click="emit('refresh-list')">
          刷新运行
        </el-button>
      </div>
    </div>

    <el-alert v-if="executionsError" type="error" show-icon :closable="false" :title="executionsError" />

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
          <p class="queue-empty-hint">审批通过后触发运行，或从 Studio 对 DEV 环境免审直跑。</p>
        </el-empty>
        <div v-else class="queue-list">
          <button
            v-for="item in executions"
            :key="item.id"
            type="button"
            class="queue-item"
            :class="{ active: selectedRunId === item.id }"
            @click="emit('select', item.id)"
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
              有效 {{ formatNumber(item.valid_write_rows) }} · 错误 {{ formatNumber(item.error_redirect_rows) }}
            </span>
            <span class="queue-expire">
              拒绝率 {{ formatPercent(toNumber(item.rejection_rate) * 100) }}
            </span>
          </button>
        </div>
      </el-card>

      <div class="exec-main">
        <el-card v-if="detailLoading && !detail" shadow="never">
          <el-skeleton :rows="5" animated />
        </el-card>

        <el-empty v-else-if="!detail" description="请选择一次运行实例" :image-size="72">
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
                  操作人 <code>{{ shortId(run?.operator_id) }}</code>
                </p>
              </div>
            </div>
            <div class="exec-actions">
              <el-tag size="small" :type="tagType(statusMeta.badge)" effect="plain" round>
                {{ statusMeta.label }}
              </el-tag>
              <el-tag v-if="run?.paused" size="small" type="warning" effect="plain" round>已暂停</el-tag>
              <el-button size="small" type="primary" plain @click="emit('open-diagnosis')">
                质量报告与根因诊断
              </el-button>
              <el-button
                v-if="isActive && isOperator"
                size="small"
                :loading="pausing"
                @click="run?.paused ? emit('resume') : emit('pause')"
              >
                {{ run?.paused ? '恢复执行' : '暂停执行' }}
              </el-button>
              <el-button
                v-if="canAbort"
                size="small"
                type="danger"
                plain
                :loading="aborting"
                @click="emit('abort')"
              >
                人工紧急中断
              </el-button>
              <el-button size="small" :loading="detailLoading" @click="emit('refresh-detail')">
                刷新
              </el-button>
            </div>
          </el-card>

          <el-alert v-if="detailError" type="error" show-icon :closable="false" :title="detailError" />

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
              :type="branchState.tone"
              show-icon
              :closable="false"
              :title="`${branchState.label} · ${branchState.detail}`"
            />
          </el-card>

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
              <strong>{{ formatPercent(rejectionPct) }}</strong>
              <small>rejection_rate</small>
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

          <div class="chart-grid">
            <el-card shadow="never">
              <template #header>
                <div class="chart-head">
                  <div>
                    <h3>实时吞吐量</h3>
                    <p>轮询采样 · {{ throughputHistory.length }} 点</p>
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

          <div class="table-counts">
            <div class="count-card">
              <span>正式表行数</span>
              <strong>{{ formatNumber(detail.target_table_row_count) }}</strong>
            </div>
            <div class="count-card">
              <span>影子表行数</span>
              <strong>{{ formatNumber(detail.shadow_table_row_count) }}</strong>
            </div>
            <div class="count-card">
              <span>错误表行数</span>
              <strong class="text-danger">{{ formatNumber(detail.error_table_row_count) }}</strong>
            </div>
            <div class="count-card">
              <span>原子 Swap</span>
              <strong>{{ quality?.swap_executed ? '已执行' : '未执行' }}</strong>
            </div>
          </div>

          <el-card shadow="never">
            <template #header>
              <div class="chart-head">
                <div>
                  <h3>运行日志</h3>
                  <p>批次边界与引擎/监督事件 · 最近 {{ logs.length }} 条</p>
                </div>
                <el-button size="small" text :loading="logsLoading" @click="emit('refresh-logs')">
                  刷新日志
                </el-button>
              </div>
            </template>
            <div v-if="logs.length === 0" class="log-empty">暂无运行日志</div>
            <div v-else class="log-list">
              <div v-for="(entry, index) in logs" :key="index" class="log-entry">
                <span class="log-time">
                  {{ new Date(entry.timestamp).toLocaleTimeString('zh-CN', { hour12: false }) }}
                </span>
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
        </template>
      </div>
    </div>
  </section>
</template>

<style scoped>
.exec-tab {
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.console-grid {
  display: grid;
  grid-template-columns: minmax(270px, 320px) minmax(0, 1fr);
  gap: 14px;
  align-items: start;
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
}

.queue-item:hover {
  border-color: #c3d2fa;
  background: #fbfdff;
}

.queue-item.active {
  border-color: #1d4ed8;
  background: #f5f8ff;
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

.exec-main {
  display: flex;
  flex-direction: column;
  gap: 14px;
  min-width: 0;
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

.step-list {
  display: grid;
  grid-template-columns: repeat(6, minmax(0, 1fr));
  gap: 10px;
  margin: 0;
  padding: 0;
  list-style: none;
}

.step-item {
  display: flex;
  flex-direction: column;
  gap: 5px;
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

.exec-metrics,
.table-counts {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 10px;
}

.mini-metric,
.count-card {
  display: flex;
  flex-direction: column;
  padding: 12px 14px;
  border: 1px solid var(--app-border);
  border-radius: 10px;
  background: #fff;
}

.mini-metric span,
.count-card span {
  font-size: 11px;
  color: var(--app-text-muted);
}

.mini-metric strong,
.count-card strong {
  margin: 3px 0 1px;
  font-size: 18px;
  font-weight: 700;
  color: var(--app-text-strong);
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
}

.log-entry {
  display: flex;
  align-items: flex-start;
  gap: 8px;
  font-size: 11.5px;
  color: var(--app-text-muted);
}

.log-time {
  flex-shrink: 0;
  font-family: 'JetBrains Mono', Consolas, monospace;
  font-size: 10.5px;
  color: #94a3b8;
}

.log-message {
  word-break: break-word;
}

.log-empty {
  padding: 18px 4px;
  font-size: 12px;
  color: #94a3b8;
  text-align: center;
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

  .exec-metrics {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }

  .chart-grid {
    grid-template-columns: 1fr;
  }
}

@media (max-width: 760px) {
  .step-list,
  .exec-metrics,
  .table-counts {
    grid-template-columns: 1fr;
  }
}
</style>
