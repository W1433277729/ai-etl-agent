<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { RouterLink, useRoute } from 'vue-router'
import { CircleCheck, Lock, Monitor, Warning } from '@element-plus/icons-vue'

import ApprovalQueueTab from '@/components/ApprovalQueueTab.vue'
import ExecutionMonitorTab from '@/components/ExecutionMonitorTab.vue'
import QualityDiagnosisDrawer from '@/components/QualityDiagnosisDrawer.vue'
import {
  approvalsApi,
  type ApprovalDecisionInput,
  type ApprovalView,
  type AuditLogView,
} from '@/api/approvals'
import { ApiError, describeApiError } from '@/api/client'
import { toNumber } from '@/api/executions'
import { useExecutionPolling } from '@/composables/useExecutionPolling'
import { useAuthStore } from '@/stores/authStore'

const auth = useAuthStore()
const route = useRoute()

type OpsTab = 'approvals' | 'executions'

const activeTab = ref<OpsTab>(route.query.run ? 'executions' : 'approvals')
const approvals = ref<ApprovalView[]>([])
const selectedApprovalId = ref('')
const approvalLoading = ref(true)
const approvalError = ref('')
const deciding = ref(false)
const sodError = ref<{ code: string; message: string } | null>(null)
const actionError = ref('')
const notice = ref<{ tone: 'success' | 'info'; text: string } | null>(null)

const auditLogs = ref<AuditLogView[]>([])
const auditLoading = ref(false)
const diagnosisOpen = ref(false)

const {
  executions,
  executionsLoading,
  executionsError,
  selectedRunId,
  executionDetail,
  detailLoading,
  detailError,
  aborting,
  rollingBack,
  pausing,
  triggering,
  logs,
  logsLoading,
  polling,
  throughputHistory,
  run,
  activeExecutionCount,
  loadExecutions,
  selectExecution,
  refreshExecution,
  loadLogs,
  triggerExecution,
  pauseRun,
  resumeRun,
  abortRun,
  rollbackRun,
} = useExecutionPolling()

const pendingApprovalCount = computed(
  () =>
    approvals.value.filter(
      (item) => item.status === 'PENDING' || item.status === 'PARTIALLY_APPROVED',
    ).length,
)

const approvedCount = computed(
  () => approvals.value.filter((item) => item.status === 'APPROVED').length,
)

const rejectionPct = computed(() => toNumber(run.value?.rejection_rate) * 100)

function handleSecurityError(error: unknown): void {
  const message = describeApiError(error)
  if (error instanceof ApiError && error.detail.startsWith('SOD_VIOLATION')) {
    sodError.value = { code: error.detail, message: error.message || message }
    actionError.value = ''
    return
  }
  sodError.value = null
  actionError.value = message
}

async function loadApprovals(preferredId?: string): Promise<void> {
  approvalLoading.value = true
  approvalError.value = ''
  try {
    approvals.value = (await approvalsApi.list()).items
    const queryId =
      typeof route.query.approval === 'string' ? route.query.approval : undefined
    const target =
      preferredId ??
      (queryId && approvals.value.some((item) => item.id === queryId) ? queryId : undefined) ??
      (selectedApprovalId.value && approvals.value.some((item) => item.id === selectedApprovalId.value)
        ? selectedApprovalId.value
        : undefined) ??
      approvals.value[0]?.id ??
      ''
    selectedApprovalId.value = target
  } catch (error) {
    approvalError.value = describeApiError(error)
  } finally {
    approvalLoading.value = false
  }
}

async function loadAuditLogs(): Promise<void> {
  auditLoading.value = true
  try {
    auditLogs.value = (await approvalsApi.listAuditLogs({ limit: 50 })).items
  } catch {
    auditLogs.value = []
  } finally {
    auditLoading.value = false
  }
}

function selectApproval(id: string): void {
  selectedApprovalId.value = id
  sodError.value = null
  actionError.value = ''
}

async function handleDecide(payload: {
  decision: ApprovalDecisionInput
  comment: string
}): Promise<void> {
  if (!selectedApprovalId.value) return
  deciding.value = true
  sodError.value = null
  actionError.value = ''
  try {
    const updated = await approvalsApi.decide(selectedApprovalId.value, payload)
    approvals.value = approvals.value.map((item) => (item.id === updated.id ? updated : item))
    notice.value = {
      tone: 'success',
      text: `审批决策已提交：${updated.status}，已记录到审计日志。`,
    }
    void loadAuditLogs()
  } catch (error) {
    handleSecurityError(error)
  } finally {
    deciding.value = false
  }
}

async function handleTriggerExecution(approval: ApprovalView): Promise<void> {
  actionError.value = ''
  sodError.value = null
  try {
    const result = await triggerExecution(approval.pipeline_version_id, approval.id)
    notice.value = {
      tone: 'success',
      text: `运行实例 ${result.run.id.slice(0, 8)}… 已触发（${result.run.status}）。`,
    }
    activeTab.value = 'executions'
    void loadAuditLogs()
  } catch (error) {
    actionError.value = describeApiError(error)
  }
}

async function handlePause(): Promise<void> {
  if (await pauseRun()) {
    notice.value = { tone: 'info', text: '已请求暂停，执行将在当前批次边界暂停。' }
  }
}

async function handleResume(): Promise<void> {
  if (await resumeRun()) {
    notice.value = { tone: 'success', text: '已恢复执行。' }
  }
}

async function handleAbort(): Promise<void> {
  if (await abortRun('人工紧急中断')) {
    notice.value = { tone: 'info', text: '已提交人工硬中断请求，等待 Worker 停止作业。' }
  }
}

async function handleRollback(): Promise<void> {
  if (await rollbackRun('清理影子表脏数据')) {
    notice.value = { tone: 'success', text: '受管回滚已触发，正在清理影子表脏数据。' }
    void loadAuditLogs()
  }
}

onMounted(async () => {
  const runParam = typeof route.query.run === 'string' ? route.query.run : undefined
  await Promise.all([loadApprovals(), loadExecutions(runParam), loadAuditLogs()])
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
          PDP 风险评级、SoD 防自批审批、实时运行时监督与可解释根因诊断。
          当前身份：<strong>{{ auth.displayName }}</strong>（{{ auth.roleLabel }}）。
        </p>
        <div class="hero-tags">
          <el-tag size="small" type="warning" effect="plain" round>SoD 防自批</el-tag>
          <el-tag size="small" effect="plain" round>RuntimeSupervisor</el-tag>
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

    <el-alert v-if="actionError" type="error" show-icon :closable="false" :title="actionError" />

    <section class="metric-grid">
      <article class="metric-card" style="--metric-accent: #b45309; --metric-bg: #fffbeb">
        <div class="metric-card__top">
          <span class="metric-card__label">待审批单</span>
          <span class="metric-card__icon"><el-icon><Lock /></el-icon></span>
        </div>
        <strong class="metric-card__value">{{ pendingApprovalCount }}</strong>
        <span class="metric-card__hint">等待 APPROVER / ADMIN 独立决策</span>
      </article>
      <article class="metric-card" style="--metric-accent: #16a34a; --metric-bg: #ecfdf5">
        <div class="metric-card__top">
          <span class="metric-card__label">已批准待执行</span>
          <span class="metric-card__icon"><el-icon><CircleCheck /></el-icon></span>
        </div>
        <strong class="metric-card__value">{{ approvedCount }}</strong>
        <span class="metric-card__hint">可调用 POST /api/v1/executions 触发运行</span>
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
        <strong class="metric-card__value">{{ run ? `${rejectionPct.toFixed(1)}%` : '—' }}</strong>
        <span class="metric-card__hint">超限触发 RuntimeSupervisor 硬中断</span>
      </article>
    </section>

    <el-tabs v-model="activeTab" class="ops-tabs">
      <el-tab-pane label="发布审批队列" name="approvals">
        <ApprovalQueueTab
          :approvals="approvals"
          :selected-approval-id="selectedApprovalId"
          :loading="approvalLoading"
          :error="approvalError"
          :deciding="deciding"
          :triggering="triggering"
          :sod-error="sodError"
          :current-role="auth.currentRole"
          :audit-logs="auditLogs"
          :audit-loading="auditLoading"
          @refresh="loadApprovals()"
          @select="selectApproval"
          @decide="handleDecide"
          @trigger-execution="handleTriggerExecution"
          @refresh-audit="loadAuditLogs"
        />
      </el-tab-pane>

      <el-tab-pane label="执行监控与诊断" name="executions">
        <ExecutionMonitorTab
          :executions="executions"
          :executions-loading="executionsLoading"
          :executions-error="executionsError"
          :selected-run-id="selectedRunId"
          :detail="executionDetail"
          :detail-loading="detailLoading"
          :detail-error="detailError"
          :polling="polling"
          :pausing="pausing"
          :aborting="aborting"
          :logs="logs"
          :logs-loading="logsLoading"
          :throughput-history="throughputHistory"
          :current-role="auth.currentRole"
          @refresh-list="loadExecutions()"
          @select="selectExecution"
          @refresh-detail="refreshExecution(selectedRunId)"
          @pause="handlePause"
          @resume="handleResume"
          @abort="handleAbort"
          @open-diagnosis="diagnosisOpen = true"
          @refresh-logs="run && loadLogs(run.id)"
        />
      </el-tab-pane>
    </el-tabs>

    <QualityDiagnosisDrawer
      v-model:open="diagnosisOpen"
      :detail="executionDetail"
      :current-role="auth.currentRole"
      :rolling-back="rollingBack"
      @rollback="handleRollback"
    />
  </div>
</template>

<style scoped>
.hero-tags {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-top: 12px;
}

.ops-tabs :deep(.el-tabs__header) {
  margin-bottom: 14px;
}
</style>
