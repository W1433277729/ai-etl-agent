import { computed, onBeforeUnmount, ref } from 'vue'
import { describeApiError } from '@/api/client'
import {
  ACTIVE_EXECUTION_STATUSES,
  executionApi,
  toNumber,
  type ExecutionDetailResponse,
  type ExecutionLogEntry,
  type ExecutionRun,
  type TriggerExecutionResponse,
} from '@/api/executions'

export interface ThroughputPoint {
  label: string
  throughput: number
  read: number
  valid: number
  error: number
}

export function useExecutionPolling() {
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
  const triggering = ref(false)
  const logs = ref<ExecutionLogEntry[]>([])
  const logsLoading = ref(false)
  const polling = ref(false)
  const throughputHistory = ref<ThroughputPoint[]>([])

  let pollTimer: number | undefined
  let pollInFlight = false

  const run = computed<ExecutionRun | null>(() => executionDetail.value?.run ?? null)
  const isActive = computed(() =>
    run.value ? ACTIVE_EXECUTION_STATUSES.has(run.value.status) : false,
  )
  const activeExecutionCount = computed(
    () => executions.value.filter((item) => ACTIVE_EXECUTION_STATUSES.has(item.status)).length,
  )

  function stopPolling(): void {
    if (pollTimer !== undefined) {
      window.clearInterval(pollTimer)
      pollTimer = undefined
    }
    polling.value = false
  }

  function startPolling(runId: string): void {
    stopPolling()
    polling.value = true
    pollTimer = window.setInterval(() => {
      void refreshExecution(runId, true)
    }, 3000)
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
    throughputHistory.value = [...throughputHistory.value, point].slice(-30)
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

  async function refreshExecution(runId: string, silent = false): Promise<void> {
    if (pollInFlight) return
    pollInFlight = true
    if (!silent) detailLoading.value = true
    detailError.value = ''
    try {
      const detail = await executionApi.get(runId)
      executionDetail.value = detail
      executions.value = executions.value.map((item) =>
        item.id === detail.run.id ? detail.run : item,
      )
      appendHistory(detail)
      void loadLogs(detail.run.id)
      if (ACTIVE_EXECUTION_STATUSES.has(detail.run.status)) {
        startPolling(runId)
      } else {
        stopPolling()
      }
    } catch (error) {
      if (!silent) detailError.value = describeApiError(error)
    } finally {
      detailLoading.value = false
      pollInFlight = false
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

  async function loadExecutions(preferredId?: string): Promise<void> {
    executionsLoading.value = true
    executionsError.value = ''
    try {
      const response = await executionApi.list()
      executions.value = response.items
      const target =
        preferredId ?? (selectedRunId.value || undefined) ?? response.items[0]?.id
      if (target && response.items.some((item) => item.id === target)) {
        await selectExecution(target)
      } else if (response.items[0]?.id) {
        await selectExecution(response.items[0].id)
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

  async function triggerExecution(
    pipelineVersionId: string,
    approvalId?: string | null,
  ): Promise<TriggerExecutionResponse> {
    triggering.value = true
    try {
      const result = await executionApi.trigger({
        pipeline_version_id: pipelineVersionId,
        approval_id: approvalId ?? null,
      })
      await loadExecutions(result.run.id)
      return result
    } finally {
      triggering.value = false
    }
  }

  async function pauseRun(): Promise<boolean> {
    if (!run.value) return false
    pausing.value = true
    try {
      await executionApi.pause(run.value.id)
      await refreshExecution(run.value.id)
      return true
    } catch (error) {
      detailError.value = describeApiError(error)
      return false
    } finally {
      pausing.value = false
    }
  }

  async function resumeRun(): Promise<boolean> {
    if (!run.value) return false
    pausing.value = true
    try {
      await executionApi.resume(run.value.id)
      await refreshExecution(run.value.id)
      return true
    } catch (error) {
      detailError.value = describeApiError(error)
      return false
    } finally {
      pausing.value = false
    }
  }

  async function abortRun(reason = '人工紧急中断'): Promise<boolean> {
    if (!run.value) return false
    aborting.value = true
    detailError.value = ''
    try {
      await executionApi.abort(run.value.id, reason)
      await refreshExecution(run.value.id)
      return true
    } catch (error) {
      detailError.value = describeApiError(error)
      return false
    } finally {
      aborting.value = false
    }
  }

  async function rollbackRun(reason = '清理影子表脏数据'): Promise<boolean> {
    if (!run.value) return false
    rollingBack.value = true
    detailError.value = ''
    try {
      await executionApi.rollback(run.value.id, reason)
      await refreshExecution(run.value.id)
      return true
    } catch (error) {
      detailError.value = describeApiError(error)
      return false
    } finally {
      rollingBack.value = false
    }
  }

  onBeforeUnmount(() => {
    stopPolling()
  })

  return {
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
    isActive,
    activeExecutionCount,
    loadExecutions,
    selectExecution,
    refreshExecution,
    stopPolling,
    loadLogs,
    triggerExecution,
    pauseRun,
    resumeRun,
    abortRun,
    rollbackRun,
  }
}
