import { ref } from 'vue'
import { studioApi, type ChatResponse, type GateReport, type StudioEvent } from '@/api/studio'

export type StageStatus = 'pending' | 'active' | 'done' | 'failed'

export interface StageState {
  key: string
  label: string
  detail: string
  status: StageStatus
}

export function useStudioStream(onCompleted: (response: ChatResponse) => void) {
  const streamStages = ref<Record<string, StageStatus>>({})
  const lastStreamEventId = ref('')
  const streamActiveNode = ref('')

  function resetStreamState(): void {
    streamStages.value = {}
    lastStreamEventId.value = ''
    streamActiveNode.value = ''
  }

  function mergeStage(stage: string, status: StageStatus): void {
    if (!stage) return
    streamStages.value = { ...streamStages.value, [stage]: status }
  }

  function applyStreamEvent(event: StudioEvent): void {
    if (event.event_id) {
      lastStreamEventId.value = event.event_id
    }
    const stage = String(event.payload?.stage || '')
    switch (event.type) {
      case 'node.started':
        streamActiveNode.value = event.node
        mergeStage(stage, 'active')
        break
      case 'node.completed':
        streamActiveNode.value = ''
        mergeStage(stage, 'done')
        break
      case 'gate.completed': {
        const passed = Boolean(event.payload?.passed)
        const canRepair = Boolean(event.payload?.can_auto_repair)
        mergeStage('gate', passed ? 'done' : canRepair ? 'active' : 'failed')
        break
      }
      case 'clarification':
        mergeStage('intent', 'active')
        break
      case 'artifact.ready':
        for (const key of ['intent', 'profile', 'generate', 'gate']) {
          mergeStage(key, 'done')
        }
        if (event.payload?.gate_report && !(event.payload.gate_report as GateReport).passed) {
          mergeStage('gate', 'failed')
        }
        break
      case 'run.completed':
        if (event.payload) {
          onCompleted(event.payload as unknown as ChatResponse)
        }
        break
      case 'run.failed':
        streamActiveNode.value = ''
        for (const key of ['intent', 'profile', 'generate', 'gate']) {
          if (streamStages.value[key] === 'active') {
            mergeStage(key, 'failed')
          }
        }
        break
      default:
        break
    }
  }

  async function reconnectStream(pipelineId: string): Promise<ChatResponse | null> {
    if (!lastStreamEventId.value) return null
    const controller = new AbortController()
    let completed = false
    let resolved: ChatResponse | null = null
    const timer = window.setTimeout(() => controller.abort(), 30_000)
    try {
      const response = await studioApi.streamPipelineEvents(pipelineId, {
        lastEventId: lastStreamEventId.value,
        signal: controller.signal,
        onEvent: (event) => {
          applyStreamEvent(event)
          if (event.type === 'run.completed') {
            completed = true
            resolved = (event.payload as unknown as ChatResponse) ?? null
            controller.abort()
          } else if (event.type === 'run.failed') {
            completed = true
            controller.abort()
          }
        },
      })
      return response ?? resolved
    } catch {
      return completed ? resolved : null
    } finally {
      window.clearTimeout(timer)
    }
  }

  async function streamGenerate(pipelineId: string, text: string): Promise<boolean> {
    let received = false
    try {
      const response = await studioApi.chatStream(
        pipelineId,
        { message: text },
        {
          onEvent: (event) => {
            received = true
            applyStreamEvent(event)
          },
        },
      )
      if (response) {
        onCompleted(response)
        return true
      }
      if (received) {
        const resumed = await reconnectStream(pipelineId)
        if (resumed) {
          onCompleted(resumed)
          return true
        }
      }
      return false
    } catch {
      if (received) {
        const resumed = await reconnectStream(pipelineId)
        if (resumed) {
          onCompleted(resumed)
          return true
        }
      }
      return false
    }
  }

  return {
    streamStages,
    lastStreamEventId,
    streamActiveNode,
    resetStreamState,
    streamGenerate,
  }
}
