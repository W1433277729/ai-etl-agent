import { apiClient } from '@/api/client'

export interface PipelineSchedule {
  id: string
  tenant_id: string
  project_id: string | null
  pipeline_id: string
  pipeline_version_id: string | null
  cron_expression: string
  timezone: string
  enabled: boolean
  created_by: string
  created_at: string | null
  updated_at: string | null
}

export interface PipelineScheduleListResponse {
  items: PipelineSchedule[]
  total: number
}

export const scheduleApi = {
  async list(pipelineId: string): Promise<PipelineScheduleListResponse> {
    const { data } = await apiClient.get<PipelineScheduleListResponse>(
      `/studio/pipelines/${pipelineId}/schedules`,
    )
    return data
  },

  async create(
    pipelineId: string,
    payload: {
      cron_expression: string
      timezone?: string
      enabled?: boolean
      pipeline_version_id?: string | null
    },
  ): Promise<PipelineSchedule> {
    const { data } = await apiClient.post<PipelineSchedule>(
      `/studio/pipelines/${pipelineId}/schedules`,
      payload,
    )
    return data
  },

  async update(
    scheduleId: string,
    payload: { cron_expression?: string; timezone?: string; enabled?: boolean },
  ): Promise<PipelineSchedule> {
    const { data } = await apiClient.patch<PipelineSchedule>(
      `/studio/schedules/${scheduleId}`,
      payload,
    )
    return data
  },

  async remove(scheduleId: string): Promise<void> {
    await apiClient.delete(`/studio/schedules/${scheduleId}`)
  },
}
