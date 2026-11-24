import { apiClient, type RoleEnum } from '@/api/client'

export interface ProjectView {
  id: string
  tenant_id: string
  name: string
  code: string
  description: string | null
  is_active: boolean
  member_count: number
  created_at: string | null
}

export interface ProjectListResponse {
  items: ProjectView[]
  total: number
}

export interface ProjectMemberView {
  user_id: string
  username: string
  display_name: string
  email: string
  is_active: boolean
  roles: RoleEnum[]
}

export interface ProjectMemberListResponse {
  items: ProjectMemberView[]
  total: number
}

export const projectApi = {
  async list(): Promise<ProjectListResponse> {
    const { data } = await apiClient.get<ProjectListResponse>('/projects')
    return data
  },

  async create(payload: {
    name: string
    code: string
    description?: string | null
  }): Promise<ProjectView> {
    const { data } = await apiClient.post<ProjectView>('/projects', payload)
    return data
  },

  async update(
    projectId: string,
    payload: { name?: string; description?: string | null; is_active?: boolean },
  ): Promise<ProjectView> {
    const { data } = await apiClient.patch<ProjectView>(`/projects/${projectId}`, payload)
    return data
  },

  async listMembers(projectId: string): Promise<ProjectMemberListResponse> {
    const { data } = await apiClient.get<ProjectMemberListResponse>(
      `/projects/${projectId}/members`,
    )
    return data
  },

  async upsertMember(
    projectId: string,
    userId: string,
    roles: RoleEnum[],
  ): Promise<ProjectMemberView> {
    const { data } = await apiClient.put<ProjectMemberView>(
      `/projects/${projectId}/members/${userId}`,
      { roles },
    )
    return data
  },

  async removeMember(projectId: string, userId: string): Promise<void> {
    await apiClient.delete(`/projects/${projectId}/members/${userId}`)
  },
}
