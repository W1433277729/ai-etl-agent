import { apiClient, type RoleEnum } from '@/api/client'

export interface UserAdminView {
  id: string
  tenant_id: string
  username: string
  email: string
  display_name: string
  is_active: boolean
  roles: RoleEnum[]
  created_at: string | null
}

export interface UserListResponse {
  items: UserAdminView[]
  total: number
}

export interface UserCreateRequest {
  username: string
  email: string
  display_name: string
  password: string
  roles: RoleEnum[]
}

export const userApi = {
  async list(): Promise<UserListResponse> {
    const { data } = await apiClient.get<UserListResponse>('/users')
    return data
  },

  async create(payload: UserCreateRequest): Promise<UserAdminView> {
    const { data } = await apiClient.post<UserAdminView>('/users', payload)
    return data
  },

  async update(
    userId: string,
    payload: { email?: string; display_name?: string; is_active?: boolean },
  ): Promise<UserAdminView> {
    const { data } = await apiClient.patch<UserAdminView>(`/users/${userId}`, payload)
    return data
  },

  async resetPassword(userId: string, newPassword: string): Promise<UserAdminView> {
    const { data } = await apiClient.post<UserAdminView>(
      `/users/${userId}/reset-password`,
      { new_password: newPassword },
    )
    return data
  },

  async updateRoles(userId: string, roles: RoleEnum[]): Promise<UserAdminView> {
    const { data } = await apiClient.put<UserAdminView>(`/users/${userId}/roles`, {
      roles,
    })
    return data
  },
}
