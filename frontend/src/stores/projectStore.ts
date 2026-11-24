import { computed, ref } from 'vue'
import { defineStore } from 'pinia'

import { getActiveProjectId, setActiveProjectId } from '@/api/client'
import { projectApi, type ProjectView } from '@/api/projects'

export const useProjectStore = defineStore('project', () => {
  const projects = ref<ProjectView[]>([])
  const activeProjectId = ref<string | null>(getActiveProjectId())
  const loading = ref(false)
  const error = ref('')

  const activeProject = computed<ProjectView | null>(
    () => projects.value.find((project) => project.id === activeProjectId.value) ?? null,
  )

  function applyActiveProject(projectId: string | null): void {
    activeProjectId.value = projectId
    setActiveProjectId(projectId)
  }

  async function loadProjects(preferredId?: string | null): Promise<void> {
    loading.value = true
    error.value = ''
    try {
      const response = await projectApi.list()
      projects.value = response.items
      const candidates = [
        preferredId,
        activeProjectId.value,
        response.items[0]?.id ?? null,
      ]
      const matched = candidates.find(
        (candidate) => candidate && response.items.some((item) => item.id === candidate),
      )
      applyActiveProject(matched ?? null)
    } catch (err) {
      error.value = err instanceof Error ? err.message : '项目列表加载失败'
      projects.value = []
    } finally {
      loading.value = false
    }
  }

  function switchProject(projectId: string): void {
    if (projects.value.some((project) => project.id === projectId)) {
      applyActiveProject(projectId)
    }
  }

  function reset(): void {
    projects.value = []
    error.value = ''
    applyActiveProject(null)
  }

  return {
    projects,
    activeProjectId,
    activeProject,
    loading,
    error,
    loadProjects,
    switchProject,
    applyActiveProject,
    reset,
  }
})
