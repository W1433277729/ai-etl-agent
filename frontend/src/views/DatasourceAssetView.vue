<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, reactive, ref } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import {
  CircleCheck,
  Connection,
  DataLine,
  Lock,
  Plus,
  Refresh,
  Warning,
} from '@element-plus/icons-vue'

import DatasourceFormModal from '@/components/DatasourceFormModal.vue'
import DatasourceListPanel, {
  type ConnectionTestState,
} from '@/components/DatasourceListPanel.vue'
import MetadataProfileViewer from '@/components/MetadataProfileViewer.vue'
import { describeApiError } from '@/api/client'
import { datasourceApi, type DataSource, type DataSourceType } from '@/api/datasources'
import { useAuthStore } from '@/stores/authStore'
import { ENVIRONMENT_META } from '@/utils/datasourceMeta'
import { tagType } from '@/utils/tags'

const auth = useAuthStore()

const datasources = ref<DataSource[]>([])
const loading = ref(true)
const listError = ref('')
const copiedId = ref<string | null>(null)
let copyTimer: number | undefined

const notice = ref<{ tone: 'success' | 'info' | 'danger'; title: string; message: string } | null>(null)
let noticeTimer: number | undefined

const testStates = reactive<Record<string, ConnectionTestState>>({})

const formOpen = ref(false)
const formMode = ref<'create' | 'edit'>('create')
const editTarget = ref<DataSource | null>(null)

const explorerOpen = ref(false)
const activeDatasource = ref<DataSource | null>(null)

const canCreate = computed(() => auth.currentRole === 'DEVELOPER')
const canTest = computed(
  () => auth.currentRole === 'DEVELOPER' || auth.currentRole === 'ADMIN',
)
const canExplore = computed(() => auth.currentRole === 'DEVELOPER')

const roleHint = computed(() => {
  if (canCreate.value) return ''
  return `当前为「${auth.roleLabel}」视角：新增数据源、编辑与只读探查需要 DEVELOPER，连通性测试需要 DEVELOPER 或 ADMIN。`
})

const typeCount = computed(() => {
  const seen = new Set<DataSourceType>()
  for (const ds of datasources.value) seen.add(ds.ds_type)
  return seen.size
})

const activeCount = computed(
  () => datasources.value.filter((ds) => ds.status === 'ACTIVE').length,
)

const sensitiveCount = computed(
  () =>
    datasources.value.filter(
      (ds) =>
        ds.sensitivity_level === 'L3_CONFIDENTIAL' ||
        ds.sensitivity_level === 'L4_RESTRICTED',
    ).length,
)

const environmentCounts = computed(() =>
  (['DEV', 'STAGING', 'PROD'] as const).map((environment) => ({
    environment,
    label: ENVIRONMENT_META[environment].label,
    badge: ENVIRONMENT_META[environment].badge,
    count: datasources.value.filter((ds) => ds.environment === environment).length,
  })),
)

const noticeAlertType = computed<'success' | 'info' | 'error'>(() => {
  if (notice.value?.tone === 'danger') return 'error'
  if (notice.value?.tone === 'success') return 'success'
  return 'info'
})

function showNotice(
  tone: 'success' | 'info' | 'danger',
  title: string,
  message: string,
): void {
  notice.value = { tone, title, message }
  if (noticeTimer !== undefined) window.clearTimeout(noticeTimer)
  noticeTimer = window.setTimeout(() => {
    notice.value = null
  }, 8000)
}

async function loadDataSources(silent = false): Promise<void> {
  if (!silent) {
    loading.value = true
    listError.value = ''
  }
  try {
    const response = await datasourceApi.list()
    datasources.value = response.items
    if (activeDatasource.value) {
      const fresh = response.items.find((item) => item.id === activeDatasource.value?.id)
      if (fresh) activeDatasource.value = fresh
    }
  } catch (error) {
    if (!silent) listError.value = describeApiError(error)
  } finally {
    if (!silent) loading.value = false
  }
}

async function runConnectionTest(ds: DataSource): Promise<void> {
  if (!canTest.value) {
    showNotice('danger', '权限不足', '只读连通性测试需要 DEVELOPER 或 ADMIN 角色。')
    return
  }
  const state: ConnectionTestState =
    testStates[ds.id] ?? (testStates[ds.id] = { loading: false, result: null, error: '' })
  state.loading = true
  state.error = ''
  state.result = null
  try {
    state.result = await datasourceApi.testConnection(ds.id)
  } catch (error) {
    state.error = describeApiError(error)
  } finally {
    state.loading = false
  }
}

async function copySecretUri(ds: DataSource): Promise<void> {
  try {
    if (!navigator.clipboard?.writeText) throw new Error('clipboard unavailable')
    await navigator.clipboard.writeText(ds.secret_uri)
    copiedId.value = ds.id
    if (copyTimer !== undefined) window.clearTimeout(copyTimer)
    copyTimer = window.setTimeout(() => {
      copiedId.value = null
    }, 1800)
  } catch {
    showNotice('danger', '复制失败', '浏览器未授权剪贴板访问，请手动选择 secret:// 引用文本。')
  }
}

function openCreate(): void {
  if (!canCreate.value) {
    showNotice('danger', '权限不足', `新增数据源需要 DEVELOPER 角色，当前角色为 ${auth.roleLabel}。`)
    return
  }
  formMode.value = 'create'
  editTarget.value = null
  formOpen.value = true
}

function openEdit(ds: DataSource): void {
  formMode.value = 'edit'
  editTarget.value = ds
  formOpen.value = true
}

function onFormSaved(payload: { datasource: DataSource; mode: 'create' | 'edit' }): void {
  if (payload.mode === 'create') {
    datasources.value = [
      payload.datasource,
      ...datasources.value.filter((item) => item.id !== payload.datasource.id),
    ]
    showNotice(
      'success',
      '数据源已接入',
      `「${payload.datasource.name}」的凭据已通过 AES-256-GCM 加密保存为 ${payload.datasource.secret_uri}。`,
    )
  } else {
    datasources.value = datasources.value.map((item) =>
      item.id === payload.datasource.id ? payload.datasource : item,
    )
    ElMessage.success('数据源已更新')
  }
  void loadDataSources(true)
}

async function removeDatasource(ds: DataSource): Promise<void> {
  try {
    await ElMessageBox.confirm(
      `确认删除数据源「${ds.name}」及其元数据快照？该操作不可恢复。`,
      '删除数据源',
      { type: 'warning', confirmButtonText: '删除', cancelButtonText: '取消' },
    )
  } catch {
    return
  }
  try {
    await datasourceApi.remove(ds.id)
    datasources.value = datasources.value.filter((item) => item.id !== ds.id)
    ElMessage.success('数据源已删除')
    void loadDataSources(true)
  } catch (error) {
    ElMessage.error(describeApiError(error))
  }
}

function openExplorer(ds: DataSource): void {
  activeDatasource.value = ds
  explorerOpen.value = true
}

function onExplored(count: number): void {
  showNotice('success', '只读探查完成', `已生成 ${count} 份脱敏元数据快照，样本仅 LIMIT 10。`)
  void loadDataSources(true)
}

onMounted(() => {
  void loadDataSources()
})

onBeforeUnmount(() => {
  if (copyTimer !== undefined) window.clearTimeout(copyTimer)
  if (noticeTimer !== undefined) window.clearTimeout(noticeTimer)
})
</script>

<template>
  <div class="page datasource-page">
    <section class="page-hero">
      <div class="page-hero__body">
        <div class="page-hero__eyebrow">
          <el-icon><Connection /></el-icon>
          <span>Assets · Datasources</span>
        </div>
        <h1>数据源与元数据资产台账</h1>
        <p>
          支持 MySQL、PostgreSQL、Doris、CSV 与 Parquet 5 类数据源接入。
          密码由 <code class="code-inline">AES-256-GCM</code> 加密落库，接口仅返回
          <code class="code-inline">secret://</code> 受管引用与固定掩码。
        </p>
        <div class="hero-tags">
          <el-tag size="small" type="success" effect="plain" round>
            <el-icon><Lock /></el-icon> 零明文凭据
          </el-tag>
          <el-tag size="small" effect="plain" round>READ ONLY 探查</el-tag>
          <el-tag size="small" type="info" effect="plain" round>AES-256-GCM 加密</el-tag>
        </div>
      </div>
      <div class="page-hero__actions">
        <el-button :loading="loading" @click="loadDataSources()">
          <el-icon><Refresh /></el-icon>
          刷新台账
        </el-button>
        <el-button type="primary" :disabled="!canCreate" @click="openCreate">
          <el-icon><Plus /></el-icon>
          新增数据源
        </el-button>
      </div>
    </section>

    <el-alert
      v-if="roleHint"
      type="info"
      show-icon
      :closable="false"
      title="当前视角权限受限"
      :description="roleHint"
    />

    <el-alert
      v-if="notice"
      :type="noticeAlertType"
      show-icon
      :title="notice.title"
      :description="notice.message"
      @close="notice = null"
    />

    <section class="metric-grid">
      <article class="metric-card" style="--metric-accent: #1d4ed8; --metric-bg: #eff4ff">
        <div class="metric-card__top">
          <span class="metric-card__label">已接入数据源</span>
          <span class="metric-card__icon"><el-icon><Connection /></el-icon></span>
        </div>
        <strong class="metric-card__value">{{ datasources.length }}</strong>
        <span class="metric-card__hint">个 · {{ typeCount }} 种类型</span>
      </article>

      <article class="metric-card" style="--metric-accent: #16a34a; --metric-bg: #ecfdf5">
        <div class="metric-card__top">
          <span class="metric-card__label">ACTIVE 状态</span>
          <span class="metric-card__icon"><el-icon><CircleCheck /></el-icon></span>
        </div>
        <strong class="metric-card__value">{{ activeCount }}</strong>
        <span class="metric-card__hint">个可连通资产</span>
      </article>

      <article class="metric-card" style="--metric-accent: #dc2626; --metric-bg: #fef2f2">
        <div class="metric-card__top">
          <span class="metric-card__label">L3 / L4 敏感数据源</span>
          <span class="metric-card__icon"><el-icon><Warning /></el-icon></span>
        </div>
        <strong class="metric-card__value">{{ sensitiveCount }}</strong>
        <span class="metric-card__hint">个数据源需重点审批与脱敏校验</span>
      </article>

      <article class="metric-card" style="--metric-accent: #0369a1; --metric-bg: #f0f9ff">
        <div class="metric-card__top">
          <span class="metric-card__label">部署环境分布</span>
          <span class="metric-card__icon"><el-icon><DataLine /></el-icon></span>
        </div>
        <div class="env-tags">
          <el-tag
            v-for="item in environmentCounts"
            :key="item.environment"
            size="small"
            :type="tagType(item.badge)"
            effect="plain"
            round
          >
            {{ item.label }} · {{ item.count }}
          </el-tag>
        </div>
        <span class="metric-card__hint">全部凭据以受管引用存储，响应不含密文</span>
      </article>
    </section>

    <DatasourceListPanel
      :datasources="datasources"
      :loading="loading"
      :list-error="listError"
      :test-states="testStates"
      :copied-id="copiedId"
      :can-create="canCreate"
      :can-test="canTest"
      :can-explore="canExplore"
      @refresh="loadDataSources()"
      @create="openCreate"
      @test="runConnectionTest"
      @explore="openExplorer"
      @edit="openEdit"
      @remove="removeDatasource"
      @copy-secret="copySecretUri"
    />

    <DatasourceFormModal
      v-model:open="formOpen"
      :mode="formMode"
      :target="editTarget"
      :can-create="canCreate"
      @saved="onFormSaved"
    />

    <MetadataProfileViewer
      v-model:open="explorerOpen"
      :datasource="activeDatasource"
      :can-explore="canExplore"
      :role-label="auth.roleLabel"
      @explored="onExplored"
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

.hero-tags .el-tag {
  display: inline-flex;
  align-items: center;
  gap: 4px;
}

.env-tags {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin: 8px 0 4px;
}
</style>
