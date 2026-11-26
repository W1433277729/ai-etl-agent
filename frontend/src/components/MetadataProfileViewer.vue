<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { Lock } from '@element-plus/icons-vue'

import { describeApiError } from '@/api/client'
import {
  datasourceApi,
  type ColumnMeta,
  type DataSource,
  type DataSourceExploreRequest,
  type MetadataProfile,
  type PiiColumnInfo,
  type SensitivityLevel,
} from '@/api/datasources'
import {
  DATASOURCE_STATUS_META,
  DATASOURCE_TYPE_META,
  PII_META,
  SENSITIVITY_META,
  datasourceTypeVisual,
  formatBytes,
  formatCount,
  formatDateTime,
  piiMethodLabel,
} from '@/utils/datasourceMeta'
import { tagType } from '@/utils/tags'

const props = defineProps<{
  open: boolean
  datasource: DataSource | null
  canExplore: boolean
  roleLabel: string
}>()

const emit = defineEmits<{
  (event: 'update:open', value: boolean): void
  (event: 'explored', count: number): void
}>()

type ExplorerTab = 'schema' | 'stats' | 'samples'
type ExploreScope = 'all' | 'table'

const profiles = ref<MetadataProfile[]>([])
const activeProfileId = ref('')
const activeTab = ref<ExplorerTab>('schema')
const exploreScope = ref<ExploreScope>('all')
const exploreTable = ref('')
const exploring = ref(false)
const profileLoading = ref(false)
const exploreError = ref('')

const activeProfile = computed<MetadataProfile | null>(() => {
  if (profiles.value.length === 0) return null
  return (
    profiles.value.find((profile) => profile.id === activeProfileId.value) ??
    profiles.value[0]
  )
})

const activeColumns = computed<ColumnMeta[]>(
  () => activeProfile.value?.schema_snapshot.columns ?? [],
)

const primaryKeySet = computed(
  () => new Set<string>(activeProfile.value?.schema_snapshot.primary_keys ?? []),
)

const activePiiMap = computed<Record<string, PiiColumnInfo>>(() =>
  Object.fromEntries(
    (activeProfile.value?.pii_columns ?? []).map((column) => [column.column_name, column]),
  ),
)

const activeSensitivity = computed<SensitivityLevel | null>(
  () =>
    activeProfile.value?.schema_snapshot.inferred_sensitivity ??
    props.datasource?.sensitivity_level ??
    null,
)

const sampleColumns = computed<string[]>(() => {
  const profile = activeProfile.value
  if (!profile) return []
  const ordered: string[] = []
  const seen = new Set<string>()
  for (const column of profile.schema_snapshot.columns ?? []) {
    ordered.push(column.name)
    seen.add(column.name)
  }
  for (const row of profile.masked_samples) {
    for (const key of Object.keys(row)) {
      if (!seen.has(key)) {
        ordered.push(key)
        seen.add(key)
      }
    }
  }
  return ordered
})

async function refreshProfiles(): Promise<void> {
  if (!props.datasource) return
  profileLoading.value = true
  exploreError.value = ''
  try {
    const response = await datasourceApi.listProfiles(props.datasource.id)
    profiles.value = response
    if (response.length > 0) {
      const stillActive = response.some((profile) => profile.id === activeProfileId.value)
      if (!stillActive) activeProfileId.value = response[0].id
    } else {
      activeProfileId.value = ''
    }
  } catch (error) {
    exploreError.value = describeApiError(error)
  } finally {
    profileLoading.value = false
  }
}

async function runExplore(): Promise<void> {
  if (!props.datasource) return
  if (!props.canExplore) {
    exploreError.value = '当前角色无只读探查权限（需要 DEVELOPER）'
    return
  }
  const tableName = exploreTable.value.trim()
  if (exploreScope.value === 'table' && !tableName) {
    exploreError.value = '请输入要探查的单表名称，例如 orders'
    return
  }
  exploreError.value = ''
  exploring.value = true
  try {
    const payload: DataSourceExploreRequest | undefined =
      exploreScope.value === 'table' ? { table_name: tableName } : undefined
    const response = await datasourceApi.explore(props.datasource.id, payload)
    profiles.value = response
    activeProfileId.value = response[0]?.id ?? ''
    activeTab.value = 'schema'
    emit('explored', response.length)
  } catch (error) {
    exploreError.value = describeApiError(error)
  } finally {
    exploring.value = false
  }
}

watch(
  () => [props.open, props.datasource?.id] as const,
  ([open]) => {
    if (open && props.datasource) {
      profiles.value = []
      activeProfileId.value = ''
      activeTab.value = 'schema'
      exploreScope.value = 'all'
      exploreTable.value = ''
      exploreError.value = ''
      void refreshProfiles()
    }
  },
)

function piiFor(columnName: string): PiiColumnInfo | undefined {
  return activePiiMap.value[columnName]
}

function isMasked(value: unknown): boolean {
  return typeof value === 'string' && value.includes('*')
}

function displayCell(value: unknown): string {
  if (value === null || value === undefined) return 'NULL'
  if (typeof value === 'object') return JSON.stringify(value)
  return String(value)
}
</script>

<template>
  <el-drawer
    :model-value="open"
    size="86%"
    :with-header="true"
    :title="datasource?.name ?? '只读元数据探查'"
    @update:model-value="(val: boolean) => emit('update:open', val)"
  >
    <template #header>
      <div class="explorer-title">
        <span
          v-if="datasource"
          class="ds-type"
          :style="datasourceTypeVisual(datasource.ds_type)"
        >
          {{ DATASOURCE_TYPE_META[datasource.ds_type].short }}
        </span>
        <div>
          <h2>{{ datasource?.name ?? '元数据探查' }}</h2>
          <p v-if="datasource">
            {{ DATASOURCE_TYPE_META[datasource.ds_type].label }} ·
            <code>{{ datasource.host }}:{{ datasource.port }}</code>
            / {{ datasource.database_name }}
          </p>
        </div>
      </div>
    </template>

    <div class="explorer-body">
      <div v-if="datasource" class="explorer-secret">
        <span class="explorer-secret__label"><el-icon><Lock /></el-icon> 受管凭据</span>
        <code class="secret-uri">{{ datasource.secret_uri }}</code>
        <el-tag size="small" type="success" effect="plain" round>零明文</el-tag>
        <el-tag
          size="small"
          :type="tagType(SENSITIVITY_META[datasource.sensitivity_level].badge)"
          effect="plain"
          round
        >
          {{ SENSITIVITY_META[datasource.sensitivity_level].label }}
        </el-tag>
        <el-tag
          size="small"
          :type="tagType(DATASOURCE_STATUS_META[datasource.status].badge)"
          effect="plain"
          round
        >
          {{ DATASOURCE_STATUS_META[datasource.status].label }}
        </el-tag>
      </div>

      <el-alert
        v-if="!canExplore"
        type="info"
        show-icon
        :closable="false"
        title="当前视角只读"
        :description="`当前为「${roleLabel}」视角，可查看已持久化快照，但发起新的只读探查需要 DEVELOPER。`"
      />

      <div class="explore-toolbar">
        <el-radio-group v-model="exploreScope" size="small">
          <el-radio-button value="all">全库探查</el-radio-button>
          <el-radio-button value="table">指定单表</el-radio-button>
        </el-radio-group>
        <el-input
          v-if="exploreScope === 'table'"
          v-model="exploreTable"
          class="scope-input"
          placeholder="表名，例如 orders / public.users"
          clearable
          @keyup.enter="runExplore"
        />
        <el-button
          type="primary"
          :loading="exploring"
          :disabled="!canExplore"
          @click="runExplore"
        >
          执行只读探查
        </el-button>
        <el-button :loading="profileLoading" @click="refreshProfiles">刷新快照</el-button>
      </div>

      <p class="readonly-note">
        <el-icon><Lock /></el-icon>
        会话级 <code>SET SESSION TRANSACTION READ ONLY</code> · 5 秒超时 ·
        仅 <code>LIMIT 10</code> 采样 · 写入前完成手机号 / 身份证 / 邮箱 / 姓名等 PII 脱敏
      </p>

      <el-alert
        v-if="exploreError"
        type="error"
        show-icon
        :closable="false"
        :title="exploreError"
      />

      <div v-if="profileLoading" class="explorer-loading">
        <el-skeleton :rows="6" animated />
      </div>

      <el-empty v-else-if="profiles.length === 0" description="尚未生成元数据快照">
        <p class="empty-hint">
          点击“执行只读探查”触发一次安全探查。后端会开启只读事务、限制 5 秒超时，
          并将采样结果脱敏后写入 <code class="code-inline">metadata_profiles</code>。
        </p>
        <el-button v-if="canExplore" type="primary" :loading="exploring" @click="runExplore">
          立即执行只读探查
        </el-button>
      </el-empty>

      <template v-else>
        <el-radio-group
          :model-value="activeProfileId"
          size="small"
          class="profile-selector"
          @update:model-value="activeProfileId = String($event)"
        >
          <el-radio-button v-for="profile in profiles" :key="profile.id" :value="profile.id">
            {{ profile.table_name }} · {{ profile.pii_columns.length }} PII ·
            {{
              profile.approx_row_count === null
                ? '行数未知'
                : `${formatCount(profile.approx_row_count)} 行`
            }}
          </el-radio-button>
        </el-radio-group>

        <template v-if="activeProfile">
          <el-tabs v-model="activeTab" class="explorer-tabs">
            <el-tab-pane name="schema">
              <template #label>
                字段 Schema <el-badge :value="activeColumns.length" type="info" />
              </template>
              <el-table :data="activeColumns" size="small" border stripe>
                <el-table-column label="列名" min-width="170">
                  <template #default="{ row }"><code>{{ row.name }}</code></template>
                </el-table-column>
                <el-table-column prop="data_type" label="数据类型" min-width="140" />
                <el-table-column label="可空" width="86">
                  <template #default="{ row }">
                    <el-tag size="small" type="info" effect="plain">
                      {{ row.nullable ? 'YES' : 'NO' }}
                    </el-tag>
                  </template>
                </el-table-column>
                <el-table-column label="主键" width="86">
                  <template #default="{ row }">
                    <el-tag v-if="primaryKeySet.has(row.name)" size="small" type="warning" effect="plain">
                      PK
                    </el-tag>
                    <span v-else class="muted-text">—</span>
                  </template>
                </el-table-column>
                <el-table-column label="PII 敏感标签" min-width="170">
                  <template #default="{ row }">
                    <el-tag
                      v-if="piiFor(row.name)"
                      size="small"
                      :type="tagType(PII_META[piiFor(row.name)!.pii_type].badge)"
                      effect="plain"
                    >
                      {{ PII_META[piiFor(row.name)!.pii_type].label }} ·
                      {{ piiMethodLabel(piiFor(row.name)!.detection_method) }}
                    </el-tag>
                    <span v-else class="muted-text">—</span>
                  </template>
                </el-table-column>
                <el-table-column label="敏感级" width="110">
                  <template #default="{ row }">
                    <el-tag
                      v-if="piiFor(row.name)"
                      size="small"
                      :type="tagType(SENSITIVITY_META[piiFor(row.name)!.sensitivity_level].badge)"
                      effect="plain"
                    >
                      {{ SENSITIVITY_META[piiFor(row.name)!.sensitivity_level].label }}
                    </el-tag>
                    <span v-else class="muted-text">—</span>
                  </template>
                </el-table-column>
              </el-table>
              <div class="schema-foot">
                <span>
                  主键
                  <code v-if="primaryKeySet.size > 0">{{ Array.from(primaryKeySet).join(', ') }}</code>
                  <span v-else class="muted-text">未声明</span>
                </span>
                <span v-if="activeSensitivity">
                  整表推断分级
                  <el-tag size="small" :type="tagType(SENSITIVITY_META[activeSensitivity].badge)" effect="plain">
                    {{ SENSITIVITY_META[activeSensitivity].label }}
                  </el-tag>
                </span>
              </div>
            </el-tab-pane>

            <el-tab-pane name="stats">
              <template #label>
                统计信息 <el-badge :value="activeProfile.pii_columns.length" type="warning" />
              </template>
              <div class="stats-grid">
                <div class="stat-tile">
                  <span>近似行数</span>
                  <strong>{{ formatCount(activeProfile.approx_row_count) }}</strong>
                  <small>来自系统表估算，不执行无界 COUNT(*)</small>
                </div>
                <div class="stat-tile">
                  <span>近似字节数</span>
                  <strong>{{ formatBytes(activeProfile.approx_bytes) }}</strong>
                  <small>系统表统计值，仅用于容量评估</small>
                </div>
                <div class="stat-tile">
                  <span>PII 敏感列</span>
                  <strong>{{ activeProfile.pii_columns.length }}</strong>
                  <small>字段名语义 + 样本值正则双识别</small>
                </div>
                <div class="stat-tile">
                  <span>整表敏感分级</span>
                  <strong>
                    {{ activeSensitivity ? SENSITIVITY_META[activeSensitivity].label : '未推断' }}
                  </strong>
                  <small>取所有 PII 列中的最高等级</small>
                </div>
              </div>

              <el-card shadow="never" class="pii-panel">
                <template #header>
                  <div class="card-panel__head" style="padding: 0; border: none">
                    <div>
                      <h3>PII 敏感列明细</h3>
                      <p>字段名语义与样本值正则双识别结果</p>
                    </div>
                    <el-tag size="small" effect="plain">{{ activeProfile.pii_columns.length }} 列</el-tag>
                  </div>
                </template>
                <el-table v-if="activeProfile.pii_columns.length > 0" :data="activeProfile.pii_columns" size="small">
                  <el-table-column label="列名" min-width="150">
                    <template #default="{ row }"><code>{{ row.column_name }}</code></template>
                  </el-table-column>
                  <el-table-column label="PII 类型" width="110">
                    <template #default="{ row }">
                      <el-tag size="small" :type="tagType(PII_META[row.pii_type as keyof typeof PII_META].badge)" effect="plain">
                        {{ PII_META[row.pii_type as keyof typeof PII_META].label }}
                      </el-tag>
                    </template>
                  </el-table-column>
                  <el-table-column label="识别方式" min-width="130">
                    <template #default="{ row }">{{ piiMethodLabel(row.detection_method) }}</template>
                  </el-table-column>
                  <el-table-column label="敏感级" width="120">
                    <template #default="{ row }">
                      <el-tag
                        size="small"
                        :type="tagType(SENSITIVITY_META[row.sensitivity_level as keyof typeof SENSITIVITY_META].badge)"
                        effect="plain"
                      >
                        {{ SENSITIVITY_META[row.sensitivity_level as keyof typeof SENSITIVITY_META].label }}
                      </el-tag>
                    </template>
                  </el-table-column>
                </el-table>
                <p v-else class="pii-empty">
                  未识别到 PII 敏感列；该表按 L2_INTERNAL 处理。样本仍会经过 JSON 安全归一。
                </p>
              </el-card>
            </el-tab-pane>

            <el-tab-pane name="samples">
              <template #label>
                脱敏样本 <el-badge :value="activeProfile.masked_samples.length" type="success" />
              </template>
              <div class="sample-note">
                <span class="sample-legend">
                  <mark class="masked">138****5678</mark>
                  黄色高亮为已脱敏值
                </span>
                <span>
                  仅展示 <code>LIMIT 10</code> 采样行；凭据类列已整列剔除，不可反推原文。
                </span>
              </div>

              <el-table
                v-if="activeProfile.masked_samples.length > 0"
                :data="activeProfile.masked_samples"
                size="small"
                border
              >
                <el-table-column v-for="column in sampleColumns" :key="column" :min-width="130">
                  <template #header>
                    <span class="sample-th">
                      <code>{{ column }}</code>
                      <el-tag
                        v-if="piiFor(column)"
                        size="small"
                        :type="tagType(PII_META[piiFor(column)!.pii_type].badge)"
                        effect="plain"
                      >
                        {{ PII_META[piiFor(column)!.pii_type].label }}
                      </el-tag>
                    </span>
                  </template>
                  <template #default="{ row }">
                    <mark v-if="isMasked(row[column])" class="masked">{{ displayCell(row[column]) }}</mark>
                    <span v-else-if="row[column] === null || row[column] === undefined" class="muted-text">
                      NULL
                    </span>
                    <span v-else>{{ displayCell(row[column]) }}</span>
                  </template>
                </el-table-column>
              </el-table>
              <el-empty v-else description="本次采样为空">
                <p class="empty-hint">目标表可能无数据，或当前只读账号无 SELECT 权限。</p>
              </el-empty>
            </el-tab-pane>
          </el-tabs>

          <p class="explored-at">探查于 {{ formatDateTime(activeProfile.explored_at) }}</p>
        </template>
      </template>
    </div>

    <template #footer>
      <div class="drawer-footer">
        <span class="drawer-footer__note">
          共 {{ profiles.length }} 份快照 · 仅展示脱敏元数据与掩码样本
        </span>
        <el-button @click="emit('update:open', false)">关闭</el-button>
      </div>
    </template>
  </el-drawer>
</template>

<style scoped>
.explorer-title {
  display: flex;
  align-items: center;
  gap: 12px;
  min-width: 0;
}

.ds-type {
  display: inline-grid;
  place-items: center;
  width: 42px;
  height: 42px;
  flex-shrink: 0;
  border-radius: 10px;
  font-size: 11px;
  font-weight: 800;
}

.explorer-title h2 {
  margin: 0;
  font-size: 17px;
  font-weight: 650;
  color: var(--app-text-strong);
}

.explorer-title p {
  margin: 2px 0 0;
  font-size: 12px;
  color: var(--app-text-muted);
}

.explorer-body {
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.explorer-secret {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
  padding: 12px 14px;
  border: 1px solid #dbe4ff;
  border-radius: 10px;
  background: #f8faff;
}

.explorer-secret__label {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  font-size: 12px;
  font-weight: 600;
  color: #475569;
}

.secret-uri {
  flex: 1;
  min-width: 220px;
  padding: 5px 8px;
  border-radius: 6px;
  background: #fff;
  border: 1px solid #e2e8f0;
  color: var(--app-primary);
  font-size: 11px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.explore-toolbar {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
}

.scope-input {
  width: 280px;
}

.readonly-note {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
  margin: 0;
  padding: 9px 12px;
  border-radius: 8px;
  background: #f8fafc;
  font-size: 11.5px;
  color: var(--app-text-muted);
}

.explorer-loading {
  padding: 12px;
}

.empty-hint {
  margin: 0 0 12px;
  font-size: 12.5px;
  color: var(--app-text-muted);
  max-width: 52ch;
}

.profile-selector {
  flex-wrap: wrap;
}

.explorer-tabs {
  margin-top: 2px;
}

.schema-foot {
  display: flex;
  align-items: center;
  gap: 20px;
  flex-wrap: wrap;
  margin-top: 10px;
  font-size: 11.5px;
  color: var(--app-text-muted);
}

.stats-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 10px;
}

.stat-tile {
  display: flex;
  flex-direction: column;
  padding: 13px 14px;
  border: 1px solid var(--app-border);
  border-radius: 11px;
  background: #fff;
}

.stat-tile span {
  font-size: 11.5px;
  color: var(--app-text-muted);
}

.stat-tile strong {
  margin: 4px 0 2px;
  font-size: 20px;
  font-weight: 700;
  color: var(--app-text-strong);
}

.stat-tile small {
  font-size: 10.5px;
  color: #94a3b8;
  line-height: 1.45;
}

.pii-panel {
  margin-top: 14px;
}

.pii-empty {
  margin: 0;
  padding: 18px 4px;
  font-size: 12.5px;
  color: var(--app-text-muted);
}

.sample-note {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  margin-bottom: 10px;
  font-size: 11.5px;
  color: var(--app-text-muted);
}

.sample-legend,
.sample-th {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}

.explored-at {
  margin: 10px 0 0;
  font-size: 11px;
  color: #94a3b8;
}

.drawer-footer {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
}

.drawer-footer__note {
  font-size: 11.5px;
  color: var(--app-text-muted);
}

@media (max-width: 1200px) {
  .stats-grid {
    grid-template-columns: 1fr 1fr;
  }
}

@media (max-width: 760px) {
  .stats-grid {
    grid-template-columns: 1fr;
  }
}
</style>
