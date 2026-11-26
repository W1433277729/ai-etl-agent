<script setup lang="ts">
import { computed, ref } from 'vue'
import {
  CopyDocument,
  DataLine,
  Delete,
  Edit,
  Lock,
  Search,
  View,
} from '@element-plus/icons-vue'

import {
  DATASOURCE_TYPE_VALUES,
  type ConnectionTestResponse,
  type DataSource,
  type DataSourceType,
} from '@/api/datasources'
import {
  DATASOURCE_STATUS_META,
  DATASOURCE_TYPE_META,
  ENVIRONMENT_META,
  SENSITIVITY_META,
  databaseLabelFor,
  datasourceTypeVisual,
  formatDateTime,
} from '@/utils/datasourceMeta'
import { tagType } from '@/utils/tags'

export interface ConnectionTestState {
  loading: boolean
  result: ConnectionTestResponse | null
  error: string
}

const props = defineProps<{
  datasources: DataSource[]
  loading: boolean
  listError: string
  testStates: Record<string, ConnectionTestState>
  copiedId: string | null
  canCreate: boolean
  canTest: boolean
  canExplore: boolean
}>()

const emit = defineEmits<{
  (event: 'refresh'): void
  (event: 'create'): void
  (event: 'test', datasource: DataSource): void
  (event: 'explore', datasource: DataSource): void
  (event: 'edit', datasource: DataSource): void
  (event: 'remove', datasource: DataSource): void
  (event: 'copy-secret', datasource: DataSource): void
}>()

type FilterType = DataSourceType | 'ALL'

const searchKeyword = ref('')
const activeFilter = ref<FilterType>('ALL')

const visibleTypeFacets = computed(() => {
  const counts = new Map<DataSourceType, number>()
  for (const ds of props.datasources) {
    counts.set(ds.ds_type, (counts.get(ds.ds_type) ?? 0) + 1)
  }
  return DATASOURCE_TYPE_VALUES.map((type) => ({
    type,
    count: counts.get(type) ?? 0,
    ...DATASOURCE_TYPE_META[type],
  })).filter((facet) => facet.count > 0)
})

const filteredDatasources = computed(() => {
  const keyword = searchKeyword.value.trim().toLowerCase()
  return props.datasources.filter((ds) => {
    if (activeFilter.value !== 'ALL' && ds.ds_type !== activeFilter.value) {
      return false
    }
    if (!keyword) return true
    return [
      ds.name,
      ds.host,
      ds.database_name,
      ds.username,
      ds.secret_uri,
      DATASOURCE_TYPE_META[ds.ds_type].label,
    ].some((value) => value.toLowerCase().includes(keyword))
  })
})

function clearFilters(): void {
  activeFilter.value = 'ALL'
  searchKeyword.value = ''
}
</script>

<template>
  <el-card shadow="never">
    <div class="filter-bar">
      <el-radio-group v-model="activeFilter" size="small" class="filter-group">
        <el-radio-button value="ALL">全部 {{ datasources.length }}</el-radio-button>
        <el-radio-button
          v-for="facet in visibleTypeFacets"
          :key="facet.type"
          :value="facet.type"
        >
          <span class="filter-dot" :style="{ background: facet.color }" />
          {{ facet.label }} {{ facet.count }}
        </el-radio-button>
      </el-radio-group>
      <el-input
        v-model="searchKeyword"
        class="search-input"
        placeholder="搜索名称 / 主机 / 数据库 / secret://"
        clearable
      >
        <template #prefix>
          <el-icon><Search /></el-icon>
        </template>
      </el-input>
    </div>
  </el-card>

  <el-alert
    v-if="listError"
    type="error"
    show-icon
    :closable="false"
    title="数据源台账加载失败"
    :description="listError"
  >
    <template #default>
      <div class="alert-line">
        <span>数据源台账加载失败：{{ listError }}</span>
        <el-button link type="danger" size="small" @click="emit('refresh')">重试</el-button>
      </div>
    </template>
  </el-alert>

  <div v-if="loading && datasources.length === 0" class="ds-grid">
    <el-card v-for="index in 4" :key="index" shadow="never">
      <el-skeleton :rows="4" animated />
    </el-card>
  </div>

  <el-empty
    v-else-if="filteredDatasources.length === 0"
    :description="datasources.length === 0 ? '尚未接入任何数据源' : '没有符合筛选条件的数据源'"
  >
    <p class="empty-hint">
      {{
        datasources.length === 0
          ? '以 Developer 视角新增数据源后，即可执行只读连通性测试与脱敏元数据探查。'
          : '尝试清空搜索关键词或切换数据源类型筛选。'
      }}
    </p>
    <el-button v-if="datasources.length === 0 && canCreate" type="primary" @click="emit('create')">
      接入第一个数据源
    </el-button>
    <el-button v-else-if="datasources.length > 0" @click="clearFilters">清空筛选</el-button>
  </el-empty>

  <div v-else class="ds-grid">
    <el-card
      v-for="ds in filteredDatasources"
      :key="ds.id"
      shadow="never"
      class="ds-card"
    >
      <template #header>
        <div class="ds-card__head">
          <span class="ds-type" :style="datasourceTypeVisual(ds.ds_type)">
            {{ DATASOURCE_TYPE_META[ds.ds_type].short }}
          </span>
          <div class="ds-card__title">
            <h3>{{ ds.name }}</h3>
            <div class="ds-card__tags">
              <el-tag size="small" effect="plain" round>
                {{ DATASOURCE_TYPE_META[ds.ds_type].label }}
              </el-tag>
              <el-tag
                size="small"
                :type="tagType(ENVIRONMENT_META[ds.environment].badge)"
                effect="plain"
                round
              >
                {{ ENVIRONMENT_META[ds.environment].label }}
              </el-tag>
              <el-tag
                size="small"
                :type="tagType(DATASOURCE_STATUS_META[ds.status].badge)"
                effect="plain"
                round
              >
                {{ DATASOURCE_STATUS_META[ds.status].label }}
              </el-tag>
            </div>
          </div>
          <el-tag
            size="small"
            :type="tagType(SENSITIVITY_META[ds.sensitivity_level].badge)"
            effect="plain"
            round
          >
            {{ SENSITIVITY_META[ds.sensitivity_level].label }}
          </el-tag>
        </div>
      </template>

      <el-descriptions :column="2" size="small" class="ds-facts">
        <el-descriptions-item label="连接地址">
          <code>{{ ds.host }}</code><span class="ds-port">:{{ ds.port }}</span>
        </el-descriptions-item>
        <el-descriptions-item :label="databaseLabelFor(ds.ds_type)">
          {{ ds.database_name }}
        </el-descriptions-item>
        <el-descriptions-item label="账号">{{ ds.username }}</el-descriptions-item>
        <el-descriptions-item label="更新时间">
          {{ formatDateTime(ds.updated_at) }}
        </el-descriptions-item>
      </el-descriptions>

      <div class="secret-block">
        <div class="secret-block__head">
          <span><el-icon><Lock /></el-icon> 受管凭据引用</span>
          <el-tag size="small" type="success" effect="plain" round>零明文</el-tag>
        </div>
        <div class="secret-block__value">
          <code class="secret-uri" :title="ds.secret_uri">{{ ds.secret_uri }}</code>
          <el-button
            size="small"
            :title="`复制受管引用 ${ds.secret_uri}`"
            @click="emit('copy-secret', ds)"
          >
            <el-icon><CopyDocument /></el-icon>
            {{ copiedId === ds.id ? '已复制' : '复制' }}
          </el-button>
        </div>
        <div class="secret-block__foot">
          <span>凭据掩码 <code class="mask-hint">{{ ds.masked_credential_hint }}</code></span>
          <span>响应不含密码 / 密文 / nonce</span>
        </div>
      </div>

      <div v-if="testStates[ds.id]" class="test-panel">
        <el-alert
          v-if="testStates[ds.id].loading"
          type="info"
          show-icon
          :closable="false"
          title="正在建立 READ ONLY 会话并探测延迟…"
        />
        <el-alert
          v-else-if="testStates[ds.id].result"
          :type="testStates[ds.id].result?.reachable ? 'success' : 'error'"
          show-icon
          :closable="false"
          :title="testStates[ds.id].result?.reachable ? '连接可达' : '连接失败'"
        >
          <template #default>
            <div class="test-line">
              <span>延迟 {{ Math.round(testStates[ds.id].result?.latency_ms ?? 0) }} ms</span>
              <el-tag
                size="small"
                :type="testStates[ds.id].result?.readonly_enforced ? 'success' : 'danger'"
                effect="plain"
                round
              >
                {{ testStates[ds.id].result?.readonly_enforced ? 'READ ONLY 已锁定' : '只读未确认' }}
              </el-tag>
              <span>
                服务端版本 <code>{{ testStates[ds.id].result?.server_version || '未知' }}</code>
              </span>
            </div>
            <p v-if="testStates[ds.id].result?.error_message" class="test-error">
              {{ testStates[ds.id].result?.error_message }}
            </p>
          </template>
        </el-alert>
        <el-alert
          v-else-if="testStates[ds.id].error"
          type="error"
          show-icon
          :closable="false"
          :title="testStates[ds.id].error"
        />
      </div>

      <footer class="ds-actions">
        <el-button
          size="small"
          :loading="testStates[ds.id]?.loading"
          :disabled="!canTest"
          :title="canTest ? '发起只读连通性探测' : '需要 DEVELOPER 或 ADMIN 角色'"
          @click="emit('test', ds)"
        >
          <el-icon><DataLine /></el-icon>
          连通性测试
        </el-button>
        <el-button
          size="small"
          :disabled="!canExplore"
          :title="canExplore ? '打开只读元数据探查抽屉' : '需要 DEVELOPER 角色'"
          @click="emit('explore', ds)"
        >
          <el-icon><View /></el-icon>
          只读探查
        </el-button>
        <el-button
          size="small"
          :disabled="!canCreate"
          :title="canCreate ? '编辑连接信息或轮换凭据' : '需要 DEVELOPER'"
          @click="emit('edit', ds)"
        >
          <el-icon><Edit /></el-icon>
          编辑
        </el-button>
        <el-button
          size="small"
          type="danger"
          plain
          :disabled="!canCreate"
          :title="canCreate ? '删除数据源' : '需要 DEVELOPER'"
          @click="emit('remove', ds)"
        >
          <el-icon><Delete /></el-icon>
          删除
        </el-button>
        <el-button size="small" text type="primary" @click="emit('explore', ds)">
          查看快照 →
        </el-button>
      </footer>
    </el-card>
  </div>
</template>

<style scoped>
.filter-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 14px;
  flex-wrap: wrap;
}

.filter-group {
  flex-wrap: wrap;
}

.filter-dot {
  display: inline-block;
  width: 6px;
  height: 6px;
  margin-right: 5px;
  border-radius: 50%;
  vertical-align: middle;
}

.search-input {
  width: 320px;
  max-width: 100%;
}

.alert-line {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
}

.empty-hint {
  margin: 0 0 12px;
  font-size: 12.5px;
  color: var(--app-text-muted);
  max-width: 52ch;
}

.ds-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 14px;
}

.ds-card :deep(.el-card__header) {
  padding: 16px 18px 12px;
}

.ds-card :deep(.el-card__body) {
  padding: 14px 18px 16px;
}

.ds-card__head {
  display: flex;
  align-items: flex-start;
  gap: 12px;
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
  letter-spacing: 0.3px;
}

.ds-card__title {
  min-width: 0;
  flex: 1;
}

.ds-card__title h3 {
  margin: 0;
  font-size: 15px;
  font-weight: 650;
  color: var(--app-text-strong);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.ds-card__tags {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin-top: 6px;
}

.ds-facts {
  margin-top: 2px;
}

.ds-facts :deep(.el-descriptions__label) {
  width: 78px;
  color: var(--app-text-muted);
}

.ds-port {
  color: var(--app-text-muted);
}

.secret-block {
  margin-top: 10px;
  padding: 11px 12px;
  border: 1px solid #dbe4ff;
  border-radius: 10px;
  background: #f8faff;
}

.secret-block__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  font-size: 11.5px;
  font-weight: 600;
  color: #475569;
}

.secret-block__head span {
  display: inline-flex;
  align-items: center;
  gap: 4px;
}

.secret-block__value {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-top: 8px;
}

.secret-uri {
  flex: 1;
  min-width: 0;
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

.secret-block__foot {
  display: flex;
  flex-wrap: wrap;
  gap: 6px 14px;
  margin-top: 8px;
  font-size: 10.5px;
  color: var(--app-text-muted);
}

.mask-hint {
  color: #b45309;
}

.test-panel {
  margin-top: 10px;
}

.test-panel :deep(.el-alert__description) {
  margin-top: 4px;
}

.test-line {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 10px;
  font-size: 11.5px;
}

.test-error {
  margin: 6px 0 0;
  font-size: 11.5px;
}

.ds-actions {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
  margin-top: 12px;
  padding-top: 12px;
  border-top: 1px solid #f1f5f9;
}

.ds-actions .el-button:last-child {
  margin-left: auto;
}

@media (max-width: 1200px) {
  .ds-grid {
    grid-template-columns: 1fr 1fr;
  }
}

@media (max-width: 760px) {
  .ds-grid {
    grid-template-columns: 1fr;
  }

  .filter-bar {
    align-items: stretch;
  }

  .search-input {
    width: 100%;
  }
}
</style>
