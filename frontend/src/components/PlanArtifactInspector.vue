<script setup lang="ts">
import { storeToRefs } from 'pinia'
import { computed, defineAsyncComponent, ref, watch } from 'vue'
import { CopyDocument } from '@element-plus/icons-vue'

import DagTopologyCanvas from '@/components/DagTopologyCanvas.vue'
import type { PiiTransform } from '@/api/studio'
import { useStudioStore } from '@/stores/studioStore'
import { tagType } from '@/utils/tags'

const HoconDiffViewer = defineAsyncComponent(() => import('@/components/HoconDiffViewer.vue'))

export type StudioTab = 'plan' | 'hocon' | 'mapping' | 'diff'

const props = defineProps<{
  activeTab: StudioTab
  copiedKey: string
}>()

const emit = defineEmits<{
  (event: 'update:activeTab', value: StudioTab): void
  (event: 'copy', payload: { text: string; key: string }): void
}>()

const studio = useStudioStore()
const {
  isGenerating,
  candidatePlan,
  planJson,
  hoconText,
  dag,
  versions,
  versionsLoading,
  versionsError,
  diffResult,
  diffLoading,
  diffError,
  diffOriginalHocon,
  diffModifiedHocon,
  latestFrozenVersion,
} = storeToRefs(studio)

const selectedV1 = ref('')
const selectedV2 = ref('')

const PII_META: Record<PiiTransform, { label: string; example: string; badge: string }> = {
  NONE: { label: '不脱敏', example: '—', badge: 'badge-slate' },
  MASK_PHONE: { label: '手机号', example: '138****5678', badge: 'badge-amber' },
  MASK_ID_CARD: { label: '身份证', example: '110101********1234', badge: 'badge-red' },
  MASK_EMAIL: { label: '邮箱', example: 'a***z@example.com', badge: 'badge-amber' },
  MASK_NAME: { label: '姓名', example: '张*', badge: 'badge-amber' },
}

const mappingRows = computed(() =>
  (candidatePlan.value?.field_mappings ?? []).map((mapping, index) => ({
    key: `${mapping.target_column}-${index}`,
    source: `${mapping.source_table}.${mapping.source_column}`,
    target: mapping.target_column,
    cast: mapping.cast_to ?? '—',
    pii: mapping.pii_transform,
    piiMeta: PII_META[mapping.pii_transform],
  })),
)

const dedupSummary = computed(() => {
  const dedup = candidatePlan.value?.dedup_strategy
  if (!dedup) return '未启用'
  return `${dedup.partition_keys.join(' + ')} · ${dedup.order_by_column} ${dedup.order_direction}`
})

const qualityRuleCount = computed<number | null>(() => {
  const versionId = latestFrozenVersion.value?.id
  if (!versionId) return null
  const detail = studio.versionDetails[versionId]
  return detail ? detail.quality_contract.rules.length : null
})

const versionOptions = computed(() =>
  versions.value.map((version) => ({
    id: version.id,
    label: `v${version.version_no} · ${version.version_sha256.slice(0, 10)}…`,
  })),
)

const showDiffPlaceholder = computed(
  () => !diffLoading.value && (!diffResult.value || selectedV1.value === selectedV2.value),
)

function ensureDiffSelection(): void {
  if (versions.value.length < 2) return
  if (!selectedV1.value || !selectedV2.value) {
    selectedV1.value = versions.value[1].id
    selectedV2.value = versions.value[0].id
  }
}

watch(
  () => props.activeTab,
  async (tab) => {
    if (tab === 'diff') {
      if (versions.value.length === 0) await studio.loadVersions()
      ensureDiffSelection()
    }
  },
)

watch(versions, ensureDiffSelection)

watch([selectedV1, selectedV2], ([v1, v2]) => {
  if (v1 && v2 && v1 !== v2) {
    void studio.loadDiff(v1, v2)
  }
})
</script>

<template>
  <main class="studio-col studio-col--center">
    <el-card shadow="never" class="dag-card">
      <template #header>
        <div class="panel-head">
          <div>
            <p class="panel-kicker">02 · Topology</p>
            <h3>方案配置与拓扑审查</h3>
          </div>
          <el-tag v-if="dag" size="small" type="success" effect="plain" round>DAG 已生成</el-tag>
          <el-tag v-else size="small" type="info" effect="plain" round>等待候选方案</el-tag>
        </div>
      </template>
      <div class="dag-body">
        <DagTopologyCanvas :dag="dag" :loading="isGenerating" />
      </div>
    </el-card>

    <el-card shadow="never" class="review-card">
      <el-tabs
        :model-value="activeTab"
        class="review-tabs"
        @update:model-value="(val: string | number) => emit('update:activeTab', val as StudioTab)"
      >
        <el-tab-pane name="plan" label="EtlPlan">
          <template v-if="candidatePlan">
            <div class="plan-summary">
              <el-tag size="small" effect="plain" round>
                源表 <strong>{{ candidatePlan.source_tables.length }}</strong>
              </el-tag>
              <el-tag size="small" effect="plain" round>
                映射 <strong>{{ candidatePlan.field_mappings.length }}</strong>
              </el-tag>
              <el-tag size="small" effect="plain" round>
                Join <strong>{{ candidatePlan.join_conditions.length }}</strong>
              </el-tag>
              <el-tag size="small" effect="plain" round>
                去重 <strong>{{ dedupSummary }}</strong>
              </el-tag>
              <el-tag size="small" effect="plain" round>
                写入 <strong>{{ candidatePlan.write_mode }}</strong>
              </el-tag>
              <el-button size="small" @click="emit('copy', { text: planJson, key: 'plan' })">
                <el-icon><CopyDocument /></el-icon>
                {{ copiedKey === 'plan' ? '已复制' : '复制 JSON' }}
              </el-button>
            </div>
            <pre class="json-view">{{ planJson }}</pre>
            <div class="table-summary">
              <span>目标表 <code>{{ candidatePlan.target_table }}</code></span>
              <span>影子表 <code>{{ candidatePlan.shadow_table }}</code></span>
              <span>错误表 <code>{{ candidatePlan.error_table }}</code></span>
            </div>
          </template>
          <el-empty v-else description="尚未生成 EtlPlan" :image-size="72">
            <p class="inline-empty-text">填写需求并点击“生成候选方案”，或先完成左侧澄清表单。</p>
          </el-empty>
        </el-tab-pane>

        <el-tab-pane name="hocon" label="SeaTunnel HOCON">
          <div v-if="candidatePlan" class="hocon-summary">
            <el-tag size="small" type="success" effect="plain" round>只读预览</el-tag>
            <el-tag size="small" type="success" effect="plain" round>凭据零明文</el-tag>
            <span class="hocon-note">
              仅保留 <code>${SECRET_SOURCE_PASSWORD}</code> /
              <code>${SECRET_TARGET_PASSWORD}</code> 占位符
            </span>
          </div>
          <HoconDiffViewer
            mode="single"
            :original="hoconText"
            :modified="hoconText"
            height="380px"
            empty-text="生成候选方案后，这里会展示 SeaTunnel HOCON 高亮文本"
          />
        </el-tab-pane>

        <el-tab-pane name="mapping">
          <template #label>
            字段映射与脱敏
            <el-badge v-if="mappingRows.length" :value="mappingRows.length" type="primary" />
          </template>
          <template v-if="candidatePlan">
            <div class="mapping-summary">
              <div class="mapping-stat">
                <span>主键</span>
                <strong>{{ candidatePlan.primary_keys.join(', ') || '未声明' }}</strong>
              </div>
              <div class="mapping-stat">
                <span>去重策略</span>
                <strong>{{ dedupSummary }}</strong>
              </div>
              <div class="mapping-stat">
                <span>PII 豁免</span>
                <strong>{{ candidatePlan.pii_waivers.length }} 项</strong>
              </div>
              <div class="mapping-stat">
                <span>质量规则</span>
                <strong>{{ qualityRuleCount === null ? '—' : `${qualityRuleCount} 条` }}</strong>
              </div>
            </div>
            <el-table :data="mappingRows" size="small" border>
              <el-table-column label="源字段" min-width="190">
                <template #default="{ row }"><code>{{ row.source }}</code></template>
              </el-table-column>
              <el-table-column label="目标字段" min-width="150">
                <template #default="{ row }"><code class="target-code">{{ row.target }}</code></template>
              </el-table-column>
              <el-table-column label="类型转换" min-width="130">
                <template #default="{ row }">
                  <el-tag size="small" type="info" effect="plain">{{ row.cast }}</el-tag>
                </template>
              </el-table-column>
              <el-table-column label="脱敏策略" width="120">
                <template #default="{ row }">
                  <el-tag size="small" :type="tagType(row.piiMeta.badge)" effect="plain">
                    {{ row.piiMeta.label }}
                  </el-tag>
                </template>
              </el-table-column>
              <el-table-column label="脱敏后示例" min-width="160">
                <template #default="{ row }">
                  <mark v-if="row.pii !== 'NONE'" class="masked">{{ row.piiMeta.example }}</mark>
                  <span v-else class="muted-text">原文直通</span>
                </template>
              </el-table-column>
            </el-table>
            <p class="mapping-foot">
              脱敏 SQL 由 <code>pii_transform</code> 确定性编译；凭据列不会进入任何样本或 HOCON 明文。
            </p>
          </template>
          <el-empty v-else description="尚无字段映射" :image-size="72">
            <p class="inline-empty-text">
              候选 EtlPlan 生成后，这里展示源字段 → 目标字段、类型转换与 PII 脱敏前后对照。
            </p>
          </el-empty>
        </el-tab-pane>

        <el-tab-pane name="diff">
          <template #label>
            版本 Diff
            <el-badge v-if="versions.length" :value="versions.length" type="info" />
          </template>
          <div class="diff-toolbar">
            <div class="diff-select">
              <label>基线版本</label>
              <el-select v-model="selectedV1" placeholder="请选择" style="width: 100%">
                <el-option
                  v-for="option in versionOptions"
                  :key="option.id"
                  :value="option.id"
                  :label="option.label"
                />
              </el-select>
            </div>
            <span class="diff-arrow">→</span>
            <div class="diff-select">
              <label>目标版本</label>
              <el-select v-model="selectedV2" placeholder="请选择" style="width: 100%">
                <el-option
                  v-for="option in versionOptions"
                  :key="option.id"
                  :value="option.id"
                  :label="option.label"
                />
              </el-select>
            </div>
            <el-button
              size="small"
              :loading="diffLoading"
              :disabled="!selectedV1 || !selectedV2 || selectedV1 === selectedV2"
              @click="studio.loadDiff(selectedV1, selectedV2)"
            >
              重新对比
            </el-button>
          </div>

          <el-skeleton v-if="versionsLoading" :rows="3" animated class="diff-loading" />
          <el-alert
            v-else-if="versionsError"
            type="error"
            show-icon
            :closable="false"
            :title="versionsError"
          />
          <el-empty
            v-else-if="versions.length < 2"
            description="至少需要两个不可变版本"
            :image-size="72"
          >
            <p class="inline-empty-text">
              当前已冻结 {{ versions.length }} 个版本。修改需求并重新冻结后，即可进行 HOCON 与字段映射的双栏 Diff。
            </p>
          </el-empty>
          <template v-else>
            <el-alert v-if="diffError" type="error" show-icon :closable="false" :title="diffError" />
            <div v-if="diffResult" class="diff-metrics">
              <el-tag size="small" type="success" effect="plain">
                新增字段 +{{ diffResult.schema_mapping.added.length }}
              </el-tag>
              <el-tag size="small" type="danger" effect="plain">
                删除字段 −{{ diffResult.schema_mapping.removed.length }}
              </el-tag>
              <el-tag size="small" type="warning" effect="plain">
                变更字段 {{ diffResult.schema_mapping.changed.length }}
              </el-tag>
              <el-tag size="small" type="info" effect="plain">
                质量规则变更
                {{
                  diffResult.quality_rules.added.length +
                  diffResult.quality_rules.removed.length +
                  diffResult.quality_rules.changed.length
                }}
              </el-tag>
              <el-tag v-if="diffResult.hocon_identical" size="small" type="success" effect="plain">
                HOCON 完全一致
              </el-tag>
            </div>
            <HoconDiffViewer
              v-if="diffResult"
              mode="diff"
              :original="diffOriginalHocon"
              :modified="diffModifiedHocon"
              height="360px"
              :loading="diffLoading"
              empty-text="版本详情尚未加载"
            />
            <el-empty
              v-else-if="showDiffPlaceholder"
              description="选择两个版本开始对比"
              :image-size="72"
            >
              <p class="inline-empty-text">
                Diff 会同时展示 HOCON 双栏差异、字段映射变更与质量规则变更。
              </p>
            </el-empty>
          </template>
        </el-tab-pane>
      </el-tabs>
    </el-card>
  </main>
</template>

<style scoped>
.studio-col {
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.panel-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 10px;
}

.panel-kicker {
  margin: 0 0 2px;
  font-size: 10px;
  font-weight: 700;
  letter-spacing: 1.1px;
  text-transform: uppercase;
  color: #94a3b8;
}

.panel-head h3 {
  margin: 0;
  font-size: 14px;
  font-weight: 650;
  color: var(--app-text-strong);
}

.dag-card :deep(.el-card__body) {
  padding: 0;
}

.review-card :deep(.el-card__body) {
  padding: 6px 18px 18px;
}

.review-tabs :deep(.el-tabs__header) {
  margin-bottom: 14px;
}

.review-tabs :deep(.el-tabs__item) {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}

.plan-summary,
.hocon-summary,
.diff-metrics {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  margin-bottom: 10px;
}

.hocon-note {
  font-size: 11px;
  color: var(--app-text-muted);
}

.json-view {
  max-height: 400px;
  margin: 0;
  padding: 14px 16px;
  overflow: auto;
  border: 1px solid #eef2f7;
  border-radius: 10px;
  background: #fbfdff;
  color: #1e293b;
  font-size: 11.5px;
  line-height: 1.65;
}

.table-summary {
  display: flex;
  flex-wrap: wrap;
  gap: 8px 18px;
  margin-top: 10px;
  font-size: 11.5px;
  color: var(--app-text-muted);
}

.mapping-summary {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 10px;
  margin-bottom: 12px;
}

.mapping-stat {
  display: flex;
  flex-direction: column;
  padding: 10px 12px;
  border: 1px solid #eef2f7;
  border-radius: 9px;
  background: #fbfdff;
}

.mapping-stat span {
  font-size: 10.5px;
  color: var(--app-text-muted);
}

.mapping-stat strong {
  margin-top: 2px;
  font-size: 12.5px;
  color: var(--app-text-strong);
  word-break: break-all;
}

.target-code {
  color: #1d4ed8;
}

.mapping-foot {
  margin: 10px 0 0;
  font-size: 11px;
  color: var(--app-text-muted);
}

.diff-toolbar {
  display: flex;
  align-items: flex-end;
  gap: 10px;
  flex-wrap: wrap;
  margin-bottom: 12px;
}

.diff-select {
  display: flex;
  flex-direction: column;
  gap: 4px;
  width: 240px;
}

.diff-select label {
  font-size: 11px;
  font-weight: 600;
  color: var(--app-text-muted);
}

.diff-arrow {
  padding-bottom: 7px;
  color: #94a3b8;
}

.diff-loading {
  padding: 8px 0;
}

.inline-empty-text {
  margin: 0 0 12px;
  max-width: 46ch;
  font-size: 11.5px;
  line-height: 1.6;
  color: var(--app-text-muted);
}

@media (max-width: 1100px) {
  .mapping-summary {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

@media (max-width: 720px) {
  .mapping-summary {
    grid-template-columns: 1fr;
  }

  .diff-select {
    width: 100%;
  }
}
</style>
