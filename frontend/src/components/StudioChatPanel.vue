<script lang="ts">
export type ScenarioKey = 'scenario-1' | 'scenario-2'

export const SCENARIO_PRESETS: Record<
  ScenarioKey,
  { title: string; detail: string; prompt: string }
> = {
  'scenario-1': {
    title: '场景 1 · 宽表去重同步',
    detail: 'users + orders Join，按 order_id 去重保留最新一条，写入宽表影子表',
    prompt:
      '将源端 users 与 orders 两表按 user_id 关联，按 order_id 分组、按 updated_at DESC 保留最新一条去重，同步到数仓宽表 user_orders_wide；金额为负数的记录分流到错误表，影子表原子换入正式表。',
  },
  'scenario-2': {
    title: '场景 2 · 日志清洗入库',
    detail: '日志清洗 + response_latency_ms 格式过滤，拒绝率 > 20% 触发硬中断',
    prompt:
      '将源端日志表 raw_access_logs 清洗后写入数仓日志明细表 clean_access_logs；过滤 response_latency_ms 为 TIMEOUT_CORRUPTED 的记录，脏数据附带 error_code 分流到错误表，拒绝率超过 20% 时触发运行时监督硬中断。',
  },
}
</script>

<script setup lang="ts">
import { storeToRefs } from 'pinia'
import { computed, ref, watch } from 'vue'
import { RouterLink } from 'vue-router'
import { ElMessage } from 'element-plus'
import { MagicStick } from '@element-plus/icons-vue'

import type { ClarificationQuestion, PipelineListItem } from '@/api/studio'
import { useStudioStore, type StageStatus } from '@/stores/studioStore'
import { DATASOURCE_TYPE_META } from '@/utils/datasourceMeta'

const props = defineProps<{
  canOperate: boolean
  pipelines: PipelineListItem[]
  activeScenario: ScenarioKey | null
}>()

const emit = defineEmits<{
  (event: 'refresh-pipelines'): void
  (event: 'apply-scenario', key: ScenarioKey): void
  (event: 'generated'): void
}>()

const studio = useStudioStore()
const {
  datasources,
  datasourcesLoading,
  datasourcesError,
  compatibleDatasources,
  sourceDatasourceId,
  targetDatasourceId,
  sourceDatasource,
  targetDatasource,
  pipelineName,
  requirement,
  pipeline,
  chatResponse,
  isGenerating,
  isResuming,
  isInterrupted,
  clarificationRequest,
  clarificationAnswers,
  clarificationError,
  stageStates,
} = storeToRefs(studio)

const selectedPipelineId = ref(pipeline.value?.id ?? '')
const scenarioKeys: readonly ScenarioKey[] = ['scenario-1', 'scenario-2']

const compatibleLabel = computed(() =>
  compatibleDatasources.value.map((ds) => ({
    ...ds,
    typeLabel: DATASOURCE_TYPE_META[ds.ds_type]?.label ?? ds.ds_type,
  })),
)

watch(pipeline, (value) => {
  selectedPipelineId.value = value?.id ?? ''
})

async function onPipelineSelect(pipelineId: string): Promise<void> {
  const target = props.pipelines.find((item) => item.id === pipelineId)
  if (!target) return
  await studio.openPipeline(target)
  ElMessage.success(`已打开「${target.name}」`)
}

async function generatePlan(): Promise<void> {
  await studio.generate()
  if (chatResponse.value?.candidate_etl_plan) {
    emit('generated')
  }
}

function answerText(question: ClarificationQuestion): string {
  const value = clarificationAnswers.value[question.slot]
  return typeof value === 'string' ? value : ''
}

function answerBool(question: ClarificationQuestion): boolean {
  return Boolean(clarificationAnswers.value[question.slot])
}

function stageLabel(status: StageStatus): string {
  if (status === 'done') return '完成'
  if (status === 'active') return '进行中'
  if (status === 'failed') return '失败'
  return '等待'
}

function stageTag(status: StageStatus): 'success' | 'primary' | 'danger' | 'info' {
  if (status === 'done') return 'success'
  if (status === 'active') return 'primary'
  if (status === 'failed') return 'danger'
  return 'info'
}

function severityTag(severity: string): 'danger' | 'warning' | 'info' {
  if (severity === 'WARNING') return 'warning'
  return 'danger'
}
</script>

<template>
  <aside class="studio-col studio-col--left">
    <el-card shadow="never">
      <template #header>
        <div class="panel-head">
          <div>
            <p class="panel-kicker">01 · Input</p>
            <h3>需求输入与澄清</h3>
          </div>
          <el-tag size="small" effect="plain" round>Developer</el-tag>
        </div>
      </template>

      <div v-if="pipelines.length" class="pipeline-picker">
        <el-select
          v-model="selectedPipelineId"
          filterable
          size="small"
          placeholder="打开历史 Pipeline"
          style="flex: 1"
          @change="onPipelineSelect"
        >
          <el-option
            v-for="item in pipelines"
            :key="item.id"
            :label="`${item.name} · ${item.status} · ${item.version_total} 个版本`"
            :value="item.id"
          />
        </el-select>
        <el-button size="small" text @click="emit('refresh-pipelines')">刷新</el-button>
      </div>

      <el-alert
        v-if="datasourcesError"
        type="error"
        show-icon
        :closable="false"
        :title="datasourcesError"
      />

      <el-empty
        v-if="datasources.length === 0 && !datasourcesLoading"
        description="尚未接入数据源"
        :image-size="64"
      >
        <p class="inline-empty-text">请先在数据源资产页接入源端与目标端，并完成只读元数据探查。</p>
        <RouterLink to="/datasources">
          <el-button size="small">前往数据源</el-button>
        </RouterLink>
      </el-empty>
      <el-empty
        v-else-if="compatibleDatasources.length === 0 && !datasourcesLoading"
        description="暂无 JDBC 数据源"
        :image-size="64"
      >
        <p class="inline-empty-text">
          Studio 当前 HOCON 编译器支持 MySQL / PostgreSQL / Doris。
        </p>
        <RouterLink to="/datasources">
          <el-button size="small">前往数据源</el-button>
        </RouterLink>
      </el-empty>

      <el-form label-position="top" class="studio-form">
        <el-form-item label="方案名称">
          <el-input v-model="pipelineName" maxlength="128" placeholder="留空自动生成" />
        </el-form-item>

        <div class="source-grid">
          <el-form-item label="源端数据源">
            <el-select v-model="sourceDatasourceId" placeholder="请选择源端" style="width: 100%">
              <el-option
                v-for="item in compatibleLabel"
                :key="item.id"
                :value="item.id"
                :label="`${item.name} · ${item.typeLabel}`"
              />
            </el-select>
            <p v-if="sourceDatasource" class="field-hint">
              {{ DATASOURCE_TYPE_META[sourceDatasource.ds_type]?.label }} ·
              {{ sourceDatasource.environment }} · {{ sourceDatasource.database_name }}
            </p>
          </el-form-item>

          <el-form-item label="目标端数据源">
            <el-select v-model="targetDatasourceId" placeholder="请选择目标端" style="width: 100%">
              <el-option
                v-for="item in compatibleLabel"
                :key="item.id"
                :value="item.id"
                :label="`${item.name} · ${item.typeLabel}`"
                :disabled="item.id === sourceDatasourceId"
              />
            </el-select>
            <p v-if="targetDatasource" class="field-hint">
              {{ DATASOURCE_TYPE_META[targetDatasource.ds_type]?.label }} ·
              {{ targetDatasource.environment }} · {{ targetDatasource.database_name }}
            </p>
          </el-form-item>
        </div>

        <el-form-item label="自然语言需求">
          <el-input
            v-model="requirement"
            type="textarea"
            :rows="5"
            maxlength="4000"
            placeholder="例如：将 users 与 orders 两表按 user_id 关联，按 order_id 去重保留 updated_at 最新一条，写入 dw_orders_wide；负数金额分流错误表。"
          />
          <div class="requirement-foot">
            <span>LangGraph 会从需求中抽取源表、去重键、Join 与写入模式</span>
            <span>{{ requirement.length }} / 4000</span>
          </div>
        </el-form-item>
      </el-form>

      <div class="preset-grid">
        <button
          v-for="key in scenarioKeys"
          :key="key"
          type="button"
          class="preset-card"
          :class="{ active: activeScenario === key }"
          @click="emit('apply-scenario', key)"
        >
          <span class="preset-tag">{{ key === 'scenario-1' ? 'S1' : 'S2' }}</span>
          <strong>{{ SCENARIO_PRESETS[key].title.replace(/^场景 [12] · /, '') }}</strong>
          <span>{{ SCENARIO_PRESETS[key].detail }}</span>
        </button>
      </div>

      <el-button
        type="primary"
        class="generate-button"
        :loading="isGenerating"
        :disabled="!canOperate"
        :title="canOperate ? '创建 Pipeline 并运行 LangGraph' : '需要 DEVELOPER 角色'"
        @click="generatePlan"
      >
        <el-icon v-if="!isGenerating"><MagicStick /></el-icon>
        {{ isGenerating ? 'LangGraph 运行中…' : '生成候选方案' }}
      </el-button>

      <div class="stage-block">
        <p class="stage-title">LangGraph 节点流转</p>
        <ol class="stage-list">
          <li v-for="(stage, index) in stageStates" :key="stage.key" class="stage-item">
            <span class="stage-index" :class="`is-${stage.status}`">{{ index + 1 }}</span>
            <div class="stage-copy">
              <strong>{{ stage.label }}</strong>
              <span>{{ stage.detail }}</span>
            </div>
            <el-tag size="small" :type="stageTag(stage.status)" effect="plain" round>
              {{ stageLabel(stage.status) }}
            </el-tag>
          </li>
        </ol>
      </div>
    </el-card>

    <el-card v-if="isInterrupted && clarificationRequest" shadow="never">
      <template #header>
        <div class="panel-head">
          <div>
            <p class="panel-kicker">INTERRUPTED_CLARIFICATION</p>
            <h3>需要补充结构化参数</h3>
          </div>
          <el-tag size="small" type="warning" effect="plain" round>
            {{ clarificationRequest.reason }}
          </el-tag>
        </div>
      </template>

      <p class="clarify-sub">
        LangGraph 已暂停在 Checkpoint。确认后调用 <code class="code-inline">/resume</code> 从断点恢复。
      </p>

      <el-form label-position="top" class="clarify-form">
        <el-form-item
          v-for="question in clarificationRequest.questions"
          :key="question.question_id"
          :label="question.prompt"
          :required="question.required"
        >
          <el-select
            v-if="question.kind === 'SINGLE_SELECT' && question.options.length > 0"
            :model-value="answerText(question)"
            placeholder="请选择…"
            style="width: 100%"
            @update:model-value="studio.setAnswer(question.slot, String($event))"
          >
            <el-option v-for="option in question.options" :key="option" :label="option" :value="option" />
          </el-select>

          <el-switch
            v-else-if="question.kind === 'CONFIRM'"
            :model-value="answerBool(question)"
            inline-prompt
            active-text="需要去重"
            inactive-text="不需要"
            @change="studio.setAnswer(question.slot, !answerBool(question))"
          />

          <el-input
            v-else
            :model-value="answerText(question)"
            :placeholder="
              question.slot === 'source_tables' || question.slot === 'dedup_partition_keys'
                ? '多个值用逗号分隔'
                : '请输入…'
            "
            @update:model-value="studio.setAnswer(question.slot, String($event))"
          />

          <div v-if="question.options.length > 0 && question.kind === 'TEXT'" class="suggestion-row">
            <el-button
              v-for="option in question.options.slice(0, 8)"
              :key="option"
              size="small"
              @click="studio.setAnswer(question.slot, option)"
            >
              {{ option }}
            </el-button>
          </div>
        </el-form-item>
      </el-form>

      <div
        v-for="issue in clarificationRequest.gate_errors"
        :key="issue.code"
        class="clarify-gate-issue"
      >
        <el-tag size="small" :type="severityTag(issue.severity)" effect="plain">{{ issue.code }}</el-tag>
        <span>{{ issue.message }}</span>
      </div>

      <p v-if="clarificationError" class="field-error">{{ clarificationError }}</p>

      <div class="clarify-actions">
        <el-button
          type="primary"
          :loading="isResuming"
          :disabled="!canOperate"
          @click="studio.resumeClarification()"
        >
          {{ isResuming ? '恢复状态机…' : '确认并恢复执行' }}
        </el-button>
        <el-button :disabled="isResuming || !canOperate" @click="studio.resumeClarification('ABORT')">
          中止本次生成
        </el-button>
      </div>
    </el-card>
  </aside>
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

.pipeline-picker {
  display: flex;
  align-items: center;
  gap: 6px;
  margin-bottom: 12px;
}

.studio-form :deep(.el-form-item) {
  margin-bottom: 14px;
}

.source-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 0 10px;
}

.field-hint {
  margin: 4px 0 0;
  font-size: 10.5px;
  line-height: 1.5;
  color: var(--app-text-muted);
}

.requirement-foot {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  width: 100%;
  margin-top: 4px;
  font-size: 10.5px;
  color: #94a3b8;
}

.requirement-foot span:first-child {
  min-width: 0;
  overflow: hidden;
  white-space: nowrap;
  text-overflow: ellipsis;
}

.requirement-foot span:last-child {
  flex-shrink: 0;
}

.preset-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 8px;
  margin-bottom: 12px;
}

.preset-card {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 3px;
  padding: 10px 11px;
  border: 1px solid var(--app-border);
  border-radius: 10px;
  background: #fff;
  text-align: left;
  cursor: pointer;
  transition:
    border-color 0.16s ease,
    background 0.16s ease;
}

.preset-card:hover {
  border-color: #bcd0fb;
  background: #fbfdff;
}

.preset-card.active {
  border-color: #1d4ed8;
  background: #f5f8ff;
  box-shadow: 0 0 0 3px rgba(29, 78, 216, 0.08);
}

.preset-tag {
  font-size: 9.5px;
  font-weight: 800;
  letter-spacing: 0.5px;
  color: #1d4ed8;
}

.preset-card strong {
  font-size: 11.5px;
  color: var(--app-text-strong);
}

.preset-card > span:last-child {
  font-size: 10px;
  line-height: 1.5;
  color: var(--app-text-muted);
}

.generate-button {
  width: 100%;
  margin-bottom: 16px;
}

.stage-block {
  padding-top: 12px;
  border-top: 1px solid #eef2f7;
}

.stage-title {
  margin: 0 0 8px;
  font-size: 11px;
  font-weight: 650;
  color: var(--app-text-muted);
}

.stage-list {
  display: flex;
  flex-direction: column;
  gap: 6px;
  margin: 0;
  padding: 0;
  list-style: none;
}

.stage-item {
  display: flex;
  align-items: center;
  gap: 9px;
  padding: 7px 9px;
  border: 1px solid #eef2f7;
  border-radius: 8px;
  background: #fbfdff;
}

.stage-index {
  display: grid;
  place-items: center;
  width: 20px;
  height: 20px;
  flex-shrink: 0;
  border-radius: 50%;
  background: #f1f5f9;
  color: #64748b;
  font-size: 10px;
  font-weight: 700;
}

.stage-index.is-done {
  background: #dcfce7;
  color: #15803d;
}

.stage-index.is-active {
  background: #dbe4ff;
  color: #1d4ed8;
}

.stage-index.is-failed {
  background: #fee2e2;
  color: #b91c1c;
}

.stage-copy {
  display: flex;
  flex-direction: column;
  min-width: 0;
  flex: 1;
  line-height: 1.3;
}

.stage-copy strong {
  font-size: 11.5px;
  color: var(--app-text-strong);
}

.stage-copy span {
  font-size: 10px;
  color: var(--app-text-muted);
}

.clarify-sub {
  margin: 0 0 12px;
  font-size: 11.5px;
  line-height: 1.65;
  color: var(--app-text-muted);
}

.clarify-form :deep(.el-form-item) {
  margin-bottom: 14px;
}

.suggestion-row {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin-top: 6px;
}

.clarify-gate-issue {
  display: flex;
  align-items: flex-start;
  gap: 8px;
  padding: 8px 0;
  font-size: 11.5px;
  color: var(--app-text-muted);
  border-top: 1px dashed #eef2f7;
}

.field-error {
  margin: 0 0 8px;
  font-size: 11.5px;
  font-weight: 600;
  color: #dc2626;
}

.clarify-actions {
  display: flex;
  gap: 8px;
  flex-wrap: wrap;
}

.inline-empty-text {
  margin: 0 0 12px;
  max-width: 46ch;
  font-size: 11.5px;
  line-height: 1.6;
  color: var(--app-text-muted);
}

@media (max-width: 720px) {
  .source-grid,
  .preset-grid {
    grid-template-columns: 1fr;
  }
}
</style>
