<script setup lang="ts">
import { computed } from 'vue'
import { Warning } from '@element-plus/icons-vue'

import {
  toNumber,
  type ExecutionDetailResponse,
  type QualityReport,
  type RootCauseDiagnosis,
} from '@/api/executions'
import type { RoleEnum } from '@/api/client'

const props = defineProps<{
  open: boolean
  detail: ExecutionDetailResponse | null
  currentRole: RoleEnum | null
  rollingBack: boolean
}>()

const emit = defineEmits<{
  (event: 'update:open', value: boolean): void
  (event: 'rollback'): void
}>()

const run = computed(() => props.detail?.run ?? null)
const quality = computed<QualityReport | null>(() => props.detail?.quality_report ?? null)
const diagnosis = computed<RootCauseDiagnosis | null>(
  () => props.detail?.root_cause_diagnosis ?? null,
)

const isOperator = computed(
  () => props.currentRole === 'DEVELOPER' || props.currentRole === 'ADMIN',
)

const canRollback = computed(
  () =>
    isOperator.value &&
    run.value !== null &&
    (run.value.status === 'ABORTED_BY_SUPERVISOR' || run.value.status === 'FAILED_ENGINE') &&
    !props.rollingBack,
)

const errorCodes = computed(() => {
  const distribution = quality.value?.error_code_distribution ?? {}
  const total = Object.values(distribution).reduce((sum, value) => sum + value, 0)
  return Object.entries(distribution)
    .map(([code, count]) => ({
      code,
      count,
      pct: total > 0 ? (count / total) * 100 : 0,
    }))
    .sort((left, right) => right.count - left.count)
})

const sampleRows = computed(() => (quality.value?.violated_samples_masked ?? []).slice(0, 5))
const sampleColumns = computed<string[]>(() => {
  const columns: string[] = []
  for (const row of sampleRows.value) {
    for (const key of Object.keys(row)) {
      if (!columns.includes(key)) columns.push(key)
    }
  }
  return columns
})

const patchJson = computed(() =>
  diagnosis.value?.suggested_etl_plan_patch
    ? JSON.stringify(diagnosis.value.suggested_etl_plan_patch, null, 2)
    : '',
)

function formatNumber(value: number | null | undefined): string {
  if (value === null || value === undefined) return '—'
  return new Intl.NumberFormat('zh-CN').format(value)
}

function formatPercent(value: number): string {
  return `${value.toFixed(value >= 10 ? 0 : 1)}%`
}

function isMasked(value: unknown): boolean {
  return typeof value === 'string' && value.includes('*')
}

function cellText(value: unknown): string {
  if (value === null || value === undefined) return 'NULL'
  if (typeof value === 'object') return JSON.stringify(value)
  return String(value)
}
</script>

<template>
  <el-drawer
    :model-value="open"
    size="78%"
    title="质量契约报告与根因诊断"
    @update:model-value="(val: boolean) => emit('update:open', val)"
  >
    <div v-if="detail" class="drawer-body">
      <div class="quality-grid">
        <el-card shadow="never">
          <template #header>
            <div class="chart-head">
              <h3>错误码分布</h3>
              <el-tag size="small" effect="plain" round>{{ errorCodes.length }} 类</el-tag>
            </div>
          </template>
          <el-table v-if="errorCodes.length > 0" :data="errorCodes" size="small">
            <el-table-column label="ErrorCode" min-width="130">
              <template #default="{ row }"><code class="error-code">{{ row.code }}</code></template>
            </el-table-column>
            <el-table-column label="行数" width="80">
              <template #default="{ row }">{{ formatNumber(row.count) }}</template>
            </el-table-column>
            <el-table-column label="占比" min-width="110">
              <template #default="{ row }">
                <div class="pct-cell">
                  <el-progress :percentage="row.pct" :stroke-width="6" :show-text="false" />
                  <span>{{ row.pct.toFixed(1) }}%</span>
                </div>
              </template>
            </el-table-column>
          </el-table>
          <el-empty v-else description="暂无错误分流记录" :image-size="56" />
        </el-card>

        <el-card shadow="never">
          <template #header>
            <div class="chart-head">
              <h3>脱敏违规样本</h3>
              <el-tag size="small" type="warning" effect="plain" round>已脱敏</el-tag>
            </div>
          </template>
          <el-table v-if="sampleRows.length > 0" :data="sampleRows" size="small" border>
            <el-table-column v-for="column in sampleColumns" :key="column" :min-width="120">
              <template #header><code>{{ column }}</code></template>
              <template #default="{ row }">
                <mark v-if="isMasked(row[column])" class="masked">{{ cellText(row[column]) }}</mark>
                <span v-else>{{ cellText(row[column]) }}</span>
              </template>
            </el-table-column>
          </el-table>
          <el-empty v-else description="暂无违规样本" :image-size="56" />
        </el-card>
      </div>

      <el-card v-if="diagnosis || run?.status === 'ABORTED_BY_SUPERVISOR' || run?.status === 'FAILED_ENGINE'" shadow="never">
        <template #header>
          <div class="root-head">
            <span class="root-icon"><el-icon><Warning /></el-icon></span>
            <div>
              <p class="root-kicker">Root Cause Diagnosis</p>
              <h3>可解释根因诊断</h3>
              <p class="root-sub">
                {{
                  diagnosis?.summary_zh ||
                  '运行时监督触发硬中断，禁止进入原子 Swap；请检查错误码分布与违规样本。'
                }}
              </p>
            </div>
            <div class="root-tags">
              <el-tag v-if="diagnosis?.ai_enhanced" size="small" type="success" effect="plain" round>
                AI 增强诊断
              </el-tag>
              <el-tag size="small" type="danger" effect="plain" round>
                {{ diagnosis?.breach_type || run?.status }}
              </el-tag>
            </div>
          </div>
        </template>

        <div class="root-grid">
          <div class="root-metric">
            <span>实际拒绝率</span>
            <strong>{{ formatPercent(toNumber(diagnosis?.rejection_rate_actual) * 100) }}</strong>
            <small>阈值 {{ formatPercent(toNumber(diagnosis?.threshold_limit) * 100) }}</small>
          </div>
          <div class="root-metric">
            <span>主导错误码</span>
            <strong class="error-code">{{ diagnosis?.dominant_error_code || '—' }}</strong>
            <small>来自错误表聚合</small>
          </div>
          <div class="root-metric">
            <span>违规列</span>
            <strong>{{ diagnosis?.violated_column || '—' }}</strong>
            <small>质量契约定位</small>
          </div>
          <div class="root-metric">
            <span>受影响行数</span>
            <strong>{{ formatNumber(diagnosis?.total_error_rows ?? run?.error_redirect_rows) }}</strong>
            <small>error_redirect_rows</small>
          </div>
        </div>

        <div v-if="diagnosis?.engine_error" class="root-section">
          <span class="root-label">引擎异常（已脱敏）</span>
          <code>{{ diagnosis.engine_error }}</code>
        </div>

        <div v-if="diagnosis?.remediation_suggestions?.length" class="root-section">
          <span class="root-label">修复建议</span>
          <ul>
            <li v-for="(suggestion, index) in diagnosis.remediation_suggestions" :key="index">
              {{ suggestion }}
            </li>
          </ul>
        </div>

        <div v-if="patchJson" class="root-section">
          <span class="root-label">建议 EtlPlan 补丁（RcaDiagnosisSpecialist）</span>
          <pre class="patch-pre">{{ patchJson }}</pre>
        </div>

        <footer class="root-actions">
          <div class="root-action-copy">
            <strong>受管回滚 · 清理影子表脏数据</strong>
            <p>
              {{
                canRollback
                  ? '当前角色可执行受管回滚，清理影子表残留并保留正式表完整性。'
                  : !isOperator
                    ? '仅 DEVELOPER 或 ADMIN 可触发受管回滚。'
                    : '当前状态不满足回滚条件（需 ABORTED_BY_SUPERVISOR / FAILED_ENGINE）。'
              }}
            </p>
          </div>
          <el-button
            type="danger"
            plain
            :loading="rollingBack"
            :disabled="!canRollback"
            @click="emit('rollback')"
          >
            {{ rollingBack ? '回滚中…' : '一键触发受管回滚' }}
          </el-button>
        </footer>
      </el-card>
    </div>
  </el-drawer>
</template>

<style scoped>
.drawer-body {
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.quality-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px;
}

.chart-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
}

.chart-head h3 {
  margin: 0;
  font-size: 13.5px;
  font-weight: 650;
  color: var(--app-text-strong);
}

.error-code {
  color: #b91c1c;
  font-size: 11px;
}

.pct-cell {
  display: flex;
  align-items: center;
  gap: 8px;
}

.pct-cell .el-progress {
  flex: 1;
  min-width: 52px;
}

.pct-cell span {
  width: 42px;
  font-size: 10.5px;
  color: var(--app-text-muted);
  text-align: right;
}

.root-head {
  display: flex;
  align-items: flex-start;
  gap: 10px;
  flex-wrap: wrap;
}

.root-icon {
  display: grid;
  place-items: center;
  width: 32px;
  height: 32px;
  flex-shrink: 0;
  border-radius: 8px;
  background: #fef2f2;
  color: #b91c1c;
}

.root-kicker {
  margin: 0 0 1px;
  font-size: 10px;
  font-weight: 700;
  letter-spacing: 1px;
  color: #94a3b8;
}

.root-head h3 {
  margin: 0;
  font-size: 14px;
  font-weight: 650;
  color: var(--app-text-strong);
}

.root-sub {
  margin: 3px 0 0;
  font-size: 11.5px;
  line-height: 1.6;
  color: var(--app-text-muted);
}

.root-tags {
  display: flex;
  gap: 6px;
  margin-left: auto;
}

.root-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 10px;
  margin-bottom: 12px;
}

.root-metric {
  display: flex;
  flex-direction: column;
  padding: 11px 13px;
  border: 1px solid #fecaca;
  border-radius: 9px;
  background: #fffafa;
}

.root-metric span {
  font-size: 10.5px;
  color: var(--app-text-muted);
}

.root-metric strong {
  margin: 2px 0;
  font-size: 16px;
  font-weight: 700;
  color: var(--app-text-strong);
}

.root-metric strong.error-code {
  font-size: 12px;
  word-break: break-all;
}

.root-metric small {
  font-size: 10px;
  color: #94a3b8;
}

.root-section {
  display: flex;
  flex-direction: column;
  gap: 5px;
  padding: 10px 0;
  border-top: 1px dashed #eef2f7;
}

.root-label {
  font-size: 10.5px;
  font-weight: 650;
  color: var(--app-text-muted);
}

.root-section code,
.patch-pre {
  padding: 8px 10px;
  border-radius: 6px;
  background: #f8fafc;
  font-size: 11px;
  word-break: break-all;
  margin: 0;
}

.root-section ul {
  margin: 0;
  padding-left: 18px;
  font-size: 11.5px;
  line-height: 1.7;
  color: var(--app-text-muted);
}

.root-actions {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 14px;
  flex-wrap: wrap;
  padding-top: 12px;
  border-top: 1px solid #eef2f7;
}

.root-action-copy strong {
  font-size: 12px;
  color: var(--app-text-strong);
}

.root-action-copy p {
  margin: 2px 0 0;
  font-size: 11px;
  color: var(--app-text-muted);
}

@media (max-width: 1100px) {
  .quality-grid {
    grid-template-columns: 1fr;
  }

  .root-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

@media (max-width: 720px) {
  .root-grid {
    grid-template-columns: 1fr;
  }
}
</style>
