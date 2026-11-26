<script setup lang="ts">
import { storeToRefs } from 'pinia'
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { RouterLink, useRoute } from 'vue-router'
import { ElMessage } from 'element-plus'
import {
  CircleCheck,
  CircleClose,
  Clock,
  Lock,
  MagicStick,
  Warning,
} from '@element-plus/icons-vue'

import PlanArtifactInspector, { type StudioTab } from '@/components/PlanArtifactInspector.vue'
import StudioChatPanel, {
  SCENARIO_PRESETS,
  type ScenarioKey,
} from '@/components/StudioChatPanel.vue'
import { studioApi, type PipelineListItem } from '@/api/studio'
import { useAuthStore } from '@/stores/authStore'
import { useStudioStore, type GateCheckStatus } from '@/stores/studioStore'

const route = useRoute()
const auth = useAuthStore()
const studio = useStudioStore()

const {
  pipeline,
  requirement,
  chatResponse,
  generationProvider,
  generationFallbackNote,
  isResuming,
  errorMessage,
  gateReport,
  gateChecks,
  unmatchedGateIssues,
  isFreezing,
  freezeResult,
  canFreeze,
  isSubmittingApproval,
  approval,
  canSubmitApproval,
  isTriggeringRun,
  triggeredRun,
  canTriggerDevRun,
  frozenVersionSha,
} = storeToRefs(studio)

const activeTab = ref<StudioTab>('plan')
const activeScenario = ref<ScenarioKey | null>(null)
const copiedKey = ref('')
const openGateKey = ref('')
const pipelines = ref<PipelineListItem[]>([])
let copyTimer: number | undefined

const canOperate = computed(() => auth.currentRole === 'DEVELOPER')
const isLlmGeneration = computed(() => generationProvider.value !== 'DETERMINISTIC')
const generationProviderLabel = computed(() =>
  isLlmGeneration.value ? generationProvider.value : '确定性规则引擎',
)

const scenario = computed<ScenarioKey | null>(() => {
  const value = route.query.scenario
  return value === 'scenario-1' || value === 'scenario-2' ? value : null
})

const activeScenarioPreset = computed(() =>
  scenario.value ? SCENARIO_PRESETS[scenario.value] : null,
)

const gateIssueCount = computed(() => {
  const report = gateReport.value
  return report ? report.errors.length + report.warnings.length : 0
})

const gateBannerStatus = computed<'PASSED' | 'FAILED' | 'PENDING'>(() => {
  if (!gateReport.value) return 'PENDING'
  return gateReport.value.passed ? 'PASSED' : 'FAILED'
})

const operationsLink = computed(() => {
  if (triggeredRun.value) return `/operations?run=${triggeredRun.value.run.id}`
  if (approval.value) return `/operations?approval=${approval.value.id}`
  return '/operations'
})

function applyScenario(key: ScenarioKey): void {
  activeScenario.value = key
  requirement.value = SCENARIO_PRESETS[key].prompt
}

async function copyText(payload: { text: string; key: string }): Promise<void> {
  if (!payload.text) return
  try {
    if (!navigator.clipboard?.writeText) throw new Error('clipboard unavailable')
    await navigator.clipboard.writeText(payload.text)
    copiedKey.value = payload.key
    if (copyTimer !== undefined) window.clearTimeout(copyTimer)
    copyTimer = window.setTimeout(() => {
      copiedKey.value = ''
    }, 1800)
  } catch {
    copiedKey.value = ''
  }
}

async function loadPipelines(): Promise<void> {
  try {
    pipelines.value = (await studioApi.listPipelines()).items
  } catch {
    pipelines.value = []
  }
}

async function runFreeze(): Promise<void> {
  const result = await studio.freezeVersion()
  if (result) {
    copiedKey.value = ''
    void loadPipelines()
    ElMessage.success(`版本 v${result.version_no} 已冻结`)
  }
}

async function runSubmitApproval(): Promise<void> {
  const created = await studio.submitApproval()
  if (created) {
    ElMessage.success(`已提交发布审批（风险等级 ${created.risk_level}）`)
  }
}

async function runDevExecution(): Promise<void> {
  const res = await studio.triggerDevExecution()
  if (res) {
    ElMessage.success(`DEV 免审运行已触发：${res.run.id.slice(0, 8)}…`)
  }
}

function gateLabel(status: GateCheckStatus): string {
  if (status === 'PASSED') return 'PASSED'
  if (status === 'FAILED') return 'FAILED'
  if (status === 'WARNING') return 'WARN'
  return 'PENDING'
}

function gateTag(status: GateCheckStatus): 'success' | 'danger' | 'warning' | 'info' {
  if (status === 'PASSED') return 'success'
  if (status === 'FAILED') return 'danger'
  if (status === 'WARNING') return 'warning'
  return 'info'
}

function gateIcon(status: GateCheckStatus) {
  if (status === 'PASSED') return CircleCheck
  if (status === 'FAILED') return CircleClose
  if (status === 'WARNING') return Warning
  return Clock
}

function severityTag(severity: string): 'danger' | 'warning' | 'info' {
  if (severity === 'WARNING') return 'warning'
  return 'danger'
}

watch(
  () => route.query.scenario,
  (value) => {
    if (value === 'scenario-1' || value === 'scenario-2') applyScenario(value)
  },
)

onMounted(() => {
  void studio.loadDatasources()
  void loadPipelines()
  if (scenario.value) applyScenario(scenario.value)
})

onBeforeUnmount(() => {
  if (copyTimer !== undefined) window.clearTimeout(copyTimer)
})
</script>

<template>
  <div class="page studio-page">
    <section class="page-hero">
      <div class="page-hero__body">
        <div class="page-hero__eyebrow">
          <el-icon><MagicStick /></el-icon>
          <span>Design · Pipeline Studio</span>
        </div>
        <h1>Pipeline Studio 设计与生成工作台</h1>
        <p>
          从自然语言需求到不可变 <code class="code-inline">PipelineVersion</code>：
          LangGraph 澄清、DAG 拓扑、SeaTunnel HOCON 与 6 项确定性静态门禁在同一工作区联动。
        </p>
        <div class="hero-tags">
          <el-tag size="small" effect="plain" round>LangGraph 状态机</el-tag>
          <el-tag size="small" type="info" effect="plain" round>Vue Flow DAG</el-tag>
          <el-tag size="small" type="success" effect="plain" round>Monaco HOCON</el-tag>
          <el-tag size="small" type="warning" effect="plain" round>Deterministic Gate</el-tag>
          <el-tag
            v-if="chatResponse"
            size="small"
            :type="isLlmGeneration ? 'success' : 'info'"
            effect="plain"
            round
          >
            生成引擎：{{ generationProviderLabel }}
          </el-tag>
          <el-tag v-if="generationFallbackNote" size="small" type="warning" effect="plain" round>
            模型降级
          </el-tag>
          <el-tag v-if="pipeline" size="small" type="info" effect="plain" round>
            Pipeline {{ pipeline.id.slice(0, 8) }}
          </el-tag>
        </div>
      </div>
      <div class="page-hero__actions">
        <RouterLink to="/datasources">
          <el-button>数据源资产</el-button>
        </RouterLink>
        <RouterLink :to="operationsLink">
          <el-button type="primary">审批与运行中心</el-button>
        </RouterLink>
      </div>
    </section>

    <el-alert
      v-if="!canOperate"
      type="info"
      show-icon
      :closable="false"
      title="当前视角只读"
      :description="`当前为「${auth.roleLabel}」视角。创建 Pipeline、运行/恢复 LangGraph 与冻结版本需要 DEVELOPER。`"
    />

    <div v-if="scenario && activeScenarioPreset" class="scenario-strip">
      <el-tag size="small" type="info" effect="plain">SCENARIO</el-tag>
      <div>
        <strong>{{ activeScenarioPreset.title }}</strong>
        <p>{{ activeScenarioPreset.detail }}</p>
      </div>
      <el-button link type="primary" @click="applyScenario(scenario)">重新填入预设</el-button>
    </div>

    <el-alert v-if="errorMessage" type="error" show-icon :closable="false" :title="errorMessage" />

    <el-alert
      v-if="generationFallbackNote"
      type="warning"
      show-icon
      :closable="false"
      :title="generationFallbackNote"
      description="本次候选制品已回退为确定性规则引擎生成，门禁、冻结与审批流程不受影响。"
    />

    <div class="studio-workspace">
      <StudioChatPanel
        :can-operate="canOperate"
        :pipelines="pipelines"
        :active-scenario="activeScenario"
        @refresh-pipelines="loadPipelines"
        @apply-scenario="applyScenario"
        @generated="activeTab = 'plan'"
      />

      <PlanArtifactInspector
        v-model:active-tab="activeTab"
        :copied-key="copiedKey"
        @copy="copyText"
      />

      <aside class="studio-col studio-col--right">
        <el-card shadow="never">
          <template #header>
            <div class="panel-head">
              <div>
                <p class="panel-kicker">03 · Gate & Freeze</p>
                <h3>门禁校验与版本发布</h3>
              </div>
              <el-tag
                size="small"
                :type="
                  gateBannerStatus === 'PASSED'
                    ? 'success'
                    : gateBannerStatus === 'FAILED'
                      ? 'danger'
                      : 'info'
                "
                effect="dark"
                round
              >
                {{ gateBannerStatus }}
              </el-tag>
            </div>
          </template>

          <div class="gate-grid">
            <article
              v-for="check in gateChecks"
              :key="check.key"
              class="gate-item"
              :class="`is-${check.status.toLowerCase()}`"
            >
              <button
                type="button"
                class="gate-row"
                :aria-expanded="openGateKey === check.key"
                @click="openGateKey = openGateKey === check.key ? '' : check.key"
              >
                <span class="gate-icon">
                  <el-icon><component :is="gateIcon(check.status)" /></el-icon>
                </span>
                <span class="gate-copy">
                  <strong>{{ check.label }}</strong>
                  <span>{{ check.description }}</span>
                </span>
                <el-tag size="small" :type="gateTag(check.status)" effect="plain" round>
                  {{ gateLabel(check.status) }}
                </el-tag>
                <el-badge v-if="check.issues.length" :value="check.issues.length" type="warning" />
              </button>
              <div v-if="openGateKey === check.key && check.issues.length" class="gate-issues">
                <p v-for="issue in check.issues" :key="`${issue.code}-${issue.location}`">
                  <el-tag size="small" :type="severityTag(issue.severity)" effect="plain">
                    {{ issue.code }}
                  </el-tag>
                  <span>{{ issue.message }}</span>
                  <code v-if="issue.location">{{ issue.location }}</code>
                </p>
              </div>
            </article>
          </div>

          <div v-if="unmatchedGateIssues.length" class="unmatched-issues">
            <p class="unmatched-title">其他门禁提示 · {{ unmatchedGateIssues.length }}</p>
            <p v-for="issue in unmatchedGateIssues" :key="issue.code">
              <el-tag size="small" type="info" effect="plain">{{ issue.code }}</el-tag>
              {{ issue.message }}
            </p>
          </div>

          <div class="gate-foot">
            <span class="gate-issue-total">
              共 {{ gateIssueCount }} 条问题
              <template v-if="gateReport?.ast_digest">
                · AST <code>{{ gateReport.ast_digest.slice(0, 10) }}…</code>
              </template>
            </span>
            <el-button
              v-if="gateReport && !gateReport.passed && gateReport.can_auto_repair"
              size="small"
              :loading="isResuming"
              :disabled="!canOperate"
              @click="studio.resumeClarification('RETRY_PLAN_GENERATION')"
            >
              {{ isResuming ? '修复中…' : '请求自动修复' }}
            </el-button>
          </div>

          <el-button
            type="primary"
            class="full-btn"
            :loading="isFreezing"
            :disabled="!canFreeze || !canOperate"
            @click="runFreeze"
          >
            {{ isFreezing ? '正在冻结…' : '冻结生成不可变版本 (SHA256)' }}
          </el-button>

          <div v-if="freezeResult" class="freeze-result">
            <div class="freeze-result__head">
              <el-tag size="small" type="success" effect="plain" round>VERSION FROZEN</el-tag>
              <span class="freeze-version">v{{ freezeResult.version_no }}</span>
            </div>
            <p class="fingerprint-label">version_sha256</p>
            <code class="fingerprint">{{ freezeResult.version_sha256 }}</code>
            <el-button
              size="small"
              link
              type="primary"
              @click="copyText({ text: freezeResult.version_sha256, key: 'sha' })"
            >
              {{ copiedKey === 'sha' ? '已复制 SHA256' : '复制完整指纹' }}
            </el-button>
          </div>

          <div v-else-if="frozenVersionSha" class="freeze-preview">
            <p class="fingerprint-label">最近冻结版本</p>
            <code class="fingerprint">{{ frozenVersionSha }}</code>
          </div>

          <div v-else class="freeze-placeholder">
            <span class="lock-glyph"><el-icon><Lock /></el-icon></span>
            <p>门禁全部 PASSED 后，冻结为不可变 PipelineVersion。</p>
          </div>

          <div class="publish-actions">
            <el-button
              class="full-btn"
              :loading="isSubmittingApproval"
              :disabled="!canSubmitApproval || !canOperate"
              @click="runSubmitApproval"
            >
              {{ isSubmittingApproval ? '提交中…' : '提交发布审批' }}
            </el-button>

            <el-button
              v-if="canTriggerDevRun"
              type="success"
              plain
              class="full-btn"
              :loading="isTriggeringRun"
              :disabled="!canOperate"
              @click="runDevExecution"
            >
              {{ isTriggeringRun ? '触发中…' : 'DEV 环境免审直跑' }}
            </el-button>
          </div>

          <div v-if="approval" class="action-result">
            <el-tag size="small" type="warning" effect="plain" round>{{ approval.status }}</el-tag>
            <p>
              审批单 <code>{{ approval.id.slice(0, 8) }}…</code> 已提交，风险等级
              <strong>{{ approval.risk_level }}</strong>（需 {{ approval.required_approvals }} 人审批）。
            </p>
            <RouterLink :to="operationsLink" class="action-link">前往审批控制台 →</RouterLink>
          </div>

          <div v-if="triggeredRun" class="action-result is-success">
            <el-tag size="small" type="success" effect="plain" round>{{ triggeredRun.run.status }}</el-tag>
            <p>运行实例 <code>{{ triggeredRun.run.id.slice(0, 8) }}…</code> 已创建。</p>
            <RouterLink :to="operationsLink" class="action-link">查看运行监控 →</RouterLink>
          </div>
        </el-card>

        <el-card shadow="never">
          <div class="safety-head">
            <span class="safety-icon"><el-icon><Lock /></el-icon></span>
            <div>
              <strong>冻结即不可变</strong>
              <p>版本指纹覆盖 EtlPlan / HOCON / 质量契约 / 监督预算 / Schema 映射。</p>
            </div>
          </div>
          <ul class="safety-list">
            <li><el-icon><CircleCheck /></el-icon> Canonical JSON SHA256 冻结</li>
            <li><el-icon><CircleCheck /></el-icon> 6 项确定性静态门禁（零 LLM 绕过）</li>
            <li><el-icon><CircleCheck /></el-icon> PDP 风险评级 + SoD 独立审批</li>
            <li><el-icon><CircleCheck /></el-icon> DEV 免审直跑 / STAGING & PROD 需审批</li>
          </ul>
        </el-card>
      </aside>
    </div>
  </div>
</template>

<style scoped>
.hero-tags {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-top: 12px;
}

.scenario-strip {
  display: flex;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
  padding: 12px 16px;
  border: 1px solid #dbe4ff;
  border-radius: 12px;
  background: #f8faff;
}

.scenario-strip div {
  min-width: 0;
  flex: 1;
}

.scenario-strip strong {
  font-size: 13px;
  color: var(--app-text-strong);
}

.scenario-strip p {
  margin: 2px 0 0;
  font-size: 11.5px;
  color: var(--app-text-muted);
}

.studio-workspace {
  display: grid;
  grid-template-columns: minmax(300px, 340px) minmax(0, 1fr) minmax(300px, 360px);
  gap: 14px;
  align-items: start;
}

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

.gate-grid {
  display: flex;
  flex-direction: column;
  gap: 7px;
}

.gate-item {
  border: 1px solid #eef2f7;
  border-radius: 9px;
  overflow: hidden;
  background: #fff;
}

.gate-item.is-failed {
  border-color: #fecaca;
  background: #fffafa;
}

.gate-item.is-warning {
  border-color: #fde68a;
  background: #fffdf5;
}

.gate-row {
  display: flex;
  align-items: center;
  gap: 9px;
  width: 100%;
  padding: 9px 10px;
  border: none;
  background: transparent;
  text-align: left;
  cursor: pointer;
}

.gate-icon {
  display: grid;
  place-items: center;
  width: 24px;
  height: 24px;
  flex-shrink: 0;
  border-radius: 6px;
  background: #f1f5f9;
  color: #64748b;
}

.is-passed .gate-icon {
  background: #dcfce7;
  color: #15803d;
}

.is-failed .gate-icon {
  background: #fee2e2;
  color: #b91c1c;
}

.is-warning .gate-icon {
  background: #fef3c7;
  color: #b45309;
}

.gate-copy {
  display: flex;
  flex-direction: column;
  min-width: 0;
  flex: 1;
  line-height: 1.3;
}

.gate-copy strong {
  font-size: 11.5px;
  color: var(--app-text-strong);
}

.gate-copy span {
  font-size: 10px;
  color: var(--app-text-muted);
}

.gate-issues {
  padding: 4px 10px 9px 43px;
  border-top: 1px dashed #eef2f7;
}

.gate-issues p {
  display: flex;
  align-items: flex-start;
  gap: 6px;
  flex-wrap: wrap;
  margin: 6px 0 0;
  font-size: 10.5px;
  line-height: 1.5;
  color: var(--app-text-muted);
}

.unmatched-issues {
  margin-top: 10px;
  padding: 9px 10px;
  border: 1px dashed #e2e8f0;
  border-radius: 8px;
}

.unmatched-title {
  margin: 0 0 6px;
  font-size: 10.5px;
  font-weight: 650;
  color: var(--app-text-muted);
}

.unmatched-issues p {
  display: flex;
  gap: 6px;
  flex-wrap: wrap;
  margin: 4px 0 0;
  font-size: 10.5px;
  color: var(--app-text-muted);
}

.gate-foot {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
  margin: 12px 0;
  font-size: 11px;
  color: var(--app-text-muted);
}

.full-btn {
  width: 100%;
  margin-left: 0 !important;
}

.publish-actions {
  display: flex;
  flex-direction: column;
  gap: 8px;
  margin-top: 12px;
}

.freeze-result {
  margin-top: 12px;
  padding: 12px;
  border: 1px solid #bbf7d0;
  border-radius: 10px;
  background: #f6fef9;
}

.freeze-result__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.freeze-version {
  font-size: 13px;
  font-weight: 700;
  color: var(--app-text-strong);
}

.fingerprint-label {
  margin: 8px 0 3px;
  font-size: 10px;
  font-weight: 650;
  letter-spacing: 0.6px;
  color: var(--app-text-muted);
}

.fingerprint {
  display: block;
  padding: 6px 8px;
  border-radius: 6px;
  background: #fff;
  border: 1px solid #e2e8f0;
  color: #334155;
  font-size: 10.5px;
  word-break: break-all;
}

.freeze-preview {
  margin-top: 12px;
}

.freeze-placeholder {
  display: flex;
  align-items: flex-start;
  gap: 8px;
  padding: 10px;
  margin-top: 12px;
  border: 1px dashed #e2e8f0;
  border-radius: 9px;
  background: #fbfdff;
}

.lock-glyph {
  display: grid;
  place-items: center;
  width: 24px;
  height: 24px;
  flex-shrink: 0;
  border-radius: 6px;
  background: #f1f5f9;
  color: #64748b;
}

.freeze-placeholder p {
  margin: 0;
  font-size: 10.5px;
  line-height: 1.6;
  color: var(--app-text-muted);
}

.action-result {
  margin-top: 12px;
  padding: 11px 12px;
  border: 1px solid #fde68a;
  border-radius: 9px;
  background: #fffdf5;
}

.action-result.is-success {
  border-color: #bbf7d0;
  background: #f6fef9;
}

.action-result p {
  margin: 6px 0;
  font-size: 11px;
  line-height: 1.6;
  color: var(--app-text-muted);
}

.action-link {
  font-size: 11.5px;
  font-weight: 600;
}

.safety-head {
  display: flex;
  align-items: flex-start;
  gap: 9px;
}

.safety-icon {
  display: grid;
  place-items: center;
  width: 30px;
  height: 30px;
  flex-shrink: 0;
  border-radius: 8px;
  background: #effbf6;
  color: #0f766e;
}

.safety-head strong {
  font-size: 12.5px;
  color: var(--app-text-strong);
}

.safety-head p {
  margin: 2px 0 0;
  font-size: 10.5px;
  line-height: 1.55;
  color: var(--app-text-muted);
}

.safety-list {
  display: flex;
  flex-direction: column;
  gap: 6px;
  margin: 12px 0 0;
  padding: 0;
  list-style: none;
}

.safety-list li {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 11px;
  color: var(--app-text-muted);
}

.safety-list .el-icon {
  color: #16a34a;
}

@media (max-width: 1500px) {
  .studio-workspace {
    grid-template-columns: minmax(280px, 320px) minmax(0, 1fr);
  }

  .studio-col--right {
    grid-column: span 2;
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

@media (max-width: 1100px) {
  .studio-workspace {
    grid-template-columns: 1fr;
  }

  .studio-col--right {
    grid-column: span 1;
    grid-template-columns: 1fr;
  }
}
</style>
