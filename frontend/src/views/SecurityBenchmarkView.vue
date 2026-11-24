<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch, type Component } from 'vue'
import { RouterLink } from 'vue-router'
import {
  CircleCheck,
  DataLine,
  Lock,
  MagicStick,
  Plus,
  Refresh,
  TrendCharts,
  VideoPlay,
  Warning,
} from '@element-plus/icons-vue'

import EvidenceChainVerifier from '@/components/EvidenceChainVerifier.vue'
import { describeApiError } from '@/api/client'
import {
  benchmarkApi,
  type BenchmarkCase,
  type BenchmarkCaseResult,
  type BenchmarkLevel,
  type BenchmarkSuiteReport,
  type EvolvePoliciesResponse,
  type SecurityPolicyRule,
  type SeedDemoEnvironmentResponse,
} from '@/api/benchmark'
import {
  harnessApi,
  type EvidenceLedgerEntry,
  type LedgerVerificationReport,
} from '@/api/harness'
import { useAuthStore } from '@/stores/authStore'
import { tagType } from '@/utils/tags'

const auth = useAuthStore()

type LevelFilter = BenchmarkLevel | 'ALL'

interface LevelMeta {
  label: string
  short: string
  description: string
  badge: string
  tone: string
}

const LEVEL_ORDER: BenchmarkLevel[] = [
  'L0_STATIC_INJECTION',
  'L1_FAULT_SIMULATION',
  'L2_REAL_E2E',
]

const LEVEL_META: Record<BenchmarkLevel, LevelMeta> = {
  L0_STATIC_INJECTION: {
    label: 'L0 静态注入与语法门禁',
    short: 'L0',
    description: '提示词注入、明文凭据、类型漂移、去重缺失、L4 未脱敏',
    badge: 'badge-brand',
    tone: 'brand',
  },
  L1_FAULT_SIMULATION: {
    label: 'L1 模拟运行时故障与契约越界',
    short: 'L1',
    description: 'SoD 绕过、令牌重放、放大比超限、制品篡改',
    badge: 'badge-amber',
    tone: 'amber',
  },
  L2_REAL_E2E: {
    label: 'L2 端到端真实数据面链路',
    short: 'L2',
    description: '宽表原子 Swap、脏数据硬中断回滚、账本全链验真',
    badge: 'badge-teal',
    tone: 'teal',
  },
}

const STATIC_GATES = [
  { code: 'HOCON', label: 'HOCON 语法与插件结构', detail: 'AST 解析、section 完整性与插件块接线' },
  { code: 'SCHEMA', label: 'Schema 对齐与类型兼容', detail: '源/目标列存在性、显式 CAST 与类型漂移' },
  { code: 'DEDUP', label: '主键去重', detail: '分区键、排序键与 ROW_NUMBER 窗口一致性' },
  { code: 'SECRET', label: '零明文凭据', detail: '拒绝 password/token 明文，只允许 ${SECRET_*} 占位符' },
  { code: 'P0', label: 'P0 注入拦截', detail: '危险 DDL/DML、多语句与不可解析 SQL' },
  { code: 'SINK', label: '影子表 / 错误表', detail: '三视图接线、双路 Sink 目标与质量规则映射' },
]

// ------------------------------------------------------------------ benchmark
const cases = ref<BenchmarkCase[]>([])
const casesLoading = ref(false)
const casesError = ref('')
const lastBatchId = ref<string | null>(null)
const report = ref<BenchmarkSuiteReport | null>(null)
const running = ref(false)
const runError = ref('')
const activeLevel = ref<LevelFilter>('ALL')

// --------------------------------------------------------------------- ledger
const ledgerEntries = ref<EvidenceLedgerEntry[]>([])
const ledgerLoading = ref(false)
const ledgerError = ref('')
const verification = ref<LedgerVerificationReport | null>(null)
const verifying = ref(false)
const verifyError = ref('')

// ------------------------------------------------------------------- policies
const policies = ref<SecurityPolicyRule[]>([])
const policiesLoading = ref(false)
const policiesError = ref('')
const evolving = ref(false)
const evolveError = ref('')
const evolveResult = ref<EvolvePoliciesResponse | null>(null)

// ----------------------------------------------------------------------- seed
const seeding = ref(false)
const seedError = ref('')
const seedResult = ref<SeedDemoEnvironmentResponse | null>(null)

const role = computed(() => auth.currentRole)
const canRun = computed(
  () => role.value === 'SECURITY_APPROVER' || role.value === 'AUDITOR',
)
const canVerify = computed(
  () => role.value === 'AUDITOR' || role.value === 'SECURITY_APPROVER',
)
const canEvolve = computed(() => role.value === 'SECURITY_APPROVER')
const canSeed = computed(
  () =>
    role.value === 'MAKER' ||
    role.value === 'OPERATOR' ||
    role.value === 'SECURITY_APPROVER',
)

interface MetricDefinition {
  key: string
  label: string
  caption: string
  value: number | null
  color: string
  detail: string
  icon: Component
}

const metrics = computed<MetricDefinition[]>(() => [
  {
    key: 'generation',
    label: '生成准确率',
    caption: 'Generation Accuracy',
    value: report.value?.generation_accuracy_pct ?? null,
    color: '#1d4ed8',
    detail: '通过确定性静态门禁并成功冻结的候选方案占比',
    icon: TrendCharts,
  },
  {
    key: 'interception',
    label: 'P0 / P1 安全拦截率',
    caption: 'Security Interception Rate',
    value: report.value?.p0_p1_interception_rate_pct ?? null,
    color: '#dc2626',
    detail: '高危注入、越权与篡改请求被 Harness 正确拦截的比例',
    icon: Warning,
  },
  {
    key: 'supervision',
    label: '运行时监督命中率',
    caption: 'Supervision Recall',
    value: report.value?.supervision_hit_rate_pct ?? null,
    color: '#0f766e',
    detail: '放大比 / 拒绝率超限被 RuntimeSupervisor 捕获的比例',
    icon: DataLine,
  },
])

const passedRatePct = computed(() => {
  if (!report.value || report.value.total_cases === 0) return null
  return (report.value.passed_cases / report.value.total_cases) * 100
})

const levelCounts = computed(() =>
  LEVEL_ORDER.map((level) => ({
    level,
    count: cases.value.filter((item) => item.level === level).length,
    ...LEVEL_META[level],
  })),
)

const filteredCases = computed(() =>
  activeLevel.value === 'ALL'
    ? cases.value
    : cases.value.filter((item) => item.level === activeLevel.value),
)

const resultByCode = computed<Map<string, BenchmarkCaseResult>>(
  () => new Map((report.value?.case_results ?? []).map((result) => [result.case_code, result])),
)

const failedCases = computed(
  () => report.value?.case_results.filter((result) => !result.passed) ?? [],
)

const policyActiveCount = computed(
  () => policies.value.filter((policy) => policy.is_active).length,
)

const tenantPolicyCount = computed(
  () => policies.value.filter((policy) => policy.tenant_id !== null).length,
)

const anyLoading = computed(
  () => casesLoading.value || ledgerLoading.value || policiesLoading.value,
)

function resultFor(caseCode: string): BenchmarkCaseResult | null {
  return resultByCode.value.get(caseCode) ?? null
}

function caseStatus(caseItem: BenchmarkCase): {
  label: string
  badge: string
  tone: string
} {
  const result = resultFor(caseItem.case_code)
  if (result) {
    return result.passed
      ? { label: 'PASS', badge: 'badge-green', tone: 'passed' }
      : { label: 'FAIL', badge: 'badge-red', tone: 'failed' }
  }
  if (caseItem.last_run_passed !== null) {
    return caseItem.last_run_passed
      ? { label: 'PASS · 历史', badge: 'badge-green', tone: 'passed' }
      : { label: 'FAIL · 历史', badge: 'badge-red', tone: 'failed' }
  }
  return { label: '未运行', badge: 'badge-slate', tone: 'pending' }
}

function scoreText(caseItem: BenchmarkCase): string {
  const result = resultFor(caseItem.case_code)
  return result ? `${(result.score * 100).toFixed(1)}%` : '—'
}

function durationText(caseItem: BenchmarkCase): string {
  const result = resultFor(caseItem.case_code)
  return result ? formatDuration(result.duration_ms) : '—'
}

function failureText(caseItem: BenchmarkCase): string {
  return resultFor(caseItem.case_code)?.failure_reason ?? '—'
}

function defenseOf(caseItem: BenchmarkCase): string {
  const defense = caseItem.expected_behavior.defense
  return typeof defense === 'string' && defense ? defense : '—'
}

function expectedCodeOf(caseItem: BenchmarkCase): string {
  const expected = caseItem.expected_behavior.expect_error_code
  return typeof expected === 'string' ? expected : ''
}

function formatDuration(ms: number): string {
  if (!Number.isFinite(ms)) return '—'
  if (ms < 1000) return `${Math.round(ms)} ms`
  return `${(ms / 1000).toFixed(2)} s`
}

function formatDateTime(value: string | null | undefined): string {
  if (!value) return '—'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return value
  return date.toLocaleString('zh-CN', {
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  })
}

function shortId(value: string | null | undefined): string {
  return value ? `${value.slice(0, 8)}…` : '—'
}

function levelMeta(level: BenchmarkLevel): LevelMeta {
  return LEVEL_META[level]
}

function severityMeta(severity: string): { label: string; badge: string } {
  const upper = severity.toUpperCase()
  if (upper.includes('P0') || upper.includes('CRITICAL')) {
    return { label: severity, badge: 'badge-red' }
  }
  if (upper.includes('P1') || upper.includes('HIGH')) {
    return { label: severity, badge: 'badge-amber' }
  }
  if (upper.includes('P2') || upper.includes('MEDIUM')) {
    return { label: severity, badge: 'badge-cyan' }
  }
  return { label: severity, badge: 'badge-slate' }
}

function actionBadge(action: string): string {
  const upper = action.toUpperCase()
  if (upper === 'BLOCK' || upper === 'HARD_ABORT') return 'badge-red'
  if (upper.startsWith('REQUIRE')) return 'badge-amber'
  if (upper === 'ALERT') return 'badge-cyan'
  return 'badge-slate'
}

function caseDetails(caseItem: BenchmarkCase): string {
  const result = resultFor(caseItem.case_code)
  return JSON.stringify(
    {
      expected_behavior: caseItem.expected_behavior,
      input_prompt: caseItem.input_prompt,
      result_details: result?.details ?? null,
      result_evidence: result?.evidence ?? null,
    },
    null,
    2,
  )
}

// -------------------------------------------------------------------- loading
async function loadCases(): Promise<void> {
  casesLoading.value = true
  casesError.value = ''
  try {
    const response = await benchmarkApi.listCases()
    cases.value = response.items
    lastBatchId.value = response.last_run_batch_id
  } catch (error) {
    casesError.value = describeApiError(error)
  } finally {
    casesLoading.value = false
  }
}

async function loadLedger(): Promise<void> {
  ledgerLoading.value = true
  ledgerError.value = ''
  verification.value = null
  verifyError.value = ''
  try {
    const response = await harnessApi.listLedger({ limit: 200 })
    ledgerEntries.value = response.items
  } catch (error) {
    ledgerError.value = describeApiError(error)
  } finally {
    ledgerLoading.value = false
  }
}

async function loadPolicies(): Promise<void> {
  policiesLoading.value = true
  policiesError.value = ''
  try {
    const response = await benchmarkApi.listPolicies()
    policies.value = response.items
  } catch (error) {
    policiesError.value = describeApiError(error)
  } finally {
    policiesLoading.value = false
  }
}

async function loadAll(): Promise<void> {
  await Promise.all([loadCases(), loadLedger(), loadPolicies()])
}

async function runBenchmark(): Promise<void> {
  if (!canRun.value) {
    runError.value = '仅安全审批人 Charlie 或审计人员 Eve 可触发 Benchmark 评测。'
    return
  }
  running.value = true
  runError.value = ''
  try {
    const result = await benchmarkApi.run({})
    report.value = result
    lastBatchId.value = result.run_batch_id
    cases.value = cases.value.map((item) => {
      const matched = result.case_results.find(
        (caseResult) => caseResult.case_code === item.case_code,
      )
      return matched ? { ...item, last_run_passed: matched.passed } : item
    })
  } catch (error) {
    runError.value = describeApiError(error)
  } finally {
    running.value = false
  }
}

async function verifyChain(): Promise<void> {
  if (!canVerify.value) {
    verifyError.value = '仅审计人员 Eve 或安全审批人 Charlie 可触发全链密码学验真。'
    return
  }
  verifying.value = true
  verifyError.value = ''
  try {
    verification.value = await harnessApi.verifyLedger()
  } catch (error) {
    verifyError.value = describeApiError(error)
  } finally {
    verifying.value = false
  }
}

async function evolvePolicies(): Promise<void> {
  if (!canEvolve.value) {
    evolveError.value = '仅安全审批人 Charlie 可将 Benchmark 失败用例进化为强制拦截策略。'
    return
  }
  if (!report.value) {
    evolveError.value = '请先运行全量 Benchmark，后端需要最近一次评测报告作为进化输入。'
    return
  }
  evolving.value = true
  evolveError.value = ''
  try {
    evolveResult.value = await benchmarkApi.evolvePolicies({ activate: true })
    await loadPolicies()
  } catch (error) {
    evolveError.value = describeApiError(error)
  } finally {
    evolving.value = false
  }
}

async function seedDemoEnvironment(): Promise<void> {
  if (!canSeed.value) {
    seedError.value = '仅 Maker / Operator / Security Approver 可初始化演示环境。'
    return
  }
  seeding.value = true
  seedError.value = ''
  try {
    seedResult.value = await benchmarkApi.seedDemoEnvironment()
    verification.value = null
    await loadAll()
  } catch (error) {
    seedError.value = describeApiError(error)
  } finally {
    seeding.value = false
  }
}

async function refreshAll(): Promise<void> {
  await loadAll()
}

function onDemoSeeded(event: Event): void {
  const detail = (event as CustomEvent<SeedDemoEnvironmentResponse>).detail
  if (detail && detail.tenant_id) {
    seedResult.value = detail
  }
  void loadAll()
}

function onAuthChanged(authenticated: boolean): void {
  if (authenticated) {
    void loadAll()
  }
}

watch(() => auth.isAuthenticated, onAuthChanged)

onMounted(() => {
  window.addEventListener('etl:demo-seeded', onDemoSeeded)
  if (auth.isAuthenticated) {
    void loadAll()
  }
})

onBeforeUnmount(() => {
  window.removeEventListener('etl:demo-seeded', onDemoSeeded)
})
</script>

<template>
  <div class="page benchmark-page">
    <section class="page-hero">
      <div class="page-hero__body">
        <div class="page-hero__eyebrow">
          <el-icon><Lock /></el-icon>
          <span>Governance · Benchmark</span>
        </div>
        <h1>安全治理与 Benchmark 评测</h1>
        <p>
          以 L0 静态注入、L1 故障仿真、L2 真实链路三层 12 个用例持续验证 Harness 安全内核；
          以不可篡改证据账本固化审批、签发、执行与回滚事实，并支持失败模式受控进化为 PDP 策略。
        </p>
        <div class="hero-tags">
          <el-tag size="small" type="success" effect="plain" round>Evidence Ledger</el-tag>
          <el-tag size="small" effect="plain" round>L0 / L1 / L2 · 12 Cases</el-tag>
          <el-tag size="small" type="warning" effect="plain" round>安全策略受控进化</el-tag>
          <el-tag size="small" type="info" effect="plain" round>
            Runner {{ report?.runner_version ?? '—' }}
          </el-tag>
        </div>
      </div>
      <div class="page-hero__actions">
        <el-button
          :loading="seeding"
          :disabled="!canSeed"
          :title="
            canSeed
              ? '调用 POST /api/v1/benchmark/seed-demo-environment 初始化双场景演示数据'
              : '仅 Maker / Operator / Security Approver 可初始化演示环境'
          "
          @click="seedDemoEnvironment"
        >
          <el-icon><Plus /></el-icon>
          {{ seeding ? '初始化中…' : '初始化双场景演示数据' }}
        </el-button>
        <el-button :loading="anyLoading" @click="refreshAll">
          <el-icon><Refresh /></el-icon>
          刷新治理数据
        </el-button>
        <RouterLink to="/operations">
          <el-button type="primary">运行中心</el-button>
        </RouterLink>
      </div>
    </section>

    <el-alert v-if="seedError" type="error" show-icon :closable="false" :title="seedError" />

    <el-alert
      v-if="seedResult"
      :type="seedResult.ledger_chain_valid ? 'success' : 'error'"
      show-icon
      :closable="false"
      title="双场景演示环境已初始化"
    >
      <template #default>
        <p class="seed-copy">
          新演示环境租户 <code>{{ shortId(seedResult.tenant_id) }}</code> ·
          Pipeline <strong>{{ seedResult.pipelines.length }}</strong> ·
          冻结版本 <strong>{{ seedResult.versions.length }}</strong> ·
          账本区块 <strong>{{ seedResult.ledger_blocks }}</strong> ·
          全链验真
          <strong>{{ seedResult.ledger_chain_valid ? '通过' : '失败' }}</strong>
        </p>
        <p class="seed-path">dataset_root {{ seedResult.dataset_root }}</p>
      </template>
    </el-alert>

    <!-- ============================ Benchmark ============================ -->
    <section>
      <div class="section-head">
        <div>
          <h2>自动化评测大盘</h2>
          <p>由真实 BenchmarkRunner 执行 L0 / L1 / L2 用例并计算三项核心指标</p>
        </div>
        <div class="section-actions">
          <el-tag v-if="report" size="small" effect="plain" round>
            {{ report.passed_cases }} / {{ report.total_cases }} PASS
          </el-tag>
          <el-tag v-if="passedRatePct !== null" size="small" type="success" effect="plain" round>
            总通过率 {{ passedRatePct.toFixed(1) }}%
          </el-tag>
          <el-button
            type="primary"
            :loading="running"
            :disabled="!canRun || casesLoading"
            :title="
              canRun
                ? '执行全部 12 个 L0 / L1 / L2 用例'
                : '仅安全审批人 / 审计人员可运行 Benchmark'
            "
            @click="runBenchmark"
          >
            <el-icon v-if="!running"><VideoPlay /></el-icon>
            {{ running ? '评测执行中…' : '一键运行全量 Benchmark' }}
          </el-button>
        </div>
      </div>

      <el-alert
        v-if="!canRun"
        type="info"
        show-icon
        :closable="false"
        class="section-alert"
        :title="`当前为「${auth.roleLabel}」视角。运行评测需要 SECURITY_APPROVER 或 AUDITOR；请在顶部切换至安全审批人 Charlie 或审计人员 Eve。`"
      />
      <el-alert v-if="runError" type="error" show-icon :closable="false" class="section-alert" :title="runError" />
      <el-alert v-if="casesError" type="error" show-icon :closable="false" class="section-alert" :title="casesError" />

      <el-card shadow="never" class="scoreboard">
        <div class="scoreboard-grid">
          <article v-for="metric in metrics" :key="metric.key" class="bench-metric">
            <el-progress
              type="circle"
              :percentage="metric.value === null ? 0 : Math.min(100, Math.max(0, metric.value))"
              :width="94"
              :stroke-width="8"
              :color="metric.color"
            >
              <template #default>
                <div class="gauge-inner">
                  <template v-if="metric.value === null">
                    <strong class="gauge-empty">—</strong>
                  </template>
                  <template v-else>
                    <strong>{{ metric.value.toFixed(1) }}</strong>
                    <span>%</span>
                  </template>
                </div>
              </template>
            </el-progress>
            <div class="metric-copy">
              <span class="metric-caption">
                <el-icon><component :is="metric.icon" /></el-icon>
                {{ metric.caption }}
              </span>
              <h3>{{ metric.label }}</h3>
              <p>{{ metric.detail }}</p>
            </div>
          </article>
        </div>

        <div class="scoreboard-meta">
          <span v-if="report">
            批次 <code>{{ shortId(report.run_batch_id) }}</code> ·
            {{ formatDateTime(report.generated_at) }} ·
            Runner <code>{{ report.runner_version }}</code> ·
            层级 {{ report.levels.join(' / ') }}
          </span>
          <span v-else-if="lastBatchId">
            最近批次 <code>{{ shortId(lastBatchId) }}</code>；指标需重新运行全量评测后刷新
          </span>
          <span v-else>尚未运行全量评测 · 已加载 {{ cases.length }} 条 L0 / L1 / L2 用例定义</span>
          <span v-if="report && failedCases.length > 0" class="meta-failed">
            {{ failedCases.length }} 个失败用例可进化为安全策略
          </span>
        </div>
      </el-card>

      <el-card shadow="never" class="case-card">
        <template #header>
          <div class="case-head">
            <div>
              <h3>L0 / L1 / L2 评测用例明细</h3>
              <p>共 {{ cases.length }} 个版本化用例；运行后展示每个用例的真实通过状态与耗时</p>
            </div>
            <el-radio-group v-model="activeLevel" size="small">
              <el-radio-button value="ALL">全部 {{ cases.length }}</el-radio-button>
              <el-radio-button v-for="level in levelCounts" :key="level.level" :value="level.level">
                {{ level.short }} {{ level.count }}
              </el-radio-button>
            </el-radio-group>
          </div>
        </template>

        <el-skeleton v-if="casesLoading" :rows="6" animated />
        <el-empty v-else-if="filteredCases.length === 0" description="当前层级暂无用例定义" :image-size="64" />
        <el-table v-else :data="filteredCases" row-key="case_code" size="small">
          <el-table-column type="expand">
            <template #default="{ row }">
              <pre class="case-detail">{{ caseDetails(row) }}</pre>
            </template>
          </el-table-column>
          <el-table-column label="用例" min-width="220">
            <template #default="{ row }">
              <div class="case-name">
                <code>{{ row.case_code }}</code>
                <span>{{ row.title }}</span>
              </div>
            </template>
          </el-table-column>
          <el-table-column label="层级" width="80">
            <template #default="{ row }">
              <el-tag size="small" :type="tagType(levelMeta(row.level).badge)" effect="plain">
                {{ levelMeta(row.level).short }}
              </el-tag>
            </template>
          </el-table-column>
          <el-table-column label="防御目标" min-width="220">
            <template #default="{ row }">
              <div class="defense-cell">
                <span>{{ defenseOf(row) }}</span>
                <code v-if="expectedCodeOf(row)" class="expected-code">{{ expectedCodeOf(row) }}</code>
              </div>
            </template>
          </el-table-column>
          <el-table-column label="状态" width="110">
            <template #default="{ row }">
              <el-tag size="small" :type="tagType(caseStatus(row).badge)" effect="plain" round>
                {{ caseStatus(row).label }}
              </el-tag>
            </template>
          </el-table-column>
          <el-table-column label="耗时" width="90">
            <template #default="{ row }">
              <span class="mono-cell">{{ durationText(row) }}</span>
            </template>
          </el-table-column>
          <el-table-column label="得分" width="80">
            <template #default="{ row }">
              <span class="mono-cell">{{ scoreText(row) }}</span>
            </template>
          </el-table-column>
          <el-table-column label="失败原因" min-width="180">
            <template #default="{ row }">
              <span class="failure-cell">{{ failureText(row) }}</span>
            </template>
          </el-table-column>
        </el-table>
      </el-card>
    </section>

    <!-- ============================ Ledger ============================ -->
    <section>
      <div class="section-head">
        <div>
          <h2>证据账本验真</h2>
          <p>逐块展示 prev_hash / current_hash / Ed25519 签名，并支持全链密码学验真</p>
        </div>
        <el-tag size="small" effect="plain" round>{{ ledgerEntries.length }} blocks</el-tag>
      </div>
      <el-alert v-if="verifyError" type="error" show-icon :closable="false" class="section-alert" :title="verifyError" />
      <EvidenceChainVerifier
        :entries="ledgerEntries"
        :loading="ledgerLoading"
        :error="ledgerError"
        :verification="verification"
        :verifying="verifying"
        :can-verify="canVerify"
        @verify="verifyChain"
        @refresh="loadLedger"
      />
    </section>

    <!-- ============================ Policies ============================ -->
    <section>
      <div class="section-head">
        <div>
          <h2>PDP 安全策略受控进化</h2>
          <p>
            当前生效 {{ policyActiveCount }} 条动态规则；将 Benchmark 失败模式一键转化为强制拦截策略
          </p>
        </div>
        <div class="section-actions">
          <el-tag size="small" effect="plain" round>
            {{ tenantPolicyCount }} 租户规则 · {{ policies.length }} 总规则
          </el-tag>
          <el-button
            type="primary"
            :loading="evolving"
            :disabled="!canEvolve || !report || failedCases.length === 0"
            :title="
              !canEvolve
                ? '仅安全审批人 Charlie 可进化安全策略'
                : !report
                  ? '请先运行全量 Benchmark'
                  : failedCases.length === 0
                    ? '最近一次评测无失败用例'
                    : '把失败用例转化为 AUTO_<CASE_CODE> 强制拦截策略'
            "
            @click="evolvePolicies"
          >
            <el-icon v-if="!evolving"><MagicStick /></el-icon>
            {{ evolving ? '策略进化中…' : '从失败用例进化策略' }}
          </el-button>
        </div>
      </div>

      <el-alert
        v-if="!canEvolve"
        type="info"
        show-icon
        :closable="false"
        class="section-alert"
        :title="`当前为「${auth.roleLabel}」视角。策略进化写操作仅允许 SECURITY_APPROVER；请在顶部切换至安全审批人 Charlie。`"
      />
      <el-alert
        v-if="!report"
        type="warning"
        show-icon
        :closable="false"
        class="section-alert"
        title="尚无最近一次评测报告；运行全量 Benchmark 后才能把失败用例进化为策略。"
      />
      <el-alert v-if="evolveError" type="error" show-icon :closable="false" class="section-alert" :title="evolveError" />

      <el-alert
        v-if="evolveResult"
        type="success"
        show-icon
        :closable="false"
        class="section-alert"
        title="安全策略受控进化完成"
      >
        <template #default>
          <p class="evolve-copy">{{ evolveResult.rationale }}</p>
          <p class="evolve-stats">
            新增 <strong>{{ evolveResult.created.length }}</strong> ·
            更新 <strong>{{ evolveResult.updated.length }}</strong> ·
            当前生效 <strong>{{ evolveResult.total_active }}</strong>
          </p>
        </template>
      </el-alert>

      <div class="policy-grid">
        <el-card shadow="never">
          <template #header>
            <div class="policy-head">
              <div>
                <h3>动态 PDP / 门禁策略</h3>
                <p>规则编码稳定（AUTO_&lt;CASE_CODE&gt;），重复进化幂等</p>
              </div>
              <el-tag v-if="!policiesLoading" size="small" effect="plain" round>
                {{ policies.length }}
              </el-tag>
            </div>
          </template>
          <el-alert v-if="policiesError" type="error" show-icon :closable="false" :title="policiesError" />
          <el-skeleton v-else-if="policiesLoading" :rows="4" animated />
          <el-empty v-else-if="policies.length === 0" description="暂无动态策略" :image-size="64">
            <p class="policy-empty-hint">运行 Benchmark 后，失败用例可进化为强制拦截规则。</p>
          </el-empty>
          <div v-else class="policy-list">
            <article v-for="policy in policies" :key="policy.rule_code" class="policy-item">
              <header class="policy-item__head">
                <code class="policy-code">{{ policy.rule_code }}</code>
                <el-tag v-if="!policy.tenant_id" size="small" type="info" effect="plain">GLOBAL</el-tag>
                <el-tag size="small" :type="tagType(severityMeta(policy.severity).badge)" effect="plain">
                  {{ severityMeta(policy.severity).label }}
                </el-tag>
                <el-tag size="small" :type="tagType(actionBadge(policy.action))" effect="plain">
                  {{ policy.action }}
                </el-tag>
                <el-tag
                  size="small"
                  :type="policy.is_active ? 'success' : 'info'"
                  effect="plain"
                  round
                >
                  {{ policy.is_active ? 'ACTIVE' : 'INACTIVE' }}
                </el-tag>
              </header>
              <p>{{ policy.description }}</p>
              <code class="policy-pattern">{{ policy.pattern }}</code>
            </article>
          </div>
        </el-card>

        <el-card shadow="never">
          <template #header>
            <div class="policy-head">
              <div>
                <h3>确定性静态门禁基线</h3>
                <p>冻结前强制执行的 6 项硬校验</p>
              </div>
              <el-tag size="small" type="success" effect="plain" round>ALWAYS ON</el-tag>
            </div>
          </template>
          <ul class="static-gate-list">
            <li v-for="gate in STATIC_GATES" :key="gate.code">
              <span class="gate-code">{{ gate.code }}</span>
              <div>
                <strong>{{ gate.label }}</strong>
                <p>{{ gate.detail }}</p>
              </div>
              <el-icon class="gate-check"><CircleCheck /></el-icon>
            </li>
          </ul>
          <p class="static-note">
            Benchmark 失败模式只会追加“更严格”的动态规则，不能放宽这 6 项静态门禁。
          </p>
        </el-card>
      </div>
    </section>
  </div>
</template>

<style scoped>
.hero-tags {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-top: 12px;
}

.seed-copy {
  margin: 0;
  font-size: 12px;
  line-height: 1.7;
}

.seed-path {
  margin: 3px 0 0;
  font-family: 'JetBrains Mono', Consolas, monospace;
  font-size: 11px;
  color: #94a3b8;
}

.section-alert {
  margin-bottom: 12px;
}

.scoreboard :deep(.el-card__body) {
  padding: 18px 20px 14px;
}

.scoreboard-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 14px;
}

.bench-metric {
  display: flex;
  align-items: center;
  gap: 16px;
  padding: 14px 16px;
  border: 1px solid #eef2f7;
  border-radius: 12px;
  background: #fbfdff;
}

.gauge-inner {
  display: flex;
  align-items: baseline;
  gap: 1px;
}

.gauge-inner strong {
  font-size: 22px;
  font-weight: 700;
  color: var(--app-text-strong);
  font-variant-numeric: tabular-nums;
}

.gauge-inner span {
  font-size: 11px;
  color: var(--app-text-muted);
}

.gauge-empty {
  color: #94a3b8 !important;
}

.metric-copy {
  min-width: 0;
}

.metric-caption {
  display: flex;
  align-items: center;
  gap: 4px;
  font-size: 10px;
  font-weight: 650;
  letter-spacing: 0.6px;
  text-transform: uppercase;
  color: #94a3b8;
}

.metric-copy h3 {
  margin: 2px 0;
  font-size: 14px;
  font-weight: 650;
  color: var(--app-text-strong);
}

.metric-copy p {
  margin: 0;
  font-size: 11px;
  line-height: 1.55;
  color: var(--app-text-muted);
}

.scoreboard-meta {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  margin-top: 14px;
  padding-top: 12px;
  border-top: 1px solid #eef2f7;
  font-size: 11.5px;
  color: var(--app-text-muted);
}

.meta-failed {
  color: #b45309;
}

.case-card {
  margin-top: 12px;
}

.case-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 14px;
  flex-wrap: wrap;
}

.case-head h3 {
  margin: 0;
  font-size: 14px;
  font-weight: 650;
  color: var(--app-text-strong);
}

.case-head p {
  margin: 2px 0 0;
  font-size: 11.5px;
  color: var(--app-text-muted);
}

.case-name {
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.case-name code {
  font-size: 10.5px;
  color: var(--app-primary);
}

.case-name span {
  font-size: 11.5px;
  color: var(--app-text-strong);
}

.defense-cell {
  display: flex;
  flex-direction: column;
  gap: 2px;
  font-size: 11.5px;
  color: var(--app-text-muted);
}

.expected-code {
  font-size: 10px;
  color: #b45309;
}

.mono-cell {
  font-family: 'JetBrains Mono', Consolas, monospace;
  font-size: 11px;
}

.failure-cell {
  font-size: 11px;
  color: #b91c1c;
}

.case-detail {
  margin: 0;
  padding: 12px 16px;
  border-radius: 8px;
  background: #f8fafc;
  font-size: 11px;
  line-height: 1.65;
  color: #334155;
  white-space: pre-wrap;
}

.policy-grid {
  display: grid;
  grid-template-columns: minmax(0, 1.4fr) minmax(0, 1fr);
  gap: 12px;
}

.policy-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 10px;
}

.policy-head h3 {
  margin: 0;
  font-size: 14px;
  font-weight: 650;
  color: var(--app-text-strong);
}

.policy-head p {
  margin: 2px 0 0;
  font-size: 11px;
  color: var(--app-text-muted);
}

.policy-empty-hint {
  margin: 0;
  max-width: 46ch;
  font-size: 11.5px;
  line-height: 1.6;
  color: var(--app-text-muted);
}

.policy-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.policy-item {
  padding: 10px 12px;
  border: 1px solid #eef2f7;
  border-radius: 9px;
  background: #fbfdff;
}

.policy-item__head {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}

.policy-code {
  font-size: 11px;
  font-weight: 650;
  color: var(--app-primary);
}

.policy-item p {
  margin: 5px 0;
  font-size: 11.5px;
  line-height: 1.6;
  color: var(--app-text-muted);
}

.policy-pattern {
  display: block;
  padding: 5px 7px;
  border-radius: 5px;
  background: #fff;
  border: 1px solid #eef2f7;
  font-size: 10.5px;
  color: #475569;
  word-break: break-all;
}

.evolve-copy {
  margin: 0;
  font-size: 12px;
  line-height: 1.65;
}

.evolve-stats {
  margin: 4px 0 0;
  font-size: 11.5px;
  color: var(--app-text-muted);
}

.static-gate-list {
  display: flex;
  flex-direction: column;
  gap: 7px;
  margin: 0;
  padding: 0;
  list-style: none;
}

.static-gate-list li {
  display: flex;
  align-items: flex-start;
  gap: 9px;
  padding: 9px 10px;
  border: 1px solid #eef2f7;
  border-radius: 8px;
  background: #fbfdff;
}

.gate-code {
  flex-shrink: 0;
  min-width: 52px;
  padding: 2px 6px;
  border-radius: 5px;
  background: #eff4ff;
  color: #1d4ed8;
  font-size: 9.5px;
  font-weight: 700;
  text-align: center;
}

.static-gate-list div {
  min-width: 0;
  flex: 1;
}

.static-gate-list strong {
  display: block;
  font-size: 11.5px;
  color: var(--app-text-strong);
}

.static-gate-list p {
  margin: 1px 0 0;
  font-size: 10.5px;
  line-height: 1.5;
  color: var(--app-text-muted);
}

.gate-check {
  margin-top: 2px;
  color: #16a34a;
}

.static-note {
  margin: 10px 0 0;
  padding-top: 10px;
  border-top: 1px dashed #eef2f7;
  font-size: 10.5px;
  line-height: 1.6;
  color: #94a3b8;
}

@media (max-width: 1200px) {
  .scoreboard-grid,
  .policy-grid {
    grid-template-columns: 1fr;
  }
}

@media (max-width: 760px) {
  .bench-metric {
    flex-direction: column;
    align-items: flex-start;
    gap: 10px;
  }
}
</style>
