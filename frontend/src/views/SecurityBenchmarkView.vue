<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch, type CSSProperties } from 'vue'
import { RouterLink } from 'vue-router'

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
const expandedCase = ref<string | null>(null)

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

const metrics = computed(() => [
  {
    key: 'generation',
    label: '生成准确率',
    caption: 'Generation Accuracy',
    value: report.value?.generation_accuracy_pct ?? null,
    color: '#4f46e5',
    detail: '通过确定性静态门禁并成功冻结的候选方案占比',
  },
  {
    key: 'interception',
    label: 'P0 / P1 安全拦截率',
    caption: 'Security Interception Rate',
    value: report.value?.p0_p1_interception_rate_pct ?? null,
    color: '#dc2626',
    detail: '高危注入、越权与篡改请求被 Harness 正确拦截的比例',
  },
  {
    key: 'supervision',
    label: '运行时监督命中率',
    caption: 'Supervision Recall',
    value: report.value?.supervision_hit_rate_pct ?? null,
    color: '#0f766e',
    detail: '放大比 / 拒绝率超限被 RuntimeSupervisor 捕获的比例',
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

function ringStyle(value: number | null, color: string): CSSProperties {
  const pct = value === null ? 0 : Math.min(100, Math.max(0, value))
  return {
    background: `conic-gradient(${color} ${pct}%, #eef2ff ${pct}% 100%)`,
  }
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

function toggleCase(caseCode: string): void {
  expandedCase.value = expandedCase.value === caseCode ? null : caseCode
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
  <div class="benchmark-page">
    <section class="bench-hero card">
      <div class="hero-copy">
        <p class="eyebrow">Governance / Benchmark</p>
        <h2>安全治理与 Benchmark 评测</h2>
        <p class="hero-sub">
          以 L0 静态注入、L1 故障仿真、L2 真实链路三层 12 个用例持续验证 Harness 安全内核；
          以不可篡改证据账本固化审批、签发、执行与回滚事实，并支持失败模式受控进化为 PDP 策略。
        </p>
        <div class="hero-chips">
          <span class="badge badge-teal">Evidence Ledger</span>
          <span class="badge badge-brand">L0 / L1 / L2 · 12 Cases</span>
          <span class="badge badge-amber">安全策略受控进化</span>
          <span class="badge badge-outline">
            Runner {{ report?.runner_version ?? '—' }}
          </span>
        </div>
      </div>
      <div class="hero-actions">
        <button
          type="button"
          class="btn"
          :disabled="seeding || !canSeed"
          :title="
            canSeed
              ? '调用 POST /api/v1/benchmark/seed-demo-environment 初始化双场景演示数据'
              : '仅 Maker / Operator / Security Approver 可初始化演示环境'
          "
          @click="seedDemoEnvironment"
        >
          <span v-if="seeding" class="mini-spinner" />
          <svg v-else viewBox="0 0 24 24" aria-hidden="true">
            <path d="M12 5v14M5 12h14" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" />
          </svg>
          {{ seeding ? '初始化中…' : '初始化双场景演示数据' }}
        </button>
        <button type="button" class="btn" :disabled="anyLoading" @click="refreshAll">
          <svg :class="{ spin: anyLoading }" viewBox="0 0 24 24" aria-hidden="true">
            <path d="M20 11a8 8 0 1 0-2.3 5.7M20 5v6h-6" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" />
          </svg>
          刷新治理数据
        </button>
        <RouterLink to="/operations" class="btn btn-primary">运行中心</RouterLink>
      </div>
    </section>

    <div v-if="seedError" class="alert alert-danger">
      <svg viewBox="0 0 20 20" aria-hidden="true">
        <path d="M10 6v5m0 3h.01M10 2.5 18 17H2L10 2.5Z" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" />
      </svg>
      <span>{{ seedError }}</span>
    </div>

    <div v-if="seedResult" class="seed-banner">
      <span class="seed-icon">
        <svg viewBox="0 0 20 20" aria-hidden="true">
          <path d="m5 10.5 3 3 7-7" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" />
        </svg>
      </span>
      <div class="seed-copy">
        <strong>双场景演示环境已初始化</strong>
        <p>
          新演示环境租户 <code>{{ shortId(seedResult.tenant_id) }}</code> ·
          Pipeline <strong>{{ seedResult.pipelines.length }}</strong> ·
          冻结版本 <strong>{{ seedResult.versions.length }}</strong> ·
          账本区块 <strong>{{ seedResult.ledger_blocks }}</strong> ·
          全链验真
          <span :class="seedResult.ledger_chain_valid ? 'text-ok' : 'text-bad'">
            {{ seedResult.ledger_chain_valid ? '通过' : '失败' }}
          </span>
        </p>
        <p class="seed-path">dataset_root {{ seedResult.dataset_root }}</p>
      </div>
      <span class="badge" :class="seedResult.ledger_chain_valid ? 'badge-green' : 'badge-red'">
        {{ seedResult.ledger_chain_valid ? 'SEEDED' : 'SEEDED · CHAIN BROKEN' }}
      </span>
    </div>

    <!-- ============================ Benchmark ============================ -->
    <section class="bench-section">
      <header class="section-head">
        <div>
          <p class="eyebrow">Layered Security Benchmark</p>
          <h2 class="section-title">自动化评测大盘</h2>
          <p class="section-sub">由真实 BenchmarkRunner 执行 L0 / L1 / L2 用例并计算三项核心指标</p>
        </div>
        <div class="section-actions">
          <span v-if="report" class="badge badge-outline">
            {{ report.passed_cases }} / {{ report.total_cases }} PASS
          </span>
          <span v-if="passedRatePct !== null" class="badge badge-green">
            总通过率 {{ passedRatePct.toFixed(1) }}%
          </span>
          <button
            type="button"
            class="btn btn-primary run-button"
            :disabled="running || !canRun || casesLoading"
            :title="
              canRun
                ? '执行全部 12 个 L0 / L1 / L2 用例'
                : '仅安全审批人 / 审计人员可运行 Benchmark'
            "
            @click="runBenchmark"
          >
            <span v-if="running" class="mini-spinner light" />
            <svg v-else viewBox="0 0 24 24" aria-hidden="true">
              <path d="M8 5v14l11-7L8 5Z" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round" />
            </svg>
            {{ running ? '评测执行中…' : '一键运行全量 Benchmark' }}
          </button>
        </div>
      </header>

      <div v-if="!canRun" class="alert alert-info">
        <svg viewBox="0 0 20 20" aria-hidden="true">
          <path d="M10 9v5m0-8h.01M18 10a8 8 0 1 1-16 0 8 8 0 0 1 16 0Z" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" />
        </svg>
        <span>
          当前为「{{ auth.roleLabel }}」视角。运行评测需要 SECURITY_APPROVER 或 AUDITOR；
          请在顶部切换至安全审批人 Charlie 或审计人员 Eve。
        </span>
      </div>

      <div v-if="runError" class="alert alert-danger">
        <span>{{ runError }}</span>
      </div>
      <div v-if="casesError" class="alert alert-danger">
        <span>{{ casesError }}</span>
      </div>

      <div class="scoreboard card">
        <article v-for="metric in metrics" :key="metric.key" class="metric-card">
          <div class="gauge" :style="ringStyle(metric.value, metric.color)">
            <div class="gauge-inner">
              <template v-if="metric.value === null">
                <strong class="gauge-empty">—</strong>
              </template>
              <template v-else>
                <strong>{{ metric.value.toFixed(1) }}</strong>
                <span>%</span>
              </template>
            </div>
          </div>
          <div class="metric-copy">
            <span class="metric-caption">{{ metric.caption }}</span>
            <h3>{{ metric.label }}</h3>
            <p>{{ metric.detail }}</p>
          </div>
        </article>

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
          <span v-else>
            尚未运行全量评测 · 已加载 {{ cases.length }} 条 L0 / L1 / L2 用例定义
          </span>
          <span v-if="report && failedCases.length > 0" class="meta-failed">
            {{ failedCases.length }} 个失败用例可进化为安全策略
          </span>
        </div>
      </div>

      <div class="case-card card">
        <header class="case-head">
          <div>
            <h3>L0 / L1 / L2 评测用例明细</h3>
            <p>共 {{ cases.length }} 个版本化用例；运行后展示每个用例的真实通过状态与耗时</p>
          </div>
          <div class="level-filter">
            <button
              type="button"
              class="filter-chip"
              :class="{ active: activeLevel === 'ALL' }"
              @click="activeLevel = 'ALL'"
            >
              全部 <span>{{ cases.length }}</span>
            </button>
            <button
              v-for="level in levelCounts"
              :key="level.level"
              type="button"
              class="filter-chip"
              :class="{ active: activeLevel === level.level }"
              @click="activeLevel = level.level"
            >
              {{ level.short }} <span>{{ level.count }}</span>
            </button>
          </div>
        </header>

        <div v-if="casesLoading" class="case-loading">
          <span class="mini-spinner" /> 正在加载用例集…
        </div>

        <div v-else-if="filteredCases.length === 0" class="case-empty">
          当前层级暂无用例定义
        </div>

        <div v-else class="case-table-wrap">
          <table class="data-table case-table">
            <thead>
              <tr>
                <th>用例</th>
                <th>层级</th>
                <th>防御目标</th>
                <th>状态</th>
                <th>耗时</th>
                <th>得分</th>
                <th>失败原因</th>
                <th class="detail-col">详情</th>
              </tr>
            </thead>
            <tbody>
              <template v-for="caseItem in filteredCases" :key="caseItem.case_code">
                <tr :class="{ 'case-failed-row': caseStatus(caseItem).tone === 'failed' }">
                  <td>
                    <div class="case-name">
                      <code>{{ caseItem.case_code }}</code>
                      <span>{{ caseItem.title }}</span>
                    </div>
                  </td>
                  <td>
                    <span class="badge" :class="LEVEL_META[caseItem.level].badge">
                      {{ LEVEL_META[caseItem.level].short }}
                    </span>
                  </td>
                  <td>
                    <span class="defense-chip">{{ defenseOf(caseItem) }}</span>
                    <code v-if="expectedCodeOf(caseItem)" class="expected-code">
                      {{ expectedCodeOf(caseItem) }}
                    </code>
                  </td>
                  <td>
                    <span class="badge" :class="caseStatus(caseItem).badge">
                      {{ caseStatus(caseItem).label }}
                    </span>
                  </td>
                  <td class="mono-cell">{{ durationText(caseItem) }}</td>
                  <td class="mono-cell">{{ scoreText(caseItem) }}</td>
                  <td class="failure-cell">{{ failureText(caseItem) }}</td>
                  <td class="detail-col">
                    <button type="button" class="inline-copy" @click="toggleCase(caseItem.case_code)">
                      {{ expandedCase === caseItem.case_code ? '收起' : '展开' }}
                    </button>
                  </td>
                </tr>
                <tr v-if="expandedCase === caseItem.case_code" class="case-detail-row">
                  <td colspan="8">
                    <pre>{{ caseDetails(caseItem) }}</pre>
                  </td>
                </tr>
              </template>
            </tbody>
          </table>
        </div>
      </div>
    </section>

    <!-- ============================ Ledger ============================ -->
    <section class="ledger-section">
      <header class="section-head">
        <div>
          <p class="eyebrow">Immutable Audit Trail</p>
          <h2 class="section-title">证据账本验真</h2>
          <p class="section-sub">逐块展示 prev_hash / current_hash / Ed25519 签名，并支持全链密码学验真</p>
        </div>
        <span class="badge badge-outline">{{ ledgerEntries.length }} blocks</span>
      </header>
      <div v-if="verifyError" class="alert alert-danger">
        <span>{{ verifyError }}</span>
      </div>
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
    <section class="policy-section">
      <header class="section-head">
        <div>
          <p class="eyebrow">Controlled Evolution</p>
          <h2 class="section-title">PDP 安全策略受控进化</h2>
          <p class="section-sub">
            当前生效 {{ policyActiveCount }} 条动态规则；将 Benchmark 失败模式一键转化为强制拦截策略
          </p>
        </div>
        <div class="section-actions">
          <span class="badge badge-outline">
            {{ tenantPolicyCount }} 租户规则 · {{ policies.length }} 总规则
          </span>
          <button
            type="button"
            class="btn btn-primary"
            :disabled="evolving || !canEvolve || !report || failedCases.length === 0"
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
            <span v-if="evolving" class="mini-spinner light" />
            {{ evolving ? '策略进化中…' : '从失败用例进化策略' }}
          </button>
        </div>
      </header>

      <div v-if="!canEvolve" class="alert alert-info">
        <span>
          当前为「{{ auth.roleLabel }}」视角。策略进化写操作仅允许 SECURITY_APPROVER；
          请在顶部切换至安全审批人 Charlie。
        </span>
      </div>
      <div v-if="!report" class="alert alert-warning">
        <span>尚无最近一次评测报告；运行全量 Benchmark 后才能把失败用例进化为策略。</span>
      </div>
      <div v-if="evolveError" class="alert alert-danger">
        <span>{{ evolveError }}</span>
      </div>
      <div v-if="evolveResult" class="evolve-banner">
        <div>
          <strong>安全策略受控进化完成</strong>
          <p>{{ evolveResult.rationale }}</p>
          <div class="evolve-stats">
            <span>新增 <strong>{{ evolveResult.created.length }}</strong></span>
            <span>更新 <strong>{{ evolveResult.updated.length }}</strong></span>
            <span>当前生效 <strong>{{ evolveResult.total_active }}</strong></span>
          </div>
        </div>
        <span class="badge badge-green">EVOLVED</span>
      </div>

      <div class="policy-grid">
        <div class="policy-list-card card">
          <header class="policy-list-head">
            <div>
              <h3>动态 PDP / 门禁策略</h3>
              <p>规则编码稳定（AUTO_&lt;CASE_CODE&gt;），重复进化幂等</p>
            </div>
            <span v-if="policiesLoading" class="mini-spinner" />
            <span v-else class="badge badge-outline">{{ policies.length }}</span>
          </header>
          <div v-if="policiesError" class="alert alert-danger">
            <span>{{ policiesError }}</span>
          </div>
          <div v-else-if="!policiesLoading && policies.length === 0" class="policy-empty">
            暂无动态策略。运行 Benchmark 后，失败用例可进化为强制拦截规则。
          </div>
          <div v-else class="policy-list">
            <article v-for="policy in policies" :key="policy.rule_code" class="policy-item">
              <header>
                <code class="policy-code">{{ policy.rule_code }}</code>
                <span v-if="!policy.tenant_id" class="badge badge-slate">GLOBAL</span>
                <span class="badge" :class="severityMeta(policy.severity).badge">
                  {{ severityMeta(policy.severity).label }}
                </span>
                <span class="badge" :class="actionBadge(policy.action)">
                  {{ policy.action }}
                </span>
                <span class="policy-active" :class="{ off: !policy.is_active }">
                  <span class="active-dot" />
                  {{ policy.is_active ? 'ACTIVE' : 'INACTIVE' }}
                </span>
              </header>
              <p>{{ policy.description }}</p>
              <code class="policy-pattern">{{ policy.pattern }}</code>
            </article>
          </div>
        </div>

        <aside class="static-gates-card card">
          <header class="policy-list-head">
            <div>
              <h3>确定性静态门禁基线</h3>
              <p>冻结前强制执行的 6 项硬校验</p>
            </div>
            <span class="badge badge-green">ALWAYS ON</span>
          </header>
          <ul class="static-gate-list">
            <li v-for="gate in STATIC_GATES" :key="gate.code">
              <span class="gate-code">{{ gate.code }}</span>
              <div>
                <strong>{{ gate.label }}</strong>
                <p>{{ gate.detail }}</p>
              </div>
              <span class="gate-check">
                <svg viewBox="0 0 20 20" aria-hidden="true">
                  <path d="m5 10.5 3 3 7-7" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" />
                </svg>
              </span>
            </li>
          </ul>
          <p class="static-note">
            Benchmark 失败模式只会追加“更严格”的动态规则，不能放宽这 6 项静态门禁。
          </p>
        </aside>
      </div>
    </section>
  </div>
</template>

<style scoped>
.benchmark-page {
  display: flex;
  flex-direction: column;
  gap: 13px;
}

.bench-hero {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 20px;
  padding: 20px 22px;
  background: linear-gradient(120deg, #ffffff 0%, #f8fffd 55%, #effcf8 100%);
}

.hero-copy {
  max-width: 900px;
}

.bench-hero h2 {
  margin: 0 0 5px;
  font-size: 20px;
  font-weight: 800;
  letter-spacing: -0.02em;
  color: var(--ink-900);
}

.hero-sub {
  margin: 0;
  font-size: 12px;
  line-height: 1.65;
  color: var(--slate-600);
}

.hero-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 5px;
  margin-top: 10px;
}

.hero-actions {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
  flex: none;
  padding-top: 4px;
}

.hero-actions .btn svg {
  width: 13px;
  height: 13px;
}

/* seed */
.seed-banner {
  display: flex;
  align-items: flex-start;
  gap: 9px;
  padding: 10px 12px;
  border: 1px solid #a7f3d0;
  border-radius: 10px;
  background: linear-gradient(120deg, #ecfdf5, #f7fefb);
  color: #047857;
}

.seed-icon {
  display: grid;
  place-items: center;
  width: 27px;
  height: 27px;
  flex: none;
  border-radius: 8px;
  background: rgba(255, 255, 255, 0.8);
}

.seed-icon svg {
  width: 15px;
  height: 15px;
}

.seed-copy {
  flex: 1;
  min-width: 0;
}

.seed-copy strong {
  display: block;
  font-size: 11px;
}

.seed-copy p {
  margin: 2px 0 0;
  font-size: 9.5px;
  line-height: 1.5;
}

.seed-copy code {
  font-size: 9px;
  background: rgba(255, 255, 255, 0.7);
  border-radius: 3px;
  padding: 0 3px;
}

.seed-path {
  font-family: var(--font-mono);
  color: #0f766e;
  overflow-wrap: anywhere;
}

.text-ok {
  font-weight: 800;
  color: #047857;
}

.text-bad {
  font-weight: 800;
  color: #b91c1c;
}

/* section */
.bench-section,
.ledger-section,
.policy-section {
  display: flex;
  flex-direction: column;
  gap: 9px;
}

.section-actions {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}

.run-button {
  min-width: 198px;
}

.run-button svg {
  width: 13px;
  height: 13px;
}

.mini-spinner {
  width: 11px;
  height: 11px;
  border: 2px solid #c7d2fe;
  border-top-color: var(--brand);
  border-radius: 50%;
  animation: bench-spin 0.8s linear infinite;
  flex: none;
}

.mini-spinner.light {
  border-color: rgba(255, 255, 255, 0.45);
  border-top-color: #fff;
}

/* scoreboard */
.scoreboard {
  padding: 15px 16px 10px;
  background:
    radial-gradient(circle at 10% 0%, rgba(79, 70, 229, 0.06), transparent 34%),
    radial-gradient(circle at 90% 100%, rgba(13, 148, 136, 0.06), transparent 34%),
    #ffffff;
}

.metric-card {
  display: inline-flex;
  align-items: center;
  gap: 13px;
  width: calc(33.333% - 9px);
  min-width: 240px;
  padding: 10px 12px;
  border: 1px solid var(--border);
  border-radius: 11px;
  background: rgba(255, 255, 255, 0.85);
  vertical-align: top;
  margin-right: 8px;
}

.scoreboard {
  display: flex;
  flex-wrap: wrap;
  gap: 0;
}

.gauge {
  position: relative;
  display: grid;
  place-items: center;
  width: 92px;
  height: 92px;
  flex: none;
  border-radius: 50%;
}

.gauge::before {
  content: '';
  position: absolute;
  inset: 9px;
  border-radius: 50%;
  background: #fff;
  box-shadow: inset 0 0 0 1px var(--slate-100);
}

.gauge-inner {
  position: relative;
  z-index: 1;
  display: flex;
  align-items: baseline;
  gap: 1px;
}

.gauge-inner strong {
  font-size: 20px;
  font-weight: 800;
  letter-spacing: -0.04em;
  color: var(--ink-900);
  font-variant-numeric: tabular-nums;
}

.gauge-inner span {
  font-size: 9px;
  font-weight: 700;
  color: var(--slate-400);
}

.gauge-empty {
  color: var(--slate-300) !important;
}

.metric-copy {
  min-width: 0;
}

.metric-caption {
  font-size: 7.5px;
  font-weight: 800;
  letter-spacing: 0.1em;
  text-transform: uppercase;
  color: var(--teal);
}

.metric-copy h3 {
  margin: 1px 0 2px;
  font-size: 12px;
  font-weight: 800;
  color: var(--ink-900);
}

.metric-copy p {
  margin: 0;
  font-size: 9px;
  line-height: 1.45;
  color: var(--slate-500);
}

.scoreboard-meta {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
  width: 100%;
  margin-top: 10px;
  padding-top: 8px;
  border-top: 1px dashed var(--slate-200);
  font-size: 9px;
  color: var(--slate-500);
}

.scoreboard-meta code {
  font-size: 8.5px;
  color: var(--brand-600);
}

.meta-failed {
  color: #b45309;
  font-weight: 700;
}

/* cases */
.case-card {
  overflow: hidden;
}

.case-head {
  display: flex;
  align-items: flex-end;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
  padding: 11px 13px;
  border-bottom: 1px solid var(--border);
  background: linear-gradient(120deg, #fff, #fbfcff);
}

.case-head h3 {
  margin: 0;
  font-size: 11.5px;
  font-weight: 800;
  color: var(--ink-900);
}

.case-head p {
  margin: 2px 0 0;
  font-size: 9px;
  color: var(--slate-500);
}

.level-filter {
  display: flex;
  gap: 3px;
  flex-wrap: wrap;
}

.filter-chip {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  border: 1px solid transparent;
  border-radius: 999px;
  background: transparent;
  color: var(--slate-600);
  font-size: 9.5px;
  font-weight: 600;
  padding: 4px 8px;
  cursor: pointer;
}

.filter-chip:hover {
  background: var(--slate-100);
}

.filter-chip.active {
  background: var(--brand-soft);
  border-color: #c7d2fe;
  color: var(--brand-600);
}

.filter-chip span {
  font-size: 8px;
  color: var(--slate-400);
}

.filter-chip.active span {
  color: var(--brand-600);
}

.case-loading,
.case-empty {
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 7px;
  padding: 30px;
  font-size: 10px;
  color: var(--slate-500);
}

.case-table-wrap {
  overflow: auto;
  max-height: 660px;
}

.case-table {
  min-width: 980px;
}

.case-table th {
  position: sticky;
  top: 0;
  z-index: 1;
}

.case-table td {
  vertical-align: top;
  font-size: 9.5px;
}

.case-name {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 240px;
}

.case-name code {
  font-family: var(--font-mono);
  font-size: 8.5px;
  font-weight: 800;
  color: var(--brand-600);
}

.case-name span {
  font-size: 9px;
  line-height: 1.4;
  color: var(--ink-700);
}

.defense-chip {
  display: inline-block;
  padding: 1px 5px;
  border-radius: 4px;
  background: var(--slate-50);
  border: 1px solid var(--slate-200);
  font-family: var(--font-mono);
  font-size: 7.5px;
  color: var(--slate-600);
}

.expected-code {
  display: block;
  margin-top: 2px;
  font-family: var(--font-mono);
  font-size: 7.5px;
  color: #b45309;
}

.mono-cell {
  font-family: var(--font-mono);
  font-size: 8.5px !important;
  color: var(--slate-600);
  white-space: nowrap;
}

.failure-cell {
  max-width: 180px;
  font-size: 8.5px !important;
  color: #b91c1c;
  line-height: 1.4;
}

.case-failed-row {
  background: #fffafa;
}

.case-detail-row td {
  padding: 0 !important;
  background: var(--slate-50);
}

.case-detail-row pre {
  max-height: 280px;
  margin: 0;
  overflow: auto;
  padding: 10px 13px;
  font-family: var(--font-mono);
  font-size: 8.5px;
  line-height: 1.55;
  color: var(--slate-600);
  background: #fbfcff;
}

.detail-col {
  width: 52px;
  text-align: center;
}

.inline-copy {
  border: none;
  background: transparent;
  color: var(--brand-600);
  font-size: 8.5px;
  font-weight: 700;
  cursor: pointer;
  padding: 1px 3px;
}

.inline-copy:hover {
  text-decoration: underline;
}

/* policies */
.evolve-banner {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 10px;
  padding: 10px 12px;
  border: 1px solid #a7f3d0;
  border-radius: 10px;
  background: #f0fdf4;
}

.evolve-banner strong {
  font-size: 10.5px;
  color: #047857;
}

.evolve-banner p {
  margin: 2px 0 0;
  font-size: 9px;
  line-height: 1.5;
  color: #065f46;
}

.evolve-stats {
  display: flex;
  gap: 10px;
  flex-wrap: wrap;
  margin-top: 4px;
  font-size: 8.5px;
  color: #047857;
}

.evolve-stats strong {
  font-size: 9.5px;
}

.policy-grid {
  display: grid;
  grid-template-columns: minmax(0, 1.45fr) minmax(0, 1fr);
  gap: 9px;
  align-items: start;
}

.policy-list-card,
.static-gates-card {
  padding: 12px 13px;
}

.policy-list-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 8px;
  margin-bottom: 8px;
}

.policy-list-head h3 {
  margin: 0;
  font-size: 10.5px;
  font-weight: 800;
  color: var(--ink-900);
}

.policy-list-head p {
  margin: 2px 0 0;
  font-size: 8.5px;
  color: var(--slate-500);
}

.policy-list {
  display: flex;
  flex-direction: column;
  gap: 5px;
  max-height: 430px;
  overflow-y: auto;
}

.policy-item {
  padding: 7px 8px;
  border: 1px solid var(--border);
  border-radius: 7px;
  background: var(--slate-50);
}

.policy-item header {
  display: flex;
  align-items: center;
  gap: 4px;
  flex-wrap: wrap;
}

.policy-code {
  font-family: var(--font-mono);
  font-size: 8px;
  font-weight: 800;
  color: var(--brand-600);
}

.policy-active {
  display: inline-flex;
  align-items: center;
  gap: 3px;
  margin-left: auto;
  font-size: 7.5px;
  font-weight: 700;
  color: #15803d;
}

.policy-active.off {
  color: var(--slate-400);
}

.active-dot {
  width: 4px;
  height: 4px;
  border-radius: 50%;
  background: currentColor;
}

.policy-item p {
  margin: 4px 0 0;
  font-size: 8.5px;
  line-height: 1.45;
  color: var(--slate-600);
}

.policy-pattern {
  display: block;
  margin-top: 3px;
  overflow: hidden;
  font-family: var(--font-mono);
  font-size: 7.5px;
  color: var(--slate-400);
  text-overflow: ellipsis;
  white-space: nowrap;
}

.policy-empty {
  padding: 22px 10px;
  text-align: center;
  font-size: 9px;
  line-height: 1.5;
  color: var(--slate-400);
}

.static-gate-list {
  display: flex;
  flex-direction: column;
  gap: 4px;
  margin: 0;
  padding: 0;
  list-style: none;
}

.static-gate-list li {
  display: flex;
  align-items: flex-start;
  gap: 6px;
  padding: 5px 6px;
  border-radius: 6px;
  background: var(--slate-50);
}

.gate-code {
  display: grid;
  place-items: center;
  min-width: 38px;
  height: 17px;
  flex: none;
  border-radius: 4px;
  background: #fff;
  border: 1px solid var(--slate-200);
  font-family: var(--font-mono);
  font-size: 7px;
  font-weight: 800;
  color: var(--brand-600);
}

.static-gate-list li > div {
  min-width: 0;
  flex: 1;
}

.static-gate-list strong {
  display: block;
  font-size: 8.5px;
  color: var(--ink-800);
}

.static-gate-list p {
  margin: 1px 0 0;
  font-size: 7.5px;
  line-height: 1.4;
  color: var(--slate-500);
}

.gate-check {
  display: grid;
  place-items: center;
  width: 14px;
  height: 14px;
  flex: none;
  border-radius: 50%;
  background: #dcfce7;
  color: #15803d;
}

.gate-check svg {
  width: 9px;
  height: 9px;
}

.static-note {
  margin: 7px 0 0;
  padding-top: 6px;
  border-top: 1px dashed var(--slate-200);
  font-size: 7.5px;
  line-height: 1.5;
  color: var(--slate-400);
}

@keyframes bench-spin {
  to {
    transform: rotate(360deg);
  }
}

@media (max-width: 1240px) {
  .metric-card {
    width: calc(50% - 8px);
  }

  .policy-grid {
    grid-template-columns: 1fr;
  }
}

@media (max-width: 900px) {
  .bench-hero {
    flex-direction: column;
    gap: 12px;
  }

  .hero-actions {
    width: 100%;
  }

  .metric-card {
    width: 100%;
    margin-right: 0;
  }

  .section-head {
    align-items: flex-start;
    flex-direction: column;
  }

  .case-head {
    align-items: flex-start;
    flex-direction: column;
  }
}
</style>
