<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, reactive, ref } from 'vue'

import type {
  ApprovalDecisionInput,
  ApprovalSlotType,
  ApprovalSlotView,
  PreparationView,
  RiskLevel,
  RoleName,
} from '@/api/harness'

/**
 * 准备单冻结事实 + 四眼审批槽位卡片。
 *
 * 双槽位的“通过 / 驳回”按钮始终提交给服务端，由后端在行级锁内执行：
 * 1. 禁止 Maker 自批；
 * 2. 禁止同一人兼任 DATA_REVIEW / SECURITY_REVIEW；
 * 3. 槽位角色严格匹配。
 * 前端只负责直观展示 403 SOD_VIOLATION_* 拦截结果，不自行伪造放行。
 */

const props = defineProps<{
  preparation: PreparationView
  currentRole: RoleName | null
  approvalBusySlot: ApprovalSlotType | null
  commitBusy: boolean
  sodError: { code: string; message: string } | null
}>()

const emit = defineEmits<{
  (
    event: 'approve',
    payload: { slotType: ApprovalSlotType; decision: ApprovalDecisionInput; comment: string },
  ): void
  (event: 'commit'): void
}>()

interface SlotMeta {
  slotType: ApprovalSlotType
  title: string
  checker: string
  role: RoleName
  tone: string
  points: string[]
}

const SLOT_META: SlotMeta[] = [
  {
    slotType: 'DATA_REVIEW',
    title: 'Checker 1 · 数据审批',
    checker: 'Bob · DATA_APPROVER',
    role: 'DATA_APPROVER',
    tone: 'cyan',
    points: ['数据范围与字段映射', '主键去重与质量契约', '禁止 Maker 自批'],
  },
  {
    slotType: 'SECURITY_REVIEW',
    title: 'Checker 2 · 安全审批',
    checker: 'Charlie · SECURITY_APPROVER',
    role: 'SECURITY_APPROVER',
    tone: 'teal',
    points: ['PII 脱敏与零明文', 'PDP 风险与回滚计划', '必须独立于 Checker 1'],
  },
]

const RISK_META: Record<RiskLevel, { label: string; badge: string; detail: string }> = {
  P0_BLOCKED: { label: 'P0 阻断', badge: 'badge-red', detail: '禁止进入审批，必须修复后重新冻结' },
  P1_LOW: { label: 'P1 低风险', badge: 'badge-green', detail: 'DEV 环境 + 无 PII + 小数据量' },
  P2_MEDIUM: { label: 'P2 中高风险', badge: 'badge-amber', detail: 'STAGING PII 或 PROD 普通敏感度' },
  P3_HIGH: { label: 'P3 高风险', badge: 'badge-red', detail: 'PROD + PII / 大影响行数' },
}

const STATUS_META: Record<string, { label: string; badge: string }> = {
  DRAFT: { label: 'DRAFT', badge: 'badge-slate' },
  FROZEN_PENDING_APPROVAL: { label: '待双槽审批', badge: 'badge-amber' },
  PARTIALLY_APPROVED: { label: '部分已审批', badge: 'badge-cyan' },
  FULLY_APPROVED: { label: '双槽已通过', badge: 'badge-green' },
  REJECTED: { label: '已驳回', badge: 'badge-red' },
  COMMITTED: { label: '已 Commit', badge: 'badge-brand' },
  EXPIRED: { label: '已过期', badge: 'badge-slate' },
}

const SENSITIVITY_LABEL: Record<string, string> = {
  L1_PUBLIC: 'L1 公开',
  L2_INTERNAL: 'L2 内部',
  L3_CONFIDENTIAL: 'L3 机密',
  L4_RESTRICTED: 'L4 严格',
}

const ROLE_LABEL: Record<RoleName, string> = {
  MAKER: '数据工程师',
  DATA_APPROVER: '数据审批人',
  SECURITY_APPROVER: '安全审批人',
  OPERATOR: '系统操作员',
  AUDITOR: '审计人员',
}

const SCOPE_LABELS: Record<string, string> = {
  source_tables: '源表',
  target_table: '正式表',
  shadow_table: '影子表',
  error_table: '错误表',
  source_datasource_id: '源数据源',
  target_datasource_id: '目标数据源',
  target_environment: '目标环境',
  tables: '影响表',
  schemas: '影响 Schema',
}

const BUDGET_LABELS: Record<string, string> = {
  max_read_rows: '最大读取行数',
  max_write_bytes: '最大写入字节',
  max_execution_seconds: '最大执行时长',
  max_amplification_ratio: '输出放大比上限',
  max_rejection_rate: '拒绝率上限',
}

const ROLLBACK_LABELS: Record<string, string> = {
  strategy: '回滚策略',
  cleanup_sql: '清理 SQL',
  target_table: '正式表',
  shadow_table: '影子表',
  error_table: '错误表',
  target_untouched_until_atomic_swap: '正式表零写入',
  restore_hint: '恢复提示',
  write_mode: '写入模式',
}

const comments = reactive<Record<ApprovalSlotType, string>>({
  DATA_REVIEW: '',
  SECURITY_REVIEW: '',
})
const commentError = ref<Record<string, string>>({})
const now = ref(Date.now())
let clockTimer: number | undefined

const riskMeta = computed(() => RISK_META[props.preparation.pdp_risk_level])
const statusMeta = computed(
  () => STATUS_META[props.preparation.status] ?? { label: props.preparation.status, badge: 'badge-slate' },
)

const expiresAt = computed(() => new Date(props.preparation.expires_at).getTime())
const expiresText = computed(() => {
  if (Number.isNaN(expiresAt.value)) return '—'
  const date = new Date(expiresAt.value)
  return date.toLocaleString('zh-CN', {
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  })
})
const remainingText = computed(() => {
  if (Number.isNaN(expiresAt.value)) return '有效期未知'
  const diff = expiresAt.value - now.value
  if (diff <= 0) return '已过期'
  const minutes = Math.floor(diff / 60000)
  if (minutes >= 60) {
    const hours = Math.floor(minutes / 60)
    return `剩余 ${hours}h ${minutes % 60}m`
  }
  return `剩余 ${minutes}m`
})

const isExpired = computed(() => !Number.isNaN(expiresAt.value) && expiresAt.value <= now.value)
const pendingActions = computed(
  () =>
    !isExpired.value &&
    (props.preparation.status === 'FROZEN_PENDING_APPROVAL' ||
      props.preparation.status === 'PARTIALLY_APPROVED'),
)

const visibleSlotMetas = computed(() =>
  SLOT_META.filter((meta) =>
    props.preparation.approval_slots.some((slot) => slot.slot_type === meta.slotType),
  ),
)

const requiredSlotCount = computed(() => props.preparation.approval_slots.length)

const approvedCount = computed(
  () => props.preparation.approval_slots.filter((slot) => slot.decision === 'APPROVED').length,
)
const allApproved = computed(
  () =>
    props.preparation.approval_slots.length > 0 &&
    props.preparation.approval_slots.every((slot) => slot.decision === 'APPROVED'),
)

const canCommit = computed(
  () =>
    props.preparation.can_commit &&
    allApproved.value &&
    props.currentRole === 'OPERATOR' &&
    !props.commitBusy,
)

const scopeItems = computed(() => {
  const scope = props.preparation.resource_scope ?? {}
  return Object.entries(scope).map(([key, value]) => ({
    key,
    label: SCOPE_LABELS[key] ?? key,
    value: formatValue(value),
    isTable: key.includes('table'),
  }))
})

const budgetItems = computed(() => {
  const budget = props.preparation.budget_quota ?? {}
  const items = [
    {
      key: 'max_read_rows',
      value: formatNumber(asNumber(budget.max_read_rows)),
    },
    {
      key: 'max_write_bytes',
      value: formatBytes(asNumber(budget.max_write_bytes)),
    },
    {
      key: 'max_execution_seconds',
      value: `${formatNumber(asNumber(budget.max_execution_seconds))} s`,
    },
    {
      key: 'max_amplification_ratio',
      value: `${formatRatio(asNumber(budget.max_amplification_ratio))}x`,
    },
    {
      key: 'max_rejection_rate',
      value: formatPercent(asNumber(budget.max_rejection_rate)),
    },
  ]
  return items.map((item) => ({
    ...item,
    label: BUDGET_LABELS[item.key] ?? item.key,
  }))
})

const rollbackEntries = computed(() => {
  const plan = props.preparation.rollback_plan ?? {}
  return Object.entries(plan).map(([key, value]) => ({
    key,
    label: ROLLBACK_LABELS[key] ?? key,
    value: formatValue(value),
  }))
})

const rollbackSteps = computed(() => {
  const plan = props.preparation.rollback_plan ?? {}
  const steps = plan.steps ?? plan.rollback_steps ?? plan.cleanup_sql
  if (!Array.isArray(steps)) {
    return []
  }
  return steps.map((step) => formatValue(step))
})

function asNumber(value: unknown): number {
  if (typeof value === 'number' && Number.isFinite(value)) {
    return value
  }
  if (typeof value === 'string' && value.trim()) {
    const parsed = Number(value)
    return Number.isFinite(parsed) ? parsed : 0
  }
  return 0
}

const numberFormatter = new Intl.NumberFormat('zh-CN')

function formatNumber(value: number): string {
  return numberFormatter.format(value)
}

function formatBytes(value: number): string {
  if (!value) return '0 B'
  if (value < 1024) return `${value} B`
  const units = ['KB', 'MB', 'GB', 'TB']
  let size = value / 1024
  let index = 0
  while (size >= 1024 && index < units.length - 1) {
    size /= 1024
    index += 1
  }
  return `${size.toFixed(size >= 10 ? 0 : 1)} ${units[index]}`
}

function formatPercent(value: number): string {
  return `${(value * 100).toFixed(value * 100 >= 10 ? 0 : 1)}%`
}

function formatRatio(value: number): string {
  return value ? value.toFixed(2) : '—'
}

function formatValue(value: unknown): string {
  if (value === null || value === undefined) return '—'
  if (Array.isArray(value)) {
    return value.map((item) => formatValue(item)).join('、')
  }
  if (typeof value === 'boolean') {
    return value ? '是' : '否'
  }
  if (typeof value === 'object') {
    return JSON.stringify(value)
  }
  return String(value)
}

function shortId(value: string | null | undefined): string {
  return value ? `${value.slice(0, 8)}…` : '—'
}

function slotFor(slotType: ApprovalSlotType): ApprovalSlotView | undefined {
  return props.preparation.approval_slots.find((slot) => slot.slot_type === slotType)
}

function hasDecision(slotType: ApprovalSlotType): boolean {
  const slot = slotFor(slotType)
  return Boolean(slot && slot.decision !== 'PENDING')
}

function slotApprover(slotType: ApprovalSlotType): string {
  return shortId(slotFor(slotType)?.approver_id)
}

function slotCommentText(slotType: ApprovalSlotType): string {
  return slotFor(slotType)?.comment || '未填写审批意见'
}

function slotDecidedAt(slotType: ApprovalSlotType): string {
  const value = slotFor(slotType)?.decided_at
  return value ? new Date(value).toLocaleString('zh-CN', { hour12: false }) : '—'
}

function slotSignatureText(slotType: ApprovalSlotType): string {
  const value = slotFor(slotType)?.signature_hash
  return value ? `${value.slice(0, 16)}…` : ''
}

function decisionBadge(slot: ApprovalSlotView | undefined): { label: string; badge: string } {
  if (!slot || slot.decision === 'PENDING') {
    return { label: 'PENDING', badge: 'badge-slate' }
  }
  if (slot.decision === 'APPROVED') {
    return { label: 'APPROVED', badge: 'badge-green' }
  }
  return { label: 'REJECTED', badge: 'badge-red' }
}

function submitDecision(slotType: ApprovalSlotType, decision: ApprovalDecisionInput): void {
  const comment = comments[slotType].trim()
  if (comment.length < 4) {
    commentError.value = {
      ...commentError.value,
      [slotType]: '审批意见至少 4 个字符（与后端 min_length=4 一致）',
    }
    return
  }
  commentError.value = { ...commentError.value, [slotType]: '' }
  emit('approve', { slotType, decision, comment })
}

function quickComment(slotType: ApprovalSlotType): void {
  comments[slotType] = '四眼独立审批：范围与安全边界已核对'
}

onMounted(() => {
  clockTimer = window.setInterval(() => {
    now.value = Date.now()
  }, 30_000)
})

onBeforeUnmount(() => {
  if (clockTimer !== undefined) {
    window.clearInterval(clockTimer)
  }
})
</script>

<template>
  <section class="prep-card card">
    <header class="prep-head">
      <div class="prep-head-main">
        <p class="eyebrow">Preparation / Four-Eyes Approval</p>
        <h2>准备单冻结事实与审批槽位</h2>
        <p class="prep-sub">
          <code class="code-inline">{{ shortId(preparation.id) }}</code>
          由 Maker <code class="code-inline">{{ shortId(preparation.maker_id) }}</code>
          提交，服务端在行级锁内强制四眼职责分离。
        </p>
      </div>
      <div class="prep-badges">
        <span class="badge" :class="riskMeta.badge">{{ riskMeta.label }}</span>
        <span class="badge" :class="statusMeta.badge">{{ statusMeta.label }}</span>
        <span class="badge badge-outline">{{ preparation.environment }}</span>
        <span class="badge badge-slate">
          {{ SENSITIVITY_LABEL[preparation.data_sensitivity_level] ?? preparation.data_sensitivity_level }}
        </span>
      </div>
    </header>

    <div v-if="sodError" class="sod-alert" role="alert">
      <span class="sod-icon">
        <svg viewBox="0 0 20 20" aria-hidden="true">
          <path d="M10 6v5m0 3h.01M10 2.5 18 17H2L10 2.5Z" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" />
        </svg>
      </span>
      <div>
        <strong>四眼职责分离拦截 · 403</strong>
        <p>
          <code>{{ sodError.code }}</code>
          {{ sodError.message || '服务端拒绝该审批动作，操作未生效。' }}
        </p>
      </div>
      <span class="badge badge-red">SOD VIOLATION</span>
    </div>

    <div class="prep-facts">
      <div class="fact">
        <span>PDP 风险</span>
        <strong>{{ riskMeta.label }}</strong>
        <small>{{ riskMeta.detail }}</small>
      </div>
      <div class="fact">
        <span>近似影响行数</span>
        <strong>{{ formatNumber(preparation.estimated_impact_rows) }}</strong>
        <small>PDP 预估，不执行无界 COUNT(*)</small>
      </div>
      <div class="fact">
        <span>审批截止</span>
        <strong>{{ expiresText }}</strong>
        <small :class="{ 'text-expired': isExpired }">{{ remainingText }}</small>
      </div>
      <div class="fact">
        <span>审批槽位</span>
        <strong>{{ approvedCount }} / {{ preparation.approval_slots.length }}</strong>
        <small>{{ allApproved ? '已满足 Commit 前置条件' : '等待独立审批' }}</small>
      </div>
    </div>

    <div class="fingerprint-block">
      <span class="fingerprint-label">preparation_fingerprint</span>
      <code class="fingerprint">{{ preparation.preparation_fingerprint }}</code>
      <span class="fingerprint-hint">Commit 时服务端会二次重算并与该冻结值比对</span>
    </div>

    <div class="prep-grid">
      <section class="prep-block">
        <header class="block-head">
          <h3>影响资源范围</h3>
          <span class="badge badge-outline">{{ scopeItems.length }} 项</span>
        </header>
        <dl class="kv-list">
          <div v-for="item in scopeItems" :key="item.key">
            <dt>{{ item.label }}</dt>
            <dd>
              <code v-if="item.isTable">{{ item.value }}</code>
              <span v-else>{{ item.value }}</span>
            </dd>
          </div>
          <div v-if="scopeItems.length === 0">
            <dt>范围</dt>
            <dd>—</dd>
          </div>
        </dl>
      </section>

      <section class="prep-block">
        <header class="block-head">
          <h3>运行预算配额</h3>
          <span class="badge badge-amber">RuntimeSupervision</span>
        </header>
        <dl class="budget-list">
          <div v-for="item in budgetItems" :key="item.key">
            <dt>{{ item.label }}</dt>
            <dd>{{ item.value }}</dd>
          </div>
        </dl>
      </section>

      <section class="prep-block">
        <header class="block-head">
          <h3>回滚方案</h3>
          <span class="badge badge-teal">Managed Rollback</span>
        </header>
        <ol v-if="rollbackSteps.length" class="rollback-steps">
          <li v-for="(step, index) in rollbackSteps" :key="index">{{ step }}</li>
        </ol>
        <dl v-else class="kv-list">
          <div v-for="item in rollbackEntries" :key="item.key">
            <dt>{{ item.label }}</dt>
            <dd>{{ item.value }}</dd>
          </div>
          <div v-if="rollbackEntries.length === 0">
            <dt>计划</dt>
            <dd>—</dd>
          </div>
        </dl>
      </section>
    </div>

    <div v-if="preparation.pdp_rationale.length || preparation.secret_refs.length" class="prep-meta">
      <div v-if="preparation.pdp_rationale.length" class="rationale">
        <span class="meta-label">PDP 评级理由</span>
        <ul>
          <li v-for="(reason, index) in preparation.pdp_rationale" :key="index">{{ reason }}</li>
        </ul>
      </div>
      <div v-if="preparation.secret_refs.length" class="secret-refs">
        <span class="meta-label">
          <svg viewBox="0 0 20 20" aria-hidden="true">
            <path d="M6 9V7a4 4 0 0 1 8 0v2m-9 0h10v7H5V9Z" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round" />
          </svg>
          受管凭据引用
        </span>
        <code v-for="ref in preparation.secret_refs" :key="ref" class="secret-ref">{{ ref }}</code>
      </div>
    </div>

    <section class="slots-section">
      <div class="slots-head">
        <div>
          <h3>独立审批槽位</h3>
          <p>
            {{
              requiredSlotCount > 1
                ? '两名审批人必须独立决策；同一人兼任双槽会被服务端 403 拦截。'
                : 'P1 低风险准备单仅需 DATA_REVIEW 单槽审批，Maker 自批仍会被强制拦截。'
            }}
          </p>
        </div>
        <span class="slots-role">
          当前身份：{{ currentRole ? ROLE_LABEL[currentRole] : '未登录' }}
        </span>
      </div>

      <div class="slot-grid" :class="{ 'single-slot': visibleSlotMetas.length === 1 }">
        <article
          v-for="meta in visibleSlotMetas"
          :key="meta.slotType"
          class="slot-card"
          :class="[
            `slot-${meta.tone}`,
            {
              'slot-approved': slotFor(meta.slotType)?.decision === 'APPROVED',
              'slot-rejected': slotFor(meta.slotType)?.decision === 'REJECTED',
            },
          ]"
        >
          <header class="slot-head">
            <span class="slot-key">{{ meta.slotType }}</span>
            <span
              class="badge"
              :class="decisionBadge(slotFor(meta.slotType)).badge"
            >
              {{ decisionBadge(slotFor(meta.slotType)).label }}
            </span>
          </header>
          <h4>{{ meta.title }}</h4>
          <p class="slot-checker">{{ meta.checker }}</p>
          <ul class="slot-points">
            <li v-for="point in meta.points" :key="point">{{ point }}</li>
          </ul>

          <div v-if="hasDecision(meta.slotType)" class="slot-decision">
            <p>
              <span class="badge badge-outline">{{ meta.role }}</span>
              审批人 <code>{{ slotApprover(meta.slotType) }}</code>
            </p>
            <p class="slot-comment">“{{ slotCommentText(meta.slotType) }}”</p>
            <p class="slot-time">{{ slotDecidedAt(meta.slotType) }}</p>
            <p v-if="slotSignatureText(meta.slotType)" class="slot-signature">
              signature {{ slotSignatureText(meta.slotType) }}
            </p>
          </div>

          <div v-else class="slot-form">
            <div class="slot-comment-row">
              <input
                v-model="comments[meta.slotType]"
                class="input"
                type="text"
                maxlength="2000"
                placeholder="填写审批意见（至少 4 个字符）"
                :disabled="approvalBusySlot !== null || commitBusy"
              />
              <button
                type="button"
                class="quick-comment"
                title="填入标准审批意见"
                :disabled="approvalBusySlot !== null || commitBusy"
                @click="quickComment(meta.slotType)"
              >
                快捷
              </button>
            </div>
            <p v-if="commentError[meta.slotType]" class="field-error">
              {{ commentError[meta.slotType] }}
            </p>
            <div class="slot-actions">
              <button
                type="button"
                class="btn btn-sm btn-primary"
                :disabled="!pendingActions || approvalBusySlot !== null || commitBusy"
                :title="pendingActions ? '提交独立审批通过' : '准备单不在可审批状态'"
                @click="submitDecision(meta.slotType, 'APPROVED')"
              >
                <span
                  v-if="approvalBusySlot === meta.slotType"
                  class="mini-spinner light"
                />
                {{ approvalBusySlot === meta.slotType ? '提交中…' : '通过' }}
              </button>
              <button
                type="button"
                class="btn btn-sm btn-danger-outline"
                :disabled="!pendingActions || approvalBusySlot !== null || commitBusy"
                @click="submitDecision(meta.slotType, 'REJECTED')"
              >
                驳回
              </button>
            </div>
            <p class="slot-hint">
              允许以任意身份点击以演示服务端拦截；后端会校验角色与 SoD。
            </p>
          </div>
        </article>
      </div>
    </section>

    <footer class="commit-area">
      <div class="commit-copy">
        <span class="commit-icon">
          <svg viewBox="0 0 20 20" aria-hidden="true">
            <path d="M6 9V7a4 4 0 0 1 8 0v2m-9 0h10v7H5V9Z" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round" />
            <path d="m8 13 1.5 1.5L13 11" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" />
          </svg>
        </span>
        <div>
          <strong>Operator Commit & 签发 Ed25519 单次令牌</strong>
          <p>
            {{
              allApproved
                ? canCommit
                  ? `${requiredSlotCount} 个审批槽位已全部通过，可签发 300 秒单次 Capability 并投递 Outbox。`
                  : currentRole !== 'OPERATOR'
                    ? `${requiredSlotCount} 个审批槽位已通过；请切换至系统操作员 Dave（OPERATOR）执行 Commit。`
                    : '服务端尚未标记 can_commit，请刷新准备单。'
                : `必须等待 ${requiredSlotCount} 个必需审批槽位均为 APPROVED。`
            }}
          </p>
        </div>
      </div>
      <button
        type="button"
        class="btn btn-primary commit-button"
        :disabled="!canCommit"
        :title="canCommit ? 'Commit 并签发 Ed25519 单次令牌' : '双槽通过且当前为 OPERATOR 时才可 Commit'"
        @click="emit('commit')"
      >
        <span v-if="commitBusy" class="mini-spinner light" />
        {{ commitBusy ? 'Commit 中…' : 'Commit & 签发单次令牌' }}
      </button>
    </footer>
  </section>
</template>

<style scoped>
.prep-card {
  padding: 16px 18px;
}

.prep-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 14px;
  flex-wrap: wrap;
}

.prep-head h2 {
  margin: 0 0 3px;
  font-size: 16px;
  font-weight: 800;
  letter-spacing: -0.02em;
  color: var(--ink-900);
}

.prep-sub {
  margin: 0;
  font-size: 10px;
  color: var(--slate-500);
}

.prep-sub code {
  font-size: 9px;
}

.prep-badges {
  display: flex;
  flex-wrap: wrap;
  gap: 4px;
}

/* SOD alert */
.sod-alert {
  display: flex;
  align-items: flex-start;
  gap: 9px;
  margin-top: 10px;
  padding: 10px 12px;
  border: 1.5px solid #fca5a5;
  border-radius: 10px;
  background: linear-gradient(120deg, #fef2f2, #fff1f2);
  box-shadow: 0 8px 20px -18px rgba(185, 28, 28, 0.6);
  animation: sod-in 0.2s ease;
}

.sod-icon {
  display: grid;
  place-items: center;
  width: 28px;
  height: 28px;
  flex: none;
  border-radius: 8px;
  background: #fee2e2;
  color: #b91c1c;
}

.sod-icon svg {
  width: 16px;
  height: 16px;
}

.sod-alert > div {
  flex: 1;
  min-width: 0;
}

.sod-alert strong {
  display: block;
  font-size: 11px;
  color: #991b1b;
}

.sod-alert p {
  margin: 2px 0 0;
  font-size: 10px;
  line-height: 1.5;
  color: #b91c1c;
}

.sod-alert code {
  font-size: 9.5px;
  font-weight: 700;
  background: #fff;
  border: 1px solid #fecaca;
  border-radius: 4px;
  padding: 0 4px;
}

/* facts */
.prep-facts {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 7px;
  margin-top: 12px;
}

.fact {
  display: flex;
  flex-direction: column;
  gap: 1px;
  padding: 8px 9px;
  border: 1px solid var(--border);
  border-radius: 8px;
  background: var(--slate-50);
}

.fact > span {
  font-size: 8px;
  font-weight: 700;
  letter-spacing: 0.05em;
  text-transform: uppercase;
  color: var(--slate-400);
}

.fact strong {
  font-size: 12px;
  color: var(--ink-900);
}

.fact small {
  font-size: 8px;
  line-height: 1.35;
  color: var(--slate-500);
}

.text-expired {
  color: #b91c1c !important;
  font-weight: 700;
}

.fingerprint-block {
  margin-top: 8px;
  padding: 8px 9px;
  border: 1px solid #dbe2ff;
  border-radius: 8px;
  background: linear-gradient(120deg, #f8faff, #f5f3ff);
}

.fingerprint-label {
  display: block;
  font-family: var(--font-mono);
  font-size: 7.5px;
  font-weight: 700;
  letter-spacing: 0.05em;
  color: var(--slate-400);
}

.fingerprint {
  display: block;
  margin-top: 2px;
  font-family: var(--font-mono);
  font-size: 9px;
  line-height: 1.5;
  color: var(--brand-600);
  word-break: break-all;
}

.fingerprint-hint {
  display: block;
  margin-top: 2px;
  font-size: 8px;
  color: var(--slate-500);
}

/* blocks */
.prep-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 8px;
  margin-top: 9px;
}

.prep-block {
  padding: 9px 10px;
  border: 1px solid var(--border);
  border-radius: 9px;
  background: #fff;
  min-width: 0;
}

.block-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
  margin-bottom: 6px;
}

.block-head h3 {
  margin: 0;
  font-size: 9.5px;
  font-weight: 800;
  color: var(--ink-900);
}

.kv-list,
.budget-list {
  display: flex;
  flex-direction: column;
  gap: 3px;
  margin: 0;
}

.kv-list > div,
.budget-list > div {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: 8px;
  padding-bottom: 3px;
  border-bottom: 1px dashed var(--slate-100);
}

.kv-list > div:last-child,
.budget-list > div:last-child {
  border-bottom: none;
  padding-bottom: 0;
}

.kv-list dt,
.budget-list dt {
  flex: none;
  font-size: 8px;
  color: var(--slate-500);
}

.kv-list dd,
.budget-list dd {
  margin: 0;
  overflow: hidden;
  font-size: 8.5px;
  font-weight: 600;
  color: var(--ink-700);
  text-align: right;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.kv-list dd code {
  font-size: 8px;
  color: var(--brand-600);
}

.rollback-steps {
  display: flex;
  flex-direction: column;
  gap: 3px;
  margin: 0;
  padding-left: 13px;
}

.rollback-steps li {
  font-size: 8.5px;
  line-height: 1.45;
  color: var(--slate-600);
}

.prep-meta {
  display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(0, 1fr);
  gap: 8px;
  margin-top: 8px;
}

.rationale,
.secret-refs {
  padding: 8px 9px;
  border: 1px solid var(--border);
  border-radius: 8px;
  background: var(--slate-50);
}

.meta-label {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  font-size: 8px;
  font-weight: 800;
  letter-spacing: 0.04em;
  text-transform: uppercase;
  color: var(--slate-500);
}

.meta-label svg {
  width: 11px;
  height: 11px;
}

.rationale ul {
  display: flex;
  flex-direction: column;
  gap: 2px;
  margin: 4px 0 0;
  padding-left: 12px;
}

.rationale li {
  font-size: 8.5px;
  line-height: 1.45;
  color: var(--slate-600);
}

.secret-refs {
  display: flex;
  flex-direction: column;
  gap: 3px;
}

.secret-ref {
  overflow: hidden;
  padding: 2px 5px;
  border: 1px solid #dbe2ff;
  border-radius: 4px;
  background: #fff;
  font-family: var(--font-mono);
  font-size: 8px;
  color: var(--brand-600);
  text-overflow: ellipsis;
  white-space: nowrap;
}

/* slots */
.slots-section {
  margin-top: 13px;
  padding-top: 11px;
  border-top: 1px dashed var(--slate-200);
}

.slots-head {
  display: flex;
  align-items: flex-end;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
  margin-bottom: 7px;
}

.slots-head h3 {
  margin: 0;
  font-size: 11px;
  font-weight: 800;
  color: var(--ink-900);
}

.slots-head p {
  margin: 2px 0 0;
  font-size: 8.5px;
  color: var(--slate-500);
}

.slots-role {
  font-size: 8.5px;
  font-weight: 700;
  color: var(--slate-500);
  background: var(--slate-100);
  border-radius: 999px;
  padding: 2px 8px;
}

.slot-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 8px;
}

.slot-grid.single-slot {
  grid-template-columns: 1fr;
}

.slot-card {
  padding: 9px 10px;
  border: 1px solid var(--border);
  border-top-width: 3px;
  border-radius: 9px;
  background: var(--slate-50);
}

.slot-cyan {
  border-top-color: #0ea5e9;
}

.slot-teal {
  border-top-color: #0d9488;
}

.slot-approved {
  background: #f0fdf4;
  border-color: #bbf7d0;
}

.slot-rejected {
  background: #fef2f2;
  border-color: #fecaca;
}

.slot-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
}

.slot-key {
  font-family: var(--font-mono);
  font-size: 7.5px;
  font-weight: 800;
  letter-spacing: 0.04em;
  color: var(--slate-500);
}

.slot-card h4 {
  margin: 5px 0 1px;
  font-size: 10.5px;
  font-weight: 800;
  color: var(--ink-900);
}

.slot-checker {
  margin: 0;
  font-family: var(--font-mono);
  font-size: 8px;
  color: var(--slate-500);
}

.slot-points {
  display: grid;
  gap: 2px;
  margin: 6px 0;
  padding: 6px 0 0;
  border-top: 1px dashed var(--slate-200);
  list-style: none;
}

.slot-points li {
  position: relative;
  padding-left: 8px;
  font-size: 8px;
  color: var(--slate-600);
}

.slot-points li::before {
  content: '';
  position: absolute;
  left: 0;
  top: 5px;
  width: 2px;
  height: 2px;
  border-radius: 50%;
  background: var(--slate-400);
}

.slot-comment-row {
  display: flex;
  align-items: center;
  gap: 4px;
}

.slot-comment-row .input {
  flex: 1;
  padding: 4px 6px;
  font-size: 8.5px;
}

.quick-comment {
  flex: none;
  border: 1px solid var(--slate-200);
  border-radius: 5px;
  background: #fff;
  color: var(--slate-600);
  font-size: 8px;
  font-weight: 700;
  padding: 3px 6px;
  cursor: pointer;
}

.quick-comment:hover {
  border-color: #c7d2fe;
  color: var(--brand-600);
}

.slot-actions {
  display: flex;
  gap: 4px;
  margin-top: 5px;
}

.slot-actions .btn {
  flex: 1;
  padding: 4px 7px;
  font-size: 9px;
}

.btn-danger-outline {
  border-color: #fecaca;
  color: #b91c1c;
}

.btn-danger-outline:hover:not(:disabled) {
  border-color: #f87171;
  color: #991b1b;
  background: #fef2f2;
}

.slot-hint {
  margin: 4px 0 0;
  font-size: 7.5px;
  line-height: 1.35;
  color: var(--slate-400);
}

.slot-decision {
  padding: 6px 7px;
  border: 1px solid var(--border);
  border-radius: 7px;
  background: #fff;
}

.slot-decision p {
  margin: 0 0 2px;
  font-size: 8.5px;
  line-height: 1.4;
  color: var(--slate-600);
}

.slot-decision p:last-child {
  margin-bottom: 0;
}

.slot-comment {
  font-style: italic;
  color: var(--ink-700) !important;
}

.slot-time {
  font-family: var(--font-mono);
  font-size: 7.5px !important;
  color: var(--slate-400) !important;
}

.slot-signature {
  font-family: var(--font-mono);
  font-size: 7.5px !important;
  color: var(--brand-600) !important;
  word-break: break-all;
}

/* commit */
.commit-area {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  margin-top: 11px;
  padding: 10px 11px;
  border: 1px solid #fde68a;
  border-radius: 9px;
  background: linear-gradient(120deg, #fffbeb, #fffdf5);
}

.commit-copy {
  display: flex;
  align-items: flex-start;
  gap: 8px;
  min-width: 0;
  flex: 1;
}

.commit-icon {
  display: grid;
  place-items: center;
  width: 26px;
  height: 26px;
  flex: none;
  border-radius: 8px;
  background: #fef3c7;
  color: #b45309;
}

.commit-icon svg {
  width: 14px;
  height: 14px;
}

.commit-copy strong {
  display: block;
  font-size: 10.5px;
  color: #92400e;
}

.commit-copy p {
  margin: 2px 0 0;
  font-size: 8.5px;
  line-height: 1.45;
  color: #a16207;
}

.commit-button {
  flex: none;
}

.mini-spinner {
  width: 11px;
  height: 11px;
  border: 2px solid #c7d2fe;
  border-top-color: var(--brand);
  border-radius: 50%;
  animation: prep-spin 0.8s linear infinite;
  flex: none;
}

.mini-spinner.light {
  border-color: rgba(255, 255, 255, 0.45);
  border-top-color: #fff;
}

@keyframes prep-spin {
  to {
    transform: rotate(360deg);
  }
}

@keyframes sod-in {
  from {
    opacity: 0;
    transform: translateY(-3px);
  }
  to {
    opacity: 1;
    transform: translateY(0);
  }
}

@media (max-width: 1100px) {
  .prep-facts {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }

  .prep-grid {
    grid-template-columns: 1fr;
  }

  .prep-meta {
    grid-template-columns: 1fr;
  }

  .slot-grid {
    grid-template-columns: 1fr;
  }
}
</style>
