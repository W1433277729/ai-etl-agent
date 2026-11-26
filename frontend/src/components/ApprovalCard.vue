<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { CircleCheck, Lock } from '@element-plus/icons-vue'

import type {
  ApprovalDecisionInput,
  ApprovalView,
  RiskLevel,
} from '@/api/approvals'
import type { RoleEnum } from '@/api/client'
import { tagType } from '@/utils/tags'

const props = defineProps<{
  approval: ApprovalView
  currentRole: RoleEnum | null
  deciding: boolean
  triggering: boolean
  sodError: { code: string; message: string } | null
}>()

const emit = defineEmits<{
  (event: 'decide', payload: { decision: ApprovalDecisionInput; comment: string }): void
  (event: 'trigger-execution', approval: ApprovalView): void
}>()

const RISK_META: Record<RiskLevel, { label: string; badge: string; detail: string }> = {
  P0_BLOCKED: { label: 'P0 阻断', badge: 'badge-red', detail: '阻断执行，需修复后重新冻结' },
  P1_LOW: { label: 'P1 低风险', badge: 'badge-green', detail: 'DEV 环境 · 单人审批' },
  P2_MEDIUM: { label: 'P2 中高风险', badge: 'badge-amber', detail: 'STAGING PII 或 PROD 普通敏感度' },
  P3_HIGH: { label: 'P3 高风险', badge: 'badge-red', detail: 'PROD + PII / 大影响行数 · 需双人审批' },
}

const STATUS_META: Record<string, { label: string; badge: string }> = {
  PENDING: { label: '待审批', badge: 'badge-amber' },
  PARTIALLY_APPROVED: { label: '部分通过 (1/2)', badge: 'badge-cyan' },
  APPROVED: { label: '已批准', badge: 'badge-green' },
  REJECTED: { label: '已驳回', badge: 'badge-red' },
  EXPIRED: { label: '已过期', badge: 'badge-slate' },
}

const comment = ref('')
const commentError = ref('')
const now = ref(Date.now())
let clockTimer: number | undefined

const riskMeta = computed(() => RISK_META[props.approval.risk_level])
const statusMeta = computed(
  () => STATUS_META[props.approval.status] ?? { label: props.approval.status, badge: 'badge-slate' },
)

const expiresAt = computed(() => new Date(props.approval.expires_at).getTime())
const expiresText = computed(() => {
  if (Number.isNaN(expiresAt.value)) return '—'
  return new Date(expiresAt.value).toLocaleString('zh-CN', {
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  })
})
const isExpired = computed(() => !Number.isNaN(expiresAt.value) && expiresAt.value <= now.value)
const remainingText = computed(() => {
  if (Number.isNaN(expiresAt.value)) return '有效期未知'
  const diff = expiresAt.value - now.value
  if (diff <= 0) return '已过期'
  const minutes = Math.floor(diff / 60000)
  if (minutes >= 60) return `剩余 ${Math.floor(minutes / 60)}h ${minutes % 60}m`
  return `剩余 ${minutes}m`
})

const approvedCount = computed(() => {
  let count = 0
  if (props.approval.approver_id) count += 1
  if (props.approval.second_approver_id) count += 1
  return props.approval.status === 'REJECTED' ? 0 : count
})

const canDecide = computed(
  () =>
    !isExpired.value &&
    (props.approval.status === 'PENDING' || props.approval.status === 'PARTIALLY_APPROVED'),
)

const canTrigger = computed(
  () =>
    props.approval.status === 'APPROVED' &&
    !isExpired.value &&
    (props.currentRole === 'DEVELOPER' || props.currentRole === 'ADMIN'),
)

function shortId(value: string | null | undefined): string {
  return value ? `${value.slice(0, 8)}…` : '—'
}

function submitDecision(decision: ApprovalDecisionInput): void {
  const text = comment.value.trim()
  if (text.length < 4) {
    commentError.value = '审批意见至少 4 个字符'
    return
  }
  commentError.value = ''
  emit('decide', { decision, comment: text })
}

function fillQuickComment(): void {
  comment.value = '已核对版本指纹、脱敏规则与影响范围，同意发布'
  commentError.value = ''
}

onMounted(() => {
  clockTimer = window.setInterval(() => {
    now.value = Date.now()
  }, 30_000)
})

onBeforeUnmount(() => {
  if (clockTimer !== undefined) window.clearInterval(clockTimer)
})
</script>

<template>
  <el-card shadow="never" class="approval-card">
    <template #header>
      <div class="card-head">
        <div>
          <p class="card-kicker">Approval · Four-Eyes SoD</p>
          <h2>发布审批单详情</h2>
          <p class="card-sub">
            审批单 <code class="code-inline">{{ shortId(approval.id) }}</code>
            · 提交人 <code class="code-inline">{{ shortId(approval.requester_id) }}</code>
            · 版本 <code class="code-inline">{{ shortId(approval.pipeline_version_id) }}</code>
          </p>
        </div>
        <div class="card-tags">
          <el-tag size="small" :type="tagType(riskMeta.badge)" effect="plain" round>
            {{ riskMeta.label }}
          </el-tag>
          <el-tag size="small" :type="tagType(statusMeta.badge)" effect="plain" round>
            {{ statusMeta.label }}
          </el-tag>
        </div>
      </div>
    </template>

    <el-alert
      v-if="sodError"
      type="error"
      show-icon
      :closable="false"
      class="sod-alert"
      title="职责分离拦截 · 403"
    >
      <template #default>
        <p class="sod-copy">
          <code>{{ sodError.code }}</code>
          {{ sodError.message || '服务端拒绝该审批动作，操作未生效。' }}
        </p>
      </template>
    </el-alert>

    <div class="facts-grid">
      <div class="fact">
        <span>PDP 风险评级</span>
        <strong>{{ riskMeta.label }}</strong>
        <small>{{ riskMeta.detail }}</small>
      </div>
      <div class="fact">
        <span>审批进度</span>
        <strong>{{ approvedCount }} / {{ approval.required_approvals }}</strong>
        <small>{{ approval.required_approvals > 1 ? '需两位不同审批人独立通过' : '单人独立审批即可通过' }}</small>
      </div>
      <div class="fact">
        <span>审批截止</span>
        <strong>{{ expiresText }}</strong>
        <small :class="{ 'text-danger': isExpired }">{{ remainingText }}</small>
      </div>
      <div class="fact">
        <span>审批人记录</span>
        <strong>{{ shortId(approval.approver_id) }}</strong>
        <small v-if="approval.second_approver_id">第二审批人 {{ shortId(approval.second_approver_id) }}</small>
        <small v-else>等待 APPROVER / ADMIN 决策</small>
      </div>
    </div>

    <div class="fingerprint-block">
      <span class="fingerprint-label">version_fingerprint</span>
      <code class="fingerprint">{{ approval.version_fingerprint }}</code>
      <span class="fingerprint-hint">由租户、版本 SHA256、PDP 风险与所需审批数共同计算</span>
    </div>

    <div v-if="approval.request_comment || approval.decision_comment" class="comment-summary">
      <p v-if="approval.request_comment">
        <strong>提交说明：</strong>{{ approval.request_comment }}
      </p>
      <p v-if="approval.decision_comment">
        <strong>审批意见：</strong>{{ approval.decision_comment }}
      </p>
    </div>

    <div v-if="canDecide" class="decision-box">
      <div class="decision-head">
        <strong>独立审批决策</strong>
        <span>禁止提交人自批，P3 高风险禁止同一审批人重复审批</span>
      </div>
      <div class="decision-row">
        <el-input
          v-model="comment"
          maxlength="1024"
          placeholder="填写审批意见（至少 4 个字符）"
          :disabled="deciding"
        />
        <el-button size="small" :disabled="deciding" @click="fillQuickComment">快捷意见</el-button>
      </div>
      <p v-if="commentError" class="field-error">{{ commentError }}</p>
      <div class="decision-actions">
        <el-button
          type="primary"
          :loading="deciding"
          @click="submitDecision('APPROVED')"
        >
          <el-icon><CircleCheck /></el-icon>
          批准通过 (APPROVED)
        </el-button>
        <el-button
          type="danger"
          plain
          :disabled="deciding"
          @click="submitDecision('REJECTED')"
        >
          驳回 (REJECTED)
        </el-button>
      </div>
    </div>

    <footer class="trigger-area">
      <div class="trigger-copy">
        <span class="trigger-icon"><el-icon><Lock /></el-icon></span>
        <div>
          <strong>触发流水线运行</strong>
          <p>
            {{
              approval.status === 'APPROVED'
                ? canTrigger
                  ? '审批已通过，可立即调用 POST /api/v1/executions 触发运行。'
                  : '审批已通过；触发执行需要 DEVELOPER 或 ADMIN 角色。'
                : '审批通过（APPROVED）后可基于该审批单触发非 DEV 环境运行。'
            }}
          </p>
        </div>
      </div>
      <el-button
        type="primary"
        size="large"
        :loading="triggering"
        :disabled="!canTrigger"
        @click="emit('trigger-execution', approval)"
      >
        {{ triggering ? '触发中…' : '触发物理运行' }}
      </el-button>
    </footer>
  </el-card>
</template>

<style scoped>
.card-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 16px;
  flex-wrap: wrap;
}

.card-kicker {
  margin: 0 0 3px;
  font-size: 10px;
  font-weight: 700;
  letter-spacing: 1.2px;
  text-transform: uppercase;
  color: #94a3b8;
}

.card-head h2 {
  margin: 0;
  font-size: 17px;
  font-weight: 650;
  color: var(--app-text-strong);
}

.card-sub {
  margin: 4px 0 0;
  font-size: 12px;
  color: var(--app-text-muted);
}

.card-tags {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.sod-alert {
  margin-bottom: 14px;
}

.sod-copy {
  margin: 0;
  font-size: 12px;
  line-height: 1.65;
}

.facts-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 10px;
  margin-bottom: 14px;
}

.fact {
  display: flex;
  flex-direction: column;
  padding: 12px 14px;
  border: 1px solid #eef2f7;
  border-radius: 10px;
  background: #fbfdff;
}

.fact span {
  font-size: 11.5px;
  color: var(--app-text-muted);
}

.fact strong {
  margin: 3px 0 1px;
  font-size: 18px;
  font-weight: 700;
  color: var(--app-text-strong);
}

.fact small {
  font-size: 10.5px;
  line-height: 1.45;
  color: #94a3b8;
}

.fingerprint-block {
  padding: 12px 14px;
  margin-bottom: 14px;
  border: 1px solid #dbe4ff;
  border-radius: 10px;
  background: #f8faff;
}

.fingerprint-label {
  display: block;
  margin-bottom: 4px;
  font-size: 10px;
  font-weight: 650;
  letter-spacing: 0.6px;
  color: var(--app-text-muted);
}

.fingerprint {
  display: block;
  padding: 6px 8px;
  border: 1px solid #e2e8f0;
  border-radius: 6px;
  background: #fff;
  color: #334155;
  font-size: 11px;
  word-break: break-all;
}

.fingerprint-hint {
  display: block;
  margin-top: 5px;
  font-size: 10.5px;
  color: #94a3b8;
}

.comment-summary {
  padding: 10px 12px;
  margin-bottom: 14px;
  border-radius: 8px;
  background: #f8fafc;
  font-size: 12px;
  color: var(--app-text);
}

.comment-summary p {
  margin: 3px 0;
}

.decision-box {
  padding: 14px;
  border: 1px solid #e2e8f0;
  border-radius: 10px;
  background: #fff;
}

.decision-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
  margin-bottom: 10px;
}

.decision-head strong {
  font-size: 13px;
  color: var(--app-text-strong);
}

.decision-head span {
  font-size: 11px;
  color: var(--app-text-muted);
}

.decision-row {
  display: flex;
  gap: 8px;
}

.decision-row .el-input {
  flex: 1;
}

.field-error {
  margin: 5px 0 0;
  font-size: 11.5px;
  font-weight: 600;
  color: #dc2626;
}

.decision-actions {
  display: flex;
  gap: 10px;
  flex-wrap: wrap;
  margin-top: 10px;
}

.trigger-area {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  flex-wrap: wrap;
  margin-top: 16px;
  padding-top: 14px;
  border-top: 1px solid #eef2f7;
}

.trigger-copy {
  display: flex;
  align-items: flex-start;
  gap: 10px;
}

.trigger-icon {
  display: grid;
  place-items: center;
  width: 32px;
  height: 32px;
  flex-shrink: 0;
  border-radius: 8px;
  background: var(--app-primary-soft);
  color: var(--app-primary);
}

.trigger-copy strong {
  font-size: 12.5px;
  color: var(--app-text-strong);
}

.trigger-copy p {
  margin: 2px 0 0;
  font-size: 11.5px;
  line-height: 1.6;
  color: var(--app-text-muted);
}

@media (max-width: 1200px) {
  .facts-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

@media (max-width: 760px) {
  .facts-grid {
    grid-template-columns: 1fr;
  }

  .trigger-area .el-button {
    width: 100%;
  }
}
</style>
