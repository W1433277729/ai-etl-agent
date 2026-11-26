<script setup lang="ts">
import { computed, ref } from 'vue'
import { RouterLink } from 'vue-router'
import { Refresh } from '@element-plus/icons-vue'

import ApprovalCard from '@/components/ApprovalCard.vue'
import type {
  ApprovalDecisionInput,
  ApprovalView,
  AuditLogView,
  RiskLevel,
} from '@/api/approvals'
import type { RoleEnum } from '@/api/client'
import { tagType } from '@/utils/tags'

const props = defineProps<{
  approvals: ApprovalView[]
  selectedApprovalId: string
  loading: boolean
  error: string
  deciding: boolean
  triggering: boolean
  sodError: { code: string; message: string } | null
  currentRole: RoleEnum | null
  auditLogs: AuditLogView[]
  auditLoading: boolean
}>()

const emit = defineEmits<{
  (event: 'refresh'): void
  (event: 'select', id: string): void
  (event: 'decide', payload: { decision: ApprovalDecisionInput; comment: string }): void
  (event: 'trigger-execution', approval: ApprovalView): void
  (event: 'refresh-audit'): void
}>()

const RISK_META: Record<RiskLevel, { label: string; badge: string }> = {
  P0_BLOCKED: { label: 'P0 阻断', badge: 'badge-red' },
  P1_LOW: { label: 'P1 低风险', badge: 'badge-green' },
  P2_MEDIUM: { label: 'P2 中高风险', badge: 'badge-amber' },
  P3_HIGH: { label: 'P3 高风险', badge: 'badge-red' },
}

const STATUS_META: Record<string, { label: string; badge: string }> = {
  PENDING: { label: '待审批', badge: 'badge-amber' },
  PARTIALLY_APPROVED: { label: '部分通过', badge: 'badge-cyan' },
  APPROVED: { label: '已批准', badge: 'badge-green' },
  REJECTED: { label: '已驳回', badge: 'badge-red' },
  EXPIRED: { label: '已过期', badge: 'badge-slate' },
}

const showAudit = ref(false)

const selectedApproval = computed(
  () => props.approvals.find((item) => item.id === props.selectedApprovalId) ?? null,
)

function shortId(value: string | null | undefined): string {
  return value ? `${value.slice(0, 8)}…` : '—'
}

function mediumId(value: string): string {
  return `${value.slice(0, 16)}${value.length > 16 ? '…' : ''}`
}

function statusMeta(status: string): { label: string; badge: string } {
  return STATUS_META[status] ?? { label: status, badge: 'badge-slate' }
}
</script>

<template>
  <section class="approval-tab">
    <div class="section-head">
      <div>
        <h2>发布审批队列</h2>
        <p>PDP 风险评估、SoD 防自批审批单与只追加审计日志</p>
      </div>
      <div class="section-actions">
        <el-button size="small" @click="showAudit = !showAudit">
          {{ showAudit ? '隐藏审计日志' : `审计日志 (${auditLogs.length})` }}
        </el-button>
        <el-button size="small" :loading="loading" @click="emit('refresh')">
          <el-icon><Refresh /></el-icon>
          刷新审批单
        </el-button>
      </div>
    </div>

    <el-alert v-if="error" type="error" show-icon :closable="false" :title="error" />

    <div class="console-grid">
      <el-card shadow="never" class="queue-card">
        <template #header>
          <div class="queue-head">
            <strong>审批单队列</strong>
            <el-tag size="small" effect="plain" round>{{ approvals.length }}</el-tag>
          </div>
        </template>
        <el-skeleton v-if="loading" :rows="4" animated />
        <el-empty v-else-if="approvals.length === 0" description="暂无审批单" :image-size="64">
          <p class="queue-empty-hint">在 Pipeline Studio 冻结版本后提交发布审批，审批单会出现在这里。</p>
          <RouterLink to="/studio">
            <el-button size="small">前往 Studio</el-button>
          </RouterLink>
        </el-empty>
        <div v-else class="queue-list">
          <button
            v-for="item in approvals"
            :key="item.id"
            type="button"
            class="queue-item"
            :class="{ active: selectedApprovalId === item.id }"
            @click="emit('select', item.id)"
          >
            <div class="queue-item__top">
              <el-tag
                size="small"
                :type="tagType(RISK_META[item.risk_level].badge)"
                effect="plain"
                round
              >
                {{ RISK_META[item.risk_level].label }}
              </el-tag>
              <el-tag
                size="small"
                :type="tagType(statusMeta(item.status).badge)"
                effect="plain"
                round
              >
                {{ statusMeta(item.status).label }}
              </el-tag>
            </div>
            <strong class="queue-id">{{ mediumId(item.id) }}</strong>
            <span class="queue-meta">
              提交人 {{ shortId(item.requester_id) }} · 需 {{ item.required_approvals }} 人审批
            </span>
            <span class="queue-expire">
              截止 {{ new Date(item.expires_at).toLocaleString('zh-CN', { hour12: false }) }}
            </span>
          </button>
        </div>
      </el-card>

      <div class="prep-main">
        <ApprovalCard
          v-if="selectedApproval"
          :approval="selectedApproval"
          :current-role="currentRole"
          :deciding="deciding"
          :triggering="triggering"
          :sod-error="sodError"
          @decide="(p) => emit('decide', p)"
          @trigger-execution="(a) => emit('trigger-execution', a)"
        />
        <el-empty v-else description="请选择一张审批单" :image-size="72">
          <p class="queue-empty-hint">左侧队列展示当前租户的全部发布审批单，点击后可查看指纹与审批进度。</p>
        </el-empty>
      </div>
    </div>

    <el-card v-if="showAudit" shadow="never" class="audit-card">
      <template #header>
        <div class="queue-head">
          <strong>只追加审计日志（/api/v1/audit-logs）</strong>
          <el-button size="small" text :loading="auditLoading" @click="emit('refresh-audit')">
            刷新
          </el-button>
        </div>
      </template>
      <el-table v-loading="auditLoading" :data="auditLogs" size="small">
        <el-table-column prop="action" label="动作" min-width="160" />
        <el-table-column prop="resource_type" label="资源类型" width="140" />
        <el-table-column label="资源 ID" min-width="140">
          <template #default="{ row }"><code>{{ shortId(row.resource_id) }}</code></template>
        </el-table-column>
        <el-table-column label="操作人" width="120">
          <template #default="{ row }"><code>{{ shortId(row.actor_id) }}</code></template>
        </el-table-column>
        <el-table-column label="时间" min-width="160">
          <template #default="{ row }">
            {{ row.created_at ? new Date(row.created_at).toLocaleString('zh-CN', { hour12: false }) : '—' }}
          </template>
        </el-table-column>
      </el-table>
    </el-card>
  </section>
</template>

<style scoped>
.approval-tab {
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.console-grid {
  display: grid;
  grid-template-columns: minmax(270px, 320px) minmax(0, 1fr);
  gap: 14px;
  align-items: start;
}

.queue-card :deep(.el-card__body) {
  padding: 8px;
}

.queue-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  font-size: 13px;
  color: var(--app-text-strong);
}

.queue-list {
  display: flex;
  flex-direction: column;
  gap: 7px;
  max-height: 560px;
  overflow-y: auto;
}

.queue-item {
  display: flex;
  flex-direction: column;
  gap: 3px;
  padding: 10px 11px;
  border: 1px solid #eef2f7;
  border-radius: 9px;
  background: #fff;
  text-align: left;
  cursor: pointer;
  transition:
    border-color 0.16s ease,
    background 0.16s ease;
}

.queue-item:hover {
  border-color: #c3d2fa;
  background: #fbfdff;
}

.queue-item.active {
  border-color: #1d4ed8;
  background: #f5f8ff;
  box-shadow: 0 0 0 3px rgba(29, 78, 216, 0.08);
}

.queue-item__top {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}

.queue-id {
  font-size: 12px;
  color: var(--app-text-strong);
  word-break: break-all;
}

.queue-meta {
  font-size: 10.5px;
  color: var(--app-text-muted);
}

.queue-expire {
  font-size: 10px;
  color: #94a3b8;
}

.queue-empty-hint {
  margin: 0 0 12px;
  max-width: 46ch;
  font-size: 11.5px;
  line-height: 1.6;
  color: var(--app-text-muted);
}

.prep-main {
  display: flex;
  flex-direction: column;
  gap: 14px;
  min-width: 0;
}

@media (max-width: 1200px) {
  .console-grid {
    grid-template-columns: 1fr;
  }

  .queue-list {
    max-height: 300px;
  }
}
</style>
