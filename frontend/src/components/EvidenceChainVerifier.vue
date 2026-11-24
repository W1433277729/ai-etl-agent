<script setup lang="ts">
import { computed, onBeforeUnmount, ref } from 'vue'
import { CopyDocument, Lock, Refresh } from '@element-plus/icons-vue'

import type {
  EvidenceLedgerEntry,
  LedgerVerificationReport,
} from '@/api/harness'
import { tagType } from '@/utils/tags'

/**
 * Evidence Ledger 链式哈希可视化与全链密码学验真。
 *
 * 后端契约：`GET /api/v1/harness/ledger` + `POST /api/v1/harness/ledger/verify`
 * 每条区块包含 prev_hash / current_hash / artifact_hash / Ed25519 signature。
 * 前端只展示服务端返回的验真结论，不在浏览器内伪造“通过”。
 */

const props = defineProps<{
  entries: EvidenceLedgerEntry[]
  loading: boolean
  error: string
  verification: LedgerVerificationReport | null
  verifying: boolean
  canVerify: boolean
}>()

const emit = defineEmits<{
  (event: 'verify'): void
  (event: 'refresh'): void
}>()

const expandedSignatures = ref<Record<number, boolean>>({})
const copiedKey = ref('')
let copyTimer: number | undefined

const EVENT_BADGES: Record<string, string> = {
  ARTIFACT_VERSION_FROZEN: 'badge-brand',
  PREPARATION_FROZEN: 'badge-amber',
  APPROVAL_SLOT_DECIDED: 'badge-cyan',
  COMMIT_AND_CAPABILITY_ISSUED: 'badge-violet',
  ATOMIC_SWAP_PUBLISHED: 'badge-green',
  EXECUTION_ABORTED_BY_SUPERVISOR: 'badge-red',
  MANAGED_ROLLBACK_COMPLETED: 'badge-slate',
  SECURITY_REPLAY_BLOCKED: 'badge-red',
  SECURITY_VERSION_TAMPERED: 'badge-red',
}

const sortedEntries = computed(() =>
  [...props.entries].sort((left, right) => left.seq_no - right.seq_no),
)

const headEntry = computed(() => sortedEntries.value[sortedEntries.value.length - 1] ?? null)

const brokenSeq = computed(
  () => props.verification?.broken_at_seq_no ?? null,
)

const headHash = computed(
  () => props.verification?.head_hash ?? headEntry.value?.current_hash ?? '',
)

const verifiedBlockCount = computed(
  () => props.verification?.total_blocks ?? props.entries.length,
)

function formatTime(entry: EvidenceLedgerEntry): string {
  if (entry.timestamp_text) {
    return entry.timestamp_text
  }
  const date = new Date(entry.timestamp_iso)
  if (Number.isNaN(date.getTime())) {
    return entry.timestamp_iso
  }
  return date.toLocaleString('zh-CN', {
    year: 'numeric',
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

function shortHash(value: string): string {
  return value.length > 26 ? `${value.slice(0, 14)}…${value.slice(-8)}` : value
}

function eventBadge(eventType: string): string {
  return EVENT_BADGES[eventType] ?? 'badge-slate'
}

function signatureText(entry: EvidenceLedgerEntry): string {
  if (expandedSignatures.value[entry.seq_no]) {
    return entry.ed25519_signature
  }
  return entry.ed25519_signature.length > 52
    ? `${entry.ed25519_signature.slice(0, 52)}…`
    : entry.ed25519_signature
}

function toggleSignature(seqNo: number): void {
  expandedSignatures.value = {
    ...expandedSignatures.value,
    [seqNo]: !expandedSignatures.value[seqNo],
  }
}

function isBrokenBlock(entry: EvidenceLedgerEntry): boolean {
  return (
    props.verification !== null &&
    !props.verification.is_valid &&
    brokenSeq.value !== null &&
    entry.seq_no === brokenSeq.value
  )
}

function payloadText(entry: EvidenceLedgerEntry): string {
  try {
    return JSON.stringify(entry.payload, null, 2)
  } catch {
    return String(entry.payload)
  }
}

async function copyText(text: string, key: string): Promise<void> {
  try {
    if (!navigator.clipboard?.writeText) {
      throw new Error('clipboard unavailable')
    }
    await navigator.clipboard.writeText(text)
    copiedKey.value = key
    if (copyTimer !== undefined) {
      window.clearTimeout(copyTimer)
    }
    copyTimer = window.setTimeout(() => {
      copiedKey.value = ''
    }, 1800)
  } catch {
    copiedKey.value = ''
  }
}

onBeforeUnmount(() => {
  if (copyTimer !== undefined) {
    window.clearTimeout(copyTimer)
  }
})
</script>

<template>
  <el-card shadow="never" class="ledger-panel">
    <template #header>
      <div class="ledger-head">
        <div class="ledger-copy">
          <p class="ledger-kicker">Tamper-evident Evidence Ledger</p>
          <h2>证据账本链</h2>
          <p class="ledger-sub">
            每条区块以 <code>current_hash = SHA256(prev_hash | seq_no | tenant | timestamp | actor |
            event | artifact | payload)</code> 串联，并由 Ed25519 私钥独立签名。
            <code>pipeline_versions</code> 与 <code>evidence_ledger</code> 均由数据库触发器阻断
            UPDATE / DELETE。
          </p>
          <div class="ledger-chips">
            <el-tag size="small" effect="plain" round>{{ verifiedBlockCount }} 区块</el-tag>
            <el-tag size="small" type="success" effect="plain" round>Ed25519 逐块验签</el-tag>
            <el-tag size="small" type="success" effect="plain" round>只追加账本</el-tag>
            <el-tag v-if="headHash" size="small" type="info" effect="plain" round>
              HEAD {{ shortHash(headHash) }}
            </el-tag>
          </div>
        </div>

        <div class="ledger-actions">
          <el-button size="small" :loading="loading" :disabled="verifying" @click="emit('refresh')">
            <el-icon><Refresh /></el-icon>
            刷新链条
          </el-button>
          <el-button
            type="primary"
            size="small"
            :loading="verifying"
            :disabled="!canVerify || loading || entries.length === 0"
            :title="
              canVerify
                ? '逐块重算 SHA256 并验证全部 Ed25519 签名'
                : '仅审计人员 / 安全审批人可触发全链验真'
            "
            @click="emit('verify')"
          >
            <el-icon v-if="!verifying"><Lock /></el-icon>
            {{ verifying ? '逐块验签中…' : '一键全链密码学验真' }}
          </el-button>
        </div>
      </div>
    </template>

    <el-alert
      v-if="verification"
      :type="verification.is_valid ? 'success' : 'error'"
      show-icon
      :closable="false"
      class="verify-banner"
      :title="verification.is_valid ? '全链密码学验真通过' : '全链验真失败'"
    >
      <template #default>
        <p v-if="verification.is_valid">
          {{ verification.total_blocks }} 个区块的 prev_hash 链接、SHA256 重算与 Ed25519
          签名全部一致；HEAD <code>{{ shortHash(verification.head_hash) }}</code>。
        </p>
        <p v-else>
          首个损坏区块
          <code>#{{ verification.broken_at_seq_no ?? '—' }}</code>
          · {{ verification.error_detail || '哈希链或签名不一致' }}
        </p>
      </template>
    </el-alert>

    <el-alert
      v-else
      type="info"
      show-icon
      :closable="false"
      class="verify-banner"
      title="尚未执行全链验真"
      description="点击“一键全链密码学验真”逐块重算 SHA256 并验证 Ed25519 签名。"
    >
      <template #default>
        <p>
          尚未执行全链验真。点击“一键全链密码学验真”逐块重算 SHA256 并验证 Ed25519 签名。
          <span v-if="!canVerify" class="idle-note">
            （当前角色无验真权限，请切换至审计人员 Eve 或安全审批人 Charlie）
          </span>
        </p>
      </template>
    </el-alert>

    <el-alert
      v-if="error"
      type="error"
      show-icon
      :closable="false"
      class="ledger-error"
      :title="error"
    />

    <el-skeleton v-if="loading" :rows="6" animated class="ledger-loading" />

    <el-empty v-else-if="sortedEntries.length === 0" description="暂无证据账本区块" :image-size="72">
      <p class="ledger-empty-hint">
        执行“一键初始化双场景演示数据”或完成一次 Prepare / Approve / Commit 后，
        账本会按序追加区块。
      </p>
    </el-empty>

    <div v-else class="ledger-chain">
      <article
        v-for="(entry, index) in sortedEntries"
        :key="entry.id ?? entry.seq_no"
        class="ledger-block"
        :class="{
          'is-head': index === sortedEntries.length - 1,
          'is-broken': isBrokenBlock(entry),
        }"
      >
        <div class="chain-rail">
          <span class="seq-badge">#{{ entry.seq_no }}</span>
          <span v-if="index < sortedEntries.length - 1" class="chain-line" />
        </div>

        <div class="block-body">
          <header class="block-head">
            <el-tag size="small" :type="tagType(eventBadge(entry.event_type))" effect="plain" round>
              {{ entry.event_type }}
            </el-tag>
            <span class="block-time">{{ formatTime(entry) }}</span>
            <span class="block-actor">actor <code>{{ shortId(entry.actor_id) }}</code></span>
            <el-tag v-if="index === sortedEntries.length - 1" size="small" type="success" effect="plain" round>
              HEAD
            </el-tag>
            <el-tag v-if="isBrokenBlock(entry)" size="small" type="danger" effect="plain" round>
              BROKEN
            </el-tag>
          </header>

          <div class="hash-grid">
            <div class="hash-cell">
              <span>prev_hash</span>
              <code>{{ entry.prev_hash }}</code>
            </div>
            <div class="hash-cell current">
              <span>current_hash</span>
              <code>{{ entry.current_hash }}</code>
            </div>
          </div>

          <div class="artifact-line">
            <span class="artifact-label">artifact_hash</span>
            <code>{{ entry.artifact_hash }}</code>
            <el-button link type="primary" size="small" @click="copyText(entry.artifact_hash, `artifact-${entry.seq_no}`)">
              <el-icon><CopyDocument /></el-icon>
              {{ copiedKey === `artifact-${entry.seq_no}` ? '已复制' : '复制' }}
            </el-button>
          </div>

          <div class="signature-line">
            <span class="signature-label"><el-icon><Lock /></el-icon> Ed25519 signature</span>
            <code>{{ signatureText(entry) }}</code>
            <el-button link size="small" @click="toggleSignature(entry.seq_no)">
              {{ expandedSignatures[entry.seq_no] ? '收起' : '展开' }}
            </el-button>
            <el-button link type="primary" size="small" @click="copyText(entry.ed25519_signature, `sig-${entry.seq_no}`)">
              <el-icon><CopyDocument /></el-icon>
              {{ copiedKey === `sig-${entry.seq_no}` ? '已复制' : '复制' }}
            </el-button>
          </div>

          <el-collapse class="payload-box">
            <el-collapse-item :name="entry.seq_no">
              <template #title>
                <span class="payload-title">
                  payload_canonical_json（{{ Object.keys(entry.payload).length }} 字段）
                </span>
              </template>
              <pre>{{ payloadText(entry) }}</pre>
            </el-collapse-item>
          </el-collapse>
        </div>
      </article>
    </div>
  </el-card>
</template>

<style scoped>
.ledger-panel :deep(.el-card__header) {
  padding: 18px 20px;
}

.ledger-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 18px;
  flex-wrap: wrap;
}

.ledger-copy {
  min-width: 0;
  flex: 1;
}

.ledger-kicker {
  margin: 0 0 3px;
  font-size: 10px;
  font-weight: 700;
  letter-spacing: 1.2px;
  text-transform: uppercase;
  color: #94a3b8;
}

.ledger-head h2 {
  margin: 0;
  font-size: 16px;
  font-weight: 650;
  color: var(--app-text-strong);
}

.ledger-sub {
  margin: 4px 0 0;
  max-width: 880px;
  font-size: 12px;
  line-height: 1.7;
  color: var(--app-text-muted);
}

.ledger-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin-top: 10px;
}

.ledger-actions {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.verify-banner {
  margin-bottom: 12px;
}

.verify-banner p {
  margin: 0;
  font-size: 12px;
  line-height: 1.65;
}

.idle-note {
  color: #94a3b8;
}

.ledger-error {
  margin-bottom: 12px;
}

.ledger-loading {
  padding: 12px 4px;
}

.ledger-empty-hint {
  margin: 0;
  max-width: 50ch;
  font-size: 12px;
  line-height: 1.65;
  color: var(--app-text-muted);
}

.ledger-chain {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.ledger-block {
  display: flex;
  gap: 12px;
  min-width: 0;
}

.chain-rail {
  position: relative;
  display: flex;
  flex-direction: column;
  align-items: center;
  flex-shrink: 0;
  padding-top: 8px;
}

.seq-badge {
  display: grid;
  place-items: center;
  width: 48px;
  height: 26px;
  border-radius: 7px;
  background: #f1f5f9;
  color: #475569;
  font-family: 'JetBrains Mono', Consolas, monospace;
  font-size: 10.5px;
  font-weight: 700;
}

.is-head .seq-badge {
  background: #dcfce7;
  color: #15803d;
}

.is-broken .seq-badge {
  background: #fee2e2;
  color: #b91c1c;
}

.chain-line {
  flex: 1;
  width: 2px;
  margin-top: 6px;
  background: #e2e8f0;
}

.block-body {
  flex: 1;
  min-width: 0;
  padding: 12px 14px;
  border: 1px solid #eef2f7;
  border-radius: 10px;
  background: #fff;
}

.is-head .block-body {
  border-color: #bbf7d0;
  background: #fbfefc;
}

.is-broken .block-body {
  border-color: #fecaca;
  background: #fffafa;
}

.block-head {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.block-time {
  font-size: 10.5px;
  color: var(--app-text-muted);
}

.block-actor {
  font-size: 10.5px;
  color: #94a3b8;
}

.hash-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 8px;
  margin-top: 9px;
}

.hash-cell {
  display: flex;
  flex-direction: column;
  gap: 3px;
  padding: 7px 9px;
  border-radius: 7px;
  background: #f8fafc;
}

.hash-cell span {
  font-size: 10px;
  font-weight: 600;
  color: #94a3b8;
}

.hash-cell code {
  font-size: 10.5px;
  color: #475569;
  word-break: break-all;
}

.hash-cell.current {
  background: #f5f8ff;
}

.hash-cell.current code {
  color: #1d4ed8;
}

.artifact-line,
.signature-line {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
  margin-top: 9px;
  padding-top: 9px;
  border-top: 1px dashed #eef2f7;
}

.artifact-label,
.signature-label {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  flex-shrink: 0;
  font-size: 10.5px;
  font-weight: 600;
  color: #94a3b8;
}

.artifact-line code,
.signature-line code {
  min-width: 0;
  font-size: 10.5px;
  color: #475569;
  word-break: break-all;
}

.payload-box {
  margin-top: 8px;
  border-top: none;
  border-bottom: none;
}

.payload-box :deep(.el-collapse-item__header) {
  height: 32px;
  font-size: 10.5px;
  color: #94a3b8;
  border-bottom: none;
}

.payload-box :deep(.el-collapse-item__wrap) {
  border-bottom: none;
}

.payload-title {
  font-size: 10.5px;
  color: #94a3b8;
}

.payload-box pre {
  max-height: 260px;
  margin: 0;
  padding: 10px 12px;
  overflow: auto;
  border-radius: 7px;
  background: #f8fafc;
  font-size: 10.5px;
  line-height: 1.6;
  color: #334155;
}

@media (max-width: 900px) {
  .hash-grid {
    grid-template-columns: 1fr;
  }
}
</style>
