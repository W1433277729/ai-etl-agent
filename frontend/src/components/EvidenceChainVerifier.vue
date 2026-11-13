<script setup lang="ts">
import { computed, onBeforeUnmount, ref } from 'vue'

import type {
  EvidenceLedgerEntry,
  LedgerVerificationReport,
} from '@/api/harness'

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

const verificationTone = computed(() => {
  if (!props.verification) return 'idle'
  return props.verification.is_valid ? 'valid' : 'invalid'
})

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
  <section class="ledger-panel card">
    <header class="ledger-head">
      <div class="ledger-copy">
        <p class="eyebrow">Tamper-evident Evidence Ledger</p>
        <h2>证据账本链</h2>
        <p class="ledger-sub">
          每条区块以 <code>current_hash = SHA256(prev_hash | seq_no | tenant | timestamp | actor |
          event | artifact | payload)</code> 串联，并由 Ed25519 私钥独立签名。
          <code>pipeline_versions</code> 与 <code>evidence_ledger</code> 均由数据库触发器阻断
          UPDATE / DELETE。
        </p>
        <div class="ledger-chips">
          <span class="badge badge-outline">{{ verifiedBlockCount }} 区块</span>
          <span class="badge badge-teal">Ed25519 逐块验签</span>
          <span class="badge badge-green">只追加账本</span>
          <span v-if="headHash" class="badge badge-slate head-chip">
            HEAD {{ shortHash(headHash) }}
          </span>
        </div>
      </div>

      <div class="ledger-actions">
        <button
          type="button"
          class="btn btn-sm"
          :disabled="loading || verifying"
          @click="emit('refresh')"
        >
          <svg :class="{ spin: loading }" viewBox="0 0 24 24" aria-hidden="true">
            <path d="M20 11a8 8 0 1 0-2.3 5.7M20 5v6h-6" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" />
          </svg>
          刷新链条
        </button>
        <button
          type="button"
          class="btn btn-sm btn-primary verify-button"
          :disabled="!canVerify || verifying || loading || entries.length === 0"
          :title="
            canVerify
              ? '逐块重算 SHA256 并验证全部 Ed25519 签名'
              : '仅审计人员 / 安全审批人可触发全链验真'
          "
          @click="emit('verify')"
        >
          <span v-if="verifying" class="mini-spinner light" />
          <svg v-else viewBox="0 0 24 24" aria-hidden="true">
            <path d="M12 3l7 4v5c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V7l7-4zM9 12l2 2 4-4" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" />
          </svg>
          {{ verifying ? '逐块验签中…' : '一键全链密码学验真' }}
        </button>
      </div>
    </header>

    <div v-if="verification" class="verify-banner" :class="`verify-${verificationTone}`">
      <span class="verify-icon">
        <svg v-if="verification.is_valid" viewBox="0 0 20 20" aria-hidden="true">
          <path d="m5 10.5 3 3 7-7" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" />
        </svg>
        <svg v-else viewBox="0 0 20 20" aria-hidden="true">
          <path d="m6 6 8 8m0-8-8 8" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" />
        </svg>
      </span>
      <div>
        <strong>
          {{ verification.is_valid ? '全链密码学验真通过' : '全链验真失败' }}
        </strong>
        <p v-if="verification.is_valid">
          {{ verification.total_blocks }} 个区块的 prev_hash 链接、SHA256 重算与 Ed25519
          签名全部一致；HEAD <code>{{ shortHash(verification.head_hash) }}</code>。
        </p>
        <p v-else>
          首个损坏区块
          <code>#{{ verification.broken_at_seq_no ?? '—' }}</code>
          · {{ verification.error_detail || '哈希链或签名不一致' }}
        </p>
      </div>
      <span class="badge" :class="verification.is_valid ? 'badge-green' : 'badge-red'">
        {{ verification.is_valid ? 'CHAIN VALID' : 'CHAIN BROKEN' }}
      </span>
    </div>

    <div v-else class="verify-idle">
      <span class="idle-dot" />
      尚未执行全链验真。点击“一键全链密码学验真”逐块重算 SHA256 并验证 Ed25519 签名。
      <span v-if="!canVerify" class="idle-note">
        （当前角色无验真权限，请切换至审计人员 Eve 或安全审批人 Charlie）
      </span>
    </div>

    <div v-if="error" class="alert alert-danger ledger-error">
      <svg viewBox="0 0 20 20" aria-hidden="true">
        <path d="M10 6v5m0 3h.01M10 2.5 18 17H2L10 2.5Z" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" />
      </svg>
      <span>{{ error }}</span>
    </div>

    <div v-if="loading" class="ledger-loading">
      <span class="mini-spinner" />
      正在加载租户证据账本…
    </div>

    <div v-else-if="sortedEntries.length === 0" class="ledger-empty">
      <span class="empty-glyph">
        <svg viewBox="0 0 24 24" aria-hidden="true">
          <path d="M5 4h14v16H5zM8 8h8M8 12h5M8 16h3" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" />
        </svg>
      </span>
      <strong>暂无证据账本区块</strong>
      <p>
        执行“一键初始化双场景演示数据”或完成一次 Prepare / Approve / Commit 后，
        账本会按序追加区块。
      </p>
    </div>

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
            <span class="badge" :class="eventBadge(entry.event_type)">
              {{ entry.event_type }}
            </span>
            <span class="block-time">{{ formatTime(entry) }}</span>
            <span class="block-actor">
              actor <code>{{ shortId(entry.actor_id) }}</code>
            </span>
            <span v-if="index === sortedEntries.length - 1" class="badge badge-green">
              HEAD
            </span>
            <span v-if="isBrokenBlock(entry)" class="badge badge-red">BROKEN</span>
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
            <button
              type="button"
              class="inline-copy"
              @click="copyText(entry.artifact_hash, `artifact-${entry.seq_no}`)"
            >
              {{ copiedKey === `artifact-${entry.seq_no}` ? '已复制' : '复制' }}
            </button>
          </div>

          <div class="signature-line">
            <span class="signature-label">
              <svg viewBox="0 0 20 20" aria-hidden="true">
                <path d="M6 9V7a4 4 0 0 1 8 0v2m-9 0h10v7H5V9Z" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round" />
              </svg>
              Ed25519 signature
            </span>
            <code>{{ signatureText(entry) }}</code>
            <button
              type="button"
              class="inline-copy"
              @click="toggleSignature(entry.seq_no)"
            >
              {{ expandedSignatures[entry.seq_no] ? '收起' : '展开' }}
            </button>
            <button
              type="button"
              class="inline-copy"
              @click="copyText(entry.ed25519_signature, `sig-${entry.seq_no}`)"
            >
              {{ copiedKey === `sig-${entry.seq_no}` ? '已复制' : '复制' }}
            </button>
          </div>

          <details class="payload-box">
            <summary>payload_canonical_json（{{ Object.keys(entry.payload).length }} 字段）</summary>
            <pre>{{ payloadText(entry) }}</pre>
          </details>
        </div>
      </article>
    </div>
  </section>
</template>

<style scoped>
.ledger-panel {
  padding: 16px 18px;
}

.ledger-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 16px;
  flex-wrap: wrap;
}

.ledger-copy {
  max-width: 840px;
}

.ledger-copy h2 {
  margin: 0 0 4px;
  font-size: 16px;
  font-weight: 800;
  letter-spacing: -0.02em;
  color: var(--ink-900);
}

.ledger-sub {
  margin: 0;
  font-size: 10px;
  line-height: 1.6;
  color: var(--slate-500);
}

.ledger-sub code {
  font-size: 9px;
  color: var(--brand-600);
  background: var(--brand-soft);
  border-radius: 3px;
  padding: 0 3px;
}

.ledger-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 4px;
  margin-top: 8px;
}

.head-chip {
  font-family: var(--font-mono);
  font-size: 8px;
}

.ledger-actions {
  display: flex;
  align-items: center;
  gap: 6px;
  flex: none;
  padding-top: 3px;
}

.ledger-actions .btn svg {
  width: 13px;
  height: 13px;
}

.verify-button {
  min-width: 158px;
}

.mini-spinner {
  width: 11px;
  height: 11px;
  border: 2px solid #c7d2fe;
  border-top-color: var(--brand);
  border-radius: 50%;
  animation: ledger-spin 0.8s linear infinite;
  flex: none;
}

.mini-spinner.light {
  border-color: rgba(255, 255, 255, 0.45);
  border-top-color: #fff;
}

/* verification banner */
.verify-banner {
  display: flex;
  align-items: flex-start;
  gap: 9px;
  margin-top: 11px;
  padding: 10px 12px;
  border-radius: 10px;
  border: 1px solid transparent;
  animation: ledger-fade-in 0.18s ease;
}

.verify-banner > div {
  flex: 1;
  min-width: 0;
}

.verify-banner strong {
  display: block;
  font-size: 11px;
}

.verify-banner p {
  margin: 2px 0 0;
  font-size: 9.5px;
  line-height: 1.5;
}

.verify-banner code {
  font-size: 9px;
  font-weight: 700;
  background: rgba(255, 255, 255, 0.7);
  border-radius: 3px;
  padding: 0 3px;
}

.verify-valid {
  background: #ecfdf5;
  border-color: #a7f3d0;
  color: #047857;
}

.verify-invalid {
  background: #fef2f2;
  border-color: #fecaca;
  color: #b91c1c;
}

.verify-icon {
  display: grid;
  place-items: center;
  width: 27px;
  height: 27px;
  flex: none;
  border-radius: 8px;
  background: rgba(255, 255, 255, 0.75);
  color: currentColor;
}

.verify-icon svg {
  width: 15px;
  height: 15px;
}

.verify-idle {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
  margin-top: 10px;
  padding: 8px 10px;
  border: 1px dashed var(--slate-200);
  border-radius: 8px;
  background: var(--slate-50);
  font-size: 9px;
  color: var(--slate-500);
}

.idle-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--slate-300);
  flex: none;
}

.idle-note {
  color: var(--slate-400);
}

.ledger-error {
  margin-top: 9px;
  align-items: center;
}

.ledger-error svg {
  width: 15px;
  height: 15px;
  flex: none;
}

.ledger-loading {
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 8px;
  padding: 34px;
  font-size: 10px;
  color: var(--slate-500);
}

.ledger-empty {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 6px;
  padding: 36px 20px;
  text-align: center;
}

.ledger-empty strong {
  font-size: 11.5px;
  color: var(--ink-800);
}

.ledger-empty p {
  max-width: 50ch;
  margin: 0;
  font-size: 9.5px;
  line-height: 1.55;
  color: var(--slate-500);
}

.ledger-empty .empty-glyph {
  display: grid;
  place-items: center;
  width: 42px;
  height: 42px;
  border-radius: 11px;
  background: var(--brand-soft);
  color: var(--brand-600);
}

.ledger-empty .empty-glyph svg {
  width: 21px;
  height: 21px;
}

/* chain */
.ledger-chain {
  display: flex;
  flex-direction: column;
  margin-top: 12px;
}

.ledger-block {
  display: flex;
  gap: 9px;
  min-width: 0;
}

.chain-rail {
  display: flex;
  flex-direction: column;
  align-items: center;
  width: 45px;
  flex: none;
}

.seq-badge {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 38px;
  height: 23px;
  border-radius: 6px;
  background: var(--brand-soft);
  color: var(--brand-600);
  font-family: var(--font-mono);
  font-size: 9px;
  font-weight: 800;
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
  width: 1px;
  flex: 1;
  min-height: 18px;
  margin: 3px 0;
  background: linear-gradient(180deg, #c7d2fe, var(--slate-200));
}

.block-body {
  flex: 1;
  min-width: 0;
  margin-bottom: 8px;
  padding: 9px 11px;
  border: 1px solid var(--border);
  border-radius: 9px;
  background: #fff;
}

.is-head .block-body {
  border-color: #bbf7d0;
  background: linear-gradient(120deg, #ffffff, #f7fefb);
}

.is-broken .block-body {
  border-color: #fca5a5;
  background: #fff7f7;
}

.block-head {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}

.block-head .badge {
  font-family: var(--font-mono);
  font-size: 7.5px;
}

.block-time {
  font-family: var(--font-mono);
  font-size: 8px;
  color: var(--slate-500);
}

.block-actor {
  margin-left: auto;
  font-size: 8px;
  color: var(--slate-400);
}

.block-actor code {
  font-size: 8px;
  color: var(--slate-600);
}

.hash-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 6px;
  margin-top: 7px;
}

.hash-cell {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
  padding: 5px 7px;
  border: 1px solid var(--slate-200);
  border-radius: 6px;
  background: var(--slate-50);
}

.hash-cell.current {
  border-color: #dbe2ff;
  background: #f8faff;
}

.hash-cell span {
  font-family: var(--font-mono);
  font-size: 7.5px;
  font-weight: 700;
  letter-spacing: 0.03em;
  color: var(--slate-400);
}

.hash-cell code {
  overflow-wrap: anywhere;
  font-family: var(--font-mono);
  font-size: 8px;
  line-height: 1.45;
  color: var(--ink-700);
}

.hash-cell.current code {
  color: var(--brand-600);
}

.artifact-line,
.signature-line {
  display: flex;
  align-items: center;
  gap: 5px;
  flex-wrap: wrap;
  margin-top: 5px;
}

.artifact-label,
.signature-label {
  display: inline-flex;
  align-items: center;
  gap: 3px;
  flex: none;
  font-family: var(--font-mono);
  font-size: 7.5px;
  font-weight: 700;
  color: var(--slate-400);
}

.signature-label svg {
  width: 10px;
  height: 10px;
  color: #0f766e;
}

.artifact-line code,
.signature-line code {
  min-width: 0;
  overflow-wrap: anywhere;
  font-family: var(--font-mono);
  font-size: 8px;
  line-height: 1.45;
  color: var(--slate-600);
}

.signature-line code {
  color: #0f766e;
}

.inline-copy {
  flex: none;
  border: none;
  background: transparent;
  color: var(--brand-600);
  font-size: 8px;
  font-weight: 700;
  cursor: pointer;
  padding: 1px 3px;
}

.inline-copy:hover {
  text-decoration: underline;
}

.payload-box {
  margin-top: 6px;
  border-top: 1px dashed var(--slate-200);
  padding-top: 4px;
}

.payload-box summary {
  cursor: pointer;
  font-family: var(--font-mono);
  font-size: 7.5px;
  color: var(--slate-400);
}

.payload-box pre {
  max-height: 220px;
  overflow: auto;
  margin: 5px 0 0;
  padding: 7px 8px;
  border-radius: 6px;
  background: var(--slate-50);
  font-family: var(--font-mono);
  font-size: 8px;
  line-height: 1.5;
  color: var(--slate-600);
}

@keyframes ledger-spin {
  to {
    transform: rotate(360deg);
  }
}

@keyframes ledger-fade-in {
  from {
    opacity: 0;
    transform: translateY(-2px);
  }
  to {
    opacity: 1;
    transform: translateY(0);
  }
}

@media (max-width: 760px) {
  .ledger-actions {
    width: 100%;
  }

  .verify-button {
    flex: 1;
  }

  .hash-grid {
    grid-template-columns: 1fr;
  }

  .chain-rail {
    width: 36px;
  }

  .seq-badge {
    width: 32px;
  }
}
</style>
