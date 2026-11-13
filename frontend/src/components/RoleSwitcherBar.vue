<script setup lang="ts">
import { storeToRefs } from 'pinia'
import { computed } from 'vue'

import {
  PERSONA_CATALOG,
  ROLE_META,
  useAuthStore,
  type PersonaDefinition,
} from '@/stores/authStore'

const emit = defineEmits<{
  (
    event: 'demo-action',
    action: 'reset' | 'scenario-1' | 'scenario-2' | 'seed-demo',
  ): void
}>()

const props = withDefaults(
  defineProps<{
    demoSeeding?: boolean
  }>(),
  { demoSeeding: false },
)

const auth = useAuthStore()
const { currentUser, currentRole, activePersonaKey, isSwitching, authError } =
  storeToRefs(auth)

const canSeedDemo = computed(() => {
  const role = currentRole.value
  return role === 'MAKER' || role === 'OPERATOR' || role === 'SECURITY_APPROVER'
})

const activeMeta = computed(() =>
  currentRole.value ? ROLE_META[currentRole.value] : null,
)

function isActive(persona: PersonaDefinition): boolean {
  return (
    activePersonaKey.value === persona.key ||
    currentUser.value?.username === persona.username
  )
}

async function selectPersona(persona: PersonaDefinition): Promise<void> {
  if (isSwitching.value || isActive(persona)) {
    return
  }
  try {
    await auth.switchPersona(persona.key)
  } catch {
    // 错误已写入 authStore.authError，由本组件底部横幅展示。
  }
}
</script>

<template>
  <section class="role-bar" aria-label="演示角色切换与当前权限">
    <div class="role-bar-main">
      <div class="persona-rail">
        <span class="rail-label">演示视角</span>
        <div class="persona-list" role="group" aria-label="五种演示角色">
          <button
            v-for="persona in PERSONA_CATALOG"
            :key="persona.key"
            type="button"
            class="persona-chip"
            :class="{ active: isActive(persona) }"
            :disabled="isSwitching"
            :aria-pressed="isActive(persona)"
            :title="persona.responsibility"
            @click="selectPersona(persona)"
          >
            <span class="avatar" :style="{ background: persona.accent }">
              {{ persona.initials }}
            </span>
            <span class="persona-copy">
              <span class="role-name">{{ persona.roleLabel }}</span>
              <span class="persona-name">{{ persona.shortLabel }} · {{ persona.name }}</span>
            </span>
            <svg
              v-if="isActive(persona)"
              class="active-mark"
              viewBox="0 0 20 20"
              aria-hidden="true"
            >
              <path
                d="M5 10.4 8.2 13.6 15 6.8"
                fill="none"
                stroke="currentColor"
                stroke-width="2.2"
                stroke-linecap="round"
                stroke-linejoin="round"
              />
            </svg>
          </button>
        </div>
      </div>

      <div class="role-summary">
        <span class="summary-label">当前权限</span>
        <span class="role-badge" :class="`tone-${activeMeta?.tone ?? 'slate'}`">
          <span class="pulse" />
          {{ activeMeta?.label ?? '未登录' }}
        </span>
        <div v-if="activeMeta" class="permission-list">
          <span
            v-for="permission in activeMeta.permissions"
            :key="permission"
            class="permission-chip"
          >
            {{ permission }}
          </span>
        </div>
      </div>
    </div>

    <div class="role-bar-foot">
      <div class="identity">
        <span class="live-dot" :class="{ offline: !currentUser }" />
        <span class="identity-name">{{ currentUser?.display_name ?? '等待控制面登录' }}</span>
        <span class="separator">/</span>
        <code class="identity-username">{{ currentUser?.username ?? 'anonymous' }}</code>
        <span class="tenant-chip">
          租户 {{ currentUser ? currentUser.tenant_id.slice(0, 8) : '--------' }}
        </span>
        <span v-if="isSwitching" class="switching">正在重新签发 JWT…</span>
      </div>

      <div class="security-chips">
        <span class="security-chip">
          <svg viewBox="0 0 20 20" aria-hidden="true">
            <path
              d="M6 9V7a4 4 0 0 1 8 0v2m-9 0h10v7H5V9Z"
              fill="none"
              stroke="currentColor"
              stroke-width="1.6"
              stroke-linejoin="round"
            />
          </svg>
          零明文凭据
        </span>
        <span class="security-chip neutral">JWT 已签发 · 60 分钟</span>

        <span class="demo-actions" role="group" aria-label="演示数据快捷入口">
          <span class="demo-label">演示数据</span>
          <button
            type="button"
            class="demo-button"
            title="清除本地会话并以当前角色重新登录，刷新全部工作台数据"
            @click="emit('demo-action', 'reset')"
          >
            一键重置
          </button>
          <button
            type="button"
            class="demo-button"
            title="订单去重同步场景：跳转 Pipeline Studio 并携带场景入口参数"
            @click="emit('demo-action', 'scenario-1')"
          >
            场景 1
          </button>
          <button
            type="button"
            class="demo-button"
            title="脏数据超限硬中断场景：跳转 Pipeline Studio 并携带场景入口参数"
            @click="emit('demo-action', 'scenario-2')"
          >
            场景 2
          </button>
          <button
            type="button"
            class="demo-button seed-button"
            :disabled="props.demoSeeding || !canSeedDemo || isSwitching"
            :title="
              canSeedDemo
                ? '调用 POST /api/v1/benchmark/seed-demo-environment 初始化双场景演示数据'
                : '仅 Maker / Operator / Security Approver 可初始化演示环境'
            "
            @click="emit('demo-action', 'seed-demo')"
          >
            {{ props.demoSeeding ? '初始化中…' : '初始化数据' }}
          </button>
        </span>
      </div>
    </div>

    <p v-if="authError" class="role-error">
      <svg viewBox="0 0 20 20" aria-hidden="true">
        <path
          d="M10 6v5m0 3h.01M10 2.5 18 17H2L10 2.5Z"
          fill="none"
          stroke="currentColor"
          stroke-width="1.6"
          stroke-linecap="round"
          stroke-linejoin="round"
        />
      </svg>
      {{ authError }}
    </p>
  </section>
</template>

<style scoped>
.role-bar {
  position: sticky;
  top: 0;
  z-index: 30;
  padding: 12px 28px 10px;
  background: rgba(255, 255, 255, 0.92);
  border-bottom: 1px solid var(--border);
  backdrop-filter: blur(14px);
  box-shadow: 0 8px 24px -20px rgba(15, 23, 42, 0.5);
}

.role-bar-main {
  display: flex;
  align-items: center;
  gap: 18px;
  flex-wrap: wrap;
}

.persona-rail {
  display: flex;
  align-items: center;
  gap: 10px;
  min-width: 0;
}

.rail-label {
  flex: none;
  font-size: 11px;
  font-weight: 700;
  letter-spacing: 0.12em;
  color: var(--slate-500);
  text-transform: uppercase;
  writing-mode: vertical-rl;
  transform: rotate(180deg);
  line-height: 1;
}

.persona-list {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.persona-chip {
  position: relative;
  display: inline-flex;
  align-items: center;
  gap: 8px;
  padding: 6px 10px 6px 6px;
  border: 1px solid transparent;
  border-radius: 12px;
  background: var(--slate-100);
  color: var(--ink-700);
  cursor: pointer;
  transition:
    border-color 0.16s ease,
    background 0.16s ease,
    transform 0.16s ease;
}

.persona-chip:hover:not(:disabled) {
  background: #fff;
  border-color: var(--slate-300);
  transform: translateY(-1px);
}

.persona-chip.active {
  background: #fff;
  border-color: var(--brand);
  box-shadow: 0 6px 18px -10px rgba(79, 70, 229, 0.7);
}

.persona-chip:disabled {
  cursor: progress;
  opacity: 0.65;
}

.avatar {
  display: grid;
  place-items: center;
  width: 28px;
  height: 28px;
  border-radius: 9px;
  color: #fff;
  font-size: 10px;
  font-weight: 800;
  letter-spacing: 0.04em;
  flex: none;
}

.persona-copy {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  line-height: 1.2;
}

.role-name {
  font-size: 12px;
  font-weight: 700;
}

.persona-name {
  font-size: 10px;
  color: var(--slate-500);
  letter-spacing: 0.02em;
}

.active-mark {
  width: 14px;
  height: 14px;
  color: var(--brand);
  margin-left: 2px;
}

.role-summary {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
  min-width: 0;
  padding-left: 16px;
  border-left: 1px dashed var(--slate-200);
}

.summary-label {
  font-size: 11px;
  font-weight: 700;
  color: var(--slate-500);
  letter-spacing: 0.08em;
}

.role-badge {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 4px 10px;
  border-radius: 999px;
  font-size: 12px;
  font-weight: 700;
  white-space: nowrap;
}

.tone-brand {
  color: #4338ca;
  background: #eef2ff;
}

.tone-cyan {
  color: #0369a1;
  background: #e0f2fe;
}

.tone-teal {
  color: #0f766e;
  background: #ccfbf1;
}

.tone-amber {
  color: #b45309;
  background: #fef3c7;
}

.tone-violet {
  color: #6d28d9;
  background: #f3e8ff;
}

.pulse {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: currentColor;
  box-shadow: 0 0 0 3px color-mix(in srgb, currentColor 18%, transparent);
}

.permission-list {
  display: flex;
  flex-wrap: wrap;
  gap: 4px;
}

.permission-chip {
  font-size: 10px;
  font-weight: 600;
  color: var(--slate-600);
  background: var(--slate-100);
  border: 1px solid var(--slate-200);
  padding: 2px 7px;
  border-radius: 6px;
  white-space: nowrap;
}

.role-bar-foot {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  margin-top: 9px;
  padding-top: 9px;
  border-top: 1px solid var(--slate-100);
}

.identity {
  display: flex;
  align-items: center;
  gap: 7px;
  flex-wrap: wrap;
  font-size: 11px;
  color: var(--slate-500);
}

.live-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: #22c55e;
  box-shadow: 0 0 0 3px rgba(34, 197, 94, 0.16);
}

.live-dot.offline {
  background: var(--slate-400);
  box-shadow: 0 0 0 3px rgba(148, 163, 184, 0.16);
}

.identity-name {
  font-weight: 700;
  color: var(--ink-700);
}

.separator {
  color: var(--slate-300);
}

.identity-username {
  font-family: var(--font-mono);
  font-size: 11px;
  color: var(--brand-600);
  background: var(--brand-soft);
  border-radius: 5px;
  padding: 1px 5px;
}

.tenant-chip {
  font-family: var(--font-mono);
  font-size: 10px;
  color: var(--slate-500);
  border: 1px solid var(--slate-200);
  border-radius: 5px;
  padding: 1px 5px;
}

.switching {
  color: var(--brand-600);
  font-weight: 600;
}

.security-chips {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}

.security-chip {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  font-size: 10px;
  font-weight: 600;
  color: #047857;
  background: #ecfdf5;
  border: 1px solid #d1fae5;
  padding: 2px 7px;
  border-radius: 999px;
}

.security-chip svg {
  width: 11px;
  height: 11px;
}

.security-chip.neutral {
  color: var(--slate-600);
  background: var(--slate-100);
  border-color: var(--slate-200);
}

.demo-actions {
  display: inline-flex;
  align-items: center;
  gap: 3px;
  padding: 2px 3px 2px 8px;
  border: 1px solid var(--slate-200);
  border-radius: 999px;
  background: #fff;
}

.demo-label {
  font-size: 10px;
  font-weight: 700;
  color: var(--slate-500);
  letter-spacing: 0.04em;
}

.demo-button {
  border: none;
  background: var(--slate-100);
  color: var(--ink-700);
  font-size: 10px;
  font-weight: 700;
  padding: 3px 8px;
  border-radius: 999px;
  cursor: pointer;
  transition: background 0.15s ease;
}

.demo-button:hover {
  background: var(--brand-soft);
  color: var(--brand-600);
}

.demo-button:disabled {
  opacity: 0.48;
  cursor: not-allowed;
}

.seed-button {
  background: #ecfdf5;
  color: #047857;
}

.seed-button:hover:not(:disabled) {
  background: #d1fae5;
  color: #047857;
}

.role-error {
  display: flex;
  align-items: center;
  gap: 6px;
  margin: 8px 0 0;
  padding: 6px 10px;
  border-radius: 8px;
  background: #fef2f2;
  border: 1px solid #fecaca;
  color: #b91c1c;
  font-size: 11px;
  font-weight: 600;
}

.role-error svg {
  width: 13px;
  height: 13px;
  flex: none;
}

@media (max-width: 1100px) {
  .role-bar {
    padding: 10px 18px 8px;
  }

  .role-summary {
    border-left: none;
    padding-left: 0;
  }

  .rail-label {
    writing-mode: horizontal-tb;
    transform: none;
  }
}

@media (max-width: 720px) {
  .role-bar {
    position: static;
  }

  .persona-list {
    gap: 4px;
  }

  .persona-chip {
    padding: 4px 7px 4px 4px;
  }

  .permission-list {
    display: none;
  }
}
</style>
