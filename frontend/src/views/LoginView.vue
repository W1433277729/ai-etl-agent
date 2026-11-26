<script setup lang="ts">
import { reactive, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'
import { Lock, Right, User } from '@element-plus/icons-vue'

import {
  DEMO_PERSONA_PASSWORD,
  PERSONA_CATALOG,
  useAuthStore,
  type PersonaDefinition,
} from '@/stores/authStore'
import { useProjectStore } from '@/stores/projectStore'

const router = useRouter()
const route = useRoute()
const auth = useAuthStore()
const projectStore = useProjectStore()

const form = reactive({ username: '', password: '' })
const loading = ref(false)
const errorMessage = ref('')

function redirectTarget(): string {
  const redirect = route.query.redirect
  return typeof redirect === 'string' && redirect.startsWith('/') ? redirect : '/overview'
}

async function finishLogin(): Promise<void> {
  // 项目列表不阻塞登录跳转；后端不可达时仍允许进入控制台并展示明确错误。
  void projectStore.loadProjects(auth.currentUser?.project_id ?? null)
  ElMessage.success(`欢迎回来，${auth.displayName}`)
  await router.replace(redirectTarget())
}

async function submit(): Promise<void> {
  if (!form.username.trim() || !form.password) {
    errorMessage.value = '请输入用户名和密码'
    return
  }
  loading.value = true
  errorMessage.value = ''
  try {
    await auth.login(form.username.trim(), form.password)
    await finishLogin()
  } catch (error) {
    errorMessage.value = auth.authError || (error instanceof Error ? error.message : '登录失败')
  } finally {
    loading.value = false
  }
}

async function demoLogin(persona: PersonaDefinition): Promise<void> {
  loading.value = true
  errorMessage.value = ''
  form.username = persona.username
  form.password = DEMO_PERSONA_PASSWORD
  try {
    await auth.login(persona.username, DEMO_PERSONA_PASSWORD)
    await finishLogin()
  } catch (error) {
    errorMessage.value = auth.authError || (error instanceof Error ? error.message : '演示登录失败')
  } finally {
    loading.value = false
  }
}
</script>

<template>
  <div class="login-page">
    <div class="login-aurora" aria-hidden="true" />
    <section class="login-card">
      <div class="login-brand">
        <div class="login-logo">ETL</div>
        <div>
          <strong>ETL-Agent 控制台</strong>
          <span>2.8 · Data Integration Control Plane</span>
        </div>
      </div>

      <h1>登录控制台</h1>
      <p class="login-sub">
        使用租户账号登录；本地演示可直接选择下方任一角色进入对应权限视角。
      </p>

      <el-form label-position="top" class="login-form" @submit.prevent="submit">
        <el-form-item label="用户名">
          <el-input v-model="form.username" size="large" placeholder="请输入用户名" autocomplete="username">
            <template #prefix><el-icon><User /></el-icon></template>
          </el-input>
        </el-form-item>
        <el-form-item label="密码">
          <el-input
            v-model="form.password"
            size="large"
            type="password"
            show-password
            placeholder="请输入密码"
            autocomplete="current-password"
            @keyup.enter="submit"
          >
            <template #prefix><el-icon><Lock /></el-icon></template>
          </el-input>
        </el-form-item>

        <el-alert
          v-if="errorMessage"
          type="error"
          show-icon
          :closable="false"
          :title="errorMessage"
          class="login-error"
        />

        <el-button type="primary" size="large" class="login-submit" :loading="loading" @click="submit">
          登录
          <el-icon class="el-icon--right"><Right /></el-icon>
        </el-button>
      </el-form>

      <div class="demo-sep"><span>本地演示账号</span></div>

      <div class="demo-grid">
        <button
          v-for="persona in PERSONA_CATALOG"
          :key="persona.key"
          type="button"
          class="demo-persona"
          :disabled="loading"
          @click="demoLogin(persona)"
        >
          <span class="demo-avatar" :style="{ background: persona.accent }">
            {{ persona.initials }}
          </span>
          <span class="demo-copy">
            <strong>{{ persona.roleLabel }}</strong>
            <span>{{ persona.name }} · {{ persona.username }}</span>
          </span>
        </button>
      </div>

      <p class="login-foot">
        生产环境仅允许数据库账号登录；演示账号在 <code>APP_ENV=production</code> 下自动禁用。
      </p>
    </section>
  </div>
</template>

<style scoped>
.login-page {
  position: relative;
  display: grid;
  min-height: 100vh;
  place-items: center;
  padding: 28px 16px;
  overflow: hidden;
  background:
    radial-gradient(900px 500px at 12% 0%, rgba(37, 99, 235, 0.24), transparent 62%),
    linear-gradient(160deg, #081226 0%, #0b1b3a 48%, #0d2247 100%);
}

.login-aurora {
  position: absolute;
  inset: -20% -10% auto auto;
  width: 720px;
  height: 720px;
  border-radius: 50%;
  background: radial-gradient(circle, rgba(56, 189, 248, 0.16), transparent 62%);
  pointer-events: none;
}

.login-card {
  position: relative;
  width: min(940px, 100%);
  padding: 30px 34px 24px;
  border: 1px solid rgba(226, 232, 240, 0.16);
  border-radius: 22px;
  background: rgba(255, 255, 255, 0.97);
  box-shadow: 0 30px 80px -40px rgba(2, 6, 23, 0.9);
}

.login-brand {
  display: flex;
  align-items: center;
  gap: 12px;
}

.login-logo {
  display: grid;
  place-items: center;
  width: 42px;
  height: 42px;
  border-radius: 12px;
  background: linear-gradient(135deg, #3b82f6, #1d4ed8);
  box-shadow: 0 8px 20px rgba(37, 99, 235, 0.38);
  color: #fff;
  font-size: 12px;
  font-weight: 800;
  letter-spacing: 0.5px;
}

.login-brand div:last-child {
  display: flex;
  flex-direction: column;
  line-height: 1.3;
}

.login-brand strong {
  font-size: 15px;
  color: var(--app-text-strong);
}

.login-brand span {
  font-size: 11px;
  color: var(--app-text-muted);
  letter-spacing: 0.4px;
}

.login-card h1 {
  margin: 22px 0 4px;
  font-size: 24px;
  font-weight: 750;
  letter-spacing: -0.4px;
  color: var(--app-text-strong);
}

.login-sub {
  margin: 0 0 18px;
  font-size: 12.5px;
  line-height: 1.7;
  color: var(--app-text-muted);
}

.login-form {
  max-width: 420px;
}

.login-form :deep(.el-form-item) {
  margin-bottom: 14px;
}

.login-error {
  margin-bottom: 12px;
}

.login-submit {
  width: 100%;
  margin-top: 2px;
}

.demo-sep {
  display: flex;
  align-items: center;
  gap: 12px;
  margin: 22px 0 12px;
  font-size: 11px;
  color: #94a3b8;
}

.demo-sep::before,
.demo-sep::after {
  content: '';
  flex: 1;
  height: 1px;
  background: #e8edf5;
}

.demo-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 8px;
}

.demo-persona {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 10px 10px;
  border: 1px solid var(--app-border);
  border-radius: 10px;
  background: #fbfdff;
  text-align: left;
  cursor: pointer;
  transition:
    border-color 0.16s ease,
    transform 0.16s ease,
    box-shadow 0.16s ease;
}

.demo-persona:hover:not(:disabled) {
  transform: translateY(-1px);
  border-color: #bcd0fb;
  box-shadow: 0 8px 18px -12px rgba(29, 78, 216, 0.4);
}

.demo-persona:disabled {
  opacity: 0.6;
  cursor: not-allowed;
}

.demo-avatar {
  display: grid;
  place-items: center;
  width: 30px;
  height: 30px;
  flex-shrink: 0;
  border-radius: 8px;
  color: #fff;
  font-size: 10px;
  font-weight: 700;
}

.demo-copy {
  display: flex;
  flex-direction: column;
  min-width: 0;
  line-height: 1.3;
}

.demo-copy strong {
  font-size: 11.5px;
  color: var(--app-text-strong);
}

.demo-copy span {
  overflow: hidden;
  white-space: nowrap;
  text-overflow: ellipsis;
  font-size: 10px;
  color: var(--app-text-muted);
}

.login-foot {
  margin: 18px 0 0;
  font-size: 10.5px;
  line-height: 1.6;
  color: #94a3b8;
}

@media (max-width: 900px) {
  .demo-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

@media (max-width: 520px) {
  .login-card {
    padding: 24px 18px 20px;
  }

  .demo-grid {
    grid-template-columns: 1fr;
  }
}
</style>
