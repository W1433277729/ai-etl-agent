<script setup lang="ts">
import { computed, reactive, ref, watch } from 'vue'
import { describeApiError } from '@/api/client'
import {
  DATASOURCE_TYPE_VALUES,
  datasourceApi,
  type DataSource,
  type DataSourceStatus,
  type DataSourceType,
  type Environment,
  type SensitivityLevel,
} from '@/api/datasources'
import {
  DATASOURCE_TYPE_META,
  DEFAULT_DATASOURCE_PORTS,
  containsCredentialKey,
  databaseLabelFor,
  hostLabelFor,
} from '@/utils/datasourceMeta'

const props = defineProps<{
  open: boolean
  mode: 'create' | 'edit'
  target: DataSource | null
  canCreate: boolean
}>()

const emit = defineEmits<{
  (event: 'update:open', value: boolean): void
  (event: 'saved', payload: { datasource: DataSource; mode: 'create' | 'edit' }): void
}>()

const submitting = ref(false)
const submitError = ref('')
const fieldErrors = reactive<Record<string, string>>({})

const form = reactive({
  name: '',
  ds_type: 'MYSQL' as DataSourceType,
  environment: 'DEV' as Environment,
  host: '',
  port: DEFAULT_DATASOURCE_PORTS.MYSQL,
  database_name: '',
  username: '',
  raw_secret: '',
  sensitivity_level: 'L2_INTERNAL' as SensitivityLevel,
  status: 'ACTIVE' as DataSourceStatus,
  extra_params_text: '{}',
})

const isEdit = computed(() => props.mode === 'edit')
const activeType = computed(() => (isEdit.value && props.target ? props.target.ds_type : form.ds_type))
const typeHint = computed(() => DATASOURCE_TYPE_META[activeType.value].hint)
const hostLabel = computed(() => hostLabelFor(activeType.value))
const databaseLabel = computed(() => databaseLabelFor(activeType.value))

function clearFieldErrors(): void {
  for (const key of Object.keys(fieldErrors)) {
    delete fieldErrors[key]
  }
}

function hydrateForm(): void {
  clearFieldErrors()
  submitError.value = ''
  if (props.mode === 'edit' && props.target) {
    form.name = props.target.name
    form.ds_type = props.target.ds_type
    form.environment = props.target.environment
    form.host = props.target.host
    form.port = props.target.port
    form.database_name = props.target.database_name
    form.username = props.target.username
    form.sensitivity_level = props.target.sensitivity_level
    form.status = props.target.status
    form.raw_secret = ''
    form.extra_params_text = JSON.stringify(props.target.extra_params ?? {}, null, 2)
    return
  }
  form.name = ''
  form.ds_type = 'MYSQL'
  form.environment = 'DEV'
  form.host = ''
  form.port = DEFAULT_DATASOURCE_PORTS.MYSQL
  form.database_name = ''
  form.username = ''
  form.raw_secret = ''
  form.sensitivity_level = 'L2_INTERNAL'
  form.status = 'ACTIVE'
  form.extra_params_text = '{}'
}

watch(
  () => [props.open, props.mode, props.target] as const,
  ([open]) => {
    if (open) {
      hydrateForm()
    }
  },
)

function closeModal(): void {
  if (submitting.value) return
  form.raw_secret = ''
  emit('update:open', false)
}

function onTypeChange(): void {
  form.port = DEFAULT_DATASOURCE_PORTS[form.ds_type]
  delete fieldErrors.ds_type
}

function parseExtraParams(): Record<string, unknown> | null {
  const raw = form.extra_params_text.trim()
  if (!raw) return {}
  try {
    const parsed: unknown = JSON.parse(raw)
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      fieldErrors.extra_params_text = '扩展参数必须是 JSON 对象（不能是数组或标量）'
      return null
    }
    const forbidden = containsCredentialKey(parsed)
    if (forbidden) {
      fieldErrors.extra_params_text = `扩展参数禁止包含凭据字段：${forbidden}`
      return null
    }
    return parsed as Record<string, unknown>
  } catch {
    fieldErrors.extra_params_text = 'JSON 格式不合法，请检查引号与逗号'
    return null
  }
}

function validate(): Record<string, unknown> | null {
  clearFieldErrors()
  if (!form.name.trim()) fieldErrors.name = '请输入数据源名称'
  if (!form.host.trim()) fieldErrors.host = '请输入主机或受管文件路径'
  const port = Number(form.port)
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    fieldErrors.port = '端口必须是 1 ~ 65535 之间的整数'
  }
  if (!form.database_name.trim()) fieldErrors.database_name = '请输入数据库或数据集名称'
  if (!form.username.trim()) fieldErrors.username = '请输入账号名'
  if (!isEdit.value && !form.raw_secret) {
    fieldErrors.raw_secret = '请输入一次性密码 / Token'
  }
  const extraParams = parseExtraParams()
  if (Object.keys(fieldErrors).length > 0 || extraParams === null) {
    return null
  }
  return extraParams
}

async function submit(): Promise<void> {
  if (!props.canCreate) {
    submitError.value = '当前角色无操作权限（需要 DEVELOPER）'
    return
  }
  const extraParams = validate()
  if (extraParams === null) return

  submitting.value = true
  submitError.value = ''
  try {
    const datasource =
      isEdit.value && props.target
        ? await datasourceApi.update(props.target.id, {
            name: form.name.trim(),
            host: form.host.trim(),
            port: Number(form.port),
            database_name: form.database_name.trim(),
            username: form.username.trim(),
            sensitivity_level: form.sensitivity_level,
            status: form.status,
            extra_params: extraParams,
            ...(form.raw_secret ? { raw_secret: form.raw_secret } : {}),
          })
        : await datasourceApi.create({
            name: form.name.trim(),
            ds_type: form.ds_type,
            environment: form.environment,
            host: form.host.trim(),
            port: Number(form.port),
            database_name: form.database_name.trim(),
            username: form.username.trim(),
            raw_secret: form.raw_secret,
            extra_params: extraParams,
            sensitivity_level: form.sensitivity_level,
          })
    emit('saved', { datasource, mode: props.mode })
    emit('update:open', false)
  } catch (error) {
    submitError.value = describeApiError(error)
  } finally {
    submitting.value = false
    form.raw_secret = ''
  }
}
</script>

<template>
  <el-dialog
    :model-value="open"
    :title="isEdit ? '编辑数据源' : '新增数据源'"
    width="620px"
    :close-on-click-modal="false"
    :close-on-press-escape="!submitting"
    @update:model-value="(val: boolean) => !val && closeModal()"
  >
    <p class="modal-sub">
      明文凭据仅在本次请求中提交一次，落库前通过 <code class="code-inline">AES-256-GCM</code>
      加密为 <code class="code-inline">secret://</code> 受管引用。
    </p>

    <el-form :model="form" label-position="top" class="ds-form">
      <el-form-item label="数据源名称" required :error="fieldErrors.name">
        <el-input v-model="form.name" maxlength="128" placeholder="例如：生产订单库 MySQL" autocomplete="off" />
      </el-form-item>

      <div class="form-grid">
        <el-form-item label="数据源类型" required>
          <el-select
            v-model="form.ds_type"
            :disabled="isEdit"
            style="width: 100%"
            @change="onTypeChange"
          >
            <el-option
              v-for="type in DATASOURCE_TYPE_VALUES"
              :key="type"
              :label="DATASOURCE_TYPE_META[type].label"
              :value="type"
            />
          </el-select>
        </el-form-item>

        <el-form-item v-if="!isEdit" label="部署环境" required>
          <el-select v-model="form.environment" style="width: 100%">
            <el-option label="DEV 开发" value="DEV" />
            <el-option label="STAGING 预发" value="STAGING" />
            <el-option label="PROD 生产" value="PROD" />
          </el-select>
        </el-form-item>

        <el-form-item v-else label="状态">
          <el-select v-model="form.status" style="width: 100%">
            <el-option label="ACTIVE" value="ACTIVE" />
            <el-option label="INACTIVE" value="INACTIVE" />
            <el-option label="ERROR" value="ERROR" />
          </el-select>
        </el-form-item>

        <el-form-item :label="hostLabel" required :error="fieldErrors.host">
          <el-input
            v-model="form.host"
            maxlength="255"
            placeholder="db.internal 或 /data/orders.csv"
            autocomplete="off"
          />
        </el-form-item>

        <el-form-item label="端口" required :error="fieldErrors.port">
          <el-input-number
            v-model="form.port"
            :min="1"
            :max="65535"
            controls-position="right"
            style="width: 100%"
          />
        </el-form-item>

        <el-form-item :label="databaseLabel" required :error="fieldErrors.database_name">
          <el-input
            v-model="form.database_name"
            maxlength="128"
            placeholder="orders_db / dataset"
            autocomplete="off"
          />
        </el-form-item>

        <el-form-item label="账号名" required :error="fieldErrors.username">
          <el-input v-model="form.username" maxlength="128" placeholder="etl_reader" autocomplete="off" />
        </el-form-item>

        <el-form-item label="敏感分级">
          <el-select v-model="form.sensitivity_level" style="width: 100%">
            <el-option label="L1 公开" value="L1_PUBLIC" />
            <el-option label="L2 内部" value="L2_INTERNAL" />
            <el-option label="L3 机密" value="L3_CONFIDENTIAL" />
            <el-option label="L4 严格" value="L4_RESTRICTED" />
          </el-select>
        </el-form-item>

        <el-form-item label="连接器说明">
          <el-tag size="small" effect="plain">{{ DATASOURCE_TYPE_META[activeType].label }}</el-tag>
          <span class="connector-hint">{{ typeHint }}</span>
        </el-form-item>
      </div>

      <el-form-item
        :label="isEdit ? '轮换凭据（留空表示不修改）' : '一次性密码 / Token'"
        :required="!isEdit"
        :error="fieldErrors.raw_secret"
      >
        <el-input
          v-model="form.raw_secret"
          type="password"
          show-password
          maxlength="512"
          :placeholder="isEdit ? '输入新密码 / Token 后保存即完成轮换' : '提交后立即加密，前端随即清空'"
          autocomplete="new-password"
        />
      </el-form-item>

      <el-form-item label="扩展参数（JSON 对象）" :error="fieldErrors.extra_params_text">
        <el-input
          v-model="form.extra_params_text"
          type="textarea"
          :rows="3"
          spellcheck="false"
          placeholder='{"charset": "utf8mb4"}'
        />
        <span class="field-hint">
          禁止出现 password / token / secret 等凭据字段；仅支持 MYSQL / POSTGRESQL / DORIS / CSV / PARQUET。
        </span>
      </el-form-item>

      <el-alert
        v-if="submitError"
        type="error"
        show-icon
        :closable="false"
        :title="submitError"
      />
    </el-form>

    <template #footer>
      <div class="modal-footer">
        <span class="modal-footer__note">AES-256-GCM 加密与数据源写入共享同一事务</span>
        <div>
          <el-button :disabled="submitting" @click="closeModal">取消</el-button>
          <el-button type="primary" :loading="submitting" @click="submit">
            {{ isEdit ? '保存修改' : '加密保存并接入' }}
          </el-button>
        </div>
      </div>
    </template>
  </el-dialog>
</template>

<style scoped>
.modal-sub {
  margin: 0 0 14px;
  font-size: 12px;
  line-height: 1.65;
  color: var(--app-text-muted);
}

.ds-form :deep(.el-form-item) {
  margin-bottom: 14px;
}

.form-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 0 14px;
}

.connector-hint {
  margin-left: 8px;
  font-size: 11.5px;
  color: var(--app-text-muted);
}

.field-hint {
  display: block;
  margin-top: 4px;
  font-size: 11px;
  line-height: 1.5;
  color: var(--app-text-muted);
}

.modal-footer {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
}

.modal-footer__note {
  font-size: 11.5px;
  color: var(--app-text-muted);
}

@media (max-width: 760px) {
  .form-grid {
    grid-template-columns: 1fr;
  }
}
</style>
