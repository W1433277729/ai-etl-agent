<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, reactive, ref, type CSSProperties } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import {
  CircleCheck,
  Connection,
  CopyDocument,
  DataLine,
  Delete,
  Edit,
  Lock,
  Plus,
  Refresh,
  Search,
  View,
  Warning,
} from '@element-plus/icons-vue'

import { describeApiError } from '@/api/client'
import {
  DATASOURCE_TYPE_VALUES,
  datasourceApi,
  type ColumnMeta,
  type ConnectionTestResponse,
  type DataSource,
  type DataSourceCreateRequest,
  type DataSourceExploreRequest,
  type DataSourceStatus,
  type DataSourceType,
  type Environment,
  type MetadataProfile,
  type PiiDetectionMethod,
  type PiiColumnInfo,
  type PiiType,
  type SensitivityLevel,
} from '@/api/datasources'
import { useAuthStore } from '@/stores/authStore'
import { tagType } from '@/utils/tags'

const auth = useAuthStore()

// ---------------------------------------------------------------------------
// 展示字典
// ---------------------------------------------------------------------------
interface TypeMeta {
  label: string
  short: string
  color: string
  soft: string
  hint: string
}

const TYPE_META: Record<DataSourceType, TypeMeta> = {
  MYSQL: {
    label: 'MySQL',
    short: 'MY',
    color: '#0284c7',
    soft: '#e0f2fe',
    hint: '关系型数据库 · information_schema 只读探查',
  },
  POSTGRESQL: {
    label: 'PostgreSQL',
    short: 'PG',
    color: '#4338ca',
    soft: '#eef2ff',
    hint: '关系型数据库 · 系统目录 + LIMIT 10 采样',
  },
  ORACLE: {
    label: 'Oracle',
    short: 'OR',
    color: '#b91c1c',
    soft: '#fee2e2',
    hint: '关系型数据库 · ALL_TAB_COLUMNS 只读探查',
  },
  DORIS: {
    label: 'Apache Doris',
    short: 'DO',
    color: '#0f766e',
    soft: '#ccfbf1',
    hint: 'MPP 分析型数据库 · 影子表与原子 Swap 目标端',
  },
  CLICKHOUSE: {
    label: 'ClickHouse',
    short: 'CH',
    color: '#b45309',
    soft: '#fef3c7',
    hint: '列式分析数据库 · system.columns 只读探查',
  },
  CSV: {
    label: 'CSV 文件',
    short: 'CSV',
    color: '#15803d',
    soft: '#dcfce7',
    hint: '文件型数据源 · 以路径与采样行数驱动探查',
  },
  JSON: {
    label: 'JSON 文件',
    short: 'JS',
    color: '#0f766e',
    soft: '#ccfbf1',
    hint: 'JSON / JSONL 文件 · 自动解析字段并脱敏采样',
  },
  PARQUET: {
    label: 'Parquet 文件',
    short: 'PQ',
    color: '#6d28d9',
    soft: '#f3e8ff',
    hint: '列式文件数据源 · 读取 Footer Schema 与统计信息',
  },
  EXCEL: {
    label: 'Excel 文件',
    short: 'XL',
    color: '#047857',
    soft: '#d1fae5',
    hint: 'Excel 工作簿 · 读取首个工作表表头与样本',
  },
  S3: {
    label: 'S3 对象存储',
    short: 'S3',
    color: '#c2410c',
    soft: '#ffedd5',
    hint: '对象存储 · Endpoint + Bucket 前缀 + 受管 AK/SK',
  },
  REST_API: {
    label: 'REST API',
    short: 'API',
    color: '#475569',
    soft: '#f1f5f9',
    hint: 'HTTP 接口 · 受管 Token 仅以 secret:// 引用注入',
  },
}

const ENVIRONMENT_META: Record<Environment, { label: string; badge: string }> = {
  DEV: { label: 'DEV 开发', badge: 'badge-slate' },
  STAGING: { label: 'STAGING 预发', badge: 'badge-amber' },
  PROD: { label: 'PROD 生产', badge: 'badge-brand' },
}

const STATUS_META: Record<DataSourceStatus, { label: string; badge: string }> = {
  ACTIVE: { label: 'ACTIVE', badge: 'badge-green' },
  INACTIVE: { label: 'INACTIVE', badge: 'badge-slate' },
  ERROR: { label: 'ERROR', badge: 'badge-red' },
}

const SENSITIVITY_META: Record<SensitivityLevel, { label: string; badge: string }> = {
  L1_PUBLIC: { label: 'L1 公开', badge: 'badge-green' },
  L2_INTERNAL: { label: 'L2 内部', badge: 'badge-slate' },
  L3_CONFIDENTIAL: { label: 'L3 机密', badge: 'badge-amber' },
  L4_RESTRICTED: { label: 'L4 严格', badge: 'badge-red' },
}

const PII_META: Record<PiiType, { label: string; badge: string }> = {
  PHONE: { label: '手机号', badge: 'badge-amber' },
  ID_CARD: { label: '身份证', badge: 'badge-red' },
  EMAIL: { label: '邮箱', badge: 'badge-amber' },
  BANK_CARD: { label: '银行卡', badge: 'badge-red' },
  PERSON_NAME: { label: '姓名', badge: 'badge-amber' },
  ADDRESS: { label: '地址', badge: 'badge-amber' },
  CREDENTIAL: { label: '凭据', badge: 'badge-red' },
  UNKNOWN: { label: '敏感值', badge: 'badge-violet' },
}

const DEFAULT_PORTS: Record<DataSourceType, number> = {
  MYSQL: 3306,
  POSTGRESQL: 5432,
  ORACLE: 1521,
  DORIS: 9030,
  CLICKHOUSE: 8123,
  CSV: 1,
  JSON: 1,
  PARQUET: 1,
  EXCEL: 1,
  S3: 443,
  REST_API: 443,
}

const FORBIDDEN_EXTRA_PARAM_KEYS = new Set([
  'password',
  'passwd',
  'pwd',
  'secret',
  'raw_secret',
  'token',
  'access_token',
  'refresh_token',
  'api_key',
  'apikey',
  'private_key',
  'secret_key',
  'ciphertext',
  'nonce',
])

// ---------------------------------------------------------------------------
// 状态
// ---------------------------------------------------------------------------
type FilterType = DataSourceType | 'ALL'
type ExplorerTab = 'schema' | 'stats' | 'samples'
type ExploreScope = 'all' | 'table'
type NoticeTone = 'success' | 'info' | 'danger'

interface TestState {
  loading: boolean
  result: ConnectionTestResponse | null
  error: string
}

interface NoticeState {
  tone: NoticeTone
  title: string
  message: string
}

interface CreateFormState {
  name: string
  ds_type: DataSourceType
  environment: Environment
  host: string
  port: number
  database_name: string
  username: string
  raw_secret: string
  sensitivity_level: SensitivityLevel
  extra_params_text: string
}

const datasources = ref<DataSource[]>([])
const loading = ref(true)
const listError = ref('')
const searchKeyword = ref('')
const activeFilter = ref<FilterType>('ALL')
const copiedId = ref<string | null>(null)
let copyTimer: number | undefined

const notice = ref<NoticeState | null>(null)
let noticeTimer: number | undefined

const testStates = reactive<Record<string, TestState>>({})

const createOpen = ref(false)
const createSubmitting = ref(false)
const createError = ref('')
const showSecret = ref(false)
const formErrors = reactive<Record<string, string>>({})

function defaultForm(): CreateFormState {
  return {
    name: '',
    ds_type: 'MYSQL',
    environment: 'DEV',
    host: '',
    port: DEFAULT_PORTS.MYSQL,
    database_name: '',
    username: '',
    raw_secret: '',
    sensitivity_level: 'L2_INTERNAL',
    extra_params_text: '{}',
  }
}

const form = reactive<CreateFormState>(defaultForm())

const explorerOpen = ref(false)
const activeDatasource = ref<DataSource | null>(null)
const profiles = ref<MetadataProfile[]>([])
const activeProfileId = ref<string>('')
const activeTab = ref<ExplorerTab>('schema')
const exploreScope = ref<ExploreScope>('all')
const exploreTable = ref('')
const exploring = ref(false)
const profileLoading = ref(false)
const exploreError = ref('')

const editOpen = ref(false)
const editBusy = ref(false)
const editError = ref('')
const editTarget = ref<DataSource | null>(null)
const editForm = reactive({
  name: '',
  host: '',
  port: 1,
  database_name: '',
  username: '',
  sensitivity_level: 'L2_INTERNAL' as SensitivityLevel,
  status: 'ACTIVE' as DataSourceStatus,
  raw_secret: '',
  extra_params_text: '{}',
})

// ---------------------------------------------------------------------------
// 权限（服务端仍会强制 RBAC，这里只做体验层禁用与提示）
// ---------------------------------------------------------------------------
const canCreate = computed(() => auth.currentRole === 'MAKER')
const canTest = computed(
  () => auth.currentRole === 'MAKER' || auth.currentRole === 'OPERATOR',
)
const canExplore = computed(() => auth.currentRole === 'MAKER')

const roleHint = computed(() => {
  if (canCreate.value) {
    return ''
  }
  return `当前为「${auth.roleLabel}」视角：新增数据源与只读探查需要 MAKER，连通性测试需要 MAKER 或 OPERATOR。服务端会继续执行 RBAC 强制校验。`
})

// ---------------------------------------------------------------------------
// 列表派生
// ---------------------------------------------------------------------------
const typeFacets = computed(() => {
  const counts = new Map<DataSourceType, number>()
  for (const datasource of datasources.value) {
    counts.set(datasource.ds_type, (counts.get(datasource.ds_type) ?? 0) + 1)
  }
  return DATASOURCE_TYPE_VALUES.map((type) => ({
    type,
    count: counts.get(type) ?? 0,
    ...TYPE_META[type],
  }))
})

const visibleTypeFacets = computed(() => typeFacets.value.filter((facet) => facet.count > 0))

const filteredDatasources = computed(() => {
  const keyword = searchKeyword.value.trim().toLowerCase()
  return datasources.value.filter((datasource) => {
    if (activeFilter.value !== 'ALL' && datasource.ds_type !== activeFilter.value) {
      return false
    }
    if (!keyword) {
      return true
    }
    return [
      datasource.name,
      datasource.host,
      datasource.database_name,
      datasource.username,
      datasource.secret_uri,
      TYPE_META[datasource.ds_type].label,
    ].some((value) => value.toLowerCase().includes(keyword))
  })
})

const activeCount = computed(
  () => datasources.value.filter((datasource) => datasource.status === 'ACTIVE').length,
)

const sensitiveCount = computed(
  () =>
    datasources.value.filter(
      (datasource) =>
        datasource.sensitivity_level === 'L3_CONFIDENTIAL' ||
        datasource.sensitivity_level === 'L4_RESTRICTED',
    ).length,
)

const environmentCounts = computed(() =>
  (['DEV', 'STAGING', 'PROD'] as const).map((environment) => ({
    environment,
    label: ENVIRONMENT_META[environment].label,
    badge: ENVIRONMENT_META[environment].badge,
    count: datasources.value.filter((datasource) => datasource.environment === environment)
      .length,
  })),
)

const typeHint = computed(() => TYPE_META[form.ds_type].hint)

const hostLabel = computed(() => {
  if (['CSV', 'JSON', 'PARQUET', 'EXCEL'].includes(form.ds_type)) return '文件路径 / Host'
  if (form.ds_type === 'REST_API') return 'API Endpoint Host'
  if (form.ds_type === 'S3') return 'S3 Endpoint Host'
  return '主机地址'
})

const databaseLabel = computed(() => {
  if (form.ds_type === 'REST_API') return '资源路径 / API 版本'
  if (form.ds_type === 'S3') return 'Bucket / 前缀'
  if (['CSV', 'JSON', 'PARQUET', 'EXCEL'].includes(form.ds_type)) return '目录 / 数据集名'
  return '数据库名'
})

// ---------------------------------------------------------------------------
// 元数据抽屉派生
// ---------------------------------------------------------------------------
const activeProfile = computed<MetadataProfile | null>(() => {
  if (profiles.value.length === 0) {
    return null
  }
  return (
    profiles.value.find((profile) => profile.id === activeProfileId.value) ??
    profiles.value[0]
  )
})

const activeColumns = computed<ColumnMeta[]>(
  () => activeProfile.value?.schema_snapshot.columns ?? [],
)

const primaryKeySet = computed(
  () => new Set<string>(activeProfile.value?.schema_snapshot.primary_keys ?? []),
)

const activePiiMap = computed<Record<string, PiiColumnInfo>>(() =>
  Object.fromEntries(
    (activeProfile.value?.pii_columns ?? []).map((column) => [column.column_name, column]),
  ),
)

const activeSensitivity = computed<SensitivityLevel | null>(
  () =>
    activeProfile.value?.schema_snapshot.inferred_sensitivity ??
    activeDatasource.value?.sensitivity_level ??
    null,
)

const sampleColumns = computed<string[]>(() => {
  const profile = activeProfile.value
  if (!profile) {
    return []
  }
  const ordered: string[] = []
  const seen = new Set<string>()
  for (const column of profile.schema_snapshot.columns ?? []) {
    ordered.push(column.name)
    seen.add(column.name)
  }
  for (const row of profile.masked_samples) {
    for (const key of Object.keys(row)) {
      if (!seen.has(key)) {
        ordered.push(key)
        seen.add(key)
      }
    }
  }
  return ordered
})

const noticeAlertType = computed<'success' | 'info' | 'error'>(() => {
  if (notice.value?.tone === 'danger') return 'error'
  if (notice.value?.tone === 'success') return 'success'
  return 'info'
})

const createErrorAlert = computed(() => createError.value)

// ---------------------------------------------------------------------------
// 数据加载
// ---------------------------------------------------------------------------
async function loadDataSources(silent = false): Promise<void> {
  if (!silent) {
    loading.value = true
    listError.value = ''
  }
  try {
    const response = await datasourceApi.list()
    datasources.value = response.items
    const currentId = activeDatasource.value?.id
    if (currentId) {
      const fresh = response.items.find((datasource) => datasource.id === currentId)
      if (fresh) {
        activeDatasource.value = fresh
      }
    }
  } catch (error) {
    if (!silent) {
      listError.value = describeApiError(error)
    }
  } finally {
    if (!silent) {
      loading.value = false
    }
  }
}

function showNotice(tone: NoticeTone, title: string, message: string): void {
  notice.value = { tone, title, message }
  if (noticeTimer !== undefined) {
    window.clearTimeout(noticeTimer)
  }
  noticeTimer = window.setTimeout(() => {
    notice.value = null
  }, 8000)
}

// ---------------------------------------------------------------------------
// 连通性测试
// ---------------------------------------------------------------------------
async function runConnectionTest(datasource: DataSource): Promise<void> {
  if (!canTest.value) {
    showNotice(
      'danger',
      '权限不足',
      '只读连通性测试需要 MAKER 或 OPERATOR 角色，服务端 RBAC 会拒绝越权请求。',
    )
    return
  }
  const state: TestState =
    testStates[datasource.id] ??
    (testStates[datasource.id] = { loading: false, result: null, error: '' })
  state.loading = true
  state.error = ''
  state.result = null
  try {
    state.result = await datasourceApi.testConnection(datasource.id)
  } catch (error) {
    state.error = describeApiError(error)
  } finally {
    state.loading = false
  }
}

// ---------------------------------------------------------------------------
// 受管凭据复制（只复制 secret:// 引用，绝不接触明文）
// ---------------------------------------------------------------------------
async function copySecretUri(datasource: DataSource): Promise<void> {
  try {
    if (!navigator.clipboard?.writeText) {
      throw new Error('clipboard unavailable')
    }
    await navigator.clipboard.writeText(datasource.secret_uri)
    copiedId.value = datasource.id
    if (copyTimer !== undefined) {
      window.clearTimeout(copyTimer)
    }
    copyTimer = window.setTimeout(() => {
      copiedId.value = null
    }, 1800)
  } catch {
    showNotice(
      'danger',
      '复制失败',
      '浏览器未授权剪贴板访问，请手动选择 secret:// 引用文本。',
    )
  }
}

// ---------------------------------------------------------------------------
// 新增数据源
// ---------------------------------------------------------------------------
function resetCreateForm(): void {
  Object.assign(form, defaultForm())
  createError.value = ''
  showSecret.value = false
  clearFormErrors()
}

function clearFormErrors(): void {
  for (const key of Object.keys(formErrors)) {
    delete formErrors[key]
  }
}

function openCreate(): void {
  if (!canCreate.value) {
    showNotice(
      'danger',
      '权限不足',
      `新增数据源需要 MAKER 角色，当前角色为 ${auth.roleLabel}。`,
    )
    return
  }
  resetCreateForm()
  createOpen.value = true
}

function closeCreate(): void {
  if (createSubmitting.value) {
    return
  }
  createOpen.value = false
  resetCreateForm()
}

function onTypeChange(): void {
  form.port = DEFAULT_PORTS[form.ds_type]
  delete formErrors.ds_type
}

function containsCredentialKey(value: unknown): string | null {
  if (!value || typeof value !== 'object') {
    return null
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      const found = containsCredentialKey(item)
      if (found) return found
    }
    return null
  }
  for (const [key, item] of Object.entries(value)) {
    if (FORBIDDEN_EXTRA_PARAM_KEYS.has(key.trim().toLowerCase())) {
      return key
    }
    const found = containsCredentialKey(item)
    if (found) return found
  }
  return null
}

function parseExtraParams(): Record<string, unknown> | null {
  const raw = form.extra_params_text.trim()
  if (!raw) {
    return {}
  }
  try {
    const parsed: unknown = JSON.parse(raw)
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      formErrors.extra_params_text = '扩展参数必须是 JSON 对象（不能是数组或标量）'
      return null
    }
    const forbidden = containsCredentialKey(parsed)
    if (forbidden) {
      formErrors.extra_params_text = `扩展参数禁止包含凭据字段：${forbidden}`
      return null
    }
    return parsed as Record<string, unknown>
  } catch {
    formErrors.extra_params_text = 'JSON 格式不合法，请检查引号与逗号'
    return null
  }
}

function validateCreateForm(): boolean {
  clearFormErrors()
  if (!form.name.trim()) {
    formErrors.name = '请输入数据源名称'
  }
  if (!form.host.trim()) {
    formErrors.host = '请输入主机 / 端点 / 文件路径'
  }
  const port = Number(form.port)
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    formErrors.port = '端口必须是 1 ~ 65535 之间的整数'
  }
  if (!form.database_name.trim()) {
    formErrors.database_name = '请输入数据库 / Bucket / 资源路径'
  }
  if (!form.username.trim()) {
    formErrors.username = '请输入账号名'
  }
  if (!form.raw_secret) {
    formErrors.raw_secret = '请输入一次性密码 / Token'
  }
  if (parseExtraParams() === null) {
    // 错误已写入 formErrors.extra_params_text。
  }
  return Object.keys(formErrors).length === 0
}

async function submitCreate(): Promise<void> {
  if (!canCreate.value) {
    createError.value = '当前角色无权新增数据源（需要 MAKER）'
    return
  }
  if (!validateCreateForm()) {
    return
  }
  const extraParams = parseExtraParams()
  if (extraParams === null) {
    return
  }

  createSubmitting.value = true
  createError.value = ''
  try {
    const payload: DataSourceCreateRequest = {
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
    }
    const created = await datasourceApi.create(payload)
    datasources.value = [
      created,
      ...datasources.value.filter((datasource) => datasource.id !== created.id),
    ]
    createOpen.value = false
    resetCreateForm()
    showNotice(
      'success',
      '数据源已接入',
      `「${created.name}」的凭据已加密保存为 ${created.secret_uri}，接口响应零明文。`,
    )
    void loadDataSources(true)
  } catch (error) {
    createError.value = describeApiError(error)
  } finally {
    createSubmitting.value = false
    // 无论成功或失败，一次性明文都不在前端驻留。
    form.raw_secret = ''
  }
}

// ---------------------------------------------------------------------------
// 元数据探查抽屉
// ---------------------------------------------------------------------------
async function openExplorer(datasource: DataSource): Promise<void> {
  activeDatasource.value = datasource
  explorerOpen.value = true
  profiles.value = []
  activeProfileId.value = ''
  activeTab.value = 'schema'
  exploreScope.value = 'all'
  exploreTable.value = ''
  exploreError.value = ''
  await refreshProfiles()
}

async function refreshProfiles(): Promise<void> {
  const datasource = activeDatasource.value
  if (!datasource) {
    return
  }
  profileLoading.value = true
  exploreError.value = ''
  try {
    const response = await datasourceApi.listProfiles(datasource.id)
    profiles.value = response
    if (response.length > 0) {
      const stillActive = response.some((profile) => profile.id === activeProfileId.value)
      if (!stillActive) {
        activeProfileId.value = response[0].id
      }
    } else {
      activeProfileId.value = ''
    }
  } catch (error) {
    exploreError.value = describeApiError(error)
  } finally {
    profileLoading.value = false
  }
}

async function runExplore(): Promise<void> {
  const datasource = activeDatasource.value
  if (!datasource) {
    return
  }
  if (!canExplore.value) {
    exploreError.value = '当前角色无只读探查权限（需要 MAKER）'
    return
  }
  const tableName = exploreTable.value.trim()
  if (exploreScope.value === 'table' && !tableName) {
    exploreError.value = '请输入要探查的单表名称，例如 orders'
    return
  }

  exploreError.value = ''
  exploring.value = true
  try {
    const payload: DataSourceExploreRequest | undefined =
      exploreScope.value === 'table' ? { table_name: tableName } : undefined
    const response = await datasourceApi.explore(datasource.id, payload)
    profiles.value = response
    activeProfileId.value = response[0]?.id ?? ''
    activeTab.value = 'schema'
    showNotice(
      'success',
      '只读探查完成',
      `已生成 ${response.length} 份脱敏元数据快照，样本仅 LIMIT 10 且已完成不可逆打码。`,
    )
    void loadDataSources(true)
  } catch (error) {
    exploreError.value = describeApiError(error)
  } finally {
    exploring.value = false
  }
}

function closeExplorer(): void {
  explorerOpen.value = false
}

// ---------------------------------------------------------------------------
// 展示工具
// ---------------------------------------------------------------------------
function typeMeta(type: DataSourceType): TypeMeta {
  return TYPE_META[type]
}

function typeVisual(type: DataSourceType): CSSProperties {
  const meta = TYPE_META[type]
  return { background: meta.soft, color: meta.color }
}

function environmentMeta(environment: Environment): { label: string; badge: string } {
  return ENVIRONMENT_META[environment]
}

function statusMeta(status: DataSourceStatus): { label: string; badge: string } {
  return STATUS_META[status]
}

function sensitivityMeta(level: SensitivityLevel): { label: string; badge: string } {
  return SENSITIVITY_META[level]
}

function piiMeta(type: PiiType): { label: string; badge: string } {
  return PII_META[type]
}

function piiFor(columnName: string): PiiColumnInfo | undefined {
  return activePiiMap.value[columnName]
}

function piiBadgeFor(columnName: string): string {
  const column = piiFor(columnName)
  return column ? PII_META[column.pii_type].badge : 'badge-slate'
}

function piiLabelFor(columnName: string): string {
  const column = piiFor(columnName)
  return column ? PII_META[column.pii_type].label : ''
}

function piiMethodFor(columnName: string): string {
  const column = piiFor(columnName)
  return column ? methodLabel(column.detection_method) : ''
}

function piiSensitivityBadgeFor(columnName: string): string {
  const column = piiFor(columnName)
  return column ? SENSITIVITY_META[column.sensitivity_level].badge : 'badge-slate'
}

function piiSensitivityLabelFor(columnName: string): string {
  const column = piiFor(columnName)
  return column ? SENSITIVITY_META[column.sensitivity_level].label : ''
}

function databaseLabelFor(type: DataSourceType): string {
  if (type === 'REST_API') return '资源路径'
  if (type === 'S3') return 'Bucket / 前缀'
  if (['CSV', 'JSON', 'PARQUET', 'EXCEL'].includes(type)) return '目录 / 数据集'
  return '数据库'
}

function methodLabel(method: PiiDetectionMethod): string {
  if (method === 'COLUMN_NAME_SEMANTIC') return '字段名语义'
  if (method === 'VALUE_REGEX') return '值正则'
  return '双识别'
}

function isMasked(value: unknown): boolean {
  return typeof value === 'string' && value.includes('*')
}

function displayCell(value: unknown): string {
  if (value === null || value === undefined) {
    return 'NULL'
  }
  if (typeof value === 'object') {
    return JSON.stringify(value)
  }
  return String(value)
}

const numberFormatter = new Intl.NumberFormat('zh-CN')

function formatNumber(value: number | null | undefined): string {
  if (value === null || value === undefined) {
    return '—'
  }
  return numberFormatter.format(value)
}

function formatBytes(value: number | null | undefined): string {
  if (value === null || value === undefined) {
    return '—'
  }
  if (value < 1024) {
    return `${value} B`
  }
  const units = ['KB', 'MB', 'GB', 'TB']
  let size = value / 1024
  let unitIndex = 0
  while (size >= 1024 && unitIndex < units.length - 1) {
    size /= 1024
    unitIndex += 1
  }
  return `${size.toFixed(size >= 10 ? 0 : 1)} ${units[unitIndex]}`
}

function formatLatency(value: number): string {
  return `${Math.round(value)} ms`
}

function formatDateTime(value: string | null | undefined): string {
  if (!value) {
    return '—'
  }
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) {
    return value
  }
  return date.toLocaleString('zh-CN', {
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  })
}

function clearFilters(): void {
  activeFilter.value = 'ALL'
  searchKeyword.value = ''
}

function openEdit(datasource: DataSource): void {
  editTarget.value = datasource
  editForm.name = datasource.name
  editForm.host = datasource.host
  editForm.port = datasource.port
  editForm.database_name = datasource.database_name
  editForm.username = datasource.username
  editForm.sensitivity_level = datasource.sensitivity_level
  editForm.status = datasource.status
  editForm.raw_secret = ''
  editForm.extra_params_text = JSON.stringify(datasource.extra_params ?? {}, null, 2)
  editError.value = ''
  editOpen.value = true
}

async function submitEdit(): Promise<void> {
  if (!editTarget.value) return
  let extraParams: Record<string, unknown>
  try {
    const parsed = JSON.parse(editForm.extra_params_text || '{}') as unknown
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('扩展参数必须是 JSON 对象')
    }
    extraParams = parsed as Record<string, unknown>
  } catch (error) {
    editError.value = error instanceof Error ? error.message : '扩展参数 JSON 非法'
    return
  }
  editBusy.value = true
  editError.value = ''
  try {
    const updated = await datasourceApi.update(editTarget.value.id, {
      name: editForm.name.trim(),
      host: editForm.host.trim(),
      port: Number(editForm.port),
      database_name: editForm.database_name.trim(),
      username: editForm.username.trim(),
      sensitivity_level: editForm.sensitivity_level,
      status: editForm.status,
      extra_params: extraParams,
      ...(editForm.raw_secret ? { raw_secret: editForm.raw_secret } : {}),
    })
    datasources.value = datasources.value.map((item) =>
      item.id === updated.id ? updated : item,
    )
    editOpen.value = false
    editForm.raw_secret = ''
    ElMessage.success('数据源已更新')
    void loadDataSources(true)
  } catch (error) {
    editError.value = describeApiError(error)
  } finally {
    editBusy.value = false
  }
}

async function removeDatasource(datasource: DataSource): Promise<void> {
  try {
    await ElMessageBox.confirm(
      `确认删除数据源「${datasource.name}」及其元数据快照？该操作不可恢复。`,
      '删除数据源',
      { type: 'warning', confirmButtonText: '删除', cancelButtonText: '取消' },
    )
  } catch {
    return
  }
  try {
    await datasourceApi.remove(datasource.id)
    datasources.value = datasources.value.filter((item) => item.id !== datasource.id)
    ElMessage.success('数据源已删除')
    void loadDataSources(true)
  } catch (error) {
    ElMessage.error(describeApiError(error))
  }
}

onMounted(() => {
  void loadDataSources()
})

onBeforeUnmount(() => {
  if (copyTimer !== undefined) {
    window.clearTimeout(copyTimer)
  }
  if (noticeTimer !== undefined) {
    window.clearTimeout(noticeTimer)
  }
})
</script>

<template>
  <div class="page datasource-page">
    <section class="page-hero">
      <div class="page-hero__body">
        <div class="page-hero__eyebrow">
          <el-icon><Connection /></el-icon>
          <span>Assets · Datasources</span>
        </div>
        <h1>异构数据源资产台账</h1>
        <p>
          统一接入 MySQL、PostgreSQL、Doris、ClickHouse、CSV / Parquet、S3 与 REST API。
          密码 / Token 由 <code class="code-inline">SecretProvider</code> 加密，接口只返回
          <code class="code-inline">secret://</code> 受管引用与固定掩码。
        </p>
        <div class="hero-tags">
          <el-tag size="small" type="success" effect="plain" round>
            <el-icon><Lock /></el-icon> 零明文凭据
          </el-tag>
          <el-tag size="small" effect="plain" round>READ ONLY 探查</el-tag>
          <el-tag size="small" type="info" effect="plain" round>AES-256-GCM / Vault KV v2</el-tag>
        </div>
      </div>
      <div class="page-hero__actions">
        <el-button :loading="loading" @click="loadDataSources()">
          <el-icon><Refresh /></el-icon>
          刷新台账
        </el-button>
        <el-button
          type="primary"
          :disabled="!canCreate"
          :title="canCreate ? '接入新的异构数据源' : '当前角色无新增权限（需要 MAKER）'"
          @click="openCreate"
        >
          <el-icon><Plus /></el-icon>
          新增数据源
        </el-button>
      </div>
    </section>

    <el-alert
      v-if="roleHint"
      type="info"
      show-icon
      :closable="false"
      title="当前视角权限受限"
      :description="roleHint"
    />

    <el-alert
      v-if="notice"
      :type="noticeAlertType"
      show-icon
      :title="notice.title"
      :description="notice.message"
      @close="notice = null"
    />

    <section class="metric-grid">
      <article class="metric-card" style="--metric-accent: #1d4ed8; --metric-bg: #eff4ff">
        <div class="metric-card__top">
          <span class="metric-card__label">已接入数据源</span>
          <span class="metric-card__icon"><el-icon><Connection /></el-icon></span>
        </div>
        <strong class="metric-card__value">{{ datasources.length }}</strong>
        <span class="metric-card__hint">个 · {{ visibleTypeFacets.length }} 种类型</span>
      </article>

      <article class="metric-card" style="--metric-accent: #16a34a; --metric-bg: #ecfdf5">
        <div class="metric-card__top">
          <span class="metric-card__label">ACTIVE 状态</span>
          <span class="metric-card__icon"><el-icon><CircleCheck /></el-icon></span>
        </div>
        <strong class="metric-card__value">{{ activeCount }}</strong>
        <span class="metric-card__hint">个可连通资产</span>
      </article>

      <article class="metric-card" style="--metric-accent: #dc2626; --metric-bg: #fef2f2">
        <div class="metric-card__top">
          <span class="metric-card__label">L3 / L4 敏感数据源</span>
          <span class="metric-card__icon"><el-icon><Warning /></el-icon></span>
        </div>
        <strong class="metric-card__value">{{ sensitiveCount }}</strong>
        <span class="metric-card__hint">个数据源需重点审批与脱敏校验</span>
      </article>

      <article class="metric-card" style="--metric-accent: #0369a1; --metric-bg: #f0f9ff">
        <div class="metric-card__top">
          <span class="metric-card__label">部署环境分布</span>
          <span class="metric-card__icon"><el-icon><DataLine /></el-icon></span>
        </div>
        <div class="env-tags">
          <el-tag
            v-for="item in environmentCounts"
            :key="item.environment"
            size="small"
            :type="tagType(item.badge)"
            effect="plain"
            round
          >
            {{ item.label }} · {{ item.count }}
          </el-tag>
        </div>
        <span class="metric-card__hint">全部凭据以受管引用存储，响应不含密文</span>
      </article>
    </section>

    <el-card shadow="never">
      <div class="filter-bar">
        <el-radio-group v-model="activeFilter" size="small" class="filter-group">
          <el-radio-button value="ALL">全部 {{ datasources.length }}</el-radio-button>
          <el-radio-button
            v-for="facet in visibleTypeFacets"
            :key="facet.type"
            :value="facet.type"
          >
            <span class="filter-dot" :style="{ background: facet.color }" />
            {{ facet.label }} {{ facet.count }}
          </el-radio-button>
        </el-radio-group>
        <el-input
          v-model="searchKeyword"
          class="search-input"
          placeholder="搜索名称 / 主机 / 数据库 / secret://"
          clearable
        >
          <template #prefix>
            <el-icon><Search /></el-icon>
          </template>
        </el-input>
      </div>
    </el-card>

    <el-alert
      v-if="listError"
      type="error"
      show-icon
      :closable="false"
      title="数据源台账加载失败"
      :description="listError"
    >
      <template #default>
        <div class="alert-line">
          <span>数据源台账加载失败：{{ listError }}</span>
          <el-button link type="danger" size="small" @click="loadDataSources()">重试</el-button>
        </div>
      </template>
    </el-alert>

    <div v-if="loading && datasources.length === 0" class="ds-grid">
      <el-card v-for="index in 4" :key="index" shadow="never">
        <el-skeleton :rows="4" animated />
      </el-card>
    </div>

    <el-empty
      v-else-if="filteredDatasources.length === 0"
      :description="
        datasources.length === 0 ? '尚未接入任何数据源' : '没有符合筛选条件的数据源'
      "
    >
      <p class="empty-hint">
        {{
          datasources.length === 0
            ? '以 Maker 视角新增异构数据源后，即可执行只读连通性测试与脱敏元数据探查。'
            : '尝试清空搜索关键词或切换数据源类型筛选。'
        }}
      </p>
      <el-button v-if="datasources.length === 0 && canCreate" type="primary" @click="openCreate">
        接入第一个数据源
      </el-button>
      <el-button v-else-if="datasources.length > 0" @click="clearFilters">清空筛选</el-button>
    </el-empty>

    <div v-else class="ds-grid">
      <el-card
        v-for="datasource in filteredDatasources"
        :key="datasource.id"
        shadow="never"
        class="ds-card"
      >
        <template #header>
          <div class="ds-card__head">
            <span class="ds-type" :style="typeVisual(datasource.ds_type)">
              {{ typeMeta(datasource.ds_type).short }}
            </span>
            <div class="ds-card__title">
              <h3>{{ datasource.name }}</h3>
              <div class="ds-card__tags">
                <el-tag size="small" effect="plain" round>
                  {{ typeMeta(datasource.ds_type).label }}
                </el-tag>
                <el-tag
                  size="small"
                  :type="tagType(environmentMeta(datasource.environment).badge)"
                  effect="plain"
                  round
                >
                  {{ environmentMeta(datasource.environment).label }}
                </el-tag>
                <el-tag
                  size="small"
                  :type="tagType(statusMeta(datasource.status).badge)"
                  effect="plain"
                  round
                >
                  {{ statusMeta(datasource.status).label }}
                </el-tag>
              </div>
            </div>
            <el-tag
              size="small"
              :type="tagType(sensitivityMeta(datasource.sensitivity_level).badge)"
              effect="plain"
              round
            >
              {{ sensitivityMeta(datasource.sensitivity_level).label }}
            </el-tag>
          </div>
        </template>

        <el-descriptions :column="2" size="small" class="ds-facts">
          <el-descriptions-item label="连接地址">
            <code>{{ datasource.host }}</code><span class="ds-port">:{{ datasource.port }}</span>
          </el-descriptions-item>
          <el-descriptions-item :label="databaseLabelFor(datasource.ds_type)">
            {{ datasource.database_name }}
          </el-descriptions-item>
          <el-descriptions-item label="账号">{{ datasource.username }}</el-descriptions-item>
          <el-descriptions-item label="更新时间">
            {{ formatDateTime(datasource.updated_at) }}
          </el-descriptions-item>
        </el-descriptions>

        <div class="secret-block">
          <div class="secret-block__head">
            <span><el-icon><Lock /></el-icon> 受管凭据引用</span>
            <el-tag size="small" type="success" effect="plain" round>零明文</el-tag>
          </div>
          <div class="secret-block__value">
            <code class="secret-uri" :title="datasource.secret_uri">{{ datasource.secret_uri }}</code>
            <el-button
              size="small"
              :title="`复制受管引用 ${datasource.secret_uri}`"
              @click="copySecretUri(datasource)"
            >
              <el-icon><CopyDocument /></el-icon>
              {{ copiedId === datasource.id ? '已复制' : '复制' }}
            </el-button>
          </div>
          <div class="secret-block__foot">
            <span>凭据掩码 <code class="mask-hint">{{ datasource.masked_credential_hint }}</code></span>
            <span>响应不含密码 / 密文 / nonce</span>
          </div>
        </div>

        <div v-if="testStates[datasource.id]" class="test-panel">
          <el-alert
            v-if="testStates[datasource.id].loading"
            type="info"
            show-icon
            :closable="false"
            title="正在建立 READ ONLY 会话并探测延迟…"
          />
          <el-alert
            v-else-if="testStates[datasource.id].result"
            :type="testStates[datasource.id].result?.reachable ? 'success' : 'error'"
            show-icon
            :closable="false"
            :title="testStates[datasource.id].result?.reachable ? '连接可达' : '连接失败'"
          >
            <template #default>
              <div class="test-line">
                <span>延迟 {{ formatLatency(testStates[datasource.id].result?.latency_ms ?? 0) }}</span>
                <el-tag
                  size="small"
                  :type="
                    testStates[datasource.id].result?.readonly_enforced ? 'success' : 'danger'
                  "
                  effect="plain"
                  round
                >
                  {{
                    testStates[datasource.id].result?.readonly_enforced
                      ? 'READ ONLY 已锁定'
                      : '只读未确认'
                  }}
                </el-tag>
                <span>
                  服务端版本
                  <code>{{ testStates[datasource.id].result?.server_version || '未知' }}</code>
                </span>
              </div>
              <p v-if="testStates[datasource.id].result?.error_message" class="test-error">
                {{ testStates[datasource.id].result?.error_message }}
              </p>
            </template>
          </el-alert>
          <el-alert
            v-else-if="testStates[datasource.id].error"
            type="error"
            show-icon
            :closable="false"
            :title="testStates[datasource.id].error"
          />
        </div>

        <footer class="ds-actions">
          <el-button
            size="small"
            :loading="testStates[datasource.id]?.loading"
            :disabled="!canTest"
            :title="canTest ? '发起只读连通性探测' : '当前角色无测试权限（需要 MAKER 或 OPERATOR）'"
            @click="runConnectionTest(datasource)"
          >
            <el-icon><DataLine /></el-icon>
            连通性测试
          </el-button>
          <el-button
            size="small"
            :disabled="!canExplore"
            :title="canExplore ? '打开只读元数据探查抽屉' : '当前角色无探查权限（需要 MAKER）'"
            @click="openExplorer(datasource)"
          >
            <el-icon><View /></el-icon>
            只读探查
          </el-button>
          <el-button
            size="small"
            :disabled="!canCreate"
            :title="canCreate ? '编辑连接信息或轮换凭据' : '需要 MAKER'"
            @click="openEdit(datasource)"
          >
            <el-icon><Edit /></el-icon>
            编辑
          </el-button>
          <el-button
            size="small"
            type="danger"
            plain
            :disabled="!canCreate"
            :title="canCreate ? '删除数据源' : '需要 MAKER'"
            @click="removeDatasource(datasource)"
          >
            <el-icon><Delete /></el-icon>
            删除
          </el-button>
          <el-button size="small" text type="primary" @click="openExplorer(datasource)">
            查看快照 →
          </el-button>
        </footer>
      </el-card>
    </div>

    <!-- 新增数据源抽屉 -->
    <el-drawer
      v-model="createOpen"
      title="新增数据源"
      size="580px"
      :close-on-click-modal="false"
      :close-on-press-escape="!createSubmitting"
    >
      <p class="drawer-sub">
        明文凭据仅在本次请求中提交一次，落库前加密为
        <code class="code-inline">secret://</code> 受管引用。
      </p>

      <el-form :model="form" label-position="top" class="create-form">
        <el-form-item label="数据源名称" required :error="formErrors.name">
          <el-input
            v-model="form.name"
            maxlength="128"
            placeholder="例如：生产订单库 MySQL"
            autocomplete="off"
          />
        </el-form-item>

        <div class="form-grid">
          <el-form-item label="数据源类型" required>
            <el-select v-model="form.ds_type" style="width: 100%" @change="onTypeChange">
              <el-option
                v-for="type in DATASOURCE_TYPE_VALUES"
                :key="type"
                :label="TYPE_META[type].label"
                :value="type"
              />
            </el-select>
          </el-form-item>

          <el-form-item label="部署环境" required>
            <el-select v-model="form.environment" style="width: 100%">
              <el-option label="DEV 开发" value="DEV" />
              <el-option label="STAGING 预发" value="STAGING" />
              <el-option label="PROD 生产" value="PROD" />
            </el-select>
          </el-form-item>

          <el-form-item :label="hostLabel" required :error="formErrors.host">
            <el-input
              v-model="form.host"
              maxlength="255"
              placeholder="db.internal / s3.example.com / /data/orders.csv"
              autocomplete="off"
            />
          </el-form-item>

          <el-form-item label="端口" required :error="formErrors.port">
            <el-input-number
              v-model="form.port"
              :min="1"
              :max="65535"
              controls-position="right"
              style="width: 100%"
            />
          </el-form-item>

          <el-form-item :label="databaseLabel" required :error="formErrors.database_name">
            <el-input
              v-model="form.database_name"
              maxlength="128"
              placeholder="control_db / bucket-name / v1/orders"
              autocomplete="off"
            />
          </el-form-item>

          <el-form-item label="账号名" required :error="formErrors.username">
            <el-input
              v-model="form.username"
              maxlength="128"
              placeholder="etl_reader / AKIA..."
              autocomplete="off"
            />
          </el-form-item>

          <el-form-item label="整表敏感分级">
            <el-select v-model="form.sensitivity_level" style="width: 100%">
              <el-option label="L1 公开" value="L1_PUBLIC" />
              <el-option label="L2 内部" value="L2_INTERNAL" />
              <el-option label="L3 机密" value="L3_CONFIDENTIAL" />
              <el-option label="L4 严格" value="L4_RESTRICTED" />
            </el-select>
          </el-form-item>

          <el-form-item label="连接器说明">
            <el-tag size="small" effect="plain">{{ TYPE_META[form.ds_type].label }}</el-tag>
            <span class="connector-hint">{{ typeHint }}</span>
          </el-form-item>
        </div>

        <el-form-item label="一次性密码 / Token" required :error="formErrors.raw_secret">
          <el-input
            v-model="form.raw_secret"
            type="password"
            show-password
            maxlength="512"
            placeholder="提交后立即加密，前端随即清空"
            autocomplete="new-password"
          />
          <span class="field-hint">
            明文仅存在于本次 POST 请求体；成功后不会写入 localStorage，也不会回显。
          </span>
        </el-form-item>

        <el-form-item label="扩展参数（JSON 对象）" :error="formErrors.extra_params_text">
          <el-input
            v-model="form.extra_params_text"
            type="textarea"
            :rows="4"
            spellcheck="false"
            placeholder='{"charset": "utf8mb4", "sslmode": "require"}'
          />
          <span class="field-hint">
            禁止出现 password / token / secret 等凭据字段；凭据只能通过上方一次性密码提交。
          </span>
        </el-form-item>

        <el-alert type="info" show-icon :closable="false" class="security-callout">
          <template #title>零明文落库保护</template>
          <p>
            SecretProvider 使用 AES-256-GCM（或 Vault KV v2）加密后仅保存密文与
            <code>secret_uri</code>；数据库、日志、审计事件均不记录明文。
          </p>
        </el-alert>

        <el-alert
          v-if="createErrorAlert"
          type="error"
          show-icon
          :closable="false"
          :title="createErrorAlert"
        />
      </el-form>

      <template #footer>
        <div class="drawer-footer">
          <span class="drawer-footer__note">凭据加密与数据源写入共享同一事务</span>
          <div>
            <el-button :disabled="createSubmitting" @click="closeCreate">取消</el-button>
            <el-button type="primary" :loading="createSubmitting" @click="submitCreate">
              加密保存并接入
            </el-button>
          </div>
        </div>
      </template>
    </el-drawer>

    <!-- 编辑数据源 / 凭据轮转 -->
    <el-dialog
      v-model="editOpen"
      title="编辑数据源"
      width="620px"
      :close-on-click-modal="false"
    >
      <el-form label-position="top" class="create-form">
        <div class="form-grid">
          <el-form-item label="数据源名称" required>
            <el-input v-model="editForm.name" maxlength="128" />
          </el-form-item>
          <el-form-item label="账号名" required>
            <el-input v-model="editForm.username" maxlength="128" />
          </el-form-item>
          <el-form-item label="主机 / 路径" required>
            <el-input v-model="editForm.host" maxlength="255" />
          </el-form-item>
          <el-form-item label="端口" required>
            <el-input-number v-model="editForm.port" :min="1" :max="65535" controls-position="right" style="width: 100%" />
          </el-form-item>
          <el-form-item label="数据库 / Bucket / 资源路径" required>
            <el-input v-model="editForm.database_name" maxlength="128" />
          </el-form-item>
          <el-form-item label="敏感分级">
            <el-select v-model="editForm.sensitivity_level" style="width: 100%">
              <el-option label="L1 公开" value="L1_PUBLIC" />
              <el-option label="L2 内部" value="L2_INTERNAL" />
              <el-option label="L3 机密" value="L3_CONFIDENTIAL" />
              <el-option label="L4 严格" value="L4_RESTRICTED" />
            </el-select>
          </el-form-item>
          <el-form-item label="状态">
            <el-select v-model="editForm.status" style="width: 100%">
              <el-option label="ACTIVE" value="ACTIVE" />
              <el-option label="INACTIVE" value="INACTIVE" />
              <el-option label="ERROR" value="ERROR" />
            </el-select>
          </el-form-item>
          <el-form-item label="轮换凭据（留空表示不修改）">
            <el-input
              v-model="editForm.raw_secret"
              type="password"
              show-password
              maxlength="512"
              placeholder="输入新密码 / Token 后保存即完成轮换"
              autocomplete="new-password"
            />
          </el-form-item>
        </div>
        <el-form-item label="扩展参数（JSON 对象）">
          <el-input v-model="editForm.extra_params_text" type="textarea" :rows="4" spellcheck="false" />
        </el-form-item>
        <el-alert v-if="editError" type="error" show-icon :closable="false" :title="editError" />
      </el-form>
      <template #footer>
        <el-button :disabled="editBusy" @click="editOpen = false">取消</el-button>
        <el-button type="primary" :loading="editBusy" @click="submitEdit">保存修改</el-button>
      </template>
    </el-dialog>

    <!-- 元数据探查 / 快照抽屉 -->
    <el-drawer
      v-model="explorerOpen"
      size="86%"
      :with-header="true"
      :title="activeDatasource?.name ?? '只读元数据探查'"
      class="explorer-drawer"
    >
      <template #header>
        <div class="explorer-title">
          <span
            v-if="activeDatasource"
            class="ds-type"
            :style="typeVisual(activeDatasource.ds_type)"
          >
            {{ typeMeta(activeDatasource.ds_type).short }}
          </span>
          <div>
            <h2>{{ activeDatasource?.name ?? '元数据探查' }}</h2>
            <p v-if="activeDatasource">
              {{ typeMeta(activeDatasource.ds_type).label }} ·
              <code>{{ activeDatasource.host }}:{{ activeDatasource.port }}</code>
              / {{ activeDatasource.database_name }}
            </p>
          </div>
        </div>
      </template>

      <div class="explorer-body">
        <div v-if="activeDatasource" class="explorer-secret">
          <span class="explorer-secret__label"><el-icon><Lock /></el-icon> 受管凭据</span>
          <code class="secret-uri">{{ activeDatasource.secret_uri }}</code>
          <el-tag size="small" type="success" effect="plain" round>零明文</el-tag>
          <el-tag
            size="small"
            :type="tagType(sensitivityMeta(activeDatasource.sensitivity_level).badge)"
            effect="plain"
            round
          >
            {{ sensitivityMeta(activeDatasource.sensitivity_level).label }}
          </el-tag>
          <el-tag
            size="small"
            :type="tagType(statusMeta(activeDatasource.status).badge)"
            effect="plain"
            round
          >
            {{ statusMeta(activeDatasource.status).label }}
          </el-tag>
        </div>

        <el-alert
          v-if="!canExplore"
          type="info"
          show-icon
          :closable="false"
          title="当前视角只读"
          :description="`当前为「${auth.roleLabel}」视角，可查看已持久化快照，但发起新的只读探查需要 MAKER。`"
        />

        <div class="explore-toolbar">
          <el-radio-group v-model="exploreScope" size="small">
            <el-radio-button value="all">全库探查</el-radio-button>
            <el-radio-button value="table">指定单表</el-radio-button>
          </el-radio-group>
          <el-input
            v-if="exploreScope === 'table'"
            v-model="exploreTable"
            class="scope-input"
            placeholder="表名，例如 orders / public.users"
            clearable
            @keyup.enter="runExplore"
          />
          <el-button
            type="primary"
            :loading="exploring"
            :disabled="!canExplore"
            :title="canExplore ? '发起只读元数据探查' : '当前角色无探查权限'"
            @click="runExplore"
          >
            执行只读探查
          </el-button>
          <el-button :loading="profileLoading" @click="refreshProfiles">刷新快照</el-button>
        </div>

        <p class="readonly-note">
          <el-icon><Lock /></el-icon>
          会话级 <code>SET SESSION TRANSACTION READ ONLY</code> · 5 秒超时 ·
          仅 <code>LIMIT 10</code> 采样 · 写入前完成手机号 / 身份证 / 邮箱 / 姓名等 PII 脱敏
        </p>

        <el-alert
          v-if="exploreError"
          type="error"
          show-icon
          :closable="false"
          :title="exploreError"
        />

        <div v-if="profileLoading" class="explorer-loading">
          <el-skeleton :rows="6" animated />
        </div>

        <el-empty v-else-if="profiles.length === 0" description="尚未生成元数据快照">
          <p class="empty-hint">
            点击“执行只读探查”触发一次安全探查。后端会开启只读事务、限制 5 秒超时，
            并将采样结果脱敏后写入 <code class="code-inline">metadata_profiles</code>。
          </p>
          <el-button v-if="canExplore" type="primary" :loading="exploring" @click="runExplore">
            立即执行只读探查
          </el-button>
        </el-empty>

        <template v-else>
          <el-radio-group
            :model-value="activeProfileId"
            size="small"
            class="profile-selector"
            @update:model-value="activeProfileId = String($event)"
          >
            <el-radio-button
              v-for="profile in profiles"
              :key="profile.id"
              :value="profile.id"
            >
              {{ profile.table_name }} · {{ profile.pii_columns.length }} PII ·
              {{
                profile.approx_row_count === null
                  ? '行数未知'
                  : `${formatNumber(profile.approx_row_count)} 行`
              }}
            </el-radio-button>
          </el-radio-group>

          <template v-if="activeProfile">
            <el-tabs v-model="activeTab" class="explorer-tabs">
              <el-tab-pane name="schema">
                <template #label>
                  字段 Schema <el-badge :value="activeColumns.length" type="info" />
                </template>
                <el-table :data="activeColumns" size="small" border stripe>
                  <el-table-column label="列名" min-width="170">
                    <template #default="{ row }">
                      <code>{{ row.name }}</code>
                    </template>
                  </el-table-column>
                  <el-table-column prop="data_type" label="数据类型" min-width="140" />
                  <el-table-column label="可空" width="86">
                    <template #default="{ row }">
                      <el-tag size="small" type="info" effect="plain">
                        {{ row.nullable ? 'YES' : 'NO' }}
                      </el-tag>
                    </template>
                  </el-table-column>
                  <el-table-column label="主键" width="86">
                    <template #default="{ row }">
                      <el-tag v-if="primaryKeySet.has(row.name)" size="small" type="warning" effect="plain">
                        PK
                      </el-tag>
                      <span v-else class="muted-text">—</span>
                    </template>
                  </el-table-column>
                  <el-table-column label="PII 敏感标签" min-width="170">
                    <template #default="{ row }">
                      <el-tag
                        v-if="piiFor(row.name)"
                        size="small"
                        :type="tagType(piiBadgeFor(row.name))"
                        effect="plain"
                      >
                        {{ piiLabelFor(row.name) }} · {{ piiMethodFor(row.name) }}
                      </el-tag>
                      <span v-else class="muted-text">—</span>
                    </template>
                  </el-table-column>
                  <el-table-column label="敏感级" width="110">
                    <template #default="{ row }">
                      <el-tag
                        v-if="piiFor(row.name)"
                        size="small"
                        :type="tagType(piiSensitivityBadgeFor(row.name))"
                        effect="plain"
                      >
                        {{ piiSensitivityLabelFor(row.name) }}
                      </el-tag>
                      <span v-else class="muted-text">—</span>
                    </template>
                  </el-table-column>
                </el-table>
                <div class="schema-foot">
                  <span>
                    主键
                    <code v-if="primaryKeySet.size > 0">{{ Array.from(primaryKeySet).join(', ') }}</code>
                    <span v-else class="muted-text">未声明</span>
                  </span>
                  <span v-if="activeSensitivity">
                    整表推断分级
                    <el-tag size="small" :type="tagType(sensitivityMeta(activeSensitivity).badge)" effect="plain">
                      {{ sensitivityMeta(activeSensitivity).label }}
                    </el-tag>
                  </span>
                </div>
              </el-tab-pane>

              <el-tab-pane name="stats">
                <template #label>
                  统计信息 <el-badge :value="activeProfile.pii_columns.length" type="warning" />
                </template>
                <div class="stats-grid">
                  <div class="stat-tile">
                    <span>近似行数</span>
                    <strong>{{ formatNumber(activeProfile.approx_row_count) }}</strong>
                    <small>来自系统表估算，不执行无界 COUNT(*)</small>
                  </div>
                  <div class="stat-tile">
                    <span>近似字节数</span>
                    <strong>{{ formatBytes(activeProfile.approx_bytes) }}</strong>
                    <small>系统表统计值，仅用于容量评估</small>
                  </div>
                  <div class="stat-tile">
                    <span>PII 敏感列</span>
                    <strong>{{ activeProfile.pii_columns.length }}</strong>
                    <small>字段名语义 + 样本值正则双识别</small>
                  </div>
                  <div class="stat-tile">
                    <span>整表敏感分级</span>
                    <strong>
                      {{ activeSensitivity ? sensitivityMeta(activeSensitivity).label : '未推断' }}
                    </strong>
                    <small>取所有 PII 列中的最高等级</small>
                  </div>
                </div>

                <el-card shadow="never" class="pii-panel">
                  <template #header>
                    <div class="card-panel__head" style="padding: 0; border: none">
                      <div>
                        <h3>PII 敏感列明细</h3>
                        <p>字段名语义与样本值正则双识别结果</p>
                      </div>
                      <el-tag size="small" effect="plain">{{ activeProfile.pii_columns.length }} 列</el-tag>
                    </div>
                  </template>
                  <el-table v-if="activeProfile.pii_columns.length > 0" :data="activeProfile.pii_columns" size="small">
                    <el-table-column label="列名" min-width="150">
                      <template #default="{ row }">
                        <code>{{ row.column_name }}</code>
                      </template>
                    </el-table-column>
                    <el-table-column label="PII 类型" width="110">
                      <template #default="{ row }">
                        <el-tag size="small" :type="tagType(piiMeta(row.pii_type).badge)" effect="plain">
                          {{ piiMeta(row.pii_type).label }}
                        </el-tag>
                      </template>
                    </el-table-column>
                    <el-table-column label="识别方式" min-width="130">
                      <template #default="{ row }">{{ methodLabel(row.detection_method) }}</template>
                    </el-table-column>
                    <el-table-column label="敏感级" width="120">
                      <template #default="{ row }">
                        <el-tag
                          size="small"
                          :type="tagType(sensitivityMeta(row.sensitivity_level).badge)"
                          effect="plain"
                        >
                          {{ sensitivityMeta(row.sensitivity_level).label }}
                        </el-tag>
                      </template>
                    </el-table-column>
                  </el-table>
                  <p v-else class="pii-empty">
                    未识别到 PII 敏感列；该表按 L2_INTERNAL 处理。样本仍会经过 JSON 安全归一。
                  </p>
                </el-card>
              </el-tab-pane>

              <el-tab-pane name="samples">
                <template #label>
                  脱敏样本 <el-badge :value="activeProfile.masked_samples.length" type="success" />
                </template>
                <div class="sample-note">
                  <span class="sample-legend">
                    <mark class="masked">138****5678</mark>
                    黄色高亮为已脱敏值
                  </span>
                  <span>
                    仅展示 <code>LIMIT 10</code> 采样行；凭据类列已整列剔除，不可反推原文。
                  </span>
                </div>

                <el-table
                  v-if="activeProfile.masked_samples.length > 0"
                  :data="activeProfile.masked_samples"
                  size="small"
                  border
                >
                  <el-table-column
                    v-for="column in sampleColumns"
                    :key="column"
                    :min-width="130"
                  >
                    <template #header>
                      <span class="sample-th">
                        <code>{{ column }}</code>
                        <el-tag
                          v-if="piiFor(column)"
                          size="small"
                          :type="tagType(piiBadgeFor(column))"
                          effect="plain"
                        >
                          {{ piiLabelFor(column) }}
                        </el-tag>
                      </span>
                    </template>
                    <template #default="{ row }">
                      <mark v-if="isMasked(row[column])" class="masked">
                        {{ displayCell(row[column]) }}
                      </mark>
                      <span
                        v-else-if="row[column] === null || row[column] === undefined"
                        class="muted-text"
                      >
                        NULL
                      </span>
                      <span v-else>{{ displayCell(row[column]) }}</span>
                    </template>
                  </el-table-column>
                </el-table>
                <el-empty v-else description="本次采样为空">
                  <p class="empty-hint">目标表可能无数据，或当前只读账号无 SELECT 权限。</p>
                </el-empty>
              </el-tab-pane>
            </el-tabs>

            <p class="explored-at">探查于 {{ formatDateTime(activeProfile.explored_at) }}</p>
          </template>
        </template>
      </div>

      <template #footer>
        <div class="drawer-footer">
          <span class="drawer-footer__note">
            共 {{ profiles.length }} 份快照 · 仅展示脱敏元数据与掩码样本
          </span>
          <el-button @click="closeExplorer">关闭</el-button>
        </div>
      </template>
    </el-drawer>
  </div>
</template>

<style scoped>
.hero-tags {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-top: 12px;
}

.hero-tags .el-tag {
  display: inline-flex;
  align-items: center;
  gap: 4px;
}

.ds-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 14px;
}

.ds-card :deep(.el-card__header) {
  padding: 16px 18px 12px;
}

.ds-card :deep(.el-card__body) {
  padding: 14px 18px 16px;
}

.ds-card__head {
  display: flex;
  align-items: flex-start;
  gap: 12px;
}

.ds-type {
  display: inline-grid;
  place-items: center;
  width: 42px;
  height: 42px;
  flex-shrink: 0;
  border-radius: 10px;
  font-size: 11px;
  font-weight: 800;
  letter-spacing: 0.3px;
}

.ds-card__title {
  min-width: 0;
  flex: 1;
}

.ds-card__title h3 {
  margin: 0;
  font-size: 15px;
  font-weight: 650;
  color: var(--app-text-strong);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.ds-card__tags {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin-top: 6px;
}

.ds-facts {
  margin-top: 2px;
}

.ds-facts :deep(.el-descriptions__label) {
  width: 78px;
  color: var(--app-text-muted);
}

.ds-port {
  color: var(--app-text-muted);
}

.secret-block {
  margin-top: 10px;
  padding: 11px 12px;
  border: 1px solid #dbe4ff;
  border-radius: 10px;
  background: #f8faff;
}

.secret-block__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  font-size: 11.5px;
  font-weight: 600;
  color: #475569;
}

.secret-block__head span {
  display: inline-flex;
  align-items: center;
  gap: 4px;
}

.secret-block__value {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-top: 8px;
}

.secret-uri {
  flex: 1;
  min-width: 0;
  padding: 5px 8px;
  border-radius: 6px;
  background: #fff;
  border: 1px solid #e2e8f0;
  color: var(--app-primary);
  font-size: 11px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.secret-block__foot {
  display: flex;
  flex-wrap: wrap;
  gap: 6px 14px;
  margin-top: 8px;
  font-size: 10.5px;
  color: var(--app-text-muted);
}

.mask-hint {
  color: #b45309;
}

.test-panel {
  margin-top: 10px;
}

.test-panel :deep(.el-alert__description) {
  margin-top: 4px;
}

.test-line {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 10px;
  font-size: 11.5px;
}

.test-error {
  margin: 6px 0 0;
  font-size: 11.5px;
}

.ds-actions {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-top: 12px;
  padding-top: 12px;
  border-top: 1px solid #f1f5f9;
}

.ds-actions .el-button:last-child {
  margin-left: auto;
}

.filter-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 14px;
  flex-wrap: wrap;
}

.filter-group {
  flex-wrap: wrap;
}

.filter-dot {
  display: inline-block;
  width: 6px;
  height: 6px;
  margin-right: 5px;
  border-radius: 50%;
  vertical-align: middle;
}

.search-input {
  width: 320px;
  max-width: 100%;
}

.env-tags {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin: 8px 0 4px;
}

.alert-line {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
}

.empty-hint {
  margin: 0 0 12px;
  font-size: 12.5px;
  color: var(--app-text-muted);
  max-width: 52ch;
}

/* ------------------------------------------------------------- drawers */
.drawer-sub {
  margin: 0 0 16px;
  font-size: 12.5px;
  line-height: 1.7;
  color: var(--app-text-muted);
}

.form-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 0 14px;
}

.create-form :deep(.el-form-item) {
  margin-bottom: 16px;
}

.field-hint {
  display: block;
  margin-top: 4px;
  font-size: 11px;
  line-height: 1.5;
  color: var(--app-text-muted);
}

.connector-hint {
  margin-left: 8px;
  font-size: 11.5px;
  color: var(--app-text-muted);
}

.security-callout {
  margin-bottom: 16px;
}

.security-callout p {
  margin: 4px 0 0;
  font-size: 12px;
  line-height: 1.65;
}

.drawer-footer {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
}

.drawer-footer__note {
  font-size: 11.5px;
  color: var(--app-text-muted);
}

.explorer-title {
  display: flex;
  align-items: center;
  gap: 12px;
  min-width: 0;
}

.explorer-title h2 {
  margin: 0;
  font-size: 17px;
  font-weight: 650;
  color: var(--app-text-strong);
}

.explorer-title p {
  margin: 2px 0 0;
  font-size: 12px;
  color: var(--app-text-muted);
}

.explorer-body {
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.explorer-secret {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
  padding: 12px 14px;
  border: 1px solid #dbe4ff;
  border-radius: 10px;
  background: #f8faff;
}

.explorer-secret__label {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  font-size: 12px;
  font-weight: 600;
  color: #475569;
}

.explorer-secret .secret-uri {
  flex: 1;
  min-width: 220px;
}

.explore-toolbar {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
}

.scope-input {
  width: 280px;
}

.readonly-note {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
  margin: 0;
  padding: 9px 12px;
  border-radius: 8px;
  background: #f8fafc;
  font-size: 11.5px;
  color: var(--app-text-muted);
}

.explorer-loading {
  padding: 12px;
}

.profile-selector {
  flex-wrap: wrap;
}

.explorer-tabs {
  margin-top: 2px;
}

.schema-foot {
  display: flex;
  align-items: center;
  gap: 20px;
  flex-wrap: wrap;
  margin-top: 10px;
  font-size: 11.5px;
  color: var(--app-text-muted);
}

.stats-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 10px;
}

.stat-tile {
  display: flex;
  flex-direction: column;
  padding: 13px 14px;
  border: 1px solid var(--app-border);
  border-radius: 11px;
  background: #fff;
}

.stat-tile span {
  font-size: 11.5px;
  color: var(--app-text-muted);
}

.stat-tile strong {
  margin: 4px 0 2px;
  font-size: 20px;
  font-weight: 700;
  color: var(--app-text-strong);
}

.stat-tile small {
  font-size: 10.5px;
  color: #94a3b8;
  line-height: 1.45;
}

.pii-panel {
  margin-top: 14px;
}

.pii-empty {
  margin: 0;
  padding: 18px 4px;
  font-size: 12.5px;
  color: var(--app-text-muted);
}

.sample-note {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  margin-bottom: 10px;
  font-size: 11.5px;
  color: var(--app-text-muted);
}

.sample-legend {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}

.sample-th {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}

.explored-at {
  margin: 10px 0 0;
  font-size: 11px;
  color: #94a3b8;
}

@media (max-width: 1200px) {
  .ds-grid,
  .stats-grid {
    grid-template-columns: 1fr 1fr;
  }
}

@media (max-width: 760px) {
  .ds-grid,
  .stats-grid,
  .form-grid {
    grid-template-columns: 1fr;
  }

  .filter-bar {
    align-items: stretch;
  }

  .search-input {
    width: 100%;
  }
}
</style>
