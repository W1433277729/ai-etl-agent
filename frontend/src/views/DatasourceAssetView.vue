<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, reactive, ref, watch, type CSSProperties } from 'vue'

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
  PARQUET: {
    label: 'Parquet 文件',
    short: 'PQ',
    color: '#6d28d9',
    soft: '#f3e8ff',
    hint: '列式文件数据源 · 读取 Footer Schema 与统计信息',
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
  PARQUET: 1,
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
  if (form.ds_type === 'CSV' || form.ds_type === 'PARQUET') return '文件路径 / Host'
  if (form.ds_type === 'REST_API') return 'API Endpoint Host'
  if (form.ds_type === 'S3') return 'S3 Endpoint Host'
  return '主机地址'
})

const databaseLabel = computed(() => {
  if (form.ds_type === 'REST_API') return '资源路径 / API 版本'
  if (form.ds_type === 'S3') return 'Bucket / 前缀'
  if (form.ds_type === 'CSV' || form.ds_type === 'PARQUET') return '目录 / 数据集名'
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

function selectProfile(profile: MetadataProfile): void {
  activeProfileId.value = profile.id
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
  if (type === 'CSV' || type === 'PARQUET') return '目录 / 数据集'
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

// ---------------------------------------------------------------------------
// 抽屉滚动锁与键盘
// ---------------------------------------------------------------------------
const drawerOpen = computed(() => createOpen.value || explorerOpen.value)

watch(drawerOpen, (open) => {
  document.body.style.overflow = open ? 'hidden' : ''
})

function onKeydown(event: KeyboardEvent): void {
  if (event.key !== 'Escape') {
    return
  }
  if (createOpen.value) {
    closeCreate()
  } else if (explorerOpen.value) {
    closeExplorer()
  }
}

onMounted(() => {
  window.addEventListener('keydown', onKeydown)
  void loadDataSources()
})

onBeforeUnmount(() => {
  window.removeEventListener('keydown', onKeydown)
  document.body.style.overflow = ''
  if (copyTimer !== undefined) {
    window.clearTimeout(copyTimer)
  }
  if (noticeTimer !== undefined) {
    window.clearTimeout(noticeTimer)
  }
})
</script>

<template>
  <div class="datasource-view">
    <!-- 页面标题 -->
    <section class="view-hero card">
      <div class="view-hero-main">
        <p class="eyebrow">Assets / Datasources</p>
        <h2>异构数据源资产台账</h2>
        <p class="view-hero-sub">
          统一接入 MySQL、PostgreSQL、Doris、ClickHouse、CSV / Parquet、S3 与 REST API。
          密码 / Token 由 <code class="code-inline">SecretProvider</code> 加密，
          接口只返回 <code class="code-inline">secret://</code> 受管引用与固定掩码。
        </p>
        <div class="hero-badges">
          <span class="badge badge-green">
            <svg viewBox="0 0 20 20" aria-hidden="true">
              <path d="M6 9V7a4 4 0 0 1 8 0v2m-9 0h10v7H5V9Z" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round" />
            </svg>
            零明文凭据
          </span>
          <span class="badge badge-brand">READ ONLY 探查</span>
          <span class="badge badge-outline">AES-256-GCM / Vault KV v2</span>
        </div>
      </div>
      <div class="view-hero-actions">
        <button type="button" class="btn" :disabled="loading" @click="loadDataSources()">
          <svg :class="{ spin: loading }" viewBox="0 0 24 24" aria-hidden="true">
            <path d="M20 11a8 8 0 1 0-2.3 5.7M20 5v6h-6" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" />
          </svg>
          刷新台账
        </button>
        <button
          type="button"
          class="btn btn-primary"
          :disabled="!canCreate"
          :title="canCreate ? '接入新的异构数据源' : '当前角色无新增权限（需要 MAKER）'"
          @click="openCreate"
        >
          <svg viewBox="0 0 24 24" aria-hidden="true">
            <path d="M12 5v14M5 12h14" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" />
          </svg>
          新增数据源
        </button>
      </div>
    </section>

    <div v-if="notice" class="notice-banner" :class="`notice-${notice.tone}`">
      <svg viewBox="0 0 20 20" aria-hidden="true">
        <path d="m5 10.5 3 3 7-7" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" />
      </svg>
      <div>
        <strong>{{ notice.title }}</strong>
        <p>{{ notice.message }}</p>
      </div>
      <button type="button" aria-label="关闭提示" @click="notice = null">×</button>
    </div>

    <div v-if="roleHint" class="alert alert-info role-hint">
      <svg viewBox="0 0 20 20" aria-hidden="true">
        <path d="M10 9v5m0-8h.01M18 10a8 8 0 1 1-16 0 8 8 0 0 1 16 0Z" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" />
      </svg>
      <span>{{ roleHint }}</span>
    </div>

    <!-- 资产概况 -->
    <section class="asset-strip card">
      <div class="asset-stat">
        <span class="asset-label">已接入数据源</span>
        <strong>{{ datasources.length }}</strong>
        <small>个 · {{ visibleTypeFacets.length }} 种类型</small>
      </div>
      <div class="asset-divider" />
      <div class="asset-stat">
        <span class="asset-label">ACTIVE 状态</span>
        <strong>{{ activeCount }}</strong>
        <small>个可连通资产</small>
      </div>
      <div class="asset-divider" />
      <div class="asset-env-list">
        <span v-for="item in environmentCounts" :key="item.environment" class="env-pill">
          <span class="env-name">{{ item.label }}</span>
          <strong>{{ item.count }}</strong>
        </span>
      </div>
      <div class="asset-divider" />
      <div class="asset-stat">
        <span class="asset-label">L3 / L4 敏感</span>
        <strong class="sensitive-value">{{ sensitiveCount }}</strong>
        <small>个数据源需重点审批</small>
      </div>
      <div class="asset-security">
        <svg viewBox="0 0 20 20" aria-hidden="true">
          <path d="M10 2.5 17 6v4.5c0 4-2.8 6.7-7 8-4.2-1.3-7-4-7-8V6l7-3.5Z" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round" />
          <path d="m7 10 2 2 4-4" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" />
        </svg>
        全部凭据以受管引用存储，任何响应均不含密文
      </div>
    </section>

    <!-- 筛选工具栏 -->
    <section class="toolbar card">
      <div class="filter-chips">
        <button
          type="button"
          class="filter-chip"
          :class="{ active: activeFilter === 'ALL' }"
          @click="activeFilter = 'ALL'"
        >
          全部 <span>{{ datasources.length }}</span>
        </button>
        <button
          v-for="facet in visibleTypeFacets"
          :key="facet.type"
          type="button"
          class="filter-chip"
          :class="{ active: activeFilter === facet.type }"
          @click="activeFilter = facet.type"
        >
          <span class="filter-dot" :style="{ background: facet.color }" />
          {{ facet.label }} <span>{{ facet.count }}</span>
        </button>
      </div>
      <label class="search-box">
        <svg viewBox="0 0 20 20" aria-hidden="true">
          <path d="m13 13 4 4m-2.5-8.5a6 6 0 1 1-12 0 6 6 0 0 1 12 0Z" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" />
        </svg>
        <input
          v-model="searchKeyword"
          type="search"
          placeholder="搜索名称 / 主机 / 数据库 / secret://"
          aria-label="搜索数据源"
        />
      </label>
    </section>

    <div v-if="listError" class="alert alert-danger">
      <svg viewBox="0 0 20 20" aria-hidden="true">
        <path d="M10 6v5m0 3h.01M10 2.5 18 17H2L10 2.5Z" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" />
      </svg>
      <div>
        <strong>数据源台账加载失败：</strong>{{ listError }}
        <button type="button" class="inline-retry" @click="loadDataSources()">重试</button>
      </div>
    </div>

    <!-- 加载骨架 -->
    <div v-if="loading && datasources.length === 0" class="ds-grid">
      <div v-for="index in 4" :key="index" class="card ds-skeleton">
        <span class="skeleton" style="width: 46%; height: 16px" />
        <span class="skeleton" style="width: 78%; height: 10px; margin-top: 16px" />
        <span class="skeleton" style="width: 62%; height: 10px; margin-top: 8px" />
        <span class="skeleton" style="width: 100%; height: 42px; margin-top: 18px" />
      </div>
    </div>

    <!-- 空状态 -->
    <div v-else-if="filteredDatasources.length === 0" class="card empty-state">
      <span class="empty-glyph">
        <svg viewBox="0 0 24 24" aria-hidden="true">
          <path d="M12 3c4.97 0 9 1.34 9 3s-4.03 3-9 3-9-1.34-9-3 4.03-3 9-3zM3 6v6c0 1.66 4.03 3 9 3s9-1.34 9-3V6M3 12v6c0 1.66 4.03 3 9 3s9-1.34 9-3v-6" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" />
        </svg>
      </span>
      <strong>{{ datasources.length === 0 ? '尚未接入任何数据源' : '没有符合筛选条件的数据源' }}</strong>
      <p>
        {{
          datasources.length === 0
            ? '以 Maker 视角新增异构数据源后，即可执行只读连通性测试与脱敏元数据探查。'
            : '尝试清空搜索关键词或切换数据源类型筛选。'
        }}
      </p>
      <button
        v-if="datasources.length === 0 && canCreate"
        type="button"
        class="btn btn-primary"
        @click="openCreate"
      >
        接入第一个数据源
      </button>
      <button
        v-else-if="datasources.length > 0"
        type="button"
        class="btn"
        @click="clearFilters"
      >
        清空筛选
      </button>
    </div>

    <!-- 数据源卡片 -->
    <div v-else class="ds-grid">
      <article v-for="datasource in filteredDatasources" :key="datasource.id" class="ds-card card">
        <header class="ds-card-head">
          <span class="ds-type-badge" :style="typeVisual(datasource.ds_type)">
            <span>{{ typeMeta(datasource.ds_type).short }}</span>
          </span>
          <div class="ds-title">
            <h3>{{ datasource.name }}</h3>
            <div class="ds-tags">
              <span class="badge badge-outline">{{ typeMeta(datasource.ds_type).label }}</span>
              <span class="badge" :class="environmentMeta(datasource.environment).badge">
                {{ environmentMeta(datasource.environment).label }}
              </span>
              <span class="badge" :class="statusMeta(datasource.status).badge">
                {{ statusMeta(datasource.status).label }}
              </span>
            </div>
          </div>
          <span
            class="badge"
            :class="sensitivityMeta(datasource.sensitivity_level).badge"
            :title="`整表敏感分级 ${datasource.sensitivity_level}`"
          >
            {{ sensitivityMeta(datasource.sensitivity_level).label }}
          </span>
        </header>

        <dl class="ds-facts">
          <div>
            <dt>连接地址</dt>
            <dd>
              <code>{{ datasource.host }}</code><span class="ds-port">:{{ datasource.port }}</span>
            </dd>
          </div>
          <div>
            <dt>{{ databaseLabelFor(datasource.ds_type) }}</dt>
            <dd>{{ datasource.database_name }}</dd>
          </div>
          <div>
            <dt>账号</dt>
            <dd>{{ datasource.username }}</dd>
          </div>
          <div>
            <dt>更新时间</dt>
            <dd>{{ formatDateTime(datasource.updated_at) }}</dd>
          </div>
        </dl>

        <div class="secret-block">
          <div class="secret-block-head">
            <span class="secret-label">
              <svg viewBox="0 0 20 20" aria-hidden="true">
                <path d="M6 9V7a4 4 0 0 1 8 0v2m-9 0h10v7H5V9Z" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round" />
              </svg>
              受管凭据引用
            </span>
            <span class="badge badge-green">零明文</span>
          </div>
          <div class="secret-value">
            <code class="secret-uri" :title="datasource.secret_uri">{{ datasource.secret_uri }}</code>
            <button
              type="button"
              class="copy-button"
              :title="`复制受管引用 ${datasource.secret_uri}`"
              @click="copySecretUri(datasource)"
            >
              {{ copiedId === datasource.id ? '已复制' : '复制' }}
            </button>
          </div>
          <div class="secret-foot">
            <span>凭据掩码 <code class="mask-hint">{{ datasource.masked_credential_hint }}</code></span>
            <span>响应不含密码 / 密文 / nonce</span>
          </div>
        </div>

        <div
          v-if="testStates[datasource.id]"
          class="test-panel"
          :class="{
            'is-ok': testStates[datasource.id].result?.reachable,
            'is-fail':
              testStates[datasource.id].error !== '' ||
              (testStates[datasource.id].result !== null &&
                !testStates[datasource.id].result?.reachable),
          }"
        >
          <div v-if="testStates[datasource.id].loading" class="test-loading">
            <span class="test-spinner" />
            正在建立 READ ONLY 会话并探测延迟…
          </div>
          <template v-else-if="testStates[datasource.id].result">
            <div class="test-line">
              <span
                class="test-dot"
                :class="{ ok: testStates[datasource.id].result?.reachable }"
              />
              <strong>
                {{
                  testStates[datasource.id].result?.reachable
                    ? '连接可达'
                    : '连接失败'
                }}
              </strong>
              <span class="test-latency">
                {{ formatLatency(testStates[datasource.id].result?.latency_ms ?? 0) }}
              </span>
              <span
                class="badge"
                :class="
                  testStates[datasource.id].result?.readonly_enforced
                    ? 'badge-green'
                    : 'badge-red'
                "
              >
                {{
                  testStates[datasource.id].result?.readonly_enforced
                    ? 'READ ONLY 已锁定'
                    : '只读未确认'
                }}
              </span>
            </div>
            <p class="test-meta">
              服务端版本
              <code>{{ testStates[datasource.id].result?.server_version || '未知' }}</code>
            </p>
            <p v-if="testStates[datasource.id].result?.error_message" class="test-error">
              {{ testStates[datasource.id].result?.error_message }}
            </p>
          </template>
          <p v-else-if="testStates[datasource.id].error" class="test-error">
            {{ testStates[datasource.id].error }}
          </p>
        </div>

        <footer class="ds-actions">
          <button
            type="button"
            class="btn btn-sm"
            :disabled="!canTest || testStates[datasource.id]?.loading"
            :title="canTest ? '发起只读连通性探测' : '当前角色无测试权限（需要 MAKER 或 OPERATOR）'"
            @click="runConnectionTest(datasource)"
          >
            <svg viewBox="0 0 20 20" aria-hidden="true">
              <path d="M3 10h4l2-5 3 10 2-5h3" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" />
            </svg>
            连通性测试
          </button>
          <button
            type="button"
            class="btn btn-sm"
            :disabled="!canExplore"
            :title="canExplore ? '打开只读元数据探查抽屉' : '当前角色无探查权限（需要 MAKER）'"
            @click="openExplorer(datasource)"
          >
            <svg viewBox="0 0 20 20" aria-hidden="true">
              <path d="M3 10s2.5-5 7-5 7 5 7 5-2.5 5-7 5-7-5-7-5Z" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round" />
              <circle cx="10" cy="10" r="2.2" fill="none" stroke="currentColor" stroke-width="1.5" />
            </svg>
            只读探查
          </button>
          <button
            type="button"
            class="btn btn-sm btn-ghost"
            title="查看已持久化的脱敏元数据快照"
            @click="openExplorer(datasource)"
          >
            查看快照 →
          </button>
        </footer>
      </article>
    </div>

    <!-- 新增数据源抽屉 -->
    <Teleport to="body">
      <div v-if="createOpen" class="ds-backdrop" @click.self="closeCreate">
        <aside class="ds-drawer" role="dialog" aria-modal="true" aria-label="新增数据源">
          <header class="ds-drawer-head">
            <div>
              <p class="eyebrow">New Datasource</p>
              <h2>新增数据源</h2>
              <p class="ds-drawer-sub">
                明文凭据仅在本次请求中提交一次，落库前加密为
                <code class="code-inline">secret://</code> 受管引用。
              </p>
            </div>
            <button
              type="button"
              class="icon-button"
              aria-label="关闭新增数据源抽屉"
              :disabled="createSubmitting"
              @click="closeCreate"
            >
              ×
            </button>
          </header>

          <form
            id="create-datasource-form"
            class="ds-drawer-body create-form"
            @submit.prevent="submitCreate"
          >
            <div class="form-grid">
              <div class="field span-2">
                <label for="ds-name">数据源名称 <span class="required">*</span></label>
                <input
                  id="ds-name"
                  v-model="form.name"
                  class="input"
                  type="text"
                  maxlength="128"
                  placeholder="例如：生产订单库 MySQL"
                  autocomplete="off"
                />
                <p v-if="formErrors.name" class="field-error">{{ formErrors.name }}</p>
              </div>

              <div class="field">
                <label for="ds-type">数据源类型 <span class="required">*</span></label>
                <select
                  id="ds-type"
                  v-model="form.ds_type"
                  class="select"
                  @change="onTypeChange"
                >
                  <option v-for="type in DATASOURCE_TYPE_VALUES" :key="type" :value="type">
                    {{ TYPE_META[type].label }}
                  </option>
                </select>
              </div>

              <div class="field">
                <label for="ds-env">部署环境 <span class="required">*</span></label>
                <select id="ds-env" v-model="form.environment" class="select">
                  <option value="DEV">DEV 开发</option>
                  <option value="STAGING">STAGING 预发</option>
                  <option value="PROD">PROD 生产</option>
                </select>
              </div>

              <div class="field">
                <label for="ds-host">{{ hostLabel }} <span class="required">*</span></label>
                <input
                  id="ds-host"
                  v-model="form.host"
                  class="input"
                  type="text"
                  maxlength="255"
                  placeholder="db.internal / s3.example.com / /data/orders.csv"
                  autocomplete="off"
                />
                <p v-if="formErrors.host" class="field-error">{{ formErrors.host }}</p>
              </div>

              <div class="field">
                <label for="ds-port">端口 <span class="required">*</span></label>
                <input
                  id="ds-port"
                  v-model.number="form.port"
                  class="input"
                  type="number"
                  min="1"
                  max="65535"
                />
                <p v-if="formErrors.port" class="field-error">{{ formErrors.port }}</p>
                <p v-else class="field-hint">文件型连接器按契约仍填写端口，可填 1</p>
              </div>

              <div class="field">
                <label for="ds-database">{{ databaseLabel }} <span class="required">*</span></label>
                <input
                  id="ds-database"
                  v-model="form.database_name"
                  class="input"
                  type="text"
                  maxlength="128"
                  placeholder="control_db / bucket-name / v1/orders"
                  autocomplete="off"
                />
                <p v-if="formErrors.database_name" class="field-error">
                  {{ formErrors.database_name }}
                </p>
              </div>

              <div class="field">
                <label for="ds-username">账号名 <span class="required">*</span></label>
                <input
                  id="ds-username"
                  v-model="form.username"
                  class="input"
                  type="text"
                  maxlength="128"
                  placeholder="etl_reader / AKIA..."
                  autocomplete="off"
                />
                <p v-if="formErrors.username" class="field-error">{{ formErrors.username }}</p>
              </div>

              <div class="field span-2">
                <label for="ds-secret">
                  一次性密码 / Token <span class="required">*</span>
                </label>
                <div class="secret-input-row">
                  <input
                    id="ds-secret"
                    v-model="form.raw_secret"
                    class="input"
                    :type="showSecret ? 'text' : 'password'"
                    maxlength="512"
                    placeholder="提交后立即加密，前端随即清空"
                    autocomplete="new-password"
                  />
                  <button
                    type="button"
                    class="btn btn-sm"
                    @click="showSecret = !showSecret"
                  >
                    {{ showSecret ? '隐藏' : '显示' }}
                  </button>
                </div>
                <p v-if="formErrors.raw_secret" class="field-error">
                  {{ formErrors.raw_secret }}
                </p>
                <p v-else class="field-hint">
                  明文仅存在于本次 POST 请求体；成功后不会写入 localStorage，也不会回显。
                </p>
              </div>

              <div class="field">
                <label for="ds-sensitivity">整表敏感分级</label>
                <select id="ds-sensitivity" v-model="form.sensitivity_level" class="select">
                  <option value="L1_PUBLIC">L1 公开</option>
                  <option value="L2_INTERNAL">L2 内部</option>
                  <option value="L3_CONFIDENTIAL">L3 机密</option>
                  <option value="L4_RESTRICTED">L4 严格</option>
                </select>
              </div>

              <div class="field">
                <span class="fake-label">连接器说明</span>
                <div class="type-hint">
                  <span class="badge" :class="`badge-slate`">{{ TYPE_META[form.ds_type].label }}</span>
                  <span>{{ typeHint }}</span>
                </div>
              </div>

              <div class="field span-2">
                <label for="ds-extra">扩展参数（JSON 对象）</label>
                <textarea
                  id="ds-extra"
                  v-model="form.extra_params_text"
                  class="textarea"
                  rows="4"
                  spellcheck="false"
                  placeholder='{"charset": "utf8mb4", "sslmode": "require"}'
                />
                <p v-if="formErrors.extra_params_text" class="field-error">
                  {{ formErrors.extra_params_text }}
                </p>
                <p v-else class="field-hint">
                  禁止出现 password / token / secret 等凭据字段；凭据只能通过上方一次性密码提交。
                </p>
              </div>
            </div>

            <div class="security-callout">
              <svg viewBox="0 0 20 20" aria-hidden="true">
                <path d="M10 2.5 17 6v4.5c0 4-2.8 6.7-7 8-4.2-1.3-7-4-7-8V6l7-3.5Z" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round" />
                <path d="m7 10 2 2 4-4" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" />
              </svg>
              <div>
                <strong>零明文落库保护</strong>
                <p>
                  SecretProvider 使用 AES-256-GCM（或 Vault KV v2）加密后仅保存密文与
                  <code>secret_uri</code>；数据库、日志、审计事件均不记录明文。
                </p>
              </div>
            </div>

            <div v-if="createError" class="alert alert-danger">
              <svg viewBox="0 0 20 20" aria-hidden="true">
                <path d="M10 6v5m0 3h.01M10 2.5 18 17H2L10 2.5Z" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" />
              </svg>
              <span>{{ createError }}</span>
            </div>
          </form>

          <footer class="ds-drawer-foot">
            <span class="drawer-foot-note">凭据加密与数据源写入共享同一事务</span>
            <div class="drawer-foot-actions">
              <button type="button" class="btn" :disabled="createSubmitting" @click="closeCreate">
                取消
              </button>
              <button
                type="submit"
                form="create-datasource-form"
                class="btn btn-primary"
                :disabled="createSubmitting || !canCreate"
              >
                {{ createSubmitting ? '加密保存中…' : '加密保存并接入' }}
              </button>
            </div>
          </footer>
        </aside>
      </div>
    </Teleport>

    <!-- 元数据探查 / 快照抽屉 -->
    <Teleport to="body">
      <div v-if="explorerOpen" class="ds-backdrop" @click.self="closeExplorer">
        <aside
          class="ds-drawer ds-drawer-wide"
          role="dialog"
          aria-modal="true"
          aria-label="只读元数据探查"
        >
          <header class="ds-drawer-head">
            <div class="explorer-title">
              <span
                v-if="activeDatasource"
                class="ds-type-badge"
                :style="typeVisual(activeDatasource.ds_type)"
              >
                <span>{{ typeMeta(activeDatasource.ds_type).short }}</span>
              </span>
              <div>
                <p class="eyebrow">Read-only Metadata Profile</p>
                <h2>{{ activeDatasource?.name ?? '元数据探查' }}</h2>
                <p class="ds-drawer-sub">
                  <template v-if="activeDatasource">
                    {{ typeMeta(activeDatasource.ds_type).label }} ·
                    <code>{{ activeDatasource.host }}:{{ activeDatasource.port }}</code>
                    / {{ activeDatasource.database_name }}
                  </template>
                </p>
              </div>
            </div>
            <button
              type="button"
              class="icon-button"
              aria-label="关闭元数据探查抽屉"
              @click="closeExplorer"
            >
              ×
            </button>
          </header>

          <div class="ds-drawer-body explorer-body">
            <div v-if="activeDatasource" class="explorer-secret">
              <span class="secret-label">
                <svg viewBox="0 0 20 20" aria-hidden="true">
                  <path d="M6 9V7a4 4 0 0 1 8 0v2m-9 0h10v7H5V9Z" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round" />
                </svg>
                受管凭据
              </span>
              <code class="secret-uri">{{ activeDatasource.secret_uri }}</code>
              <span class="badge badge-green">零明文</span>
              <span class="badge" :class="sensitivityMeta(activeDatasource.sensitivity_level).badge">
                {{ sensitivityMeta(activeDatasource.sensitivity_level).label }}
              </span>
              <span class="badge" :class="statusMeta(activeDatasource.status).badge">
                {{ statusMeta(activeDatasource.status).label }}
              </span>
            </div>

            <div v-if="!canExplore" class="alert alert-info">
              <svg viewBox="0 0 20 20" aria-hidden="true">
                <path d="M10 9v5m0-8h.01M18 10a8 8 0 1 1-16 0 8 8 0 0 1 16 0Z" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" />
              </svg>
              <span>
                当前为「{{ auth.roleLabel }}」视角，可查看已持久化快照，但发起新的只读探查需要 MAKER。
              </span>
            </div>

            <section class="explore-toolbar card">
              <div class="scope-switch" role="group" aria-label="探查范围">
                <button
                  type="button"
                  :class="{ active: exploreScope === 'all' }"
                  @click="exploreScope = 'all'"
                >
                  全库探查
                </button>
                <button
                  type="button"
                  :class="{ active: exploreScope === 'table' }"
                  @click="exploreScope = 'table'"
                >
                  指定单表
                </button>
              </div>
              <input
                v-if="exploreScope === 'table'"
                v-model="exploreTable"
                class="input scope-input"
                type="text"
                maxlength="255"
                placeholder="表名，例如 orders / public.users"
                aria-label="待探查表名"
                @keyup.enter="runExplore"
              />
              <button
                type="button"
                class="btn btn-primary"
                :disabled="exploring || !canExplore"
                :title="canExplore ? '发起只读元数据探查' : '当前角色无探查权限'"
                @click="runExplore"
              >
                <span v-if="exploring" class="test-spinner light" />
                <svg v-else viewBox="0 0 20 20" aria-hidden="true">
                  <path d="M3 10s2.5-5 7-5 7 5 7 5-2.5 5-7 5-7-5-7-5Z" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round" />
                  <circle cx="10" cy="10" r="2.2" fill="none" stroke="currentColor" stroke-width="1.5" />
                </svg>
                {{ exploring ? '只读探查中…' : '执行只读探查' }}
              </button>
              <button
                type="button"
                class="btn"
                :disabled="profileLoading"
                @click="refreshProfiles"
              >
                刷新快照
              </button>
            </section>

            <p class="readonly-note">
              <svg viewBox="0 0 20 20" aria-hidden="true">
                <path d="M6 9V7a4 4 0 0 1 8 0v2m-9 0h10v7H5V9Z" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round" />
              </svg>
              会话级 <code>SET SESSION TRANSACTION READ ONLY</code> · 5 秒超时 ·
              仅 <code>LIMIT 10</code> 采样 · 写入前完成手机号 / 身份证 / 邮箱 / 姓名等 PII 脱敏
            </p>

            <div v-if="exploreError" class="alert alert-danger">
              <svg viewBox="0 0 20 20" aria-hidden="true">
                <path d="M10 6v5m0 3h.01M10 2.5 18 17H2L10 2.5Z" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" />
              </svg>
              <span>{{ exploreError }}</span>
            </div>

            <div v-if="profileLoading" class="profile-loading">
              <span class="test-spinner" />
              正在加载已持久化的脱敏元数据快照…
            </div>

            <div v-else-if="profiles.length === 0" class="card empty-state explorer-empty">
              <span class="empty-glyph">
                <svg viewBox="0 0 24 24" aria-hidden="true">
                  <path d="M4 5h16v14H4zM8 9h8M8 13h5" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" />
                </svg>
              </span>
              <strong>尚未生成元数据快照</strong>
              <p>
                点击“执行只读探查”触发一次安全探查。后端会开启只读事务、限制 5 秒超时，
                并将采样结果脱敏后写入 <code class="code-inline">metadata_profiles</code>。
              </p>
              <button
                v-if="canExplore"
                type="button"
                class="btn btn-primary"
                :disabled="exploring"
                @click="runExplore"
              >
                立即执行只读探查
              </button>
            </div>

            <template v-else>
              <div class="profile-selector" role="group" aria-label="元数据快照列表">
                <button
                  v-for="profile in profiles"
                  :key="profile.id"
                  type="button"
                  class="profile-chip"
                  :class="{ active: profile.id === activeProfileId }"
                  @click="selectProfile(profile)"
                >
                  <strong>{{ profile.table_name }}</strong>
                  <span>
                    {{ profile.pii_columns.length }} PII ·
                    {{
                      profile.approx_row_count === null
                        ? '行数未知'
                        : `${formatNumber(profile.approx_row_count)} 行`
                    }}
                  </span>
                </button>
              </div>

              <template v-if="activeProfile">
                <div class="profile-tabs" role="tablist" aria-label="元数据视图">
                  <button
                    type="button"
                    role="tab"
                    :aria-selected="activeTab === 'schema'"
                    :class="{ active: activeTab === 'schema' }"
                    @click="activeTab = 'schema'"
                  >
                    字段 Schema
                    <span>{{ activeColumns.length }}</span>
                  </button>
                  <button
                    type="button"
                    role="tab"
                    :aria-selected="activeTab === 'stats'"
                    :class="{ active: activeTab === 'stats' }"
                    @click="activeTab = 'stats'"
                  >
                    统计信息
                    <span>{{ activeProfile.pii_columns.length }}</span>
                  </button>
                  <button
                    type="button"
                    role="tab"
                    :aria-selected="activeTab === 'samples'"
                    :class="{ active: activeTab === 'samples' }"
                    @click="activeTab = 'samples'"
                  >
                    脱敏样本
                    <span>{{ activeProfile.masked_samples.length }}</span>
                  </button>
                  <span class="profile-explored">
                    探查于 {{ formatDateTime(activeProfile.explored_at) }}
                  </span>
                </div>

                <!-- Schema Tab -->
                <section v-if="activeTab === 'schema'" class="tab-panel">
                  <div class="data-table-wrap">
                    <table class="data-table schema-table">
                      <thead>
                        <tr>
                          <th>列名</th>
                          <th>数据类型</th>
                          <th>可空</th>
                          <th>主键</th>
                          <th>PII 敏感标签</th>
                          <th>敏感级</th>
                        </tr>
                      </thead>
                      <tbody>
                        <tr v-for="column in activeColumns" :key="column.name">
                          <td>
                            <code class="column-name">{{ column.name }}</code>
                          </td>
                          <td><span class="data-type">{{ column.data_type }}</span></td>
                          <td>
                            <span class="badge badge-slate">{{ column.nullable ? 'YES' : 'NO' }}</span>
                          </td>
                          <td>
                            <span v-if="primaryKeySet.has(column.name)" class="badge badge-amber">
                              PK
                            </span>
                            <span v-else class="muted">—</span>
                          </td>
                          <td>
                            <span
                              v-if="piiFor(column.name)"
                              class="badge"
                              :class="piiBadgeFor(column.name)"
                            >
                              {{ piiLabelFor(column.name) }} ·
                              {{ piiMethodFor(column.name) }}
                            </span>
                            <span v-else class="muted">—</span>
                          </td>
                          <td>
                            <span
                              v-if="piiFor(column.name)"
                              class="badge"
                              :class="piiSensitivityBadgeFor(column.name)"
                            >
                              {{ piiSensitivityLabelFor(column.name) }}
                            </span>
                            <span v-else class="muted">—</span>
                          </td>
                        </tr>
                        <tr v-if="activeColumns.length === 0">
                          <td colspan="6" class="table-empty">
                            该快照未记录字段级 Schema
                          </td>
                        </tr>
                      </tbody>
                    </table>
                  </div>
                  <div class="schema-foot">
                    <span>
                      主键
                      <code v-if="primaryKeySet.size > 0">
                        {{ Array.from(primaryKeySet).join(', ') }}
                      </code>
                      <span v-else class="muted">未声明</span>
                    </span>
                    <span v-if="activeSensitivity">
                      整表推断分级
                      <span class="badge" :class="sensitivityMeta(activeSensitivity).badge">
                        {{ sensitivityMeta(activeSensitivity).label }}
                      </span>
                    </span>
                  </div>
                </section>

                <!-- Stats Tab -->
                <section v-else-if="activeTab === 'stats'" class="tab-panel">
                  <div class="stats-grid">
                    <div class="stat-card">
                      <span>近似行数</span>
                      <strong>{{ formatNumber(activeProfile.approx_row_count) }}</strong>
                      <small>来自系统表估算，不执行无界 COUNT(*)</small>
                    </div>
                    <div class="stat-card">
                      <span>近似字节数</span>
                      <strong>{{ formatBytes(activeProfile.approx_bytes) }}</strong>
                      <small>系统表统计值，仅用于容量评估</small>
                    </div>
                    <div class="stat-card">
                      <span>PII 敏感列</span>
                      <strong>{{ activeProfile.pii_columns.length }}</strong>
                      <small>字段名语义 + 样本值正则双识别</small>
                    </div>
                    <div class="stat-card">
                      <span>整表敏感分级</span>
                      <strong>
                        {{
                          activeSensitivity
                            ? sensitivityMeta(activeSensitivity).label
                            : '未推断'
                        }}
                      </strong>
                      <small>取所有 PII 列中的最高等级</small>
                    </div>
                  </div>

                  <div class="pii-panel card">
                    <div class="pii-panel-head">
                      <h3>PII 敏感列明细</h3>
                      <span class="badge badge-outline">
                        {{ activeProfile.pii_columns.length }} 列
                      </span>
                    </div>
                    <ul v-if="activeProfile.pii_columns.length > 0" class="pii-list">
                      <li
                        v-for="column in activeProfile.pii_columns"
                        :key="column.column_name"
                      >
                        <code class="column-name">{{ column.column_name }}</code>
                        <span class="badge" :class="piiMeta(column.pii_type).badge">
                          {{ piiMeta(column.pii_type).label }}
                        </span>
                        <span class="pii-method">
                          识别方式：{{ methodLabel(column.detection_method) }}
                        </span>
                        <span
                          class="badge"
                          :class="sensitivityMeta(column.sensitivity_level).badge"
                        >
                          {{ sensitivityMeta(column.sensitivity_level).label }}
                        </span>
                      </li>
                    </ul>
                    <p v-else class="pii-empty">
                      未识别到 PII 敏感列；该表按 L2_INTERNAL 处理。样本仍会经过 JSON 安全归一。
                    </p>
                  </div>
                </section>

                <!-- Samples Tab -->
                <section v-else class="tab-panel">
                  <div class="sample-note">
                    <span class="sample-legend">
                      <mark class="masked">138****5678</mark>
                      黄色高亮为已脱敏值
                    </span>
                    <span>
                      仅展示 <code>LIMIT 10</code> 采样行；凭据类列已整列剔除，不可反推原文。
                    </span>
                  </div>

                  <div v-if="activeProfile.masked_samples.length > 0" class="data-table-wrap">
                    <table class="data-table sample-table">
                      <thead>
                        <tr>
                          <th v-for="column in sampleColumns" :key="column">
                            <span class="sample-th">
                              <code>{{ column }}</code>
                              <span
                                v-if="piiFor(column)"
                                class="badge"
                                :class="piiBadgeFor(column)"
                              >
                                {{ piiLabelFor(column) }}
                              </span>
                            </span>
                          </th>
                        </tr>
                      </thead>
                      <tbody>
                        <tr
                          v-for="(row, rowIndex) in activeProfile.masked_samples"
                          :key="rowIndex"
                        >
                          <td
                            v-for="column in sampleColumns"
                            :key="column"
                            :class="{
                              'cell-masked': isMasked(row[column]),
                              'cell-null': row[column] === null || row[column] === undefined,
                            }"
                          >
                            <mark v-if="isMasked(row[column])" class="masked">
                              {{ displayCell(row[column]) }}
                            </mark>
                            <span
                              v-else-if="row[column] === null || row[column] === undefined"
                              class="null-token"
                            >
                              NULL
                            </span>
                            <span v-else>{{ displayCell(row[column]) }}</span>
                          </td>
                        </tr>
                      </tbody>
                    </table>
                  </div>
                  <div v-else class="card empty-state sample-empty">
                    <strong>本次采样为空</strong>
                    <p>目标表可能无数据，或当前只读账号无 SELECT 权限。</p>
                  </div>
                </section>
              </template>
            </template>
          </div>

          <footer class="ds-drawer-foot">
            <span class="drawer-foot-note">
              共 {{ profiles.length }} 份快照 · 仅展示脱敏元数据与掩码样本
            </span>
            <div class="drawer-foot-actions">
              <button type="button" class="btn" @click="closeExplorer">关闭</button>
            </div>
          </footer>
        </aside>
      </div>
    </Teleport>
  </div>
</template>

<style scoped>
.datasource-view {
  display: flex;
  flex-direction: column;
  gap: 14px;
}

/* ------------------------------------------------------------------ hero */
.view-hero {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 22px;
  padding: 20px 22px;
  background: linear-gradient(120deg, #ffffff 0%, #fbfbff 55%, #f4f5ff 100%);
}

.view-hero-main {
  max-width: 840px;
}

.view-hero h2 {
  margin: 0 0 5px;
  font-size: 20px;
  font-weight: 800;
  letter-spacing: -0.02em;
  color: var(--ink-900);
}

.view-hero-sub {
  margin: 0;
  font-size: 12px;
  line-height: 1.65;
  color: var(--slate-600);
}

.hero-badges {
  display: flex;
  flex-wrap: wrap;
  gap: 5px;
  margin-top: 11px;
}

.hero-badges .badge svg {
  width: 11px;
  height: 11px;
}

.view-hero-actions {
  display: flex;
  align-items: center;
  gap: 8px;
  flex: none;
  padding-top: 4px;
}

/* --------------------------------------------------------------- notices */
.notice-banner {
  display: flex;
  align-items: flex-start;
  gap: 9px;
  padding: 10px 13px;
  border-radius: 11px;
  border: 1px solid transparent;
  font-size: 11.5px;
  animation: ds-fade-in 0.2s ease;
}

.notice-banner svg {
  width: 16px;
  height: 16px;
  flex: none;
  margin-top: 1px;
}

.notice-banner div {
  min-width: 0;
  flex: 1;
}

.notice-banner strong {
  display: block;
  font-size: 12px;
}

.notice-banner p {
  margin: 1px 0 0;
  line-height: 1.5;
}

.notice-banner button {
  border: none;
  background: transparent;
  color: inherit;
  font-size: 17px;
  line-height: 1;
  cursor: pointer;
  padding: 0 2px;
  opacity: 0.6;
}

.notice-success {
  background: #ecfdf5;
  border-color: #a7f3d0;
  color: #047857;
}

.notice-info {
  background: #eff6ff;
  border-color: #bfdbfe;
  color: #1d4ed8;
}

.notice-danger {
  background: #fef2f2;
  border-color: #fecaca;
  color: #b91c1c;
}

.role-hint {
  align-items: center;
}

.role-hint svg,
.alert svg {
  width: 15px;
  height: 15px;
  flex: none;
}

.inline-retry {
  margin-left: 8px;
  border: none;
  background: transparent;
  color: inherit;
  font-size: 11px;
  font-weight: 800;
  text-decoration: underline;
  cursor: pointer;
}

/* ------------------------------------------------------------- asset strip */
.asset-strip {
  display: flex;
  align-items: center;
  gap: 18px;
  flex-wrap: wrap;
  padding: 13px 18px;
}

.asset-stat {
  display: flex;
  flex-direction: column;
  line-height: 1.3;
}

.asset-label {
  font-size: 9.5px;
  font-weight: 700;
  letter-spacing: 0.08em;
  text-transform: uppercase;
  color: var(--slate-400);
}

.asset-stat strong {
  font-size: 20px;
  font-weight: 800;
  letter-spacing: -0.02em;
  color: var(--ink-900);
  font-variant-numeric: tabular-nums;
}

.asset-stat strong.sensitive-value {
  color: var(--amber);
}

.asset-stat small {
  font-size: 9.5px;
  color: var(--slate-500);
}

.asset-divider {
  width: 1px;
  height: 34px;
  background: var(--slate-200);
}

.asset-env-list {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}

.env-pill {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 3px 8px;
  border: 1px solid var(--slate-200);
  border-radius: 7px;
  background: var(--slate-50);
}

.env-name {
  font-size: 9.5px;
  font-weight: 700;
  color: var(--slate-500);
}

.env-pill strong {
  font-size: 12px;
  color: var(--ink-800);
  font-variant-numeric: tabular-nums;
}

.asset-security {
  display: flex;
  align-items: center;
  gap: 6px;
  margin-left: auto;
  padding: 5px 10px;
  border-radius: 999px;
  background: #ecfdf5;
  border: 1px solid #d1fae5;
  color: #047857;
  font-size: 10px;
  font-weight: 600;
}

.asset-security svg {
  width: 13px;
  height: 13px;
  flex: none;
}

/* ---------------------------------------------------------------- toolbar */
.toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  padding: 10px 12px;
}

.filter-chips {
  display: flex;
  align-items: center;
  gap: 4px;
  flex-wrap: wrap;
}

.filter-chip {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 5px 9px;
  border: 1px solid transparent;
  border-radius: 999px;
  background: transparent;
  color: var(--slate-600);
  font-size: 10.5px;
  font-weight: 600;
  cursor: pointer;
  transition:
    background 0.15s ease,
    color 0.15s ease,
    border-color 0.15s ease;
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
  font-size: 9.5px;
  font-weight: 700;
  color: var(--slate-400);
  font-variant-numeric: tabular-nums;
}

.filter-chip.active span {
  color: var(--brand-600);
}

.filter-dot {
  width: 5px;
  height: 5px;
  border-radius: 50%;
}

.search-box {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 260px;
  flex: 0 1 340px;
  padding: 0 10px;
  border: 1px solid var(--slate-200);
  border-radius: 9px;
  background: var(--slate-50);
}

.search-box:focus-within {
  border-color: #a5b4fc;
  background: #fff;
  box-shadow: 0 0 0 3px rgba(79, 70, 229, 0.1);
}

.search-box svg {
  width: 14px;
  height: 14px;
  color: var(--slate-400);
  flex: none;
}

.search-box input {
  width: 100%;
  border: none;
  outline: none;
  background: transparent;
  padding: 8px 0;
  font-size: 11.5px;
  color: var(--ink-700);
}

.search-box input::placeholder {
  color: var(--slate-400);
}

/* -------------------------------------------------------------- ds cards */
.ds-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px;
}

.ds-skeleton {
  display: flex;
  flex-direction: column;
  padding: 18px;
  min-height: 220px;
}

.ds-card {
  display: flex;
  flex-direction: column;
  padding: 15px 16px 13px;
  transition:
    border-color 0.16s ease,
    box-shadow 0.16s ease;
}

.ds-card:hover {
  border-color: #d9def2;
  box-shadow: var(--shadow-md);
}

.ds-card-head {
  display: flex;
  align-items: flex-start;
  gap: 10px;
}

.ds-type-badge {
  display: grid;
  place-items: center;
  width: 38px;
  height: 38px;
  border-radius: 11px;
  font-size: 11px;
  font-weight: 800;
  letter-spacing: 0.02em;
  flex: none;
}

.ds-title {
  min-width: 0;
  flex: 1;
}

.ds-title h3 {
  margin: 1px 0 4px;
  font-size: 14px;
  font-weight: 800;
  letter-spacing: -0.01em;
  color: var(--ink-900);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.ds-tags {
  display: flex;
  flex-wrap: wrap;
  gap: 4px;
}

.ds-facts {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 7px 14px;
  margin: 13px 0 0;
  padding: 11px 0 0;
  border-top: 1px dashed var(--slate-200);
}

.ds-facts div {
  min-width: 0;
}

.ds-facts dt {
  font-size: 9px;
  font-weight: 700;
  letter-spacing: 0.06em;
  text-transform: uppercase;
  color: var(--slate-400);
}

.ds-facts dd {
  margin: 2px 0 0;
  font-size: 11px;
  color: var(--ink-700);
  word-break: break-all;
}

.ds-facts dd code {
  font-family: var(--font-mono);
  font-size: 10.5px;
}

.ds-port {
  color: var(--slate-500);
  font-family: var(--font-mono);
  font-size: 10.5px;
}

.secret-block {
  margin-top: 11px;
  padding: 9px 10px;
  border: 1px solid #e0e7ff;
  border-radius: 10px;
  background: linear-gradient(120deg, #f8faff, #f5f3ff);
}

.secret-block-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.secret-label {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  font-size: 9.5px;
  font-weight: 800;
  letter-spacing: 0.05em;
  text-transform: uppercase;
  color: var(--brand-600);
}

.secret-label svg {
  width: 12px;
  height: 12px;
}

.secret-value {
  display: flex;
  align-items: center;
  gap: 6px;
  margin-top: 5px;
}

.secret-value .secret-uri {
  flex: 1;
  min-width: 0;
  padding: 3px 6px;
  background: #fff;
  border: 1px solid #e0e7ff;
  font-size: 10px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.copy-button {
  flex: none;
  border: 1px solid #dbe2ff;
  border-radius: 6px;
  background: #fff;
  color: var(--brand-600);
  font-size: 9.5px;
  font-weight: 700;
  padding: 2px 7px;
  cursor: pointer;
}

.copy-button:hover {
  background: var(--brand-soft);
}

.secret-foot {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
  margin-top: 6px;
  font-size: 9px;
  color: var(--slate-500);
}

.mask-hint {
  font-family: var(--font-mono);
  color: var(--slate-600);
  letter-spacing: 0.06em;
}

/* ----------------------------------------------------------- test panel */
.test-panel {
  margin-top: 10px;
  padding: 8px 10px;
  border: 1px solid var(--slate-200);
  border-radius: 9px;
  background: var(--slate-50);
  animation: ds-fade-in 0.18s ease;
}

.test-panel.is-ok {
  border-color: #bbf7d0;
  background: #f0fdf4;
}

.test-panel.is-fail {
  border-color: #fecaca;
  background: #fef2f2;
}

.test-loading {
  display: flex;
  align-items: center;
  gap: 7px;
  font-size: 10px;
  color: var(--slate-600);
}

.test-spinner {
  width: 11px;
  height: 11px;
  border: 2px solid #c7d2fe;
  border-top-color: var(--brand);
  border-radius: 50%;
  animation: spin 0.8s linear infinite;
  flex: none;
}

.test-spinner.light {
  border-color: rgba(255, 255, 255, 0.45);
  border-top-color: #fff;
}

.test-line {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}

.test-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: var(--red);
  flex: none;
}

.test-dot.ok {
  background: #22c55e;
  box-shadow: 0 0 0 3px rgba(34, 197, 94, 0.16);
}

.test-line strong {
  font-size: 10.5px;
  color: var(--ink-800);
}

.test-latency {
  font-family: var(--font-mono);
  font-size: 10px;
  color: var(--slate-600);
  background: #fff;
  border: 1px solid var(--slate-200);
  border-radius: 4px;
  padding: 0 4px;
}

.test-meta {
  margin: 3px 0 0;
  font-size: 9px;
  color: var(--slate-500);
}

.test-meta code {
  font-size: 9px;
  color: var(--slate-600);
}

.test-error {
  margin: 3px 0 0;
  font-size: 9.5px;
  color: #b91c1c;
  line-height: 1.45;
}

.ds-actions {
  display: flex;
  align-items: center;
  gap: 5px;
  flex-wrap: wrap;
  margin-top: auto;
  padding-top: 11px;
}

.ds-actions .btn svg {
  width: 12px;
  height: 12px;
}

.ds-actions .btn:last-child {
  margin-left: auto;
}

/* -------------------------------------------------------------- drawers */
.ds-backdrop {
  position: fixed;
  inset: 0;
  z-index: 90;
  display: flex;
  justify-content: flex-end;
  background: rgba(15, 23, 42, 0.46);
  backdrop-filter: blur(3px);
  animation: ds-fade-in 0.16s ease;
}

.ds-drawer {
  display: flex;
  flex-direction: column;
  width: min(560px, 100%);
  height: 100%;
  background: var(--surface);
  box-shadow: -24px 0 70px -30px rgba(15, 23, 42, 0.5);
  animation: ds-slide-in 0.24s cubic-bezier(0.2, 0.8, 0.2, 1);
}

.ds-drawer-wide {
  width: min(1020px, 100%);
}

.ds-drawer-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 14px;
  padding: 17px 20px 13px;
  border-bottom: 1px solid var(--border);
  background: linear-gradient(120deg, #fff, #fafbff);
}

.ds-drawer-head h2 {
  margin: 2px 0 2px;
  font-size: 17px;
  font-weight: 800;
  letter-spacing: -0.02em;
  color: var(--ink-900);
}

.ds-drawer-sub {
  margin: 0;
  font-size: 10.5px;
  color: var(--slate-500);
  line-height: 1.5;
}

.ds-drawer-sub code {
  font-size: 10px;
}

.icon-button {
  display: grid;
  place-items: center;
  width: 28px;
  height: 28px;
  flex: none;
  border: 1px solid var(--slate-200);
  border-radius: 8px;
  background: #fff;
  color: var(--slate-500);
  font-size: 17px;
  line-height: 1;
  cursor: pointer;
}

.icon-button:hover {
  background: var(--slate-100);
  color: var(--ink-700);
}

.icon-button:disabled {
  opacity: 0.4;
  cursor: not-allowed;
}

.ds-drawer-body {
  flex: 1;
  overflow-y: auto;
  padding: 16px 20px 22px;
}

.ds-drawer-foot {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 11px 20px;
  border-top: 1px solid var(--border);
  background: var(--slate-50);
}

.drawer-foot-note {
  font-size: 9.5px;
  color: var(--slate-500);
}

.drawer-foot-actions {
  display: flex;
  align-items: center;
  gap: 7px;
}

/* --------------------------------------------------------------- create */
.create-form {
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.form-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px;
}

.span-2 {
  grid-column: span 2;
}

.fake-label {
  font-size: 11px;
  font-weight: 700;
  color: var(--slate-600);
}

.type-hint {
  display: flex;
  align-items: center;
  gap: 6px;
  min-height: 34px;
  padding: 5px 8px;
  border-radius: 8px;
  background: var(--slate-50);
  border: 1px dashed var(--slate-200);
  font-size: 9.5px;
  line-height: 1.45;
  color: var(--slate-500);
}

.secret-input-row {
  display: flex;
  align-items: center;
  gap: 6px;
}

.secret-input-row .input {
  flex: 1;
}

.security-callout {
  display: flex;
  align-items: flex-start;
  gap: 9px;
  padding: 10px 12px;
  border: 1px solid #d1fae5;
  border-radius: 10px;
  background: #f0fdfa;
}

.security-callout svg {
  width: 17px;
  height: 17px;
  color: #0f766e;
  flex: none;
  margin-top: 1px;
}

.security-callout strong {
  font-size: 11px;
  color: #0f766e;
}

.security-callout p {
  margin: 2px 0 0;
  font-size: 10px;
  line-height: 1.55;
  color: #115e59;
}

.security-callout code {
  font-size: 9.5px;
  background: rgba(13, 148, 136, 0.1);
  padding: 0 3px;
  border-radius: 3px;
}

/* -------------------------------------------------------------- explorer */
.explorer-title {
  display: flex;
  align-items: flex-start;
  gap: 10px;
  min-width: 0;
}

.explorer-body {
  display: flex;
  flex-direction: column;
  gap: 11px;
}

.explorer-secret {
  display: flex;
  align-items: center;
  gap: 7px;
  flex-wrap: wrap;
  padding: 9px 11px;
  border: 1px solid #e0e7ff;
  border-radius: 10px;
  background: linear-gradient(120deg, #f8faff, #f5f3ff);
}

.explorer-secret .secret-uri {
  flex: 1;
  min-width: 180px;
  font-size: 10px;
  background: #fff;
  border: 1px solid #e0e7ff;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.explore-toolbar {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
  padding: 9px 10px;
  background: var(--slate-50);
}

.scope-switch {
  display: inline-flex;
  padding: 2px;
  border: 1px solid var(--slate-200);
  border-radius: 8px;
  background: #fff;
}

.scope-switch button {
  border: none;
  background: transparent;
  color: var(--slate-500);
  font-size: 10.5px;
  font-weight: 700;
  padding: 4px 10px;
  border-radius: 6px;
  cursor: pointer;
}

.scope-switch button.active {
  background: var(--brand-soft);
  color: var(--brand-600);
}

.scope-input {
  flex: 1 1 220px;
  min-width: 160px;
  max-width: 340px;
  padding: 6px 9px;
  font-size: 11px;
}

.readonly-note {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
  margin: 0;
  padding: 0 2px;
  font-size: 9.5px;
  line-height: 1.55;
  color: var(--slate-500);
}

.readonly-note svg {
  width: 12px;
  height: 12px;
  flex: none;
  color: #0f766e;
}

.readonly-note code {
  font-size: 9px;
  background: var(--slate-100);
  padding: 0 3px;
  border-radius: 3px;
  color: var(--ink-700);
}

.profile-loading {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 24px;
  justify-content: center;
  font-size: 11px;
  color: var(--slate-500);
}

.explorer-empty {
  border: 1px dashed var(--slate-300);
  box-shadow: none;
}

.profile-selector {
  display: flex;
  gap: 6px;
  overflow-x: auto;
  padding-bottom: 2px;
}

.profile-chip {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 1px;
  min-width: 136px;
  padding: 7px 10px;
  border: 1px solid var(--slate-200);
  border-radius: 9px;
  background: #fff;
  cursor: pointer;
  text-align: left;
  transition:
    border-color 0.15s ease,
    background 0.15s ease;
}

.profile-chip:hover {
  border-color: #c7d2fe;
}

.profile-chip.active {
  border-color: var(--brand);
  background: #fafaff;
  box-shadow: 0 5px 14px -10px rgba(79, 70, 229, 0.6);
}

.profile-chip strong {
  font-size: 11px;
  color: var(--ink-800);
  font-family: var(--font-mono);
  white-space: nowrap;
}

.profile-chip span {
  font-size: 9px;
  color: var(--slate-500);
  white-space: nowrap;
}

.profile-tabs {
  display: flex;
  align-items: center;
  gap: 4px;
  border-bottom: 1px solid var(--border);
  padding-bottom: 0;
  flex-wrap: wrap;
}

.profile-tabs button {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  border: none;
  border-bottom: 2px solid transparent;
  background: transparent;
  color: var(--slate-500);
  font-size: 11px;
  font-weight: 700;
  padding: 7px 10px 8px;
  cursor: pointer;
}

.profile-tabs button span {
  font-size: 9px;
  font-weight: 700;
  color: var(--slate-400);
  background: var(--slate-100);
  border-radius: 999px;
  padding: 0 5px;
}

.profile-tabs button.active {
  color: var(--brand-600);
  border-bottom-color: var(--brand);
}

.profile-tabs button.active span {
  color: var(--brand-600);
  background: var(--brand-soft);
}

.profile-explored {
  margin-left: auto;
  font-size: 9px;
  color: var(--slate-400);
  font-family: var(--font-mono);
}

.tab-panel {
  display: flex;
  flex-direction: column;
  gap: 10px;
  animation: ds-fade-in 0.16s ease;
}

.schema-table .column-name {
  font-size: 10.5px;
  font-weight: 600;
  color: var(--ink-800);
  background: var(--slate-50);
  border: 1px solid var(--slate-200);
  border-radius: 4px;
  padding: 0 4px;
}

.data-type {
  font-family: var(--font-mono);
  font-size: 9.5px;
  color: var(--slate-600);
  text-transform: lowercase;
}

.muted {
  color: var(--slate-300);
}

.table-empty {
  text-align: center;
  padding: 24px !important;
  font-size: 11px;
  color: var(--slate-400);
}

.schema-foot {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
  font-size: 9.5px;
  color: var(--slate-500);
}

.schema-foot code {
  font-size: 9.5px;
  color: var(--brand-600);
}

.stats-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 8px;
}

.stat-card {
  display: flex;
  flex-direction: column;
  gap: 2px;
  padding: 10px 11px;
  border: 1px solid var(--border);
  border-radius: 10px;
  background: var(--slate-50);
}

.stat-card span {
  font-size: 9px;
  font-weight: 700;
  letter-spacing: 0.04em;
  text-transform: uppercase;
  color: var(--slate-500);
}

.stat-card strong {
  font-size: 16px;
  font-weight: 800;
  color: var(--ink-900);
  font-variant-numeric: tabular-nums;
}

.stat-card small {
  font-size: 8.5px;
  line-height: 1.4;
  color: var(--slate-400);
}

.pii-panel {
  padding: 11px 12px;
  box-shadow: none;
}

.pii-panel-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.pii-panel-head h3 {
  margin: 0;
  font-size: 11px;
  font-weight: 800;
  color: var(--ink-900);
}

.pii-list {
  display: flex;
  flex-direction: column;
  gap: 5px;
  margin: 9px 0 0;
  padding: 0;
  list-style: none;
}

.pii-list li {
  display: flex;
  align-items: center;
  gap: 7px;
  flex-wrap: wrap;
  padding: 5px 7px;
  border-radius: 7px;
  background: var(--slate-50);
}

.pii-method {
  font-size: 9px;
  color: var(--slate-500);
}

.pii-list li > .badge:last-child {
  margin-left: auto;
}

.pii-empty {
  margin: 9px 0 0;
  font-size: 10px;
  line-height: 1.5;
  color: var(--slate-500);
}

.sample-note {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
  padding: 7px 10px;
  border: 1px dashed #fde68a;
  border-radius: 8px;
  background: #fffbeb;
  font-size: 9.5px;
  color: #92400e;
}

.sample-legend {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  font-weight: 700;
}

.sample-table {
  min-width: 100%;
  width: max-content;
}

.sample-table th {
  position: sticky;
  top: 0;
  z-index: 1;
  background: var(--slate-50);
}

.sample-th {
  display: flex;
  align-items: center;
  gap: 4px;
  white-space: nowrap;
}

.sample-th code {
  font-size: 9.5px;
  text-transform: none;
  letter-spacing: 0;
  color: var(--ink-700);
}

.sample-table td {
  font-size: 10.5px;
  max-width: 220px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.cell-masked {
  background: #fffbeb !important;
}

.cell-null {
  background: var(--slate-50) !important;
}

.null-token {
  font-family: var(--font-mono);
  font-size: 9px;
  color: var(--slate-400);
  background: var(--slate-100);
  border-radius: 3px;
  padding: 0 4px;
}

.sample-empty {
  padding: 28px 16px;
  box-shadow: none;
}

/* ------------------------------------------------------------- responsive */
@media (max-width: 1280px) {
  .ds-grid {
    grid-template-columns: 1fr;
  }

  .asset-security {
    margin-left: 0;
  }
}

@media (max-width: 980px) {
  .stats-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }

  .view-hero {
    flex-direction: column;
    gap: 12px;
  }

  .view-hero-actions {
    width: 100%;
  }
}

@media (max-width: 720px) {
  .form-grid {
    grid-template-columns: 1fr;
  }

  .span-2 {
    grid-column: span 1;
  }

  .ds-facts {
    grid-template-columns: 1fr;
  }

  .stats-grid {
    grid-template-columns: 1fr;
  }

  .asset-divider {
    display: none;
  }

  .asset-strip {
    gap: 12px;
  }

  .search-box {
    flex: 1 1 100%;
    min-width: 0;
  }

  .ds-drawer-head,
  .ds-drawer-body,
  .ds-drawer-foot {
    padding-left: 14px;
    padding-right: 14px;
  }

  .profile-explored {
    margin-left: 0;
  }
}

@keyframes ds-fade-in {
  from {
    opacity: 0;
  }
  to {
    opacity: 1;
  }
}

@keyframes ds-slide-in {
  from {
    transform: translateX(24px);
    opacity: 0.6;
  }
  to {
    transform: translateX(0);
    opacity: 1;
  }
}

@keyframes spin {
  to {
    transform: rotate(360deg);
  }
}
</style>
