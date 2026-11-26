import type { CSSProperties } from 'vue'
import type {
  DataSourceStatus,
  DataSourceType,
  Environment,
  PiiDetectionMethod,
  PiiType,
  SensitivityLevel,
} from '@/api/datasources'

export interface DatasourceTypeMeta {
  label: string
  short: string
  color: string
  soft: string
  hint: string
}

export const DATASOURCE_TYPE_META: Record<DataSourceType, DatasourceTypeMeta> = {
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
  DORIS: {
    label: 'Apache Doris',
    short: 'DO',
    color: '#0f766e',
    soft: '#ccfbf1',
    hint: 'MPP 分析型数据库 · 影子表与原子 Swap 目标端',
  },
  CSV: {
    label: 'CSV 文件',
    short: 'CSV',
    color: '#15803d',
    soft: '#dcfce7',
    hint: '文件型数据源 · 受管沙箱目录路径与采样行数探查',
  },
  PARQUET: {
    label: 'Parquet 文件',
    short: 'PQ',
    color: '#6d28d9',
    soft: '#f3e8ff',
    hint: '列式文件数据源 · 读取 Footer Schema 与统计信息',
  },
}

export const DEFAULT_DATASOURCE_PORTS: Record<DataSourceType, number> = {
  MYSQL: 3306,
  POSTGRESQL: 5432,
  DORIS: 9030,
  CSV: 1,
  PARQUET: 1,
}

export const ENVIRONMENT_META: Record<Environment, { label: string; badge: string }> = {
  DEV: { label: 'DEV 开发', badge: 'badge-slate' },
  STAGING: { label: 'STAGING 预发', badge: 'badge-amber' },
  PROD: { label: 'PROD 生产', badge: 'badge-brand' },
}

export const DATASOURCE_STATUS_META: Record<DataSourceStatus, { label: string; badge: string }> = {
  ACTIVE: { label: 'ACTIVE', badge: 'badge-green' },
  INACTIVE: { label: 'INACTIVE', badge: 'badge-slate' },
  ERROR: { label: 'ERROR', badge: 'badge-red' },
}

export const SENSITIVITY_META: Record<SensitivityLevel, { label: string; badge: string }> = {
  L1_PUBLIC: { label: 'L1 公开', badge: 'badge-green' },
  L2_INTERNAL: { label: 'L2 内部', badge: 'badge-slate' },
  L3_CONFIDENTIAL: { label: 'L3 机密', badge: 'badge-amber' },
  L4_RESTRICTED: { label: 'L4 严格', badge: 'badge-red' },
}

export const PII_META: Record<PiiType, { label: string; badge: string }> = {
  PHONE: { label: '手机号', badge: 'badge-amber' },
  ID_CARD: { label: '身份证', badge: 'badge-red' },
  EMAIL: { label: '邮箱', badge: 'badge-amber' },
  BANK_CARD: { label: '银行卡', badge: 'badge-red' },
  PERSON_NAME: { label: '姓名', badge: 'badge-amber' },
  ADDRESS: { label: '地址', badge: 'badge-amber' },
  CREDENTIAL: { label: '凭据', badge: 'badge-red' },
  UNKNOWN: { label: '敏感值', badge: 'badge-violet' },
}

export const FORBIDDEN_EXTRA_PARAM_KEYS = new Set([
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

export function isFileDatasource(type: DataSourceType): boolean {
  return type === 'CSV' || type === 'PARQUET'
}

export function datasourceTypeVisual(type: DataSourceType): CSSProperties {
  const meta = DATASOURCE_TYPE_META[type]
  return { background: meta.soft, color: meta.color }
}

export function databaseLabelFor(type: DataSourceType): string {
  return isFileDatasource(type) ? '目录 / 数据集' : '数据库'
}

export function hostLabelFor(type: DataSourceType): string {
  return isFileDatasource(type) ? '文件路径 / Host' : '主机地址'
}

export function piiMethodLabel(method: PiiDetectionMethod): string {
  if (method === 'COLUMN_NAME_SEMANTIC') return '字段名语义'
  if (method === 'VALUE_REGEX') return '值正则'
  return '双识别'
}

export function containsCredentialKey(value: unknown): string | null {
  if (!value || typeof value !== 'object') return null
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

const numberFormatter = new Intl.NumberFormat('zh-CN')

export function formatCount(value: number | null | undefined): string {
  if (value === null || value === undefined) return '—'
  return numberFormatter.format(value)
}

export function formatBytes(value: number | null | undefined): string {
  if (value === null || value === undefined) return '—'
  if (value < 1024) return `${value} B`
  const units = ['KB', 'MB', 'GB', 'TB']
  let size = value / 1024
  let unitIndex = 0
  while (size >= 1024 && unitIndex < units.length - 1) {
    size /= 1024
    unitIndex += 1
  }
  return `${size.toFixed(size >= 10 ? 0 : 1)} ${units[unitIndex]}`
}

export function formatDateTime(value: string | null | undefined): string {
  if (!value) return '—'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return value
  return date.toLocaleString('zh-CN', {
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  })
}
