import { apiClient } from '@/api/client'
import type { SensitivityLevel } from '@/api/client'

export type { SensitivityLevel }

/**
 * 数据源与资产管理 API。
 *
 * 契约来源：`backend/app/api/v1/datasources.py` 与 `backend/app/schemas/datasource.py`。
 * 所有响应均不含密码 / 密文 / nonce，只暴露受管 `secret_uri` 与固定掩码提示。
 */

// ---------------------------------------------------------------------------
// 枚举（与 backend/app/models/enums.py 逐值对齐）
// ---------------------------------------------------------------------------
export const DATASOURCE_TYPE_VALUES = [
  'MYSQL',
  'POSTGRESQL',
  'ORACLE',
  'DORIS',
  'CLICKHOUSE',
  'CSV',
  'JSON',
  'PARQUET',
  'EXCEL',
  'S3',
  'REST_API',
] as const
export type DataSourceType = (typeof DATASOURCE_TYPE_VALUES)[number]

export const ENVIRONMENT_VALUES = ['DEV', 'STAGING', 'PROD'] as const
export type Environment = (typeof ENVIRONMENT_VALUES)[number]

export const DATASOURCE_STATUS_VALUES = ['ACTIVE', 'INACTIVE', 'ERROR'] as const
export type DataSourceStatus = (typeof DATASOURCE_STATUS_VALUES)[number]

export const PII_TYPE_VALUES = [
  'PHONE',
  'ID_CARD',
  'EMAIL',
  'BANK_CARD',
  'PERSON_NAME',
  'ADDRESS',
  'CREDENTIAL',
  'UNKNOWN',
] as const
export type PiiType = (typeof PII_TYPE_VALUES)[number]

export const PII_DETECTION_METHOD_VALUES = [
  'COLUMN_NAME_SEMANTIC',
  'VALUE_REGEX',
  'BOTH',
] as const
export type PiiDetectionMethod = (typeof PII_DETECTION_METHOD_VALUES)[number]

// ---------------------------------------------------------------------------
// 数据源契约
// ---------------------------------------------------------------------------
export interface DataSource {
  id: string
  tenant_id: string
  name: string
  ds_type: DataSourceType
  environment: Environment
  host: string
  port: number
  database_name: string
  username: string
  /** `secret://tenant/{tenant_id}/ref/{secret_id}`，绝不含密文。 */
  secret_uri: string
  /** 固定由 `*` 组成的掩码，例如 `********`。 */
  masked_credential_hint: string
  extra_params: Record<string, unknown>
  sensitivity_level: SensitivityLevel
  status: DataSourceStatus
  created_at: string
  updated_at: string
}

export interface DataSourceListResponse {
  items: DataSource[]
  total: number
}

export interface DataSourceCreateRequest {
  name: string
  ds_type: DataSourceType
  environment: Environment
  host: string
  port: number
  database_name: string
  username: string
  /** 一次性明文密码：仅本次请求提交，前端绝不持久化或回显。 */
  raw_secret: string
  extra_params?: Record<string, unknown>
  sensitivity_level?: SensitivityLevel
}

// ---------------------------------------------------------------------------
// 只读连通性探测契约
// ---------------------------------------------------------------------------
export interface DataSourceUpdateRequest {
  name?: string
  host?: string
  port?: number
  database_name?: string
  username?: string
  raw_secret?: string
  extra_params?: Record<string, unknown>
  sensitivity_level?: SensitivityLevel
  status?: DataSourceStatus
}

export interface ConnectionTestResponse {
  reachable: boolean
  latency_ms: number
  readonly_enforced: boolean
  server_version: string
  error_message: string | null
}

// ---------------------------------------------------------------------------
// 元数据探查契约
// ---------------------------------------------------------------------------
export interface ColumnMeta {
  name: string
  data_type: string
  nullable: boolean
  is_primary_key: boolean
  ordinal_position: number | null
}

export interface PiiColumnInfo {
  column_name: string
  pii_type: PiiType
  detection_method: PiiDetectionMethod
  sensitivity_level: SensitivityLevel
}

/** `metadata_profiles.schema_snapshot` 的结构化投影（后端为 JSONB）。 */
export interface SchemaSnapshot {
  columns?: ColumnMeta[]
  primary_keys?: string[]
  inferred_sensitivity?: SensitivityLevel
}

export interface MetadataProfile {
  id: string
  datasource_id: string
  table_name: string
  schema_snapshot: SchemaSnapshot
  approx_row_count: number | null
  approx_bytes: number | null
  /** LIMIT 10 采样并在探查器内部完成不可逆 PII 脱敏。 */
  masked_samples: Record<string, unknown>[]
  pii_columns: PiiColumnInfo[]
  explored_at: string
}

export interface DataSourceExploreRequest {
  table_name?: string
  table_names?: string[]
}

// ---------------------------------------------------------------------------
// API 方法
// ---------------------------------------------------------------------------
export const datasourceApi = {
  async list(): Promise<DataSourceListResponse> {
    const { data } = await apiClient.get<DataSourceListResponse>('/datasources')
    return data
  },

  async create(payload: DataSourceCreateRequest): Promise<DataSource> {
    const { data } = await apiClient.post<DataSource>('/datasources', payload)
    return data
  },

  async update(
    datasourceId: string,
    payload: DataSourceUpdateRequest,
  ): Promise<DataSource> {
    const { data } = await apiClient.patch<DataSource>(
      `/datasources/${datasourceId}`,
      payload,
    )
    return data
  },

  async remove(datasourceId: string): Promise<void> {
    await apiClient.delete(`/datasources/${datasourceId}`)
  },

  async testConnection(datasourceId: string): Promise<ConnectionTestResponse> {
    const { data } = await apiClient.post<ConnectionTestResponse>(
      `/datasources/${datasourceId}/test-connection`,
    )
    return data
  },

  async explore(
    datasourceId: string,
    payload?: DataSourceExploreRequest,
  ): Promise<MetadataProfile[]> {
    const hasScope =
      payload !== undefined &&
      (payload.table_name !== undefined ||
        (payload.table_names !== undefined && payload.table_names.length > 0))
    const { data } = await apiClient.post<MetadataProfile[]>(
      `/datasources/${datasourceId}/explore`,
      hasScope ? payload : undefined,
    )
    return data
  },

  async listProfiles(datasourceId: string): Promise<MetadataProfile[]> {
    const { data } = await apiClient.get<MetadataProfile[]>(
      `/datasources/${datasourceId}/profiles`,
    )
    return data
  },
}
