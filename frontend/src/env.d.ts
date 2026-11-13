/// <reference types="vite/client" />

declare module '*.vue' {
  import type { DefineComponent } from 'vue'

  const component: DefineComponent<Record<string, unknown>, Record<string, unknown>, unknown>
  export default component
}

interface ImportMetaEnv {
  /** FastAPI 控制面基础地址；默认走同源 /api/v1。 */
  readonly VITE_API_BASE_URL?: string
  /** Vite 开发代理目标，仅开发期生效。 */
  readonly VITE_API_PROXY_TARGET?: string
}

interface ImportMeta {
  readonly env: ImportMetaEnv
}
