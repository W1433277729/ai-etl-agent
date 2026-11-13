import { fileURLToPath, URL } from 'node:url'

import vue from '@vitejs/plugin-vue'
import { defineConfig, loadEnv } from 'vite'

// 开发期把 /api 反向代理到 FastAPI 控制面（默认 127.0.0.1:8000）。
// 生产构建由同源网关 / Ingress 转发，前端始终使用相对路径，避免跨域与硬编码地址。
export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), '')
  const proxyTarget = env.VITE_API_PROXY_TARGET || 'http://127.0.0.1:8000'

  return {
    plugins: [vue()],
    resolve: {
      alias: {
        '@': fileURLToPath(new URL('./src', import.meta.url)),
      },
    },
    server: {
      host: '0.0.0.0',
      port: 5173,
      proxy: {
        '/api': {
          target: proxyTarget,
          changeOrigin: true,
        },
        '/healthz': {
          target: proxyTarget,
          changeOrigin: true,
        },
      },
    },
    preview: {
      host: '0.0.0.0',
      port: 4173,
      // 让 `npm run preview` 也能直接代理到 FastAPI，便于验收构建产物。
      proxy: {
        '/api': {
          target: proxyTarget,
          changeOrigin: true,
        },
        '/healthz': {
          target: proxyTarget,
          changeOrigin: true,
        },
      },
    },
    build: {
      target: 'es2022',
      sourcemap: false,
      // Monaco Editor 是较大的按需加载依赖；单 chunk 约 2.9MB，属于已知体积。
      chunkSizeWarningLimit: 3200,
    },
  }
})
