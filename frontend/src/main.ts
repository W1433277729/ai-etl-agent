import { createPinia } from 'pinia'
import { createApp } from 'vue'
import ElementPlus from 'element-plus'
import 'element-plus/dist/index.css'
import '@/styles/theme.css'
import '@/styles/layout.css'

import App from '@/App.vue'
import router from '@/router'
import { UNAUTHORIZED_EVENT } from '@/api/client'
import { useAuthStore } from '@/stores/authStore'
import { useProjectStore } from '@/stores/projectStore'

const app = createApp(App)
const pinia = createPinia()

app.use(pinia)
app.use(ElementPlus)
app.use(router)

app.config.errorHandler = (error, _instance, info) => {
  console.error(`[etl-agent] 未捕获异常（${info}）`, error)
}

window.addEventListener(UNAUTHORIZED_EVENT, () => {
  const auth = useAuthStore(pinia)
  const projects = useProjectStore(pinia)
  auth.logout()
  projects.reset()
  const current = router.currentRoute.value
  if (current.name === 'login') return
  void router.replace({
    name: 'login',
    query: current.fullPath !== '/' ? { redirect: current.fullPath } : {},
  })
})

app.mount('#app')
