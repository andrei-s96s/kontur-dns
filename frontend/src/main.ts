import '@fontsource-variable/inter/index.css'
import { createApp } from 'vue'
import { ready } from './locale'
import './fonts/fonts.css'
import './style.css'
import './operations.css'
import './workspace.css'

async function start() {
  const login = /^\/login\/?$/.test(location.pathname)
  const [root] = await Promise.all([login ? import('./Login.vue') : import('./Console.vue'), ready])
  createApp(root.default).mount('#app')
}

start().catch(() => {
  const link = document.createElement('a')
  link.href = location.href
  link.textContent = document.documentElement.lang === 'en'
    ? 'Could not load the console. Retry' : 'Не удалось загрузить панель. Повторить'
  document.getElementById('app')?.replaceChildren(link)
})
