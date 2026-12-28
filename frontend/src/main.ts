import { createApp } from 'vue'
import Console from './Console.vue'
import Login from './Login.vue'
import SessionLogout from './SessionLogout.vue'
import './fonts/fonts.css'
import './style.css'
import './operations.css'

const isLogin = /^\/login\/?$/.test(window.location.pathname)
const app = createApp(isLogin ? Login : Console)
app.component('SessionLogout', SessionLogout)
app.mount('#app')
