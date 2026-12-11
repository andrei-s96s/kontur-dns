<script setup lang="ts">
import { ref } from 'vue'
import ThemePicker from './ThemePicker.vue'
import { applyTheme, savedTheme } from './theme'

const username = ref('')
const password = ref('')
const challenge = ref('')
const code = ref('')
const recoveryMode = ref(false)
const codeInput = ref<HTMLInputElement | null>(null)
const revealed = ref(false)
const submitting = ref(false)
const error = ref('')
const passwordInput = ref<HTMLInputElement | null>(null)
const theme = ref(savedTheme())
const requestedPath = new URLSearchParams(window.location.search).get('next')
const safeNext = requestedPath && requestedPath.startsWith('/') && !requestedPath.startsWith('//') && !requestedPath.includes('\\') && !/[\u0000-\u0020\u007f]/.test(requestedPath)
  ? requestedPath : '/'

applyTheme(theme.value, false)

async function signIn() {
  if (submitting.value) return
  error.value = ''
  submitting.value = true

  try {
    const response = await fetch(challenge.value ? '/api/v1/auth/mfa/login' : '/api/v1/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(challenge.value
        ? { challenge: challenge.value, code: code.value.trim() }
        : { username: username.value.trim(), password: password.value }),
    })
    if (response.status === 204) {
      window.location.replace(safeNext)
      return
    }
    if (response.status === 202) {
      const body = await response.json()
      if (body.mfa_enrollment_required === true) {
        password.value = ''
        window.location.replace('/access?setup_2fa=1')
        return
      }
      challenge.value = body.challenge
      password.value = ''
      requestAnimationFrame(() => codeInput.value?.focus())
      return
    }
    if (response.status === 401) {
      if (challenge.value) {
        const body = await response.json().catch(() => ({}))
        if (body.detail === 'mfa_challenge_expired') {
          challenge.value = ''
          error.value = 'Время подтверждения истекло. Введите пароль ещё раз.'
        } else {
          error.value = 'Код недействителен или уже использован. Введите новый код.'
        }
        code.value = ''
      } else {
        error.value = 'Неверное имя пользователя или пароль.'
        password.value = ''
      }
    } else if (response.status === 429) {
      error.value = challenge.value ? 'Слишком много попыток. Повторите через 5 минут.' : 'Слишком много попыток. Попробуйте позже.'
    } else {
      error.value = 'Служба входа временно недоступна.'
    }
  } catch {
    error.value = 'Не удалось связаться с сервером.'
  } finally {
    submitting.value = false
    if (error.value) requestAnimationFrame(() => (challenge.value ? codeInput.value : passwordInput.value)?.focus())
  }
}
</script>

<template>
  <main class="login-screen">
    <div class="login-tools"><ThemePicker v-model="theme" /></div>
    <div class="login-layout">
      <section class="login-intro" aria-labelledby="login-product">
        <div class="login-brand">
          <span class="brand-mark" aria-hidden="true"><i></i><i></i><i></i></span>
          <span>Контур DNS</span>
        </div>
        <h1 id="login-product">Управление<br>DNS-сервером</h1>
        <div class="login-route" aria-hidden="true">
          <span class="route-node">Клиенты</span>
          <span class="route-line"></span>
          <span class="route-node route-node-active">Резолвер</span>
          <span class="route-line"></span>
          <span class="route-node">Апстримы</span>
        </div>
      </section>

      <section class="login-card" aria-labelledby="login-heading">
        <h2 id="login-heading">{{ challenge ? 'Подтверждение входа' : 'Вход в панель' }}</h2>
        <p class="login-caption">{{ challenge ? (recoveryMode ? 'Введите один из сохранённых резервных кодов. Каждый код работает один раз.' : 'Введите шестизначный код из приложения аутентификации.') : 'Используйте свою учётную запись.' }}</p>
        <form class="login-form" :aria-busy="submitting" @submit.prevent="signIn">
          <template v-if="!challenge">
          <label for="login-username">Имя пользователя</label>
          <input id="login-username" v-model="username" name="username" autocomplete="username"
                 placeholder="admin" required :disabled="submitting">

          <label for="login-password">Пароль</label>
          <div class="login-password">
            <input id="login-password" ref="passwordInput" v-model="password" :type="revealed ? 'text' : 'password'"
                   name="password" autocomplete="current-password" required :disabled="submitting"
                   :aria-describedby="error ? 'login-error' : undefined">
            <button type="button" class="login-password-toggle" :disabled="submitting"
                    :aria-pressed="revealed" aria-label="Показывать пароль" @click="revealed = !revealed">
              {{ revealed ? 'Скрыть' : 'Показать' }}
            </button>
          </div>
          </template>
          <template v-else>
            <label for="login-code">{{ recoveryMode ? 'Резервный код' : 'Код подтверждения' }}</label>
            <input id="login-code" ref="codeInput" v-model="code" name="one-time-code"
                   :inputmode="recoveryMode ? 'text' : 'numeric'" autocomplete="one-time-code"
                   :maxlength="recoveryMode ? 32 : 6" :pattern="recoveryMode ? undefined : '[0-9]{6}'"
                   :placeholder="recoveryMode ? 'xxxx-xxxx-xxxx-xxxx-xxxx' : '000000'"
                   required :disabled="submitting" :aria-describedby="error ? 'login-error' : undefined">
            <button type="button" class="login-alternative" :disabled="submitting"
                    @click="recoveryMode = !recoveryMode; code = ''; error = ''; codeInput?.focus()">
              {{ recoveryMode ? 'Использовать приложение' : 'Использовать резервный код' }}
            </button>
          </template>
          <p v-if="error" id="login-error" class="login-error" role="alert">{{ error }}</p>
          <button type="submit" class="primary login-submit" :disabled="submitting">
            {{ submitting ? 'Проверяем…' : (challenge ? 'Подтвердить вход' : 'Войти') }}
          </button>
          <button v-if="challenge" type="button" class="login-alternative" :disabled="submitting"
                  @click="challenge = ''; code = ''; error = ''; recoveryMode = false">Вернуться к паролю</button>
        </form>
      </section>
    </div>
  </main>
</template>

<style scoped>
.login-screen {
  position: relative;
  min-block-size: 100dvh;
  display: grid;
  align-items: center;
  padding: 88px clamp(16px, 5vw, 64px) clamp(16px, 5vw, 64px);
  background:
    radial-gradient(ellipse at 14% 4%, color-mix(in srgb, var(--accent) 9%, transparent), transparent 48%),
    var(--bg);
}

.login-tools { position: absolute; inset: 20px 20px auto auto; }

.login-layout {
  display: grid;
  gap: clamp(24px, 6vw, 88px);
  align-items: center;
  width: min(100%, 1060px);
  margin-inline: auto;
}

.login-intro { min-width: 0; }
.login-brand { display: inline-flex; align-items: center; gap: 12px; font-weight: 700; letter-spacing: -.02em; }
.login-brand .brand-mark { width: 32px; height: 32px; }
.login-intro h1 {
  margin: clamp(16px, 4vw, 48px) 0 0;
  font-size: clamp(30px, 5.4vw, 64px);
  line-height: 1.04;
  letter-spacing: -.055em;
  text-wrap: balance;
}

.login-route {
  display: none;
  align-items: center;
  min-width: 0;
  margin-top: clamp(32px, 5vw, 64px);
  width: min(100%, 420px);
}

.route-node {
  border: 1px solid var(--line-strong);
  background: var(--panel);
  color: var(--muted);
  border-radius: var(--control-radius);
  padding: 10px 12px;
  font: 12px/1.4 var(--mono);
}

.route-node-active { color: var(--accent); border-color: var(--accent); }
.route-line { flex: 1 1 20px; min-width: 8px; border-top: 1px dashed var(--line-strong); }

.login-card {
  min-width: 0;
  padding: clamp(20px, 4vw, 40px);
  border: 1px solid var(--line-strong);
  border-top-color: var(--accent);
  border-radius: 12px;
  background: var(--panel);
  box-shadow: 0 20px 80px color-mix(in srgb, var(--bg) 58%, transparent);
}

.login-card h2 { margin: 0; font-size: clamp(25px, 3vw, 32px); letter-spacing: -.035em; line-height: 1.15; }
.login-caption { margin: 10px 0 28px; color: var(--muted); }
.login-form { display: grid; grid-template-columns: minmax(0, 1fr); gap: 8px; }
.login-form label { font-weight: 600; }
.login-form > input, .login-password { margin-bottom: 12px; }
.login-form input { width: 100%; min-height: 46px; padding-inline: 12px; }
.login-password { display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: 8px; }
.login-password-toggle { padding-inline: 12px; color: var(--muted); }
.login-submit { margin-top: 10px; min-height: 46px; }
.login-alternative { min-height: 40px; color: var(--muted); }
.login-alternative:hover { color: var(--text); }
#login-code { font-family: var(--mono); letter-spacing: .12em; }
.login-error { margin: 0; color: var(--error); }
.login-error + .login-submit { margin-top: 6px; }

@media (min-width: 720px) {
  .login-layout { grid-template-columns: minmax(0, 1fr) minmax(0, .9fr); }
  .login-route { display: flex; }
}
</style>
