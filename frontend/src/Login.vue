<script setup lang="ts">
import ProductSign from './ProductSign.vue'
import { t } from './locale'
import { ref } from 'vue'
import LanguagePicker from './LanguagePicker.vue'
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
    <header class="login-header">
      <ProductSign>{{ t('Контур DNS') }}</ProductSign>
      <div class="login-tools"><LanguagePicker /><ThemePicker v-model="theme" /></div>
    </header>
    <section class="login-card" aria-labelledby="login-heading">
      <h1 id="login-heading">
        <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true">
          <rect x="5" y="10" width="14" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3M12 14v3"/>
        </svg>
        {{ challenge ? t('Подтверждение входа') : t('Вход в панель') }}
      </h1>
      <div class="login-inner">
        <p v-if="challenge" class="login-caption">{{ challenge ? (recoveryMode ? t('Введите один из сохранённых резервных кодов. Каждый код работает один раз.') : t('Введите шестизначный код из приложения аутентификации.')) : '' }}</p>
        <form class="login-form" :aria-busy="submitting" @submit.prevent="signIn">
          <template v-if="!challenge">
          <label for="login-username">{{ t('Имя пользователя') }}</label>
          <input id="login-username" v-model="username" name="username" autocomplete="username"
                 autocapitalize="none" spellcheck="false" required :disabled="submitting">

          <label for="login-password">{{ t('Пароль') }}</label>
          <div class="login-password">
            <input id="login-password" ref="passwordInput" v-model="password" :type="revealed ? 'text' : 'password'"
                   name="password" autocomplete="current-password" required :disabled="submitting"
                   :aria-describedby="error ? 'login-error' : undefined">
            <button type="button" class="login-password-toggle" :disabled="submitting"
                    :aria-pressed="revealed" :aria-label="t('Показывать пароль')" @click="revealed = !revealed">
              <svg viewBox="0 0 24 24" aria-hidden="true">
                <path d="M2 12Q12 -3 22 12Q12 27 2 12Z" />
                <circle cx="12" cy="12" r="3" />
                <path v-if="revealed" d="M3 3l18 18" />
              </svg>
            </button>
          </div>
          </template>
          <template v-else>
            <label for="login-code">{{ recoveryMode ? t('Резервный код') : t('Код подтверждения') }}</label>
            <input id="login-code" ref="codeInput" v-model="code" name="one-time-code"
                   :inputmode="recoveryMode ? 'text' : 'numeric'" autocomplete="one-time-code"
                   :maxlength="recoveryMode ? 32 : 6" :pattern="recoveryMode ? undefined : '[0-9]{6}'"
                   :placeholder="recoveryMode ? 'xxxx-xxxx-xxxx-xxxx-xxxx' : '000000'"
                   required :disabled="submitting" :aria-describedby="error ? 'login-error' : undefined">
            <button type="button" class="login-alternative" :disabled="submitting"
                    @click="recoveryMode = !recoveryMode; code = ''; error = ''; codeInput?.focus()">
              {{ recoveryMode ? t('Использовать приложение') : t('Использовать резервный код') }}
            </button>
          </template>
          <p v-if="error" id="login-error" class="login-error" role="alert">{{ t(error) }}</p>
          <button type="submit" class="primary login-submit" :disabled="submitting">
            {{ submitting ? t('Проверяем…') : (challenge ? t('Подтвердить вход') : t('Войти')) }}
            <svg v-if="!submitting" viewBox="0 0 24 24" aria-hidden="true">
              <path d="M4 12h16m-7-7 7 7-7 7" />
            </svg>
          </button>
          <button v-if="challenge" type="button" class="login-alternative" :disabled="submitting"
                  @click="challenge = ''; code = ''; error = ''; recoveryMode = false">{{ t('Вернуться к паролю') }}</button>
        </form>
      </div>
    </section>
  </main>
</template>
<style scoped>
.login-form { display: grid; grid-template-columns: minmax(0, 1fr); gap: 8px; }
.login-form label { font-size: 14px; font-weight: 600; }
.login-form > input, .login-password { margin-bottom: 12px; }
.login-form input {
  min-width: 0;
  width: 100%;
  min-height: 52px;
  padding-inline: 15px;
  font-size: 16px;
  border-radius: 12px;
  background: var(--panel);
}
.login-form input:focus, .login-form button:focus-visible {
  outline: 2px solid var(--accent);
  outline-offset: 3px;
}
.login-password { position: relative; }
.login-password input { padding-right: 56px; }
.login-form svg {
  width: 21px;
  height: 21px;
  fill: none;
  stroke: currentColor;
  stroke-linecap: round;
  stroke-linejoin: round;
  stroke-width: 1.8;
}
.login-password-toggle {
  position: absolute;
  top: 4px;
  right: 4px;
  display: grid;
  place-items: center;
  width: 44px;
  height: 44px;
  color: var(--muted);
  border: 0;
  background: transparent;
}
.login-password-toggle[aria-pressed="true"] { color: var(--accent); }
.login-submit {
  display: flex;
  justify-content: center;
  align-items: center;
  gap: 10px;
  margin-top: 10px;
  min-height: 52px;
  font-size: 16px;
  border-radius: 12px;
}
.login-alternative {
  min-height: 44px;
  border: 0;
  background: transparent;
  color: var(--accent);
  font-weight: 500;
}
#login-code { font-family: var(--mono); }
#login-code[inputmode="numeric"] { letter-spacing: .32em; font-size: 20px; }
.login-error { margin: 0; color: var(--error); font-size: 15px; }
</style>
