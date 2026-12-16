<script setup lang="ts">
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
      <div class="login-brand">
        <img class="kontur-symbol" src="/assets/kontur-mark.svg" alt="" aria-hidden="true" width="34" height="34">
        Контур DNS
      </div>
      <div class="login-tools"><LanguagePicker /><ThemePicker v-model="theme" /></div>
    </header>

    <div class="login-art" aria-hidden="true">
      <svg class="iris" viewBox="-320 -320 640 640" fill="none">
        <defs>
          <linearGradient id="contour" x1="0" y1="0" x2="1" y2="1">
            <stop stop-color="#a799ff" />
            <stop offset=".38" stop-color="#6056ef" />
            <stop offset=".72" stop-color="#67eaff" />
            <stop offset="1" stop-color="#7786ff" />
          </linearGradient>
          <path id="orbit" d="M-276 0a276 276 0 1 1 552 0a276 276 0 1 1-552 0" pathLength="100" />
        </defs>
        <g stroke="#9dacf3">
          <use href="#orbit" opacity=".28" />
          <circle r="286" stroke-dasharray="1 9" stroke-width="5" opacity=".38" />
          <circle r="263" stroke-dasharray="2 7" opacity=".4" />
          <path d="M-300 0h32m536 0h32M0 -300v32m0 536v32" />
        </g>
        <g class="signal" stroke="#8eefff" stroke-width="3" stroke-linecap="round">
          <use href="#orbit" stroke-dasharray=".15 12 3 27 .15 36 1 20.7" />
        </g>
        <g class="weave" stroke="url(#contour)" opacity=".88">
          <ellipse v-for="n in 84" :key="n" :transform="'rotate(' + n * 360 / 84 + ')'"
                   cx="60" cy="0" rx="154" ry="104" />
        </g>
        <circle r="75" fill="#101634" stroke="#52569b" />
        <circle r="68" stroke="#333c70" />
        <g stroke-linecap="round" stroke-linejoin="round">
          <path d="M0 -38 31 -27v22Q31 23 0 39Q-31 23 -31 -5V-27Z" stroke="url(#contour)" stroke-width="3" />
          <path d="M-13 -13h26M-13 -1H3M-13 11h26" stroke="#e6ebff" stroke-width="5" />
          <circle cx="13" cy="-1" r="2.5" fill="#78efff" />
        </g>
      </svg>
      <div class="route">
        <span>{{ t('Клиенты') }}</span><i></i><span>{{ t('Резолвер') }}</span><i></i><span>{{ t('Апстримы') }}</span>
      </div>
    </div>

    <section class="login-card" aria-labelledby="login-heading">
      <div class="login-inner">
        <h1 id="login-heading">{{ challenge ? t('Подтверждение входа') : t('Вход в панель') }}</h1>
        <p class="login-caption">{{ challenge ? (recoveryMode ? t('Введите один из сохранённых резервных кодов. Каждый код работает один раз.') : t('Введите шестизначный код из приложения аутентификации.')) : t('Управление DNS-сервером') }}</p>
        <form class="login-form" :aria-busy="submitting" @submit.prevent="signIn">
          <template v-if="!challenge">
          <label for="login-username">{{ t('Имя пользователя') }}</label>
          <input id="login-username" v-model="username" name="username" autocomplete="username"
                 placeholder="admin" autocapitalize="none" spellcheck="false" required :disabled="submitting">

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
                  @click="challenge = ''; code = ''; error = ''; recoveryMode = false">Вернуться к паролю</button>
        </form>
      </div>
    </section>
  </main>
</template>

<style scoped>
.login-screen {
  --inset: clamp(20px, 3.8vw, 68px);
  min-height: 100vh;
  min-height: 100svh;
  display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(410px, 46%);
  grid-template-rows: auto 1fr;
  background: var(--bg);
  color: var(--text);
}

.login-header {
  position: relative;
  z-index: 1;
  grid-area: 1 / 1 / 2 / -1;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: clamp(18px, 4vh, 42px) var(--inset);
}

.login-brand {
  display: flex;
  gap: 12px;
  align-items: center;
  color: #f4f6ff;
  font-size: 21px;
  font-weight: 700;
  letter-spacing: -.04em;
}

.login-art {
  grid-area: 1 / 1 / -1 / 2;
  position: relative;
  overflow: hidden;
  display: grid;
  place-items: center;
  background: radial-gradient(ellipse closest-side, #191f55 15%, #101740 70%, transparent 130%), #080d20;
  border-right: 1px solid #232943;
}

.login-art::before {
  position: absolute;
  content: "";
  inset: 0;
  background-image: radial-gradient(#93acff52 1px, transparent 1px);
  background-size: 22px 22px;
  background-position: center;
  mask-image: radial-gradient(ellipse, transparent 12%, black 55%, transparent);
}

.iris { position: absolute; width: min(98%, 76vh, 880px); }
.weave { filter: drop-shadow(0 0 8px #7a70ffb3); }
.signal { filter: drop-shadow(0 0 5px #35ddff); }

.route {
  position: absolute;
  bottom: 7%;
  display: flex;
  align-items: center;
  gap: 14px;
  width: min(82%, 420px);
  color: #c6d0f2;
  font: 13px/1.5 var(--mono);
}
.route i {
  height: 1px;
  flex: 1;
  background: linear-gradient(90deg, #545f99, #8ae3ff);
}
.route i::after {
  content: "";
  display: block;
  margin: -2px 0 0 auto;
  width: 5px;
  height: 5px;
  background: #8ae3ff;
  border-radius: 50%;
  box-shadow: 0 0 9px #62c7ff;
}

.login-card {
  grid-area: 2 / 2;
  align-self: center;
  padding: 14px var(--inset) max(42px, 11vh);
  min-width: 0;
}
.login-inner { max-width: 394px; margin: auto; }
.login-card h1 {
  margin: 0;
  font-size: clamp(30px, 3.3vw, 44px);
  font-weight: 600;
  letter-spacing: -.045em;
  line-height: 1.1;
  text-wrap: balance;
  overflow-wrap: anywhere;
}
.login-caption { margin: 10px 0 34px; color: var(--muted); }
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
  box-shadow: 0 8px 24px color-mix(in srgb, var(--accent) 13%, transparent);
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

@media (max-width: 800px) {
  .login-screen { grid-template-columns: minmax(0, 1fr); }
  .login-header { background: linear-gradient(90deg, #080d20 32%, transparent 90%); }
  .login-brand { font-size: 18px; gap: 8px; }
  .login-art { grid-area: 1 / 1; border: none; }
  .route { display: none; }
  .iris { width: 310px; right: -45px; opacity: .72; }
  .login-card { grid-area: 2 / 1; padding-block: 40px; }
}
@media (max-width: 460px) {
  .login-header :deep(.theme-trigger > span:last-child) { display: none; }
  .login-header :deep(.theme-trigger) { width: 44px; height: 44px; justify-content: center; }
}
@media (prefers-reduced-motion: no-preference) {
  .login-inner { animation: enter .4s ease-out; }
  .signal { animation: orbit 4.8s cubic-bezier(.2,.5,.45,1) both; }
  .weave { animation: unfurl 2.6s ease-out; }
  .login-submit svg { transition: transform .2s ease; }
  .login-submit:hover svg { transform: translateX(4px); }
}
@keyframes enter { from { opacity: 0; transform: translateY(8px); } }
@keyframes orbit { from { transform: rotate(-300deg); } }
@keyframes unfurl { from { transform: scale(.91) rotate(-22deg); opacity: .25; } }
</style>

<style scoped>
.login-tools { display: flex; gap: 6px; align-items: center; }
</style>
