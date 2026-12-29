<script setup lang="ts">
import SignalField from './SignalField.vue'
import {version} from '../package.json'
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
    <div class="identity">
      <ProductSign>{{ t('Контур DNS') }}</ProductSign>
      <SignalField />
      <div class="identity-caption">{{t('Управление DNS и защита сети')}}</div>
    </div>
    <div class="entry">
      <header class="login-tools"><LanguagePicker /><ThemePicker v-model="theme" /></header>
      <section class="login-card" aria-labelledby="login-heading">
      <h1 id="login-heading">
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
      <footer>{{t('Контур DNS')}} <span>v{{version}}</span></footer>
    </div>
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

<style>
.login-screen {display:grid;grid-template-columns:53fr 47fr; min-height:100dvh;background:var(--panel)}
.identity {position:relative;isolation:isolate;overflow:hidden;color:#ddfff3;background:radial-gradient(ellipse at 36% 47%,#0c413f 0%,#08282c 48%,#061c21 79%)}
.identity::before {content:"";position:absolute;inset:0;background-image:radial-gradient(#a4ebdf42 .8px, transparent 1px);background-size:25px 25px;mask-image:linear-gradient(transparent,#0009 24%,#0009 76%,transparent)}
.identity .product-sign {position:absolute;left:7%;top:6%;font-size:clamp(21px,2vw,30px);color:#f3fffc;z-index:1}
.identity img {height:44px;width:44px;border-radius:12px;box-shadow:0 0 0 1px #86f7d64d}
.signal-art {width:min(102%,82vh);aspect-ratio:1;position:absolute;left:50%;top:50%;transform:translate(-50%,-48%);pointer-events:none}
.identity-caption {position:absolute;left:7%;bottom:6%;font-size:clamp(14px,1.22vw,21px);letter-spacing:-.036em;font-weight:450}
.motion-toggle {position:absolute;right:7%;bottom:5%;border:1px solid #9acebf55;color:#b1dfd2;background:#08232875;border-radius:50%;height:40px;width:40px;display:grid;place-items:center}
.motion-toggle:hover {background:#254b49}
.motion-toggle:focus-visible {outline-color:#8ff4ce}
.entry {padding:clamp(20px,4vw,64px);display:grid;grid-template-rows:auto 1fr auto;min-width:0}
.entry .login-tools {display:flex;gap:12px;justify-content:flex-end;align-items:center}
.entry .locale-picker {font-size:13px;border-color:transparent;background-color:transparent}
.entry .login-card {align-self:center;width:min(100%,390px);margin:40px auto 78px}
.entry h1 {font-size:clamp(30px,2.35vw,42px);font-weight:620;line-height:1.15;letter-spacing:-.05em;margin:0 0 36px}
.entry .login-form label {font-size:13px;font-weight:550}
.entry .login-form input {border-color:var(--line-strong);background-color:var(--input);border-radius:10px;min-height:52px}
.entry .login-submit {border:0;border-radius:10px;background:var(--accent);color:var(--accent-ink);font-size:15px;font-weight:600;gap:10px}
.entry .login-submit svg {transition:transform .17s ease}
.entry .login-submit:hover svg {transform:translateX(3px)}
.entry footer {font-size:12px;text-align:center;color:var(--muted)}
.entry footer span {font-family:var(--mono);padding-left:6px}
.login-caption {font-size:14px; margin-bottom:24px;color:var(--muted)}
@media(max-width:800px) {
  .login-screen {grid-template-columns:1fr;grid-template-rows:clamp(138px,25svh,225px) 1fr}
  .identity .product-sign {top:50%;transform:translateY(-50%);left:6%;font-size:21px}
  .identity .product-sign img {height:34px;width:34px}
  .identity-caption {display:none}
  .signal-art {width:min(85%,420px);left:87%;top:52%;opacity:.7}
  .motion-toggle {right:12px; bottom:10px}
  .entry {padding:16px 7% 22px}
  .entry .login-card {margin:16px auto 32px}
  .entry h1 {margin-bottom:24px;font-size:28px}
}
@media(prefers-reduced-motion:reduce){.entry .login-submit svg {transition:none}}
</style>
