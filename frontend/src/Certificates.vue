<script setup lang="ts">
import { t, locale } from './locale'
import { onMounted, ref } from 'vue'

interface Certificate { subject: string; issuer: string; sha256: string; not_after: string; dns_names: string[]; ip_addresses: string[]; days_remaining: number; self_signed: boolean }
interface State { revision: string; configured: boolean; certificate: Certificate | null; bridge: { state?: string; error?: string | null; updated_at?: string } }
const state = ref<State | null>(null)
const certificate = ref('')
const key = ref('')
const password = ref('')
const code = ref('')
const checked = ref<Certificate | null>(null)
const busy = ref(false)
const error = ref('')
const message = ref('')
const api = import.meta.env.VITE_API_URL ?? ''
const errors: Record<string, string> = {
  tls_invalid_certificate: 'Сертификат не читается. Вставьте цепочку PEM, начиная с сертификата сервера.',
  tls_invalid_private_key: 'Закрытый ключ не читается.', tls_key_mismatch: 'Закрытый ключ не соответствует сертификату.',
  tls_certificate_expired: 'Срок действия сертификата истёк.', tls_certificate_not_yet_valid: 'Сертификат ещё не действует.',
  tls_invalid_chain: 'Цепочка сертификатов неверна.', tls_encrypted_key_unsupported: 'Ключ с парольной фразой не поддерживается.',
  tls_revision_changed: 'Сертификат уже изменён другим администратором. Обновите сведения.',
  tls_activation_timeout: 'Активация не подтверждена. Проверьте текущий сертификат и состояние моста.',
  tls_reload_rejected: 'Веб-сервер отклонил сертификат. Проверена попытка возврата предыдущего.',
  tls_bridge_unavailable: 'Веб-сервер не готов к смене сертификата.',
  current_password_invalid: 'Введите пароль своей учётной записи.',
  mfa_code_invalid: 'Введите новый код из приложения 2FA или действующий резервный код.',
  mfa_temporarily_locked: 'Проверка 2FA временно заблокирована.',
  authentication_temporarily_locked: 'Проверка пароля временно заблокирована.',
  login_required: 'Сессия истекла. Войдите в панель снова.',
}
async function load() {
  try {
    const response = await fetch(api + '/api/v1/certificates', { cache: 'no-store' })
    if (!response.ok) throw new Error('Не удалось получить состояние HTTPS.')
    state.value = await response.json()
  } catch (failure) { if (!error.value) error.value = failure instanceof Error ? failure.message : 'Ошибка HTTPS.' }
}
async function send(path: string, method: string, body: object) {
  const response = await fetch(api + path, { method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) })
  const value = await response.json().catch(() => ({}))
  if (!response.ok) {
    const detail = typeof value.detail === 'string' ? value.detail : value.detail?.code
    throw new Error(errors[detail] ?? (response.status === 403 ? 'Недостаточно прав или требуется подтвердить 2FA.' : 'Не удалось изменить HTTPS.'))
  }
  return value
}
async function validate() {
  if (busy.value) return
  busy.value = true; error.value = ''; message.value = ''; checked.value = null
  try {
    const value = await send('/api/v1/certificates/validate', 'POST', { certificate_pem: certificate.value, private_key_pem: key.value })
    checked.value = value.certificate
    message.value = 'Пара сертификата и ключа проверена. Для активации подтвердите свою учётную запись.'
  } catch (failure) { error.value = failure instanceof Error ? failure.message : 'Ошибка проверки.' }
  finally { busy.value = false }
}
async function activate() {
  if (!checked.value || busy.value) return
  busy.value = true; error.value = ''; message.value = ''
  try {
    if (!state.value) await load()
    if (!state.value) return
    const value = await send('/api/v1/certificates', 'PUT', { expected_revision: state.value.revision,
      certificate_pem: certificate.value, private_key_pem: key.value, current_password: password.value, code: code.value.trim() })
    if (value.status !== 'active') throw new Error('Веб-сервер не подтвердил активацию.')
    certificate.value = ''; key.value = ''; password.value = ''; code.value = ''; checked.value = null
    message.value = 'Новый сертификат активен. При следующем открытии панель использует его.'
    await load()
  } catch (failure) { error.value = failure instanceof Error ? failure.message : 'Ошибка активации.'; await load() }
  finally { busy.value = false }
}
onMounted(load)
</script>

<template>
  <section class="https-panel" aria-labelledby="https-title">
    <h3 id="https-title">{{ t('HTTPS панели') }}</h3>
    <p class="field-hint">{{ t('Сертификат загружается в веб-сервер с проверкой ответа. Закрытый ключ не показывается и не включается в полную резервную копию.') }}</p>
    <div v-if="state?.certificate" class="https-current"><strong>{{ state.certificate.subject }}</strong><span>{{ t('Действует до') }} {{ new Date(state.certificate.not_after).toLocaleDateString(locale()) }} · {{ state.certificate.days_remaining }} {{ t('дн.') }}</span><span>SHA-256: <code>{{ state.certificate.sha256 }}</code></span><span v-if="state.certificate.dns_names.length">{{ t('Имена:') }} {{ state.certificate.dns_names.join(', ') }}</span></div>
    <p v-else-if="state" class="field-hint">{{ t('Данные сертификата пока недоступны.') }}</p>
    <p v-if="state?.bridge?.error" class="error" role="alert">{{ t('Ошибка веб-сервера:') }} {{ state.bridge.error }}</p>
    <form class="https-form" @submit.prevent="checked ? activate() : validate()">
      <label>{{ t('Цепочка сертификата PEM') }}<textarea v-model="certificate" required rows="5" spellcheck="false" autocomplete="off" @input="checked = null" placeholder="-----BEGIN CERTIFICATE-----"></textarea></label>
      <label>{{ t('Закрытый ключ PEM') }}<textarea v-model="key" required rows="5" spellcheck="false" autocomplete="off" @input="checked = null" placeholder="-----BEGIN PRIVATE KEY-----"></textarea></label>
      <template v-if="checked"><p class="field-hint">{{ t('Проверено:') }} {{ checked.subject }} {{ t('· до') }} {{ new Date(checked.not_after).toLocaleDateString(locale()) }}</p><label>{{ t('Ваш пароль') }}<input v-model="password" type="password" required autocomplete="current-password"></label><label>{{ t('Код 2FA или резервный код, если включена') }}<input v-model="code" autocomplete="one-time-code" inputmode="text"></label></template>
      <button type="submit" :disabled="busy">{{ busy ? (checked ? t('Активируем…') : t('Проверяем…')) : checked ? t('Активировать сертификат') : t('Проверить сертификат') }}</button>
    </form>
    <p v-if="error" class="error" role="alert">{{ t(error) }}</p><p v-if="message" role="status">{{ t(message) }}</p>
  </section>
</template>

<style scoped>
.https-panel { border-top: 1px solid var(--line); margin-top: 32px; padding-top: 26px; }
.https-panel h3 { margin: 0 0 8px; font-size: 16px; }
.https-current { display: grid; gap: 7px; margin: 18px 0; padding: 16px; border: 1px solid var(--line); border-radius: 12px; overflow-wrap: anywhere; font-size: 13px; }
.https-current span { color: var(--muted); }.https-current code { word-break: break-all; }
.https-form { display: grid; gap: 16px; margin-top: 20px; }.https-form label { display: grid; gap: 7px; font-size: 13px; }.https-form textarea { width: 100%; min-height: 100px; resize: vertical; }.https-form button { justify-self: start; }
</style>
