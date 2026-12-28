<script setup lang="ts">
import { t, locale } from './locale'
import { onMounted, onUnmounted, ref, watch } from 'vue'
import { addNavigationGuard, sessionEnded } from './navigation'

interface Security { required?: boolean; enrollment_required?: boolean; recovery_codes_need_regeneration?: boolean; enabled: boolean; recovery_codes_remaining: number; enabled_at: number | null; pending: boolean }
interface Session { id: string; created_at: number; last_seen_at: number; expires_at: number; ip: string; user_agent: string; current: boolean; mfa_verified: boolean; source: string }
interface Setup { secret: string; qr_image: string; expires_in: number }
const props = defineProps<{ enrollmentOnly?: boolean }>()
const emit = defineEmits<{ changed: [enabled: boolean]; enrolled: [] }>()
const api = import.meta.env.VITE_API_URL ?? ''
const state = ref<Security | null>(null)
const sessions = ref<Session[]>([])
const setup = ref<Setup | null>(null)
const setupDeadline = ref(0)
const codes = ref<string[]>([])
const savedCodes = ref(false)
const password = ref('')
const factor = ref('')
const confirmationCode = ref('')
const action = ref<'setup' | 'disable' | 'regenerate' | ''>('')
const busy = ref(false)
const loading = ref(true)
const error = ref('')
const message = ref('')
const revokeTarget = ref('')
const date = { format: (value: Date) => new Intl.DateTimeFormat(locale(), { dateStyle: 'short', timeStyle: 'short' }).format(value) }
const errors: Record<string, string> = {
  current_password_invalid: 'Текущий пароль неверен. Проверьте его и повторите попытку.',
  mfa_code_invalid: 'Код недействителен или уже использован. Дождитесь следующего кода или используйте резервный.',
  mfa_state_changed: 'Параметры защиты изменились. Обновите страницу и подтвердите действие снова.',
  mfa_setup_expired: 'Время настройки истекло. Начните подключение заново.',
  mfa_temporarily_locked: 'Слишком много неверных кодов. Повторите через 5 минут.',
  authentication_temporarily_locked: 'Подтверждение временно заблокировано. Повторите позже.',
  mfa_already_enabled: 'Двухфакторная защита уже включена. Обновите страницу.',
  session_not_found: 'Эта сессия уже завершена. Обновите список.',
  mfa_not_enabled: 'Двухфакторная защита отключена. Обновите страницу.',
  mfa_required_by_policy: 'Двухфакторная защита обязательна по политике организации. Отключение недоступно.',
}

async function request(path: string, options?: RequestInit) {
  const response = await fetch(api + '/api/v1/auth/' + path, { cache: 'no-store', ...options })
  if (!response.ok) {
    const body = await response.json().catch(() => ({}))
    throw new Error(response.status === 401 && body.detail === 'login_required' ? 'Сессия завершена. Войдите в панель снова.'
      : errors[body.detail] ?? 'Не удалось выполнить действие. Проверьте соединение и повторите попытку.')
  }
  return response
}

function jsonPost(body: unknown): RequestInit {
  return { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }
}

async function refresh() {
  loading.value = true
  error.value = ''
  try {
    const response = await request('security')
    state.value = await response.json()
    if (!props.enrollmentOnly && !state.value?.enrollment_required) {
      sessions.value = (await (await request('sessions')).json()).sessions
    } else sessions.value = []
    emit('changed', !!state.value?.enabled)
  } catch (failure) { error.value = failure instanceof Error ? failure.message : 'Не удалось загрузить безопасность учётной записи.' }
  finally { loading.value = false }
}

function clearProof() { password.value = factor.value = confirmationCode.value = '' }
function selectAction(next: 'setup' | 'disable' | 'regenerate') {
  action.value = next
  clearProof()
  error.value = message.value = ''
}
function cancelAction() { action.value = ''; clearProof(); setup.value = null; error.value = '' }

async function submitAction() {
  if (busy.value) return
  busy.value = true
  error.value = message.value = ''
  try {
    if (action.value === 'setup') {
      setup.value = await (await request('security/totp/setup', jsonPost({ current_password: password.value }))).json()
      setupDeadline.value = Date.now() + (setup.value?.expires_in ?? 300) * 1000
      password.value = ''
      action.value = ''
    } else {
      const endpoint = action.value === 'disable' ? 'security/totp/disable' : 'security/recovery-codes'
      const result = await (await request(endpoint, jsonPost({ current_password: password.value, code: factor.value }))).json()
      if (result.recovery_codes) { codes.value = result.recovery_codes; savedCodes.value = false }
      message.value = action.value === 'disable' ? 'Двухфакторная защита отключена. Остальные сессии завершены.' : 'Резервные коды заменены. Остальные сессии завершены.'
      action.value = ''
      clearProof()
      await refresh()
    }
  } catch (failure) { error.value = failure instanceof Error ? failure.message : 'Не удалось подтвердить действие.' }
  finally { busy.value = false }
}

async function confirmSetup() {
  if (busy.value) return
  if (Date.now() >= setupDeadline.value) { setup.value = null; error.value = errors.mfa_setup_expired; return }
  busy.value = true
  error.value = ''
  try {
    const result = await (await request('security/totp/confirm', jsonPost({ code: confirmationCode.value }))).json()
    codes.value = result.recovery_codes
    savedCodes.value = false
    setup.value = null
    clearProof()
    message.value = 'Двухфакторная защита включена. Сохраните резервные коды перед выходом.'
    emit('enrolled')
    await refresh()
  } catch (failure) { error.value = failure instanceof Error ? failure.message : 'Не удалось подтвердить код.' }
  finally { busy.value = false }
}

function downloadCodes() {
  const content = 'Контур DNS — резервные коды входа\nКаждый код можно использовать один раз. Храните отдельно от пароля.\n\n' + codes.value.join('\n') + '\n'
  const url = URL.createObjectURL(new Blob([content], { type: 'text/plain;charset=utf-8' }))
  const link = document.createElement('a')
  link.href = url; link.download = 'kontur-dns-recovery-codes.txt'; link.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

async function revoke(id: string) {
  if (busy.value) return
  busy.value = true
  error.value = message.value = ''
  try {
    const current = sessions.value.find(row => row.id === id)?.current
    await request(id === 'others' ? 'sessions/revoke-others' : 'sessions/' + encodeURIComponent(id), { method: id === 'others' ? 'POST' : 'DELETE' })
    revokeTarget.value = ''
    if (current) { window.location.assign('/login'); return }
    message.value = id === 'others' ? 'Остальные сессии завершены.' : 'Сессия завершена.'
    await refresh()
  } catch (failure) { error.value = failure instanceof Error ? failure.message : 'Не удалось завершить сессию.' }
  finally { busy.value = false }
}

function formatTime(value: number) { return date.format(new Date(value * 1000)) }
function warnUnsavedCodes(event: BeforeUnloadEvent) {
  if (sessionEnded) return
  if (codes.value.length && !savedCodes.value) { event.preventDefault(); event.returnValue = '' }
}
const removeNavigationGuard = addNavigationGuard(() => {
  if (!codes.value.length || savedCodes.value) return true
  if (!window.confirm('Резервные коды ещё не сохранены. Покинуть страницу и закрыть коды? Посмотреть их снова нельзя.')) return false
  codes.value = []
  return true
})
watch(() => props.enrollmentOnly, (value, previous) => { if (previous && !value) void refresh() })
onMounted(() => { refresh(); window.addEventListener('beforeunload', warnUnsavedCodes) })
onUnmounted(() => { removeNavigationGuard(); window.removeEventListener('beforeunload', warnUnsavedCodes); codes.value = []; setup.value = null; clearProof() })
</script>

<template>
  <section class="account-security" aria-labelledby="account-security-heading" :aria-busy="loading || busy">
    <header class="security-header">
      <div><h3 id="account-security-heading">{{ t('Безопасность входа') }}</h3><p>{{ t('Второй фактор и доступ с ваших устройств.') }}</p></div>
      <button type="button" :disabled="loading || busy" @click="refresh">{{ t('Обновить') }}</button>
    </header>
    <p v-if="error" class="security-error" role="alert">{{ t(error) }}</p>
    <p v-if="message" class="security-message" role="status">{{ t(message) }}</p>
    <p v-if="enrollmentOnly || state?.enrollment_required" class="security-required" role="status">{{ t('Для доступа к панели подключите двухфакторную защиту. Эта сессия действует только для настройки 2FA и завершится через 10 минут.') }}</p>
    <p v-else-if="state?.required" class="security-required">{{ t('Двухфакторная защита обязательна по политике организации.') }}</p>
    <div v-if="loading && !state" class="security-loading" :aria-label="t('Загрузка настроек безопасности')"><span></span><span></span></div>
    <template v-if="state">
      <section class="security-section" aria-labelledby="totp-heading">
        <div class="security-row">
          <div><h4 id="totp-heading">{{ t('Двухфакторная защита') }} <span class="security-status" :class="{ enabled: state.enabled }">{{ state.enabled ? t('Включена') : t('Не включена') }}</span></h4>
            <p>{{ state.enabled ? `Осталось резервных кодов: ${state.recovery_codes_remaining}.` : t('Приложение аутентификации добавит одноразовый код к паролю.') }}</p>
          </div>
          <button v-if="!state.enabled && !setup && !action && !codes.length" type="button" :disabled="busy" @click="selectAction('setup')">{{ t('Подключить') }}</button>
        </div>
        <p v-if="state.recovery_codes_need_regeneration && !codes.length" class="security-error">{{ t('Резервные коды отсутствуют. Создайте новые, чтобы сохранить доступ при потере приложения.') }}</p>
        <div v-if="state.enabled && !action && !codes.length" class="security-actions">
          <button type="button" :disabled="busy" @click="selectAction('regenerate')">{{ t('Заменить резервные коды') }}</button>
          <button v-if="!state.required" type="button" class="security-danger" :disabled="busy" @click="selectAction('disable')">{{ t('Отключить защиту') }}</button>
        </div>
        <form v-if="action" class="security-proof" @submit.prevent="submitAction">
          <p>{{ action === 'setup' ? t('Подтвердите текущий пароль, чтобы получить QR-код.') : action === 'disable' ? t('Для отключения введите пароль и код. Остальные сессии будут завершены.') : t('Старые резервные коды перестанут работать. Остальные сессии будут завершены.') }}</p>
          <label for="security-password">{{ t('Текущий пароль') }}</label>
          <input id="security-password" v-model="password" type="password" autocomplete="current-password" required maxlength="1024" :disabled="busy">
          <template v-if="state.enabled">
            <label for="security-factor">{{ t('Код из приложения или резервный код') }}</label>
            <input id="security-factor" v-model="factor" autocomplete="one-time-code" required maxlength="32" :disabled="busy">
            <small>{{ t('Если код уже использовался, дождитесь следующего.') }}</small>
          </template>
          <div class="security-actions"><button type="submit" class="primary" :disabled="busy">{{ busy ? t('Проверяем…') : action === 'setup' ? t('Продолжить') : t('Подтвердить') }}</button><button type="button" :disabled="busy" @click="cancelAction">{{ t('Отмена') }}</button></div>
        </form>
        <div v-if="setup" class="security-setup">
          <div><h4>{{ t('Добавьте учётную запись в приложение') }}</h4><p>{{ t('Отсканируйте QR-код или введите ключ вручную. Затем подтвердите шестизначный код. Настройка действует 5 минут.') }}</p>
            <label for="security-secret">{{ t('Ключ настройки') }}</label><input id="security-secret" :value="setup.secret" readonly class="security-secret" autocomplete="off" @focus="($event.target as HTMLInputElement).select()">
          </div>
          <img :src="setup.qr_image" width="192" height="192" :alt="t('QR-код для добавления учётной записи в приложение аутентификации')">
          <form class="security-confirm" @submit.prevent="confirmSetup"><label for="security-confirm-code">{{ t('Код из приложения') }}</label><input id="security-confirm-code" v-model="confirmationCode" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required placeholder="000000" :disabled="busy"><div class="security-actions"><button type="submit" class="primary" :disabled="busy">{{ busy ? t('Подключаем…') : t('Включить защиту') }}</button><button type="button" :disabled="busy" @click="cancelAction">{{ t('Отмена') }}</button></div></form>
        </div>
        <div v-if="codes.length" class="security-recovery" aria-labelledby="recovery-heading">
          <h4 id="recovery-heading">{{ t('Сохраните резервные коды') }}</h4><p>{{ t('Они помогут войти при потере приложения. Каждый код действует один раз. После закрытия этого блока посмотреть коды снова нельзя.') }}</p>
          <ul class="recovery-codes"><li v-for="code in codes" :key="code"><code>{{ code }}</code></li></ul>
          <div class="security-actions"><button type="button" @click="downloadCodes">{{ t('Скачать коды') }}</button></div>
          <label class="security-check"><input v-model="savedCodes" type="checkbox">{{ t('Я сохранил коды отдельно от пароля') }}</label>
          <button type="button" class="primary" :disabled="!savedCodes" @click="codes = []; savedCodes = false">{{ t('Закрыть коды') }}</button>
        </div>
      </section>
      <section v-if="!enrollmentOnly" class="security-section" aria-labelledby="sessions-heading">
        <div class="security-row"><div><h4 id="sessions-heading">{{ t('Активные сессии') }}</h4><p>{{ t('Завершите доступ с устройств, которыми больше не пользуетесь.') }}</p></div><button v-if="sessions.some(row => !row.current)" type="button" :disabled="busy" @click="revokeTarget = 'others'">{{ t('Завершить остальные') }}</button></div>
        <div v-if="revokeTarget" class="security-revoke-confirm"><p>{{ revokeTarget === 'others' ? t('Все сессии, кроме этой, будут завершены.') : sessions.find(row => row.id === revokeTarget)?.current ? t('Эта сессия завершится. Понадобится войти снова.') : t('Устройство потеряет доступ к панели.') }}</p><div class="security-actions"><button type="button" class="security-danger" :disabled="busy" @click="revoke(revokeTarget)">{{ busy ? t('Завершаем…') : t('Завершить доступ') }}</button><button type="button" :disabled="busy" @click="revokeTarget = ''">{{ t('Отмена') }}</button></div></div>
        <p v-if="!sessions.length" class="security-empty">{{ t('Активные сессии не найдены. Обновите список или войдите снова.') }}</p>
        <ul class="security-sessions"><li v-for="session in sessions" :key="session.id"><div class="session-info"><strong>{{ session.current ? t('Текущая сессия') : session.ip || t('Адрес неизвестен') }}</strong><span v-if="session.current && session.ip">{{ session.ip }}</span><span class="session-agent">{{ session.user_agent || t('Данные браузера недоступны') }}</span><span class="session-dates">{{ t('Вход:') }} {{ formatTime(session.created_at) }} {{ t('· Активность:') }} {{ formatTime(session.last_seen_at) }}</span></div><button type="button" :disabled="busy" :aria-label="session.current ? t('Завершить текущую сессию') : `Завершить сессию ${session.ip || session.id}`" @click="revokeTarget = session.id">{{ t('Завершить') }}</button></li></ul>
      </section>
    </template>
  </section>
</template>

<style scoped>
.account-security { min-width: 0; margin-top: 28px; padding-top: 24px; border-top: 1px solid var(--line); }
.security-header, .security-row { display: flex; align-items: flex-start; justify-content: space-between; gap: 16px; }
.security-header h3 { margin: 0; font-size: 20px; }
.security-header p, .security-row p { margin: 6px 0 0; color: var(--muted); }
h4 { margin: 0; font-size: 16px; }
p { line-height: 1.5; max-width: 72ch; }
button { min-height: 40px; padding: 8px 14px; }
button, input { transition: border-color 150ms ease, color 150ms ease, background 150ms ease; }
button:focus-visible, input:focus-visible { outline: 2px solid var(--accent); outline-offset: 3px; }
button:disabled { cursor: default; }
.security-section { padding: 24px 0; }
.security-section + .security-section { border-top: 1px solid var(--line); }
.security-status { display: inline-block; margin-left: 8px; color: var(--muted); font-size: 12px; font-weight: 500; }
.security-status.enabled { color: var(--accent); }
.security-actions { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 16px; }
.security-proof { display: grid; gap: 8px; max-width: 560px; margin-top: 20px; }
.security-proof > p { margin: 0 0 8px; }
.security-proof input, .security-confirm input, .security-secret { min-height: 44px; padding: 10px 12px; width: 100%; }
.security-proof small { color: var(--muted); }
.security-proof label, .security-confirm label, .security-setup label { font-weight: 600; }
.security-error { color: var(--error); }
.security-message { color: var(--accent); }
.security-danger { color: var(--error); }
.security-setup { display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: 24px; margin-top: 24px; }
.security-setup img { background: white; border-radius: var(--control-radius); max-width: 100%; }
.security-setup p { color: var(--muted); }
.security-secret { display: block; margin-top: 8px; font-family: var(--mono); letter-spacing: .02em; font-size: 13px; }
.security-confirm { display: grid; gap: 8px; max-width: 440px; grid-column: 1 / -1; }
.security-recovery { margin-top: 24px; padding: 20px; background: var(--panel-alt, var(--bg)); border: 1px solid var(--line-strong); border-radius: var(--control-radius); }
.recovery-codes { list-style: none; padding: 0; display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px 24px; max-width: 600px; }
.recovery-codes code { font: 13px/1.5 var(--mono); user-select: all; overflow-wrap: anywhere; }
.security-check { display: flex; align-items: center; gap: 10px; margin: 20px 0 16px; }
.security-check input { width: 18px; height: 18px; flex: 0 0 18px; accent-color: var(--accent); }
.security-sessions { list-style: none; padding: 0; margin: 20px 0 0; }
.security-sessions li { display: flex; align-items: center; justify-content: space-between; gap: 16px; padding: 16px 0; border-top: 1px solid var(--line); }
.session-info { display: flex; flex-wrap: wrap; align-items: baseline; gap: 4px 12px; min-width: 0; }
.session-info > span { color: var(--muted); font-size: 13px; }
.session-agent, .session-dates { flex-basis: 100%; overflow-wrap: anywhere; }
.session-dates { font-variant-numeric: tabular-nums; }
.security-revoke-confirm { margin-top: 20px; padding: 16px; border: 1px solid var(--line-strong); border-radius: var(--control-radius); }
.security-revoke-confirm p { margin: 0; }
.security-empty { color: var(--muted); }
.security-loading { padding-block: 24px; }
.security-loading span { display: block; height: 16px; width: 70%; margin-bottom: 12px; border-radius: 4px; background: var(--line); }
.security-loading span + span { width: 45%; }
@media (max-width: 600px) { .security-header, .security-row { flex-direction: column; } .security-setup { grid-template-columns: minmax(0, 1fr); } .security-setup img { grid-row: 2; } .recovery-codes { grid-template-columns: minmax(0, 1fr); } .security-sessions li { align-items: flex-start; } .security-status { display: block; margin: 6px 0 0; } .security-recovery { padding: 16px; } }
</style>
