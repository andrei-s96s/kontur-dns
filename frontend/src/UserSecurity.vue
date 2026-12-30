<script setup lang="ts">
import { t, locale } from './locale'
import { nextTick, onUnmounted, ref } from 'vue'

const props = defineProps<{ user: { id: string; username: string; mfa_enabled?: boolean }; allowed: boolean }>()
const emit = defineEmits<{ reset: [] }>()
const dialog = ref<HTMLDialogElement | null>(null)
const passwordInput = ref<HTMLInputElement | null>(null)
const password = ref('')
const code = ref('')
const confirmed = ref(false)
const busy = ref(false)
const error = ref('')
const message = ref('')
const api = import.meta.env.VITE_API_URL ?? ''
function clear() { password.value = code.value = ''; confirmed.value = false; error.value = '' }
interface Session {
  id: string; ip: string; user_agent: string; last_seen_at: number; expires_at: number
  mfa_verified: boolean; enrollment_only: boolean
}
const sessions = ref<Session[]>([])
const view = ref<'list' | 'revoke' | 'reset'>('list')
const selected = ref<Session | null>(null)
const endpoint = () => api + '/api/v1/users/' + encodeURIComponent(props.user.id)
const date = (seconds: number) => new Date(seconds * 1000).toLocaleString(locale())
async function open(mode: 'list' | 'reset' | 'revoke', session: Session | null = null) {
  if (!props.allowed || busy.value) return
  clear()
  message.value = ''
  view.value = mode
  selected.value = session
  if (!dialog.value?.open) dialog.value?.showModal()
  if (mode !== 'list') {
    await nextTick()
    passwordInput.value?.focus()
    return
  }
  busy.value = true
  sessions.value = []
  try {
    const response = await fetch(endpoint() + '/sessions', { cache: 'no-store' })
    if (!response.ok) throw new Error()
    sessions.value = (await response.json()).sessions
  } catch { error.value = 'Не удалось загрузить сессии пользователя.' }
  finally { busy.value = false }
}
async function submit() {
  if (!props.allowed || busy.value || !confirmed.value) return
  busy.value = true
  error.value = ''
  try {
    const revoke = view.value === 'revoke'
    const path = revoke ? '/sessions/' + encodeURIComponent(selected.value?.id ?? 'all') + '/revoke' : '/mfa/reset'
    const response = await fetch(endpoint() + path, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, cache: 'no-store',
      body: JSON.stringify({ current_password: password.value, code: code.value.trim() }),
    })
    const body = await response.json().catch(() => ({}))
    if (!response.ok) {
      const messages: Record<string, string> = {
        session_not_found: 'Эта сессия уже завершена. Обновите список.',
        current_password_invalid: 'Ваш текущий пароль неверен.', mfa_code_invalid: 'Ваш код 2FA неверен или уже использован.',
        mfa_not_enabled: 'У этого пользователя уже нет подключённой 2FA. Обновите список.',
        edit_own_mfa_in_security: 'Свою двухфакторную защиту изменяйте во вкладке «Вход и сессии».',
        roles_manage_required_for_privileged_role: 'Для этой учётной записи нужно право управления ролями.',
        mfa_temporarily_locked: 'Проверка 2FA временно заблокирована. Повторите позже.',
        authentication_temporarily_locked: 'Подтверждение временно заблокировано. Повторите позже.',
      }
      throw new Error(messages[body.detail] ?? (revoke ? 'Не удалось завершить сессию.' : response.status === 403 ? 'У вашей роли нет права сбрасывать 2FA этой учётной записи.' : 'Не удалось сбросить 2FA. Повторите попытку.'))
    }
    dialog.value?.close()
    message.value = revoke ? (selected.value ? 'Сессия завершена.' : 'Сессии пользователя на этом узле завершены.') : '2FA сброшена. Сессии пользователя завершены.'
    emit('reset')
  } catch (failure) { error.value = failure instanceof Error ? failure.message : 'Не удалось выполнить действие. Повторите попытку.' }
  finally { busy.value = false; password.value = code.value = '' }
}
onUnmounted(clear)
</script>
<template>
  <div class="mfa-reset">
    <button type="button" class="quiet" :disabled="!allowed || busy" @click="open('list')">{{ t('Сессии') }}</button>
    <button v-if="user.mfa_enabled" type="button" class="quiet danger" :disabled="!allowed || busy" @click="open('reset')">{{ t('Сбросить 2FA') }}</button>
    <p v-if="message" class="field-hint" role="status">{{ t(message) }}</p>
    <dialog ref="dialog" class="reset-dialog" :aria-label="t(view === 'reset' ? 'Сброс 2FA: ' : 'Сессии на этом узле') + ' ' + user.username"
      @cancel="busy && view !== 'list' && $event.preventDefault()" @close="clear" @click.self="!busy && dialog?.close()">
      <div v-if="view === 'list'" class="session-list">
        <h2>{{ t('Сессии на этом узле') }} · {{ user.username }}</h2>
        <p v-if="busy" role="status">{{ t('Загрузка…') }}</p>
        <p v-else-if="error" class="error" role="alert">{{ t(error) }}</p>
        <p v-else-if="!sessions.length">{{ t('Нет активных сессий на этом узле.') }}</p>
        <section v-for="row in sessions" :key="row.id" class="session-entry">
          <strong>{{ row.ip || '—' }} · {{ row.enrollment_only ? t('Настройка 2FA') : row.mfa_verified ? t('Вход с 2FA') : t('Вход без 2FA') }}</strong>
          <p>{{ row.user_agent }}</p>
          <p>{{ t('Последняя активность') }} · {{ date(row.last_seen_at) }}<br>{{ t('Истекает') }} · {{ date(row.expires_at) }}</p>
          <button type="button" class="quiet" @click="open('revoke', row)">{{ t('Завершить сессию') }}</button>
        </section>
        <div class="controls">
          <button type="button" @click="dialog?.close()">{{ t('Закрыть') }}</button>
          <button type="button" :disabled="busy" @click="open('list')">{{ t('Обновить') }}</button>
          <button v-if="sessions.length" type="button" class="danger" @click="open('revoke')">{{ t('Завершить все') }}</button>
        </div>
      </div>
      <form v-else @submit.prevent="submit">
        <template v-if="view === 'revoke'">
          <h2>{{ t(selected ? 'Завершить сессию' : 'Завершить все сессии на этом узле') }} · {{ user.username }}?</h2>
          <p v-if="selected">{{ selected.ip }} · {{ selected.user_agent }} · {{ date(selected.last_seen_at) }}</p>
          <p>{{ t('Потребуется повторный вход. Пароль, ключ 2FA и резервные коды сохранятся.') }}</p>
        </template>
        <template v-else>
        <h2>{{ t('Сбросить 2FA пользователя') }} {{ user.username }}?</h2>
        <p>{{ t('Текущий ключ и резервные коды перестанут действовать, все сессии пользователя завершатся. Если 2FA обязательна, при следующем входе понадобится подключить её заново.') }}</p>
        </template>
        <label>{{ t('Ваш текущий пароль') }}<input ref="passwordInput" v-model="password" type="password" autocomplete="current-password" maxlength="1024" required :disabled="busy"></label>
        <label>{{ t('Ваш код 2FA или резервный код') }}<input v-model="code" autocomplete="one-time-code" maxlength="128" :disabled="busy"><small>{{ t('Введите код, если 2FA включена у вашей учётной записи.') }}</small></label>
        <label class="reset-confirm"><input v-model="confirmed" type="checkbox" required :disabled="busy">{{ t(view === 'revoke' ? 'Подтверждаю завершение доступа' : 'Подтверждаю сброс защиты этой учётной записи') }}</label>
        <p v-if="error" class="error" role="alert">{{ t(error) }}</p>
        <div class="controls"><button type="button" :disabled="busy" @click="dialog?.close()">{{ t('Отмена') }}</button><button type="submit" class="primary" :disabled="busy || !confirmed">{{ busy ? t('Выполняем…') : t(view === 'revoke' ? 'Завершить' : 'Сбросить защиту') }}</button></div>
      </form>
    </dialog>
  </div>
</template>
<style scoped>
.mfa-reset, .controls { display: flex; flex-wrap: wrap; gap: 8px; min-width: 0; }
.session-list, .session-entry { display: grid; gap: 12px; min-width: 0; }
.session-entry { padding: 16px 0; border-top: 1px solid var(--line); overflow-wrap: anywhere; }
.session-entry p { margin: 0; }
.session-entry button { justify-self: start; }
.reset-dialog { width: min(560px, calc(100vw - 32px)); max-height: calc(100dvh - 32px); padding: 24px; overflow: auto; border: 1px solid var(--line-strong); border-radius: var(--radius); background: var(--panel); color: var(--text); }
.reset-dialog::backdrop { background: rgb(0 0 0 / .65); }
form, label { display: grid; gap: 10px; min-width: 0; }
form { gap: 18px; }
h2, p { overflow-wrap: anywhere; }
p, small { color: var(--muted); font-size: 13px; line-height: 1.6; }
input { min-width: 0; width: 100%; }
.reset-confirm { display: flex; align-items: flex-start; gap: 10px; font-size: 13px; }
.reset-confirm input { width: 18px; height: 18px; min-height: 18px; flex: 0 0 18px; margin-top: 3px; }
.error { color: var(--error); }
</style>
