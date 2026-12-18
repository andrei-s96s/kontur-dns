<script setup lang="ts">
import { t } from './locale'
import { nextTick, onUnmounted, ref } from 'vue'

const props = defineProps<{ user: { id: string; username: string }; allowed: boolean }>()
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
async function open() { clear(); dialog.value?.showModal(); await nextTick(); passwordInput.value?.focus() }
async function reset() {
  if (!props.allowed || busy.value || !confirmed.value) return
  busy.value = true
  error.value = ''
  try {
    const response = await fetch(api + '/api/v1/users/' + encodeURIComponent(props.user.id) + '/mfa/reset', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, cache: 'no-store',
      body: JSON.stringify({ current_password: password.value, code: code.value.trim() }),
    })
    const body = await response.json().catch(() => ({}))
    if (!response.ok) {
      const messages: Record<string, string> = {
        current_password_invalid: 'Ваш текущий пароль неверен.', mfa_code_invalid: 'Ваш код 2FA неверен или уже использован.',
        mfa_not_enabled: 'У этого пользователя уже нет подключённой 2FA. Обновите список.',
        edit_own_mfa_in_security: 'Свою двухфакторную защиту изменяйте во вкладке «Вход и сессии».',
        roles_manage_required_for_privileged_role: 'Для этой учётной записи нужно право управления ролями.',
        mfa_temporarily_locked: 'Проверка 2FA временно заблокирована. Повторите позже.',
        authentication_temporarily_locked: 'Подтверждение временно заблокировано. Повторите позже.',
      }
      throw new Error(messages[body.detail] ?? (response.status === 403 ? 'У вашей роли нет права сбрасывать 2FA этой учётной записи.' : 'Не удалось сбросить 2FA. Повторите попытку.'))
    }
    dialog.value?.close()
    message.value = '2FA сброшена. Сессии пользователя завершены.'
    emit('reset')
  } catch (failure) { error.value = failure instanceof Error ? failure.message : 'Не удалось сбросить 2FA.' }
  finally { busy.value = false; password.value = code.value = '' }
}
onUnmounted(clear)
</script>
<template>
  <div class="mfa-reset">
    <button type="button" class="quiet danger" :disabled="!allowed" @click="open">{{ t('Сбросить 2FA') }}</button>
    <p v-if="message" class="field-hint" role="status">{{ t(message) }}</p>
    <dialog ref="dialog" class="reset-dialog" :aria-label="t('Сброс 2FA: ') + user.username" @cancel="busy && $event.preventDefault()" @close="clear">
      <form @submit.prevent="reset">
        <h2>{{ t('Сбросить 2FA пользователя') }} {{ user.username }}?</h2>
        <p>{{ t('Текущий ключ и резервные коды перестанут действовать, все сессии пользователя завершатся. Если 2FA обязательна, при следующем входе понадобится подключить её заново.') }}</p>
        <label>{{ t('Ваш текущий пароль') }}<input ref="passwordInput" v-model="password" type="password" autocomplete="current-password" maxlength="1024" required :disabled="busy"></label>
        <label>{{ t('Ваш код 2FA или резервный код') }}<input v-model="code" autocomplete="one-time-code" maxlength="128" :disabled="busy"><small>{{ t('Введите код, если 2FA включена у вашей учётной записи.') }}</small></label>
        <label class="reset-confirm"><input v-model="confirmed" type="checkbox" required :disabled="busy">{{ t('Подтверждаю сброс защиты этой учётной записи') }}</label>
        <p v-if="error" class="error" role="alert">{{ t(error) }}</p>
        <div class="controls"><button type="button" :disabled="busy" @click="dialog?.close()">{{ t('Отмена') }}</button><button type="submit" class="primary" :disabled="busy || !confirmed">{{ busy ? t('Сбрасываем…') : t('Сбросить защиту') }}</button></div>
      </form>
    </dialog>
  </div>
</template>
<style scoped>
.mfa-reset { min-width: 0; }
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
