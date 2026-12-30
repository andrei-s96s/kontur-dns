<script setup lang="ts">
import { t, locale } from './locale'
import { computed, nextTick, onBeforeUnmount, ref } from 'vue'

const props = defineProps<{ canManage: boolean }>()
const emit = defineEmits<{ restored: [] }>()
const api = import.meta.env.VITE_API_URL ?? ''
interface Preview {
  base_revision: string
  expected_state: string
  created_at: string
  summary: { users: number; directory_users: number; custom_roles: number; mfa_accounts: number }
  dns_changes: Array<{ key: string; label: string; before: string; after: string }>
  users: Array<{ username: string; role: string; active: boolean }>
  dns: Record<string, unknown>
  roles: Record<string, unknown>
  security_policy: Record<string, unknown>
  clickhouse: Record<string, unknown> | null
  integrations: Record<string, unknown>
}
const mode = ref<'export' | 'restore'>('export')
const passphrase = ref('')
const repeatPassphrase = ref('')
const currentPassword = ref('')
const code = ref('')
const file = ref<File | null>(null)
const archive = ref<Record<string, unknown> | null>(null)
const preview = ref<Preview | null>(null)
const confirmed = ref(false)
const busy = ref(false)
const error = ref('')
const message = ref('')
const completed = ref(false)
const selectedName = ref('')
const date = { format: (value: Date) => new Intl.DateTimeFormat(locale(), { dateStyle: 'medium', timeStyle: 'short' }).format(value) }
const previewSettings = computed(() => preview.value ? JSON.stringify({ dns: preview.value.dns,
  roles: preview.value.roles, security_policy: preview.value.security_policy,
  clickhouse: preview.value.clickhouse, integrations: preview.value.integrations }, null, 2) : '')
const exportReady = computed(() => props.canManage && passphrase.value.length >= 12
  && passphrase.value === repeatPassphrase.value && currentPassword.value.length > 0 && !busy.value)
const errors: Record<string, string> = {
  full_backup_mfa_clock_out_of_range: 'Восстановление не выполнено: время сервера не согласовано с последним кодом 2FA. Проверьте синхронизацию времени и повторите проверку копии.',
  full_backup_invalid_or_wrong_password: 'Не удалось открыть копию. Проверьте пароль; файл также может быть повреждён.',
  invalid_full_backup_contents: 'Копия содержит неподдерживаемые или некорректные настройки.',
  invalid_full_backup_request: 'Проверьте заполнение полей и формат файла.',
  full_backup_local_administrator_required: 'В копии должен быть активный локальный администратор с правами управления пользователями, ролями и безопасностью.',
  full_backup_state_changed: 'Настройки изменились после проверки. Проверьте копию ещё раз.',
  full_restore_in_progress: 'Восстановление уже выполняется. Дождитесь завершения.',
  full_restore_busy: 'Не удалось дождаться завершения текущих операций. Повторите попытку.',
  full_restore_prepare_failed: 'Не удалось подготовить восстановление. Проверьте свободное место и доступ к хранилищу.',
  full_restore_failed_rolled_back: 'Восстановление не завершено. Прежние настройки возвращены; проверьте состояние DNS.',
  full_restore_recovery_required: 'Восстановление прервано из-за ошибки хранилища. Для восстановления прежнего состояния нужен перезапуск API.',
  current_password_invalid: 'Текущий пароль не подходит.',
  mfa_code_invalid: 'Код двухфакторной защиты не подходит или уже использован.',
  mfa_temporarily_locked: 'Слишком много неверных кодов. Повторите попытку через несколько минут.',
  local_administrator_required: 'Полная копия доступна локальному администратору.',
  soa_serial_exhausted: 'Нельзя увеличить серийный номер одной из зон. Проверьте её SOA.',
}

async function request(action: string, body: Record<string, unknown>) {
  const response = await fetch(api + '/api/v1/backup/full/' + action, { method: 'POST',
    headers: { 'Content-Type': 'application/json' }, cache: 'no-store', body: JSON.stringify(body) })
  if (!response.ok) {
    const result = await response.json().catch(() => ({}))
    const detail = typeof result.detail === 'string' ? result.detail : result.detail?.code
    throw new Error(response.status === 413 ? 'Размер файла не должен превышать 64 МБ.'
      : response.status === 401 && !errors[detail] ? 'Войдите в панель, чтобы продолжить.'
      : response.status === 403 && !errors[detail] ? 'Нужны права управления пользователями, ролями и безопасностью.'
      : errors[detail] ?? 'Не удалось выполнить действие. Повторите попытку.')
  }
  return response
}

function clearProof() { currentPassword.value = ''; code.value = '' }
function clearPreview() { preview.value = null; archive.value = null; confirmed.value = false }
function reset(next: 'export' | 'restore') {
  mode.value = next
  passphrase.value = repeatPassphrase.value = error.value = message.value = ''
  file.value = null
  selectedName.value = ''
  clearProof()
  clearPreview()
}

function openArchive(selected: File) {
  if (busy.value || completed.value) return
  reset('restore')
  file.value = selected
  selectedName.value = selected.name
  void nextTick(() => document.getElementById('restore-passphrase')?.focus())
}
defineExpose({openArchive})

async function download() {
  if (!exportReady.value) return
  busy.value = true
  error.value = message.value = ''
  try {
    const response = await request('export', { passphrase: passphrase.value,
      current_password: currentPassword.value, code: code.value })
    const url = URL.createObjectURL(await response.blob())
    const anchor = document.createElement('a')
    anchor.href = url
    anchor.download = 'kontur-full-' + new Date().toISOString().replace(/[:.]/g, '-') + '.encrypted.json'
    anchor.click()
    window.setTimeout(() => URL.revokeObjectURL(url), 5000)
    passphrase.value = repeatPassphrase.value = ''
    message.value = 'Зашифрованная копия скачана. Сохраните пароль отдельно: без него копию нельзя открыть.'
  } catch (failure) { error.value = failure instanceof Error ? failure.message : 'Не удалось скачать копию.' }
  finally { busy.value = false; clearProof() }
}

function selectFile(event: Event) {
  const input = event.target as HTMLInputElement
  file.value = input.files?.[0] ?? null
  input.value = ''
  selectedName.value = file.value?.name ?? ''
  error.value = message.value = ''
  clearPreview()
  if (file.value && file.value.size > 64 * 1024 * 1024) {
    error.value = 'Размер файла не должен превышать 64 МБ.'
    file.value = null
  }
}

async function validate() {
  if (!props.canManage || !file.value || !passphrase.value || busy.value) return
  busy.value = true
  error.value = message.value = ''
  clearPreview()
  try {
    let parsed: Record<string, unknown>
    try { parsed = JSON.parse(await file.value.text()) }
    catch { throw new Error('Не удалось прочитать файл. Выберите зашифрованную полную копию «Контур DNS».') }
    const response = await request('validate', { archive: parsed, passphrase: passphrase.value })
    preview.value = await response.json()
    archive.value = parsed
  } catch (failure) { error.value = failure instanceof Error ? failure.message : 'Не удалось проверить копию.' }
  finally { busy.value = false }
}

async function restore() {
  if (!props.canManage || !preview.value || !archive.value || !confirmed.value || !currentPassword.value || busy.value) return
  busy.value = true
  error.value = message.value = ''
  try {
    await request('restore', { archive: archive.value, passphrase: passphrase.value,
      current_password: currentPassword.value, code: code.value, expected_revision: preview.value.base_revision,
      expected_state: preview.value.expected_state, confirm: true })
    passphrase.value = ''
    file.value = null
    clearPreview()
    completed.value = true
    message.value = 'Полная копия восстановлена, DNS применил настройки. Все сеансы завершены. Войдите с учётной записью из копии.'
    emit('restored')
  } catch (failure) {
    error.value = failure instanceof Error ? failure.message : 'Не удалось восстановить копию.'
    confirmed.value = false
  } finally { busy.value = false; clearProof() }
}

onBeforeUnmount(() => { passphrase.value = repeatPassphrase.value = ''; clearProof(); clearPreview() })
</script>

<template>
  <section class="panel full-backup" aria-labelledby="full-backup-title" :aria-busy="busy">
    <div class="panel-heading">
      <div><h2 id="full-backup-title">{{ t('Полная зашифрованная копия') }}</h2>
        <p>{{ t('Настройки DNS, пользователи, роли, политика безопасности, двухфакторная защита и подключения.') }}</p>
      </div><span class="encryption-label">AES-256-GCM</span>
    </div>
    <p class="field-hint">{{ t('Копия содержит секреты подключений и защищена отдельным паролем. Журналы, активные сеансы и ключи сервера в неё не входят.') }}</p>
    <p v-if="!canManage" class="field-hint">{{ t('Для работы с полной копией нужны права управления пользователями, ролями и безопасностью.') }}</p>
    <p v-if="error" class="backup-feedback error" role="alert">{{ t(error) }}</p>
    <p v-if="message" class="backup-feedback success" role="status">{{ t(message) }}</p>
    <a v-if="completed" class="login-link" href="/login">{{ t('Войти в панель') }}</a>
    <template v-else-if="canManage">
      <div class="backup-modes" role="group" :aria-label="t('Действие с полной копией')">
        <button type="button" :aria-pressed="mode === 'export'" :disabled="busy" @click="reset('export')">{{ t('Создать копию') }}</button>
        <button type="button" :aria-pressed="mode === 'restore'" :disabled="busy" @click="reset('restore')">{{ t('Восстановить из файла') }}</button>
      </div>
      <form v-if="mode === 'export'" @submit.prevent="download">
        <div class="backup-fields">
          <label>{{ t('Пароль новой копии') }}<input v-model="passphrase" :aria-label="t('Пароль новой копии')" type="password" autocomplete="new-password" minlength="12" maxlength="1024" required :disabled="busy"><small>{{ t('Не менее 12 символов. Этот пароль понадобится при восстановлении.') }}</small></label>
          <label>{{ t('Повторите пароль копии') }}<input v-model="repeatPassphrase" :aria-label="t('Повторите пароль копии')" type="password" autocomplete="new-password" maxlength="1024" required :disabled="busy"><small v-if="repeatPassphrase && repeatPassphrase !== passphrase" class="error">{{ t('Пароли не совпадают.') }}</small></label>
          <label>{{ t('Текущий пароль учётной записи') }}<input v-model="currentPassword" :aria-label="t('Текущий пароль учётной записи')" type="password" autocomplete="current-password" maxlength="1024" required :disabled="busy"></label>
          <label>{{ t('Код 2FA или код восстановления') }}<input v-model="code" :aria-label="t('Код 2FA или код восстановления')" type="text" autocomplete="one-time-code" maxlength="128" spellcheck="false" :disabled="busy"><small>{{ t('Заполните, если у вашей учётной записи включена 2FA.') }}</small></label>
        </div>
        <div class="form-footer"><button class="primary" type="submit" :disabled="!exportReady">{{ busy ? t('Создаём копию…') : t('Скачать зашифрованную копию') }}</button></div>
      </form>
      <form v-else @submit.prevent="preview ? restore() : validate()">
        <div class="backup-fields">
          <label>{{ t('Зашифрованная копия') }}<input :aria-label="t('Зашифрованная копия')" type="file" accept=".json,application/json" :disabled="busy" @change="selectFile"><small>{{ selectedName || t('Файл .encrypted.json, до 64 МБ.') }}</small></label>
          <label>{{ t('Пароль копии') }}<input id="restore-passphrase" v-model="passphrase" :aria-label="t('Пароль копии')" type="password" autocomplete="off" maxlength="1024" required :disabled="busy" @input="clearPreview"><small>{{ t('Пароль, заданный при создании этой копии.') }}</small></label>
        </div>
        <div v-if="!preview" class="form-footer"><button type="submit" :disabled="busy || !file || !passphrase">{{ busy ? t('Проверяем копию…') : t('Проверить содержимое') }}</button></div>
        <div v-else class="full-preview">
          <h3>{{ t('Проверка перед восстановлением') }}</h3>
          <p>{{ t('Копия от') }} {{ date.format(new Date(preview.created_at)) }}{{ t('. Она заменит текущую конфигурацию.') }}</p>
          <dl class="backup-summary"><div><dt>{{ t('Локальных пользователей') }}</dt><dd>{{ preview.summary.users }}</dd></div><div><dt>{{ t('Учётных записей каталога') }}</dt><dd>{{ preview.summary.directory_users }}</dd></div><div><dt>{{ t('Своих ролей') }}</dt><dd>{{ preview.summary.custom_roles }}</dd></div><div><dt>{{ t('Учётных записей с 2FA') }}</dt><dd>{{ preview.summary.mfa_accounts }}</dd></div></dl>
          <div v-if="preview.dns_changes.length" class="backup-table-wrap"><table><thead><tr><th>{{ t('Настройки DNS') }}</th><th>{{ t('Сейчас') }}</th><th>{{ t('В копии') }}</th></tr></thead><tbody><tr v-for="change in preview.dns_changes" :key="change.key"><th scope="row">{{ t(change.label) }}</th><td>{{ change.before }}</td><td>{{ change.after }}</td></tr></tbody></table></div>
          <p v-else class="field-hint">{{ t('Настройки DNS совпадают с текущими.') }}</p>
          <details><summary>{{ t('Пользователи в копии') }}</summary><ul class="preview-users"><li v-for="user in preview.users" :key="user.username"><strong>{{ user.username }}</strong><span>{{ user.role }} · {{ user.active ? t('Активен') : t('Отключён') }}</span></li></ul></details>
          <details><summary>{{ t('Посмотреть настройки из копии') }}</summary><pre>{{ previewSettings }}</pre></details>
          <p class="field-hint">{{ t('После применения DNS все сеансы завершатся. Понадобится пароль пользователя и его 2FA из копии. При ошибке применения прежняя конфигурация будет возвращена.') }}</p>
          <p v-if="preview.summary.mfa_accounts" class="field-hint">{{ t('Коды восстановления 2FA из копии будут сброшены. После входа создайте новые коды в настройках своего профиля.') }}</p>
          <div class="backup-fields proof-fields">
            <label>{{ t('Текущий пароль учётной записи') }}<input v-model="currentPassword" :aria-label="t('Текущий пароль учётной записи')" type="password" autocomplete="current-password" maxlength="1024" required :disabled="busy"></label>
            <label>{{ t('Код 2FA или код восстановления') }}<input v-model="code" :aria-label="t('Код 2FA или код восстановления')" type="text" autocomplete="one-time-code" maxlength="128" spellcheck="false" :disabled="busy"><small>{{ t('Заполните, если у вашей учётной записи включена 2FA.') }}</small></label>
          </div>
          <label class="backup-confirm"><input v-model="confirmed" type="checkbox" :disabled="busy" required><span>{{ t('Подтверждаю замену настроек и учётных записей содержимым копии.') }}</span></label>
          <div class="form-footer"><button type="button" :disabled="busy" @click="clearPreview">{{ t('Отменить') }}</button><button type="submit" class="primary" :disabled="busy || !confirmed || !currentPassword">{{ busy ? t('Восстанавливаем и проверяем DNS…') : t('Восстановить полную копию') }}</button></div>
        </div>
      </form>
    </template>
  </section>
</template>

<style scoped>
.full-backup { min-width: 0; margin-bottom: 18px; }
.panel-heading { flex-wrap: wrap; gap: 12px; align-items: flex-start; }
.panel-heading > div { min-width: 0; flex: 1 1 320px; }
h2 { margin: 0; font-size: 17px; }
h3 { margin: 0; font-size: 15px; }
p { margin: 8px 0 0; color: var(--muted); font-size: 13px; line-height: 1.6; overflow-wrap: anywhere; }
.encryption-label { color: var(--muted); font: 11px/1.6 var(--mono); white-space: nowrap; }
.backup-modes { display: flex; gap: 8px; flex-wrap: wrap; margin: 20px 0; }
.backup-modes button[aria-pressed="true"] { border-color: var(--accent); color: var(--text); background: var(--input); }
.backup-fields { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 18px 24px; }
.backup-fields label { display: flex; flex-direction: column; gap: 8px; min-width: 0; font-size: 13px; color: var(--text); }
.backup-fields input { width: 100%; min-width: 0; }
.backup-fields input[type="file"] { padding: 8px; font-size: 12px; }
.backup-fields small { min-width: 0; overflow-wrap: anywhere; font-size: 12px; color: var(--muted); line-height: 1.5; }
.form-footer { display: flex; flex-wrap: wrap; justify-content: flex-end; gap: 10px; margin-top: 20px; }
.full-preview { border-top: 1px solid var(--line); margin-top: 24px; padding-top: 22px; }
.backup-summary { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 16px; margin: 20px 0; }
.backup-summary div { padding-left: 12px; border-left: 2px solid var(--line); min-width: 0; }
dt { font-size: 12px; line-height: 1.5; color: var(--muted); }
dd { margin: 7px 0 0; font: 22px/1.2 var(--mono); color: var(--text); }
.backup-table-wrap { overflow-x: auto; max-width: 100%; margin: 18px 0; }
table { border-collapse: collapse; table-layout: fixed; width: 100%; text-align: left; font-size: 13px; }
:is(td, th) { padding: 12px 14px 12px 0; border-bottom: 1px solid var(--line); vertical-align: top; font-weight: 400; overflow-wrap: anywhere; }
thead th { color: var(--muted); font-size: 12px; }
details { border-bottom: 1px solid var(--line); }
summary { padding: 14px 0; cursor: pointer; font-size: 13px; }
pre { max-height: 320px; padding: 14px; margin: 0 0 14px; overflow: auto; background: var(--input); color: var(--text); font: 12px/1.6 var(--mono); border-radius: var(--control-radius); white-space: pre-wrap; overflow-wrap: anywhere; }
.preview-users { list-style: none; padding: 0; margin: 0 0 14px; }
.preview-users li { display: flex; flex-wrap: wrap; justify-content: space-between; gap: 8px; padding: 8px 0; font-size: 13px; overflow-wrap: anywhere; }
.preview-users span { color: var(--muted); }
.proof-fields { margin-top: 20px; }
.backup-confirm { display: flex; align-items: flex-start; gap: 10px; margin-top: 20px; font-size: 13px; line-height: 1.6; }
.backup-confirm input { flex: 0 0 auto; margin-top: 4px; }
.backup-feedback { padding: 12px 0; }
.full-backup .error { color: var(--error); }
.full-backup .success { color: var(--ok); }
.login-link { display: inline-block; margin-top: 16px; color: var(--accent); }
:is(button, input, summary, a):focus-visible { outline: 2px solid var(--accent); outline-offset: 3px; }
@media (max-width: 650px) { .backup-fields { grid-template-columns: 1fr; } .backup-summary { grid-template-columns: repeat(2, minmax(0, 1fr)); } .form-footer button { flex: 1 1 200px; } }
</style>
