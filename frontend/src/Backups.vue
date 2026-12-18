<script setup lang="ts">
import { t, locale } from './locale'
import { computed, onMounted, onUnmounted, ref } from 'vue'

const props = defineProps<{ canWrite: boolean }>()
const emit = defineEmits<{ restored: [] }>()
interface Revision { revision: string; saved_at: string; actor: string; source: string; restored_from: string | null }
interface History { desired_revision: string; applied_revision: string | null; runtime_state: string; runtime_error: string | null; limit: number; revisions: Revision[] }
interface Preview { base_revision: string; source_revision: string; created_at: string; changes: Array<{ key: string; label: string; before: string; after: string; contents_changed?: boolean }> }
const api = import.meta.env.VITE_API_URL ?? ''
const history = ref<History | null>(null)
const preview = ref<Preview | null>(null)
const prepared = ref<Record<string, unknown> | null>(null)
const sourceName = ref('')
const loading = ref(false)
const busy = ref(false)
const error = ref('')
const message = ref('')
const fileInput = ref<HTMLInputElement | null>(null)
const showContent = ref(false)
const backupContent = computed(() => showContent.value && prepared.value ? JSON.stringify(prepared.value.settings, null, 2) : '')
const date = { format: (value: Date) => new Intl.DateTimeFormat(locale(), { dateStyle: 'medium', timeStyle: 'short' }).format(value) }
const errors: Record<string, string> = {
  invalid_dns_backup: 'Не удалось прочитать копию. Выберите JSON-файл, экспортированный из «Контур DNS».',
  backup_checksum_mismatch: 'Контрольная сумма не совпадает. Файл повреждён или изменён.',
  backup_unknown_settings: 'В копии есть неподдерживаемые параметры. Проверьте версию приложения.',
  dns_revision_changed: 'Настройки изменились после проверки копии. Выберите её снова, чтобы обновить сравнение.',
  dns_history_write_failed: 'Не удалось сохранить историю. Проверьте свободное место и доступ к хранилищу.',
  dns_history_unavailable: 'История временно недоступна. Проверьте хранилище и повторите загрузку.',
  dns_revision_not_found: 'Эта версия больше не хранится. Обновите список.',
  soa_serial_exhausted: 'Нельзя увеличить серийный номер одной из зон. Проверьте её SOA.',
}

async function request(path: string, options?: RequestInit) {
  const response = await fetch(api + '/api/v1/dns/' + path, { cache: 'no-store', ...options })
  if (!response.ok) {
    const result = await response.json().catch(() => ({}))
    throw new Error(response.status === 413 ? 'Размер копии не должен превышать 32 МБ.'
      : response.status === 401 ? 'Войдите в панель, чтобы работать с копиями.'
      : response.status === 403 ? 'У вашей роли нет доступа к этому действию.'
      : errors[result.detail] ?? 'Не удалось выполнить действие. Повторите попытку.')
  }
  return response
}

async function refresh() {
  loading.value = true
  error.value = ''
  try { history.value = await (await request('revisions')).json() }
  catch (failure) { error.value = failure instanceof Error ? failure.message : 'Не удалось загрузить историю.' }
  finally { loading.value = false }
}

async function download() {
  error.value = ''
  busy.value = true
  try {
    const response = await request('backups/export')
    const url = URL.createObjectURL(await response.blob())
    const anchor = document.createElement('a')
    anchor.href = url
    anchor.download = 'kontur-dns-' + new Date().toISOString().replace(/[:.]/g, '-') + '.json'
    anchor.click()
    window.setTimeout(() => URL.revokeObjectURL(url), 5000)
  } catch (failure) { error.value = failure instanceof Error ? failure.message : 'Не удалось скачать копию.' }
  finally { busy.value = false }
}

async function prepare(document: Record<string, unknown>, name: string) {
  preview.value = null
  prepared.value = null
  showContent.value = false
  const response = await request('backups/validate', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(document) })
  preview.value = await response.json()
  prepared.value = document
  sourceName.value = name
}

async function selectFile(event: Event) {
  const input = event.target as HTMLInputElement
  const file = input.files?.[0]
  input.value = ''
  if (!file || !props.canWrite || busy.value) return
  busy.value = true
  error.value = message.value = ''
  preview.value = prepared.value = null
  try {
    if (file.size > 32 * 1024 * 1024) throw new Error('Размер копии не должен превышать 32 МБ.')
    let document: Record<string, unknown>
    try { document = JSON.parse(await file.text()) }
    catch { throw new Error(errors.invalid_dns_backup) }
    await prepare(document, file.name)
  } catch (failure) { error.value = failure instanceof Error ? failure.message : errors.invalid_dns_backup }
  finally { busy.value = false }
}

async function selectRevision(row: Revision) {
  if (!props.canWrite || busy.value) return
  error.value = message.value = ''
  busy.value = true
  try { await prepare(await (await request('revisions/' + encodeURIComponent(row.revision))).json(), t('Версия от ') + date.format(new Date(row.saved_at))) }
  catch (failure) { error.value = failure instanceof Error ? failure.message : 'Не удалось проверить версию.' }
  finally { busy.value = false }
}

let active = true
onUnmounted(() => { active = false })
async function restore() {
  if (!props.canWrite || !preview.value || !prepared.value || busy.value) return
  busy.value = true
  error.value = message.value = ''
  try {
    const restored = await (await request('backups/restore?expected_revision=' + encodeURIComponent(preview.value.base_revision), {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(prepared.value),
    })).json()
    preview.value = prepared.value = null
    showContent.value = false
    emit('restored')
    message.value = 'Настройки сохранены. Ожидаем применения DNS…'
    await refresh()
    for (let attempt = 0; attempt < 30 && active; attempt++) {
      const runtime = await (await request('status')).json()
      if (runtime.revision === restored.revision && runtime.state === 'running') {
        message.value = 'Настройки DNS восстановлены и применены.'
        await refresh()
        return
      }
      if (runtime.attempted_revision === restored.revision && runtime.error) throw new Error('DNS не применил восстановленную версию: ' + runtime.error)
      await new Promise(resolve => window.setTimeout(resolve, 1000))
    }
    if (active) { message.value = 'Версия сохранена. Проверьте состояние применения в истории.'; await refresh() }
  } catch (failure) { error.value = failure instanceof Error ? failure.message : 'Не удалось восстановить настройки.' }
  finally { busy.value = false }
}

function state(row: Revision) {
  if (row.revision === history.value?.applied_revision) return 'Применена'
  if (row.revision === history.value?.desired_revision) return history.value.runtime_error ? 'Не применена' : 'Ожидает применения'
  return 'В истории'
}
onMounted(refresh)
</script>

<template>
  <div class="backups">
    <p v-if="error" class="panel error" role="alert">{{ t(error) }}</p>
    <p v-if="message" class="panel success" role="status">{{ t(message) }}</p>
    <section class="panel backup-export">
      <div>
        <h2>{{ t('Копия настроек DNS') }}</h2>
        <p>{{ t('Правила, зоны, локальные записи, категории, адреса внешних списков и параметры резолвера.') }}</p>
        <p class="field-hint">{{ t('Загруженное содержимое внешних списков, пользователи, пароли и журналы в эту копию не входят.') }}</p>
      </div>
      <div class="controls">
        <button type="button" class="primary" :disabled="busy" @click="download">{{ t('Скачать копию') }}</button>
        <button v-if="canWrite" type="button" :disabled="busy" @click="fileInput?.click()">{{ t('Выбрать файл') }}</button>
        <input ref="fileInput" hidden type="file" accept=".json,application/json" tabindex="-1" :aria-label="t('Копия настроек DNS')" @change="selectFile">
      </div>
    </section>

    <section v-if="preview" class="panel backup-preview" aria-labelledby="backup-preview-title">
      <div class="panel-heading"><div><h2 id="backup-preview-title">{{ t('Проверка перед восстановлением') }}</h2><p>{{ sourceName }}</p></div><button type="button" :disabled="busy" @click="preview = prepared = null">{{ t('Закрыть') }}</button></div>
      <p class="field-hint">{{ preview.changes.length ? t('Изменения относительно сохранённых настроек:') : t('Копия совпадает с сохранёнными настройками.') }}</p>
      <div v-if="preview.changes.length" class="backup-table-wrap">
        <table class="backup-table"><thead><tr><th>{{ t('Раздел') }}</th><th>{{ t('Сейчас') }}</th><th>{{ t('В копии') }}</th></tr></thead>
          <tbody><tr v-for="change in preview.changes" :key="change.key"><th scope="row">{{ t(change.label) }}</th><td>{{ change.before }}</td><td>{{ change.after }}<small v-if="change.contents_changed">{{ t('Содержимое изменено') }}</small></td></tr></tbody>
        </table>
      </div>
      <details class="backup-content" @toggle="showContent = ($event.target as HTMLDetailsElement).open">
        <summary>{{ t('Посмотреть настройки из копии') }}</summary><pre v-if="showContent">{{ backupContent }}</pre>
      </details>
      <p class="field-hint">{{ t('Восстановление заменит настройки во всех разделах DNS. Резолвер перезапустится; кэш заполнится заново. Для зон с изменениями серийный номер SOA увеличится автоматически.') }}</p>
      <div class="form-footer"><button type="button" class="primary" :disabled="busy || !canWrite || !preview.changes.length" @click="restore">{{ busy ? t('Восстанавливаем…') : t('Восстановить настройки') }}</button></div>
    </section>

    <section class="panel backup-history">
      <div class="panel-heading"><div><h2>{{ t('История настроек') }}</h2><p class="field-hint">{{ history ? t('До ') + history.limit + t(' версий, включая последнюю рабочую. Восстановление создаёт новую версию.') : t('Сохранение и восстановление создают новую версию.') }}</p></div><button type="button" :disabled="loading || busy" @click="refresh">{{ t('Обновить') }}</button></div>
      <p v-if="loading" role="status">{{ t('Загружаем историю…') }}</p>
      <div v-if="history?.revisions.length" class="backup-table-wrap">
        <table class="backup-table history-table"><thead><tr><th>{{ t('Дата') }}</th><th>{{ t('Автор') }}</th><th>{{ t('Изменение') }}</th><th>{{ t('Состояние') }}</th><th :aria-label="t('Действие')"></th></tr></thead>
          <tbody><tr v-for="row in history.revisions" :key="row.revision">
            <td><time :datetime="row.saved_at">{{ date.format(new Date(row.saved_at)) }}</time><small :title="row.revision">{{ row.revision.slice(0, 12) }}</small></td>
            <td>{{ row.actor === 'Система' ? t('Система') : row.actor.startsWith('Мастер ') ? t('Мастер ') + row.actor.slice('Мастер '.length) : row.actor }}</td><td>{{ row.source === 'restore' ? t('Восстановление') : row.source === 'baseline' ? t('Исходные настройки') : t('Сохранение') }}</td>
            <td><span :class="{ 'revision-applied': row.revision === history.applied_revision }">{{ t(state(row)) }}</span></td>
            <td><button v-if="canWrite" type="button" :disabled="busy || row.revision === history.desired_revision" :aria-label="t('Проверить версию от ') + date.format(new Date(row.saved_at))" @click="selectRevision(row)">{{ t('Проверить') }}</button></td>
          </tr></tbody>
        </table>
      </div>
      <p v-else-if="!loading && !error" class="empty-state">{{ t('Сохранённых версий пока нет.') }}</p>
    </section>
  </div>
</template>

<style scoped>
.backups { display: grid; gap: 18px; min-width: 0; }
.backups > .panel { min-width: 0; }
.backup-export { display: flex; align-items: flex-start; justify-content: space-between; flex-wrap: wrap; gap: 18px 28px; }
.backup-export > div:first-child { flex: 1 1 360px; min-width: 0; }
h2 { margin: 0; font-size: 17px; }
p { margin: 8px 0 0; color: var(--muted); font-size: 13px; line-height: 1.6; overflow-wrap: anywhere; }
.backup-export .controls { flex-wrap: wrap; }
.panel-heading { flex-wrap: wrap; gap: 14px; }
.panel-heading > div { min-width: 0; flex: 1; }
.backup-table-wrap { max-width: 100%; overflow: auto; margin-top: 16px; }
.backup-table { border-collapse: collapse; width: 100%; font-size: 13px; text-align: left; }
.backup-table :is(td, th) { padding: 13px 14px 13px 0; border-bottom: 1px solid var(--line); vertical-align: top; font-weight: 400; overflow-wrap: anywhere; }
.backup-table thead th { color: var(--muted); font-size: 12px; }
.backup-table tbody th { color: var(--text); }
.backup-table td > small { display: block; margin-top: 4px; color: var(--muted); font-size: 11px; }
.backup-preview .backup-table { table-layout: fixed; }
.history-table { min-width: 570px; }
.history-table :is(td, th) { white-space: nowrap; }
.history-table td:last-child { text-align: right; padding-right: 0; }
.history-table small { display: block; margin-top: 4px; color: var(--muted); font: 11px/1.4 var(--mono); }
.revision-applied { color: var(--ok); }
.backup-content { margin: 16px 0; border-block: 1px solid var(--line); }
.backup-content summary { padding: 13px 0; cursor: pointer; font-size: 13px; }
.backup-content pre { max-height: 320px; overflow: auto; padding: 14px; margin: 0 0 14px; background: var(--input); color: var(--text); font: 12px/1.6 var(--mono); border-radius: var(--control-radius); white-space: pre-wrap; overflow-wrap: anywhere; }
.backups > .error { margin: 0; color: var(--error); }
.backups > .success { margin: 0; color: var(--ok); }
@media (max-width: 560px) { .backup-export .controls { width: 100%; } .backup-export .controls button { flex: 1 1 auto; } }
</style>
