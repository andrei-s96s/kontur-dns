<script setup lang="ts">
import { t, locale } from './locale'
import { computed, onMounted, onUnmounted, ref } from 'vue'

const props = withDefaults(defineProps<{ canWrite: boolean; canConfigure?: boolean; canRead?: boolean }>(), { canRead: true })
interface Alert { id: string; title: string; severity: string; message: string; state: string; opened_at: string; last_seen_at: string; resolved_at?: string; acknowledged_at?: string; acknowledged_by?: string; occurrences: number }
interface Metrics { insufficient_data?: string[]; samples: number; latency_p95_ms?: number | null; servfail_percent?: number | null; source: string; window_minutes?: number; partial?: boolean }
interface State { export_pending?: number; export_dropped?: number; events: Alert[]; updated_at?: string; active_count: number; unacknowledged_count: number; evaluation_error?: string; metrics?: Metrics }
interface Settings { enabled: boolean; dns_unavailable: boolean; feeds_failed: boolean; latency_enabled: boolean; latency_p95_ms: number; servfail_enabled: boolean; servfail_percent: number; window_minutes: number; minimum_samples: number; unavailable_grace_seconds: number; evaluation_interval_seconds: number }
const api = (import.meta.env.VITE_API_URL ?? '') + '/api/v1/alerts'
const state = ref<State | null>(null)
const settings = ref<Settings | null>(null)
const filter = ref('active')
const loading = ref(true)
const busy = ref(false)
const error = ref('')
const message = ref('')
const visible = computed(() => state.value?.events.filter(row => filter.value === 'all' || row.state === filter.value) ?? [])
const date = { format: (value: Date) => new Intl.DateTimeFormat(locale(), { dateStyle: 'short', timeStyle: 'short' }).format(value) }
const formatDate = (value?: string) => value ? date.format(new Date(value)) : '—'
const number = (value?: number | null, suffix = '') => value === null || value === undefined ? t('Недостаточно данных') : value.toLocaleString(locale(), { maximumFractionDigits: 1 }) + suffix
async function request(path = '', options?: RequestInit) {
  const response = await fetch(api + path, { cache: 'no-store', ...options })
  const data = await response.json().catch(() => ({}))
  if (!response.ok) throw new Error(response.status === 401 ? 'Войдите в панель повторно.'
    : response.status === 403 ? 'У вашей роли нет доступа к этому действию.'
    : data.detail === 'alert_already_resolved' ? 'Состояние уже восстановилось. Обновите список оповещений.'
    : response.status === 422 ? 'Проверьте пороги, интервал и размер выборки.' : 'Не удалось выполнить действие. Повторите попытку.')
  return data
}
async function refresh() {
  if (!props.canRead) { loading.value = false; return }
  try { state.value = await request() }
  catch (failure) { error.value = failure instanceof Error ? failure.message : 'Не удалось загрузить оповещения.' }
  finally { loading.value = false }
}
async function acknowledge(row: Alert) {
  if (busy.value) return
  busy.value = true
  error.value = message.value = ''
  try { await request('/' + encodeURIComponent(row.id) + '/ack', { method: 'POST' }); await refresh(); message.value = 'Оповещение принято в работу.' }
  catch (failure) { error.value = failure instanceof Error ? failure.message : 'Не удалось подтвердить оповещение.' }
  finally { busy.value = false }
}
async function save() {
  if (!settings.value || busy.value) return
  busy.value = true
  error.value = message.value = ''
  try {
    settings.value = await request('/settings', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(settings.value) })
    message.value = 'Пороги сохранены. Оповещения обновятся при следующей проверке.'
    await refresh()
  } catch (failure) { error.value = failure instanceof Error ? failure.message : 'Не удалось сохранить пороги.' }
  finally { busy.value = false }
}
let timer: ReturnType<typeof setInterval> | undefined
let active = true
onMounted(async () => {
  await Promise.all([refresh(), request('/settings').then(data => { settings.value = data }).catch(failure => { error.value = failure instanceof Error ? failure.message : 'Не удалось загрузить пороги.' })])
  if (active && props.canRead) timer = setInterval(() => { if (!document.hidden) void refresh() }, 10000)
})
onUnmounted(() => { active = false; clearInterval(timer) })
</script>

<template>
  <div class="alerts">
    <p v-if="error" class="panel notice error" role="alert">{{ t(error) }}</p>
    <p v-if="message" class="panel notice success" role="status">{{ t(message) }}</p>
    <section v-if="canRead" class="panel alert-list" aria-labelledby="alerts-title">
      <div class="panel-heading"><div><h2 id="alerts-title">{{ t('Состояние DNS и источников') }}</h2><p v-if="state">{{ t('Активных:') }} {{ state.active_count }} {{ t('· ожидают подтверждения:') }} {{ state.unacknowledged_count }}<span v-if="state.updated_at"> {{ t('· проверено') }} {{ formatDate(state.updated_at) }}</span></p><p v-else>{{ t('Ошибки DNS, задержка, SERVFAIL и обновление внешних списков.') }}</p></div><button type="button" :disabled="loading || busy" @click="error = ''; refresh()">{{ t('Обновить') }}</button></div>
      <p v-if="settings && !settings.enabled" class="monitor-note">{{ t('Проверка оповещений отключена. Сохранённые события остаются в истории.') }}</p>
      <p v-if="state?.metrics?.insufficient_data?.length" class="notice" role="status">{{ t('Недостаточно данных для проверки порогов') }} · {{ state.metrics?.insufficient_data?.map(key => key === 'latency' ? 'p95' : 'SERVFAIL').join(', ') }}</p>
      <p v-if="state?.export_pending" class="notice" role="status">{{ t('Ожидают экспорта') }} · {{ state.export_pending }}</p>
      <p v-if="state?.export_dropped" class="error" role="status">{{ t('Не помещено в очередь экспорта') }} · {{ state.export_dropped }}</p>
      <p v-if="state?.evaluation_error" class="error" role="status">{{ t('Последняя проверка не завершилась. Показано предыдущее состояние; проверьте доступность данных и хранилища.') }}</p>
      <div v-if="state?.metrics && settings?.enabled" class="alert-metrics"><span>{{ t('Выборка:') }} <strong>{{ state.metrics.samples.toLocaleString(locale()) }}</strong></span><span>p95: <strong>{{ number(state.metrics.latency_p95_ms, t(' мс')) }}</strong></span><span>SERVFAIL: <strong>{{ number(state.metrics.servfail_percent, '%') }}</strong></span><span v-if="state.metrics.window_minutes">{{ t('За') }} {{ state.metrics.window_minutes }} {{ t('мин.') }}</span></div>
      <p v-if="state?.metrics?.partial" class="metrics-note">{{ t('ClickHouse недоступен или не настроен. Пороги проверяются по последним событиям локального журнала; выборка может быть неполной.') }}</p>
      <div class="alert-toolbar"><label>{{ t('Показать') }}<select v-model="filter"><option value="active">{{ t('Активные') }}</option><option value="resolved">{{ t('Восстановленные') }}</option><option value="all">{{ t('Все события') }}</option></select></label><small>{{ t('Подтверждение отмечает принятие в работу. После восстановления событие закрывается автоматически.') }}</small></div>
      <p v-if="loading" role="status">{{ t('Загружаем оповещения…') }}</p>
      <div v-if="visible.length" class="alert-table-wrap"><table class="alert-table"><thead><tr><th>{{ t('Оповещение') }}</th><th>{{ t('Состояние') }}</th><th>{{ t('Время') }}</th><th>{{ t('Принято в работу') }}</th></tr></thead><tbody><tr v-for="row in visible" :key="row.id"><td><strong class="alert-title" :class="{ critical: row.severity === 'critical' && row.state === 'active' }">{{ row.title }}</strong><p>{{ row.message }}</p><small>{{ t('Возникновений:') }} {{ row.occurrences }}</small></td><td><span :class="row.state === 'active' ? row.severity === 'critical' ? 'critical' : 'warning' : 'success'">{{ row.state === 'active' ? row.severity === 'critical' ? t('Критическое') : t('Предупреждение') : t('Восстановлено') }}</span></td><td><time :datetime="row.opened_at">{{ formatDate(row.opened_at) }}</time><small>{{ row.state === 'resolved' ? t('Закрыто ') + formatDate(row.resolved_at) : t('Замечено ') + formatDate(row.last_seen_at) }}</small></td><td><template v-if="row.acknowledged_at"><span>{{ row.acknowledged_by }}</span><small>{{ formatDate(row.acknowledged_at) }}</small></template><button v-else-if="row.state === 'active' && canWrite" type="button" :disabled="busy" :aria-label="t('Принять в работу: ') + row.title" @click="acknowledge(row)">{{ t('Принять в работу') }}</button><span v-else>{{ row.state === 'active' ? t('Не подтверждено') : '—' }}</span></td></tr></tbody></table></div>
      <p v-else-if="!loading" class="empty-state">{{ filter === 'active' ? t('Активных оповещений нет.') : filter === 'resolved' ? t('Восстановленных событий пока нет.') : t('Оповещения появятся при обнаружении отклонений.') }}</p>
    </section>

    <details v-if="settings" class="panel alert-settings"><summary><span>{{ t('Пороги и проверка') }}</span><small>{{ canConfigure ? t('Настроить') : t('Просмотр') }}</small></summary><form @submit.prevent="save"><fieldset :disabled="busy || !canConfigure"><label class="check main-toggle"><input v-model="settings.enabled" type="checkbox">{{ t('Проверять состояние и формировать оповещения') }}</label><div class="settings-rows"><div class="setting-row"><div><label class="check"><input v-model="settings.dns_unavailable" type="checkbox">{{ t('Недоступность и ошибки DNS') }}</label><p>{{ t('Ошибка применения конфигурации вызывает оповещение сразу. Для недоступности действует задержка.') }}</p></div><label>{{ t('Задержка перед оповещением, с') }}<input v-model.number="settings.unavailable_grace_seconds" type="number" min="0" max="300" required></label></div><div class="setting-row"><div><label class="check"><input v-model="settings.latency_enabled" type="checkbox">{{ t('Высокая задержка DNS') }}</label><p>{{ t('95-й процентиль времени ответа превышает заданный порог.') }}</p></div><label>{{ t('Порог p95, мс') }}<input v-model.number="settings.latency_p95_ms" type="number" min="1" max="60000" step="any" required></label></div><div class="setting-row"><div><label class="check"><input v-model="settings.servfail_enabled" type="checkbox">{{ t('Рост ошибок SERVFAIL') }}</label><p>{{ t('Доля ответов SERVFAIL превышает порог в выбранном окне.') }}</p></div><label>{{ t('Порог SERVFAIL, %') }}<input v-model.number="settings.servfail_percent" type="number" min="0.1" max="100" step="any" required></label></div><div class="setting-row"><div><label class="check"><input v-model="settings.feeds_failed" type="checkbox">{{ t('Ошибки обновления внешних списков') }}</label><p>{{ t('Отдельное оповещение для каждого включённого источника с ошибкой загрузки.') }}</p></div></div></div><div class="evaluation-fields"><label>{{ t('Окно анализа, мин') }}<input v-model.number="settings.window_minutes" type="number" min="1" max="60" required></label><label>{{ t('Минимум DNS-запросов') }}<input v-model.number="settings.minimum_samples" type="number" min="1" max="10000" required><small>{{ t('Пороги p95 и SERVFAIL не проверяются на меньшей выборке.') }}</small></label><label>{{ t('Интервал проверки, с') }}<input v-model.number="settings.evaluation_interval_seconds" type="number" min="5" max="300" required></label></div><p class="external-note">{{ t('Внешняя отправка оповещений включается отдельно в разделе «Интеграции» → SIEM.') }}</p><div v-if="canConfigure" class="settings-footer"><button type="submit" class="primary" :disabled="busy">{{ busy ? t('Сохраняем…') : t('Сохранить пороги') }}</button></div></fieldset></form></details>
  </div>
</template>

<style scoped>
.alerts { display: grid; gap: 18px; min-width: 0; }
.alert-list, .alert-settings { padding: clamp(18px, 3vw, 28px); }
h2 { font-size: 17px; }
p, small { color: var(--muted); font-size: 13px; line-height: 1.6; overflow-wrap: anywhere; }
p { margin: 7px 0 0; }
.notice { margin: 0; }
.error, .critical { color: var(--error); }
.warning { color: var(--warn); }
.success { color: var(--ok); }
.panel-heading { align-items: flex-start; }
.panel-heading > div { flex: 1 1 360px; min-width: 0; }
button, input:not([type='checkbox']), select { min-height: 38px; }
.alert-metrics { display: flex; flex-wrap: wrap; gap: 9px 24px; padding: 14px 0; margin-top: 12px; border-block: 1px solid var(--line); color: var(--muted); font-size: 13px; font-variant-numeric: tabular-nums; }
.alert-metrics strong { color: var(--text); font-weight: 500; }
.metrics-note { font-size: 12px; }
.alert-toolbar { display: flex; align-items: flex-end; flex-wrap: wrap; justify-content: space-between; gap: 12px 24px; margin: 20px 0 12px; }
.alert-toolbar > small { flex: 1 1 240px; max-width: 70ch; font-size: 12px; }
label { display: grid; min-width: 0; gap: 6px; font-size: 13px; }
.alert-toolbar label { min-width: 190px; }
.alert-table-wrap { overflow-x: auto; max-width: 100%; }
.alert-table { width: 100%; min-width: 750px; border-collapse: collapse; text-align: left; font-size: 13px; }
.alert-table :is(th,td) { padding: 14px 18px 14px 0; border-bottom: 1px solid var(--line); vertical-align: top; }
.alert-table th { color: var(--muted); font-size: 12px; font-weight: 400; }
.alert-table td:first-child { width: 45%; min-width: 280px; }
.alert-table td:last-child { min-width: 165px; padding-right: 0; }
.alert-table td:nth-child(2) { white-space: nowrap; }
.alert-table time { white-space: nowrap; font-variant-numeric: tabular-nums; }
.alert-table td > small { display: block; margin-top: 6px; font-size: 11px; }
.alert-title { font-size: 14px; font-weight: 600; }
.alert-table td p { font-size: 12px; max-width: 70ch; }
.empty-state { padding: 20px 0 6px; }
.alert-settings > summary { display: flex; align-items: center; justify-content: space-between; gap: 16px; min-height: 38px; cursor: pointer; font-size: 16px; font-weight: 600; }
.alert-settings > summary small { color: var(--accent); font-size: 12px; font-weight: 400; }
.alert-settings form { margin-top: 20px; }
fieldset { min-width: 0; padding: 0; margin: 0; border: 0; }
.check { display: flex; align-items: center; gap: 10px; min-height: 38px; color: var(--text); }
.check input { flex: 0 0 17px; width: 17px; height: 17px; min-height: 17px; margin: 0; padding: 0; accent-color: var(--accent); }
.main-toggle { margin-bottom: 16px; }
.setting-row { display: grid; grid-template-columns: minmax(0, 1fr) minmax(180px, 240px); gap: 16px 32px; align-items: start; padding: 16px 0; border-top: 1px solid var(--line); }
.setting-row p { margin: 2px 0 0 27px; font-size: 12px; max-width: 70ch; }
input:not([type='checkbox']) { width: 100%; min-width: 0; color: var(--text); font-family: var(--mono); font-size: 13px; }
.evaluation-fields { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 20px; padding-top: 20px; border-top: 1px solid var(--line); }
.evaluation-fields small { font-size: 12px; }
.external-note { margin-top: 22px; }
.settings-footer { display: flex; justify-content: flex-end; margin-top: 20px; }
@media (max-width: 650px) { .setting-row, .evaluation-fields { grid-template-columns: minmax(0, 1fr); gap: 14px; } .setting-row p { margin-left: 0; } .settings-footer button, .alert-toolbar label { width: 100%; } }
</style>
