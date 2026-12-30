<script setup lang="ts">
import { t, locale } from './locale'
import { ref } from 'vue'

interface Record { name: string; type: string; content: string; ttl: number }
interface Result {
  query: { name: string; qtype: string; transport: string; node: string; dnssec?: boolean }
  rcode: string; answers: Record[]; authority: Record[]; additional: Record[]; latency_ms: number
  authoritative: boolean; recursion_available: boolean; authenticated_data: boolean
  resolver: string; tcp_fallback?: boolean; truncated?: boolean
  extended_errors?: { code: number; text: string }[]
}
const name = ref('')
const qtype = ref('A')
const transport = ref('udp')
const dnssec = ref(false)
const busy = ref(false)
const error = ref('')
const result = ref<Result | null>(null)
const api = import.meta.env.VITE_API_URL ?? ''
async function query() {
  if (busy.value) return
  busy.value = true
  error.value = ''
  result.value = null
  try {
    const response = await fetch(api + '/api/v1/dns/lookup', { method: 'POST', cache: 'no-store',
      headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name: name.value.trim(), qtype: qtype.value, transport: transport.value, node: 'local', dnssec: dnssec.value }) })
    const data = await response.json().catch(() => ({}))
    if (!response.ok) {
      const errors: { [key: string]: string } = {
        dns_unavailable: 'DNS-сервис сейчас недоступен. Проверьте состояние резолвера.',
        dns_lookup_busy: 'Другая проверка DNS ещё выполняется. Повторите попытку через несколько секунд.',
        dns_lookup_timeout: 'Резолвер не ответил за отведённое время. Проверьте журнал DNS и повторите запрос.',
        dns_lookup_failed: 'Запрос DNS не выполнен. Проверьте журнал и доступность upstream.',
      }
      throw new Error(errors[data.detail] ?? (response.status === 422 ? 'Проверьте имя и тип DNS-записи.'
        : response.status === 403 ? 'Для проверки нужно право просмотра DNS.' : 'Не удалось проверить DNS. Повторите попытку.'))
    }
    result.value = data
  } catch (failure) { error.value = failure instanceof Error ? failure.message : 'Не удалось связаться с API.' }
  finally { busy.value = false }
}
const sections = ['answers', 'authority', 'additional'] as const
const labels = { answers: 'Ответ', authority: 'Авторитетные серверы', additional: 'Дополнительные записи' }
const edeLabels: { [code: number]: string } = { 22: 'Авторитетный сервер недоступен', 23: 'Ошибка сети', 6: 'Ошибка проверки DNSSEC' }
</script>
<template>
  <div class="dns-client">
    <form class="panel" @submit.prevent="query" :aria-busy="busy">
      <h2>{{ t('Проверить DNS-ответ') }}</h2>
      <p>{{ t('Запрос выполняется через локальный PowerDNS Recursor с действующей политикой и кэшем.') }}</p>
      <fieldset :disabled="busy" class="query-fields">
        <label class="query-name">{{ t('Имя') }}<input v-model.trim="name" required maxlength="253" placeholder="example.org" autocomplete="off" spellcheck="false"></label>
        <label>{{ t('Тип записи') }}<select v-model="qtype"><option v-for="type in ['A','AAAA','CNAME','MX','NS','PTR','SOA','SRV','TXT','HTTPS','SVCB']" :key="type">{{ type }}</option></select></label>
        <label>{{ t('Транспорт') }}<select v-model="transport"><option value="udp">UDP</option><option value="tcp">TCP</option></select></label>
        <label>{{ t('Узел') }}<select :aria-label="t('Узел DNS')" disabled><option>{{ t('Локальный резолвер') }}</option></select></label>
        <label class="query-dnssec"><input v-model="dnssec" type="checkbox">{{ t('Запросить проверку DNSSEC') }}</label>
        <button type="submit" class="primary">{{ busy ? t('Ожидаем DNS-ответ…') : t('Выполнить запрос') }}</button>
      </fieldset>
      <p class="field-hint">{{ t('Для PTR укажите обратное имя, например 1.2.0.192.in-addr.arpa. При усечённом UDP-ответе используется TCP.') }}</p>
    </form>
    <p v-if="error" class="panel error" role="alert">{{ t(error) }}</p>
    <section v-if="result" class="panel lookup-result" aria-labelledby="lookup-result-heading" aria-live="polite">
      <div class="panel-heading"><h2 id="lookup-result-heading">{{ result.query.name }} · {{ result.query.qtype }}</h2><strong :class="result.rcode === 'NOERROR' ? 'lookup-ok' : 'lookup-code'">{{ result.rcode }}</strong></div>
      <a v-if="result.query.name !== '.'" :href="'/rules?simulate=' + encodeURIComponent(result.query.name) + '&qtype=' + encodeURIComponent(result.query.qtype)">{{ t('Проверить домен в симуляторе правил') }}</a>
      <dl class="result-summary"><div><dt>{{ t('Задержка') }}</dt><dd>{{ result.latency_ms.toLocaleString(locale(), { maximumFractionDigits: 2 }) }} {{ t('мс') }}</dd></div><div><dt>{{ t('Резолвер') }}</dt><dd>{{ result.resolver }}</dd></div><div><dt>{{ t('Транспорт') }}</dt><dd>{{ result.tcp_fallback ? 'UDP → TCP' : result.query.transport.toUpperCase() }}</dd></div><div><dt>DNSSEC AD</dt><dd>{{ result.authenticated_data ? t('Подтверждён резолвером') : result.query.dnssec ? t('Не подтверждён') : t('Не запрошен') }}</dd></div></dl>
      <p v-if="result.truncated" class="field-hint">{{ t('Ответ усечён. Полученный набор записей может быть неполным.') }}</p>
      <ul v-if="result.extended_errors?.length" class="extended-errors" :aria-label="t('Расширенные ошибки DNS')">
        <li v-for="(item, index) in result.extended_errors" :key="index">
          <strong>EDE {{ item.code }}<template v-if="edeLabels[item.code]"> · {{ edeLabels[item.code] }}</template></strong>
          <span v-if="item.text"> · {{ item.text }}</span>
        </li>
      </ul>
      <p class="field-hint">AA: {{ result.authoritative ? t('да') : t('нет') }} {{ t('· Рекурсия доступна:') }} {{ result.recursion_available ? t('да') : t('нет') }}</p>
      <section v-for="section in sections" :key="section" class="record-section">
        <h3>{{ labels[section] }}</h3>
        <p v-if="!result[section]?.length" class="field-hint">{{ t('Записей нет.') }}</p>
        <div v-else class="record-table-wrap"><table><thead><tr><th>{{ t('Имя') }}</th><th>{{ t('Тип') }}</th><th>{{ t('TTL, с') }}</th><th>{{ t('Содержимое') }}</th></tr></thead><tbody><tr v-for="(record, index) in result[section]" :key="index"><td><code>{{ record.name }}</code></td><td>{{ record.type }}</td><td>{{ record.ttl }}</td><td><code>{{ record.content }}</code></td></tr></tbody></table></div>
      </section>
    </section>
  </div>
</template>
<style scoped>
.dns-client { display: grid; gap: 18px; min-width: 0; }
h2 { margin: 0; font-size: 17px; overflow-wrap: anywhere; }
p { margin: 8px 0 0; font-size: 13px; line-height: 1.6; color: var(--muted); }
.query-fields { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 18px; margin: 20px 0; min-width: 0; }
label { display: grid; gap: 8px; font-size: 13px; min-width: 0; }
input, select { width: 100%; min-width: 0; }
.query-name { grid-column: 1 / -1; }
.query-dnssec { grid-column: 1 / -1; display: flex; align-items: center; min-height: 32px; }
.query-dnssec input { width: 17px; height: 17px; margin: 0; accent-color: var(--accent); }
.query-fields > button { grid-column: 1 / -1; justify-self: start; }
.result-summary { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 16px; margin: 20px 0; }
dt { color: var(--muted); font-size: 12px; } dd { margin: 6px 0 0; overflow-wrap: anywhere; font-size: 13px; }
.lookup-ok { color: var(--ok); }.lookup-code { color: var(--warn); }.error { color: var(--error); }
.extended-errors { margin: 12px 0; padding-left: 22px; color: var(--warn); font-size: 13px; overflow-wrap: anywhere; }
.record-section { margin-top: 24px; }.record-section h3 { margin: 0 0 12px; font-size: 14px; }
.record-table-wrap { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; table-layout: fixed; text-align: left; font-size: 13px; }
td, th { padding: 12px 10px 12px 0; border-bottom: 1px solid var(--line); vertical-align: top; overflow-wrap: anywhere; }
th { color: var(--muted); font-weight: 400; }
th:nth-child(2) { width: 65px; }th:nth-child(3) { width: 75px; }
@media (max-width: 650px) { .query-fields { grid-template-columns: minmax(0, 1fr); }.result-summary { grid-template-columns: repeat(2, minmax(0, 1fr)); }table { min-width: 520px; } }
</style>
