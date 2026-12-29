<script setup lang="ts">
import { t, locale } from './locale'
import { computed, nextTick, onMounted, onUnmounted, ref, watch } from 'vue'
import {preference,remember} from './preferences'
import RangePicker from './RangePicker.vue'
import NavIcon from './NavIcon.vue'
import { downloadCsv } from './download'

const compact = ref(true)
const props = defineProps<{ username:string; kind: 'queries' | 'audit'; canRead: boolean; canWrite?: boolean; range: string }>()
interface Answer { name: string; type: string | number; data: string; ttl: number | null }
interface Entry {
  event_id?: string
  time: string | number
  client?: string
  name?: string
  qtype?: string | number
  rcode?: string | number
  answers?: Answer[]
  latency_ms?: number | null
  cache_hit?: boolean | 0 | 1 | null
  upstream_servers?: string[]
  upstream_latency_ms?: number[]
  outgoing_queries?: number | null
  transport?: string | null
  resolver?: string | null
  tags?: string[]
  action?: string
  rule_name?: string
  client_group?: string
  sensor?: string
  actor?: string
  status?: number
}

const entries = ref<Entry[]>([])
const enabled = ref<boolean | null>(null)
const failed = ref(false)
const truncated = ref(false)
const detailDialog = ref<HTMLDialogElement | null>(null)
const selected = ref<Entry | null>(null)
interface ClientDetails {
  client: string
  reverse_name: string
  group: string | null
  profile: string | null
  summary: { total: number; blocked: number; servfail: number; refused: number; p95_ms: number | null } | null
  events: Entry[]
  start: string
  end: string
}
const clientDialog = ref<HTMLDialogElement | null>(null)
const clientRow = ref<Entry | null>(null)
const clientDetails = ref<ClientDetails | null>(null)
const clientHistoryLink = computed(() => {
  const details = clientDetails.value
  if (!details) return '/queries'
  return '/queries?' + new URLSearchParams({ client: details.client, start: details.start, end: details.end })
})
const clientError = ref(false)
const ptrResult = ref('')
const ptrBusy = ref(false)
let clientRequest: AbortController | undefined
const search = ref('')
type Condition = { id: number; field: string; operator: string; value: string }
const conditions = ref<Condition[]>([])
let nextCondition = 0
const page = ref(1)
const pageSize = ref(20)
const mode = ref<'live' | 'history'>(props.range ? 'history' : 'live')
const isHistory = computed(() => props.kind === 'queries' && mode.value === 'history')
const columns=['Время','Клиент','DNS-запрос','Категория · правило','Ответ DNS','Источник ответа','Задержка']
const widths=[10,12,21,18,14,15,10]
const columnKey='columns.'+props.username
const sizes=ref(preference(columnKey,widths.slice()))
watch(sizes,value=>remember(columnKey,value),{deep:true})
type Preset={name:string;query:string;conditions:Condition[]}
const key=computed(()=>'filters.'+props.username+'.'+props.kind+'.'+mode.value)
const saved=ref(preference<Preset[]>(key.value,[]))
watch(key,value=>saved.value=preference<Preset[]>(value,[]))
const filterName=ref('')
const status=ref('')
function saveFilter(){
  const name=filterName.value.trim()
  if(!name)return
  const value={name,query:search.value,conditions:conditions.value.map(c=>({...c}))}
  const updated=[value,...saved.value.filter(x=>x.name!==name)].slice(0,20)
  if(!remember(key.value,updated)){status.value=t('Не удалось сохранить');return}
  saved.value=updated
  filterName.value=''
  status.value=t('Сохранено')
}
function restoreFilter(preset:Preset){
  search.value=preset.query
  conditions.value=preset.conditions.map(c=>({...c,id:nextCondition++}))
  document.getElementById('journal-options')?.hidePopover()
}
function removeFilter(preset:Preset){
  const updated=saved.value.filter(x=>x!==preset)
  if(remember(key.value,updated))saved.value=updated
}
const copied=ref('')
async function copyValue(value:string){
  try{await navigator.clipboard.writeText(value);copied.value=t('Скопировано')+' · '+value}
  catch{copied.value=t('Не удалось скопировать')}
}
const paused = ref(false)
const updatedAt = ref('')
const historyDays = ref(90)
type Cursor = { time_ms: number; event_id: string }
const cursors = ref<Array<Cursor | null>>([null])
const nextCursor = ref<Cursor | null>(null)
const snapshot = ref<number>()
const loading = ref(false)
let historyWindow: { start: string; end: string } | undefined
let currentRequest: AbortController | undefined
let filterTimer: number | undefined
const formatNumber = { format: (value: number) => new Intl.NumberFormat(locale()).format(value) }
const rangeParams = computed(() => new URLSearchParams(props.range))
const emit=defineEmits<{dates:[window:{end:number;span:number}]}>()
const rangeValue=computed(()=>{
  const end=Date.parse(rangeParams.value.get('end') ?? '')
  const start=Date.parse(rangeParams.value.get('start') ?? '')
  return end>start ? {end,span:(end-start)/1000} : null
})
const historyInterval = computed(() => {
  const start = new Date(rangeParams.value.get('start') ?? '')
  const end = new Date(rangeParams.value.get('end') ?? '')
  if (Number.isNaN(+start) || Number.isNaN(+end) || end < start) return 'Некорректный интервал'
  const format = new Intl.DateTimeFormat(locale(), { dateStyle: 'short', timeStyle: 'medium' })
  return format.formatRange(start, end)
})
const latencyGt = computed(() => {
  const value = rangeParams.value.get('latency_gt')
  if (!value || value.length > 32 || !/^\d+(?:\.\d+)?(?:e[+-]?\d+)?$/i.test(value) || !Number.isFinite(Number(value))) return null
  return value
})
const historyFilters = computed(() => {
  const params = rangeParams.value
  const filters: string[] = []
  if (params.get('client')) filters.push(t('Клиент: ') + params.get('client'))
  if (params.get('domain')) filters.push(t('Домен: ') + params.get('domain'))
  if (params.get('qtype')) filters.push(t('Тип: ') + params.get('qtype'))
  if (params.get('rcode')) filters.push(t('Код ответа: ') + params.get('rcode'))
  if (latencyGt.value != null) filters.push(t('Задержка') + ' > ' + latencyGt.value + t(' мс'))
  if (params.get('upstream')) filters.push('Upstream: ' + params.get('upstream'))
  const sourceNames: Record<string, string> = {
    'packet-cache': 'Пакетный кэш', 'dns-cache': 'DNS-кэш или локальный ответ',
    upstream: 'Внешний DNS', policy: 'Блокировка политикой',
  }
  if (params.get('source')) filters.push(t('Источник: ') + t(sourceNames[params.get('source')!] ?? params.get('source') ?? ''))
  if (params.get('blocked') === 'true') filters.push(t('Только блокировки'))
  return filters
})
const filterFields = computed(() => props.kind === 'queries' ? [
  ['name', 'Домен'], ['client', 'Клиент'], ['client_group', 'Группа клиента'], ['sensor', 'Узел DNS'], ['qtype', 'Тип запроса'], ['rcode', 'Код ответа'],
  ['action', 'Действие политики'], ['rule', 'Правило'], ['category', 'Категория'],
  ['upstream', 'Апстрим'], ['source', 'Источник ответа'], ['transport', 'Транспорт'],
  ['answer', 'Данные ответа'], ['latency', 'Задержка, мс'],
].filter(([key]) => isHistory.value ? !['transport', 'answer'].includes(key) : key !== 'sensor') :
  [['actor', 'Пользователь'], ['action', 'Действие'], ['status', 'Код HTTP'], ['date', 'Дата и время']])
function invalidNumericCondition(condition: Condition) {
  const value = condition.value.trim().replace(',', '.')
  return (condition.operator === 'gt' || condition.operator === 'lt') && value !== ''
    && (!/^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:e[+-]?\d+)?$/i.test(value) || !Number.isFinite(Number(value)))
}
const activeConditions = computed(() => conditions.value.filter(condition =>
  condition.value.trim() && !invalidNumericCondition(condition),
))
const activeFilterCount = computed(() => historyFilters.value.length
  + activeConditions.value.length + Number(Boolean(search.value.trim())))

function addCondition() {
  conditions.value.push({ id: nextCondition++, field: filterFields.value[0][0], operator: 'contains', value: '' })
}

function auditActionLabel(action: string) {
  for (const prefix of ['Отзыв доступа реплики DNS ', 'Доставка DNS-событий реплики · ']) {
    if (action.startsWith(prefix)) return t(prefix) + action.slice(prefix.length)
  }
  return t(action)
}

function matchesCondition(row: Entry, condition: Condition) {
  const term = condition.value.trim().toLocaleLowerCase('ru-RU')
  const values: Record<string, unknown> = {
    name: row.name, client: row.client, sensor: row.sensor, client_group: clientGroup(row), qtype: row.qtype, rcode: row.rcode, action: props.kind === 'audit' && row.action ? [row.action, auditActionLabel(row.action)] : row.action,
    rule: verdict(row), category: categories(row), upstream: row.upstream_servers,
    source: responseSource(row), transport: row.transport, answer: row.answers?.map(answer => answer.data),
    latency: row.latency_ms, actor: row.actor, status: row.status, date: auditTimestamp(row.time),
  }
  const raw = values[condition.field]
  if (condition.operator === 'gt' || condition.operator === 'lt') {
    const requested = Number(term.replace(',', '.'))
    return typeof raw === 'number' && Number.isFinite(requested) &&
      (condition.operator === 'gt' ? raw > requested : raw < requested)
  }
  const items = (Array.isArray(raw) ? raw : raw == null ? [] : [raw])
    .map(value => String(value).toLocaleLowerCase('ru-RU'))
  if (condition.operator === 'is') return items.includes(term)
  if (condition.operator === 'is-not') return !items.includes(term)
  const contains = items.some(value => value.includes(term))
  return condition.operator === 'not-contains' ? !contains : contains
}

const lines = computed(() => {
  if (isHistory.value) return entries.value
  const term = search.value.trim().toLowerCase()
  return entries.value.filter(row =>
    (!term || JSON.stringify(row).toLowerCase().includes(term) ||
      (props.kind === 'audit' && auditActionLabel(row.action || '').toLowerCase().includes(term))) &&
    activeConditions.value.every(condition => matchesCondition(row, condition)),
  )
})
const pages = computed(() => Math.max(1, Math.ceil(lines.value.length / pageSize.value)))
const visible = computed(() => isHistory.value ? lines.value : lines.value.slice((page.value - 1) * pageSize.value, page.value * pageSize.value))
const categoryPrefix = 'dns-security:category:'
const clientGroupPrefix = 'dns-security:client-group:'
const clientGroup = (row: Entry) => row.client_group || row.tags?.find(tag => tag.startsWith(clientGroupPrefix))?.slice(clientGroupPrefix.length)
function verdict(row: Entry) {
  if (row.rule_name) return row.rule_name
  if (row.tags?.includes('dns-security:rebinding-block')) return 'Защита DNS rebinding'
  const ruleLabels: Record<string, string> = { allow: 'Разрешено', block: 'Заблокировано', monitor: 'Наблюдение', log_continue: 'Отмечено' }
  const policy = row.tags?.flatMap(tag => {
    const match = /^dns-security:rule:(allow|block|monitor|log_continue):(.+)$/.exec(tag)
    return match ? [ruleLabels[match[1]] + ' · ' + match[2]] : []
  })
  if (policy?.length) return policy.join(' · ')
  const geoCountry = row.tags?.find(tag => tag.startsWith('dns-security:geo:'))?.split(':').at(-1)
  if (row.tags?.includes('dns-security:geo-block')) return geoCountry ? `Геоблокировка · ${geoCountry}` : 'Геоблокировка'
  const dgaScore = row.tags?.find(tag => tag.startsWith('dns-security:dga-score:'))?.split(':').at(-1)
  if (row.tags?.includes('dns-security:dga-block')) return `Защита DGA · блокировка${dgaScore ? ` · балл ${dgaScore}` : ''}`
  if (row.tags?.includes('dns-security:dga-review')) return `Защита DGA · на экспертизу${dgaScore ? ` · балл ${dgaScore}` : ''}`
  if (row.tags?.includes('dns-security:local-record')) return 'Локальная запись'
  if (row.tags?.includes('dns-security:allowlist')) return 'Исключение блокировки'
  if (row.tags?.includes('dns-security:blocklist')) {
    const sources = (row.tags ?? []).filter(tag => tag.startsWith('dns-security:feed:'))
      .map(tag => tag.slice('dns-security:feed:'.length))
    return sources.length ? `Список: ${sources.join(' · ')}` : 'Список блокировки'
  }
  if (row.tags?.includes('dns-security:category-block')) return 'Категория доменов'
  return ''
}
const categories = (row: Entry) => (row.tags ?? []).filter(tag => tag.startsWith(categoryPrefix)).map(tag => tag.slice(categoryPrefix.length))
function responseSource(row: Entry) {
  if (row.cache_hit === true || row.cache_hit === 1) return 'Пакетный кэш'
  if (row.tags?.includes('dns-security:local-record')) return 'Локальная запись'
  if (row.tags?.includes('dns-security:geo-block')) return 'Геоблокировка'
  if (row.action === 'block' || row.tags?.includes('dns-security:rebinding-block') || row.tags?.some(tag => tag.startsWith('dns-security:rule:block:'))
      || row.tags?.includes('dns-security:blocklist') || row.tags?.includes('dns-security:category-block')) return 'Правило DNS'
  if (row.tags?.includes('dns-security:dga-block') || row.tags?.includes('dns-security:dga-review')) return 'Анализ DGA'
  if (row.upstream_servers?.length) return row.upstream_servers.join(', ')
  if (row.outgoing_queries === 0) return 'DNS-кэш'
  if (row.outgoing_queries != null && row.outgoing_queries > 0) return 'Внешний DNS · сервер не определён'
  if (row.cache_hit === false || row.cache_hit === 0) return 'Нет данных'
  return 'Нет данных'
}
const timestamp = (value: string | number) => new Date(typeof value === 'number' && value < 20_000_000_000 ? value * 1000 : value)
const detailTime = { format: (value: Date) => new Intl.DateTimeFormat(locale(), { dateStyle: 'medium', timeStyle: 'medium' }).format(value) }
const auditTime = { format: (value: Date) => new Intl.DateTimeFormat(locale(), { dateStyle: 'short', timeStyle: 'medium' }).format(value) }
function auditTimestamp(value: Entry['time']) {
  const date = timestamp(value)
  return Number.isNaN(+date) ? '—' : auditTime.format(date)
}
const latency = (row: Entry) => row.latency_ms == null ? '—' : new Intl.NumberFormat(locale(), { minimumFractionDigits: 2, maximumFractionDigits: 2 }).format(row.latency_ms) + ' ' + t('мс')
const upstreamDetails = (row: Entry) => (row.upstream_servers ?? []).map((server, index) => {
  const ms = row.upstream_latency_ms?.[index]
  return server + (ms != null && ms > 0 ? ` · ${ms.toFixed(2)} мс` : '')
}).join('  /  ')
function policyOutcome(row: Entry) {
  const tags = row.tags ?? []
  if (row.action === 'block' || tags.some(tag => tag.startsWith('dns-security:rule:block:'))
      || tags.includes('dns-security:blocklist') || tags.includes('dns-security:category-block')
      || tags.includes('dns-security:geo-block') || tags.includes('dns-security:rebinding-block') || tags.includes('dns-security:dga-block')) return 'Заблокировано политикой'
  if (row.action === 'review' || tags.includes('dns-security:dga-review')) return 'Отправлено на экспертизу'
  if (row.action === 'allow' || tags.some(tag => tag.startsWith('dns-security:rule:allow:'))
      || tags.includes('dns-security:allowlist') || tags.includes('dns-security:local-record')) return 'Разрешено политикой'
  return '—'
}
function responseTone(code: string | number | undefined) {
  if (code === 'NOERROR' || code === 0 || code === '0') return 'is-success'
  if (code === 'SERVFAIL' || code === 'NETWORK_ERROR') return 'is-error'
  if (code === 'NXDOMAIN' || code === 'REFUSED') return 'is-warning'
  return 'is-neutral'
}

// The backdrop and the empty space inside a native dialog share the same target.
let pressedBackdrop = false
function onBackdrop(event: MouseEvent) {
  const dialog = event.currentTarget as HTMLDialogElement
  const rect = dialog.getBoundingClientRect()
  const outside = event.target === dialog && event.button === 0 &&
    (event.clientX < rect.left || event.clientX >= rect.right ||
     event.clientY < rect.top || event.clientY >= rect.bottom)
  if (event.type === 'pointerdown') {
    pressedBackdrop = outside
    return
  }
  if (pressedBackdrop && outside) dialog.close()
  pressedBackdrop = false
}

async function openDetails(row: Entry) {
  if (!isHistory.value) currentRequest?.abort()
  selected.value = row
  await nextTick()
  if (detailDialog.value && !detailDialog.value.open) detailDialog.value.showModal()
}

async function openClient(row: Entry) {
  if (!row.client) return
  if (!isHistory.value) currentRequest?.abort()
  clientRequest?.abort()
  const request = new AbortController()
  clientRequest = request
  clientRow.value = row
  clientDetails.value = null
  clientError.value = false
  ptrResult.value = ''
  ptrBusy.value = false
  await nextTick()
  if (clientDialog.value && !clientDialog.value.open) clientDialog.value.showModal()
  try {
    const response = await fetch('/api/v1/dns/queries/client?' + new URLSearchParams({ client: row.client }),
      { cache: 'no-store', signal: request.signal })
    if (!response.ok) throw new Error()
    const data = await response.json()
    if (!request.signal.aborted) clientDetails.value = data
  } catch {
    if (!request.signal.aborted) clientError.value = true
  }
}

function closeClient() {
  clientRequest?.abort()
  clientRow.value = null
}

async function lookupClientName() {
  const details = clientDetails.value
  const request = clientRequest
  if (!details || !request || ptrBusy.value) return
  ptrBusy.value = true
  ptrResult.value = ''
  try {
    const response = await fetch('/api/v1/dns/lookup', {
      method: 'POST', signal: request.signal, headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: details.reverse_name, qtype: 'PTR' }),
    })
    if (!response.ok) throw new Error()
    const data = await response.json()
    const names = data.answers.filter((record: { type: string }) => record.type === 'PTR')
      .map((record: { content: string }) => record.content)
    if (!request.signal.aborted) {
      if (names.length) ptrResult.value = names.join(', ')
      else if (['NOERROR', 'NXDOMAIN'].includes(data.rcode)) ptrResult.value = 'PTR-запись не найдена.'
      else ptrResult.value = 'Обратный DNS вернул ' + data.rcode + '.'
    }
  } catch {
    if (!request.signal.aborted) ptrResult.value = 'Не удалось выполнить PTR-запрос. Повторите попытку.'
  } finally {
    if (!request.signal.aborted) ptrBusy.value = false
  }
}

function csvCell(value: string | number | boolean | null | undefined) {
  const text = String(value ?? '')
  // Keep DNS-controlled text from being interpreted as a spreadsheet formula.
  const safeText = typeof value === 'string' && /^\s*[=+@-]|^[\t\r\n]/.test(text) ? "'" + text : text
  return '"' + safeText.replaceAll('"', '""') + '"'
}

function exportQueries() {
  const rows = lines.value.map(row => [
    timestamp(row.time).toISOString(), row.client, clientGroup(row), row.sensor, row.name, row.qtype, row.rcode,
    JSON.stringify(row.answers ?? []), row.latency_ms, row.cache_hit, JSON.stringify(row.tags ?? []), row.action, verdict(row),
    JSON.stringify(row.upstream_servers ?? []), JSON.stringify(row.upstream_latency_ms ?? []),
  ].map(csvCell).join(','))
  downloadCsv('dns-queries.csv', '\uFEFF' + [
    'time_utc,client,client_group,sensor,name,qtype,rcode,answers,latency_ms,cache_hit,tags,action,rule_name,upstream_servers,upstream_latency_ms',
    ...rows,
  ].join('\r\n'))
}

function historyBody() {
  if (!historyWindow) {
    const end = new Date()
    const start = new Date(+end - historyDays.value * 86_400_000)
    const params = rangeParams.value
    historyWindow = props.range
      ? { start: params.get('start') ?? start.toISOString(), end: params.get('end') ?? end.toISOString() }
      : { start: start.toISOString(), end: end.toISOString() }
  }
  const params = rangeParams.value
  return { ...historyWindow, snapshot_ms: snapshot.value, before: cursors.value[page.value - 1],
    page_size: pageSize.value, search: search.value.trim(),
    filters: [
      ...(latencyGt.value == null ? [] : [{ field: 'latency', operator: 'gt', value: latencyGt.value }]),
      ...activeConditions.value.map(({ field, operator, value }) => ({ field, operator, value: value.trim() })),
    ],
    blocked: params.get('blocked') === 'true',
    ...Object.fromEntries(['domain', 'client', 'qtype', 'upstream', 'source', 'rcode']
      .map(key => [key, params.get(key) ?? ''])),
  }
}

function resetHistory() {
  page.value = 1
  cursors.value = [null]
  nextCursor.value = null
  snapshot.value = undefined
  historyWindow = undefined
}

function setMode(value: 'live' | 'history') {
  if (mode.value === value) return
  mode.value = value
  conditions.value = conditions.value.filter(condition => filterFields.value.some(([key]) => key === condition.field))
  entries.value = []
  enabled.value = null
  refresh()
}

function turnPage(direction: number) {
  if (!isHistory.value) {
    currentRequest?.abort()
    page.value += direction
    return
  }
  if (loading.value || filterTimer !== undefined || (direction > 0 && !nextCursor.value) || page.value + direction < 1) return
  if (direction > 0) cursors.value[page.value] = nextCursor.value
  page.value += direction
  void load()
}

function toggleUpdates() {
  paused.value = !paused.value
  if (paused.value) currentRequest?.abort()
  else refresh()
}

function refresh() {
  window.clearTimeout(filterTimer)
  filterTimer = undefined
  if (isHistory.value) resetHistory()
  void load()
}

async function load() {
  if (!props.canRead) return
  currentRequest?.abort()
  const request = new AbortController()
  currentRequest = request
  loading.value = true
  const history = isHistory.value
  try {
    const path = history ? '/api/v1/dns/queries/history' : props.kind === 'queries' ? '/api/v1/dns/queries' : '/api/v1/audit'
    const response = await fetch(path, { cache: 'no-store', signal: request.signal, ...(history ? {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(historyBody()),
    } : {}) })
    if (!response.ok) throw new Error()
    const data = await response.json()
    if (request.signal.aborted) return
    entries.value = data.events
    enabled.value = data.enabled ?? true
    truncated.value = data.truncated ?? false
    if (history) {
      snapshot.value = data.snapshot_ms
      nextCursor.value = data.next_cursor ?? null
    } else page.value = Math.min(page.value, pages.value)
    updatedAt.value = auditTime.format(new Date())
    failed.value = false
  } catch {
    if (!request.signal.aborted) failed.value = true
  } finally {
    if (currentRequest === request) {
      loading.value = false
      currentRequest = undefined
    }
  }
}

let timer: number | undefined
watch([search, conditions], () => {
  if (!isHistory.value) { page.value = 1; return }
  currentRequest?.abort()
  window.clearTimeout(filterTimer)
  filterTimer = window.setTimeout(refresh, 300)
}, { deep: true })
watch([historyDays, pageSize], refresh)
watch(() => props.canRead, load, { immediate: true })
onMounted(() => {
  timer = window.setInterval(() => {
    if (!document.hidden && !isHistory.value && !paused.value && !selected.value && !clientRow.value && page.value === 1 && !currentRequest) void load()
  }, 4000)
})
onUnmounted(() => {
  window.clearInterval(timer)
  window.clearTimeout(filterTimer)
  currentRequest?.abort()
  clientRequest?.abort()
})
</script>

<template>
  <section class="panel event-desk" :aria-label="t('Журнал')">
    <div v-if="range" class="panel-heading journal-period">
      <div>
        <h2>{{ t(rangeParams.get('blocked') === 'true' ? t('Блокировки за интервал') : t('Запросы за интервал')) }}</h2>
        <p>{{ historyInterval }}</p>
        <div v-if="historyFilters.length" class="active-filter-list" :aria-label="t('Активные фильтры')">
          <span v-for="filter in historyFilters" :key="filter">{{ filter }}</span>
        </div>
      </div>
      <div class="controls">
        <a href="/">{{ t('К графику') }}</a>
        <a href="/queries">{{ t('Последние запросы') }}</a>
      </div>
    </div>
    <p v-if="!canRead" class="empty-state">{{ t('Для просмотра журнала нужно соответствующее разрешение роли.') }}</p>
    <template v-else>
      <div class="event-header">
          <div class="event-modes" v-if="kind === 'queries' && !range">
            <button type="button" :aria-pressed="!isHistory" @click="setMode('live')">{{ t('Последние') }}</button>
            <button type="button" :aria-pressed="isHistory" @click="setMode('history')">{{ t('История') }}</button>
          </div>
        <RangePicker v-if="kind==='queries'" :range="rangeValue" :hours="String(Math.min(7,historyDays)*24)" @apply="emit('dates',$event)" />
        <p class="journal-result-count">{{ formatNumber.format(lines.length) }} <span>{{ kind === 'queries' ? t('запросов') : t('действий') }}{{ isHistory ? t(' на странице') : '' }}</span></p>
        <button type="button" popovertarget="journal-options"><NavIcon name="columns"/> {{t('Вид и фильтры')}}</button>
        <section class="sheet" id="journal-options" popover @toggle="status=''">
          <h3>{{t('Сохранённые фильтры')}}</h3>
          <small>{{t('Условия и поиск сохраняются в этом браузере.')}}</small>
          <div v-for="preset in saved" :key="preset.name" class="preset"><button @click="restoreFilter(preset)">{{preset.name}}</button><button :aria-label="t('Удалить')+' '+preset.name" @click="removeFilter(preset)"><NavIcon name="close"/></button></div>
          <form @submit.prevent="saveFilter" class="preset"><input v-model="filterName" required maxlength="48" :aria-label="t('Название фильтра')" :placeholder="t('Название фильтра')"><button :disabled="!filterName.trim()">{{t('Сохранить')}}</button></form>
          <small role="status">{{status}}</small>
          <template v-if="kind==='queries'">
            <h3>{{t('Столбцы')}}</h3>
            <label v-for="(name,i) in columns" :key="name" class="column-option">
              <input type="checkbox" :aria-label="t(name)" :checked="sizes[i]>0" :disabled="i===2" @change="sizes[i]=sizes[i]?0:widths[i]">
              {{t(name)}} <input type="range" min="7" max="36" :aria-label="t('Ширина')+' '+t(name)" v-model.number="sizes[i]" :disabled="!sizes[i]">
            </label>
            <button @click="sizes=widths.slice()">{{t('Сбросить')}}</button>
          </template>
        </section>
        <button type="button" :aria-pressed="compact" @click="compact = !compact">{{ t('Компактные строки') }}</button>
      </div>
      <div class="event-tools">
      <label class="journal-search">{{ t('Поиск по журналу') }}<input v-model="search" type="search" maxlength="253" :placeholder="isHistory ? t('Домен, IP, правило, тип ответа…') : t('Любое поле события')"></label>
      <div class="journal-toolbar">

        <div class="controls">

          <label v-if="isHistory && !range" class="journal-select">{{ t('Период') }}
            <select v-model.number="historyDays">
              <option :value="1">{{ t('24 часа') }}</option><option :value="7">{{ t('7 дней') }}</option>
              <option :value="30">{{ t('30 дней') }}</option><option :value="90">{{ t('Весь доступный период') }}</option>
            </select>
          </label>
          <label v-if="isHistory" class="journal-select">{{ t('На странице') }}
            <select v-model.number="pageSize"><option :value="20">20</option><option :value="50">50</option><option :value="100">100</option></select>
          </label>
          <details class="journal-filter-menu">
            <summary>{{ t('Фильтры') }}<span v-if="activeFilterCount" class="filter-count">{{ activeFilterCount }}</span></summary>
            <div class="journal-filter-popover">
              <div v-for="(condition, index) in conditions" :key="condition.id" class="journal-condition">
                <label>{{ t('Поле') }}
                  <select v-model="condition.field" @change="condition.operator = 'contains'">
                    <option v-for="[key, label] in filterFields" :key="key" :value="key">{{ t(label) }}</option>
                  </select>
                </label>
                <label>{{ t('Условие') }}
                  <select v-model="condition.operator">
                    <option value="contains">{{ t('Содержит') }}</option>
                    <option value="not-contains">{{ t('Не содержит') }}</option>
                    <option value="is">{{ t('Равно') }}</option>
                    <option value="is-not">{{ t('Не равно') }}</option>
                    <option v-if="condition.field === 'latency' || condition.field === 'status'" value="gt">{{ t('Больше') }}</option>
                    <option v-if="condition.field === 'latency' || condition.field === 'status'" value="lt">{{ t('Меньше') }}</option>
                  </select>
                </label>
                <label>{{ t('Значение') }}<input v-model="condition.value" type="text" maxlength="253" :aria-invalid="invalidNumericCondition(condition)">
                  <small v-if="invalidNumericCondition(condition)" class="field-hint">{{ t('Введите число для применения условия.') }}</small>
                </label>
                <button type="button" class="quiet" :aria-label="t('Удалить условие ') + (index + 1)" @click="conditions.splice(index, 1)">{{ t('Удалить') }}</button>
              </div>
              <div class="journal-condition-actions">
                <button type="button" :disabled="conditions.length >= (latencyGt == null ? 8 : 7)" @click="addCondition">{{ t('Добавить условие') }}</button>
                <button v-if="search || conditions.length" type="button" class="quiet" @click="search = ''; conditions = []">{{ t('Сбросить') }}</button>
              </div>
              <p v-if="isHistory" class="field-hint">{{ t('Условия применяются к сохранённой истории. Данные ответа и транспорт доступны в оперативном журнале.') }}</p>
              <p v-else-if="kind === 'queries'" class="field-hint">{{ t('Поиск в последних запросах охватывает текущую выборку. Для поиска за период откройте историю.') }}</p>
              <p v-else-if="conditions.length" class="field-hint">{{ t('Условия применяются к загруженным событиям.') }}</p>
            </div>
          </details>
          <button v-if="kind === 'queries'" type="button" :disabled="failed || loading || !enabled || !lines.length" @click="exportQueries">{{ isHistory ? t('CSV этой страницы') : t('Скачать CSV') }}</button>
          <button v-if="!isHistory" type="button" :aria-pressed="paused" @click="toggleUpdates">{{ paused ? t('Продолжить') : t('Пауза') }}</button>
          <button type="button" :disabled="loading" @click="refresh">{{ t('Обновить') }}</button>
        </div>
      </div>
      </div>
      <div class="journal-meta" :class="{ 'journal-meta-stable': kind === 'queries' }">
      <p v-if="updatedAt" class="field-hint">{{ t('Обновлено') }} {{ updatedAt }}<template v-if="!isHistory && (paused || page > 1 || selected || clientRow)">{{ t(' · Автообновление приостановлено') }}</template></p>
      <p v-if="truncated && !failed" class="field-hint" role="status">{{ t('Показаны последние') }} {{ entries.length }} {{ t('записей интервала. Поиск и CSV работают по этой выборке.') }}</p>
      </div>
      <template v-if="kind !== 'queries'">
      <p v-if="failed" class="empty-state" role="status">{{ isHistory ? t('Не удалось загрузить историю из ClickHouse.') : t('Не удалось загрузить журнал.') }}</p>
      <p v-else-if="enabled === null" class="empty-state" role="status">{{ t('Загружаем журнал…') }}</p>
      <p v-else-if="enabled === false" class="empty-state">{{ t('Сбор запросов выключен.') }} <a href="/logs">{{ t('Открыть настройки журналирования') }}</a></p>
      <p v-else-if="!visible.length" class="empty-state">{{ activeFilterCount ? t('По этому запросу или фильтрам ничего не найдено.') : t('Нет записей для отображения.') }}</p>
      </template>
      <div v-if="kind === 'queries' || (!failed && enabled && visible.length)" class="journal-scroll"
          :class="{ 'journal-scroll-stable': kind === 'queries' }" tabindex="0"
          role="region" :aria-label="kind === 'queries' ? t('Таблица DNS-запросов') : t('Таблица действий пользователей')">
        <table class="journal-table" :data-hidden="sizes.map((n,i)=>n?'':i+1).join(' ')" :class="{ compact, 'dns-table': kind === 'queries' }">
          <colgroup v-if="kind === 'queries'">
            <col v-for="(name,i) in columns" :key="name" :style="{width:sizes[i]/sizes.reduce((sum:number,n:number)=>sum+n,0)*100+'%'}">
          </colgroup>
          <colgroup v-else><col class="col-audit-time"><col class="col-audit-actor"><col class="col-audit-action"><col class="col-audit-status"></colgroup>
          <thead><tr v-if="kind === 'queries'">
            <th scope="col">{{ t('Время') }}</th><th scope="col">{{ t('Клиент') }}</th><th scope="col">{{ t('DNS-запрос') }}</th><th scope="col">{{ t('Категория · правило') }}</th>
            <th scope="col">{{ t('Ответ DNS') }}</th><th scope="col">{{ t('Источник ответа') }}</th><th scope="col">{{ t('Задержка') }}</th>
          </tr><tr v-else>
            <th scope="col">{{ t('Дата и время') }}</th><th scope="col">{{ t('Кто') }}</th><th scope="col">{{ t('Действие') }}</th><th scope="col">{{ t('Результат') }}</th>
          </tr></thead>
          <tbody>
          <tr v-if="kind === 'queries' && (failed || enabled !== true || !visible.length)" class="journal-status-row">
            <td colspan="7"><div class="journal-table-state" role="status">
              <p v-if="failed">{{ isHistory ? t('Не удалось загрузить историю из ClickHouse.') : t('Не удалось загрузить журнал.') }}</p>
              <p v-if="failed && isHistory">
                <button v-if="!range" type="button" @click="setMode('live')">{{ t('Последние запросы') }}</button>
                <a v-else href="/queries">{{ t('Последние запросы') }}</a>
              </p>
              <p v-else-if="!failed && enabled === null">{{ t('Загружаем журнал…') }}</p>
              <p v-else-if="!failed && !enabled">{{ t('Сбор запросов выключен.') }} <a href="/logs">{{ t('Открыть настройки журналирования') }}</a></p>
              <p v-else-if="!failed">{{ activeFilterCount ? t('По этому запросу или фильтрам ничего не найдено.') : t('Нет записей для отображения.') }}</p>
            </div></td>
          </tr>
          <template v-else>
          <tr v-for="(row, index) in visible" :key="row.event_id ?? index" :class="{ 'query-row': kind === 'queries' }"
              @click="kind === 'queries' && openDetails(row)">
            <template v-if="kind === 'queries'">
              <td><time>{{ timestamp(row.time).toLocaleTimeString(locale()) }}</time></td>
              <td><button v-if="row.client" type="button" class="query-link client-link" aria-haspopup="dialog" @click.stop="openClient(row)"><code>{{ row.client }}</code></button><span v-else>—</span><small v-if="clientGroup(row)" class="journal-subline">{{ clientGroup(row) }}</small></td>
              <td><button type="button" class="query-link" aria-haspopup="dialog" @click.stop="openDetails(row)"><code :title="row.name">{{ row.name }}</code></button><span class="qtype-label">{{ row.qtype }}</span><small class="compact-query-meta"><time>{{ timestamp(row.time).toLocaleTimeString(locale()) }}</time>
                <button v-if="row.client" type="button" class="query-link client-link" aria-haspopup="dialog" @click.stop="openClient(row)"><code>{{ row.client }}</code></button>
              </small></td>
              <td class="policy-cell">
                <div v-if="categories(row).length" class="category-labels"><span>{{ t('Категория') }}</span>{{ categories(row).join(' · ') }}</div>
                <div v-if="verdict(row)" class="policy-label"><span>{{ t('Политика') }}</span>{{ verdict(row) }}</div>
                <span v-if="!categories(row).length && !verdict(row)" class="muted">{{ t('Без совпадений') }}</span>
              </td>
              <td><strong>{{ row.rcode }}</strong><small v-if="row.answers?.length" class="journal-subline answer-preview"><code>{{ row.answers[0].data }}</code><span v-if="row.answers.length > 1"> +{{ row.answers.length - 1 }}</span></small></td>
              <td><span class="source-label" :class="{ 'source-cache': row.cache_hit === true || row.cache_hit === 1 }">{{ t(responseSource(row)) }}</span><small v-if="(row.upstream_servers?.length ?? 0) > 1" class="journal-subline">{{ row.upstream_servers?.length }} {{ t('сервера') }}</small></td>
              <td>{{ latency(row) }}</td>
            </template><template v-else>
              <td><time :datetime="typeof row.time === 'string' ? row.time : undefined">{{ auditTimestamp(row.time) }}</time></td>
              <td>{{ row.actor }}</td><td>{{ auditActionLabel(row.action || '') }}</td><td>{{ row.status }}</td>
            </template>
          </tr></template></tbody>
        </table>
      </div>
      <div v-if="!failed && (isHistory ? page > 1 || nextCursor : pages > 1)" class="controls">
        <button type="button" :disabled="page === 1 || loading" @click="turnPage(-1)">{{ t('Назад') }}</button>
        <span>{{ isHistory ? t('Страница ') + page : page + ' / ' + pages }}</span>
        <button type="button" :disabled="loading || (isHistory ? !nextCursor : page === pages)" @click="turnPage(1)">{{ t('Далее') }}</button>
      </div>
    </template>
    <dialog v-if="kind === 'queries'" ref="clientDialog" class="query-detail" aria-labelledby="client-detail-title" @close="closeClient">
      <template v-if="clientRow">
        <header class="query-detail-heading">
          <div class="query-detail-title-block">
            <h2 id="client-detail-title">{{ t('Клиент') }} {{ clientRow.client }}</h2>
            <p v-if="clientGroup(clientRow)" class="detail-client">{{ t('Группа в выбранном запросе: ') }}{{ clientGroup(clientRow) }}</p>
          </div>
          <button class="detail-close" type="button" :aria-label="t('Закрыть карточку клиента')" autofocus @click="clientDialog?.close()">×</button>
        </header>
        <section class="client-detail-body">
          <div v-if="clientError" role="alert">
            <p>{{ t('Не удалось загрузить сведения о клиенте.') }}</p>
            <button type="button" @click="openClient(clientRow)">{{ t('Повторить') }}</button>
          </div>
          <p v-else-if="!clientDetails" role="status">{{ t('Загружаем сведения о клиенте…') }}</p>
          <template v-else>
            <dl class="query-facts client-facts">
              <div><dt>{{ t('Действующая группа') }}</dt><dd>{{ clientDetails.group ?? t('Без группы') }}</dd></div>
              <div><dt>{{ t('Профиль фильтрации') }}</dt><dd>{{ clientDetails.profile ?? t('Не назначен') }}</dd></div>
            </dl>
            <div class="client-ptr">
              <button type="button" :disabled="ptrBusy" @click="lookupClientName">{{ ptrBusy ? t('Ищем…') : t('Найти имя по PTR') }}</button>
              <span v-if="ptrResult" role="status">{{ t(ptrResult) }}</span>
            </div>
            <h3>{{ t('Последние 24 часа') }}</h3>
            <p v-if="!clientDetails.summary" class="field-hint" role="status">{{ t('История из ClickHouse сейчас недоступна.') }}</p>
            <template v-else>
              <dl class="query-facts client-facts client-metrics">
                <div><dt>{{ t('Запросы') }}</dt><dd>{{ formatNumber.format(clientDetails.summary.total) }}</dd></div>
                <div><dt>{{ t('Блокировки') }}</dt><dd>{{ formatNumber.format(clientDetails.summary.blocked) }}</dd></div>
                <div><dt>SERVFAIL</dt><dd>{{ formatNumber.format(clientDetails.summary.servfail) }}</dd></div>
                <div><dt>REFUSED</dt><dd>{{ formatNumber.format(clientDetails.summary.refused) }}</dd></div>
                <div><dt>{{ t('Задержка p95') }}</dt><dd>{{ clientDetails.summary.p95_ms == null ? '—' : formatNumber.format(clientDetails.summary.p95_ms) + ' ' + t('мс') }}</dd></div>
              </dl>
              <p v-if="!clientDetails.events.length" class="field-hint">{{ t('За этот период нет записей.') }}</p>
              <template v-else>
                <h3>{{ t('Недавние запросы') }}</h3>
                <ul class="client-recent">
                  <li v-for="(event, index) in clientDetails.events" :key="event.event_id ?? index">
                    <div><code>{{ event.name }}</code><small>{{ event.qtype }}<template v-if="event.rule_name"> · {{ event.rule_name }}</template></small></div>
                    <strong>{{ event.action === 'block' ? t('Блокировка') : event.rcode }}</strong>
                    <time>{{ timestamp(event.time).toLocaleTimeString(locale()) }}</time>
                  </li>
                </ul>
                <a :href="clientHistoryLink">{{ t('Открыть журнал клиента') }}</a>
              </template>
            </template>
          </template>
        </section>
      </template>
    </dialog>
    <dialog v-if="kind === 'queries'" ref="detailDialog" class="query-detail request-panel"
        aria-labelledby="query-detail-title" @pointerdown.capture="onBackdrop" @click.self="onBackdrop"
        @close="pressedBackdrop = false; selected = null; copied = ''">
      <template v-if="selected">
        <header class="query-detail-heading">
          <div class="query-detail-title-block">
            <div class="detail-meta">
              <span class="detail-chip">{{ selected.qtype || 'DNS' }}</span>
              <span class="detail-chip" :class="responseTone(selected.rcode)">{{ selected.rcode || '—' }}</span>
              <time>{{ detailTime.format(timestamp(selected.time)) }}</time>
            </div>
            <h2 id="query-detail-title">{{ selected.name }} <button v-if="selected.name" class="icon-action" :aria-label="t('Копировать домен')" @click="copyValue(selected.name)"><NavIcon name="copy"/></button></h2>
            <small role="status">{{copied}}</small>
            <p class="detail-client"><code>{{ selected.client || '—' }}</code><button v-if="selected.client" class="icon-action" :aria-label="t('Копировать IP')" @click="copyValue(selected.client)"><NavIcon name="copy"/></button><span>·</span>{{ selected.transport || t('DNS-запрос') }}</p>
            <p v-if="selected.sensor" class="detail-client">{{ t('Узел DNS · ') }}{{ selected.sensor }}</p>
            <p v-if="clientGroup(selected)" class="detail-client">{{ t('Группа «') }}{{ clientGroup(selected) }}»</p>
          </div>
          <button class="detail-close" type="button" :aria-label="t('Закрыть карточку')" autofocus @click="detailDialog?.close()">×</button>
        </header>

        <section class="answer-summary" :class="responseTone(selected.rcode)" :aria-label="t('Результат DNS-запроса')">
          <div class="answer-summary-head">
            <div><span>{{ t('Ответ резолвера') }}</span><strong>{{ selected.rcode || t('Без кода') }}</strong></div>
            <div class="answer-latency"><span>{{ t('Задержка') }}</span><strong>{{ latency(selected) }}</strong></div>
          </div>
          <ul v-if="selected.answers?.length" class="query-answers">
            <li v-for="(answer, index) in selected.answers" :key="index">
              <div><span class="answer-type">{{ answer.type }}</span><code>{{ answer.name }}</code></div>
              <code class="answer-data">{{ answer.data }}</code>
              <span v-if="answer.ttl != null" class="answer-ttl">TTL {{ answer.ttl }}{{ t(' с') }}</span>
            </li>
          </ul>
          <p v-else-if="selected.answers == null">{{ t('Историческая запись содержит код ответа, но не сами DNS-записи.') }}</p>
          <p v-else-if="selected.rcode === 'NXDOMAIN' && policyOutcome(selected) === 'Заблокировано политикой'">{{ t('Домен отклонён политикой: адресные записи не возвращались.') }}</p>
          <p v-else-if="selected.rcode === 'NXDOMAIN'">{{ t('Домен не существует, поэтому DNS-записей нет.') }}</p>
          <p v-else-if="selected.rcode === 'NOERROR'">{{ t('Записей запрошенного типа нет.') }}</p>
          <p v-else>{{ t('В ответе нет DNS-записей.') }}</p>
        </section>

        <div class="query-detail-grid">
          <section class="query-detail-card">
            <span class="detail-section-label">{{ t('Источник ответа') }}</span>
            <strong>{{ t(responseSource(selected)) }}</strong>
            <small v-if="selected.upstream_servers?.length">{{ t('DNS-серверы: ') }}{{ upstreamDetails(selected) }}</small>
            <small v-else-if="selected.cache_hit === true || selected.cache_hit === 1">{{ t('Ответ взят из пакетного кэша.') }}</small>
            <small v-else-if="selected.outgoing_queries === 0">{{ t('Внешний запрос для этого ответа не понадобился.') }}</small>
          </section>
          <section class="query-detail-card" :class="{ 'policy-blocked': policyOutcome(selected) === 'Заблокировано политикой' }">
            <span class="detail-section-label">{{ t('Решение политики') }}</span>
            <strong>{{ policyOutcome(selected) === '—' ? t('Без совпадений') : t(policyOutcome(selected)) }}</strong>
            <small>{{ verdict(selected) || t('Правило DNS не применялось.') }}</small>
            <small v-if="categories(selected).length">{{ t('Категории: ') }}{{ categories(selected).join(' · ') }}</small>
          </section>
        </div>
        <nav v-if="canWrite && selected.name" class="query-rule-actions" :aria-label="t('Создать правило для домена')">
          <a :href="'/rules?new_domain=' + encodeURIComponent(selected.name) + '&action=allow'">{{ t('Разрешить домен') }}</a>
          <a :href="'/rules?new_domain=' + encodeURIComponent(selected.name) + '&action=block'">{{ t('Блокировать домен') }}</a>
          <p class="field-hint">{{ t('Правило вступит в силу после сохранения черновика.') }}</p>
        </nav>

        <details class="query-technical-details">
          <summary>{{ t('Сетевые сведения') }}</summary>
          <dl class="query-facts">
            <div><dt>{{ t('Пакетный кэш') }}</dt><dd>{{ selected.cache_hit == null ? t('Нет данных') : selected.cache_hit ? t('Попадание') : t('Промах') }}</dd></div>
            <div v-if="selected.outgoing_queries != null"><dt>{{ t('Запросы к внешним DNS') }}</dt><dd>{{ selected.outgoing_queries }}</dd></div>
            <div v-if="selected.resolver"><dt>{{ t('Резолвер') }}</dt><dd><code>{{ selected.resolver }}</code></dd></div>
          </dl>
        </details>
      </template>
    </dialog>
  </section>
</template>

<style scoped>
.journal-scroll { container-type: inline-size; overflow: auto; margin-bottom: 12px; }
.journal-search { display: grid; gap: 5px; width: min(100%, 440px); margin-bottom: 16px; }
.journal-search input { width: 100%; }
.journal-search small { color: var(--muted); }
.journal-toolbar { position: relative; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; margin-bottom: 12px; }
.journal-select { display: inline-flex; align-items: center; flex-wrap: wrap; gap: 6px; font-size: 13px; }
.journal-select select { min-height: 38px; }
.journal-result-count { margin: 0; color: var(--text); font: 500 14px/1.3 var(--mono); }
.journal-result-count span { color: var(--muted); font: 400 13px/1.3 var(--sans); }
.journal-filter-menu summary { display: inline-flex; align-items: center; justify-content: center; gap: 7px; min-height: 38px; padding: 0 12px; border: 1px solid var(--line); border-radius: var(--control-radius); color: var(--text); cursor: pointer; list-style: none; font-size: 13px; }
.journal-filter-menu summary::-webkit-details-marker { display: none; }
.journal-filter-menu summary::after { content: '⌄'; color: var(--muted); }
.journal-filter-menu[open] summary { border-color: var(--accent); }
.filter-count { display: inline-grid; min-width: 18px; height: 18px; place-items: center; padding: 0 4px; border-radius: 99px; background: var(--accent-wash); color: var(--accent); font: 500 11px/1 var(--mono); }
.journal-filter-popover { position: absolute; z-index: 10; top: calc(100% + 8px); right: 0; display: grid; gap: 12px; width: min(480px, 100%); max-height: min(440px, 60dvh); overflow: auto; padding: 16px; border: 1px solid var(--line); border-radius: 12px; background: var(--panel); box-shadow: 0 16px 42px rgb(0 0 0 / .25); }
.journal-filter-popover label { display: grid; gap: 6px; color: var(--muted); font-size: 12px; }
.journal-filter-popover input, .journal-filter-popover select { width: 100%; }
.journal-condition { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px; align-items: end; padding-top: 10px; border-top: 1px solid var(--line); }
.journal-condition button { justify-self: end; }
.journal-condition-actions { display: flex; flex-wrap: wrap; gap: 8px; }
.active-filter-list { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 8px; }
.active-filter-list span { padding: 4px 8px; border: 1px solid var(--line); border-radius: 99px; color: var(--muted); font-size: 11px; }
.journal-meta-stable { min-height: 3.3rem; }
.journal-scroll-stable {
  block-size: clamp(19rem, 57dvh, 39rem); scrollbar-gutter: stable;
  border: 1px solid var(--line); border-radius: var(--radius);
  max-width: 100%; overscroll-behavior-inline: contain;
}
.journal-scroll-stable th { position: sticky; top: 0; z-index: 1; }
.journal-scroll-stable .journal-table { border-collapse: separate; border-spacing: 0; }
.journal-status-row td { padding: 0; }
.journal-table-state { position: sticky; left: 0; width: fit-content; max-width: min(420px, calc(100vw - 76px)); white-space: normal; padding: 18px 12px; }
.journal-scroll-stable .query-row td { height: 74px; padding-block: 9px; }
.journal-scroll-stable :is(.journal-subline,.category-labels,.policy-label,.query-link code,.source-label) {
  display: block; max-width: 100%; white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
}
.journal-scroll-stable .query-link { display: flex; max-width: 100%; min-height: 25px; }
.journal-scroll-stable .qtype-label { margin-left: 3px; }
.journal-scroll-stable :is(.category-labels,.policy-label) span { margin-right: 6px; }
.journal-scroll-stable .query-row { font-variant-numeric: tabular-nums; }
.journal-scroll-stable .query-row:nth-child(even):not(:hover,:focus-within) { background: color-mix(in srgb,var(--input) 44%,transparent); }
.journal-table { width: 100%; table-layout: fixed; border-collapse: collapse; font-size: 13px; font-variant-numeric: tabular-nums; overflow-wrap: anywhere; text-align: left; }
.col-audit-time,.col-audit-actor { width: 24%; }
.col-audit-action { width: 34%; }
.col-audit-status { width: 18%; }
.col-time { width: 10%; }
.col-client { width: 12%; }
.col-query { width: 21%; }
.col-policy { width: 18%; }
.col-answer { width: 14%; }
.col-source { width: 15%; }
.col-latency { width: 8%; }
.journal-table th, .journal-table td { padding: 12px; border-bottom: 1px solid var(--line); vertical-align: top; }
.journal-table th { background: var(--sidebar); color: var(--muted); }
.category-labels, .policy-label { display: flex; flex-wrap: wrap; align-items: baseline; gap: 4px 8px; margin-top: 4px; }
.category-labels { color: var(--accent); }
.category-labels span, .policy-label span { color: var(--muted); font-size: 11px; }
.policy-label { color: var(--text); }
.journal-subline { display: block; margin-top: 4px; color: var(--muted); font-size: 12px; }
.qtype-label { display: inline-block; margin-left: 7px; padding: 1px 6px; border: 1px solid var(--line); border-radius: 4px; color: var(--muted); font-size: 11px; }
.source-label { overflow-wrap: anywhere; }
.source-cache { color: var(--ok); }
.muted { color: var(--muted); }
.journal-table code { overflow-wrap: anywhere; }
@container (max-width: 800px) {
  .dns-table col { width: auto; }
  .dns-table col:nth-child(4), .dns-table col:nth-child(6),
  .dns-table :is(thead tr, .query-row) > :is(th, td):is(:nth-child(4), :nth-child(6)) { display: none; }
  .dns-table .col-query { width: 36%; }
}
.compact-query-meta { display: none; }
@container (max-width: 460px) {
  .journal-table th, .journal-table td { padding-inline: 4px; }
  .dns-table col:nth-child(1), .dns-table col:nth-child(2),
  .dns-table :is(thead tr, .query-row) > :is(th, td):is(:nth-child(1), :nth-child(2)) { display: none; }
  .dns-table .answer-preview { display: none; }
  .compact-query-meta { display: flex; flex-wrap: wrap; align-items: baseline; gap: 0 6px; color: var(--muted); }
  .dns-table .col-query { width: 52%; }
  .dns-table .col-latency { width: 24%; }
}

.query-row { cursor: pointer; }
.query-row:hover, .query-row:focus-within { background: var(--hover); }
.query-link { display: inline-flex; align-items: baseline; gap: 6px; min-height: 30px; padding: 0 3px; border: 0; background: transparent; color: var(--accent); text-align: left; font: 500 14px/1.4 var(--sans); }
.query-link code { font: inherit; }
.query-link span { font-size: 11px; }
.client-link { font: 500 12px/1.4 var(--mono); overflow-wrap: anywhere; word-break: break-word; }
.client-detail-body { margin-inline: 26px; }
.client-facts { margin: 0; }
.client-metrics { grid-template-columns: repeat(auto-fit, minmax(90px, 1fr)); padding: 12px 0; border-block: 1px solid var(--line); }
.client-metrics dd { font: 600 15px/1.4 var(--mono); }
.client-ptr { display: flex; align-items: center; flex-wrap: wrap; gap: 8px 12px; margin-top: 12px; font-size: 13px; overflow-wrap: anywhere; }
.client-detail-body h3 { margin: 20px 0 8px; font-size: 15px; }
.client-recent { margin: 0 0 12px; padding: 0; list-style: none; }
.client-recent li { display: grid; grid-template-columns: minmax(0, 1fr) auto auto; align-items: start; gap: 10px; padding-block: 8px; border-bottom: 1px solid var(--line); font-size: 12px; }
.client-recent code, .client-recent small { display: block; overflow-wrap: anywhere; }
.client-recent small, .client-recent time { color: var(--muted); }
.query-detail { position: fixed; width: min(760px, calc(100% - 32px)); max-width: 760px; max-height: min(88dvh, 860px); margin: auto; padding: 0 0 22px; overflow: auto; border: 1px solid var(--line); border-radius: var(--radius); background: var(--panel); color: var(--text); box-shadow: 0 28px 90px rgb(0 0 0 / .35); }
.query-detail::backdrop { background: rgb(5 10 7 / .62); }
.query-detail-heading { display: flex; align-items: start; justify-content: space-between; gap: 16px; padding: 24px 26px 18px; }
.query-detail-title-block { min-width: 0; }
.query-detail-heading h2 { margin: 10px 0 7px; font-size: clamp(20px, 3vw, 27px); letter-spacing: -.025em; overflow-wrap: anywhere; }
.detail-meta { display: flex; flex-wrap: wrap; align-items: center; gap: 7px; color: var(--muted); font-size: 12px; }
.detail-chip { padding: 4px 8px; border: 1px solid var(--line); border-radius: 99px; color: var(--text); font: 500 11px/1 var(--mono); }
.detail-chip.is-success { border-color: color-mix(in srgb, var(--ok) 42%, var(--line)); color: var(--ok); }
.detail-chip.is-warning { border-color: #e9ae6580; color: #e9ae65; }
.detail-chip.is-error { border-color: color-mix(in srgb, var(--error) 45%, var(--line)); color: var(--error); }
.detail-client { display: flex; align-items: center; gap: 8px; margin: 0; color: var(--muted); font-size: 12px; }
.detail-client code { color: var(--text); font: 400 12px/1.4 var(--mono); }
.detail-close { display: grid; flex: 0 0 auto; width: 36px; min-height: 36px; place-items: center; padding: 0; border-radius: 50%; color: var(--muted); font-size: 23px; line-height: 1; }
.detail-close:hover { color: var(--text); background: var(--hover); }
.answer-summary { margin: 0 26px; padding: 17px 18px; border: 1px solid var(--line); border-radius: 12px; background: var(--input); }
.answer-summary.is-success { border-color: color-mix(in srgb, var(--ok) 42%, var(--line)); }
.answer-summary.is-warning { border-color: #e9ae6580; }
.answer-summary.is-error { border-color: color-mix(in srgb, var(--error) 45%, var(--line)); }
.answer-summary-head { display: flex; justify-content: space-between; gap: 16px; margin-bottom: 12px; }
.answer-summary-head > div { display: grid; gap: 4px; }
.answer-summary-head span { color: var(--muted); font-size: 11px; }
.answer-summary-head strong { color: var(--text); font: 500 14px/1.35 var(--mono); }
.answer-summary-head .answer-latency { text-align: right; }
.answer-summary > p { margin: 0; color: var(--muted); font-size: 13px; line-height: 1.55; }
.query-answers { list-style: none; margin: 0; padding: 0; }
.query-answers li { display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: 8px 12px; padding: 10px 0; border-top: 1px solid var(--line); overflow-wrap: anywhere; }
.query-answers li > div { display: flex; align-items: center; gap: 8px; min-width: 0; }
.answer-type { flex: 0 0 auto; align-self: flex-start; padding: 3px 6px; border-radius: 5px; background: var(--accent-wash); color: var(--accent); font: 500 10px/1 var(--mono); white-space: nowrap; overflow-wrap: normal; }
.query-answers li > div code { min-width: 0; overflow-wrap: anywhere; }
.query-answers li code { color: var(--text); font: 400 12px/1.4 var(--mono); }
.query-answers .answer-data { grid-column: 1; overflow-wrap: anywhere; }
.answer-ttl { grid-column: 2; grid-row: 2; color: var(--muted); font-size: 11px; }
.query-detail-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; margin: 14px 26px 0; }
.query-detail-card { display: grid; align-content: start; gap: 6px; min-width: 0; padding: 15px; border: 1px solid var(--line); border-radius: 12px; background: color-mix(in srgb, var(--panel) 82%, var(--input)); }
.query-detail-card.policy-blocked { border-color: color-mix(in srgb, var(--error) 35%, var(--line)); }
.detail-section-label { color: var(--muted); font-size: 11px; }
.query-detail-card strong { overflow-wrap: anywhere; font-size: 14px; font-weight: 500; }
.query-detail-card small { color: var(--muted); font-size: 11px; line-height: 1.5; overflow-wrap: anywhere; }
.query-rule-actions { display: flex; flex-wrap: wrap; gap: 8px; margin: 14px 26px 0; }
.query-rule-actions a {
  display: inline-flex; align-items: center; min-height: 36px; padding: 6px 12px;
  border: 1px solid var(--line); border-radius: var(--control-radius);
  color: var(--text); font-size: 13px; text-decoration: none;
}
.query-rule-actions a:hover { border-color: var(--accent); background: var(--hover); }
.query-rule-actions .field-hint { flex-basis: 100%; margin: 0; }
.query-technical-details { margin: 14px 26px 0; border: 1px solid var(--line); border-radius: 12px; }
.query-technical-details summary { padding: 12px 14px; color: var(--muted); cursor: pointer; font-size: 12px; }
.query-technical-details[open] summary { border-bottom: 1px solid var(--line); }
.query-facts { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 14px 20px; margin: 20px 0 0; }
.query-technical-details .query-facts { margin: 0; padding: 14px; }
.query-facts dt { color: var(--muted); font-size: 11px; }
.query-facts dd { margin: 3px 0 0; color: var(--text); font: 500 12px/1.45 var(--sans); overflow-wrap: anywhere; }
@media (max-width: 560px) {
  .query-detail { width: calc(100% - 16px); max-height: 94dvh; border-radius: 14px; }
  .query-detail-heading { padding: 18px 16px 14px; }
  .client-detail-body { margin-inline: 16px; }
  .client-metrics { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .client-recent li { grid-template-columns: minmax(0, 1fr) auto; gap: 3px 8px; }
  .client-recent time { grid-column: 2; }
  .answer-summary { margin-inline: 16px; padding: 14px; }
  .query-detail-grid { grid-template-columns: 1fr; margin-inline: 16px; }
  .query-rule-actions, .query-technical-details { margin-inline: 16px; }
  .query-facts { grid-template-columns: 1fr 1fr; gap: 12px; }
}
</style>

<style scoped>
.dns-table[data-hidden~="1"] :is(col,th,.query-row td):nth-child(1) {display:none}
.dns-table[data-hidden~="2"] :is(col,th,.query-row td):nth-child(2) {display:none}
.dns-table[data-hidden~="4"] :is(col,th,.query-row td):nth-child(4) {display:none}
.dns-table[data-hidden~="5"] :is(col,th,.query-row td):nth-child(5) {display:none}
.dns-table[data-hidden~="6"] :is(col,th,.query-row td):nth-child(6) {display:none}
.dns-table[data-hidden~="7"] :is(col,th,.query-row td):nth-child(7) {display:none}
@container(max-width:800px){.dns-table col {width:auto!important}}
@container(max-width:460px){.dns-table col:nth-child(3){width:52%!important}}
.journal-scroll-stable .dns-table th {background:var(--panel)}
.column-option {display:grid; grid-template-columns:20px 1fr 86px; align-items:center; font-size:13px}
.column-option input {width:100%;padding:0;min-height:26px}
.preset {display:flex;gap:6px}
.preset :first-child {flex:1; min-width:0; overflow-wrap:anywhere}
.console dialog.query-detail[open] {inset:0 0 0 auto; margin:0; height:100dvh; max-height:100dvh; width:min(600px,100vw); max-width:100vw; border:0; border-left:var(--edge); border-radius:0; box-shadow:-8px 0 40px #10192f1f}
.console dialog.request-panel[open] {width:min(600px,calc(100vw - 36px))}
@media(prefers-reduced-motion:no-preference){
  .console dialog.query-detail[open]{animation:slide-panel .18s ease-out}
}
@keyframes slide-panel{from{transform:translateX(30px);opacity:.4}}
</style>
