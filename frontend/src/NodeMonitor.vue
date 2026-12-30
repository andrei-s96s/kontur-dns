<script setup lang="ts">
import { t, locale } from './locale'
import { computed, onMounted, onUnmounted, ref } from 'vue'

type Metric = 'qps' | 'errors' | 'cpu' | 'memory'
type Sample = {uptime?:number; at:number; running?:number; queued:number; pending?:number; spool_limit?:number; oldest_batch?:number; disk?:number; free?:number; dropped?:number; questions?:number; servfail?:number} & Partial<Record<Metric, number>>
interface NodeInfo {
  id:string; name?:string; role:string; ip?:string; version?:string; protocol?:number; seen?:number
  applied?:string; local?:string; source?:string; destination?:string; database?:string
  samples:Sample[]; expires?:number; delivery?:number; queued?:number
}
const props = defineProps<{ current?:string; canManage:boolean }>()
const emit = defineEmits<{revoke:[id:string]}>()
const data = ref<{now:number; nodes:NodeInfo[]; degraded?:boolean}>()
const error = ref(false)
const metric = ref<Metric>('qps')
const minutes = ref(15)
const selected = ref('')
const hover = ref<number>()
const inspectedAt = ref<number>()
const labels:Record<Metric,string> = {qps:'Запросы/с', errors:'SERVFAIL/с', cpu:'CPU, %', memory:'Память, %'}
const metrics = Object.keys(labels) as Metric[]
const endpoint = (import.meta.env.VITE_API_URL ?? '') + '/api/v1/cluster/monitor'
const nodes = computed(() => data.value?.nodes ?? [])
const master = computed(() => nodes.value.find(n => n.role === 'master'))
const now = computed(() => data.value?.now ?? 0)
const role = (node:NodeInfo) => node.role === 'master' ? t('Мастер') : node.role === 'replica' ? t('Реплика') : t('Самостоятельный узел')
const title = (node:NodeInfo) => node.name || node.ip || role(node)
const color = (n:NodeInfo) => 'var(--chart-' + (nodes.value.indexOf(n) % 8 + 1) + ')'
const recent = (n:NodeInfo) => !error.value && !!n.seen && now.value - n.seen < 45
const latest = (n:NodeInfo) => n.samples[n.samples.length-1]
const current = (n:NodeInfo) => recent(n) && now.value - (latest(n)?.at ?? 0) < 45 ? latest(n) : undefined
const health = (n:NodeInfo) => !recent(n) ? t('Нет связи') : !current(n) ? t('Ждём данные') : current(n)?.running ? t('DNS работает') : t('DNS недоступен')
const synced = (n:NodeInfo) => recent(n) && !!master.value?.applied && n.source === master.value.applied && !!n.local && n.local === n.applied
const format = (v?:number, digits=2) => v == null ? '—' : v.toLocaleString(locale(), {maximumFractionDigits:digits})
const time = (v?:number) => v ? new Date(v*1000).toLocaleTimeString(locale()) : '—'
const date = (v?:number) => v ? new Date(v*1000).toLocaleString(locale()) : '—'
function uptime(n:NodeInfo) {
  const seconds=current(n)?.uptime
  if(seconds==null)return '—'
  return [Math.floor(seconds/86400)+t(' дн.'),Math.floor(seconds/3600)%24+t(' ч'),Math.floor(seconds/60)%60+t(' мин')].join(' ')
}
function changes(n:NodeInfo) {
  const rows:{at:number;label:string}[]=[]
  n.samples.forEach((s,i)=>{
    const last=n.samples[i-1]
    if(!last)return
    if(s.at-last.at>45)rows.push({at:last.at+45,label:t('Нет данных')})
    if(s.at-last.at>45 || s.running!==last.running || (s.uptime??Infinity)<(last.uptime??0))
      rows.push({at:s.at,label:(s.uptime??Infinity)<(last.uptime??0)?t('Перезапуск узла'):s.running?t('DNS работает'):t('DNS недоступен')})
  })
  return rows.reverse()
}
const ago = (v?:number) => !v ? t('Нет данных') : now.value-v < 60 ? Math.max(0,now.value-v)+t(' с назад') : date(v)
function batchAge(timestamp: number) {
  const seconds = Math.max(0, now.value - timestamp)
  const formatter = new Intl.RelativeTimeFormat(locale(), { numeric: 'always' })
  if (seconds < 60) return formatter.format(-seconds, 'second')
  if (seconds < 3600) return formatter.format(-Math.floor(seconds / 60), 'minute')
  if (seconds < 86400) return formatter.format(-Math.floor(seconds / 3600), 'hour')
  return formatter.format(-Math.floor(seconds / 86400), 'day')
}
const route = (n:NodeInfo) => n.destination === 'master' ? t('Через мастер ') + (master.value?.ip || '') + t(', база ') + (master.value?.database || t('ClickHouse не настроен')) : n.destination === 'paused' ? t('Доставка приостановлена') : n.destination === 'disabled' ? t('Без аналитики') : n.database ? t('Напрямую в ')+n.database : t('База не подключена')
const total = computed(() => nodes.value.reduce((sum,n)=>sum+(current(n)?.qps??0),0))
const reporting = computed(() => nodes.value.filter(n=>current(n)?.qps != null).length)
const active = computed(() => nodes.value.filter(n=>current(n)?.running).length)
const queue = computed(() => nodes.value.reduce((sum,n)=>sum+(recent(n) ? n.queued??0 : 0),0))
const visible = computed(() => nodes.value.filter(n=>!selected.value || selected.value === n.id))
const start = computed(()=>now.value-minutes.value*60)
const series = computed(()=>visible.value.map(node=>({node, points:node.samples.filter(s=>s.at>=start.value && s.at<=now.value)})))
const peak = computed(()=>Math.max(0,...series.value.flatMap(s=>s.points.map(p=>p[metric.value]??0))))
const scale = computed(() => {
  if (metric.value === 'cpu' || metric.value === 'memory') return { step: 25, count: 4 }
  const limit = Math.max(peak.value, metric.value === 'qps' ? 1 : 0.1)
  const unit = 10 ** Math.floor(Math.log10(limit / 4))
  const step = [1, 2, 2.5, 5, 10].map(k => k * unit).find(v => v * 4 >= limit) ?? unit * 10
  return { step, count: Math.max(3, Math.ceil(limit / step)) }
})
const max = computed(() => scale.value.step * scale.value.count)
const ticks = computed(() => Array.from({ length: scale.value.count + 1 }, (_, i) => i * scale.value.step))
const tickLabel = (v: number) => v >= 1000
  ? v.toLocaleString(locale(), {notation:'compact', maximumFractionDigits:1})
  : format(v, 3)
const x = (v:number) => 1000*(v-start.value)/(minutes.value*60)
const y = (v:number) => 155-150*v/max.value
function line(points:Sample[]) {
  let path = '', last=0
  for (const p of points) {
    const v=p[metric.value]
    if(v == null) {last=0; continue}
    path += (last && p.at-last < 35 ? 'L' : 'M')+x(p.at)+','+y(v)
    last=p.at
  }
  return path
}
const sampleTimes = computed(() => [...new Set(series.value.flatMap(({ points }) =>
  points.filter(point => point[metric.value] != null).map(point => point.at),
))].sort((a, b) => a - b))
const sampleIndex = computed(() => {
  const index = sampleTimes.value.indexOf(inspectedAt.value ?? 0)
  return index >= 0 ? index : Math.max(0, sampleTimes.value.length - 1)
})
const cursor = computed(() => hover.value != null
  ? Math.round(start.value + hover.value * minutes.value * 60)
  : inspectedAt.value != null ? sampleTimes.value[sampleIndex.value] ?? now.value : now.value)
const sampleDescription = computed(() => [
  time(cursor.value),
  ...series.value.map(({ node, points }) => title(node) + ': ' + format(valueAt(points))),
].join(', '))

function inspectSample(event: KeyboardEvent) {
  const last = sampleTimes.value.length - 1
  if (last < 1) return
  const index = sampleIndex.value
  const targets: Record<string, number> = {
    ArrowLeft: index - 1,
    ArrowDown: index - 1,
    ArrowRight: index + 1,
    ArrowUp: index + 1,
    Home: 0,
    End: last,
  }
  const target = targets[event.key]
  if (target == null) return
  event.preventDefault()
  hover.value = undefined
  inspectedAt.value = sampleTimes.value[Math.max(0, Math.min(last, target))]
}
function valueAt(points:Sample[]) {
  const closest=points.reduce<Sample|undefined>((best,p)=>!best || Math.abs(p.at-cursor.value)<Math.abs(best.at-cursor.value)?p:best, undefined)
  return closest && Math.abs(closest.at-cursor.value)<22 ? closest[metric.value] : undefined
}
function move(e:PointerEvent) {
  const b=(e.currentTarget as HTMLElement).getBoundingClientRect()
  hover.value=Math.min(1,Math.max(0,(e.clientX-b.left)/b.width))
}
let timer: ReturnType<typeof setInterval>
let pending = false
const report = ref<{at:number; checks:Record<string,boolean>}>()
const diagnosing = ref(false)
const failed = ref(false)
const checks: Record<string,string> = {
  dns:'Работа DNS', revision:'Конфигурация DNS', sync:'Синхронизация', disk:'Свободное место',
  certificate:'Сертификат узла', database:'Доступ к ClickHouse', backup:'Копия за последние 25 часов',
  service:'Служба обслуживания', offsite:'Внешняя копия', telegram:'Telegram', email:'Email',
  fence:'Подтверждение изоляции',
}
async function diagnose() {
  if (diagnosing.value) return
  diagnosing.value = true
  report.value = undefined
  failed.value = false
  try {
    const response = await fetch(endpoint+'?diagnose=true',{cache:'no-store',signal:AbortSignal.timeout(25000)})
    if (!response.ok) throw Error()
    report.value = await response.json()
    await refresh()
  } catch { failed.value = true }
  finally { diagnosing.value = false }
}
async function refresh() {
  if(pending) return
  pending=true
  try {
    const r=await fetch(endpoint,{cache:'no-store',signal:AbortSignal.timeout(15000)})
    if(!r.ok) { if([401,403].includes(r.status)) data.value=undefined; throw Error() }
    data.value=await r.json()
    if(!nodes.value.some(n=>n.id===selected.value)) selected.value=''
    error.value=false
  } catch { error.value=true } finally {pending=false}
}
onMounted(()=>{void refresh();timer=setInterval(refresh,10000)})
onUnmounted(()=>clearInterval(timer))
defineExpose({refresh})
</script>

<template>
  <div class="monitor">
    <section class="panel diagnosis">
      <header>
        <div><h2>{{ t('Состояние кластера') }}</h2>
          <span v-if="data && !error">{{ t('Активные узлы') }} · {{ active }}/{{ nodes.length }} · {{ t('В очереди') }} {{ queue }}</span>
        </div>
        <button class="quiet" type="button" :disabled="diagnosing" @click="diagnose">{{ t(diagnosing ? 'Проверяем…' : 'Запустить диагностику') }}</button>
      </header>
      <p v-if="failed" role="alert">{{ t('Не удалось проверить узел. Повторите попытку.') }}</p>
      <div v-if="report" role="status">
        <p>{{ t('Проверка текущего узла') }} · {{ date(report.at) }}</p>
        <ul><li v-for="(ok, key) in report.checks" :key="key">
          {{ t(checks[key] || key) }}<strong :class="ok ? 'good' : 'warn'">{{ t(ok ? 'В норме' : 'Проверить') }}</strong>
        </li></ul>
        <a v-if="report.checks.backup === false" href="/backups">{{ t('Настроить резервное копирование') }}</a>
      </div>
    </section>
    <p v-if="error || data?.degraded" class="notice panel" role="alert">{{ error ? t('Нет свежих данных мониторинга. Повторяем запрос каждые 10 секунд.') : t('Мастер недоступен. Показаны только данные этого узла.') }}</p>
    <template v-if="data">
      <section v-if="master && nodes.some(n=>n.role==='replica')" class="panel topology">
        <h2>{{t('Синхронизация')}}</h2>
        <div v-for="peer in nodes.filter(n=>n.role==='replica')" :key="peer.id" class="connection">
          <div><small>{{role(master)}}</small><strong>{{title(master)}}</strong><code>{{master.ip}}</code></div>
          <div class="connection-path" :class="recent(master)&&synced(peer)?'good':'warn'">
            {{recent(master)&&synced(peer)?t('Ревизии совпадают'):t('Нет подтверждения')}}<i aria-hidden="true"></i>
            <small>{{t('Последняя связь')}} · {{ago(peer.seen)}}</small>
          </div>
          <div><small>{{role(peer)}}</small><strong>{{title(peer)}}</strong><code>{{peer.ip}}</code></div>
        </div>
      </section>
      <section class="panel load">
        <header>
          <h2>{{ t('Нагрузка на DNS') }}</h2>
          <div class="filters">
            <select v-model="selected" :aria-label="t('Сервер')"><option value="">{{ t('Все узлы') }}</option><option v-for="n in nodes" :key="n.id" :value="n.id">{{ title(n) }}</option></select>
            <select v-model.number="minutes" :aria-label="t('Интервал')"><option :value="5">{{ t('5 минут') }}</option><option :value="15">{{ t('15 минут') }}</option><option :value="60">{{ t('1 час') }}</option></select>
          </div>
        </header>
        <div class="totals">
          <div><small>{{ t('Работают') }}</small><strong>{{ active }} {{ t('из') }} {{ nodes.length }}</strong></div>
          <div><small>{{ t('Всего запросов/с') }}</small><strong>{{ reporting ? format(total) : '—' }}</strong><small v-if="reporting && reporting!==nodes.length">{{ t('по') }} {{ reporting }} {{ t('из') }} {{ nodes.length }}</small></div>
          <div><small>{{ t('Пакеты в очереди') }}</small><strong>{{ queue }}</strong><small v-if="nodes.some(n=>!recent(n))">{{ t('только на связи') }}</small></div>
        </div>
        <div class="switches" :aria-label="t('Показатель')">
          <button v-for="m in metrics" :key="m" :aria-pressed="metric===m" @click="metric=m">{{ t(labels[m]) }}</button>
        </div>
        <div class="node-plot"
          :tabindex="sampleTimes.length > 1 ? 0 : undefined" :role="sampleTimes.length > 1 ? 'slider' : undefined"
          :aria-label="sampleTimes.length > 1 ? t('Время измерения') : undefined"
          :aria-valuemin="sampleTimes.length > 1 ? 0 : undefined"
          :aria-valuemax="sampleTimes.length > 1 ? sampleTimes.length - 1 : undefined"
          :aria-valuenow="sampleTimes.length > 1 ? sampleIndex : undefined"
          :aria-valuetext="sampleTimes.length > 1 ? sampleDescription : undefined"
          @keydown="inspectSample" @pointermove="move" @pointerleave="hover=undefined">
          <div v-for="v in ticks" :key="v" class="gridline" :style="{top:y(v)/160*100+'%'}"><span>{{ tickLabel(v) }}</span></div>
          <svg viewBox="0 0 1000 160" preserveAspectRatio="none" role="img" :aria-label="t(labels[metric])+t(' за ')+minutes+t(' мин.')">
            <path v-for="s in series" :key="s.node.id" :d="line(s.points)" :stroke="color(s.node)" fill="none" stroke-width="2" stroke-linejoin="round" vector-effect="non-scaling-stroke"/>
          </svg>
          <div v-if="hover != null || inspectedAt != null" class="cursor" :style="{left: x(cursor) / 10 + '%'}"></div>
          <small v-if="!series.some(s=>s.points.some(p=>p[metric]!=null))" class="empty">{{ t('Нет измерений за этот период') }}</small>
        </div>
        <div class="axis"><small>{{ time(start) }}</small><small>{{ time((start+now)/2) }}</small><small>{{ time(now) }}</small></div>
        <footer><small>{{ time(cursor) }}</small><span v-for="s in series" :key="s.node.id"><i :style="{background:color(s.node)}"></i>{{ title(s.node) }} <b>{{ format(valueAt(s.points)) }}</b></span></footer>
      </section>
      <section class="panel servers">
        <header><h2>{{ t('Состояние узлов') }}</h2><small>{{ t('Обновлено в') }} {{ time(now) }}</small></header>
        <article v-for="n in nodes" :key="n.id">
          <header>
            <h3><i :style="{background:color(n)}"></i>{{ title(n) }} <small v-if="n.name">{{ n.ip }}</small></h3>
            <b :class="current(n)?.running ? 'good' : 'warn'">{{ health(n) }}</b>
          </header>
          <p>{{ role(n) }}{{ n.id===props.current ? t(' · этот узел') : '' }} · {{ n.version || t('версия неизвестна') }} {{ t('· связь') }} {{ ago(n.seen) }}</p>
          <p v-if="n.role==='replica'" :class="synced(n) ? 'good':'warn'">{{ synced(n) ? t('Применены текущие настройки мастера') : !recent(n) || !master ? t('Состояние синхронизации неизвестно') : t('Настройки мастера ещё не подтверждены') }}</p>
          <dl>
            <div><dt>{{ t('Запросы/с') }}</dt><dd>{{format(current(n)?.qps)}}</dd></div>
            <div><dt>CPU</dt><dd>{{format(current(n)?.cpu,1)}} %</dd></div>
            <div><dt>{{ t('Память') }}</dt><dd>{{format(current(n)?.memory,1)}} %</dd></div>
            <div><dt>{{ t('Диск данных') }}</dt><dd>{{format(current(n)?.disk,1)}} %</dd></div>
            <div><dt>SERVFAIL</dt><dd>{{format(current(n)?.servfail)}}</dd></div>
            <div><dt>{{ t('Потери событий с запуска') }}</dt><dd>{{format(current(n)?.dropped)}}</dd></div>
          </dl>
          <p>{{t('Время работы узла')}} · {{uptime(n)}}</p>
          <details>
            <summary>{{t('История состояния за час')}}</summary>
            <p v-if="n.samples.length<2">{{t('Нет данных')}}</p>
            <p v-else-if="!changes(n).length">{{t('За время наблюдения изменений нет')}}</p>
            <p v-for="entry in changes(n)" :key="entry.at">{{time(entry.at)}} · {{entry.label}}</p>
          </details>
          <p class="path">{{ route(n) }}</p>
          <p :class="{warn:(current(n)?.queued ?? 0) >= (current(n)?.spool_limit ?? 64) * 0.75 || n.destination === 'paused'}">
            {{ t('Пакетов на диске') }} · {{ format(current(n)?.queued, 0) }}
            <template v-if="current(n)?.spool_limit"> / {{ format(current(n)?.spool_limit, 0) }}</template>
          </p>
          <p v-if="current(n)?.oldest_batch">{{ t('Старейший пакет записан') }} {{ batchAge(current(n)!.oldest_batch!) }}</p>
          <p v-if="n.destination === 'master'">{{ t('Последняя доставка') }} · {{ ago(n.delivery) }}</p>
          <details>
            <summary>{{ t('Технические данные') }}</summary>
            <p>{{ t('Идентификатор узла ·') }} {{ n.id }}</p>
            <p v-if="n.role==='replica'">{{ t('Ревизия мастера при загрузке ·') }} {{ n.source || '—' }}</p>
            <p>{{ t('Применённая локальная ревизия ·') }} {{ n.applied || '—' }}</p>
            <p>{{ t('Запросов с запуска ·') }} {{ format(latest(n)?.questions) }} {{ t('· событий в памяти ·') }} {{format(latest(n)?.pending)}}</p>
            <p>{{ t('Свободно на диске ·') }} {{ latest(n)?.free!=null ? format(latest(n)!.free!/1073741824,1)+t(' ГиБ') : '—' }}</p>
            <p>{{ t('Последняя связь ·') }} {{ date(n.seen) }} {{ t('· сертификат до') }} {{ date(n.expires) }}</p>
            <button v-if="props.canManage && n.role==='replica' && n.id!==props.current" type="button" @click="emit('revoke',n.id)">{{ t('Отозвать доступ') }}</button>
          </details>
        </article>
        <small>{{ t('CPU и память — загрузка хоста. SERVFAIL и потери из-за переполнения буфера считаются с запуска DNS. Разрывы на графике означают отсутствие измерений.') }}</small>
      </section>
    </template>
    <p v-else-if="!error" role="status">{{ t('Загружаем показатели узлов…') }}</p>
  </div>
</template>
<style scoped>
.topology {grid-column:1/-1}
.connection {display:grid;grid-template-columns:1fr 1.6fr 1fr;align-items:center;gap:18px;margin-top:16px}
.connection>div {display:grid; gap:5px;min-width:0;overflow-wrap:anywhere}
.connection-path {text-align:center;font-size:13px}
.connection-path i {width:100%;margin:3px 0;border-radius:0;height:2px;background:currentColor;position:relative}
.connection-path i::after {content:"";position:absolute;right:0;top:-3px;width:6px;height:6px;border-top:2px solid;border-right:2px solid;transform:rotate(45deg)}
.connection>div:last-child {text-align:right}
@media(max-width:580px){.connection{grid-template-columns:1fr 1fr;gap:10px}.connection-path{grid-column:1/-1;grid-row:2}}

.diagnosis ul {display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,280px),1fr));gap:0 24px;list-style:none;margin:8px 0;padding:0}
.diagnosis li {display:flex;justify-content:space-between;align-items:center;gap:10px;border-top:1px solid var(--line);padding:12px 0;font-size:13px}
.diagnosis strong {white-space:nowrap}
.diagnosis header span,.diagnosis p {color:var(--muted);font-size:13px}
.diagnosis .good {color:var(--ok)}
.diagnosis .warn {color:var(--error)}
.monitor {display:grid;gap:18px;min-width:0;font-variant-numeric:tabular-nums;overflow-wrap:anywhere;margin-bottom:18px}
.panel {min-width:0}
header,.filters,.switches,footer,.axis {display:flex;align-items:center;gap:10px;flex-wrap:wrap}
header,.axis {justify-content:space-between}
h2,h3,p,dl,dd {margin:0}
h3 {font-size:17px}
small,dt,p {color:var(--muted);font-size:13px;line-height:1.55}
select {max-width:100%;width:auto;min-height:34px}
.totals,dl {display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px;margin:20px 0}
strong {display:block;font-size:clamp(22px,2.1vw,32px);line-height:1.3}
.switches {gap:4px;border-bottom:1px solid var(--line);margin-top:10px}
.switches button {background:none;color:var(--muted);padding:8px 12px;border:0;border-bottom:2px solid transparent;border-radius:0;font-size:13px}
.switches button[aria-pressed=true]{color:var(--accent);border-color:var(--accent)}
.node-plot {height:195px;position:relative;margin:22px 6px 5px 54px}
.node-plot:focus-visible { outline: 2px solid var(--accent); outline-offset: 3px; }
.node-plot svg,.cursor {position:absolute;inset:0;width:100%;height:100%}
.cursor {width:1px;background:var(--line-strong);pointer-events:none}
.gridline {position:absolute;width:100%;border-top:1px dashed var(--line)}
.gridline span {position:absolute;right:calc(100% + 9px);top:0;transform:translateY(-50%);white-space:nowrap;line-height:1;font-size:12px;color:var(--muted)}
.empty {position:absolute;inset:0;display:grid;place-content:center}
.axis {margin-left:54px}
footer {margin-top:14px;gap:18px;font-size:13px}
i {display:inline-block;width:9px;height:9px;border-radius:50%;margin-right:7px}
article {padding:20px 0;border-top:1px solid var(--line)}
.servers>header {margin-bottom:18px}
article p {margin-top:5px}
dl {grid-template-columns:repeat(6,minmax(0,1fr));gap:14px;margin:16px 0}
dd {font-size:17px;font-weight:600;margin-top:3px}
.path {color:var(--text);font-size:14px}
.good {color:var(--ok)}
.warn {color:var(--warn)}
details {margin-top:12px;font-size:13px}
summary {cursor:pointer;color:var(--accent)}
details button {margin-top:12px}
@media(max-width:980px){dl{grid-template-columns:repeat(3,minmax(0,1fr))}}
@media(max-width:580px){.switches{display:grid;grid-template-columns:1fr 1fr}.filters{width:100%}.filters select{flex:1;min-width:0}.totals{gap:8px}.totals small,dt,.axis small{font-size:11px}dd{font-size:14px}.axis{margin-left:42px}.node-plot{margin-left:42px;height:160px}footer{gap:9px}.gridline span{font-size:10px}.totals strong{font-size:19px}}
</style>
