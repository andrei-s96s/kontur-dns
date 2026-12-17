<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, shallowRef, watch } from 'vue'

interface NodeRow {
  id: string
  role: 'master' | 'replica' | 'standalone'
  name?: string
  ip?: string
  seen?: number
  applied?: string
  source?: string
  local?: string
  samples?: { at: number; running?: number }[]
}
interface Snapshot { now: number; nodes: NodeRow[]; degraded?: boolean }

const props = defineProps<{ allowed: boolean; language?: 'ru' | 'en' }>()
const text = computed(() => props.language === 'en' ? {
  title: 'DNS nodes', loading: 'Loading node status…', error: 'Monitoring unavailable. Retrying…',
  denied: 'No access to node monitoring', master: 'Master', replica: 'Replica', standalone: 'Standalone',
  absent: 'Not configured', unavailable: 'Master unreachable from replica', unknown: 'No data',
  stale: 'Stale data', running: 'DNS running', stopped: 'DNS not running', sample: 'Sample',
  synced: 'Revisions match', mismatch: 'Revisions differ', pending: 'Sync unknown',
} : {
  title: 'Узлы DNS', loading: 'Загрузка состояния узлов…', error: 'Мониторинг недоступен. Повторяем запрос…',
  denied: 'Нет доступа к мониторингу узлов', master: 'Мастер', replica: 'Реплика', standalone: 'Автономный узел',
  absent: 'Не настроена', unavailable: 'Нет связи с мастером', unknown: 'Нет данных',
  stale: 'Данные устарели', running: 'DNS запущен', stopped: 'DNS не запущен', sample: 'Замер',
  synced: 'Ревизии совпадают', mismatch: 'Ревизии различаются', pending: 'Синхронизация неизвестна',
})

const endpoint = (import.meta.env.VITE_API_URL ?? '') + '/api/v1/cluster/monitor'
const snapshot = shallowRef<Snapshot>()
const phase = ref<'loading' | 'error' | 'denied' | 'ready'>('loading')
const now = ref(0)
let timer: number | undefined
let request: AbortController | undefined
let started = 0
let receivedStart = 0

async function refresh() {
  if (!props.allowed || request || document.hidden || phase.value === 'denied') return
  const controller = new AbortController()
  request = controller
  started = performance.now()
  try {
    const response = await fetch(endpoint, {
      cache: 'no-store', signal: AbortSignal.any([controller.signal, AbortSignal.timeout(12000)]),
    })
    if (controller.signal.aborted) return
    if (response.status === 401 || response.status === 403) {
      phase.value = 'denied'
      stop()
      return
    }
    if (!response.ok) throw Error()
    const result: Snapshot = await response.json()
    if (controller.signal.aborted) return
    if (!Number.isFinite(result.now) || !Array.isArray(result.nodes) ||
        !result.nodes.every(n => n?.id && ['master', 'replica', 'standalone'].includes(n.role))) throw Error()
    receivedStart = started
    snapshot.value = result
    now.value = result.now + Math.floor((performance.now() - started) / 1000)
    phase.value = 'ready'
  } catch {
    if (!controller.signal.aborted) {
      snapshot.value = undefined
      phase.value = 'error'
    }
  } finally {
    if (request === controller) request = undefined
  }
}

function stop() {
  window.clearInterval(timer)
  request?.abort()
  request = undefined
  snapshot.value = undefined
}
function start() {
  stop()
  if (!props.allowed || document.hidden || phase.value === 'denied') return
  phase.value = 'loading'
  void refresh()
  timer = window.setInterval(() => {
    const elapsed = performance.now() - started
    if (snapshot.value) now.value = snapshot.value.now + Math.floor((performance.now() - receivedStart) / 1000)
    if (elapsed >= 20000) void refresh()
  }, 1000)
}
watch(() => props.allowed, () => { phase.value = 'loading'; start() })
onMounted(() => {
  document.addEventListener('visibilitychange', start)
  start()
})
onUnmounted(() => {
  document.removeEventListener('visibilitychange', start)
  stop()
})

const master = computed(() => snapshot.value?.nodes.find(n => n.role === 'master'))
const replicas = computed(() => snapshot.value?.nodes.filter(n => n.role === 'replica') ?? [])
const standalone = computed(() => snapshot.value?.nodes.find(n => n.role === 'standalone'))
const stale = (time: number) => now.value - time >= 45
function health(n: NodeRow) {
  const sample = n.samples?.[n.samples.length - 1]
  if (!n.seen || n.seen > now.value) return 'unknown'
  if (stale(n.seen)) return 'stale'
  if (!sample?.at || sample.at > now.value) return 'unknown'
  if (stale(sample.at)) return 'stale'
  return sample.running === 1 ? 'running' : sample.running === 0 ? 'stopped' : 'unknown'
}
function sync(n: NodeRow) {
  const primary = master.value
  if (snapshot.value?.degraded || !primary?.seen || !n.seen ||
      [primary.seen, n.seen].some(t => stale(t) || t > now.value) ||
      !primary.applied || !n.applied || !n.local || !n.source) return 'pending'
  return primary.applied === n.source && n.local === n.applied ? 'synced' : 'mismatch'
}
function sampleTime(n: NodeRow) {
  const at = n.samples?.[n.samples.length - 1]?.at
  if (!at || at > now.value) return '—'
  return new Date(at * 1000).toLocaleString(props.language === 'en' ? 'en-GB' : 'ru-RU',
    { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' })
}
</script>

<template>
  <section class="node-strip" :aria-label="text.title">
    <p v-if="!allowed || phase === 'denied'" role="status">{{ text.denied }}</p>
    <p v-else-if="phase !== 'ready'" role="status">{{ text[phase] }}</p>
    <template v-else>
      <div v-if="!master && !standalone">
        <strong>{{ text.master }}</strong>
        <span :class="{ stale: snapshot?.degraded }">{{ snapshot?.degraded ? text.unavailable : text.unknown }}</span>
      </div>
      <div v-for="node in snapshot?.nodes" :key="node.id">
        <svg class="node-glyph" :class="health(node)" viewBox="0 0 32 32" aria-hidden="true">
          <rect x="3" y="5" width="26" height="9" rx="2.5"/><rect x="3" y="18" width="26" height="9" rx="2.5"/>
          <path d="M8 9.5h1m-1 13h1M17 9.5h7m-7 13h7"/>
        </svg>
        <strong>{{ text[node.role] }}</strong>
        <bdi v-if="node.name || node.ip">{{ node.name || node.ip }}</bdi>
        <span class="signal" :class="health(node)">{{ text[health(node)] }}</span>
        <small>{{ text.sample }} {{ sampleTime(node) }}</small>
        <small v-if="node.role === 'replica'" :class="sync(node)">{{ text[sync(node)] }}</small>
      </div>
      <div v-if="!replicas.length">
        <strong>{{ text.replica }}</strong>
        <span>{{ (master || standalone) && !snapshot?.degraded ? text.absent : text.unknown }}</span>
      </div>
    </template>
  </section>
</template>

<style scoped>
.node-strip {
  display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 23rem), 1fr));
  gap: 10px; margin: 0 0 16px; font-size: .875rem; color: var(--muted);
}
.node-strip > div, .node-strip > p {
  display: flex; flex-wrap: wrap; align-items: center; gap: 4px 12px; min-height: 64px;
  margin: 0; padding: 10px 16px; border-radius: 14px; border: 1px solid var(--line);
  background: var(--panel); overflow-wrap: anywhere;
}
.node-strip strong { color: var(--text); }
.node-strip small { font-size: .8rem; font-variant-numeric: tabular-nums; }
.signal::before { content: ''; display: inline-block; width: 7px; height: 7px; border-radius: 50%; background: currentColor; margin-right: 6px; }
.running { color: var(--ok); }
.stopped { color: var(--error); }
.stale, .mismatch { color: var(--warn); }
.node-glyph { display: none; }
@media (min-width: 1280px) {
  :is(.monitor-wide) .node-strip { display: flex; flex-direction: column; gap: 0; margin: 0; }
  :is(.monitor-wide) .node-strip > div, :is(.monitor-wide) .node-strip > p {
    background: none; border: 0; border-top: 1px solid var(--line); border-radius: 0;
    padding: 12px 0; min-height: 72px;
  }
  :is(.monitor-wide) .node-strip > div { display: grid; grid-template-columns: 36px minmax(0,1fr) auto; align-items: center; gap: 4px 10px; }
  :is(.monitor-wide) .node-glyph {
    display: block; width: 31px; grid-column: 1; grid-row: 1 / span 2;
    fill: color-mix(in srgb,currentColor 7%,transparent); stroke: currentColor; stroke-width: 1.5; stroke-linecap: round;
  }
  :is(.monitor-wide) .node-strip strong { grid-column: 2; grid-row: 1; font-size: 15px; }
  :is(.monitor-wide) .node-strip bdi { grid-column: 2; grid-row: 2; font-size: 13px; }
  :is(.monitor-wide) .node-strip span { grid-column: 3; grid-row: 1; text-align: right; font-size: 13px; }
  :is(.monitor-wide) .node-strip small { grid-column: 2 / -1; font-size: 12px; }
  :is(.monitor-wide) .node-strip small.synced { color: var(--ok); }
}
</style>
