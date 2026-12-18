<script setup lang="ts">
import { t, locale } from './locale'
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'

interface Zone { name: string; authoritative: boolean }
interface Discovery { server: string; incomplete: boolean; zones: Zone[]; missing: string[]; added: string[] }
interface Schedule { interval_hours: number; last_attempt: string | null; next_attempt: string | null; last_success: string | null; error: string | null; result: Discovery | null }
interface Forwarding {
  zone: string
  servers: { address: string; port: number }[]
  recursive: boolean
  unsigned_zone: boolean
}

const props = defineProps<{ forwarding: string[]; local: string[]; remaining: number }>()
const emit = defineEmits<{ add: [rules: Forwarding[]] }>()
const data = ref<Discovery | null>(null)
const busy = ref(false)
const error = ref('')
const message = ref('')
const filter = ref('')
const selected = ref<string[]>([])
const schedule = ref<Schedule | null>(null)
const interval = ref(0)
const scheduleBusy = ref(false)
const scheduleMessage = ref('')
let request: AbortController | undefined
const scheduleRequest = new AbortController()
let timer: number | undefined

const normal = (name: string) => name.trim().toLowerCase().replace(/\.$/, '')
const existing = computed(() => new Set(props.forwarding.map(normal)))
const local = computed(() => new Set(props.local.map(normal)))
const visible = computed(() => data.value?.zones.filter(zone => zone.name.includes(normal(filter.value))) ?? [])
const available = (zone: Zone) => zone.authoritative && !existing.value.has(zone.name) && !local.value.has(zone.name)
const selectedZones = computed(() => data.value?.zones.filter(zone => selected.value.includes(zone.name) && available(zone)) ?? [])
const api = import.meta.env.VITE_API_URL ?? ''
const schedulePath = api + '/api/v1/integrations/ldap/dns-zones/schedule'
const timeFormat = { format: (value: Date) => new Intl.DateTimeFormat(locale(), { dateStyle: 'short', timeStyle: 'short' }).format(value) }

function status(zone: Zone) {
  if (existing.value.has(zone.name)) return 'Уже в пересылке'
  if (local.value.has(zone.name)) return 'Своя зона'
  if (!zone.authoritative) return 'Сервер не подтвердил зону'
  const type = zone.name.endsWith('.in-addr.arpa') || zone.name.endsWith('.ip6.arpa') ? 'Обратная' : 'Прямая'
  return data.value?.added?.includes(zone.name) ? 'Новая · ' + type.toLowerCase() : type
}

async function discover() {
  request?.abort()
  const controller = new AbortController()
  request = controller
  busy.value = true
  selected.value = []
  filter.value = ''
  error.value = ''
  message.value = ''
  try {
    const response = await fetch(api + '/api/v1/integrations/ldap/dns-zones', { method: 'POST', signal: controller.signal })
    const body = await response.json()
    if (body.detail === 'ad_zone_directory_changed') throw new Error('Подключение AD изменилось. Запустите поиск ещё раз.')
    if (response.status === 409) throw new Error('Включите и сохраните подключение к Active Directory в разделе «Интеграции».')
    if (response.status === 429) throw new Error('Каталог уже проверяется. Повторите попытку через несколько секунд.')
    if (!response.ok) throw new Error('Не удалось получить зоны через сохранённое подключение AD. Проверьте его в разделе «Интеграции».')
    data.value = body
  } catch (failure) {
    if (!controller.signal.aborted) error.value = failure instanceof Error ? failure.message : 'Не удалось получить список зон.'
  } finally {
    if (!controller.signal.aborted) busy.value = false
    void loadSchedule()
  }
}

function updateSchedule(next: Schedule, resetInterval = false) {
  if (resetInterval || !schedule.value || interval.value === schedule.value.interval_hours) interval.value = next.interval_hours
  if (!busy.value && ((!next.result && schedule.value?.result)
      || (next.result && (!data.value || next.last_attempt !== schedule.value?.last_attempt)))) data.value = next.result
  schedule.value = next
}

async function loadSchedule() {
  if (scheduleRequest.signal.aborted || scheduleBusy.value) return
  try {
    const response = await fetch(schedulePath, { signal: scheduleRequest.signal, cache: 'no-store' })
    if (!response.ok) throw new Error()
    updateSchedule(await response.json())
  } catch {
    if (!schedule.value && !scheduleRequest.signal.aborted) scheduleMessage.value = 'Не удалось загрузить расписание.'
  }
}

async function saveSchedule() {
  scheduleBusy.value = true
  scheduleMessage.value = ''
  try {
    const response = await fetch(schedulePath, {
      method: 'PUT', signal: scheduleRequest.signal, headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ interval_hours: interval.value }),
    })
    if (!response.ok) throw new Error()
    updateSchedule(await response.json(), true)
    scheduleMessage.value = 'Расписание сохранено.'
  } catch {
    if (!scheduleRequest.signal.aborted) scheduleMessage.value = 'Не удалось сохранить расписание.'
  } finally {
    scheduleBusy.value = false
  }
}

function addSelected() {
  if (!data.value || !selectedZones.value.length || selectedZones.value.length > props.remaining) return
  const address = data.value.server
  const rules = selectedZones.value.map(({ name }) => ({
    zone: name, recursive: false, unsigned_zone: false, servers: [{ address, port: 53 }],
  }))
  emit('add', rules)
  selected.value = []
  message.value = 'Зоны добавлены в черновик. Нажмите «Сохранить», чтобы применить пересылку.'
}

onMounted(() => {
  void loadSchedule()
  timer = window.setInterval(() => { if (!document.hidden) void loadSchedule() }, 60000)
})
onBeforeUnmount(() => {
  request?.abort()
  scheduleRequest.abort()
  window.clearInterval(timer)
})
</script>

<template>
  <section class="ad-discovery" :aria-label="t('Поиск зон Active Directory')" :aria-busy="busy">
    <div class="ad-discovery-top">
      <p class="field-hint">{{ t('Поиск использует сохранённое подключение AD. Зоны с любого другого DNS-сервера можно добавить вручную.') }}</p>
      <button type="button" :disabled="busy" @click="discover">{{ busy ? t('Проверяем AD и DNS…') : t('Найти зоны в AD') }}</button>
    </div>
    <div v-if="schedule" class="ad-zone-schedule">
      <label>{{ t('Проверять AD') }}
        <select v-model.number="interval" :disabled="scheduleBusy">
          <option :value="0">{{ t('Только вручную') }}</option>
          <option :value="1">{{ t('Раз в час') }}</option>
          <option :value="6">{{ t('Раз в 6 часов') }}</option>
          <option :value="24">{{ t('Раз в сутки') }}</option>
        </select>
      </label>
      <button type="button" :disabled="scheduleBusy || interval === schedule.interval_hours" @click="saveSchedule">{{ t('Сохранить расписание') }}</button>
      <p v-if="schedule.last_success" class="field-hint">{{ t('Последняя успешная проверка') }} {{ timeFormat.format(new Date(schedule.last_success)) }}</p>
    </div>
    <p v-if="schedule?.next_attempt" class="field-hint">{{ t('Следующая сверка около') }} {{ timeFormat.format(new Date(schedule.next_attempt)) }}</p>
    <p v-if="scheduleMessage" class="field-hint" role="status">{{ t(scheduleMessage) }}</p>
    <p v-if="schedule?.error" class="error" role="alert">{{ t('Последняя проверка AD завершилась ошибкой.') }}<template v-if="data"> {{ t('Показан сохранённый список, он мог устареть.') }}</template></p>
    <p v-if="error" class="error" role="alert">{{ t(error) }}</p>
    <template v-if="data">
      <p class="field-hint">{{ t('Проверен DNS-сервер') }} <code>{{ data.server }}:53</code>.</p>
      <p v-if="data.incomplete" class="field-hint" role="status">{{ t('Каталог вернул неполный список. Остальные зоны можно добавить вручную.') }}</p>
      <details v-if="data.missing?.length" class="ad-zone-missing">
        <summary>{{ t('Пропали из каталога (') }}{{ data.missing.length }})</summary>
        <ul><li v-for="zone in data.missing" :key="zone"><code>{{ zone }}</code></li></ul>
        <p class="field-hint">{{ t('Сверка не удаляет правила пересылки.') }}</p>
      </details>
      <p v-if="!data.zones.length" class="field-hint">{{ t('В доступных разделах AD зоны не найдены.') }}</p>
      <template v-else>
        <label class="ad-zone-filter">{{ t('Фильтр по имени зоны') }}
          <input v-model="filter" type="search" :placeholder="t('Например, in-addr.arpa')">
        </label>
        <ul v-if="visible.length" class="ad-zone-list" :aria-label="t('Найденные зоны')">
          <li v-for="zone in visible" :key="zone.name">
            <label>
              <input v-model="selected" :value="zone.name" type="checkbox" :disabled="!available(zone)">
              <span><code>{{ zone.name }}</code><small>{{ status(zone) }}</small></span>
            </label>
          </li>
        </ul>
        <p v-else class="field-hint">{{ t('Зоны с таким именем не найдены.') }}</p>
        <div class="ad-zone-actions">
          <button type="button" :disabled="!selectedZones.length || selectedZones.length > remaining" @click="addSelected">
            {{ t('Добавить выбранные') }}<span v-if="selectedZones.length"> ({{ selectedZones.length }})</span>
          </button>
          <p v-if="selectedZones.length > remaining" class="field-hint" role="status">{{ t('Можно добавить ещё') }} {{ remaining }}.</p>
          <p v-if="message" class="field-hint" role="status">{{ t(message) }}</p>
        </div>
      </template>
    </template>
  </section>
</template>

<style scoped>
.ad-discovery { margin-bottom: 16px; padding-block: 12px; border-block: 1px solid var(--line); }
.ad-discovery-top, .ad-zone-actions { display: flex; align-items: center; flex-wrap: wrap; gap: 8px 16px; }
.ad-discovery-top > p { flex: 1 1 240px; margin: 0; }
.ad-discovery > p { margin: 10px 0 0; }
.ad-zone-schedule { display: flex; align-items: end; flex-wrap: wrap; gap: 8px 12px; margin-top: 12px; }
.ad-zone-schedule > p { margin: 0; align-self: center; }
.ad-zone-missing { margin-top: 10px; overflow-wrap: anywhere; }
.ad-zone-filter { margin-top: 12px; max-width: 420px; }
.ad-zone-list { list-style: none; margin: 8px 0 12px; padding: 0; max-height: 310px; overflow: auto; }
.settings .ad-zone-list label { display: grid; grid-template-columns: 16px minmax(0, 1fr); gap: 8px; align-items: start; padding: 8px 4px; border-bottom: 1px solid var(--line); }
.settings .ad-zone-list input[type="checkbox"] { width: 16px; min-height: 0; height: 16px; padding: 0; margin: 2px 0 0; accent-color: var(--accent); }
.ad-zone-list code { overflow-wrap: anywhere; }
.ad-zone-list small { display: block; color: var(--muted); margin-top: 2px; }
.ad-zone-actions > p { margin: 0; }
</style>
