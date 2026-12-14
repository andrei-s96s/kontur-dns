<script setup lang="ts">
import { computed, onBeforeUnmount, ref } from 'vue'

interface Zone { name: string; authoritative: boolean }
interface Discovery { server: string; incomplete: boolean; zones: Zone[] }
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
let request: AbortController | undefined

const normal = (name: string) => name.trim().toLowerCase().replace(/\.$/, '')
const existing = computed(() => new Set(props.forwarding.map(normal)))
const local = computed(() => new Set(props.local.map(normal)))
const visible = computed(() => data.value?.zones.filter(zone => zone.name.includes(normal(filter.value))) ?? [])
const available = (zone: Zone) => zone.authoritative && !existing.value.has(zone.name) && !local.value.has(zone.name)
const selectedZones = computed(() => data.value?.zones.filter(zone => selected.value.includes(zone.name) && available(zone)) ?? [])
const api = import.meta.env.VITE_API_URL ?? ''

function status(zone: Zone) {
  if (existing.value.has(zone.name)) return 'Уже в пересылке'
  if (local.value.has(zone.name)) return 'Своя зона'
  if (!zone.authoritative) return 'Сервер не подтвердил зону'
  return zone.name.endsWith('.in-addr.arpa') || zone.name.endsWith('.ip6.arpa') ? 'Обратная' : 'Прямая'
}

async function discover() {
  request?.abort()
  const controller = new AbortController()
  request = controller
  busy.value = true
  data.value = null
  selected.value = []
  filter.value = ''
  error.value = ''
  message.value = ''
  try {
    const response = await fetch(api + '/api/v1/integrations/ldap/dns-zones', { method: 'POST', signal: controller.signal })
    const body = await response.json()
    if (response.status === 409) throw new Error('Включите и сохраните подключение к Active Directory в разделе «Интеграции».')
    if (response.status === 429) throw new Error('Каталог уже проверяется. Повторите попытку через несколько секунд.')
    if (!response.ok) throw new Error('Не удалось получить зоны через сохранённое подключение AD. Проверьте его в разделе «Интеграции».')
    data.value = body
  } catch (failure) {
    if (!controller.signal.aborted) error.value = failure instanceof Error ? failure.message : 'Не удалось получить список зон.'
  } finally {
    if (!controller.signal.aborted) busy.value = false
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

onBeforeUnmount(() => request?.abort())
</script>

<template>
  <section class="ad-discovery" aria-label="Поиск зон Active Directory" :aria-busy="busy">
    <div class="ad-discovery-top">
      <p class="field-hint">Поиск использует сохранённое подключение AD. Зоны с любого другого DNS-сервера можно добавить вручную.</p>
      <button type="button" :disabled="busy" @click="discover">{{ busy ? 'Проверяем AD и DNS…' : 'Найти зоны в AD' }}</button>
    </div>
    <p v-if="error" class="error" role="alert">{{ error }}</p>
    <template v-if="data">
      <p class="field-hint">Проверен DNS-сервер <code>{{ data.server }}:53</code>.</p>
      <p v-if="data.incomplete" class="field-hint" role="status">Каталог вернул неполный список. Остальные зоны можно добавить вручную.</p>
      <p v-if="!data.zones.length" class="field-hint">В доступных разделах AD зоны не найдены.</p>
      <template v-else>
        <label class="ad-zone-filter">Фильтр по имени зоны
          <input v-model="filter" type="search" placeholder="Например, in-addr.arpa">
        </label>
        <ul v-if="visible.length" class="ad-zone-list" aria-label="Найденные зоны">
          <li v-for="zone in visible" :key="zone.name">
            <label>
              <input v-model="selected" :value="zone.name" type="checkbox" :disabled="!available(zone)">
              <span><code>{{ zone.name }}</code><small>{{ status(zone) }}</small></span>
            </label>
          </li>
        </ul>
        <p v-else class="field-hint">Зоны с таким именем не найдены.</p>
        <div class="ad-zone-actions">
          <button type="button" :disabled="!selectedZones.length || selectedZones.length > remaining" @click="addSelected">
            Добавить выбранные<span v-if="selectedZones.length"> ({{ selectedZones.length }})</span>
          </button>
          <p v-if="selectedZones.length > remaining" class="field-hint" role="status">Можно добавить ещё {{ remaining }}.</p>
          <p v-if="message" class="field-hint" role="status">{{ message }}</p>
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
.ad-zone-filter { margin-top: 12px; max-width: 420px; }
.ad-zone-list { list-style: none; margin: 8px 0 12px; padding: 0; max-height: 310px; overflow: auto; }
.settings .ad-zone-list label { display: grid; grid-template-columns: 16px minmax(0, 1fr); gap: 8px; align-items: start; padding: 8px 4px; border-bottom: 1px solid var(--line); }
.settings .ad-zone-list input[type="checkbox"] { width: 16px; min-height: 0; height: 16px; padding: 0; margin: 2px 0 0; accent-color: var(--accent); }
.ad-zone-list code { overflow-wrap: anywhere; }
.ad-zone-list small { display: block; color: var(--muted); margin-top: 2px; }
.ad-zone-actions > p { margin: 0; }
</style>
