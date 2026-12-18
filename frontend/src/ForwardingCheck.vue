<script setup lang="ts">
import { t } from './locale'
import { computed, onBeforeUnmount, ref, watch } from 'vue'

interface Server { address: string; port: number }
interface Forwarding { zone: string; servers: Server[]; recursive: boolean; unsigned_zone: boolean }
interface Probe { status: string; rcode?: string; authoritative?: boolean; records: string[] }
interface Result { server: Server; soa: Probe; ptr: Probe | null }

const props = defineProps<{ rule: Forwarding }>()
const reverse = computed(() => /(?:\.in-addr|\.ip6)\.arpa\.?$/i.test(props.rule.zone))
const address = ref('')
const results = ref<Result[]>([])
const busy = ref(false)
const error = ref('')
let request: AbortController | undefined

function resultStatus(result: Probe) {
  if (result.status === 'timeout') return 'Нет ответа за отведённое время'
  if (result.status === 'unreachable') return 'Сервер недоступен'
  if (result.rcode !== 'NOERROR') return result.rcode
  if (!result.records.length) return 'Запись не найдена'
  return result.authoritative ? 'Авторитетный ответ' : 'Ответ получен без признака авторитетности'
}

async function run() {
  request?.abort()
  const controller = new AbortController()
  request = controller
  busy.value = true
  results.value = []
  error.value = ''
  try {
    const response = await fetch('/api/v1/dns/forwarding/check', {
      method: 'POST', signal: controller.signal, headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ rule: props.rule, ptr_address: reverse.value ? address.value.trim() : '' }),
    })
    if (response.status === 422) throw new Error('Проверьте имя зоны, IP и порты серверов. IP для PTR должен принадлежать этой обратной зоне.')
    if (response.status === 429) throw new Error('Другая проверка уже выполняется. Повторите попытку.')
    if (!response.ok) throw new Error('Не удалось запустить проверку пересылки.')
    const data = await response.json()
    if (!controller.signal.aborted) results.value = data.results
  } catch (failure) {
    if (!controller.signal.aborted) error.value = failure instanceof Error ? failure.message : 'Проверка не удалась.'
  } finally {
    if (!controller.signal.aborted) busy.value = false
  }
}

watch([() => props.rule, address], () => {
  request?.abort()
  busy.value = false
  error.value = ''
  results.value = []
}, { deep: true })
onBeforeUnmount(() => request?.abort())
</script>

<template>
  <section class="forward-check" :aria-label="t('Проверка пересылки')">
    <div class="forward-check-controls">
      <label v-if="reverse">{{ t('IP для PTR') }}
        <input v-model="address" type="text" maxlength="64" :placeholder="t('Необязательно')" spellcheck="false">
      </label>
      <button type="button" :disabled="busy || !rule.zone.trim() || rule.servers.some(server => !server.address.trim())" @click="run">
        {{ busy ? t('Проверяем…') : t('Проверить пересылку') }}
      </button>
    </div>
    <p v-if="error" class="error" role="alert">{{ t(error) }}</p>
    <ul v-if="results.length" class="forward-results" :aria-label="t('Ответы серверов')">
      <li v-for="(result, index) in results" :key="index">
        <strong>{{ result.server.address }} {{ t('· порт') }} {{ result.server.port }}</strong>
        <p>SOA · {{ resultStatus(result.soa) }}</p>
        <p v-if="result.ptr">PTR · {{ resultStatus(result.ptr) }}<code v-if="result.ptr.records.length"> · {{ result.ptr.records.join(', ') }}</code></p>
      </li>
    </ul>
  </section>
</template>

<style scoped>
.forward-check { margin-top: 12px; }
.forward-check-controls { display: flex; align-items: end; gap: 8px; flex-wrap: wrap; }
.forward-results { margin: 10px 0 0; padding: 0; list-style: none; }
.forward-results li { padding-block: 8px; border-top: 1px solid var(--line); font-size: 13px; overflow-wrap: anywhere; }
.forward-results p { margin: 4px 0 0; color: var(--muted); }
</style>
