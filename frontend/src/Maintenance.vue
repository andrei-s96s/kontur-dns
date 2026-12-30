<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { locale, t } from './locale'

const props = defineProps<{ cluster?: boolean }>()
type Action = 'enable' | 'disable' | 'create' | 'download' | 'update'
interface State {
  enabled: boolean; at: string; keep: number; files: string[]
  failed_at?: number; last_success?: number; stage: string; target?: string; offer?: string
}
const api = (import.meta.env.VITE_API_URL ?? '') + '/api/v1/backup/full/maintenance'
const state = ref<State>()
const action = ref<Action>()
const busy = ref(false)
const error = ref('')
const message = ref('')
const at = ref('02:00')
const keep = ref(7)
const file = ref('')
const target = ref('')
const secret = ref('')
const repeat = ref('')
const password = ref('')
const code = ref('')
const stages: Record<string,string> = {
  queued: 'В очереди', checking: 'Проверка узлов', replica: 'Обновление реплики',
  master: 'Обновление основного узла', verifying: 'Проверка кластера', done: 'Обновление завершено',
  failed: 'Обновление остановлено. Проверьте журнал сервиса и версии обоих узлов.',
}
const titles: Record<Action,string> = {
  enable: 'Сохранить расписание и создать копию', disable: 'Отключить расписание', create: 'Создать сейчас',
  download: 'Скачать архив', update: 'Обновить кластер',
}
const ready = computed(() => state.value && ['idle','done','failed'].includes(state.value.stage))
const format = (seconds: number) => new Date(seconds * 1000).toLocaleString(locale())
let timer: number | undefined
let loading = false
async function refresh() {
  if (busy.value || loading || action.value) return
  loading = true
  try {
    const response = await fetch(api, { cache: 'no-store' })
    if (!response.ok) throw new Error()
    const data = await response.json()
    if (!action.value) { state.value = data; error.value = '' }
  } catch {
    error.value = 'Не удалось получить состояние. Проверьте соединение и права локального администратора.'
  } finally { loading = false }
}
function clear() {
  action.value = undefined
  password.value = code.value = secret.value = repeat.value = file.value = target.value = ''
  error.value = ''
}
function start(next: Action, name = '') {
  clear()
  message.value = ''
  action.value = next
  file.value = name
  target.value = state.value?.offer || ''
  at.value = state.value?.at ?? '02:00'
  keep.value = state.value?.keep ?? 7
}
async function submit() {
  if (!action.value || busy.value || secret.value !== repeat.value) return
  busy.value = true
  error.value = ''
  try {
    const response = await fetch(api, { method: 'POST', cache: 'no-store', headers: {'Content-Type':'application/json'},
      body: JSON.stringify({action: action.value, current_password: password.value, code: code.value.trim(),
        at: at.value, keep: keep.value, passphrase: secret.value || null, filename: file.value, target: target.value}) })
    if (!response.ok) {
      const messages: Record<string,string> = {
        current_password_invalid: 'Ваш текущий пароль неверен.', mfa_code_invalid: 'Ваш код 2FA неверен или уже использован.',
        update_unavailable: 'Предложение обновления устарело. Обновите состояние.',
        schedule_required: 'Сначала настройте ежедневное копирование.',
      }
      const body = await response.json().catch(() => ({}))
      throw new Error(messages[body.detail] ?? 'Не удалось выполнить действие. Повторите попытку.')
    }
    if (action.value === 'download') {
      const url = URL.createObjectURL(await response.blob())
      const link = document.createElement('a')
      link.href = url
      link.download = file.value
      link.click()
      window.setTimeout(() => URL.revokeObjectURL(url), 5000)
    } else {
      state.value = await response.json()
      message.value = action.value === 'disable' ? 'Расписание отключено. Архивы сохранены.' : 'Копия создана и проверена.'
    }
    clear()
  } catch (failure) { error.value = failure instanceof Error ? failure.message : 'Не удалось выполнить действие. Повторите попытку.' }
  finally { password.value = code.value = ''; busy.value = false }
}
onMounted(() => {
  void refresh()
  timer = window.setInterval(() => { if (!document.hidden) void refresh() }, props.cluster ? 8000 : 60000)
})
onUnmounted(() => { window.clearInterval(timer); clear() })
</script>

<template>
  <section class="panel maintenance" :aria-busy="busy">
    <div class="panel-heading">
      <h2>{{ t(cluster ? 'Обновление кластера' : 'Ежедневные копии') }}</h2>
      <button v-if="!action" type="button" class="quiet" @click="refresh">{{ t('Обновить состояние') }}</button>
    </div>
    <template v-if="state && cluster">
      <p v-if="state.stage !== 'idle'" role="status">{{ state.target }} · {{ t(stages[state.stage] || state.stage) }}</p>
      <template v-if="ready">
        <p v-if="!state.offer">{{ t('Нет одобренной версии. Проверьте сервис обновления на основном узле.') }}</p>
        <template v-else>
          <p>{{ state.offer }} · {{ t('Сначала обновится реплика. После проверки связи и DNS обновится основной узел.') }}</p>
          <a v-if="!state.enabled" href="/backups">{{ t('Сначала настройте ежедневное копирование.') }}</a>
          <button v-else-if="!action" class="primary" type="button" @click="start('update')">{{ t(titles.update) }} · {{ state.offer }}</button>
        </template>
      </template>
    </template>
    <template v-else-if="state">
      <p>{{ state.enabled ? state.at + ' UTC · ' + t('Хранить копий') + ' ' + state.keep : t('Расписание отключено') }}</p>
      <p v-if="state.last_success">{{ t('Последняя проверенная копия') }} · {{ format(state.last_success) }}</p>
      <p v-if="state.enabled && state.failed_at" class="error" role="alert">{{ t('Ошибка копирования. Повтор через 15 минут.') }} {{ format(state.failed_at) }}</p>
      <div v-if="!action" class="actions">
        <button type="button" @click="start('enable')">{{ t(state.enabled ? 'Изменить расписание' : 'Настроить расписание') }}</button>
        <button v-if="state.enabled" type="button" @click="start('create')">{{ t(titles.create) }}</button>
        <button v-if="state.enabled" type="button" class="quiet" @click="start('disable')">{{ t(titles.disable) }}</button>
      </div>
      <details v-if="state.files.length && !action">
        <summary>{{ t('Архивы на этом узле') }} · {{ state.files.length }}</summary>
        <div v-for="name in state.files" :key="name" class="archive"><code>{{ name }}</code>
          <button type="button" class="quiet" @click="start('download',name)">{{ t(titles.download) }}</button>
        </div>
      </details>
    </template>
    <form v-if="action" @submit.prevent="submit">
      <fieldset :disabled="busy">
        <template v-if="action === 'enable'">
          <label>{{ t('Время запуска') }} · UTC<input v-model="at" type="time" required></label>
          <label>{{ t('Хранить копий') }}<input v-model.number="keep" type="number" min="1" max="30" required></label>
          <label>{{ t('Пароль новой копии') }}<input v-model="secret" autocomplete="new-password" type="password" minlength="12" maxlength="1024" required></label>
          <label>{{ t('Повторите пароль копии') }}<input v-model="repeat" autocomplete="new-password" type="password" required></label>
          <p>{{ t('Сохраните пароль отдельно. Старые архивы открываются прежним паролем. Копии сверх лимита удаляются после проверки нового архива.') }}</p>
          <p v-if="repeat && secret !== repeat" class="error">{{ t('Пароли не совпадают.') }}</p>
        </template>
        <p v-if="action === 'download'">{{ file }}</p>
        <p v-if="action === 'update'">{{ target }} · {{ t('Перед запуском создаётся проверенная копия конфигурации. При перезапуске панели связь временно прервётся.') }}</p>
        <label>{{ t('Текущий пароль учётной записи') }}<input v-model="password" type="password" autocomplete="current-password" maxlength="1024" required></label>
        <label>{{ t('Код 2FA или код восстановления') }}<input v-model="code" autocomplete="one-time-code" maxlength="128"></label>
        <div class="actions">
          <button type="button" @click="clear">{{ t('Отмена') }}</button>
          <button class="primary" type="submit" :disabled="busy || secret !== repeat">{{ t(busy ? 'Выполняем…' : titles[action]) }}</button>
        </div>
      </fieldset>
    </form>
    <p v-if="error" role="alert" class="error">{{ t(error) }}</p>
    <p v-else-if="message" role="status">{{ t(message) }}</p>
  </section>
</template>

<style scoped>
.maintenance { display:grid; gap:16px; margin:16px 0; min-width:0; overflow-wrap:anywhere; }
.maintenance :is(p,h2) { margin:0; }
fieldset { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:16px; border:0; padding:0; min-width:0; }
fieldset :is(p,.actions) { grid-column:1/-1; }
.actions,.archive { display:flex; flex-wrap:wrap; gap:12px; align-items:center; }
.archive { padding:12px 0; justify-content:space-between; border-bottom:1px solid var(--line); }
.archive code { white-space:normal; }
label { display:grid; gap:6px; min-width:0; }
input { width:100%; min-width:0; }
button { justify-self:start; }
summary { cursor:pointer; color:var(--accent); }
@media(max-width:650px) { fieldset { grid-template-columns:minmax(0,1fr); } }
</style>
