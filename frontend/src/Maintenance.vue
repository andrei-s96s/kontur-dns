<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { releaseNotes } from './releaseNotes'
import { locale, t } from './locale'

const emit = defineEmits<{restore:[file:File]}>()
const props = defineProps<{ cluster?: boolean }>()
type Action = 'enable' | 'disable' | 'create' | 'download' | 'prepare' | 'update'
interface State {
  recursor?: string; clickhouse?: string
  installed: string; available?: string; checked?: number; worker: boolean; check_error?: string
  releases?: {tag:string;notes:string}[]
  history?: {id:string;target:string;stage:string;finished:number}[]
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
  prepare: 'Открыть для восстановления', download: 'Скачать архив', update: 'Обновить кластер',
}
const ready = computed(() => state.value && ['idle','done','failed'].includes(state.value.stage))
const format = (seconds: number) => new Date(seconds * 1000).toLocaleString(locale())
let timer: number | undefined
let loading = false
const checking = ref(false)
const notes = computed(() => releaseNotes(state.value?.releases?.[0]?.notes ?? ''))
const github = 'https://github.com/andrei-s96s/kontur-dns/releases'
const checkErrors: Record<string,string> = {
  limit: 'GitHub ограничил число запросов. Повторите проверку позже.',
  network: 'Нет связи с GitHub. Проверьте доступ в интернет на основном узле.',
  invalid: 'GitHub не вернул стабильный выпуск с полным комплектом файлов.',
}
async function checkRelease() {
  if (checking.value || busy.value || action.value) return
  if (!state.value) { await refresh(); if (!state.value) return }
  checking.value = true
  error.value = ''
  message.value = ''
  try {
    const response = await fetch(api + '/check', {method:'POST', cache:'no-store', signal:AbortSignal.timeout(25000)})
    if (!response.ok) throw new Error()
    const data = await response.json()
    window.dispatchEvent(new CustomEvent('kontur-release', {detail:data.available}))
  } catch {
    error.value = 'Не удалось выполнить проверку. Повторите попытку.'
    return
  } finally { checking.value = false }
  await refresh()
}
async function refresh() {
  if (checking.value || busy.value || loading || action.value) return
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
      body: JSON.stringify({action: action.value === 'prepare' ? 'download' : action.value, current_password: password.value, code: code.value.trim(),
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
    if (action.value === 'prepare') {
      emit('restore', new File([await response.blob()],file.value,{type:'application/json'}))
    } else if (action.value === 'download') {
      const url = URL.createObjectURL(await response.blob())
      const link = document.createElement('a')
      link.href = url
      link.download = file.value
      link.click()
      window.setTimeout(() => URL.revokeObjectURL(url), 5000)
    } else {
      state.value = await response.json()
      message.value = action.value === 'update' ? 'Копия проверена. Заявка на обновление отправлена.' : action.value === 'disable' ? 'Расписание отключено. Архивы сохранены.' : 'Копия создана и проверена.'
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
      <button v-if="cluster && !action" type="button" :disabled="checking" @click="checkRelease">
        {{ t(checking ? 'Проверяем GitHub…' : 'Проверить обновления') }}
      </button>
      <button v-else-if="!action" type="button" @click="refresh">{{ t('Обновить состояние') }}</button>
    </div>
    <template v-if="state && cluster">
      <div class="versions" aria-live="polite">
        <div>{{ t('Установлено') }}<strong>{{ state.installed || '—' }}</strong></div>
        <div>GitHub Releases<strong>{{ state.releases?.[0]?.tag || '—' }}</strong></div>
        <div>{{ t('Последняя успешная проверка') }}<strong>{{ state.checked ? format(state.checked) : '—' }}</strong></div>
      </div>
      <p v-if="state.recursor && state.clickhouse">{{ t('В комплекте установленного выпуска') }} · PowerDNS {{ state.recursor }} · ClickHouse {{ state.clickhouse }}</p>
      <p v-if="state.check_error" class="error" role="alert">{{ t(checkErrors[state.check_error]) }}</p>
      <p v-else-if="state.available" role="status">{{ t('Доступно обновление') }} · {{ state.available }}</p>
      <p v-else-if="state.checked && Date.now()/1000 - state.checked < 90000 && state.installed === state.releases?.[0]?.tag">{{ t('Установлена последняя версия') }}</p>
      <p v-else-if="state.checked && Date.now()/1000 - state.checked < 90000">{{ t('Более новых стабильных выпусков нет.') }}</p>
      <p v-else>{{ t('Проверьте доступные версии на GitHub.') }}</p>
      <div v-if="state.releases?.length" class="release-info">
        <details class="changes">
          <summary>{{ t('Что нового') }} <span>{{ state.releases[0].tag }}</span></summary>
          <ul v-if="notes.length">
            <li v-for="(row, index) in notes" :key="index">
              <template v-for="(part, i) in row" :key="i">
                <a v-if="part.href" :href="part.href" :class="{emphasis:part.strong}" target="_blank" rel="noopener noreferrer">{{ part.text }}</a>
                <strong v-else-if="part.strong">{{ part.text }}</strong>
                <template v-else>{{ part.text }}</template>
              </template>
            </li>
          </ul>
          <a class="release-link" :href="github + '/tag/' + state.releases[0].tag" target="_blank" rel="noopener noreferrer">{{ t('Открыть выпуск на GitHub') }} <span aria-hidden="true">↗</span></a>
        </details>
        <details v-if="state.releases.length > 1">
          <summary>{{ t('История релизов') }}</summary>
          <div class="past-releases">
            <a v-for="release in state.releases.slice(1)" :key="release.tag"
              :href="github + '/tag/' + release.tag" target="_blank" rel="noopener noreferrer">{{ release.tag }} <span aria-hidden="true">↗</span></a>
          </div>
        </details>
      </div>
      <p v-if="state.stage !== 'idle'" role="status">{{ state.target }} · {{ t(stages[state.stage] || state.stage) }}</p>
      <template v-if="ready && (state.available || state.offer)">
        <p v-if="!state.worker">{{ t('Для установки включите службу kontur-rolling.timer на основном узле.') }}</p>
        <p v-else-if="state.offer !== state.available">{{ t('Служба установки ожидает актуальную версию.') }}</p>
        <template v-else>
          <p>{{ t('Сначала обновится реплика. После проверки связи и DNS обновится основной узел.') }}</p>
          <button v-if="state.enabled && !action" :disabled="checking" class="primary" type="button" @click="start('update')">{{ t(titles.update) }} · {{ state.offer }}</button>
        </template>
        <a v-if="!state.enabled" href="/backups">{{ t('Сначала настройте ежедневное копирование.') }}</a>
      </template>
      <details v-if="state.history?.length">
        <summary>{{ t('Журнал обновлений') }}</summary>
        <div v-for="item in state.history" :key="item.id" class="archive">
          <strong>{{ item.target }}</strong>{{ format(item.finished) }} · {{ t(stages[item.stage]) }}
        </div>
      </details>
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
          <button type="button" @click="start('prepare',name)">{{ t(titles.prepare) }}</button>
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
        <p v-if="action === 'download' || action === 'prepare'">{{ file }}</p>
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
.versions { display:grid; grid-template-columns:1fr 1fr 2fr; gap:16px; border-block:1px solid var(--line); padding:16px 0; font-size:13px; }
.versions strong { display:block; margin-top:6px; font-size:16px; font-variant-numeric:tabular-nums; }
.release-info { border-top:1px solid var(--line); font-size:14px; }
.release-info details { border-bottom:1px solid var(--line); }
.release-info summary { display:flex; align-items:center; gap:10px; min-height:48px; font-weight:600; color:var(--text); list-style:none; }
.release-info summary::-webkit-details-marker { display:none; }
.release-info summary::after { content:""; width:7px; height:7px; border:solid currentColor; border-width:0 1.5px 1.5px 0; transform:rotate(45deg); margin:0 6px 4px auto; }
.release-info details[open] summary::after { transform:rotate(225deg); margin-bottom:-3px; }
.release-info summary:hover { color:var(--accent); }
.changes summary span,.past-releases a { padding:4px 9px; border:1px solid var(--line); border-radius:7px; font:500 13px var(--mono); }
.changes ul { max-width:85ch; padding:0 0 0 1.25em; margin:4px 0; display:grid; gap:12px; line-height:1.65; }
.changes li { padding-left:4px; }
.changes li::marker { color:var(--accent); }
.changes .emphasis,.changes strong { font-weight:650; }
.release-info a { color:var(--accent); text-underline-offset:3px; }
.release-info a:hover { text-decoration:underline; }
.release-link { display:inline-block; margin:14px 0 18px; font-weight:550; }
.past-releases { display:flex; flex-wrap:wrap; gap:10px; padding:0 0 16px; }
.maintenance .panel-heading { flex-wrap:wrap; gap:12px; }
@media(max-width:650px) { .versions { grid-template-columns:1fr 1fr; } .versions div:last-child { grid-column:1/-1; } }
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
