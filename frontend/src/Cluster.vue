<script setup lang="ts">
import { ask } from './feedback'
import { t, locale } from './locale'
import { onMounted, onUnmounted, ref } from 'vue'

import NodeMonitor from './NodeMonitor.vue'
import Maintenance from './Maintenance.vue'
interface NodeInfo {ip:string;name:string;version:string;destination:string;installation:string;database?:string}
interface Peer {
  id: string
  seen?: number
  expires: number
  queued?: number
  applied?: string
  source?: string
  local?: string
  delivery?: number
  metrics?: { questions: number; servfail: number; dropped?: number; pending?: number }
}
interface Status extends Partial<Peer> {
  can_manage: boolean
  can_route: boolean
  info: NodeInfo
  master_info?: NodeInfo
  configured_database?: string
  inflight:boolean
  role: 'standalone' | 'master' | 'replica'
  address?: string
  ca_expires?: number
  fingerprint?: string
  now: number
  pending?: boolean
  peers: Peer[]
}
const endpoint = (import.meta.env.VITE_API_URL ?? '') + '/api/v1/cluster'
const state = ref<Status>()
const busy = ref(false)
const message = ref('')
const error = ref('')
const invitation = ref('')
const pasted = ref('')
const preview = ref<{ address: string; fingerprint: string; expires: number }>()
const mode = ref('master')
const date = (stamp?: number) => stamp ? new Date(stamp * 1000).toLocaleString(locale()) : t('Нет данных')
const monitor = ref<InstanceType<typeof NodeMonitor>>()
const name = ref('')
const destination = ref('master')
const modes:Record<string,string> = {master:'Через мастер по mTLS',direct:'Напрямую в ClickHouse',paused:'Пауза с сохранением очереди'}
const installations:Record<string,string> = {local:'Локальный ClickHouse',external:'Внешний ClickHouse',replica:'Реплика без локальной базы',disabled:'Без аналитики'}
let timer: ReturnType<typeof setInterval>
let expiry: ReturnType<typeof setTimeout>
let generation = 0

async function refresh() {
  const request = ++generation
  try {
    const response = await fetch(endpoint, { cache: 'no-store' })
    if (!response.ok) {
      if (request === generation) {
        state.value = undefined
        invitation.value = ''
        error.value = response.status === 403 ? 'Недостаточно прав для просмотра узлов DNS.'
          : response.status === 401 ? 'Сеанс завершён. Войдите в панель повторно.' : 'Состояние узлов временно недоступно.'
      }
      return
    }
    const data = await response.json()
    if (request === generation) {
      if (!state.value || state.value.info?.name !== data.info?.name) name.value=data.info?.name || ''
      if (!state.value || state.value.info?.destination !== data.info?.destination) destination.value=data.info?.destination || 'master'
      if (!state.value && data.role === 'standalone' && data.info?.installation === 'replica') mode.value = 'replica'
      state.value = data
      if (!data.pending) invitation.value = ''
      error.value = ''
    }
  } catch {
    if (request === generation) error.value = 'Нет связи с API. Повторная проверка через 10 секунд.'
  }
}
async function command(action: string, node = '') {
  if (busy.value) return
  if (action === 'route' && !await ask('Изменить доставку на «'+modes[destination.value]+'»? Новое направление применяется и к ожидающим пакетам. Ранее записанные данные останутся в прежней базе.')) return
  if (action === 'reset' && !await ask(t('Отключить роль мастера? Приглашения и доверие к текущему центру сертификации будут сброшены.'))) return
  if (action === 'revoke'  && !await ask(t('Отозвать доступ реплики? Она продолжит отвечать с последними правилами, но больше не получит обновления.'))) return
  if (action === 'promote' && !await ask(t('Убедитесь, что прежний мастер выведен из работы. Создать новый центр сертификации и вернуть локальные учётные записи? Остальные реплики потребуется подключить заново. История и настройки ClickHouse останутся на старом мастере.'))) return
  if (action === 'detach'  && !await ask(t('Отключиться от мастера и вернуться к локальным учётным записям? Сеансы завершатся. Действующие правила DNS сохранятся.'))) return
  busy.value = true
  message.value = ''
  try {
    const response = await fetch(endpoint, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action, node, ...(action==='rename'?{name:name.value.trim()}:{}), ...(action==='route'?{destination:destination.value}:{}), invitation: ['join','preview'].includes(action)?pasted.value.trim():'', confirm: ['route','join','detach','revoke','reset','promote'].includes(action) }),
    })
    if (!response.ok) {
      const detail=(await response.json()).detail
      if(detail==='analytics_disabled') {message.value='На этом узле отключена аналитика. Измените режим установки перед подключением.';return}
      if(detail==='delivery_pending') {message.value='Сначала завершите передачу начатого пакета по прежнему маршруту.'; return}
      if(detail==='database_required') {message.value='Сначала сохраните подключение к ClickHouse на реплике.'; return}
      throw Error()
    }
    const data = await response.json()
    if (action === 'invite') {
      invitation.value = data.invitation
      clearTimeout(expiry)
      expiry = setTimeout(() => { invitation.value = '' }, 600000)
    }
    if (action === 'cancel') invitation.value = ''
    if (action === 'preview') preview.value = data
    if (action === 'join' || action === 'detach' || action === 'promote') {
      pasted.value = ''
      preview.value = undefined
      message.value = action === 'join' ? 'Реплика подключена. После синхронизации войдите с учётной записью мастера.' : 'Узел отключён. Войдите с локальной учётной записью.'
    }
    if (action === 'route' || action === 'rename') message.value='Изменения сохранены.'
    await refresh()
    await monitor.value?.refresh()
  } catch {
    message.value = 'Операция не выполнена. Проверьте срок приглашения, адрес мастера, порт 9443 и права администратора.'
  } finally {
    busy.value = false
  }
}
async function copy() {
  try {
    await navigator.clipboard.writeText(invitation.value)
    message.value = 'Приглашение скопировано.'
  } catch {
    message.value = 'Выделите приглашение и скопируйте его вручную.'
  }
}
onMounted(() => {
  void refresh()
  timer = setInterval(() => { if (!busy.value) void refresh() }, 10000)
})
onUnmounted(() => { clearInterval(timer); clearTimeout(expiry) })
</script>

<template>
  <NodeMonitor v-if="state?.info" ref="monitor" :current="state.id || 'local'" :can-manage="state.can_manage && state.role==='master'" @revoke="command('revoke',$event)" />
  <Maintenance v-if="state?.can_manage && state.role === 'master'" cluster />
  <section class="panel settings cluster">
    <p v-if="error" role="alert">{{ t(error) }}</p>
    <template v-if="state">
      <h2>{{ t('Настройки этого узла · ') }}{{ { standalone: t('Самостоятельный узел'), master: t('Мастер'), replica: t('Реплика') }[state.role] }}</h2>
      <p v-if="!state.can_manage" class="field-hint">{{ t('Режим просмотра. Для управления подключениями и сертификатами нужна локальная учётная запись администратора.') }}</p>
      <template v-if="state.info">
        <p>{{ state.info.ip }} · {{ state.info.version }} · {{ t(installations[state.info.installation] || state.info.installation) }}</p>
        <fieldset class="node-identity" v-if="state.can_manage" :disabled="busy">
          <label>{{ t('Имя узла') }}<input v-model="name" maxlength="60" :placeholder="state.info.ip"></label>
          <button type="button" :disabled="name.trim() === state.info.name" @click="command('rename')">{{ t('Сохранить имя') }}</button>
        </fieldset>
        <article v-if="state.role==='replica'">
          <h3>{{ t('Куда отправлять события') }}</h3>
          <p>{{ t('Сейчас ·') }} {{ t(modes[state.info.destination]) }} {{ state.info.destination==='master' ? state.address+':9443' : state.info.destination==='direct' ? state.configured_database : '' }}</p>
          <template v-if="state.can_route">
            <label>{{ t('Направление записи') }}<select v-model="destination" :disabled="busy"><option v-for="(label,key) in modes" :key="key" :value="key">{{ t(label) }}</option></select></label>
            <p v-if="destination==='direct'">{{ t('База реплики ·') }} {{ state.configured_database || t('не подключена') }}. <a href="/storage">{{ t('Настроить ClickHouse') }}</a>{{ t('. При отдельной базе история и отчёты разделятся, мастер не получит эти пакеты для SIEM.') }}</p>
            <p v-else-if="destination==='paused'">{{ t('При заполнении очереди новые события накапливаются в памяти. Когда буфер заполнится, самые старые события из него будут вытеснены. Синхронизация правил продолжится.') }}</p>
            <p v-else>{{ t('Мастер записывает события в общую базу. Реплике не нужны пароль и сетевой доступ к ClickHouse.') }}</p>
            <button type="button" class="primary" :disabled="busy || destination===state.info.destination || (destination==='direct' && !state.configured_database)" @click="command('route')">{{ t('Сохранить направление') }}</button>
          </template>
          <p v-else>{{ t('Направление меняет локальный администратор реплики с правом управления ClickHouse.') }}</p>
        </article>
        <article v-else>
          <h3>{{ t('Хранение событий') }}</h3>
          <p>ClickHouse · {{ state.configured_database || t('не настроен') }}. <a v-if="state.can_route" href="/storage">{{ t('Настроить подключение') }}</a></p>
          <p v-if="state.role==='master'">{{ t('Направление записи каждой реплики выбирается в её панели в разделе «Узлы DNS».') }}</p>
        </article>
      </template>
      <fieldset class="cluster-actions" :disabled="busy || !state.can_manage">
        <label v-if="state.role === 'standalone'">{{ t('Роль узла') }}
          <select v-model="mode">
            <option value="master">{{ t('Мастер') }}</option>
            <option value="replica">{{ t('Реплика') }}</option>
          </select>
        </label>
        <template v-if="state.role === 'replica'">
          <p class="field-hint">{{ t('Правила и учётные записи меняются на мастере. При потере связи DNS продолжит работу. Для проверки второго фактора нужен мастер.') }}</p>
          <button class="cluster-risk" type="button" @click="command('detach')">{{ t('Отключиться от мастера') }}</button>
          <button class="cluster-risk" type="button" @click="command('promote')">{{ t('Повысить до мастера') }}</button>
        </template>
        <template v-else-if="state.role === 'master' || mode === 'master'">
          <template v-if="state.can_manage">
          <p>{{ t('Реплики подключаются к мастеру по TLS на порту 9443. Разрешите доступ только с адресов доверенных узлов.') }}</p>
          <p class="field-hint">{{ t('Приглашение действует 10 минут и даёт доступ к правилам, хешам паролей и настройкам AD. Передайте его по защищённому каналу. Новое приглашение отменяет предыдущее.') }}</p>
          <label v-if="invitation">{{ t('Одноразовое приглашение') }}
            <textarea readonly rows="3" :value="invitation" spellcheck="false" @focus="($event.target as HTMLTextAreaElement).select()"></textarea>
          </label>
          <div class="form-footer">
            <button v-if="state.pending" type="button" @click="command('cancel')">{{ t('Отменить приглашение') }}</button>
            <button v-if="invitation" type="button" class="primary" @click="copy">{{ t('Скопировать') }}</button>
            <button v-else type="button" class="primary" @click="command('invite')">{{ state.role === 'master' ? t('Добавить реплику') : t('Создать мастер и приглашение') }}</button>
          </div>
          <button v-if="state.role === 'master' && !state.peers.length" type="button" @click="command('reset')">{{ t('Вернуть самостоятельный режим') }}</button>
          </template>

        </template>
        <template v-else>
          <label>{{ t('Приглашение мастера') }}
            <textarea v-model="pasted" rows="4" autocomplete="off" spellcheck="false" @input="preview = undefined"></textarea>
          </label>
          <template v-if="preview">
            <h3>{{ t('Мастер') }} {{ preview.address }} {{ t('· порт 9443') }}</h3>
            <p>{{ t('Отпечаток центра сертификации SHA-256') }}</p>
            <code>{{ preview.fingerprint }}</code>
            <p>{{ t('После подключения правила и учётные записи будут управляться мастером. Пакеты DNS-событий из очереди отправятся на мастер. Локальные сеансы завершатся.') }}</p>
            <button type="button" class="primary" @click="command('join')">{{ t('Подключить реплику') }}</button>
          </template>
          <button v-else type="button" class="primary" :disabled="!pasted.trim()" @click="command('preview')">{{ t('Проверить приглашение') }}</button>
        </template>
      </fieldset>
      <details>
        <summary>{{ t('Установка и обновление') }}</summary>
        <p>{{ t('При установке выберите локальную базу, внешний ClickHouse, реплику без базы или работу без аналитики. Для подключения реплики создайте приглашение на мастере.') }}</p>
        <p>{{ t('Обновляйте по одному серверу. Сначала реплику, затем мастер. Перед каждым шагом проверьте второй DNS с клиентской машины и сохраните резервную копию.') }}</p>
        <p>{{ t('После обновления проверьте версию, связь, применение настроек и доставку событий. При сбое верните предыдущую совместимую сборку. ClickHouse обновляется отдельно.') }}</p>
      </details>
      <article v-if="state.expires">
        <h3>{{ t('Сертификаты канала') }}</h3>
        <p>{{ t('Сертификат узла до') }} {{ date(state.expires) }}{{ t('. Автопродление за 30 дней.') }}</p>
        <p>{{ t('Центр сертификации до') }} {{ date(state.ca_expires) }}.</p>
        <code>{{ state.fingerprint }}</code>
      </article>
    </template>
    <p role="status">{{ busy ? t('Выполняем операцию…') : message }}</p>
  </section>
</template>
<style scoped>
.cluster { overflow-wrap: anywhere }
.cluster fieldset, .cluster article { display: grid; gap: 14px; min-width: 0; justify-items: start }
.cluster label, .cluster textarea { width: 100%; min-width: 0 }
.cluster textarea { font: 13px/1.5 monospace; resize: vertical }
.cluster article { margin-top: 20px; padding-top: 18px; border-top: 1px solid var(--line) }
.cluster p, .cluster h3 { margin: 0 }
.cluster code { white-space: normal; font-size: 13px }
.cluster { display:grid; gap:16px; max-width:none }
.cluster article,.cluster fieldset { margin:0 }
.cluster summary { color:var(--accent); cursor:pointer }
.cluster details p { margin-top:10px }
.cluster a { color:var(--accent) }
</style>
