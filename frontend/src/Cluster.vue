<script setup lang="ts">
import { onMounted, onUnmounted, ref } from 'vue'

import NodeMonitor from './NodeMonitor.vue'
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
const date = (stamp?: number) => stamp ? new Date(stamp * 1000).toLocaleString('ru-RU') : 'Нет данных'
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
  if (action === 'route' && !confirm('Изменить доставку на «'+modes[destination.value]+'»? Новое направление применяется и к ожидающим пакетам. Ранее записанные данные останутся в прежней базе.')) return
  if (action === 'reset' && !confirm('Отключить роль мастера? Приглашения и доверие к текущему центру сертификации будут сброшены.')) return
  if (action === 'revoke'  && !confirm('Отозвать доступ реплики? Она продолжит отвечать с последними правилами, но больше не получит обновления.')) return
  if (action === 'promote' && !confirm('Убедитесь, что прежний мастер выведен из работы. Создать новый центр сертификации и вернуть локальные учётные записи? Остальные реплики потребуется подключить заново. История и настройки ClickHouse останутся на старом мастере.')) return
  if (action === 'detach'  && !confirm('Отключиться от мастера и вернуться к локальным учётным записям? Сеансы завершатся. Действующие правила DNS сохранятся.')) return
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
  <section class="panel settings cluster">
    <p v-if="error" role="alert">{{ error }}</p>
    <template v-if="state">
      <h2>Настройки этого узла · {{ { standalone: 'Самостоятельный узел', master: 'Мастер', replica: 'Реплика' }[state.role] }}</h2>
      <p v-if="!state.can_manage" class="field-hint">Режим просмотра. Для управления подключениями и сертификатами нужна локальная учётная запись администратора.</p>
      <template v-if="state.info">
        <p>{{ state.info.ip }} · {{ state.info.version }} · {{ installations[state.info.installation] || state.info.installation }}</p>
        <fieldset v-if="state.can_manage" :disabled="busy">
          <label>Имя узла<input v-model="name" maxlength="60" :placeholder="state.info.ip"></label>
          <button type="button" :disabled="name.trim() === state.info.name" @click="command('rename')">Сохранить имя</button>
        </fieldset>
        <article v-if="state.role==='replica'">
          <h3>Куда отправлять события</h3>
          <p>Сейчас · {{ modes[state.info.destination] }} {{ state.info.destination==='master' ? state.address+':9443' : state.info.destination==='direct' ? state.configured_database : '' }}</p>
          <template v-if="state.can_route">
            <label>Направление записи<select v-model="destination" :disabled="busy"><option v-for="(label,key) in modes" :key="key" :value="key">{{ label }}</option></select></label>
            <p v-if="destination==='direct'">База реплики · {{ state.configured_database || 'не подключена' }}. <a href="/storage">Настроить ClickHouse</a>. При отдельной базе история и отчёты разделятся, мастер не получит эти пакеты для SIEM.</p>
            <p v-else-if="destination==='paused'">До 64 пакетов останутся на диске. При заполнении буфера старые события теряются. Синхронизация правил продолжится.</p>
            <p v-else>Мастер записывает события в общую базу. Реплике не нужны пароль и сетевой доступ к ClickHouse.</p>
            <button type="button" class="primary" :disabled="busy || destination===state.info.destination || (destination==='direct' && !state.configured_database)" @click="command('route')">Сохранить направление</button>
          </template>
          <p v-else>Направление меняет локальный администратор реплики с правом управления ClickHouse.</p>
        </article>
        <article v-else>
          <h3>Хранение событий</h3>
          <p>ClickHouse · {{ state.configured_database || 'не настроен' }}. <a v-if="state.can_route" href="/storage">Настроить подключение</a></p>
          <p v-if="state.role==='master'">Направление записи каждой реплики выбирается в её панели в разделе «Узлы DNS».</p>
        </article>
      </template>
      <fieldset :disabled="busy || !state.can_manage">
        <label v-if="state.role === 'standalone'">Роль узла
          <select v-model="mode">
            <option value="master">Мастер</option>
            <option value="replica">Реплика</option>
          </select>
        </label>
        <template v-if="state.role === 'replica'">
          <p class="field-hint">Правила и учётные записи меняются на мастере. При потере связи DNS продолжит работу. Для проверки второго фактора нужен мастер.</p>
          <button type="button" @click="command('detach')">Отключиться от мастера</button>
          <button type="button" @click="command('promote')">Повысить до мастера</button>
        </template>
        <template v-else-if="state.role === 'master' || mode === 'master'">
          <template v-if="state.can_manage">
          <p>Реплики подключаются к мастеру по TLS на порту 9443. Разрешите доступ только с адресов доверенных узлов.</p>
          <p class="field-hint">Приглашение действует 10 минут и даёт доступ к правилам, хешам паролей и настройкам AD. Передайте его по защищённому каналу. Новое приглашение отменяет предыдущее.</p>
          <label v-if="invitation">Одноразовое приглашение
            <textarea readonly rows="3" :value="invitation" spellcheck="false" @focus="($event.target as HTMLTextAreaElement).select()"></textarea>
          </label>
          <div class="form-footer">
            <button v-if="state.pending" type="button" @click="command('cancel')">Отменить приглашение</button>
            <button v-if="invitation" type="button" class="primary" @click="copy">Скопировать</button>
            <button v-else type="button" class="primary" @click="command('invite')">{{ state.role === 'master' ? 'Добавить реплику' : 'Создать мастер и приглашение' }}</button>
          </div>
          <button v-if="state.role === 'master' && !state.peers.length" type="button" @click="command('reset')">Вернуть самостоятельный режим</button>
          </template>

        </template>
        <template v-else>
          <label>Приглашение мастера
            <textarea v-model="pasted" rows="4" autocomplete="off" spellcheck="false" @input="preview = undefined"></textarea>
          </label>
          <template v-if="preview">
            <h3>Мастер {{ preview.address }} · порт 9443</h3>
            <p>Отпечаток центра сертификации SHA-256</p>
            <code>{{ preview.fingerprint }}</code>
            <p>После подключения правила и учётные записи будут управляться мастером. Пакеты DNS-событий из очереди отправятся на мастер. Локальные сеансы завершатся.</p>
            <button type="button" class="primary" @click="command('join')">Подключить реплику</button>
          </template>
          <button v-else type="button" class="primary" :disabled="!pasted.trim()" @click="command('preview')">Проверить приглашение</button>
        </template>
      </fieldset>
      <details>
        <summary>Установка и обновление</summary>
        <p>При установке выберите локальную базу, внешний ClickHouse, реплику без базы или работу без аналитики. Для подключения реплики создайте приглашение на мастере.</p>
        <p>Обновляйте по одному серверу. Сначала реплику, затем мастер. Перед каждым шагом проверьте второй DNS с клиентской машины и сохраните резервную копию.</p>
        <p>После обновления проверьте версию, связь, применение настроек и доставку событий. При сбое верните предыдущую совместимую сборку. ClickHouse обновляется отдельно.</p>
      </details>
      <article v-if="state.expires">
        <h3>Сертификаты канала</h3>
        <p>Сертификат узла до {{ date(state.expires) }}. Автопродление за 30 дней.</p>
        <p>Центр сертификации до {{ date(state.ca_expires) }}.</p>
        <code>{{ state.fingerprint }}</code>
      </article>
    </template>
    <p role="status">{{ busy ? 'Выполняем операцию…' : message }}</p>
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
