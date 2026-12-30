<script setup lang="ts">
import { t, locale } from './locale'
import { addNavigationGuard, sessionEnded } from './navigation'
import { computed, nextTick, onMounted, onUnmounted, ref, watch } from 'vue'

defineProps<{ canWrite: boolean }>()
interface Group { group_dn: string; role: string }
interface Ldap {
  enabled: boolean; host: string; backup_hosts: string[]; port: number; tls: 'ldaps' | 'starttls' | 'ldap'; directory_type: 'active_directory' | 'ldap';
  base_dn: string; bind_dn: string; password_set: boolean; search_filter: string; username_attribute: string;
  ca_pem: string; nested_groups: boolean; groups: Group[];
}
interface Siem { enabled: boolean; host: string; port: number; transport: 'tls' | 'tcp' | 'udp'; ca_pem: string; dns_events: boolean; audit_events: boolean; alert_events: boolean }
interface Webhook { enabled: boolean; url: string; secret_set: boolean; ca_pem: string; allow_private_networks: boolean; audit_events: boolean; alert_events: boolean }
interface Config { revision: string; ldap: Ldap; siem: Siem; webhook?: Webhook; roles?: Array<{ id: string; name: string }> }
interface WebhookStatus { queued: number; sent: number; dropped: number; last_drop_reason?: string; last_sent_at?: string; error?: string }
interface Status { queue_batches: number; queue_bytes: number; sent: number; dropped: number; last_drop_reason?: string; siem?: { error?: string; last_sent_at?: string }; webhook?: WebhookStatus; capture?: { capture_failures?: number; capture_failed_events?: number; capture_error?: string } }
const api = (import.meta.env.VITE_API_URL ?? '') + '/api/v1/integrations'
const activeService = ref('ldap')
const saved = ref('')
const config = ref<Config | null>(null)
const roles = ref<Array<{ id: string; name: string }>>([])
const status = ref<Status | null>(null)
const secret = ref('')
const clearSecret = ref(false)
const webhookSecret = ref('')
const clearWebhookSecret = ref(false)
const busy = ref(false)
const loading = ref(true)
const error = ref('')
const message = ref('')
const errors: Record<string, string> = {
  integration_revision_changed: 'Настройки уже изменились. Загрузите сохранённую версию и повторите изменение.',
  ldap_user_not_unique: 'Нужна одна запись пользователя. Проверьте имя и фильтр поиска.',
  ldap_search_failed: 'Поиск не выполнен. Проверьте подключение и права чтения каталога.',
  ldap_unknown_role: 'Одна из выбранных ролей больше не существует. Загрузите настройки и выберите роль снова.',
  ldap_password_required: 'Для включения каталога укажите пароль сервисной учётной записи.',
  ldap_configuration_incomplete: 'Для проверки укажите сервер, базовый DN, DN и пароль сервисной учётной записи.',
  ldap_connection_failed: 'Не удалось подключиться к каталогу. Проверьте имя сервера, порт и доступность с сервера «Контур DNS».',
  ldap_certificate_expired: 'Срок действия сертификата в цепочке LDAP истёк. Обновите просроченный сертификат на сервере каталога или в доверенной цепочке CA.',
  ldap_certificate_failed: 'Сертификат каталога не прошёл проверку. Проверьте имя сервера, срок действия сертификата и доверенный CA.',
  ldap_tls_failed: 'Не удалось установить TLS-соединение. Проверьте соответствие порта и режима LDAPS или StartTLS.',
  ldap_starttls_failed: 'Каталог не согласовал StartTLS. Проверьте, включён ли StartTLS на указанном порту.',
  ldap_service_bind_failed: 'Каталог отклонил вход сервисной учётной записи. Проверьте её DN, пароль и состояние учётной записи.',
  ldap_base_unavailable: 'Сервисная учётная запись вошла, но базовый DN недоступен. Проверьте DN и права чтения.',
  siem_connection_failed: 'Не удалось отправить тест. Проверьте адрес получателя, транспорт и сертификат.',
  webhook_secret_required: 'Для включения вебхука укажите секрет подписи. При смене URL задайте секрет для нового получателя.',
  roles_manage_required_for_privileged_ldap: 'Чтобы изменить каталог с группами расширенного доступа, нужно право управления ролями. Настройки SIEM можно сохранить отдельно, оставив каталог без изменений.',
  roles_manage_required_for_ldap_secret_reuse: 'Для отправки сохранённого пароля на другой сервер или с другими параметрами TLS нужно право управления ролями. Укажите новый пароль сервисной учётной записи или верните прежнее соединение.',
}
async function request(path = '', options?: RequestInit) {
  const response = await fetch(api + path, { cache: 'no-store', ...options })
  const result = await response.json().catch(() => ({}))
  if (!response.ok) throw new Error(errors[result.detail] ?? (response.status === 401 ? 'Войдите в панель повторно.'
    : response.status === 403 ? 'У вашей роли нет доступа к настройке интеграций.'
    : response.status === 422 ? errors[result.detail] ?? 'Проверьте обязательные поля, адреса, сертификат и диапазоны чисел.'
    : 'Не удалось выполнить действие. Повторите попытку.'))
  return result
}
const post = (body: unknown, method = 'POST') => ({ method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) })
function ldapInput() {
  if (!config.value) return null
  const { password_set, ...settings } = config.value.ldap
  return { ...settings, bind_password: secret.value || null, clear_bind_password: clearSecret.value }
}
function webhookInput() {
  if (!config.value?.webhook) return undefined
  const { secret_set, ...settings } = config.value.webhook
  return { ...settings, secret: webhookSecret.value || null, clear_secret: clearWebhookSecret.value }
}
const changed = computed(() => !!config.value && (
  !!secret.value || !!webhookSecret.value || clearSecret.value || clearWebhookSecret.value ||
  JSON.stringify(config.value) !== saved.value
))
function leave() {
  return !changed.value || window.confirm(t('Выйти без сохранения настроек интеграций?'))
}
function warn(event: BeforeUnloadEvent) {
  if (sessionEnded) return
  if (!changed.value) return
  event.preventDefault()
  event.returnValue = true
}
const unregister = addNavigationGuard(leave)
window.addEventListener('beforeunload', warn)
async function validateAndSave(event: Event) {
  const form = event.currentTarget as HTMLFormElement
  const first = form.querySelector<HTMLElement>('input:invalid, select:invalid, textarea:invalid')
  const service = first?.closest<HTMLElement>('[data-service]')?.dataset.service
  if (service === 'ldap' && step.value) {
    step.value = first?.closest('[data-step="2"]') ? 2 : 1
    await nextTick()
  }
  if (service && activeService.value !== service) {
    activeService.value = service
    await nextTick()
  }
  if (form.reportValidity()) await save()
}
async function load() {
  loading.value = true
  error.value = ''
  try {
    const data: Config = await request()
    roles.value = data.roles ?? roles.value
    saved.value = JSON.stringify(data)
    config.value = data
    if (!data.webhook && activeService.value === 'webhook') activeService.value = 'ldap'
    secret.value = ''
    clearSecret.value = false
    webhookSecret.value = ''
    clearWebhookSecret.value = false
    await loadStatus()
  } catch (failure) { error.value = failure instanceof Error ? failure.message : 'Не удалось загрузить настройки.' }
  finally { loading.value = false }
}
async function loadStatus() {
  try { status.value = await request('/status') }
  catch (failure) { error.value = failure instanceof Error ? failure.message : 'Не удалось загрузить состояние.' }
}
async function save() {
  if (!config.value || busy.value) return
  busy.value = true
  error.value = message.value = ''
  try {
    const data: Config = await request('', post({ expected_revision: config.value.revision, ldap: ldapInput(),
      siem: config.value.siem, webhook: webhookInput() }, 'PUT'))
    saved.value = JSON.stringify(data)
    config.value = data
    if (!data.webhook && activeService.value === 'webhook') activeService.value = 'ldap'
    secret.value = ''
    clearSecret.value = false
    webhookSecret.value = ''
    clearWebhookSecret.value = false
    step.value = 0
    message.value = 'Настройки интеграций сохранены.'
    await loadStatus()
  } catch (failure) { error.value = failure instanceof Error ? failure.message : 'Не удалось сохранить настройки.' }
  finally { busy.value = false }
}
const step = ref(0)
const stages = ['Подключение', 'Группы и роли', 'Проверка роли']
const groupTerm = ref('')
const userTerm = ref('')
const matches = ref<{groups: string[]; more: boolean} | null>(null)
const preview = ref<{role: string | null; group_dn: string | null} | null>(null)
const domain = ref('')
const suggestedBase = computed(() => {
  const parts = domain.value.split('.')
  if (parts.length < 2 || parts.some(part => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(part))) return ''
  return parts.map(part => 'DC=' + part).join(',')
})
watch(groupTerm, () => { matches.value = null })
watch(userTerm, () => { preview.value = null })
watch(ldapInput, () => { preview.value = matches.value = null }, { deep: true })
function mapped(dn: string) {
  return config.value?.ldap.groups.some(group => group.group_dn.toLowerCase() === dn.toLowerCase())
}
function addGroup(dn: string) {
  if (!config.value || mapped(dn) || config.value.ldap.groups.length >= 64) return
  config.value.ldap.groups.push({ group_dn: dn, role: 'read-only' })
  groupTerm.value = ''
}
async function inspect(action: 'groups' | 'role') {
  const ldap = ldapInput()
  const query = action === 'groups' ? groupTerm.value : userTerm.value
  if (busy.value || !ldap || !query) return
  busy.value = true
  preview.value = matches.value = null
  error.value = message.value = ''
  try {
    const result = await request('/ldap/inspect', post({ action, query, ldap: { ...ldap, enabled: false } }))
    if (action === 'groups') matches.value = result
    else preview.value = result
  } catch (failure) { error.value = failure instanceof Error ? failure.message : errors.ldap_search_failed! }
  finally { busy.value = false }
}
const checks = ref<Array<{host: string; ok: boolean; detail: string}>>([])
watch(ldapInput, () => { checks.value = [] }, { deep: true })
async function test(kind: 'ldap' | 'siem') {
  if (!config.value || busy.value) return
  busy.value = true
  error.value = message.value = ''
  try {
    if (kind === 'ldap') {
      checks.value = []
      const ldap = config.value.ldap
      for (const [index, host] of [ldap.host, ...ldap.backup_hosts].entries()) {
        try {
          await request('/ldap/test?controller=' + index, post({ ...ldapInput(), enabled: false }))
          checks.value.push({ host, ok: true, detail: 'Соединение, вход и базовый DN проверены.' })
        } catch (failure) {
          const detail = failure instanceof Error ? failure.message : errors.ldap_connection_failed!
          checks.value.push({ host, ok: false, detail })
          if (detail === errors.ldap_service_bind_failed) break
        }
      }
      return
    }
    const result = await request('/siem/test', post(config.value.siem))
    message.value = result.transport === 'udp' ? 'Тестовая датаграмма отправлена. Проверьте её получение в SIEM.'
      : 'Тест передан в соединение. Проверьте получение события в SIEM.'
  } catch (failure) { error.value = failure instanceof Error ? failure.message : 'Проверка не выполнена.' }
  finally { busy.value = false }
}
function directoryType() {
  if (!config.value) return
  const ldap = config.value.ldap
  ldap.nested_groups = false
  ldap.username_attribute = ldap.directory_type === 'active_directory' ? 'sAMAccountName' : 'uid'
  ldap.search_filter = '(' + ldap.username_attribute + '={username})'
}
function changeTls() {
  if (!config.value) return
  if ([389, 636].includes(config.value.ldap.port)) config.value.ldap.port = config.value.ldap.tls === 'ldaps' ? 636 : 389
}
function changeTransport() {
  if (!config.value) return
  if ([514, 6514].includes(config.value.siem.port)) config.value.siem.port = config.value.siem.transport === 'tls' ? 6514 : 514
}
function formattedDate(value?: string) { return value ? new Date(value).toLocaleString(locale()) : t('Ещё не было') }
let timer: ReturnType<typeof setInterval> | undefined
let active = true
onMounted(async () => { await load(); if (active) timer = setInterval(() => { if (!document.hidden) void loadStatus() }, 10000) })
onUnmounted(() => {
  unregister()
  window.removeEventListener('beforeunload', warn)
  active = false; clearInterval(timer); secret.value = ''; webhookSecret.value = '' })
</script>

<template>
  <div class="integrations">
    <p v-if="error" class="panel notice error" role="alert">{{ t(error) }}</p>
    <p v-if="message" class="panel notice success" role="status">{{ t(message) }}</p>
    <p v-if="loading" class="panel" role="status">{{ t('Загружаем интеграции…') }}</p>
    <form v-if="config" novalidate @submit.prevent="validateAndSave">
      <nav class="form-tabs" :aria-label="t('Интеграции')">
        <button type="button" :aria-pressed="activeService === 'ldap'" @click="activeService = 'ldap'">AD / LDAP</button>
        <button type="button" :aria-pressed="activeService === 'siem'" @click="activeService = 'siem'">SIEM / Syslog</button>
        <button v-if="config.webhook" type="button" :aria-pressed="activeService === 'webhook'" @click="activeService = 'webhook'">Webhook</button>
      </nav>
      <section class="panel integration-section" data-service="ldap" v-show="activeService === 'ldap'" aria-labelledby="directory-title">
        <div class="panel-heading"><div><h2 id="directory-title">Active Directory / LDAP</h2><p>{{ t('Вход с учётной записью каталога. Доступ определяется первой подходящей группой в таблице.') }}</p></div><span class="integration-state" :class="{ enabled: config.ldap.enabled }">{{ config.ldap.enabled ? t('Включён') : t('Отключён') }}</span></div>
        <fieldset :disabled="busy || !canWrite">
          <div v-if="canWrite" class="wizard">
            <button type="button" class="quiet" @click="step = step ? 0 : 1">{{ t(step ? 'Все поля' : 'Мастер подключения') }}</button>
            <template v-if="step">
              <button v-for="(title, index) in stages" :key="title" type="button" :aria-current="step === index+1 ? 'step' : undefined" @click="step = index+1">{{ index+1 }} · {{ t(title) }}</button>
            </template>
          </div>
          <div v-show="!step || step === 1" data-step="1">
          <div class="integration-grid">
            <label>{{ t('Тип каталога') }}<select v-model="config.ldap.directory_type" @change="directoryType"><option value="active_directory">Active Directory</option><option value="ldap">LDAP</option></select></label>
            <label>{{ t('Сервер каталога') }}<input v-model.trim="config.ldap.host" autocomplete="off" maxlength="253" placeholder="dc.corp.example" :required="config.ldap.enabled"></label>
            <label>{{ t('Защита соединения') }}<select v-model="config.ldap.tls" @change="changeTls"><option value="ldaps">LDAPS</option><option value="starttls">StartTLS</option><option value="ldap">{{ t('LDAP без шифрования') }}</option></select></label>
            <label>{{ t('Порт') }}<input v-model.number="config.ldap.port" type="number" min="1" max="65535" required></label>
            <p v-if="config.ldap.tls === 'ldap'" class="wide notice" role="alert">{{ t('Пароли сервисной учётной записи и пользователей передаются открытым текстом. Используйте этот режим только через защищённый туннель.') }}</p>
            <div class="wide backup-controllers">
              <div v-for="(_, i) in config.ldap.backup_hosts" :key="i" class="controller-row">
                <label>{{ t('Резервный контроллер') }} {{ i+1 }}<input v-model.trim="config.ldap.backup_hosts[i]" maxlength="253" required placeholder="dc2.corp.example"></label>
                <button v-if="canWrite" type="button" class="quiet" @click="config.ldap.backup_hosts.splice(i, 1)">{{ t('Удалить') }}</button>
              </div>
              <button v-if="canWrite && config.ldap.backup_hosts.length < 2" type="button" class="quiet" @click="config.ldap.backup_hosts.push('')">{{ t('Добавить резервный контроллер') }}</button>
            </div>
            <div v-if="step && config.ldap.directory_type === 'active_directory'" class="wide lookup">
              <label>{{ t('Домен AD') }}<input v-model.trim="domain" maxlength="253" placeholder="corp.example"></label>
              <button type="button" :disabled="!suggestedBase" @click="config.ldap.base_dn = suggestedBase">{{ t('Заполнить базовый DN') }}</button>
            </div>
            <label>{{ t('Базовый DN') }}<input v-model.trim="config.ldap.base_dn" maxlength="1024" placeholder="DC=corp,DC=example" :required="config.ldap.enabled"></label>
            <label>{{ t(config.ldap.directory_type === 'active_directory' ? 'Сервисная запись (DN или user@domain)' : 'DN сервисной учётной записи') }}<input v-model.trim="config.ldap.bind_dn" autocomplete="off" maxlength="1024" placeholder="CN=dns-reader,OU=Services,DC=corp,DC=example" :required="config.ldap.enabled"></label>
            <div class="secret-field"><label>{{ t('Пароль сервисной учётной записи') }}<input v-model="secret" type="password" autocomplete="new-password" maxlength="1024" :disabled="clearSecret" :placeholder="config.ldap.password_set && !clearSecret ? 'Пароль сохранён — оставьте поле пустым' : 'Введите пароль'" :required="config.ldap.enabled && !config.ldap.password_set"></label><label v-if="config.ldap.password_set" class="check"><input v-model="clearSecret" type="checkbox" :disabled="config.ldap.enabled" @change="secret = ''">{{ t('Удалить сохранённый пароль') }}</label><small v-if="config.ldap.password_set">{{ t('Пустое поле сохраняет текущий пароль. Для удаления сначала отключите вход через каталог.') }}</small></div>
            <div class="secret-field"><label>{{ t('Атрибут имени пользователя') }}<input v-model.trim="config.ldap.username_attribute" pattern="[a-zA-Z][a-zA-Z0-9\-]{0,63}" required></label><small>{{ t('Например, sAMAccountName для AD или uid для LDAP.') }}</small></div>
            <label class="wide">{{ t('Фильтр поиска пользователя') }}<input v-model.trim="config.ldap.search_filter" maxlength="2048" required><small>{{ t('Ровно одна переменная {username}. Введённое имя экранируется перед LDAP-поиском.') }}</small></label>
          </div>
          <label v-if="config.ldap.directory_type === 'active_directory'" class="check"><input v-model="config.ldap.nested_groups" type="checkbox">{{ t('Учитывать вложенные группы Active Directory') }}</label>
          <details v-if="config.ldap.tls !== 'ldap'" class="certificate"><summary>{{ t('Сертификат центра сертификации LDAP') }}</summary><label>{{ t('CA в формате PEM') }}<textarea v-model.trim="config.ldap.ca_pem" rows="5" maxlength="100000" spellcheck="false" placeholder="-----BEGIN CERTIFICATE-----"></textarea></label><p>{{ t('При пустом поле используются системные доверенные CA. Имя сервера и сертификат проверяются всегда.') }}</p></details>
          <div class="section-actions"><button v-if="canWrite" type="button" @click="test('ldap')">{{ t('Проверить подключение к каталогу') }}</button><small>{{ t('Проверка использует введённые параметры без сохранения.') }}</small></div>
          <div aria-live="polite"><p v-for="check in checks" :key="check.host" :class="check.ok ? 'success' : 'error'"><strong>{{ check.host }}</strong> · {{ t(check.detail) }}</p></div>
          </div>
          <div v-show="!step || step === 2" data-step="2">
          <div v-if="canWrite" class="lookup">
            <label>{{ t('Поиск группы по имени') }}<input v-model.trim="groupTerm" maxlength="128" autocomplete="off" @keydown.enter.prevent="inspect('groups')"></label>
            <button type="button" :disabled="!groupTerm" @click="inspect('groups')">{{ t('Найти группы') }}</button>
          </div>
          <div v-if="matches" class="results" aria-live="polite">
            <p v-if="!matches.groups.length">{{ t('Группы не найдены.') }}</p>
            <button v-for="dn in matches.groups" :key="dn" type="button" class="quiet" :disabled="mapped(dn) || config.ldap.groups.length >= 64" @click="addGroup(dn)">{{ mapped(dn) ? '✓' : '+' }} {{ dn }}</button>
            <p v-if="matches.more">{{ t('Показаны первые 20 групп. Уточните запрос.') }}</p>
          </div>
          <div class="mapping-heading"><h3>{{ t('Группы и роли') }}</h3><button v-if="canWrite" type="button" :disabled="config.ldap.groups.length >= 64" @click="config.ldap.groups.push({ group_dn: '', role: roles[roles.length - 1]?.id ?? 'read-only' })">{{ t('Добавить группу') }}</button></div>
          <div v-if="config.ldap.groups.length" class="integration-table-wrap"><table class="integration-table mapping-table"><thead><tr><th>{{ t('DN группы · сверху вниз') }}</th><th>{{ t('Роль в панели') }}</th><th :aria-label="t('Действие')"></th></tr></thead><tbody><tr v-for="(group, index) in config.ldap.groups" :key="index"><td><input v-model.trim="group.group_dn" :aria-label="t('DN группы ') + (index + 1)" maxlength="1024" required></td><td><select v-model="group.role" :aria-label="t('Роль группы ') + (index + 1)"><option v-for="role in roles" :key="role.id" :value="role.id">{{ role.name }}</option></select></td><td><div class="row-actions"><button v-if="canWrite" type="button" :disabled="index === 0" :aria-label="t('Поднять группу ') + (index + 1)" @click="config.ldap.groups.splice(index - 1, 0, config.ldap.groups.splice(index, 1)[0]!)">{{ t('Выше') }}</button><button v-if="canWrite" type="button" class="quiet" :aria-label="t('Удалить группу ') + (index + 1)" @click="config.ldap.groups.splice(index, 1)">{{ t('Удалить') }}</button></div></td></tr></tbody></table></div>
          <p v-else class="empty-state">{{ t('Группы не добавлены. Для входа через каталог нужна хотя бы одна группа с ролью.') }}</p>
          <p>{{ t('Пользователь без подходящей группы не получает доступ. Локальные учётные записи и резервный администратор проверяются отдельно.') }}</p>
          </div>
          <div v-show="!step || step === 3" data-step="3">
          <div v-if="canWrite" class="lookup">
            <label>{{ t('Имя пользователя каталога') }}<input v-model.trim="userTerm" maxlength="128" autocomplete="off" @keydown.enter.prevent="inspect('role')"></label>
            <button type="button" :disabled="!userTerm" @click="inspect('role')">{{ t('Проверить роль') }}</button>
          </div>
          <p v-if="canWrite">{{ t('Проверяются правила назначения роли. Пароль и состояние учётной записи не проверяются.') }}</p>
          <p v-if="preview" role="status"><strong>{{ preview.role ? roles.find(r => r.id === preview?.role)?.name ?? preview.role : t('Нет подходящей группы') }}</strong> {{ preview.group_dn }}</p>
          <label class="check"><input v-model="config.ldap.enabled" type="checkbox">{{ t('Разрешить вход через каталог') }}</label>
          </div>
          <div v-if="step" class="section-actions">
            <button v-if="step > 1" type="button" @click="step--">{{ t('Назад') }}</button>
            <button v-if="step < 3" type="button" class="primary" @click="step++">{{ t('Далее') }}</button>
          </div>
        </fieldset>
      </section>

      <section class="panel integration-section" data-service="siem" v-show="activeService === 'siem'" aria-labelledby="siem-title">
        <div class="panel-heading"><div><h2 id="siem-title">SIEM / Syslog</h2><p>{{ t('События DNS, журнал действий и переходы состояния оповещений в RFC 5424 с JSON-содержимым.') }}</p></div><span class="integration-state" :class="{ enabled: config.siem.enabled }">{{ config.siem.enabled ? t('Включён') : t('Отключён') }}</span></div>
        <fieldset :disabled="busy || !canWrite">
          <label class="check"><input v-model="config.siem.enabled" type="checkbox">{{ t('Отправлять события во внешнюю систему') }}</label>
          <div class="integration-grid siem-grid"><label>{{ t('Получатель') }}<input v-model.trim="config.siem.host" maxlength="253" autocomplete="off" placeholder="siem.corp.example" :required="config.siem.enabled"></label><label>{{ t('Транспорт') }}<select v-model="config.siem.transport" @change="changeTransport"><option value="tls">TLS</option><option value="tcp">TCP</option><option value="udp">UDP</option></select></label><label>{{ t('Порт') }}<input v-model.number="config.siem.port" type="number" min="1" max="65535" required></label></div>
          <div class="event-options"><label class="check"><input v-model="config.siem.dns_events" type="checkbox">{{ t('DNS-запросы') }}</label><label class="check"><input v-model="config.siem.audit_events" type="checkbox">{{ t('Действия пользователей') }}</label><label class="check"><input v-model="config.siem.alert_events" type="checkbox">{{ t('Оповещения') }}</label></div>
          <details v-if="config.siem.transport === 'tls'" class="certificate"><summary>{{ t('Сертификат центра сертификации SIEM') }}</summary><label>{{ t('CA в формате PEM') }}<textarea v-model.trim="config.siem.ca_pem" rows="5" maxlength="100000" spellcheck="false" placeholder="-----BEGIN CERTIFICATE-----"></textarea></label><p>{{ t('При пустом поле используются системные доверенные CA. Имя получателя и сертификат проверяются всегда.') }}</p></details>
          <p v-if="config.siem.transport !== 'tls'" class="transport-note">{{ config.siem.transport === 'udp' ? t('UDP не шифрует события и не подтверждает доставку.') : t('TCP передаёт события без шифрования.') }} {{ t('Для защищённой передачи выберите TLS.') }}</p>
          <p>{{ t('TCP и TLS используют framing по длине сообщения. При сетевой ошибке очередь повторяет отправку; получатель может увидеть повтор с тем же event_id.') }}</p>
          <div class="section-actions"><button v-if="canWrite" type="button" :disabled="!config.siem.host" @click="test('siem')">{{ t('Отправить тестовое событие') }}</button><small>{{ t('Только тест отправляется сразу, даже если экспорт ещё отключён.') }}</small></div>
        </fieldset>
      </section>
      <section v-if="config.webhook" class="panel integration-section" data-service="webhook" v-show="activeService === 'webhook'" aria-labelledby="webhook-title">
        <div class="panel-heading">
          <div><h2 id="webhook-title">{{ t('Вебхуки') }}</h2><p>{{ t('Подписанные HTTPS-уведомления о действиях пользователей и изменении состояния оповещений.') }}</p></div>
          <span class="integration-state" :class="{ enabled: config.webhook.enabled }">{{ config.webhook.enabled ? t('Включены') : t('Отключены') }}</span>
        </div>
        <fieldset :disabled="busy || !canWrite">
          <label class="check"><input v-model="config.webhook.enabled" type="checkbox">{{ t('Отправлять вебхуки') }}</label>
          <div class="integration-grid">
            <label>{{ t('HTTPS-адрес получателя') }}<input v-model.trim="config.webhook.url" type="url" maxlength="2048" :required="config.webhook.enabled" placeholder="https://hooks.corp.example/dns" spellcheck="false"></label>
            <div class="secret-field">
              <label>{{ t('Секрет подписи') }}<input v-model="webhookSecret" type="password" minlength="16" maxlength="256" autocomplete="new-password" :disabled="clearWebhookSecret" :placeholder="config.webhook.secret_set ? t('Секрет сохранён') : t('Минимум 16 символов')"></label>
              <label v-if="config.webhook.secret_set" class="check"><input v-model="clearWebhookSecret" type="checkbox" @change="webhookSecret = ''">{{ t('Удалить сохранённый секрет') }}</label>
            </div>
          </div>
          <div class="event-options">
            <label class="check"><input v-model="config.webhook.audit_events" type="checkbox">{{ t('Действия пользователей') }}</label>
            <label class="check"><input v-model="config.webhook.alert_events" type="checkbox">{{ t('Оповещения') }}</label>
          </div>
          <label class="check"><input v-model="config.webhook.allow_private_networks" type="checkbox">{{ t('Разрешить получателя во внутренней сети') }}</label>
          <details class="certificate">
            <summary>{{ t('Сертификат центра сертификации получателя') }}</summary>
            <label>{{ t('CA в формате PEM') }}<textarea v-model.trim="config.webhook.ca_pem" rows="5" maxlength="100000" spellcheck="false" placeholder="-----BEGIN CERTIFICATE-----"></textarea></label>
          </details>
        </fieldset>
        <dl v-if="status?.webhook" class="delivery-status">
          <div><dt>{{ t('В очереди') }}</dt><dd>{{ status.webhook.queued }}</dd></div>
          <div><dt>{{ t('Получено подтверждение') }}</dt><dd>{{ status.webhook.sent }}</dd></div>
          <div><dt>{{ t('Пропущено') }}</dt><dd>{{ status.webhook.dropped }}</dd></div>
          <div><dt>{{ t('Последняя доставка') }}</dt><dd>{{ formattedDate(status.webhook.last_sent_at) }}</dd></div>
        </dl>
        <p v-if="status?.webhook?.error" class="error" role="status">{{ t('Доставка не удалась. События в очереди будут отправлены повторно.') }}</p>
        <p v-if="status?.webhook?.last_drop_reason">{{ status.webhook.last_drop_reason === 'destination_changed' ? t('Настройки получателя изменились. События для прежнего получателя пропущены.') : t('Очередь вебхуков заполнена. Часть событий пропущена.') }}</p>
      </section>
      <div v-if="canWrite" class="save-actions draft-bar" :class="{changed}">
        <strong v-if="changed" role="status">{{ t('Есть несохранённые изменения') }}</strong>
        <button type="button" :disabled="busy || loading" @click="leave() && load()">{{ t('Загрузить сохранённые') }}</button><button type="submit" class="primary" :disabled="busy || loading">{{ busy ? t('Выполняем…') : t('Сохранить интеграции') }}</button></div>
    </form>

    <section v-if="status" class="panel integration-section" aria-labelledby="delivery-title"><div class="panel-heading"><div><h2 id="delivery-title">{{ t('Доставка событий') }}</h2><p>{{ t('Очередь ограничена 128 пакетами и 20 МБ. При переполнении новые события учитываются как пропущенные.') }}</p></div><button type="button" :disabled="busy" @click="loadStatus">{{ t('Обновить состояние') }}</button></div><dl class="delivery-status"><div><dt>{{ t('В очереди') }}</dt><dd>{{ status.queue_batches }} {{ t('пакетов ·') }} {{ (status.queue_bytes / 1024).toLocaleString(locale(), { maximumFractionDigits: 1 }) }} {{ t('КБ') }}</dd></div><div><dt>{{ t('Передано в транспорт') }}</dt><dd>{{ status.sent.toLocaleString(locale()) }}</dd></div><div><dt>{{ t('Пропущено') }}</dt><dd :class="{ error: status.dropped > 0 }">{{ status.dropped.toLocaleString(locale()) }}</dd></div><div><dt>{{ t('Последняя отправка') }}</dt><dd>{{ formattedDate(status.siem?.last_sent_at) }}</dd></div></dl><p v-if="status.siem?.error" class="error" role="status">{{ t('Получатель недоступен или отклонил соединение. Пакеты остаются в очереди до следующей попытки.') }}</p><p v-if="status.last_drop_reason">{{ t('Последний пропуск:') }} {{ status.last_drop_reason === 'destination_changed' ? t('изменился получатель; старые пакеты не направляются на новый адрес') : t('очередь заполнена') }}.</p><p v-if="status.capture?.capture_failures" class="error" role="status">{{ t('Сбоев записи очереди:') }} {{ status.capture.capture_failures }}{{ t('; событий в затронутых пакетах:') }} {{ status.capture.capture_failed_events }}{{ t('. Передача в ClickHouse продолжалась. Автоматическая доставка этих событий в SIEM не гарантируется.') }}</p></section>
  </div>
</template>

<style scoped>
.integrations, .integrations form { display: grid; gap: 18px; min-width: 0; }
.integration-section { padding: clamp(18px, 3vw, 28px); }
.panel-heading { align-items: flex-start; }
.panel-heading > div { flex: 1 1 360px; min-width: 0; }
h2 { font-size: 17px; }
h3 { margin: 0; font-size: 14px; }
p, small { color: var(--muted); font-size: 13px; line-height: 1.6; overflow-wrap: anywhere; }
p { margin: 8px 0 0; }
.notice { margin: 0; }
.error { color: var(--error); }
.success { color: var(--ok); }
.integration-state { padding: 5px 10px; border: 1px solid var(--line); border-radius: var(--control-radius); color: var(--muted); font-size: 12px; white-space: nowrap; }
.integration-state.enabled { color: var(--ok); }
fieldset { min-width: 0; border: 0; padding: 0; margin: 0; }
.integration-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 16px 24px; margin: 20px 0; }
.siem-grid { grid-template-columns: minmax(0, 2fr) minmax(120px, 1fr) minmax(90px, .6fr); }
label { display: grid; gap: 6px; min-width: 0; font-size: 13px; }
input, select, textarea { width: 100%; min-width: 0; color: var(--text); }
button, input:not([type='checkbox']), select { min-height: 38px; }
input:not([type='checkbox']), textarea { font-family: var(--mono); font-size: 12px; }
input::placeholder, textarea::placeholder { color: var(--muted); opacity: 1; }
.wizard, .lookup { display: flex; flex-wrap: wrap; gap: 10px; align-items: end; margin: 14px 0; }
.wizard [aria-current] { color: var(--accent); border-color: currentColor; }
.lookup label { flex: 1 1 240px; }
.results { display: grid; gap: 5px; max-height: 280px; overflow: auto; }
.results button { text-align: left; white-space: normal; overflow-wrap: anywhere; justify-content: start; }
.wide { grid-column: 1 / -1; }
.check { display: flex; align-items: center; gap: 10px; min-height: 38px; color: var(--text); }
.check input { flex: 0 0 17px; width: 17px; height: 17px; min-height: 17px; margin: 0; padding: 0; accent-color: var(--accent); }
.secret-field { display: grid; align-content: start; gap: 7px; }
.secret-field small, label small { font-size: 12px; }
.certificate { margin: 16px 0 20px; padding-block: 12px; border-block: 1px solid var(--line); }
.certificate summary { display: list-item; min-height: 38px; padding: 8px 0; color: var(--text); cursor: pointer; font-size: 13px; }
.certificate label { margin-top: 8px; }
.mapping-heading { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; margin: 24px 0 12px; }
.integration-table-wrap { overflow-x: auto; max-width: 100%; }
.integration-table { width: 100%; text-align: left; border-collapse: collapse; font-size: 13px; }
.integration-table :is(th, td) { border-bottom: 1px solid var(--line); padding: 12px 12px 12px 0; font-weight: 400; }
.integration-table th { color: var(--muted); font-size: 12px; }
.integration-table :is(th,td):last-child { padding-right: 0; }
.mapping-table { min-width: 610px; }
.mapping-table td:first-child { width: 50%; }
.row-actions, .event-options, .section-actions, .save-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }
.row-actions { flex-wrap: nowrap; justify-content: flex-end; }
.section-actions { margin-top: 20px; }
.backup-controllers { display: grid; gap: 16px; min-width: 0; }
.backup-controllers > button { justify-self: start; white-space: normal; }
.controller-row { display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: 12px; align-items: end; }
@media (max-width: 480px) {
  .controller-row { grid-template-columns: minmax(0, 1fr); }
  .backup-controllers > button { width: 100%; }
}
.event-options { gap: 12px 28px; margin-bottom: 12px; }
.save-actions { justify-content: flex-end; }
.delivery-status { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 20px; margin: 22px 0 0; font-size: 13px; }
.delivery-status dt { color: var(--muted); font-size: 12px; }
.delivery-status dd { margin: 5px 0 0; overflow-wrap: anywhere; font: 14px/1.5 var(--sans); font-variant-numeric: tabular-nums; }
@media (max-width: 700px) { .integration-grid, .siem-grid { grid-template-columns: minmax(0, 1fr); gap: 16px; } .delivery-status { grid-template-columns: repeat(2, minmax(0, 1fr)); } .save-actions button { flex: 1 1 200px; } }
@media (max-width: 390px) { .delivery-status { grid-template-columns: minmax(0, 1fr); } .section-actions button { width: 100%; } }
</style>
