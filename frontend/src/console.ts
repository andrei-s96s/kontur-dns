import Feedback from './Feedback.vue'
import {ask,notify} from './feedback'
import RangePicker from './RangePicker.vue'
import { preference, remember } from './preferences'
import NoticeCenter from './NoticeCenter.vue'
import { version } from '../package.json'
import './forms.css'
import { matchesDraft } from './draft'
import ProductSign from './ProductSign.vue'
import MetricTrend from './MetricTrend.vue'
import { analyticsRequest } from './analyticsRequest'
import ResponseQuality from './ResponseQuality.vue'
import DashboardNodes from './DashboardNodes.vue'
import { language, locale, t } from './locale'
import LanguagePicker from './LanguagePicker.vue'
import SessionLogout from './SessionLogout.vue'
import { defineComponent, defineAsyncComponent, h, markRaw } from 'vue'
import ThemePicker from './ThemePicker.vue'
import NavIcon from './NavIcon.vue'
import { applyTheme, savedTheme } from './theme'
import { downloadCsv } from './download'
import { confirmNavigation, sessionEnded } from './navigation'
import countryCodes from './countries.json'

const asyncPanel = {
  loadingComponent: () => h('p', { role: 'status', class: 'panel notice' }, t('Загрузка…')),
  errorComponent: () => h('p', { role: 'alert', class: 'panel notice error' },
    t('Не удалось загрузить раздел. Сохраните черновик и обновите страницу.')),
}

interface Bucket {
  start: string
  queries: number
  blocked: number
  cache_hits: number
  cache_known: number
  latency_p95_ms: number | null
  latency_p50_ms: number | null
  latency_p99_ms: number | null
}

interface TrafficReport {
  start: string
  end: string
  bucket_seconds: number
  buckets: Bucket[]
  latency_p95_ms: number | null
  latency_p50_ms: number | null
  latency_p99_ms: number | null
}
interface RankedCount { name: string; count: number; avg_latency_ms?: number | null }
interface RankedClient { name: string; queries: number; blocked: number }
interface RankedBlocked { name: string; blocked: number }
interface DashboardStats {
  query_types: RankedCount[]
  response_codes: RankedCount[]
  upstreams: RankedCount[]
  clients: RankedClient[]
  blocked_clients: RankedBlocked[]
  domains: RankedClient[]
  blocked_domains: RankedBlocked[]
  sources: RankedCount[]
  start: string
  end: string
}

interface Server { address: string; port: number }
interface UpstreamServer extends Server {
  transport?: 'auto' | 'udp' | 'tcp' | 'udp_tcp' | 'udp_tcp_parallel' | 'dot' | 'doh' | 'doq'
  tls_name?: string
  doh_path?: string
  priority?: 'primary' | 'backup'
}
interface UpstreamHealth {
  address: string
  transport: string
  tls_name: string
  doh_path: string
  state: 'healthy' | 'degraded' | 'unavailable'
  latency_ms: number | null
  timeouts: number
  tls_errors: number
  error?: string
}
type DnsMode = 'recursive' | 'forward'
type UpstreamMode = 'balanced' | 'parallel'
interface Forwarding { zone: string; servers: Server[]; recursive: boolean; unsigned_zone: boolean }
interface ZoneRecord { owner: string; kind: 'A' | 'AAAA' | 'CNAME' | 'MX' | 'NS' | 'PTR' | 'SRV' | 'TXT'; content: string; ttl: number }
interface AuthoritativeZone {
  name: string; ttl: number; nameserver: string; responsible: string; serial: number
  refresh: number; retry: number; expire: number; minimum_ttl: number; records: ZoneRecord[]
}
interface Subscription { url: string; enabled: boolean; refresh_hours: number }
interface Category { name: string; domains: string[]; block: boolean; subscription?: Subscription | null }
interface Feed extends Subscription { name: string }
type CategoryDraft = Omit<Category, 'domains'> & { domainsText: string }
interface FeedStatus { error?: string; updated_at?: number; count?: number }
interface GeoStatus { error?: string; updated_at?: number; ipv4_count?: number; ipv6_count?: number }
interface LocalRecord { name: string; address: string; ttl: number }
interface AccessRole { id: string; name: string; description: string; permissions: string[]; system: boolean; assigned_users: number }
interface AccessCapabilities {
  replica?: boolean
  mfa_enrollment_required?: boolean
  user: { id: string; username: string }
  role: { id: string; name: string; system: boolean }
  permissions: string[]
  capabilities: Record<string, boolean>
  password_policy?: SecurityPolicy['password']
}
interface SecurityPolicy {
  mfa_required?: boolean
  password: { min_length: number; require_uppercase: boolean; require_lowercase: boolean; require_digit: boolean; require_symbol: boolean }
  session_ttl_minutes: number
  lockout: { max_failed_attempts: number; lockout_minutes: number }
}
interface DnsRule {
  id?: string
  name: string
  target_type: 'domain' | 'category' | 'any'
  target: string
  source_networks: string[]
  profile_id?: string | null
  qtype: string
  action: 'allow' | 'block' | 'monitor' | 'log_continue'
  enabled: boolean
}
type RuleDraft = Omit<DnsRule, 'source_networks'> & { sourceMode: 'any' | 'networks' | 'profile'; networksText: string }
interface FilterProfile { id: string; name: string }
interface ClientGroup extends FilterProfile { networks: string[]; profile_id: string }
type ClientGroupDraft = Omit<ClientGroup, 'networks'> & { networksText: string }
interface Settings {
  client_transports: { dot: boolean; doh: boolean }
  client_limits: { per_ip: number; per_subnet: number; subnet_prefix: number }
  upstreams: UpstreamServer[]
  single_label_forwarder?: Server | null
  single_label_suffix?: string
  upstream_mode: UpstreamMode
  forwarding: Forwarding[]
  authoritative_zones: AuthoritativeZone[]
  blacklist: string[]
  allowlist: string[]
  temporary_allowlist: {domain: string; expires_at: number}[]
  local_records: LocalRecord[]
  categories: Category[]
  rules?: DnsRule[]
  client_groups?: ClientGroup[]
  filter_profiles?: FilterProfile[]
  feeds: Feed[]
  blocking_enabled: boolean
  blocking_response: "nxdomain" | "refused"
  cache: {
    packet_enabled: boolean
    packet_entries: number
    record_entries: number
    record_ttl: number
    negative_ttl: number
    refresh_on_ttl_perc: number
    serve_stale_seconds: number
    packet_exclusions: string[]
  }
  log_queries: boolean
  geo_blocking: { enabled: boolean; countries: string[] }
  rebinding: { enabled: boolean; trusted_zones: string[] }
  dga: { enabled: boolean; review_threshold: number; block_threshold: number }
}
interface Runtime {
  updated_at?: number
  state: string
  revision: string | null
  attempted_revision: string | null
  error: string | null
  stats: Record<string, number>
  upstream_health?: UpstreamHealth[]
  logs: string[]
  cache_operation?: { id: string; error: string | null }
  client_transports?: { revision: string; dot: string; doh: string; unified?: boolean; rate_limited?: number }
}

type PreviewDecision = {
  expires_at?: number
  action: 'allow' | 'block' | 'monitor'
  source: 'default' | 'rule' | 'exception' | 'local' | 'blocklist' | 'category' | 'service'
  rule_name: string
  matched_targets: string[]
  categories: string[]
  feed_names?: string[]
  client_group: string | null
  rcode: string | null
  logged_rules: string[]
}

type RulePreview = {
  after_expiry?: PreviewDecision
  current: PreviewDecision | null
  current_revision: string | null
  decision: PreviewDecision
  changed: boolean | null
  warnings: { rule_index: number; by_rule_index: number; by_rule_name: string }[]
}

const sections = [
  { id: 'overview', title: 'Обзор', icon: '▤' },
  { id: 'queries', title: 'DNS-запросы', icon: '≡' },
  { id: 'audit', title: 'Действия пользователей', icon: '◫' },
  { id: 'logs', title: 'Журналы', icon: '≡' },
  { id: 'guide', title: 'Документация', icon: '' },
  { id: 'alerts', title: 'Оповещения', icon: '' },
  { id: 'upstreams', title: 'Режим DNS', icon: '' },
  { id: 'rules', title: 'Правила DNS', icon: '≡' },
  { id: 'geo', title: 'Геоблокировка', icon: '◎' },
  { id: 'dga', title: 'Защита от DGA', icon: '⌁' },
  { id: 'forwarding', title: 'Пересылки', icon: '⇄' },
  { id: 'zones', title: 'Свои зоны', icon: '⌂' },
  { id: 'feeds', title: 'Внешние списки', icon: '↻' },
  { id: 'categories', title: 'Категории доменов', icon: '◈' },
  { id: 'records', title: 'Локальные записи', icon: '⌘' },
  { id: 'allowlist', title: 'Исключения блокировки', icon: '✓' },
  { id: 'blacklist', title: 'Список блокировки', icon: '⊘' },
  { id: 'cache', title: 'Кэши', icon: '▱' },
  { id: 'dns-client', title: 'DNS Client', icon: '' },
  { id: 'cluster', title: 'Узлы DNS', icon: '' },
  { id: 'storage', title: 'ClickHouse', icon: '◫' },
  { id: 'backups', title: 'Копии и восстановление', icon: '' },
  { id: 'integrations', title: 'Интеграции', icon: '' },
  { id: 'access', title: 'Доступ и безопасность', icon: '♙' },
]
const dnsSections = ['upstreams', 'rules', 'geo', 'dga', 'forwarding', 'zones', 'blacklist', 'allowlist', 'records', 'categories', 'feeds', 'cache', 'logs']
const permissionOptions = [
  { id: 'dns_read', label: 'Просмотр DNS', description: 'Запросы, правила, категории и состояние резолвера' },
  { id: 'dns_write', label: 'Изменение DNS', description: 'Правила, зоны, пересылки и сетевые настройки' },
  { id: 'cache_flush', label: 'Очистка кэша', description: 'Сброс пакетного и доменного кэша' },
  { id: 'feeds_update', label: 'Обновление списков', description: 'Запуск загрузки внешних списков' },
  { id: 'analytics_read', label: 'Аналитика', description: 'Графики трафика, задержек и блокировок' },
  { id: 'audit_read', label: 'Журнал действий', description: 'Просмотр входов и изменений в панели' },
  { id: 'users_manage', label: 'Пользователи', description: 'Создание и отключение учётных записей' },
  { id: 'roles_manage', label: 'Роли', description: 'Создание ролей и назначение разрешений' },
  { id: 'security_policy_manage', label: 'Безопасность', description: 'Пароли, срок сессии и блокировка входа' },
  { id: 'clickhouse_manage', label: 'Хранилище событий', description: 'Подключение и настройка ClickHouse' },
]
const sectionFromLocation = () => {
  const path = window.location.pathname.replace(/\/$/, '') || '/'
  if (path === '/') return 'overview'
  return sections.find(item => '/' + item.id === path)?.id ?? 'overview'
}
const queryRangeFromLocation = () => window.location.pathname.replace(/\/$/, '') === '/queries'
  ? window.location.search.slice(1) : ''
const sectionPath = (id: string) => id === 'overview' ? '/' : '/' + id
const newServer = () => ({ address: '', port: 53 })

const api = import.meta.env.VITE_API_URL ?? ''
const formatNumber = { format: (value: number) => new Intl.NumberFormat(locale()).format(value) }
const formatTime = { format: (value: Date) => new Intl.DateTimeFormat(locale(), {
  day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit',
}).format(value) }
type ChartPoint = { x: number; y: number }

// A missing observation is a gap, not a measured zero or an interpolated value.
function trace(values: (number | null)[], peak: number, width: number, height: number, inset = 0) {
  const lines: string[] = []
  const fills: string[] = []
  let run: ChartPoint[] = []
  function flush() {
    if (!run.length) return
    const line = smoothPath(run)
    lines.push(run.length === 1 ? line + ' h0.01' : line)
    fills.push(line + ' L ' + run.at(-1)!.x + ',' + height + ' L ' + run[0].x + ',' + height + ' Z')
    run = []
  }
  values.forEach((value, index) => {
    if (value == null) flush()
    else run.push({ x: (index + .5) / values.length * width, y: height - value / peak * (height - inset) })
  })
  flush()
  return { line: lines.join(' '), area: fills.join(' ') }
}

function smoothPath(points: ChartPoint[]) {
  if (!points.length) return ''
  const slopes = points.slice(0, -1).map((point, index) =>
    (points[index + 1].y - point.y) / (points[index + 1].x - point.x))
  const tangents = points.map((_, index) => index === 0 ? slopes[0]
    : index === points.length - 1 ? slopes.at(-1)!
      : slopes[index - 1] * slopes[index] <= 0 ? 0 : (slopes[index - 1] + slopes[index]) / 2)
  for (let index = 0; index < slopes.length; index++) {
    const slope = slopes[index]
    if (slope === 0) {
      tangents[index] = 0
      tangents[index + 1] = 0
      continue
    }
    const alpha = tangents[index] / slope
    const beta = tangents[index + 1] / slope
    const magnitude = alpha * alpha + beta * beta
    if (magnitude > 9) {
      const scale = 3 / Math.sqrt(magnitude)
      tangents[index] = scale * alpha * slope
      tangents[index + 1] = scale * beta * slope
    }
  }
  let path = `M ${points[0].x},${points[0].y}`
  for (let index = 0; index < points.length - 1; index++) {
    const current = points[index]
    const next = points[index + 1]
    const step = (next.x - current.x) / 3
    path += ` C ${current.x + step},${current.y + tangents[index] * step}`
    path += ` ${next.x - step},${next.y - tangents[index + 1] * step} ${next.x},${next.y}`
  }
  return path
}

export default defineComponent({
  components: {
    SessionLogout, ProductSign, MetricTrend, ResponseQuality, DashboardNodes,
    Guide: defineAsyncComponent({ loader: () => import('./Guide.vue'), ...asyncPanel }),
    Cluster: defineAsyncComponent({ loader: () => import('./Cluster.vue'), ...asyncPanel }),
    Retention: defineAsyncComponent({ loader: () => import('./Retention.vue'), ...asyncPanel }),
    Journal: defineAsyncComponent({ loader: () => import('./Journal.vue'), ...asyncPanel }),
    LanguagePicker, ThemePicker,
    Backups: defineAsyncComponent({ loader: () => import('./Backups.vue'), ...asyncPanel }),
    Maintenance: defineAsyncComponent({ loader: () => import('./Maintenance.vue'), ...asyncPanel }),
    FullBackup: defineAsyncComponent({ loader: () => import('./FullBackup.vue'), ...asyncPanel }),
    AccountSecurity: defineAsyncComponent({ loader: () => import('./AccountSecurity.vue'), ...asyncPanel }),
    UserSecurity: defineAsyncComponent({ loader: () => import('./UserSecurity.vue'), ...asyncPanel }),
    DnsClient: defineAsyncComponent({ loader: () => import('./DnsClient.vue'), ...asyncPanel }),
    Certificates: defineAsyncComponent({ loader: () => import('./Certificates.vue'), ...asyncPanel }),
    Integrations: defineAsyncComponent({ loader: () => import('./Integrations.vue'), ...asyncPanel }),
    Alerts: defineAsyncComponent({ loader: () => import('./Alerts.vue'), ...asyncPanel }),
    AdZoneDiscovery: defineAsyncComponent({ loader: () => import('./AdZoneDiscovery.vue'), ...asyncPanel }),
    ForwardingCheck: defineAsyncComponent({ loader: () => import('./ForwardingCheck.vue'), ...asyncPanel }),
    NavIcon, NoticeCenter, RangePicker, Feedback,
  },
  data: () => ({
    api,
    sections, version,
    compactRail: preference('compact',false),
    favorites: [] as string[],
    section: sectionFromLocation(),
    activeLocation: window.location.pathname + window.location.search + window.location.hash,
    queryRange: queryRangeFromLocation(),
    forwardingFilter: '',
    theme: savedTheme(),
    settings: null as Settings | null,
    dnsMode: 'recursive' as DnsMode,
    savedRouteSummary: null as { upstreams: number; upstreamMode: UpstreamMode; zones: number; authoritativeZones: number } | null,
    blacklistText: '',
    allowlistText: '',
    exceptionDuration: 3600,
    exceptionClock: Math.floor(Date.now() / 1000),
    wideNav: window.matchMedia('(min-width: 1120px)').matches,
    menuOpen: false,
    dashboardView: 'traffic',

    menuQuery: '',
    foldedGroups: [] as string[],
    trafficMode: 'all' as 'all' | 'blocked',
    packetExclusionsText: '',
    feedStatus: {} as Record<string, FeedStatus>,
    refreshingFeeds: {} as Record<string, boolean>,
    geoStatus: {} as Record<string, GeoStatus>,
    geoCountryDraft: '',
    countryCodes,
    categoryDrafts: [] as CategoryDraft[],
    ruleDrafts: [] as RuleDraft[],
    groupDrafts: [] as ClientGroupDraft[],
    profileDrafts: [] as FilterProfile[],
    rebindingZonesText: '',
    previewDomain: '' as string,
    previewClient: '127.0.0.1' as string,
    previewType: 'A' as string,
    previewBusy: false,
    previewError: '' as string,
    previewResult: null as RulePreview | null,
    previewResultFor: '',
    setupRevision: '',
    savedDns: null as { settings: Settings; revision: string } | null,
    savedSections: {} as Record<string, unknown>,
    backupView: 'full',
    storageView: 'connection',
    runtime: null as Runtime | null,
    runtimeQps: null as number | null,
    lastQpsSample: null as { count: number; time: number; revision: string | null } | null,
    qpsHistory: [] as { time: number; rate: number }[],
    dnsMessage: '',
    dnsError: '',
    savingDns: false,
    canWrite: false,
    canManageUsers: false,
    canManageClickhouse: false,
    connectionRevision: 0,
    accessReady: false,
    capabilitiesError: '',
    currentUserId: '',
    currentUsername: '',
    currentRole: '',
    accessTab: new URLSearchParams(window.location.search).has('setup_2fa') ? 'signin' : 'profile',
    accessCapabilities: null as AccessCapabilities | null,
    accessRoles: [] as AccessRole[],
    permissionOptions,
    securityPolicy: null as SecurityPolicy | null,
    accessLoading: false,
    accessSaving: false,
    accessError: '',
    accessMessage: '',
    roleDraft: { id: '', name: '', description: '', permissions: [] as string[] },
    profileMfaEnabled: false,
    profileMfaKnown: false,
    profileDirectoryManaged: false,
    profileDraft: { username: '', current_password: '', code: '', new_password: '', confirm_password: '', full_name: '', phone: '', office: '', position: '', email: '' },
    users: [] as Array<{ id: string; username: string; role: string; active: boolean; bootstrap?: boolean; directory_managed?: boolean; mfa_enabled?: boolean; auth_source?: string; created_at?: string | null; last_login?: string | null; full_name?: string; phone?: string; office?: string; position?: string; email?: string }>,
    userProfileDrafts: {} as Record<string, { full_name: string; phone: string; office: string; position: string; email: string }>,
    usersLoading: false,
    usersSaving: false,
    userError: '',
    userMessage: '',
    newUser: { username: '', password: '', role: 'read-only', full_name: '', phone: '', office: '', position: '', email: '' },
    passwordDrafts: {} as Record<string, string>,
    userRoleLabels: { administrator: 'Администратор', operator: 'Оператор', 'read-only': 'Только просмотр' } as Record<string, string>,
    cacheDomain: '',
    flushingCache: false,
    cacheMessage: '',
    cacheError: '',
    poll: undefined as number | undefined,
    logFilter: '',
    blockedPage: window.location.pathname === '/blocked',
    hours: '24',
    fixedRange: null as null | {end:number;span:number},
    comparing: false,
    previous: null as TrafficReport | null,
    compareFailed: false,
    dragStart: -1, dragEnd: -1,
    expanded: false,
    loading: false,
    message: '',
    report: null as TrafficReport | null,
    dashboardStats: null as DashboardStats | null,
    dashboardError: false,
    dashboardRequest: 0,
    analyticsController: null as AbortController | null,
    reportHours: '',
    reportStale: false,
    dashboardHours: "",
    selectedBucket: null as string | null,
    storage: { host: '', port: 8443, username: '', password: '', secure: true, database: 'dns_security',
      reader_username: '', reader_password: '', writer_username: '', writer_password: '' },
    setupMessage: '',
    storageLoading: false,
    storageLoaded: false,
    saving: false,
  }),
  computed: {
    pinned() {
      return this.allGroups.flatMap(group => group.items).filter(item => this.favorites.includes(item.id))
    },
    language() { return language.value },
    currentGroup() {
      return this.allGroups.find(group => group.items.some(item => item.id === this.section))
    },
    currentTitle() {
      return t(sections.find(item => item.id === this.section)?.title ?? 'Обзор')
    },
    profilePasswordRequired() {
      return this.profileDraft.username !== this.currentUsername || !!this.profileDraft.new_password
    },
    menuGroups() {
      const query = this.menuQuery.trim().toLowerCase()
      return this.allGroups.map(group => ({ ...group, items: group.items.filter(item =>
        [item.title, item.id, group.title].some(text => text.toLowerCase().includes(query)))
      })).filter(group => group.items.length)
    },
    allGroups() {
      const groups = [
        { id: 'watch', title: 'Наблюдение', ids: ['overview', 'queries', 'alerts', 'logs'] },
        { id: 'dns', title: 'DNS', ids: ['upstreams', 'forwarding', 'zones', 'records', 'cache', 'dns-client'] },
        { id: 'policy', title: 'Защита', ids: ['rules', 'blacklist', 'allowlist', 'categories', 'feeds', 'geo', 'dga'] },
        { id: 'system', title: 'Система', ids: ['cluster', 'access', 'audit', 'backups', 'integrations', 'storage'] },
        { id: 'help', title: 'Справка', ids: ['guide'] },
      ]

      return groups.map(group => ({
        ...group, title: t(group.title), items: group.ids.map(id => sections.find(item => item.id === id)!)
          .filter(item => this.canViewSection(item.id)
).map(item => ({ ...item, title: t(item.title) })),
      })).filter(group => group.items.length)
    },
    canReadDns() {
      return this.accessCapabilities?.capabilities.dns_read === true
    },
    enrollmentOnly() {
      return this.accessCapabilities?.mfa_enrollment_required === true
    },
    canReadAudit() {
      return this.accessCapabilities?.capabilities.audit_read === true
    },
    canReadAnalytics() {
      return this.accessCapabilities?.capabilities.analytics_read === true
    },
    sectionAllowed() {
      return this.canViewSection(this.section)
    },
    canManageFullBackup() {
      const permissions = this.accessCapabilities?.capabilities
      return !!(permissions?.users_manage && permissions.roles_manage && permissions.security_policy_manage)
    },
    canManageRoles() {
      return !this.accessCapabilities?.replica && this.accessCapabilities?.capabilities.roles_manage === true
    },
    canManageSecurityPolicy() {
      return !this.accessCapabilities?.replica && this.accessCapabilities?.capabilities.security_policy_manage === true
    },
    canFlushCache() {
      return this.accessCapabilities?.capabilities.cache_flush === true
    },
    canRefreshFeeds() {
      return !this.accessCapabilities?.replica && this.accessCapabilities?.capabilities.feeds_update === true
    },
    refreshableLists(): Array<{ name: string; url: string; enabled: boolean }> {
      if (this.section === 'feeds') return this.settings?.feeds ?? []
      if (this.section === 'categories') return this.categoryDrafts.flatMap(group => group.subscription
        ? [{ name: group.name, ...group.subscription }] : [])
      return []
    },
    visibleAccessTabs() {
      if (this.enrollmentOnly) return [{ id: 'signin', title: 'Настройка 2FA' }]
      const tabs: Array<{ id: string; title: string }> = [{ id: 'profile', title: 'Моя учётная запись' }, { id: 'signin', title: 'Вход и сессии' }]
      if (this.accessCapabilities?.capabilities.users_manage) tabs.push({ id: 'users', title: 'Пользователи' })
      if (this.accessCapabilities?.capabilities.roles_manage) tabs.push({ id: 'roles', title: 'Роли' })
      if (this.accessCapabilities?.capabilities.security_policy_manage) tabs.push({ id: 'security', title: 'Безопасность' })
      return tabs
    },
    assignedPermissions() {
      const permissions = this.accessCapabilities?.permissions ?? []
      return this.permissionOptions.filter(item => permissions.includes(item.id))
    },
    managedUserCount() {
      return this.users.filter(user => !user.bootstrap && !user.directory_managed).length
    },
    assignableRoles() {
      return this.accessRoles.filter(role => this.canManageRoles || !this.isPrivilegedRole(role.id))
    },
    draftSections(): Record<string, unknown> {
      const s = this.settings
      if (!s) return {}
      return {
        upstreams: [this.dnsMode, s.upstreams, s.upstream_mode, s.client_limits, s.client_transports],
        forwarding: [s.forwarding, s.single_label_forwarder, s.single_label_suffix],
        zones: s.authoritative_zones, records: s.local_records, feeds: s.feeds,
        rules: [this.ruleDrafts, this.groupDrafts, this.profileDrafts],
        categories: this.categoryDrafts, allowlist: [this.allowlistText, s.temporary_allowlist],
        blacklist: [this.blacklistText, s.blocking_enabled, s.blocking_response, s.rebinding.enabled, this.rebindingZonesText],
        geo: s.geo_blocking, dga: s.dga, logs: s.log_queries,
        cache: [s.cache, this.packetExclusionsText],
      }
    },
    editedSections(): string[] {
      if (!this.savedDns || !this.canWrite) return []
      return dnsSections.filter(id => !matchesDraft(this.draftSections[id], this.savedSections[id]))
        .map(id => t(sections.find(item => item.id === id)!.title))
    },
    showsDnsForm() {
      return this.canReadDns && dnsSections.includes(this.section)
    },
    visibleLogs() {
      const term = this.logFilter.trim().toLowerCase()
      return (this.runtime?.logs ?? []).filter(line => line.toLowerCase().includes(term)).slice().reverse()
    },
    runtimeLabel() {
      if (this.runtime?.state === 'error') return 'Ошибка конфигурации DNS'
      if (this.runtime?.state === 'running') return 'DNS-сервис доступен'
      if (this.runtime?.state === 'offline') return 'DNS-сервис недоступен'
      return 'Проверка доступности DNS'
    },
    runtimeRateLabel() {
      if (this.runtime?.state !== 'running' || this.runtimeQps === null) return ''
      return `${this.runtimeQps.toLocaleString(locale(), { maximumFractionDigits: 1 })} ${t('запр./с')}`
    },
    peakQps() {
      return Math.max(0, ...this.qpsHistory.map(sample => sample.rate))
    },
    qpsLine() {
      const end = this.qpsHistory.at(-1)?.time
      if (end == null || this.qpsHistory.length < 2) return ''
      const peak = this.peakQps || 1
      return this.qpsHistory.map((sample, index) => {
        const x = 120 - (end - sample.time) * 2
        const y = 39 - sample.rate / peak * 36
        return (index ? 'L' : 'M') + x + ' ' + y
      }).join(' ')
    },
    comparison() {
      if (!this.previous) return []
      const rows=this.previous.buckets
      const previousCount=rows.reduce((sum,row)=>sum+row.queries,0)
      const previousBlocked=rows.reduce((sum,row)=>sum+row.blocked,0)
      const delta=(a:number,b:number)=>b ? ((a-b)>0?'+':'')+this.number(Number(((a-b)*100/b).toFixed(1)))+'%' : this.number(a)+' / 0'
      return [t('Запросы')+' '+delta(this.totals.queries,previousCount), t('Блокировки')+' '+delta(this.totals.blocked,previousBlocked)]
    },
    totals() {
      const buckets = this.report?.buckets ?? []
      return {
        queries: buckets.reduce((sum, row) => sum + row.queries, 0),
        blocked: buckets.reduce((sum, row) => sum + row.blocked, 0),
        cacheHits: buckets.reduce((sum, row) => sum + row.cache_hits, 0),
        cacheKnown: buckets.reduce((sum, row) => sum + row.cache_known, 0),
      }
    },
    midTicks() {
      if (!this.report) return []
      const start = Date.parse(this.report.start)
      const range = Date.parse(this.report.end) - start
      return [1, 2, 3].map(i => new Date(start + range * i / 4).toISOString())
    },
    chartTicks() {
      const peak = Math.max(1, ...this.report?.buckets.map(row => this.trafficMode === 'blocked' ? row.blocked : row.queries) ?? [])
      const step = Math.ceil(peak / 4)
      return [step * 4, step * 3, step * 2, step, 0]
    },
    latencyPeak() {
      return Math.ceil(Math.max(1, ...this.report?.buckets.map(row => row.latency_p95_ms ?? 0) ?? []))
    },
    maxClientRank(): number {
      return Math.max(1, ...this.dashboardStats?.clients.map(row => row.queries) ?? [])
    },
    maxBlockedClientRank(): number {
      return Math.max(1, ...this.dashboardStats?.blocked_clients.map(row => row.blocked) ?? [])
    },
    maxDomainRank(): number {
      return Math.max(1, ...this.dashboardStats?.domains.map(row => row.queries) ?? [])
    },
    maxBlockedDomainRank(): number {
      return Math.max(1, ...this.dashboardStats?.blocked_domains.map(row => row.blocked) ?? [])
    },
    qualityRows(): RankedCount[] {
      return this.dashboardHours === this.hours ? this.dashboardStats?.response_codes ?? [] : []
    },
    maxResponseCodeRank(): number {
      return Math.max(1, ...this.dashboardStats?.response_codes.map(row => row.count) ?? [])
    },
    maxUpstreamRank(): number {
      return Math.max(1, ...this.dashboardStats?.upstreams.map(row => row.count) ?? [])
    },
    trafficPaths() {
      const buckets = this.report?.buckets ?? []
      const points = (blocked: boolean) => buckets.map((row, index) => ({
        x: (index + .5) / buckets.length * 240,
        y: 100 - (blocked ? row.blocked : row.queries) / this.chartTicks[0] * 100,
      }))
      const total = points(this.trafficMode === 'blocked')
      const blocked = points(true)
      const totalPath = smoothPath(total)
      return {
        total: totalPath,
        blocked: smoothPath(blocked),
        area: total.length ? `${totalPath} L ${total.at(-1)!.x},100 L ${total[0].x},100 Z` : '',
      }
    },
    latencyPath() {
      const buckets = this.report?.buckets ?? []
      return trace(buckets.map(row => row.latency_p95_ms), this.latencyPeak, 240, 100)
    },
    previewRequest(): string {
      if (!this.settings) return ''
      return JSON.stringify({
        settings: { ...this.settings, ...this.dnsPolicyDraft() },
        query: { name: this.previewDomain.trim(), qtype: this.previewType, client_ip: this.previewClient.trim() },
      })
    },
    visibleRulePreview(): RulePreview | null {
      if ([this.previewResult?.decision, this.previewResult?.current].some(d => d?.expires_at && d.expires_at <= this.exceptionClock)) return null
      return this.previewResult && this.previewResultFor === this.previewRequest ? this.previewResult : null
    },
    highlightedBucket() {
      const buckets = this.report?.buckets ?? []
      return buckets.find(row => row.start === this.selectedBucket)
        ?? buckets.findLast(row => row.queries > 0)
        ?? null
    },
  },
  watch: {
    currentTitle: {
      immediate: true,
      handler(title: string) {
        if (!this.blockedPage) document.title = title + ' · ' + t('Контур DNS')
      },
    },
    currentUsername(name: string) {
      this.favorites = preference('favorites.' + name, [] as string[])
      this.foldedGroups = preference('groups.' + name, [] as string[])
      this.revealSection()
    },
    compactRail(value: boolean) { remember('compact',value) },
    section() {
      this.revealSection()
      this.loadPageData()
    },
  },
  mounted() {
    window.matchMedia('(min-width: 1120px)').addEventListener('change', this.resizeNav)
    applyTheme(this.theme, false)
    if (!this.blockedPage) {
      window.addEventListener('popstate', this.onNavigate)
      window.addEventListener('beforeunload', this.warnDraft)
      window.addEventListener('keydown', this.searchShortcut)
      this.migrateLegacyHash()
      this.fetchAccess()
      this.poll = window.setInterval(() => {
        if (document.hidden) return
        this.exceptionClock = Math.floor(Date.now() / 1000)
        this.refreshRuntime()
        this.fetchFeedStatus()
      }, 4000)
    }
  },
  beforeUnmount() {
    window.matchMedia('(min-width: 1120px)').removeEventListener('change', this.resizeNav)
    window.removeEventListener('mouseup',this.finishZoom)
    this.analyticsController?.abort()
    window.removeEventListener('popstate', this.onNavigate)
    window.removeEventListener('beforeunload', this.warnDraft)
    window.removeEventListener('keydown', this.searchShortcut)
    window.clearInterval(this.poll)
  },
  methods: {
    t,
    newServer,
    newUpstream(): UpstreamServer {
      return { ...newServer(), transport: 'auto', priority: 'primary' }
    },
    setUpstreamTransport(server: UpstreamServer, event: Event) {
      const defaults = { dot: 853, doh: 443, doq: 853 }
      const portFor = (mode: UpstreamServer['transport']) =>
        mode === 'dot' || mode === 'doh' || mode === 'doq' ? defaults[mode] : 53
      const next = (event.target as HTMLSelectElement).value as UpstreamServer['transport']
      if (server.port === portFor(server.transport)) server.port = portFor(next)
      server.transport = next
      if (next === 'doh' && !server.doh_path) server.doh_path = '/dns-query'
    },
    upstreamHealth(server: UpstreamServer) {
      if (!this.runtime || this.runtime.revision !== this.setupRevision || this.runtime.state !== 'running') return undefined
      const address = server.address.includes(':') ? `[${server.address}]:${server.port}` : `${server.address}:${server.port}`
      return this.runtime.upstream_health?.find(row => row.address === address &&
        row.transport === (server.transport ?? 'auto') && row.tls_name === (server.tls_name ?? '') &&
        row.doh_path === (server.doh_path ?? '/dns-query'))
    },
    upstreamHealthLabel(health: UpstreamHealth | undefined) {
      if (!health) return 'Нет данных'
      if (health.state === 'healthy') return 'Доступен'
      return health.state === 'degraded' ? 'Частично доступен' : 'Недоступен'
    },
    upstreamHealthError(error: string | undefined) {
      const labels: Record<string, string> = {
        timeout: 'Таймаут', tls: 'Ошибка TLS', dns_response: 'Непригодный ответ DNS', transport: 'Ошибка соединения',
      }
      return labels[error ?? ''] ?? ''
    },
    sectionPath,
    leaveDirectory(event: FocusEvent) {
      const bar = event.currentTarget as HTMLElement
      if (this.menuOpen && event.relatedTarget instanceof Node && !bar.contains(event.relatedTarget)) {
        this.menuOpen = false
        this.menuQuery = ''
      }
    },
    resizeNav(event: MediaQueryListEvent) {
      this.wideNav = event.matches
      this.menuOpen = false
      this.revealSection()
    },
    toggleDirectory() {
      this.menuOpen = !this.menuOpen
      this.menuQuery = ''
      if (this.menuOpen) this.$nextTick(() => (this.$refs.directory as HTMLElement)?.querySelector('input')?.focus())
    },
    clientDnsEndpoint(transport: 'dot' | 'doh') {
      const host = window.location.hostname
      return transport === 'dot' ? host + ':853' : 'https://' + host + ':8443/dns-query'
    },
    clientDnsStatus(transport: 'dot' | 'doh') {
      const ingress = this.runtime?.client_transports
      if (!ingress || ingress.revision !== this.setupRevision) return 'Нет подтверждения от слушателя'
      const labels: Record<string, string> = {
        listening: 'Слушает', disabled: 'Выключен', bind_failed: 'Не удалось открыть порт',
        certificate_unavailable: 'Сертификат недоступен или просрочен',
      }
      return labels[ingress[transport]] ?? 'Состояние неизвестно'
    },
    searchShortcut(event: KeyboardEvent) {
      if (!(event.ctrlKey || event.metaKey) || event.altKey || event.shiftKey || event.code !== 'KeyK'
        || event.defaultPrevented || document.querySelector('dialog[open]')) return
      event.preventDefault()
      if (!this.wideNav) this.menuOpen = true
      else this.compactRail = false
      this.$nextTick(() => {
        const search = this.$refs.sectionSearch as HTMLInputElement
        search.focus()
        search.select()
      })
    },
    focusMenuResult(direction: number, event?: KeyboardEvent) {
      const nav = this.$refs.navigation as HTMLElement
      const links = Array.from(nav.querySelectorAll<HTMLAnchorElement>('a')).filter(a => a.getClientRects().length)
      const index = links.indexOf(event?.target as HTMLAnchorElement)
      const next = index < 0 ? (direction > 0 ? 0 : links.length - 1) : index + direction
      const target = links[next] ?? this.$refs.sectionSearch as HTMLInputElement
      target.focus()
    },
    openMenuSearchResult() {
      if (!this.menuQuery.trim()) return
      const links = (this.$refs.navigation as HTMLElement | undefined)?.querySelectorAll<HTMLAnchorElement>('a')
      Array.from(links ?? []).find(link => link.getClientRects().length)?.click()
    },
    toggleFavorite(id: string) {
      this.favorites = this.favorites.includes(id) ? this.favorites.filter(x=>x!==id) : [...this.favorites,id]
      remember('favorites.' + this.currentUsername,this.favorites)
    },
    toggleGroup(id: string) {
      this.foldedGroups = this.foldedGroups.includes(id)
        ? this.foldedGroups.filter(group => group !== id)
        : [...this.foldedGroups, id]
      remember('groups.' + this.currentUsername,this.foldedGroups)
    },
    revealSection() {
      this.menuQuery = ''
      const group = this.menuGroups.find(group => group.ids.includes(this.section))
      if (this.wideNav) this.$nextTick(() => {
        const nav = this.$refs.navigation as HTMLElement | undefined
        nav?.querySelector('a[aria-current]')?.scrollIntoView({ block: 'nearest' })
      })
      if (group) this.foldedGroups = this.foldedGroups.filter(id => id !== group.id)
    },
    closeMenuFromKeyboard(event: KeyboardEvent) {
      if (this.menuQuery) {
        event.preventDefault()
        this.menuQuery = ''
      }
      if (!this.menuOpen) return
      event.preventDefault()
      this.menuOpen = false
      ;(this.$refs.menuToggle as HTMLButtonElement | undefined)?.focus()
    },
    canViewSection(id: string): boolean {
      if (!this.accessCapabilities) return false
      if (this.enrollmentOnly) return id === 'access'
      if (id === 'access' || id === 'guide') return true
      if (id === 'cluster') return this.canManageFullBackup
      if (id === 'storage') return this.canManageClickhouse
      if (id === 'integrations') return this.canManageSecurityPolicy
      if (id === 'alerts') return this.canReadDns || this.canManageSecurityPolicy
      if (id === 'overview') return this.canReadDns || this.canReadAnalytics
      if (id === 'audit') return this.canReadAudit
      if (id === 'cache') return this.canReadDns || this.canFlushCache
      if (id === 'backups') return this.canReadDns || this.canManageFullBackup
      return this.canReadDns
    },
    onNavigate(event?: PopStateEvent) {
      if (event && !confirmNavigation()) {
        window.history.pushState(null, '', this.activeLocation)
        return
      }
      this.activeLocation = window.location.pathname + window.location.search + window.location.hash
      this.section = sectionFromLocation()
      this.dashboardView = 'traffic'
      this.revealSection()
      this.queryRange = queryRangeFromLocation()
      if (this.section === 'rules') this.consumeRuleQuickAction()
      this.menuOpen = false
      if (this.section === 'access') this.fetchAccessData()
      void this.$nextTick(() => {
        if (this.section === 'guide' && window.location.hash.startsWith('#guide-')) return
        (this.$refs.mainContent as HTMLElement | undefined)?.focus({ preventScroll: true })
        window.scrollTo({ top: 0, behavior: 'instant' })
      })
    },
    migrateLegacyHash() {
      const legacy = window.location.hash.slice(1)
      if (!legacy) return
      const [id, query = ''] = legacy.split('?', 2)
      if (!sections.some(item => item.id === id)) return
      const next = sectionPath(id) + (query ? '?' + query : '')
      window.history.replaceState(null, '', next)
      this.onNavigate()
    },
    navigateInternal(event: MouseEvent) {
      if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return
      const target = event.target as Element | null
      const anchor = target?.closest('a[href]') as HTMLAnchorElement | null
      if (!anchor || anchor.target || anchor.hasAttribute('download')) return
      const url = new URL(anchor.href, window.location.href)
      if (url.origin !== window.location.origin || !sections.some(item => sectionPath(item.id) === (url.pathname.replace(/\/$/, '') || '/'))) return
      if (url.pathname === window.location.pathname && url.hash.startsWith('#guide-')) return
      event.preventDefault()
      anchor.closest<HTMLElement>('[popover]')?.hidePopover()
      const next = url.pathname + url.search + url.hash
      if (next !== window.location.pathname + window.location.search + window.location.hash) {
        if (!confirmNavigation()) return
        window.history.pushState(null, '', next)
        this.onNavigate()
      } else {
        this.menuOpen = false
        this.revealSection()
        ;(this.$refs.mainContent as HTMLElement)?.focus({ preventScroll: true })
        window.scrollTo({ top: 0, behavior: 'instant' })
      }
    },
    intervalLink(bucket: Bucket, blocked = false, latencyGt?: number) {
      if (!this.canReadDns) return undefined
      const start = new Date(bucket.start)
      if (!this.report) return undefined
      const index = this.report.buckets.indexOf(bucket)
      const end = new Date(this.report.buckets[index+1]?.start ?? this.report.end)
      const params = new URLSearchParams({ start: start.toISOString(), end: end.toISOString() })
      if (blocked) params.set('blocked', 'true')
      if (latencyGt != null) params.set('latency_gt', String(latencyGt))
      return '/queries?' + params.toString()
    },
    warnDraft(event: BeforeUnloadEvent) {
      if (sessionEnded || !this.editedSections.length) return
      event.preventDefault()
      event.returnValue = true
    },
    async resetDraft() {
      if (!this.savedDns || this.savingDns || !this.canWrite) return
      if (!await ask(t('Отменить все несохранённые изменения DNS?'))) return
      this.setSnapshot(structuredClone(this.savedDns))
      this.dnsError = this.dnsMessage = this.previewError = ''
      this.previewResult = null
    },
    setSnapshot(snapshot: { settings: Settings; revision: string }) {
      this.savedDns = markRaw(structuredClone(snapshot))
      this.settings = { ...snapshot.settings, temporary_allowlist: snapshot.settings.temporary_allowlist ?? [], rebinding: snapshot.settings.rebinding ?? { enabled: false, trusted_zones: [] }, upstream_mode: snapshot.settings.upstream_mode ?? 'balanced',
        cache: { ...snapshot.settings.cache, serve_stale_seconds: snapshot.settings.cache.serve_stale_seconds ?? 0 },
        client_transports: snapshot.settings.client_transports ?? { dot: false, doh: false },
        client_limits: snapshot.settings.client_limits ?? { per_ip: 0, per_subnet: 0, subnet_prefix: 24 } }
      this.dnsMode = snapshot.settings.upstreams.length ? 'forward' : 'recursive'
      this.savedRouteSummary = {
        upstreams: snapshot.settings.upstreams.length,
        upstreamMode: this.settings.upstream_mode,
        zones: snapshot.settings.forwarding.length,
        authoritativeZones: snapshot.settings.authoritative_zones?.length ?? 0,
      }
      this.blacklistText = snapshot.settings.blacklist.join('\n')
      this.allowlistText = snapshot.settings.allowlist.join('\n')
      this.rebindingZonesText = (snapshot.settings.rebinding?.trusted_zones ?? []).join('\n')
      this.packetExclusionsText = (snapshot.settings.cache.packet_exclusions ?? []).join('\n')
      this.categoryDrafts = snapshot.settings.categories.map(group => ({
        name: group.name, block: group.block, domainsText: group.domains.join('\n'),
        subscription: group.subscription ? { ...group.subscription } : null,
      }))
      this.ruleDrafts = (snapshot.settings.rules ?? []).map(({ source_networks, ...rule }) => ({
        ...rule, sourceMode: rule.profile_id ? 'profile' : source_networks.length ? 'networks' : 'any',
        networksText: source_networks.join('\n'),
      }))
      this.profileDrafts = (snapshot.settings.filter_profiles ?? []).map(profile => ({ ...profile }))
      this.groupDrafts = (snapshot.settings.client_groups ?? []).map(({ networks, ...group }) => ({
        ...group, networksText: networks.join('\n'),
      }))
      this.setupRevision = snapshot.revision
      this.savedSections = markRaw(JSON.parse(JSON.stringify(this.draftSections)))
      if (this.section === 'rules') this.consumeRuleQuickAction()
    },
    exceptionDate(timestamp: number) {
      return new Date(timestamp * 1000).toLocaleString(locale())
    },
    addTemporaryException() {
      if (!this.settings || this.settings.temporary_allowlist.length >= 256) return
      this.settings.temporary_allowlist.push({ domain: '', expires_at: Math.floor(Date.now()/1000) + this.exceptionDuration })
      void this.$nextTick(() => document.querySelector<HTMLInputElement>('.temporary-entry:last-child input')?.focus())
    },
    consumeRuleQuickAction() {
      if (!this.settings || !this.canWrite || this.section !== 'rules') return
      const params = new URLSearchParams(window.location.search)
      const lookup = params.get('simulate')
      if (lookup && lookup.length <= 253) {
        this.previewDomain = lookup
        this.previewType = params.get('qtype') || 'A'
        params.delete('simulate')
        params.delete('qtype')
        window.history.replaceState(null, '', window.location.pathname + (params.size ? '?' + params : ''))
        this.activeLocation = window.location.pathname + window.location.search
        void this.$nextTick(() => document.getElementById('rule-preview-title')?.scrollIntoView({ block: 'center' }))
        return
      }
      const domain = (params.get('new_domain') ?? '').trim().replace(/\.$/, '').toLowerCase()
      const action = params.get('action')
      if (!domain || !['allow', 'block'].includes(action ?? '') || domain.length > 253
          || !domain.split('.').every(label => /^[a-z0-9-]{1,63}$/.test(label))) return
      this.ruleDrafts.push({ name: `${action === 'allow' ? 'Разрешить' : 'Блокировать'} ${domain}`.slice(0, 48),
        target_type: 'domain', target: domain, sourceMode: 'any', networksText: '', qtype: '',
        action: action as 'allow' | 'block', enabled: true })
      params.delete('new_domain'); params.delete('action')
      window.history.replaceState(null, '', window.location.pathname + (params.size ? '?' + params : ''))
      this.activeLocation = window.location.pathname + window.location.search
      this.dnsMessage = 'Черновик правила добавлен. Проверьте параметры и нажмите «Сохранить».'
      this.openNewListEditor()
    },
    async fetchSettings() {
      try {
        const response = await fetch(api + '/api/v1/dns/settings')
        if (!response.ok) throw new Error()
        this.setSnapshot(await response.json())
      } catch {
        this.dnsError = 'Не удалось загрузить настройки DNS.'
      }
    },
    async importCategoryDomains(group: CategoryDraft, event: Event) {
      const input = event.target as HTMLInputElement
      const file = input.files?.[0]
      input.value = ''
      if (!file) return
      this.dnsError = ''
      try {
        if (file.size > 2_000_000) throw new Error('Файл должен быть не больше 2 МБ.')
        const text = await file.text()
        const domains = text.split(/\r?\n/).flatMap(line => {
          const value = line.split('#', 1)[0].trim().replace(/^"|"$/g, '')
          if (!value || /^(domain|домен)$/i.test(value)) return []
          const fields = value.split(/\s+/)
          return fields.length > 1 && /^(?:\d{1,3}\.){3}\d{1,3}$|^[0-9a-f:]*:[0-9a-f:]*$/i.test(fields[0])
            ? fields.slice(1) : [value]
        })
        if (!domains.length) throw new Error('В файле нет доменов.')
        group.domainsText = [...new Set([
          ...group.domainsText.split(/\r?\n/).map(line => line.trim()).filter(Boolean), ...domains,
        ])].join('\n')
      } catch (error) {
        this.dnsError = error instanceof Error ? error.message : 'Не удалось прочитать список доменов.'
      }
    },
    addRule() {
      this.ruleDrafts.push({
        name: '', target_type: 'domain', target: '', sourceMode: 'any', networksText: '',
        qtype: '', action: 'block', enabled: true,
      })
      this.openNewListEditor()
    },
    addFilterProfile() {
      this.profileDrafts.push({ id: crypto.randomUUID(), name: '' })
    },
    addClientGroup() {
      this.groupDrafts.push({ id: crypto.randomUUID(), name: '', networksText: '', profile_id: this.profileDrafts[0].id })
    },
    clientPolicies() {
      return {
        filter_profiles: this.profileDrafts,
        client_groups: this.groupDrafts.map(({ networksText, ...group }) => ({
          ...group, networks: networksText.trim().split(/[\s,]+/).filter(Boolean),
        })),
        rules: this.ruleDrafts.map(({ sourceMode, networksText, ...rule }) => ({
          ...rule,
          profile_id: sourceMode === 'profile' ? (rule.profile_id || '') : null,
          source_networks: sourceMode === 'networks' ? networksText.trim().split(/[\s,]+/).filter(Boolean) : [],
        })),
      }
    },
    dnsPolicyDraft() {
      const domains = (text: string) => text.split(/\r?\n/).map(line => line.trim())
        .filter(line => line && !line.startsWith('#'))
      return {
        categories: this.categoryDrafts.map(group => ({
          name: group.name, block: group.block, subscription: group.subscription ?? null, domains: domains(group.domainsText),
        })),
        ...this.clientPolicies(),
        allowlist: domains(this.allowlistText),
        blacklist: domains(this.blacklistText),
      }
    },
    async previewRules() {
      if (!this.settings || !this.canReadDns || this.previewBusy) return
      this.previewBusy = true
      this.previewError = ''
      this.previewResult = null
      try {
        const body = this.previewRequest
        const response = await fetch(api + '/api/v1/dns/rules/preview', { method: 'POST',
          headers: { 'Content-Type': 'application/json' }, body })
        if (!response.ok) throw new Error(response.status === 422 ? 'Проверьте черновик правил, домен и IP-адрес клиента.' : 'Не удалось проверить правила.')
        this.previewResult = await response.json()
        this.previewResultFor = body
      } catch (error) { this.previewError = error instanceof Error ? error.message : 'Не удалось проверить правила.' }
      finally { this.previewBusy = false }
    },
    addAuthoritativeZone() {
      if (!this.settings || this.settings.authoritative_zones.length >= 64) return
      this.settings.authoritative_zones.push({ name: '', ttl: 300, nameserver: '', responsible: '', serial: Math.floor(Date.now() / 1000), refresh: 604800, retry: 86400, expire: 2419200, minimum_ttl: 604800, records: [] })
      void this.$nextTick(() => {
        const editors = document.querySelectorAll<HTMLDetailsElement>('.auth-zone-editor')
        const editor = editors[editors.length - 1]
        if (!editor) return
        editor.open = true
        editor.querySelector('input')?.focus()
      })
    },
    addForwardingZone() {
      if (!this.settings || this.settings.forwarding.length >= 128) return
      this.forwardingFilter = ''
      this.settings.forwarding.push({ zone: '', recursive: true, unsigned_zone: false, servers: [this.newServer()] })
      void this.$nextTick(() => {
        const rows = document.querySelectorAll<HTMLDetailsElement>('.forward-zone-editor')
        const row = rows[rows.length - 1]
        if (!row) return
        row.open = true
        row.querySelector('input')?.focus()
      })
    },
    matchesForwarding(rule: Forwarding) {
      const filter = this.forwardingFilter.trim().toLowerCase()
      return !filter || rule.zone.toLowerCase().includes(filter) ||
        rule.servers.some(server => server.address.toLowerCase().includes(filter))
    },
    forwardingOverlap(rule: Forwarding) {
      const name = rule.zone.toLowerCase().replace(/\.$/, '')
      const parent = (this.settings?.forwarding ?? []).reduce<Forwarding | undefined>((closest, candidate) => {
        const zone = candidate.zone.toLowerCase().replace(/\.$/, '')
        return zone && name.endsWith('.' + zone) && (!closest || candidate.zone.length > closest.zone.length)
          ? candidate : closest
      }, undefined)
      if (!parent) return ''
      const same = parent.recursive === rule.recursive && parent.unsigned_zone === rule.unsigned_zone &&
        parent.servers.length === rule.servers.length &&
        parent.servers.every((server, index) => server.address === rule.servers[index].address && server.port === rule.servers[index].port)
      return same ? 'Родительская зона ' + parent.zone + ' уже направляет запросы на те же серверы с такими же настройками.'
        : 'Более точное правило. Для подзоны действуют другие настройки, чем для ' + parent.zone + '.'
    },
    addList(kind: 'categories' | 'feeds') {
      if (kind === 'categories') this.categoryDrafts.push({ name: '', domainsText: '', block: false })
      else this.settings?.feeds.push({ name: '', url: '', enabled: true, refresh_hours: 24 })
      this.openNewListEditor()
    },
    openNewListEditor() {
      void this.$nextTick(() => {
        const rows = document.querySelectorAll<HTMLDetailsElement>('.list-editor')
        const row = rows[rows.length - 1]
        if (!row) return
        row.open = true
        row.querySelector('input')?.focus()
      })
    },
    revealInvalidField(event: Event) {
      const field = event.target as HTMLElement
      let row = field.closest('details')
      if (row?.classList.contains('forward-zone-editor') && row.style.display === 'none') {
        this.forwardingFilter = ''
        event.preventDefault()
        void this.$nextTick(() => field.focus())
      }
      while (row) {
        row.open = true
        row = row.parentElement?.closest('details') ?? null
      }
    },
    listStatus(source: Subscription) {
      if (!source.enabled) return 'Выключен'
      const status = this.feedStatus[source.url]
      if (status?.error) return 'Ошибка загрузки'
      if (status?.count != null) return this.number(status.count) + t(' доменов')
      return this.canWrite ? 'Ожидает загрузки' : 'Подписка'
    },
    moveRule(index: number, offset: number) {
      const nextIndex = index + offset
      if (nextIndex < 0 || nextIndex >= this.ruleDrafts.length) return
      const [rule] = this.ruleDrafts.splice(index, 1)
      this.ruleDrafts.splice(nextIndex, 0, rule)
    },
    loadPageData() {
      if (this.section === 'overview' && this.canReadAnalytics && !this.loading) void this.load()
      if (this.section === 'storage' && this.canManageClickhouse && !this.storageLoaded) void this.fetchStorage()
    },
    async fetchStorage() {
      if (this.storageLoading) return
      this.storageLoading = true
      try {
        const response = await fetch(api + '/api/v1/settings/clickhouse')
        if (!response.ok) throw new Error()
        const configured = await response.json()
        this.storageLoaded = true
        if (configured) this.storage = { ...configured, password: '',
          reader_username: configured.reader_username ?? '', reader_password: '',
          writer_username: configured.writer_username ?? '', writer_password: '' }
      } catch {
        this.setupMessage = 'Не удалось загрузить текущие параметры ClickHouse.'
      } finally { this.storageLoading = false }
    },
    async refreshRuntime() {
      if (!this.canReadDns) return
      try {
        const response = await fetch(api + '/api/v1/dns/status', { cache: 'no-store' })
        if (!response.ok) throw new Error()
        const runtime: Runtime = await response.json()
        const count = Number(runtime.stats?.questions)
        const sampleTime = Number(runtime.updated_at)
        const previous = this.lastQpsSample
        if (runtime.state === 'running' && Number.isFinite(count) && Number.isFinite(sampleTime)) {
          if (previous && previous.revision === runtime.revision && sampleTime > previous.time && count >= previous.count) {
            const rate = (count - previous.count) / (sampleTime - previous.time)
            this.runtimeQps = rate
            this.qpsHistory = [...this.qpsHistory.filter(sample => sample.time > sampleTime - 60), { time: sampleTime, rate }]
          } else if (!previous || previous.revision !== runtime.revision || count < previous.count) {
            this.runtimeQps = null
            this.qpsHistory = []
          }
          this.lastQpsSample = { count, time: sampleTime, revision: runtime.revision }
        } else {
          this.lastQpsSample = null
          this.runtimeQps = null
          this.qpsHistory = []
        }
        this.runtime = runtime
      } catch {
        this.runtime = null
        this.lastQpsSample = null
        this.runtimeQps = null
        this.qpsHistory = []
      }
    },
    async fetchFeedStatus() {
      if (!this.accessCapabilities?.capabilities.dns_read || !['feeds', 'categories', 'geo'].includes(this.section)) return
      try {
        if (this.section === 'geo') {
          const response = await fetch(api + '/api/v1/dns/geo-status', { cache: 'no-store' })
          if (response.ok) this.geoStatus = await response.json()
        } else {
          const response = await fetch(api + '/api/v1/dns/feed-status', { cache: 'no-store' })
          if (response.ok) this.feedStatus = await response.json()
        }
      } catch {
        // Keep the last known feed status while reconnecting.
      }
    },
    async refreshFeed(url: string) {
      if (!this.canRefreshFeeds || this.refreshingFeeds[url]) return
      this.refreshingFeeds[url] = true
      this.dnsError = ''
      try {
        const response = await fetch(api + '/api/v1/dns/feed-refresh', {
          method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ url }), cache: 'no-store',
        })
        if (!response.ok) throw new Error('Не удалось обновить список.')
        const status: FeedStatus = await response.json()
        this.feedStatus[url] = status
        if (status.error) this.dnsError = `Список не обновлён: ${status.error}`
      } catch (error) {
        this.dnsError = error instanceof Error ? error.message : 'Не удалось обновить список.'
      } finally {
        this.refreshingFeeds[url] = false
      }
    },
    addGeoCountry() {
      const code = this.geoCountryDraft.toUpperCase()
      if (!this.settings || !this.countryCodes.includes(code) || this.settings.geo_blocking.countries.includes(code)) return
      if (this.settings.geo_blocking.countries.length >= 12) return
      this.settings.geo_blocking.countries.push(code)
      this.geoCountryDraft = ''
    },
    countryName(code: string) {
      return new Intl.DisplayNames([locale()], { type: 'region' }).of(code) ?? code
    },
    async fetchAccess() {
      this.accessReady = false
      this.capabilitiesError = ''
      try {
        const capabilitiesResponse = await fetch(api + '/api/v1/access/capabilities', { cache: 'no-store' })
        if (!capabilitiesResponse.ok) throw new Error(capabilitiesResponse.status === 401
          ? 'Сессия завершена. Войдите в панель повторно.' : 'Не удалось загрузить права доступа. Повторите попытку.')
        const access: AccessCapabilities = await capabilitiesResponse.json()
        this.currentUserId = access.user.id
        this.currentUsername = access.user.username
        this.currentRole = access.role.id
        this.accessCapabilities = access
        this.canManageUsers = !access.replica && access.capabilities.users_manage === true
        this.canManageClickhouse = access.capabilities.clickhouse_manage === true
        this.canWrite = !access.replica && access.capabilities.dns_write === true
        if (access.mfa_enrollment_required) {
          this.accessTab = 'signin'
          this.section = 'access'
          window.history.replaceState(null, '', '/access?setup_2fa=1')
          this.activeLocation = '/access?setup_2fa=1'
        }
      } catch (failure) {
        this.capabilitiesError = failure instanceof Error ? failure.message : 'Не удалось связаться с API.'
        this.accessCapabilities = null
        this.canWrite = false
        this.canManageUsers = false
        this.canManageClickhouse = false
        this.currentUserId = ''
        this.currentUsername = ''
      } finally {
        this.accessReady = true
      }
      if (this.section === 'access') await this.fetchAccessData()
      if (this.canReadDns) {
        if (!this.settings) void this.fetchSettings()
        void this.refreshRuntime()
      }
      this.revealSection()
      this.loadPageData()
    },
    async fetchAccessData() {
      this.accessLoading = true
      this.accessError = ''
      try {
        const response = await fetch(api + '/api/v1/access/capabilities', { cache: 'no-store' })
        if (!response.ok) throw new Error('Не удалось загрузить права доступа.')
        const data: AccessCapabilities = await response.json()
        this.accessCapabilities = data
        this.currentUserId = data.user.id
        this.currentUsername = data.user.username
        this.currentRole = data.role.id
        this.profileDraft.username = data.user.username
        const profile = await fetch(api + '/api/v1/users/me', { cache: 'no-store' })
        if (profile.ok) {
          const user = await profile.json()
          this.profileDirectoryManaged = user.auth_source === 'ldap'
          for (const field of ['full_name', 'phone', 'office', 'position', 'email'] as const) this.profileDraft[field] = user[field] || ''
        }
        await this.fetchProfileSecurity()
        this.canManageUsers = !data.replica && data.capabilities.users_manage === true
        this.canManageClickhouse = data.capabilities.clickhouse_manage === true
        this.canWrite = !data.replica && data.capabilities.dns_write === true
        if (!this.visibleAccessTabs.some(tab => tab.id === this.accessTab)) this.accessTab = this.enrollmentOnly ? 'signin' : 'profile'
        if (this.canManageUsers || this.canManageRoles) await this.fetchRoles()
        if (this.accessTab === 'users' && this.canManageUsers) await this.fetchUsers()
        if (this.accessTab === 'security' && this.canManageSecurityPolicy) await this.fetchSecurityPolicy()
      } catch (error) {
        this.accessError = error instanceof Error ? error.message : 'Не удалось загрузить настройки доступа.'
      } finally {
        this.accessLoading = false
      }
    },
    async fetchProfileSecurity() {
      this.profileMfaKnown = false
      try {
        const response = await fetch(api + '/api/v1/auth/security', { cache: 'no-store' })
        if (!response.ok) return
        this.profileMfaEnabled = (await response.json()).enabled === true
        this.profileMfaKnown = true
      } catch {
        // Contacts remain editable while credential changes require known MFA state.
      }
    },
    roleLabel(id: string) {
      const role = id === this.currentRole && this.accessCapabilities?.role.name
        ? this.accessCapabilities.role
        : this.accessRoles.find(item => item.id === id)
      if (role) return role.system ? t(role.name) : role.name
      return t(this.userRoleLabels[id] ?? id)
    },
    isPrivilegedRole(id: string): boolean {
      const role = this.accessRoles.find(role => role.id === id)
      return !role || role.permissions.some(permission => ['users_manage', 'roles_manage', 'security_policy_manage', 'clickhouse_manage'].includes(permission))
    },
    canEditUser(user: { role: string; directory_managed?: boolean }): boolean {
      return !user.directory_managed && this.canManageUsers && (this.canManageRoles || !this.isPrivilegedRole(user.role))
    },
    canManageUserSecurity(user: { id: string; role: string }): boolean {
      return user.id !== this.currentUserId && this.canManageUsers && (this.canManageRoles || !this.isPrivilegedRole(user.role))
    },
    async completeMfaEnrollment() {
      await this.fetchAccessData()
      if (this.canReadDns) { void this.fetchSettings(); void this.refreshRuntime() }
      this.loadPageData()
    },
    async selectAccessTab(id: string) {
      if (id !== this.accessTab && !confirmNavigation()) return
      this.accessTab = id
      this.accessError = ''
      if (id === 'users' && this.canManageUsers) await this.fetchUsers()
      if (id === 'roles' && this.canManageRoles) await this.fetchRoles()
      if (id === 'security' && this.canManageSecurityPolicy) {
        try { await this.fetchSecurityPolicy() } catch (error) {
          this.accessError = error instanceof Error ? error.message : 'Не удалось загрузить политику безопасности.'
        }
      }
    },
    async fetchRoles() {
      try {
        const response = await fetch(api + '/api/v1/access/roles', { cache: 'no-store' })
        if (!response.ok) throw new Error('Не удалось загрузить роли.')
        const data = await response.json()
        if (!Array.isArray(data.roles)) throw new Error('Не удалось загрузить роли.')
        this.accessRoles = data.roles
      } catch (error) {
        this.accessError = error instanceof Error ? error.message : 'Не удалось загрузить роли.'
      }
    },
    async fetchSecurityPolicy() {
      const response = await fetch(api + '/api/v1/access/security-policy', { cache: 'no-store' })
      if (!response.ok) throw new Error('Не удалось загрузить политику безопасности.')
      this.securityPolicy = await response.json()
    },
    async saveMyProfile() {
      if (this.accessSaving || this.profileDirectoryManaged) return
      if (this.profilePasswordRequired && !this.profileMfaKnown) {
        this.accessError = 'Сначала загрузите состояние двухфакторной защиты. Изменение данных входа пока недоступно.'
        return
      }
      if (this.profilePasswordRequired && !this.profileDraft.current_password) {
        this.accessError = 'Введите текущий пароль для изменения данных входа.'
        return
      }
      if (this.profileDraft.confirm_password && !this.profileDraft.new_password) {
        this.accessError = 'Введите новый пароль или очистите поле подтверждения.'
        return
      }
      if (this.currentUserId === 'bootstrap-admin' && this.profilePasswordRequired
          && (!this.profileDraft.new_password || !this.profileDraft.username.trim())) {
        this.accessError = 'Для перехода со встроенной учётной записи задайте имя пользователя и новый пароль.'
        return
      }
      if (this.profileDraft.new_password && this.profileDraft.new_password !== this.profileDraft.confirm_password) {
        this.accessError = 'Новый пароль и подтверждение не совпадают.'
        return
      }
      if (this.profilePasswordRequired && this.profileMfaEnabled && !this.profileDraft.code.trim()) {
        this.accessError = 'Введите код приложения или резервный код для изменения данных входа.'
        return
      }
      this.accessError = ''
      this.accessMessage = ''
      this.accessSaving = true
      try {
        const body: Record<string, string> = {
          username: this.profileDraft.username,
          full_name: this.profileDraft.full_name, phone: this.profileDraft.phone,
          office: this.profileDraft.office, position: this.profileDraft.position, email: this.profileDraft.email,
        }
        if (this.profilePasswordRequired) body.current_password = this.profileDraft.current_password
        if (this.profilePasswordRequired && this.profileMfaEnabled) body.code = this.profileDraft.code.trim()
        if (this.profileDraft.new_password) body.password = this.profileDraft.new_password
        const response = await fetch(api + '/api/v1/users/me', { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) })
        const result = await response.json().catch(() => ({}))
        if (!response.ok) {
          const detail = String(result.detail || '')
          if (detail.includes('current_password_invalid')) throw new Error('Текущий пароль введён неверно.')
          if (detail.includes('mfa_code_invalid')) throw new Error('Код недействителен или уже использован. Введите следующий код приложения или резервный код.')
          if (detail.includes('mfa_temporarily_locked')) throw new Error('Слишком много неверных кодов. Повторите позже.')
          if (detail.includes('bootstrap_account_is_not_editable')) throw new Error('Сначала создайте личную учётную запись администратора.')
          if (detail === 'password_policy_not_satisfied') throw new Error('Новый пароль не соответствует политике безопасности.')
          throw new Error('Не удалось обновить учётную запись.')
        }
        this.currentUsername = result.username || this.profileDraft.username
        this.profileDraft = { username: this.currentUsername, current_password: '', code: '', new_password: '', confirm_password: '', full_name: result.full_name || '', phone: result.phone || '', office: result.office || '', position: result.position || '', email: result.email || '' }
        this.accessMessage = 'Учётная запись обновлена.'
        await this.fetchAccessData()
      } catch (error) {
        this.accessError = error instanceof Error ? error.message : 'Не удалось обновить учётную запись.'
      } finally {
        this.accessSaving = false
      }
    },
    async saveRole() {
      if (!this.canManageRoles || this.accessSaving) return
      this.accessError = ''
      this.accessMessage = ''
      this.accessSaving = true
      try {
        const editing = !!this.roleDraft.id
        const endpoint = editing ? `/api/v1/access/roles/${encodeURIComponent(this.roleDraft.id)}` : '/api/v1/access/roles'
        const response = await fetch(api + endpoint, { method: editing ? 'PATCH' : 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name: this.roleDraft.name, description: this.roleDraft.description, permissions: this.roleDraft.permissions }) })
        if (!response.ok) {
          const result = await response.json().catch(() => ({}))
          throw new Error(result.detail === 'last_administrator_permissions_required'
            ? 'Нельзя лишить последнего администратора прав управления пользователями и ролями.'
            : 'Не удалось сохранить роль. Проверьте название и выбранные права.')
        }
        this.roleDraft = { id: '', name: '', description: '', permissions: [] }
        this.accessMessage = editing ? 'Роль обновлена.' : 'Роль создана.'
        await this.fetchRoles()
      } catch (error) {
        this.accessError = error instanceof Error ? error.message : 'Не удалось сохранить роль.'
      } finally {
        this.accessSaving = false
      }
    },
    editRole(role: AccessRole) {
      if (role.system) return
      this.roleDraft = { id: role.id, name: role.name, description: role.description, permissions: [...role.permissions] }
      document.querySelector('.role-editor')?.scrollIntoView({ behavior: 'smooth', block: 'start' })
    },
    async deleteRole(role: AccessRole) {
      if (!this.canManageRoles || role.system || this.accessSaving || !await ask(`Удалить роль «${role.name}»? Её больше нельзя будет назначить пользователям.`)) return
      this.accessError = ''
      this.accessSaving = true
      try {
        const response = await fetch(`${api}/api/v1/access/roles/${encodeURIComponent(role.id)}`, { method: 'DELETE' })
        const result = await response.json().catch(() => ({}))
        if (!response.ok) throw new Error(result.detail === 'role_is_assigned' ? 'Нельзя удалить роль, назначенную пользователям.' : 'Не удалось удалить роль.')
        this.accessMessage = 'Роль удалена.'
        await this.fetchRoles()
      } catch (error) {
        this.accessError = error instanceof Error ? error.message : 'Не удалось удалить роль.'
      } finally {
        this.accessSaving = false
      }
    },
    async saveSecurityPolicy() {
      if (!this.canManageSecurityPolicy || !this.securityPolicy || this.accessSaving) return
      this.accessError = ''
      this.accessMessage = ''
      this.accessSaving = true
      try {
        const response = await fetch(api + '/api/v1/access/security-policy', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(this.securityPolicy) })
        if (!response.ok) throw new Error('Не удалось сохранить политику безопасности.')
        this.securityPolicy = await response.json()
        this.accessMessage = 'Политика безопасности сохранена.'
      } catch (error) {
        this.accessError = error instanceof Error ? error.message : 'Не удалось сохранить политику безопасности.'
      } finally {
        this.accessSaving = false
      }
    },
    async fetchUsers() {
      this.usersLoading = true
      this.userError = ''
      try {
        const response = await fetch(api + '/api/v1/users')
        if (!response.ok) throw new Error(response.status === 403 ? 'Управлять пользователями может только администратор.' : 'Не удалось загрузить пользователей.')
        this.users = await response.json()
        for (const user of this.users) {
          this.userProfileDrafts[user.id] = {
            full_name: user.full_name || '', phone: user.phone || '', office: user.office || '',
            position: user.position || '', email: user.email || '',
          }
        }
      } catch (error) {
        this.userError = error instanceof Error ? error.message : 'Не удалось загрузить пользователей.'
      } finally {
        this.usersLoading = false
      }
    },
    async createUser() {
      if (!this.canManageUsers || this.usersSaving) return
      this.userError = ''
      this.userMessage = ''
      this.usersSaving = true
      try {
        const response = await fetch(api + '/api/v1/users', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(this.newUser) })
        if (!response.ok) {
          const body = await response.json().catch(() => ({}))
          throw new Error(body.detail === 'username_already_exists' ? 'Такое имя уже используется.' : body.detail === 'user_limit_reached' ? 'Достигнут предел в 256 пользователей.' : body.detail === 'password_policy_not_satisfied' ? 'Пароль не соответствует политике безопасности.' : 'Не удалось создать пользователя. Проверьте имя и пароль.')
        }
        this.newUser = { username: '', password: '', role: 'read-only', full_name: '', phone: '', office: '', position: '', email: '' }
        this.userMessage = 'Пользователь создан.'
        await this.fetchUsers()
      } catch (error) {
        this.userError = error instanceof Error ? error.message : 'Не удалось создать пользователя.'
      } finally {
        this.usersSaving = false
      }
    },
    updateUserRole(user: { id: string; role: string; active: boolean }, event: Event) {
      const role = (event.target as HTMLSelectElement).value
      return this.patchUser(user, { role })
    },
    toggleUserActive(user: { id: string; role: string; active: boolean }) {
      return this.patchUser(user, { active: !user.active })
    },
    async patchUser(user: { id: string; role: string; active: boolean }, changes: Record<string, unknown>) {
      if (!this.canEditUser(user) || this.usersSaving) return
      this.userError = ''
      this.userMessage = ''
      this.usersSaving = true
      try {
        const response = await fetch(`${api}/api/v1/users/${encodeURIComponent(user.id)}`, { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(changes) })
        if (!response.ok) {
          const body = await response.json().catch(() => ({}))
          const messages: Record<string, string> = { last_administrator_cannot_be_removed: 'Нельзя отключить или понизить последнего активного администратора.', cannot_delete_current_user: 'Нельзя удалить собственную учётную запись.' }
          throw new Error(body.detail === 'password_policy_not_satisfied' ? 'Новый пароль не соответствует политике безопасности.' : messages[body.detail] || 'Не удалось сохранить изменения пользователя.')
        }
        if (user.id === this.currentUserId && ['role', 'username', 'active', 'password'].some(key => key in changes)) {
          window.location.assign('/login?next=' + encodeURIComponent(window.location.pathname + window.location.search))
          return
        }
        this.userMessage = 'Изменения сохранены.'
        if ('password' in changes) this.passwordDrafts[user.id] = ''
        await this.fetchUsers()
      } catch (error) {
        this.userError = error instanceof Error ? error.message : 'Не удалось сохранить изменения.'
      } finally {
        this.usersSaving = false
      }
    },
    async saveUserProfile(user: { id: string; role: string; active: boolean }) {
      const draft = this.userProfileDrafts[user.id]
      if (!draft || this.usersSaving) return
      await this.patchUser(user, { ...draft })
    },
    async deleteUser(user: { id: string; username: string; role: string; bootstrap?: boolean }) {
      if (!this.canEditUser(user) || this.usersSaving || user.bootstrap || !await ask(`Удалить пользователя «${user.username}»? Эта учётная запись потеряет доступ к панели.`)) return
      this.userError = ''
      this.userMessage = ''
      this.usersSaving = true
      try {
        const response = await fetch(`${api}/api/v1/users/${encodeURIComponent(user.id)}`, { method: 'DELETE' })
        if (!response.ok) {
          const body = await response.json().catch(() => ({}))
          throw new Error(body.detail === 'last_administrator_cannot_be_removed' ? 'Нельзя удалить последнего активного администратора.' : 'Не удалось удалить пользователя.')
        }
        this.userMessage = 'Пользователь удалён.'
        await this.fetchUsers()
      } catch (error) {
        this.userError = error instanceof Error ? error.message : 'Не удалось удалить пользователя.'
      } finally {
        this.usersSaving = false
      }
    },
    async saveDns() {
      if (!this.settings || !this.canWrite || this.savingDns) return
      this.dnsError = ''
      this.dnsMessage = ''
      if (this.settings.dga.enabled && this.settings.dga.review_threshold >= this.settings.dga.block_threshold) {
        this.dnsError = 'Порог экспертизы DGA должен быть ниже порога блокировки.'
        return
      }
      const upstreams = this.dnsMode === 'forward' ? this.settings.upstreams : []
      if (this.settings.single_label_forwarder && (this.settings.upstream_mode !== 'parallel' || !upstreams.length)) {
        this.dnsError = 'Для пересылки коротких имён включите параллельные апстримы в разделе «Режим DNS» или отключите пересылку коротких имён.'
        return
      }
      if (upstreams.length && upstreams.every(server => server.priority === 'backup')) {
        this.dnsError = 'Укажите хотя бы один основной апстрим.'
        return
      }
      if (this.dnsMode === 'forward' && (!upstreams.length || upstreams.some(server => !server.address.trim()))) {
        this.dnsError = 'В разделе «Режим DNS» укажите IP-адрес каждого апстрима для пересылки.'
        return
      }
      this.savingDns = true
      try {
        const data = {
          ...this.settings,
          upstreams,
          rebinding: {
            enabled: this.settings.rebinding?.enabled ?? false,
            trusted_zones: this.rebindingZonesText.split(/[\s,]+/).filter(Boolean),
          },
          cache: {
            ...this.settings.cache,
            packet_exclusions: this.packetExclusionsText.split(/\r?\n/).map(line => line.trim())
              .filter(line => line && !line.startsWith('#')),
          },
          ...this.dnsPolicyDraft(),
        }
        const response = await fetch(api + '/api/v1/dns/settings', {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(data),
        })
        const result = await response.json()
        if (!response.ok) {
          if (response.status === 403) {
            this.dnsError = 'Для изменений войдите в панель через HTTPS.'
          } else if (Array.isArray(result.detail)) {
            this.dnsError = result.detail.map((item: { loc: string[]; msg: string }) =>
              item.loc.slice(1).join('.') + ' — ' + item.msg).join(' · ')
          } else {
            this.dnsError = 'Не удалось сохранить настройки DNS.'
          }
          return
        }
        this.setSnapshot(result)
        for (let attempt = 0; attempt < 20; attempt++) {
          await this.refreshRuntime()
          if (this.runtime?.attempted_revision === this.setupRevision && this.runtime.error) {
            this.dnsError = 'PowerDNS отклонил настройки. ' + this.runtime.error
            return
          }
          if (this.runtime?.revision === this.setupRevision && this.runtime.state === 'running') {
            this.dnsMessage = 'Настройки применены.'
            notify(t(this.dnsMessage))
            return
          }
          await new Promise(resolve => setTimeout(resolve, 500))
        }
        this.dnsMessage = 'Настройки сохранены. Резолвер ещё не подтвердил применение.'
      } catch {
        this.dnsError = 'Не удалось связаться с API.'
      } finally {
        this.savingDns = false
      }
    },
    async flushCache() {
      if (!this.canFlushCache) return
      this.cacheMessage = ''
      this.cacheError = ''
      this.flushingCache = true
      try {
        const response = await fetch(api + '/api/v1/dns/cache/flush', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ domain: this.cacheDomain.trim() }),
        })
        if (!response.ok) {
          this.cacheError = response.status === 403 ? 'Для изменений войдите в панель через HTTPS.'
            : response.status === 422 ? 'Укажите действительное доменное имя.'
            : 'Не удалось отправить запрос на очистку.'
          return
        }
        const { id, domain } = await response.json()
        for (let attempt = 0; attempt < 20; attempt++) {
          await this.refreshRuntime()
          const operation = this.runtime?.cache_operation
          if (operation && operation.id === id) {
            if (operation.error) {
              this.cacheError = 'PowerDNS не очистил кэш. ' + operation.error
            } else {
              this.cacheMessage = 'Кэш для ' + domain + ' и поддоменов очищен.'
              this.cacheDomain = ''
            }
            return
          }
          await new Promise(resolve => setTimeout(resolve, 500))
        }
        this.cacheMessage = 'Запрос отправлен. PowerDNS ещё не подтвердил очистку.'
      } catch {
        this.cacheError = 'Не удалось связаться с API.'
      } finally {
        this.flushingCache = false
      }
    },
    number: (value: number) => formatNumber.format(value),
    time(value: string):string {
      if(!this.report || this.report.bucket_seconds>=60)return formatTime.format(new Date(value))
      return new Intl.DateTimeFormat(locale(),{day:'numeric',month:'short',hour:'2-digit',minute:'2-digit',second:'2-digit',
        fractionalSecondDigits:this.report.bucket_seconds%1 ? 3 : undefined}).format(new Date(value))
    },
    donutStyle(kind: 'query_types' | 'sources') {
      const rows = this.dashboardStats?.[kind] ?? []
      const total = rows.reduce((sum, row) => sum + row.count, 0)
      if (!total) return { background: 'var(--line)' }
      const colors = ['var(--chart-1)', 'var(--chart-2)', 'var(--chart-3)', 'var(--chart-4)',
        'var(--chart-5)', 'var(--chart-6)', 'var(--chart-7)', 'var(--chart-8)']
      let start = 0
      const segments = rows.map((row, index) => {
        const end = start + row.count / total * 100
        const segment = `${colors[index % colors.length]} ${start.toFixed(2)}% ${end.toFixed(2)}%`
        start = end
        return segment
      })
      return { background: `conic-gradient(from -90deg, ${segments.join(', ')})` }
    },
    donutTotal(kind: 'query_types' | 'sources') {
      return (this.dashboardStats?.[kind] ?? []).reduce((sum, row) => sum + row.count, 0)
    },
    segmentColor(index: number) {
      return `var(--chart-${index % 8 + 1})`
    },
    dashboardLink(filters: Record<string, string>) {
      const stats = this.dashboardStats
      if (!this.canReadDns || !stats || this.dashboardHours !== this.hours) return undefined
      return '/queries?' + new URLSearchParams({ start: stats.start, end: stats.end, ...filters }).toString()
    },
    domainLink(domain: string, blocked = false) {
      return this.dashboardLink({ domain, ...(blocked ? { blocked: 'true' } : {}) })
    },
    clientLink(client: string, blocked = false) {
      return this.dashboardLink({ client, ...(blocked ? { blocked: 'true' } : {}) })
    },
    upstreamLink(upstream: string) {
      return this.dashboardLink({ source: 'upstream', upstream })
    },
    queryTypeLink(qtype: string) {
      return this.dashboardLink({ qtype })
    },
    sourceLink(source: string) {
      const ids: Record<string, string> = {
        'Пакетный кэш': 'packet-cache',
        'Правило блокировки': 'policy',
        'Внешний DNS': 'upstream',
        'DNS-кэш или локальная запись': 'dns-cache',
      }
      return this.dashboardLink({ source: ids[source] ?? 'other' })
    },
    qualityLink(rcode: string) {
      return this.qualityRows.some(row => row.name === rcode) ? this.responseCodeLink(rcode) : undefined
    },
    codeCount(rcode: string) {
      const row = this.qualityRows.find(item => item.name === rcode)
      return row ? this.number(row.count) : '—'
    },
    responseCodeLink(rcode: string) {
      return this.dashboardLink({ rcode })
    },
    responseCodeTone(rcode: string) {
      if (rcode === 'NOERROR') return 'rcode-success'
      if (rcode === 'SERVFAIL' || rcode === 'NETWORK_ERROR') return 'rcode-error'
      if (rcode === 'NXDOMAIN' || rcode === 'REFUSED') return 'rcode-warning'
      return 'rcode-other'
    },
    showJournalDates(range:{end:number;span:number}) {
      const params = new URLSearchParams(this.queryRange)
      params.set('start',new Date(range.end-Math.round(range.span*1000)).toISOString())
      params.set('end',new Date(range.end).toISOString())
      window.history.pushState(null,'','/queries?'+params.toString())
      this.onNavigate()
    },
    chooseRange(value: {end:number;span:number} | null) {
      this.fixedRange=value
      this.report=null
      this.dashboardStats=null
      void this.load()
    },
    startZoom(index:number,event:MouseEvent) {
      if(event.button!==0 || event.ctrlKey || event.metaKey || this.loading)return
      this.dragStart=this.dragEnd=index
      window.addEventListener('mouseup',this.finishZoom,{once:true})
    },
    finishZoom() {
      const from=Math.min(this.dragStart,this.dragEnd), to=Math.max(this.dragStart,this.dragEnd)
      this.dragStart=this.dragEnd=-1
      if(!this.report || from<0 || from===to || this.section!=='overview')return
      const end=Date.parse(this.report.buckets[to+1]?.start ?? this.report.end)
      const span=(end-Date.parse(this.report.buckets[from].start))/1000
      if(span>=1)this.chooseRange({end,span})
    },
    async toggleChart() {
      const chart=this.$refs.trafficChart as HTMLElement
      if(document.fullscreenElement) await document.exitFullscreen()
      else if(document.fullscreenEnabled) await chart.requestFullscreen().catch(()=>{this.expanded=true})
      else this.expanded=!this.expanded
    },
    async load() {
      if (!this.canReadAnalytics) return
      this.analyticsController?.abort()
      const controller = new AbortController()
      this.analyticsController = controller
      const request = ++this.dashboardRequest
      const hours = this.hours
      const custom=this.fixedRange ? '&until_ms='+this.fixedRange.end+'&span='+this.fixedRange.span : ''
      this.previous=null
      this.compareFailed=false
      if (hours !== this.dashboardHours) this.dashboardStats = null
      if (hours !== this.reportHours) this.report = null
      this.loading = true
      this.message = ''
      this.reportStale = false
      this.dashboardError = false
      this.selectedBucket = null
      const current = () => request === this.dashboardRequest && !controller.signal.aborted
      const traffic = analyticsRequest<TrafficReport>(
        `${api}/api/v1/analytics/traffic?hours=${hours}&source=powerdns${custom}`, controller.signal,
      ).then(async report => {
        if (!current()) return
        if(this.fixedRange && (Date.parse(report.end)!==this.fixedRange.end ||
          Date.parse(report.start)!==this.fixedRange.end-Math.round(this.fixedRange.span*1000))) throw Error('range')
        this.reportHours = hours
        this.report = report
        if(this.comparing) {
          const until=Date.parse(report.start)
          const span=(Date.parse(report.end)-until)/1000
          try {
            const before=await analyticsRequest<TrafficReport>(
              api+'/api/v1/analytics/traffic?source=powerdns&hours='+hours+'&until_ms='+until+'&span='+span,controller.signal)
            if(current() && Math.abs(Date.parse(before.end)-until)<1000) this.previous=before
            else if(current()) this.compareFailed=true
          } catch { if(current()) this.compareFailed=true }
        }
      }).catch(error => {
        if (!current()) return
        if (['401', '403'].includes(error.message)) this.report = null
        if (this.report) this.reportStale = true
        else this.message = error.message === '503'
          ? 'ClickHouse не подключён или временно недоступен.'
          : 'Не удалось загрузить аналитику.'
      })
      const dashboard = analyticsRequest<DashboardStats>(
        `${api}/api/v1/analytics/dashboard?hours=${hours}${custom}`, controller.signal,
      ).then(stats => {
        if (!current()) return
        if(this.fixedRange && (Date.parse(stats.end)!==this.fixedRange.end ||
          Date.parse(stats.start)!==this.fixedRange.end-Math.round(this.fixedRange.span*1000))) throw Error('range')
        this.dashboardHours = hours
        this.dashboardStats = stats
      }).catch(error => {
        if (!current()) return
        if (['401', '403'].includes(error.message)) this.dashboardStats = null
        this.dashboardError = true
      })
      await Promise.all([traffic, dashboard])
      if (current()) this.loading = false
    },
    async saveStorage() {
      if (!this.canManageClickhouse) return
      this.saving = true
      this.setupMessage = ''
      try {
        if ((this.storage.reader_username && !this.storage.reader_password)
            || (this.storage.writer_username && !this.storage.writer_password)) {
          this.setupMessage = 'Для отдельных учётных записей укажите имя и пароль каждой. Сохранённые пароли не показываются.'
          return
        }
        if (Boolean(this.storage.reader_username) !== Boolean(this.storage.writer_username)) {
          this.setupMessage = 'Для раздельного доступа укажите обе учётные записи: чтения и записи.'
          return
        }
        if (this.storage.reader_username && new Set([this.storage.username,
            this.storage.reader_username, this.storage.writer_username]).size !== 3) {
          this.setupMessage = 'Администратор схемы, читатель и писатель должны быть разными пользователями.'
          return
        }
        const payload = { ...this.storage,
          reader_username: this.storage.reader_username || null,
          reader_password: this.storage.reader_username ? this.storage.reader_password : null,
          writer_username: this.storage.writer_username || null,
          writer_password: this.storage.writer_username ? this.storage.writer_password : null }
        const response = await fetch(`${api}/api/v1/settings/clickhouse`, {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload),
        })
        if (response.ok) {
          this.setupMessage = 'Соединение проверено. Схема инициализирована, настройки сохранены.'
          this.connectionRevision++
          this.storage.password = ''
          this.storage.reader_password = ''
          this.storage.writer_password = ''
          this.storageLoaded = true
        } else {
          const { detail } = await response.json()
          const errors: Record<string, string> = {
            pause_delivery_first: 'Сначала приостановите прямую запись в разделе «Узлы DNS».',
            delivery_pending: 'Дождитесь подтверждения начатой передачи перед сменой базы.',
            local_administrator_required: 'Подключение реплики может изменить локальный администратор.',
            invalid_setup_token: 'Для изменений войдите в панель через HTTPS.',
            clickhouse_connection_failed: 'ClickHouse не принял соединение. Проверьте адрес, TLS и учётные данные.',
            clickhouse_initialization_failed: 'Соединение установлено, но схема не создана. Проверьте права пользователя ClickHouse.',
            clickhouse_role_permissions_invalid: 'У отдельных пользователей нет нужных прав SELECT или INSERT на таблицу dns_events.',
            clickhouse_role_connection_failed: 'Не удалось подключиться от имени пользователя чтения или записи.',
          }
          this.setupMessage = typeof detail === 'string' && errors[detail] ||
            'Не удалось сохранить настройки. Проверьте заполненные поля.'
        }
      } catch {
        this.setupMessage = 'API недоступен. Проверьте состояние стенда.'
      } finally {
        this.saving = false
      }
    },
    download() {
      if (!this.report) return
      const rows = this.report.buckets.map(row =>
        [row.start, row.queries, row.blocked, row.cache_hits, row.cache_known,
          row.latency_p50_ms, row.latency_p95_ms, row.latency_p99_ms].join(','),
      )
      const csv = ['start_utc,queries,blocked,cache_hits,cache_known,latency_p50_ms,latency_p95_ms,latency_p99_ms', ...rows].join('\r\n')
      downloadCsv('dns-traffic.csv', csv)
    },
  },
})
