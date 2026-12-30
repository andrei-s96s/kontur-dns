// Run from the repository root after building frontend/dist. Only synthetic responses are used.
const { chromium } = require('playwright')
const { resolve } = require('node:path')
const now = Math.floor(Date.now() / 900000) * 900
const stamp = i => new Date((now - 86400 + i * 900) * 1000).toISOString()
const buckets = Array.from({ length: 96 }, (_, i) => {
  const hour = new Date(stamp(i)).getUTCHours() + 3
  const load = Math.exp(-Math.pow((hour - 13) / 5, 4))
  const queries = Math.round(1600 + (9000 + Math.sin(i * .54) * 2300) * load + 800 * Math.sin(i * 2.45) + 300 * Math.cos(i))
  return { start: stamp(i), queries, blocked: Math.round(queries * (.06 + .02 * Math.cos(i * .51))),
    cache_known: queries, cache_hits: Math.round(queries * .79), latency_p95_ms: 9 + 4 * Math.sin(i * .35) + 2 * Math.sin(i * 2) + 7 * load }
})
const total = buckets.reduce((sum, b) => sum + b.queries, 0)
const capabilities = 'dns_read analytics_read audit_read dns_write clickhouse_manage users_manage roles_manage security_policy_manage cache_flush feeds_update'
const fixtures = {
  'access/capabilities': { user: { username: 'operator', id: 'demo' }, role: { id: 'administrator' },
    capabilities: Object.fromEntries(capabilities.split(' ').map(key => [key, true])) },
  'analytics/traffic': { start: stamp(0), end: stamp(96), bucket_seconds: 900, latency_p95_ms: 16.2, buckets },
  'analytics/dashboard': { query_types: [], clients: [], blocked_clients: [], upstreams: [], domains: [], blocked_domains: [], sources: [],
    response_codes: [{name:'NOERROR',count:total-28640}, {name:'NXDOMAIN',count:27510}, {name:'REFUSED',count:1042}, {name:'SERVFAIL',count:88}] },
  'dns/settings': { revision: 'demo', settings: { upstreams: [], forwarding: [], cache: {}, categories: [], rules: [], allowlist: [], blacklist: [], feeds: [] } },
  'dns/status': { stats: { questions: total }, state: 'running', revision: 'demo', updated_at: now },
  'cluster/monitor': { now, nodes: ['master','replica'].map((role,i) => ({ role, id:'node'+i, name:'DNS-0'+(i+1),
    ip:'192.0.2.'+(i+1), seen:now, applied:'demo', local:'demo', source:'demo', samples:[{at:now,running:1}] })) },
}
async function capture() {
  const browser = await chromium.launch(process.env.CHROMIUM ? { executablePath: process.env.CHROMIUM } : {})
  try {
    const page = await browser.newPage({viewport:{width:1500,height:944}, timezoneId:'Europe/Minsk', locale:'ru-RU'})
    const errors = []
    page.on('pageerror', e => errors.push(e.message))
    await page.route('**/*', route => {
      const { origin, pathname } = new URL(route.request().url())
      if (origin !== 'https://demo.invalid') return route.abort()
      if (pathname.startsWith('/api/v1/')) return route.fulfill({json: fixtures[pathname.slice(8)] ?? {}})
      return route.fulfill({path:resolve('frontend/dist', pathname === '/' ? 'index.html' : pathname.slice(1))})
    })
    await page.goto('https://demo.invalid/')
    await page.locator('.plot').first().waitFor({timeout:8000})
    await page.evaluate(() => document.fonts.ready)
    await page.waitForTimeout(1000)
    if (errors.length) throw new Error(errors.join(', '))
    await page.screenshot({path:'docs/images/dashboard.png', animations:'disabled'})
  } finally { await browser.close() }
}
capture().catch(error => { console.error(error); process.exitCode = 1 })
