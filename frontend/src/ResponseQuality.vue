<script setup lang="ts">
import { computed } from 'vue'
import { language, locale, t } from './locale'

const props = defineProps<{ rangeLabel?:string; hours: string; link: (code: string) => string | undefined; rows?: { name: string; count: number }[] }>()
const copy = computed(() => language.value === 'en' ? {
  title: 'Response quality', close: 'Close', codes: ['Server failure', 'Request declined', 'Name does not exist'],
  note: 'REFUSED and NXDOMAIN can be expected responses. A dash means the code was not reported.',
} : {
  title: 'Качество ответов', close: 'Закрыть', codes: ['Сбой сервера', 'Отказ в обработке', 'Имя не существует'],
  note: 'REFUSED и NXDOMAIN могут быть штатными ответами. Прочерк означает, что код не попал в сводку.',
})
const codes = ['SERVFAIL', 'REFUSED', 'NXDOMAIN']
const period = computed(() => t(props.hours === '6' ? '6 часов' : props.hours === '168' ? '7 дней' : '24 часа'))
const counts = computed(() => new Map(props.rows?.map(row => [row.name, row.count])))
function amount(code: string) {
  const value = counts.value.get(code)
  return value == null ? '—' : value.toLocaleString(locale())
}
</script>

<template>
  <button type="button" class="quality-trigger" popovertarget="response-quality-popover">{{ copy.title }}</button>
  <section id="response-quality-popover" popover class="panel response-quality" aria-labelledby="response-quality-heading">
    <div class="panel-heading"><h2 id="response-quality-heading">{{ copy.title }}</h2><span>{{ rangeLabel || period }}</span></div>
    <dl>
      <div v-for="(code, i) in codes" :key="code">
        <dt><code>{{ code }}</code><span>{{ copy.codes[i] }}</span></dt>
        <dd><a v-if="link(code)" :href="link(code)" :aria-label="t('Открыть запросы: ') + code">{{ amount(code) }}</a><template v-else>{{ amount(code) }}</template></dd>
      </div>
    </dl>
    <p>{{ copy.note }}</p>
    <button type="button" popovertarget="response-quality-popover" popovertargetaction="hide">{{ copy.close }}</button>
  </section>
</template>

<style scoped>
.response-quality { margin: auto; color: var(--text); width: min(410px, calc(100vw - 24px)); box-sizing: border-box; max-height: calc(100dvh - 24px); overflow: auto; }
.response-quality dd a { color: var(--accent); text-decoration: none; }
.response-quality dd a:is(:hover, :focus-visible) { text-decoration: underline; text-underline-offset: 3px; }
.response-quality .panel-heading { margin-bottom: 8px; }
.panel-heading span { font-size: 13px; color: var(--muted); }
.panel-heading h2 { font: 600 18px/1.35 var(--sans); margin: 0; }
.response-quality::backdrop { background: #0005; }
.response-quality > button { margin-top: 10px; }
.console button.quality-trigger { padding: 4px; min-height: 40px; border: 0; background: transparent; color: var(--accent); font-size: .78rem; line-height: 1.4; text-decoration: underline; }
dl { margin: 6px 0; }
dl > div { display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: 12px; align-items: center; padding: 10px 0; border-bottom: 1px solid var(--line); }
dt { display: grid; gap: 2px; }
dt code { font: 600 14px/1.4 var(--sans); color: var(--text); }
dt span, p { color: var(--muted); font: 400 13px/1.45 var(--sans); }
dd { margin: 0; font: 600 16px/1.4 var(--sans); font-variant-numeric: tabular-nums; white-space: nowrap; }
p { margin: 12px 0 0; }
@media (max-width: 380px) { dd { font-size: 14px; } }
</style>
