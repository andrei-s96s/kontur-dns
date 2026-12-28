import { ref, watch } from 'vue'

function storedLanguage(): 'ru' | 'en' {
  try { return localStorage.getItem('kontur-language') === 'en' ? 'en' : 'ru' }
  catch { return 'ru' }
}
export const language = ref(storedLanguage())
watch(language, (value) => {
  document.documentElement.lang = value
  document.title = value === 'en' ? 'Kontur DNS · Security and monitoring' : 'Контур DNS · Защита и мониторинг'
}, { immediate: true, flush: 'sync' })

let english: Record<string, string> = {}
async function loadEnglish() {
  english = (await import('./locale-en')).english
}
export const ready = language.value === 'en' ? loadEnglish() : Promise.resolve()

export async function setLanguage(value: string) {
  if (value !== 'ru' && value !== 'en') return
  if (value === 'en') {
    try { await loadEnglish() }
    catch { window.alert('Не удалось загрузить перевод. Повторите попытку.'); return }
  }
  language.value = value
  try { localStorage.setItem('kontur-language', value) } catch { /* Storage is optional. */ }
}
export function locale() { return language.value === 'en' ? 'en-US' : 'ru-RU' }
export function t(source: string) {
  return language.value === 'en' && Object.hasOwn(english, source) ? english[source] : source
}
