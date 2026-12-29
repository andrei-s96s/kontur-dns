export type ConsoleTheme = 'marine' | 'dark-blue'
export function savedTheme():ConsoleTheme {
  try {
    const old=localStorage.getItem('dns-console-theme') ?? ''
    return ['dark-blue','dark','black-red','ink'].includes(old) ? 'dark-blue' : 'marine'
  } catch { return 'marine' }
}
export function applyTheme(theme:ConsoleTheme,persist=true) {
  document.documentElement.dataset.theme=theme
  document.querySelector('meta[name="theme-color"]')?.setAttribute('content',theme==='marine'?'#f5f7f6':'#0c1517')
  if (persist) {
    try { localStorage.setItem('dns-console-theme',theme) } catch { /* Keep the session choice. */ }
  }
}
