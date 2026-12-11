export type ConsoleTheme = 'dark' | 'light' | 'black-red'

export const themes: { id: ConsoleTheme; label: string; background: string; accent: string }[] = [
  { id: 'dark', label: 'Тёмная зелёная', background: '#171c18', accent: '#8bd3a0' },
  { id: 'light', label: 'Светлая зелёная', background: '#f8faf6', accent: '#17683e' },
  { id: 'black-red', label: 'Чёрная с красным', background: '#0e0e10', accent: '#f46969' },
]

export function savedTheme(): ConsoleTheme {
  try {
    const value = window.localStorage.getItem('dns-console-theme')
    return themes.find(theme => theme.id === value)?.id ?? 'dark'
  } catch {
    return 'dark'
  }
}

export function applyTheme(theme: ConsoleTheme, persist = true) {
  document.documentElement.dataset.theme = theme
  const background = theme === 'black-red' ? '#09090b' : theme === 'light' ? '#f1f3ee' : '#121613'
  document.querySelector('meta[name="theme-color"]')?.setAttribute('content', background)
  if (persist) {
    try {
      window.localStorage.setItem('dns-console-theme', theme)
    } catch {
      // The selected theme still applies when browser storage is unavailable.
    }
  }
}
