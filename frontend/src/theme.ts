export type ConsoleTheme = 'ink' | 'dark' | 'light' | 'black-red' | 'white-red' | 'dark-blue' | 'light-blue'

export const themes: { id: ConsoleTheme; label: string; background: string; page: string; accent: string }[] = [
  { id: 'ink', label: 'Полночь', background: '#121a2c', page: '#090e1c', accent: '#ae9cff' },
  { id: 'dark', label: 'Тёмная зелёная', background: '#171c18', page: '#121613', accent: '#8bd3a0' },
  { id: 'light', label: 'Светлая зелёная', background: '#f8faf6', page: '#f1f3ee', accent: '#17683e' },
  { id: 'black-red', label: 'Чёрная с красным', background: '#0e0e10', page: '#09090b', accent: '#f46969' },
  { id: 'white-red', label: 'Белая с красным', background: '#ffffff', page: '#faf5f5', accent: '#a22439' },
  { id: 'dark-blue', label: 'Тёмная синяя', background: '#131f32', page: '#0d1626', accent: '#94c5ff' },
  { id: 'light-blue', label: 'Светлая синяя', background: '#f7faff', page: '#eef4fc', accent: '#205eaa' },
]

export function savedTheme(): ConsoleTheme {
  try {
    const value = window.localStorage.getItem('dns-console-theme')
    return themes.find(theme => theme.id === value)?.id ?? 'ink'
  } catch {
    return 'ink'
  }
}

export function applyTheme(theme: ConsoleTheme, persist = true) {
  document.documentElement.dataset.theme = theme
  const background = themes.find(option => option.id === theme)?.page ?? themes[0].page
  document.querySelector('meta[name="theme-color"]')?.setAttribute('content', background)
  if (persist) {
    try {
      window.localStorage.setItem('dns-console-theme', theme)
    } catch {
      // The selected theme still applies when browser storage is unavailable.
    }
  }
}
