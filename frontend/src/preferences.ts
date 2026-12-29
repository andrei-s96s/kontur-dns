export function preference<T>(key: string, fallback: T): T {
  try {
    const value = JSON.parse(localStorage.getItem('kontur.ui.' + key) ?? 'null')
    if (Array.isArray(fallback)) return Array.isArray(value) ? value as T : fallback
    return typeof value === typeof fallback ? value as T : fallback
  } catch { return fallback }
}
export function remember(key:string,value:unknown) {
  try { localStorage.setItem('kontur.ui.' + key, JSON.stringify(value)); return true }
  catch { return false }
}
