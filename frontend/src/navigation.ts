const guards = new Set<() => boolean>()

export function addNavigationGuard(guard: () => boolean) {
  guards.add(guard)
  return () => { guards.delete(guard) }
}

export function confirmNavigation() {
  return [...guards].every(guard => guard())
}

// Only suppress unload prompts after the server has ended this session.
export let sessionEnded = false
export function returnToLogin() {
  sessionEnded = true
  window.location.replace('/login')
}
