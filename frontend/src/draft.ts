// Form data is plain JSON. Compare in place so editing a long list does not
// repeatedly serialize the other lists on every keystroke.
export function matchesDraft(a: unknown, b: unknown): boolean {
  if (a === b) return true
  if (!a || !b || typeof a !== 'object' || typeof b !== 'object') return false
  if (Array.isArray(a) || Array.isArray(b)) {
    return Array.isArray(a) && Array.isArray(b) && a.length === b.length &&
      a.every((value, index) => matchesDraft(value, b[index]))
  }
  const keys = Object.keys(a)
  return keys.length === Object.keys(b).length && keys.every(key =>
    Object.hasOwn(b, key) && matchesDraft(Reflect.get(a, key), Reflect.get(b, key)))
}
