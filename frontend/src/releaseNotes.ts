// Release descriptions come from GitHub. Render only text, emphasis and project links.
type Part = { text: string; strong: boolean; href?: string }
const project = 'https://github.com/andrei-s96s/kontur-dns/'

function inline(line: string): Part[] {
  const parts: Part[] = []
  let strong = false
  for (const chunk of line.split(/(\*\*|\[[^\]\n]+\]\([^\s)]+\))/)) {
    if (!chunk) continue
    if (chunk === '**') { strong = !strong; continue }
    const link = /^\[([^\]]+)\]\(([^\s)]+)\)$/.exec(chunk)
    const href = link?.[2].startsWith(project) ? link[2] : undefined
    parts.push({ text: (link?.[1] ?? chunk).replaceAll('`', ''), strong, href })
  }
  return parts
}

export function releaseNotes(body: string): Part[][] {
  const items: string[] = []
  let code = false
  for (const raw of body.split(/\r?\n/)) {
    const line = raw.trim()
    if (/^(```|~~~)/.test(line)) { code = !code; continue }
    if (code || !line) continue
    if (/^#{1,6}\s/.test(line)) {
      if (/^#+\s+(Что нового|Изменения|What's new|Release notes)/i.test(line)) continue
      if (items.length || /^#+\s+(Установка|Обновление с |Third-party|Install|Upgrade)/i.test(line)) break
      continue
    }
    if (/^(curl |wget |sudo )/.test(line)) break
    const text = line.replace(/^([-*+] |\d+\. )/, '').trim()
    if (!text) continue
    if (items.length && /^\s+/.test(raw) && text === line) items[items.length - 1] += ' ' + text
    else items.push(text)
  }
  return items.map(inline)
}
