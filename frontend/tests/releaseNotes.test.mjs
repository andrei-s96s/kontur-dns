import test from 'node:test'
import assert from 'node:assert/strict'
import {releaseNotes} from '../src/releaseNotes.ts'

test('show changes, skip duplicate headings, install commands and source notes', () => {
  const url = 'https://github.com/andrei-s96s/kontur-dns/blob/v0.8.0/docs/OPERATIONS.md'
  const rows = releaseNotes('## Что нового в v0.8.0\r\n- **[Обслуживание]('+url+').** Копии\n- **DNS**\n  и журнал\n## Установка на Ubuntu\n```bash\ncurl ...\n```\n## Third-party source\ntext')
  assert.equal(rows.length,2)
  assert.deepEqual(rows[0][0], {text:'Обслуживание',strong:true,href:url})
  assert.equal(rows[1].map(x=>x.text).join(''),'DNS и журнал')
})
test('only project links are clickable, installation-only notes are empty', () => {
  const parts = releaseNotes('- [Test](javascript:alert) [other](https://github.com/andrei-s96s/kontur-dns-fake/)')[0]
  assert.ok(parts.every(p=>!p.href))
  assert.deepEqual(releaseNotes('## Установка\n```sh\ncurl foo\n```'),[])
})
