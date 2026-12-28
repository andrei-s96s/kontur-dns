import test from 'node:test'
import assert from 'node:assert/strict'
import { matchesDraft } from '../src/draft.ts'

test('DNS draft comparison handles nested edits, ordering and undo', () => {
  const saved = { rules: [{enabled: false}, {enabled: true}], list: 'example.org', ttl: 0 }
  const draft = structuredClone(saved)
  assert.equal(matchesDraft(draft, saved), true)
  draft.rules.reverse()
  assert.equal(matchesDraft(draft, saved), false)
  draft.rules.reverse()
  draft.rules[0].enabled = true
  assert.equal(matchesDraft(draft, saved), false)
  draft.rules[0].enabled = false
  assert.equal(matchesDraft(draft, saved), true)
  draft.list += '\nexample.com'
  assert.equal(matchesDraft(draft, saved), false)
})

test('draft comparison distinguishes absent keys, empty values and types', () => {
  for (const [a,b] of [[null,{}], [[],{}], [false,0], [0,'0'], [{a:1},{b:1}], [[],[null]]]) {
    assert.equal(matchesDraft(a,b),false)
  }
  assert.equal(matchesDraft({a:1,b:2},{b:2,a:1}),true)
})
