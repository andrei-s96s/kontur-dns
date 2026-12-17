import { test } from 'node:test'
import assert from 'node:assert/strict'
import { analyticsRequest } from '../src/analyticsRequest.ts'

test('dashboard retries transient reads once and respects cancellation', async t => {
  const wait = t.mock.method(globalThis, 'setTimeout', callback => callback())
  let responses = []
  const fetch = t.mock.method(globalThis, 'fetch', async () => {
    const status = responses.shift()
    if (!status) throw new TypeError('offline')
    return Response.json({ ok: true }, { status })
  })
  const controller = new AbortController()
  const read = () => analyticsRequest('/analytics', controller.signal)
  for (const failure of [502, 503, 504, 0]) {
    responses = [failure, 200]
    assert.deepEqual(await read(), { ok: true })
  }
  assert.equal(wait.mock.callCount(), 4)
  for (const status of [401, 403, 400, 500]) {
    responses = [status, 200]
    await assert.rejects(read(), new RegExp(String(status)))
    assert.equal(responses.length, 1)
  }
  responses = [503, 503, 200]
  await assert.rejects(read(), /503/)
  assert.equal(responses.length, 1)
  controller.abort()
  await assert.rejects(read(), { name: 'AbortError' })
  assert.equal(fetch.mock.callCount(), 14)
})
