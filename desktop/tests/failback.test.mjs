import assert from 'node:assert/strict'
import test from 'node:test'
import { PriorityRecovery, PROBE_INTERVAL } from '../src/routing.ts'

const provider = (id, extra) => ({ id, sourceId: 'source-' + id, servers: 2, selected: 1, ...extra })
const first = provider(1, { secureDns: true })
const backup = provider(2, { systemDns: true })
const live = { id: 2, port: 3333, selected: 1, source: 'source-2', systemDns: true }
const queue = [first, backup]
const current = () => true
const success = { method: 'https', ms: 175 }
const ok = async () => success
const failed = async () => {
  throw Error('probe_timeout')
}

test('only independent successful HTTPS rounds qualify a provider for return', async () => {
  const policy = new PriorityRecovery()
  const calls = []
  const healthy = async (args) => {
    calls.push(args)
    return success
  }
  const tick = (n, check = healthy) => policy.next(queue, live, check, current, n * PROBE_INTERVAL)
  policy.switched(1, 2, false, 0)
  assert.equal(await tick(0), undefined)
  assert.equal(await tick(1), undefined)
  assert.equal(await tick(1.1), undefined)
  assert.equal(calls.length, 1)
  assert.deepEqual(calls[0], {
    active: { provider: 2, selected: 1, source: 'source-2', port: 3333, system_dns: true },
    candidate: { provider: 1, selected: 1, source: 'source-1', port: 3333, secure_dns: true },
  })
  assert.equal(await tick(2), undefined)
  assert.equal(await tick(3, failed), undefined)
  assert.equal(await tick(4), undefined)
  assert.equal(await tick(5), undefined)
  assert.equal(await tick(6), first)
  // A rejected final swap must earn another full streak.
  assert.equal(await tick(7), undefined)
  assert.equal(await tick(8), undefined)
  assert.equal(await tick(9), first)
})

test('neither a TCP connection nor stale, malformed or missing observations count as recovery', async () => {
  const policy = new PriorityRecovery()
  let time = 0
  const tick = (value = success) =>
    policy.next(queue, live, async () => value, current, (time += PROBE_INTERVAL))
  for (const bad of [null, { method: 'tcp', ms: 5 }, { method: 'https', ms: 0 }, { ms: 1 }]) {
    assert.equal(await tick(), undefined)
    assert.equal(await tick(), undefined)
    assert.equal(await tick(bad), undefined)
  }
  assert.equal(await tick(), undefined)
  assert.equal(await tick(), undefined)
  time += 60 * 60_000
  assert.equal(await tick(), undefined)
  time = 0
  assert.equal(await tick(), undefined)
  assert.equal(await tick(), undefined)
  assert.equal(await tick(), first)
})

test('only usable higher priorities are checked and the first stable one wins', async () => {
  const policy = new PriorityRecovery()
  const candidates = [
    provider(3, { paused: true }),
    provider(4, { sourceId: undefined }),
    provider(5, { servers: 0 }),
    provider(6, { sourceId: live.source }),
    first,
    provider(7),
    backup,
    provider(8),
  ]
  const checks = []
  const check = async ({ candidate }) => {
    checks.push(candidate.provider)
    return success
  }
  const tick = (n) => policy.next(candidates, live, check, current, n * PROBE_INTERVAL)
  assert.equal(await tick(1), undefined)
  assert.equal(await tick(2), undefined)
  assert.equal(await tick(3), first)
  assert.deepEqual(checks, [1, 7, 1, 7, 1])
  await policy.next([backup, first], live, check, current, 4 * PROBE_INTERVAL)
  await policy.next(candidates, { ...live, selected: 0 }, check, current, 5 * PROBE_INTERVAL)
  assert.equal(checks.length, 5)
})

test('rotating a bounded batch reaches lower reserves even when earlier providers fail', async () => {
  const policy = new PriorityRecovery()
  const candidates = [...Array.from({ length: 10 }, (_, i) => provider(10 + i)), backup]
  const checked = []
  const attempts = []
  for (let i = 0; i < 6; i++) {
    const batch = []
    const winner = await policy.next(
      candidates,
      live,
      async ({ candidate }) => {
        batch.push(candidate.provider)
        return candidate.provider === 19 ? success : failed()
      },
      current,
      i * PROBE_INTERVAL,
    )
    assert.ok(batch.length <= 3)
    checked.push(...batch)
    attempts.push(winner?.id)
  }
  assert.deepEqual(
    [...new Set(checked)].sort((a, b) => a - b),
    candidates.slice(0, -1).map((p) => p.id),
  )
  assert.deepEqual(attempts, [undefined, undefined, undefined, undefined, undefined, 19])
})

test('rapid relapses get 15, 30 and at most 60 minutes off, then require a fresh streak', async () => {
  const policy = new PriorityRecovery()
  let at = 0
  let calls = 0
  const check = async () => {
    calls++
    return success
  }
  for (const delay of [15, 30, 60, 60]) {
    policy.switched(2, 1, true, at)
    at += PROBE_INTERVAL
    policy.switched(1, 2, false, at)
    calls = 0
    for (let minute = 2; minute < delay; minute += 2)
      await policy.next(queue, live, check, current, at + minute * 60_000)
    assert.equal(calls, 0)
    at += Math.ceil(delay / 2) * PROBE_INTERVAL
    assert.equal(await policy.next(queue, live, check, current, at), undefined)
    assert.equal(await policy.next(queue, live, check, current, (at += PROBE_INTERVAL)), undefined)
    assert.equal(await policy.next(queue, live, check, current, (at += PROBE_INTERVAL)), first)
    assert.equal(calls, 3)
  }
  policy.switched(2, 1, true, at)
  at += 16 * 60_000
  policy.switched(1, 2, false, at)
  await policy.next(queue, live, check, current, at + PROBE_INTERVAL)
  assert.equal(calls, 4)
})

test('a late successful trial cannot outlive a session, toggle or user edit', async () => {
  for (const reset of [true, false]) {
    const policy = new PriorityRecovery()
    let active = true
    let calls = 0
    const pending = Promise.withResolvers()
    const trial = () => {
      calls++
      return pending.promise
    }
    const tick = (n, check = ok) => policy.next(queue, live, check, () => active, n * PROBE_INTERVAL)
    await tick(1)
    await tick(2)
    const late = tick(3, trial)
    await tick(4, trial)
    assert.equal(calls, 1)
    if (reset) policy.reset()
    else active = false
    pending.resolve(success)
    assert.equal(await late, undefined)
    active = true
    assert.equal(await tick(4), undefined)
    assert.equal(await tick(5), undefined)
    assert.equal(await tick(6), first)
  }
})
