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

test('return requires six consecutive independent HTTPS rounds, including after a rejected swap', async () => {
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
  for (let i = 4; i < 9; i++) assert.equal(await tick(i), undefined)
  assert.equal(await tick(9), first)
  // A rejected final swap must earn another full streak.
  for (let i = 10; i < 15; i++) assert.equal(await tick(i), undefined)
  assert.equal(await tick(15), first)
})

test('a failed live check interrupts every candidate streak even between rounds', async () => {
  const policy = new PriorityRecovery()
  const candidates = [first, provider(3), backup]
  const tick = (n) => policy.next(candidates, live, ok, current, n * PROBE_INTERVAL)
  for (let i = 1; i < 6; i++) assert.equal(await tick(i), undefined)
  policy.interrupt()
  for (let i = 6; i < 11; i++) assert.equal(await tick(i), undefined)
  assert.equal(await tick(11), first)
})

test('neither a TCP connection nor stale, malformed or missing observations count as recovery', async () => {
  const policy = new PriorityRecovery()
  let time = 0
  const tick = (value = success) =>
    policy.next(queue, live, async () => value, current, (time += PROBE_INTERVAL))
  for (const bad of [null, { method: 'tcp', ms: 5 }, { method: 'https', ms: 0 }, { ms: 1 }]) {
    for (let i = 0; i < 5; i++) assert.equal(await tick(), undefined)
    assert.equal(await tick(bad), undefined)
  }
  for (let i = 0; i < 5; i++) assert.equal(await tick(), undefined)
  time += 60 * 60_000
  for (let i = 0; i < 5; i++) assert.equal(await tick(), undefined)
  time = 0
  for (let i = 0; i < 5; i++) assert.equal(await tick(), undefined)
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
  for (let i = 1; i < 6; i++) assert.equal(await tick(i), undefined)
  assert.equal(await tick(6), first)
  assert.deepEqual(checks, [1, 7, 1, 7, 1, 7, 1, 7, 1, 7, 1])
  await policy.next([backup, first], live, check, current, 7 * PROBE_INTERVAL)
  await policy.next(candidates, { ...live, selected: 0 }, check, current, 8 * PROBE_INTERVAL)
  assert.equal(checks.length, 11)
})

test('rotating a bounded batch reaches lower reserves even when earlier providers fail', async () => {
  const policy = new PriorityRecovery()
  const candidates = [...Array.from({ length: 10 }, (_, i) => provider(10 + i)), backup]
  const checked = []
  for (let i = 0; i < 9; i++) {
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
    // The fourth batch reaches provider 19, which then needs five more passes.
    assert.equal(winner?.id, i === 8 ? 19 : undefined)
  }
  assert.deepEqual(
    [...new Set(checked)].sort((a, b) => a - b),
    candidates.slice(0, -1).map((p) => p.id),
  )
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
    policy.interrupt()
    policy.switched(1, 2, false, at)
    policy.interrupt()
    calls = 0
    for (let minute = 2; minute < delay; minute += 2)
      await policy.next(queue, live, check, current, at + minute * 60_000)
    assert.equal(calls, 0)
    at += Math.ceil(delay / 2) * PROBE_INTERVAL
    for (let i = 0; i < 5; i++) {
      assert.equal(await policy.next(queue, live, check, current, at), undefined)
      at += PROBE_INTERVAL
    }
    assert.equal(await policy.next(queue, live, check, current, at), first)
    assert.equal(calls, 6)
  }
  policy.switched(2, 1, true, at)
  at += 16 * 60_000
  policy.switched(1, 2, false, at)
  await policy.next(queue, live, check, current, at + PROBE_INTERVAL)
  assert.equal(calls, 7)
})

test('a late successful trial cannot outlive a session, failed live check or user edit', async () => {
  for (const reason of ['reset', 'interrupt', 'stale']) {
    const policy = new PriorityRecovery()
    let active = true
    let calls = 0
    const pending = Promise.withResolvers()
    const trial = () => {
      calls++
      return pending.promise
    }
    const tick = (n, check = ok) => policy.next(queue, live, check, () => active, n * PROBE_INTERVAL)
    for (let i = 1; i < 6; i++) assert.equal(await tick(i), undefined)
    const late = tick(6, trial)
    await tick(7, trial)
    assert.equal(calls, 1)
    if (reason === 'reset') policy.reset()
    else if (reason === 'interrupt') policy.interrupt()
    else active = false
    pending.resolve(success)
    assert.equal(await late, undefined)
    active = true
    if (reason === 'interrupt') {
      await tick(6.1, trial)
      assert.equal(calls, 1)
    }
    for (let i = 7; i < 12; i++) assert.equal(await tick(i), undefined)
    assert.equal(await tick(12), first)
  }
})
