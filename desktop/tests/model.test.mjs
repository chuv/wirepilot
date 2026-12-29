import test from 'node:test'
import assert from 'node:assert/strict'
import {
  dnsMode,
  decodePlan,
  PROVIDER_REVIEW,
  checkedOrder,
  application,
  configKey,
  filterApps,
  examples,
  initial,
  moveRule,
  pathError,
  providerError,
  promote,
  ordered,
  BASE_PORT,
  restore,
  liveRuleCommand,
  proxyProtocols,
  validPublicPort,
  ruleError,
  firstRule,
  exactRule,
  matches,
  relatedApps,
} from '../src/model.ts'
import { startListener, checkRoute, binding, initialChoices } from '../src/routing.ts'
import { groupConnections, mergeHistory } from '../src/history.ts'
import { newerRelease } from '../src/updatePolicy.ts'

test('update offers accept only newer stable versions and keep display fields only', () => {
  const release = (version, size = 123) => newerRelease({ version, size, path: 'ignored' }, '1.9.9')
  assert.equal(newerRelease(null, '1.9.9'), null)
  for (const version of ['1.8.20', '1.9.9', '0.99.99']) assert.equal(release(version), null)
  for (const version of ['1.9.10', '1.10.0', '2.0.0'])
    assert.deepEqual(release(version), { version, size: 123 })
  for (const version of ['1.10', 'v2.0.0', '2.0.0-beta.1', '3.02.1', '2.0.0/path', '9007199254740992.0.0'])
    assert.throws(() => release(version), /update_invalid/)
  for (const size of [0, -1, 0.1, '12', Number.MAX_SAFE_INTEGER + 1])
    assert.throws(() => release('2.0.0', size), /update_invalid/)
})

test('legacy DNS flags do not imply renewed consent, contradictory or malformed DNS preferences are rejected', () => {
  const provider = { ...initial('demo').providers[0], sourceId: 'aaaaaaaa-0000-4000-8000-000000000001' }
  const saved = { ...initial('monitor'), providers: [provider], route: [1], providersReviewed: true }
  const load = (options, extras = {}) =>
    restore('monitor', JSON.stringify({ ...saved, providers: [{ ...provider, ...options }], ...extras }))
  for (const previous of [{}, { secureDns: false }, { secureDns: true }]) {
    const plan = load(previous)
    assert.equal(plan.providersReviewedVersion, undefined)
    assert.ok(!('providersReviewed' in plan))
    assert.equal(dnsMode(plan.providers[0]), previous.secureDns ? 'https' : 'auto')
    assert.equal(plan.providers[0].compat, undefined)
  }
  const explicit = load(
    { compat: true, systemDns: true, paused: true },
    { providersReviewedVersion: PROVIDER_REVIEW },
  )
  assert.equal(dnsMode(explicit.providers[0]), 'system')
  assert.ok(!('compat' in explicit.providers[0]))
  assert.deepEqual(restore('monitor', JSON.stringify(explicit)), explicit)
  for (const invalid of [{ secureDns: true, systemDns: true }, { systemDns: 'true' }, { secureDns: null }])
    assert.throws(() => load(invalid), /bad_config/)
  assert.throws(() => load({}, { providersReviewedVersion: '2' }), /bad_config/)
})

test('0.6.2 drops only obsolete engine selectors, retaining the reviewed route, DNS, rules and nodes', () => {
  const demo = initial('demo')
  const providers = demo.providers.map((provider, i) => ({
    ...provider,
    sourceId: (i ? 'b' : 'a').repeat(8) + '-0000-4000-8000-000000000001',
    kind: 'subscription',
    servers: 12,
    selected: i ? 9 : 4,
    ...(i ? { systemDns: true } : { secureDns: true, paused: true }),
  }))
  const plan = {
    ...initial('monitor'),
    providers,
    route: [2, 1],
    rules: demo.rules,
    proxyEnabled: true,
    interceptionEnabled: false,
    providersReviewedVersion: 2,
    port: 2432,
  }
  const old = { ...plan, providers: providers.map((provider, i) => ({ ...provider, compat: i === 0 })) }
  assert.deepEqual(decodePlan('monitor', JSON.stringify(old)), { plan, retiredSelector: true })
  assert.deepEqual(decodePlan('monitor', JSON.stringify(plan)), { plan, retiredSelector: false })
  assert.equal(PROVIDER_REVIEW, 2)
})

test('demo and desktop storage scopes never share assignments', () => {
  const d = initial('demo')
  assert.deepEqual(restore('demo', JSON.stringify(d)), d)
  assert.notEqual(configKey('demo'), configKey('monitor'))
  assert.equal(restore('monitor', null).rules.length, 0)
  assert.throws(() => restore('demo', '{'))
  assert.throws(() => restore('demo', JSON.stringify({ ...d, providers: d.providers.slice(0, 1) })))
  assert.throws(() => restore('demo', JSON.stringify({ ...d, rules: [d.rules[1], d.rules[1]] })))
})

test('OpenConnect is reserved without losing older plans or unrelated rules', () => {
  const exact = { id: 1, path: 'C:\\VPN\\OpenConnect.EXE', target: 'proxy', enabled: true }
  const name = { ...exact, id: 2, match: 'name', path: 'OPENCONNECT.exe' }
  const fragment = { ...exact, id: 3, match: 'contains', path: '\\VPN\\' }
  const unrelated = { ...exact, id: 4, path: 'C:\\VPN\\demo-openconnect.exe' }
  assert.ok(ruleError(exact, [], 'monitor'))
  assert.ok(ruleError(name, [], 'monitor'))
  assert.equal(matches(fragment, exact.path), false)
  assert.equal(matches(fragment, unrelated.path), true)
  const saved = { ...initial('monitor'), port: 2324, rules: [exact, name, fragment, unrelated] }
  const migrated = decodePlan('monitor', JSON.stringify(saved))
  assert.equal(migrated.retiredVpnRules, true)
  assert.deepEqual(migrated.plan, { ...saved, rules: [fragment, unrelated] })
})

test('corrupt route references and duplicate choices are rejected before saving', () => {
  const cfg = initial('demo')
  assert.equal(providerError(cfg.providers[0], cfg.providers), undefined)
  for (const route of [[1, 1], [1, 2, 3], [2, 999], ['1'], [null], null]) {
    assert.throws(() => restore('demo', JSON.stringify({ ...cfg, route })))
  }
  for (const port of [0, 80, 65536, 1234.5, 34010, 34011]) assert.equal(validPublicPort(port), false)
  for (const port of [1024, BASE_PORT, 65535]) assert.equal(validPublicPort(port), true)
})

test('search and duplicate checks use the entire path, not the basename', () => {
  const same = filterApps(examples, 'CODE.EXE')
  assert.equal(same.length, 2)
  const { rules } = initial('demo')
  assert.equal(pathError(same[1].path, rules, 111, 'demo'), undefined)
  assert.ok(pathError(same[0].path.toUpperCase(), rules, 111, 'demo'))
  assert.equal(pathError('C:\\Проекты\\Файл.exe', [], 2, 'monitor'), undefined)
  for (const s of [
    'test.exe',
    'C:\\A\\..\\B.exe',
    'C:\\Demo\\*.exe',
    'C:\\Demo\\vpncli.exe',
    'C:\\A\\B.exe:alt.exe',
  ])
    assert.ok(pathError(s, [], 1, 'monitor'))
})

test('macOS plans accept absolute app and executable paths only in native monitor mode', () => {
  const path = '/Applications/Тестовый браузер.app'
  assert.equal(application(path).title, 'Тестовый браузер')
  assert.equal(application('/opt/tools/run').name, 'run')
  const rules = [path, '/opt/tools/run'].map((path, i) => ({
    id: i + 1,
    path,
    enabled: true,
    target: 'proxy',
    match: 'exact',
    protocol: 'tcp',
  }))
  const helper = path + '/Contents/MacOS/Helper'
  assert.equal(firstRule(rules, helper), rules[0])
  assert.equal(firstRule(rules, helper, 'udp'), undefined)
  assert.equal(exactRule(rules, helper), undefined)
  assert.ok(ruleError({ ...rules[0], protocol: undefined }, [], 'monitor', true))
  const config = { ...initial('monitor'), rules }
  const encode = JSON.stringify(config)
  assert.deepEqual(restore('monitor', encode, true), config)
  assert.throws(() => restore('monitor', encode), /bad_config/)
  assert.throws(() => restore('demo', encode, true), /bad_config/)
  assert.ok(pathError(path, rules, 3, 'monitor', true))
  assert.equal(pathError('/tmp/Тестовый браузер.app', rules, 3, 'monitor', true), undefined)
  for (const bad of [
    'Browser.app',
    'C:\\Demo\\client.exe',
    '/',
    '/a/../b',
    '/a//b',
    '/tmp/./Browser',
    '/tmp/test\nfile',
    '/opt/tool;*',
    '/tmp/one,two',
    '/Applications/ProxyBridge.app',
    '/Applications/WirePilot.app',
    '/Applications/WirePilot.app/Contents/MacOS/WirePilot',
    '/usr/local/bin/wp-manager',
    '/usr/local/bin/sing-box',
    '/opt/cisco/openconnect',
    '/a/' + 'я'.repeat(511),
  ])
    assert.ok(pathError(bad, [], 3, 'monitor', true))
  for (const match of ['name', 'contains']) assert.ok(ruleError({ ...rules[0], match }, [], 'monitor', true))
})

test('macOS matches protocols in order and preserves explicit scope across restore and apply', () => {
  const path = '/Applications/Browser.app'
  const helper = path + '/Contents/MacOS/Helper'
  const app = { id: 2, match: 'exact', path, target: 'proxy', enabled: true, protocol: 'both' }
  const separate = { ...app, id: 1, path: helper, target: 'direct', protocol: 'udp' }
  const rules = [separate, app]
  const plan = restore('monitor', JSON.stringify({ ...initial('monitor'), rules }), true)
  assert.deepEqual(liveRuleCommand(plan).rules, rules)
  assert.equal(firstRule(rules, helper, 'udp'), separate)
  assert.equal(firstRule(rules, helper, 'both'), separate)
  assert.equal(firstRule(rules, helper, 'tcp'), app)
  assert.equal(firstRule(rules, path, 'udp'), app)
  assert.equal(firstRule(rules, '/tmp/Browser.app/Contents/MacOS/Helper', 'udp'), undefined)
  assert.equal(exactRule(rules, helper), separate)
  assert.ok(ruleError({ ...app, path: helper }, rules, 'monitor', true))
  assert.equal(proxyProtocols(rules), 'TCP и UDP')
  app.protocol = 'tcp'
  assert.equal(proxyProtocols(rules), 'TCP')
  separate.target = 'proxy'
  assert.equal(proxyProtocols(rules), 'TCP и UDP')
  app.enabled = false
  assert.equal(proxyProtocols(rules), 'UDP')
  assert.equal(firstRule(rules, helper), undefined)
  for (const protocol of [undefined, null, '', 'UDP', 'all', ['tcp'], 'constructor']) {
    const invalid = { ...plan, rules: [{ ...app, protocol }] }
    assert.throws(() => restore('monitor', JSON.stringify(invalid), true), /bad_config/)
  }
})

test('Windows rules retain implicit dual protocol or explicit TCP', () => {
  const rule = { id: 1, path: 'C:\\Apps\\client.exe', target: 'proxy', enabled: true }
  const config = { ...initial('monitor'), rules: [rule] }
  assert.equal(firstRule(config.rules, rule.path, 'udp'), rule)
  assert.ok(!('protocol' in liveRuleCommand(config).rules[0]))
  for (const protocol of ['udp', 'both']) assert.ok(ruleError({ ...rule, protocol }, [], 'monitor'))
  assert.equal(ruleError({ ...rule, protocol: 'tcp' }, [], 'monitor'), undefined)
})

test('every proxied rule uses the same verified port, including disabled ones', () => {
  const c = initial('demo')
  const moved = moveRule(c.rules, 4, 0)
  assert.equal(moved[0].enabled, false)
  assert.equal(c.rules[0].id, 1)
  c.rules = moved
  c.rules[3].target = 'direct'
  const request = liveRuleCommand(c)
  assert.equal(request.rules[3].target, 'direct')
  assert.ok(request.rules.every((r) => !('profile_port' in r)))
  const command = {
    rules: request.rules.map(({ id, enabled, target }) => ({
      id,
      enabled,
      ...(target === 'proxy' && { profile_port: BASE_PORT }),
    })),
  }
  assert.ok(!checkedOrder(c, command))
  assert.ok(checkedOrder(c, command, BASE_PORT))
  assert.ok(!checkedOrder(c, { rules: command.rules.slice().reverse() }, BASE_PORT))
  assert.ok(checkedOrder({ ...c, route: [2, 1] }, command, BASE_PORT))
  assert.ok(!checkedOrder(c, command, BASE_PORT + 1))
  command.rules[1].profile_port = BASE_PORT + 1
  assert.ok(!checkedOrder(c, command, BASE_PORT))
})

test('path fragments and names keep their matching modes when submitted', () => {
  const plan = initial('demo')
  const fragment = { id: 5, match: 'contains', path: '\\DISCORD\\', target: 'proxy', enabled: true }
  const name = { id: 6, match: 'name', path: 'update.exe', target: 'direct', enabled: true, protocol: 'tcp' }
  plan.rules.push(fragment, name)
  const discord = 'C:\\Demo\\Discord\\Update.exe'
  const other = 'C:\\Demo\\Slack\\Update.exe'
  assert.equal(firstRule(plan.rules, discord), fragment)
  assert.equal(firstRule(plan.rules, other), name)
  assert.equal(firstRule(plan.rules, other, 'udp'), undefined)
  assert.equal(exactRule(plan.rules, discord), undefined)
  assert.equal(firstRule(plan.rules, plan.rules[0].path), plan.rules[0])
  assert.equal(matches(fragment, 'C:\\Demo\\Discord\\vpncli.exe'), false)
  assert.deepEqual(restore('demo', JSON.stringify(plan)), plan)
  fragment.enabled = false
  assert.equal(firstRule(plan.rules, discord), name)
  for (const path of ['', '.exe', '*', '\\Discord\\*', '?', 'a|b'])
    assert.ok(ruleError({ ...fragment, path }, [], 'monitor'))
  for (const path of ['C:\\abc.exe', '*update.exe', 'vpnagent.exe', 'test'])
    assert.ok(ruleError({ ...name, path }, [], 'monitor'))
  const { rules } = liveRuleCommand(plan, 'sync_rules')
  assert.deepEqual(rules.slice(-2), [fragment, name])
})

test('related candidates include indirect children, survive cycles and scope the Discord updater', () => {
  const apps = examples.map((a) => ({ ...a }))
  const storm = apps.find((a) => a.name === 'webstorm64.exe')
  const plugin = apps.find((a) => a.name === 'language_server_windows_x64.exe')
  storm.parents = [plugin.path]
  assert.deepEqual(
    relatedApps(storm.path, apps.toReversed())
      .map((a) => a.name)
      .sort(),
    ['cef_server.exe', 'jcef_helper.exe', 'jetbrains_client64.exe', 'language_server_windows_x64.exe'],
  )
  assert.deepEqual(
    relatedApps(apps[0].path, apps).map((a) => a.path),
    ['C:\\Demo\\Discord\\Update.exe'],
  )
})

test('observations stay bounded, deduplicate sockets, preserve first sighting and distinguish PID reuse', () => {
  const s = {
    path: 'C:\\Apps\\Fake.exe',
    pid: 42,
    local: '192.0.2.1',
    localPort: 9000,
    remote: '192.0.2.2',
    remotePort: 443,
    network: 'other',
    state: 'established',
  }
  let log = mergeHistory([], [s, s], 100)
  assert.equal(log.length, 1)
  log = mergeHistory(log, [s], 200)
  assert.equal(log[0].time, 100)
  log = mergeHistory(log, [{ ...s, path: 'C:\\New\\Fake.exe' }], 300)
  assert.equal(log.length, 2)
  assert.equal(log[1].present, false)
  log = mergeHistory(log, [s], 400)
  assert.equal(log[0].time, 400)
  assert.equal(
    mergeHistory(
      log,
      Array.from({ length: 900 }, (_, i) => ({ ...s, localPort: i + 1000 })),
      500,
    ).length,
    500,
  )
})

test('TCP and UDP can share both endpoints without sharing history or matching rules', () => {
  const legacy = {
    path: '/Applications/Draft.app/Contents/MacOS/Draft',
    pid: 88,
    local: '192.0.2.3',
    localPort: 12345,
    remote: '192.0.2.6',
    remotePort: 443,
    network: 'other',
    state: 'established',
  }
  const tcp = { ...legacy, protocol: 'tcp' }
  const udp = { ...legacy, protocol: 'udp', state: 'connected' }
  let log = mergeHistory([], [legacy, tcp, udp, udp], 100)
  assert.equal(new Set(log.map((s) => s.key)).size, 2)
  assert.equal(groupConnections(log)[0].present, 2)
  log = mergeHistory(log, [legacy], 200)
  assert.deepEqual(log.map((s) => [s.protocol ?? 'tcp', s.present, s.time]).sort(), [
    ['tcp', true, 100],
    ['udp', false, 100],
  ])
  log = mergeHistory(log, [udp, tcp], 300)
  const rules = [
    { path: tcp.path, protocol: 'tcp', enabled: true, target: 'direct' },
    { path: '/Applications/Draft.app', protocol: 'udp', enabled: true, target: 'proxy' },
  ]
  assert.deepEqual(
    log.map((s) => [s.time, firstRule(rules, s.path, s.protocol)?.target]),
    [
      [300, 'proxy'],
      [100, 'direct'],
    ],
  )
})

test('a busy TCP table cannot crowd UDP out of the bounded journal', () => {
  const tcp = Array.from({ length: 600 }, (_, i) => ({
    path: 'C:\\Apps\\Browser.exe',
    pid: 88,
    local: '192.0.2.3',
    localPort: 20000 + i,
    remote: '192.0.2.6',
    remotePort: 443,
    protocol: 'tcp',
    network: 'other',
    state: 'established',
  }))
  const udp = { ...tcp[0], protocol: 'udp', state: 'bound', remote: '', remotePort: 0 }
  const other = { ...tcp[0], path: 'C:\\Apps\\Late.exe', pid: 89, localPort: 48001 }
  const log = mergeHistory(mergeHistory([], tcp, 100), [...tcp, udp, other], 200)
  assert.ok(log.some((row) => row.path === other.path))
  assert.equal(log.length, 500)
  assert.ok(log.some((row) => row.protocol === 'udp' && row.present && row.time === 200))
  assert.ok(log.some((row) => row.protocol === 'tcp' && row.present && row.time === 100))
})

test('connection groups combine PIDs per path and keep earlier sockets and distinct copies separate', () => {
  const first = { path: 'C:\\Apps\\Update.exe', pid: 70, present: true }
  const earlier = { path: 'c:\\apps\\UPDATE.EXE', pid: 69, present: false }
  const other = { path: 'C:\\Other\\Update.exe', pid: 71, present: false }
  const bundle = { path: '/Applications/Browser.app', pid: 1, present: true }
  const helper = { ...bundle, pid: 2 }
  const copy = { path: '/Applications/browser.app', pid: 3, present: true }
  const groups = groupConnections([first, other, bundle, earlier, helper, copy])
  assert.deepEqual(
    groups.map((g) => [g.rows, g.present]),
    [
      [[first, earlier], 1],
      [[other], 0],
      [[bundle, helper], 2],
      [[copy], 1],
    ],
  )
})

test('0.2 migration keeps the source and uses the single proxy for legacy provider rules', () => {
  const old = {
    profiles: [
      {
        id: 7,
        port: 12499,
        auto: true,
        title: 'Saved',
        provider: 'Hiddify 1',
        country: 'local',
        sourceId: '00000000-0000-4000-8000-000000000001',
        kind: 'config',
        servers: 2,
      },
    ],
    primary: 7,
    rules: [{ id: 42, path: 'C:\\Apps\\tool.exe', target: 7, enabled: true }],
    paths: false,
    ciscoAuto: false,
  }
  const next = restore('monitor', JSON.stringify(old))
  assert.deepEqual(next.route, [7])
  assert.equal(next.providers[0].sourceId, old.profiles[0].sourceId)
  assert.ok(!('port' in next.providers[0]) && !('auto' in next.providers[0]))
  assert.deepEqual(next.rules, [{ ...old.rules[0], target: 'proxy' }])
  assert.deepEqual(restore('monitor', JSON.stringify(next)), next)
})

test('0.3 migration preserves direct exceptions, disabled flags, order and nodes, without implicit backups', () => {
  const plan = initial('demo')
  const old = {
    primary: 2,
    featured: 3,
    profiles: plan.providers.map(({ source, ...p }) => ({
      ...p,
      provider: source,
      selected: p.id === 1 ? 17 : 0,
    })),
    proxies: [{ id: 3, profileId: 1, port: 12334, auto: true }],
    rules: plan.rules.map((r, i) => ({ ...r, target: [0, 1, 1, 2][i] })),
    paths: true,
    ciscoAuto: false,
  }
  const next = restore('demo', JSON.stringify(old))
  assert.deepEqual(next.route, [2])
  assert.equal(next.providers[0].selected, 17)
  assert.equal(next.auto, true)
  assert.equal('proxies' in next, false)
  assert.deepEqual(
    next.rules,
    plan.rules.map((r, i) => ({ ...r, target: i === 0 ? 'direct' : 'proxy' })),
  )
  old.rules[1].target = 42
  assert.throws(() => restore('demo', JSON.stringify(old)))
})

test('promoting a reserve swaps only those two entries, leaving inactive providers out', () => {
  assert.deepEqual(promote([1, 2, 3, 4], 3), [3, 2, 1, 4])
  assert.deepEqual(promote([1, 2, 3], 4), [4, 2, 3])
  assert.deepEqual(promote([], 7), [7])
})

function sampleProviders() {
  return ordered(initial('demo')).map((item) => ({
    ...item,
    sourceId: String(item.id).repeat(8) + '-0000-4000-8000-000000000001',
  }))
}

function status(item, port) {
  return {
    ok: true,
    provider: item.id,
    source: item.sourceId,
    selected: item.selected,
    listeners: [{ port, pid: 123 }],
  }
}

function expected(item, port = BASE_PORT) {
  return { id: item.id, port, source: item.sourceId, selected: item.selected }
}

test('failed listener start is retried on a fresh port, never on a partial or unexpected success', async () => {
  const [first, other] = sampleProviders()
  const choose = async (skip) => BASE_PORT + skip.length
  const send = async ({ port }) =>
    port === BASE_PORT ? { ok: false, error: 'start_failed', listeners: [] } : status(first, port)
  assert.deepEqual(await startListener(send, choose, first), expected(first, BASE_PORT + 1))
  await assert.rejects(
    startListener(
      async () => ({ ok: false, error: 'start_failed', listeners: [{ port: BASE_PORT }] }),
      choose,
      first,
    ),
    /start_failed/,
  )
  await assert.rejects(
    startListener(async () => status(other, BASE_PORT), choose, first),
    /mismatch/,
  )
  const duplicate = status(first, BASE_PORT)
  duplicate.listeners.push({ port: BASE_PORT + 1, pid: 456 })
  assert.throws(() => binding(duplicate, [first]), /mismatch/)
  assert.throws(() => binding({ ...status(first, BASE_PORT), source: other.sourceId }, [first]), /mismatch/)
})

test('an observation only measures the same active endpoint, even with a full backup list', async () => {
  const list = sampleProviders()
  const active = expected(list[0])
  const calls = []
  const send = async (request) => {
    calls.push(request)
    throw Error('probe_dns')
  }
  assert.deepEqual(await checkRoute(send, list, active, undefined, 'observe'), {
    live: active,
    ms: null,
    failure: 'probe_dns',
  })
  for (const stale of [[], list.slice(1), [{ ...list[0], selected: 99 }]]) {
    await assert.rejects(checkRoute(send, stale, active, undefined, 'observe'), /settings_changed/)
  }
  assert.deepEqual(
    calls.map(({ op, provider, port }) => [op, provider, port]),
    [['observe', active.id, active.port]],
  )
})

test('confirmed failover checks only ordered reserves on the same port and never calls release or direct', async () => {
  const list = sampleProviders()
  const active = expected(list[0])
  const calls = []
  const send = async ({ op, port, provider, source }) => {
    calls.push([op, port, provider])
    assert.equal(source, list[provider - 1].sourceId)
    if (op === 'replace') return status(list[provider - 1], port)
    if (provider === 1) throw Error('probe_timeout')
    return { ok: true, latency_ms: 10 }
  }
  assert.deepEqual(await checkRoute(send, list, active), { live: expected(list[1]), ms: 10 })
  assert.deepEqual(calls, [
    ['probe', BASE_PORT, 1],
    ['replace', BASE_PORT, 2],
    ['probe', BASE_PORT, 2],
  ])
  assert.deepEqual(await checkRoute(send, list.slice(0, 1), active), {
    live: active,
    ms: null,
    failure: 'probe_timeout',
  })
  await assert.rejects(
    checkRoute(
      async () => {
        throw Error('probe_busy')
      },
      list,
      active,
    ),
    /probe_busy/,
  )
  await assert.rejects(
    checkRoute(
      async () => {
        throw Error('bridge_rebind_failed')
      },
      list.slice(1),
      active,
    ),
    /bridge_rebind_failed/,
  )
})

test('only new subscriptions try up to three nodes before a reserve and never bypass a local failure', async () => {
  const [first, second] = sampleProviders()
  const fresh = { ...first, kind: 'subscription', servers: 5, selected: 0, initialAlternatives: ['de', 'fi'] }
  const trace = []
  const send = async ({ op, provider, selected, port }) => {
    trace.push([op, provider, selected])
    if (provider === first.id) throw Error(selected === 1 ? 'candidate_timeout' : 'config_rejected')
    return { ...status(second, port), latency_ms: 13 }
  }
  const queue = [fresh, second].flatMap(initialChoices)
  assert.deepEqual(await checkRoute(send, queue, expected(fresh)), {
    live: expected(second),
    ms: 13,
  })
  assert.deepEqual(trace, [
    ['probe', first.id, 0],
    ['replace', first.id, 1],
    ['replace', first.id, 2],
    ['replace', second.id, second.selected],
  ])
  trace.length = 0
  await assert.rejects(checkRoute(send, queue, expected(second), undefined, 'edit'), /config_rejected/)
  assert.deepEqual(
    trace.map(([, id, index]) => [id, index]),
    [
      [first.id, 0],
      [first.id, 1],
      [first.id, 2],
    ],
  )
  let count = 0
  await assert.rejects(
    checkRoute(
      async () => {
        count++
        throw Error('probe_busy')
      },
      queue,
      expected(fresh),
    ),
    /probe_busy/,
  )
  assert.equal(count, 1)
})

test('an unverified replacement stays bound until a confirmed reserve takes over', async () => {
  const [first, second] = sampleProviders()
  const bound = []
  const send = async ({ op, provider, port }) => {
    if (op === 'replace') return status(provider === first.id ? first : second, port)
    if (provider === second.id) throw Error('probe_busy')
    return { ok: true, latency_ms: 7 }
  }
  await assert.rejects(
    checkRoute(send, [second], expected(first), (live) => bound.push(live)),
    /probe_busy/,
  )
  assert.deepEqual(bound, [expected(second)])
  const retry = (command) =>
    command.op === 'probe' && command.provider === second.id
      ? Promise.reject(Error('probe_timeout'))
      : send(command)
  const result = await checkRoute(retry, [second, first], bound[0])
  assert.deepEqual(result, { live: expected(first), ms: 7 })
})
