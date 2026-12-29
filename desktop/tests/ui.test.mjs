import test, { after, before } from 'node:test'
import assert from 'node:assert/strict'
import { chromium } from 'playwright-core'
import { pathToFileURL } from 'node:url'
import { resolve } from 'node:path'
import { ProbeWindow } from '../src/routing.ts'

const url = pathToFileURL(resolve('dist-preview/WirePilot.html')).href
let browser
before(async () => {
  browser = await chromium.launch({
    channel: process.env.WIREPILOT_BROWSER || 'msedge',
    headless: true,
    args: ['--disable-background-networking', '--disable-sync', '--no-first-run'],
  })
})
after(async () => await browser?.close())

async function open(t, fake = false, appOrigin = false, locale = 'ru-RU') {
  const page = await browser.newPage({ locale, offline: true, viewport: { width: 1220, height: 850 } })
  page.setDefaultTimeout(2800)
  const errors = []
  // Storage persistence for file: documents varies between browsers. Give
  // WebView preference tests a stable origin, still entirely offline.
  const entry = appOrigin ? 'https://wirepilot.test/index.html' : url
  if (appOrigin) {
    await page.route(entry, (route) =>
      route.fulfill({ path: resolve('dist-preview/WirePilot.html'), contentType: 'text/html' }),
    )
  }
  page.on('pageerror', (err) => errors.push(err.message))
  page.on('request', (req) => {
    if (req.url() === entry && req.isNavigationRequest() && req.frame() === page.mainFrame()) return
    if (/^https?:/.test(req.url())) errors.push('Unexpected request')
  })
  t.after(async () => {
    await page.close()
    assert.deepEqual(errors, [])
  })
  if (fake)
    await page.addInitScript(() => {
      window.isTauri = true
      window.calls = []
      window.__TAURI_INTERNALS__ = {
        invoke: async (op) => {
          window.calls.push(op)
          if (op === 'environment') return { core: false, cisco: false }
          if (op === 'cisco_status') return { installed: true, connected: true, routes: 7, dns: true }
          if (op === 'choose_port') return 2316
          if (op === 'processes') return [{ name: 'test.exe', path: 'C:\\Apps\\test.exe', instances: 2 }]
          if (op === 'choose_path') return 'C:\\Программы\\Тест.exe'
          throw Error('unapproved native command')
        },
      }
    })
  // Cold Edge startup and the first script compilation are slower than a UI action.
  await page.goto(entry, { timeout: 15000 })
  const role = (role, name) => page.getByRole(role, { name, exact: true })
  const button = (n) => role('button', n)
  const toggle = (n) => role('switch', n)
  const dialog = page.getByRole('dialog')
  await page.locator('aside .brand').waitFor({ state: 'attached', timeout: 15000 })
  return { page, button, toggle, dialog }
}

// Production desktop IPC contracts exercised with deterministic replies.
// Nothing opens a socket, changes the host firewall or reads a real profile.
async function desktopWindow(t, options = {}) {
  // Every simulated desktop session must keep its settings across reloads.
  const ui = await open(t, false, true)
  const { page } = ui
  await page.addInitScript((settings) => {
    const ids = ['a', 'b', 'c', 'd'].map((c) => c.repeat(8) + '-0000-4000-8000-000000000001')
    const providers = ids.slice(0, settings.three ? 3 : 2).map((sourceId, i) => ({
      id: i + 1,
      title: ['Primary', 'Backup', 'Reserve'][i],
      source: 'Hiddify',
      country: 'nl',
      selected: 0,
      sourceId,
      origin: (i ? 'b' : 'a').repeat(64),
      kind: 'subscription',
      servers: i === 0 && settings.empty ? 0 : settings.mixed ? 4 : 2,
      ...(settings.secure && i === 0 ? { secureDns: true } : {}),
      ...(settings.providerOptions?.[i] ?? {}),
    }))
    const rules = [
      { id: 11, path: 'draft.exe', match: 'name', target: 'proxy', enabled: true },
      { id: 12, path: 'C:\\Apps\\monitor.exe', target: 'direct', enabled: true, protocol: 'tcp' },
      { id: 13, path: '\\Test\\', match: 'contains', target: 'proxy', enabled: false },
    ]
    const config = {
      providers,
      route: providers.map((p) => p.id),
      rules: settings.mac ? [] : rules,
      auto: true,
      ciscoAuto: true,
      paths: false,
      ...(settings.legacy || settings.fresh
        ? {}
        : settings.previous
          ? { providersReviewed: true }
          : { providersReviewedVersion: 2 }),
    }
    if (settings.fresh) {
      config.providers = []
      config.route = []
      config.rules = []
    }
    Object.assign(config, settings.plan)
    if (settings.vpnClient) localStorage.setItem('wirepilot.vpn.client', settings.vpnClient)
    localStorage.setItem('wirepilot.mode', 'demo')
    if (!localStorage.getItem('wirepilot.v3.monitor'))
      localStorage.setItem('wirepilot.v3.monitor', JSON.stringify(config))
    window.isTauri = true
    window.calls = []
    window.languages = []
    window.smartProxyPages = []
    window.changes = []
    window.trials = []
    if (settings.controlledChecks) {
      let now = Date.now()
      Date.now = () => now
      const { setInterval, clearInterval } = window
      window.setInterval = (callback, ms, ...args) => {
        if (![15000, 30000, 120000].includes(ms)) return setInterval(callback, ms, ...args)
        window.healthMs = ms
        window.healthTimer = () => {
          now += ms
          callback()
        }
        return 2147483640
      }
      window.clearInterval = (id) => {
        if (id === 2147483640) {
          window.healthTimer = undefined
          window.healthMs = undefined
        } else clearInterval(id)
      }
    }
    if (settings.updater) {
      window.updateCalls = []
      window.updateOffer = settings.updater.offer ?? null
      window.updateErrors = settings.updater.errors ?? {}
      window.holdUpdate = settings.updater.hold
      const { setInterval, clearInterval } = window
      window.setInterval = (run, ms, ...args) => {
        if (ms !== 6 * 60 * 60 * 1000) return setInterval(run, ms, ...args)
        window.updateTick = run
        return -77
      }
      window.clearInterval = (id) => {
        if (id === -77) delete window.updateTick
        else clearInterval(id)
      }
    }
    if (settings.mac) {
      window.requests = []
      window.intervals = new Map()
      const { setInterval, clearInterval } = window
      window.setInterval = (run, ms, ...args) => {
        const key = setInterval(run, ms, ...args)
        window.intervals.set(key, ms)
        return key
      }
      window.clearInterval = (key) => {
        window.intervals.delete(key)
        clearInterval(key)
      }
    }
    window.probes = [...(settings.initialFailures ?? [])]
    window.preflight = []
    window.pings = []
    window.suspended = false
    window.fallback = settings.fallback
    window.conflict = settings.conflict
    window.pending = settings.startError ? { start: settings.startError } : {}
    window.catalogReads = 0
    window.choices = []
    window.removed = []
    let startup = { login: false, askAdmin: true, otherCopy: false, ...settings.startupOptions }
    let published
    let cisco = settings.ciscoConnected ?? true
    const vpn = settings.vpn
    window.vpn = vpn
    window.vpnFailure = settings.vpnFailure
    window.vpnReads = 0
    window.networkReads = 0
    window.networkReady = settings.networkReady ?? true
    const readGate = settings.holdVpn ? new Promise((resolve) => (window.allowVpnStatus = resolve)) : null
    const connectGate = settings.holdVpn ? new Promise((resolve) => (window.allowVpnConnect = resolve)) : null
    const vpnStatus = () => {
      const connected = vpn?.running ? !vpn.error : cisco
      return {
        installed: settings.ciscoInstalled ?? true,
        ciscoError: settings.ciscoError,
        connected,
        dns: connected,
        routes: connected ? 7 : 0,
        openconnect: vpn && { ...vpn },
      }
    }
    let route
    let applied
    const delivery = () => ({
      ...(settings.autoName && !window.fallback ? { auto_dns: true } : {}),
      ...(window.suspended ? { suspended: true } : {}),
      ...(window.fallback && !route?.secure_dns && !route?.system_dns ? { dns_fallback: true } : {}),
    })
    const status = () =>
      route
        ? {
            ok: true,
            listeners: [{ port: route.port, pid: window.pid ?? 42 }],
            ...(window.counter != null ? { engine_error: { category: 'tls', count: window.counter } } : {}),
            ...(route.secure_dns ? { secure_dns: true } : {}),
            ...(route.system_dns && !window.omitSystem ? { system_dns: true } : {}),
            ...delivery(),
            public_port: published,
            provider: route.provider,
            source: window.stale ? ids[1] : route.source,
            selected: route.selected,
          }
        : { ok: true, listeners: [] }
    const bridge = () =>
      applied
        ? { ok: true, worker_pid: 117, guarded: !settings.mac, external: !!settings.mac, rules: applied }
        : { ok: false, error: 'not_started' }
    window.__TAURI_INTERNALS__ = {
      invoke: async (op, args = {}) => {
        if (settings.mac) window.requests.push(op === 'core_request' ? args.command.op : op)
        if (op === 'environment')
          return {
            core: !settings.bad,
            language: settings.systemLanguage,
            admin: !settings.user,
            cisco: settings.ciscoInstalled ?? true,
            live: true,
            updates: settings.updater?.enabled,
            startup: settings.startup,
            conflict: !!settings.conflict,
            ...(settings.mac && {
              platform: 'macos',
              admin: false,
              cisco: false,
              ...settings.mac,
            }),
          }
        if (settings.updater && ['check_update', 'download_update', 'install_update'].includes(op)) {
          window.updateCalls.push({ op, ...args })
          if (window.holdUpdate === op) await new Promise((resolve) => (window.finishUpdate = resolve))
          if (window.updateErrors[op]) throw window.updateErrors[op]
          if (op === 'check_update') return window.updateOffer
          return
        }
        if (op === 'startup_network_ready') {
          window.networkReads++
          return window.networkReady
        }
        if (op === 'cisco_status') {
          window.vpnReads++
          if (readGate) await readGate
          return vpnStatus()
        }
        if (op === 'cisco_set') {
          window.calls.push({ op, enabled: args.enabled })
          if (connectGate) await connectGate
          if (window.vpnFailure) throw window.vpnFailure
          cisco = args.enabled
          return { installed: true, connected: cisco, dns: cisco, routes: cisco ? 7 : 0 }
        }
        if (
          vpn &&
          ['openconnect_import', 'openconnect_configure', 'openconnect_forget', 'openconnect_set'].includes(
            op,
          )
        ) {
          window.calls.push({ op, ...args })
          if (op === 'openconnect_set' && connectGate) await connectGate
          if (window.vpnFailure) throw window.vpnFailure
          if (op === 'openconnect_set') vpn.running = args.enabled
          else vpn.configured = op !== 'openconnect_forget'
          vpn.error = null
          return vpnStatus()
        }
        if (op === 'choose_port') {
          window.choices.push(args)
          if (args.requested != null) {
            if (args.requested === settings.busyPort) throw 'port_in_use'
            return args.requested
          }
          return args.reserved.length ? 30270 : 2317
        }
        if (op === 'stop_journal') return
        if (op === 'connections')
          return [
            {
              path: settings.mac ? '/Applications/Draft.app' : 'C:\\Apps\\draft.exe',
              pid: 88,
              local: '192.0.2.3',
              localPort: 12345,
              remote: '192.0.2.6',
              remotePort: 443,
              state: 'established',
              network: vpn?.running ? 'openconnect' : 'other',
            },
          ]
        if (op === 'diagnostic_log' && settings.diagnostics) return settings.diagnostics
        if (op === 'diagnostic_log')
          return window.cleaned
            ? []
            : [
                { at: 120000, event: 'probe', status: 'probe_timeout', elapsed: 1200, detail: 28 },
                { at: 122000, event: 'publish', status: 'ok', elapsed: 1, port: 2317 },
              ]
        if (op === 'clear_diagnostic_log') {
          window.cleaned = true
          window.calls.push({ op })
          return
        }
        if (op === 'startup_options') return startup
        if (op === 'set_startup_options') {
          window.calls.push({ op, ...args })
          if (window.startupFailure) throw window.startupFailure
          startup = {
            ...startup,
            login: args.login ?? startup.login,
            askAdmin: args.askAdmin ?? startup.askAdmin,
            ...(args.login !== null &&
              startup.scheduled !== undefined && {
                scheduled: args.login && args.scheduled === true,
              }),
          }
          return startup
        }
        if (op === 'source_metadata')
          return { id: args.id, upload: 1024, download: 1024, total: 4096, expire: 2209000000 }
        if (op === 'config_text') return 'synthetic-only'
        if (op === 'match_node') return 0
        if (op === 'edit_config')
          return {
            id: ids[3],
            kind: 'subscription',
            servers: 2,
            total: 4096,
            upload: 1024,
            download: 1024,
            expire: 2209000000,
          }
        if (op === 'remove_source') {
          window.removed.push(args.id)
          return
        }
        if (op === 'inspect_source' && args.text === null && args.png === null)
          return { id: 'preview:clipboard', kind: 'vless', servers: 2 }
        if (op === 'save_source' && args.source === 'preview:clipboard')
          return { id: ids[2], kind: 'vless', servers: 2 }
        if (op === 'ping_node') {
          window.pings.push(args)
          return { method: 'https', ms: 8 }
        }
        if (op === 'profile_nodes') {
          window.catalogReads++
          return [
            {
              index: 0,
              country: 'nl',
              label: 'Amsterdam',
              protocol: window.changedProtocol ? 'VMess' : 'VLESS + REALITY',
            },
            { index: 1, country: 'de', label: 'Frankfurt', protocol: 'VMess' },
            ...(settings.mixed
              ? [
                  { index: 2, country: 'fi', label: 'Helsinki', protocol: 'Trojan' },
                  { index: 3, country: 'fr', label: 'Paris', protocol: 'Hysteria2' },
                ]
              : []),
          ]
        }
        if (op === 'discover_sources') {
          if (settings.waitForImport) await new Promise((resolve) => (window.finishDiscovery = resolve))
          return [
            { id: 'tmp', provider: 'Hiddify', kind: 'subscription', servers: 2, origin: 'a'.repeat(64) },
          ]
        }
        if (op === 'save_source' && args.source === 'tmp' && !('link' in args)) {
          if (settings.waitForImport) await new Promise((resolve) => (window.finishImport = resolve))
          return {
            id: settings.reimport ? ids[3] : ids[0],
            kind: 'subscription',
            servers: 2,
            origin: 'a'.repeat(64),
          }
        }
        if (op === 'set_language') {
          window.languages.push(args.language)
          return
        }
        if (op === 'open_smartproxy') {
          window.smartProxyPages.push(args)
          if (window.pending.open_smartproxy) throw 'smartproxy_open_failed'
          return
        }
        if (op === 'notify_route_change') {
          window.changes.push(args)
          throw 'permission_denied'
        }
        if (op === 'probe_candidate') {
          window.trials.push(args)
          return { method: 'https', ms: 22 }
        }
        if (op === 'choose_rule_file') return settings.ruleFile ?? null
        if (op === 'discover_rules') return settings.ruleSources ?? []
        if (op === 'read_rules') {
          if (!settings.ruleSources?.some((source) => source.id === args.id)) throw 'rules_changed'
          return settings.ruleData
        }
        if (op === 'choose_path' && settings.mac) return '/Applications/Choice.app'
        if (op === 'processes')
          return settings.mac ? [{ name: 'Test.app', path: '/Applications/Test.app', instances: 1 }] : []
        if (op !== 'core_request') throw Error('unexpected command')
        const c = args.command
        if (!['status', 'bridge_status'].includes(c.op)) window.calls.push(c)
        if (window.pending[c.op]) throw window.pending[c.op]
        if (window.pause === c.op) {
          window.pause = ''
          await new Promise((resolve) => {
            window.resume = resolve
          })
        }
        switch (c.op) {
          case 'status':
            return status()
          case 'start':
          case 'replace':
            if (
              !c.source ||
              (c.source !== ids[c.provider - 1] && !(c.provider === 1 && c.source === ids[3])) ||
              c.selected > (settings.mixed ? 3 : 1) ||
              c.port !== 30270 ||
              'server_port' in c
            )
              throw 'invalid_profile'
            if (c.op === 'replace' && window.preflight.length) throw window.preflight.shift()
            route = c
            window.suspended = false
            if (c.op === 'replace' && window.rebind) throw 'bridge_rebind_failed'
            if (c.op === 'replace' && settings.confirmed) return { ...status(), latency_ms: 31 }
            return status()
          case 'observe':
          case 'probe':
            if (c.op === 'observe' && window.suspended) throw 'profile_offline'
            if (
              c.provider !== route?.provider ||
              c.selected !== route.selected ||
              c.secure_dns !== route.secure_dns ||
              c.system_dns !== route.system_dns ||
              c.source !== route.source ||
              c.port !== route.port
            )
              throw 'probe_mismatch'
            if (window.probes.length) {
              if (settings.hold && c.op === 'probe') window.suspended = true
              throw window.probes.shift()
            }
            window.suspended = false
            return { ok: true, latency_ms: 25, public_port: published, ...delivery() }
          case 'publish':
            if (!route) throw 'profile_offline'
            if (c.port === settings.busyPort) throw 'port_in_use'
            published = c.port
            return { ok: true, public_port: published }
          case 'unpublish':
            published = undefined
            return { ok: true }
          case 'stop':
            if (applied) throw 'bridge_active'
            published = undefined
            route = undefined
            return status()
          case 'bridge_status':
            return bridge()
          case 'recover':
            if (!applied) throw 'bridge_offline'
            delete window.pending.bridge_status
            return bridge()
          case 'sync_rules':
            if (!applied) throw 'not_started'
          case 'apply':
            if (!route) throw 'profile_offline'
            if (window.conflict) throw 'proxybridge_running'
            applied = c.rules.map((r) => ({
              id: r.id,
              enabled: r.enabled,
              ...(r.target === 'proxy' ? { profile_port: route.port } : {}),
            }))
            return bridge()
          case 'toggle':
            applied.find((r) => r.id === c.id).enabled = c.enabled
            return bridge()
          case 'move':
            applied.splice(
              c.position - 1,
              0,
              ...applied.splice(
                applied.findIndex((r) => r.id === c.id),
                1,
              ),
            )
            return bridge()
          case 'release':
            delete window.pending.bridge_status
            applied = undefined
            return { ok: true }
          case 'quit':
            published = undefined
            applied = undefined
            route = undefined
            return status()
        }
        throw Error('unapproved command')
      },
    }
  }, options)
  await page.reload()
  await ui.button('Обзор').waitFor()
  const calls = () => page.evaluate(() => window.calls)
  const state = () => page.evaluate(() => JSON.parse(localStorage.getItem('wirepilot.v3.monitor')))
  const activate = async () => {
    await ui.button('Проверить маршрут').waitFor()
    await page.locator('.hero-top').filter({ hasText: 'Подключено' }).waitFor()
  }
  return { ...ui, calls, state, activate }
}

async function healthTick(page, ms, failure) {
  await page.waitForFunction((ms) => window.healthMs === ms, ms)
  await page.evaluate(async (error) => {
    if (error) window.probes.push(error)
    const before = window.calls.length
    window.healthTimer()
    await new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve)))
    if (window.calls.length <= before) throw Error('missed health check')
  }, failure)
}

const release = { version: '90.1.0', size: 4194304 }
const checkUpdate = { op: 'check_update' }
const downloadUpdate = { op: 'download_update', version: release.version }
const installUpdate = { op: 'install_update', version: release.version }
const updateCalls = (page) => page.evaluate(() => window.updateCalls)

test('macOS explains reopening only for a verified update and respects cancellation', async (t) => {
  const { page, button } = await desktopWindow(t, {
    mac: true,
    fresh: true,
    updater: { enabled: true, offer: release, errors: { install_update: 'update_cancelled' } },
  })
  await page.getByText('Готово к установке · WirePilot ' + release.version).waitFor()
  await button('Обновления').click()
  assert.match(
    await page.locator('.update-offer').innerText(),
    /После успешной установки WirePilot откроется снова/,
  )
  await button('Установить…').click()
  await page.waitForFunction(() => window.updateCalls.some((c) => c.op === 'install_update'))
  assert.ok(await button('Установить…').isEnabled())
  assert.equal(await page.locator('.updates .warn').count(), 0)
})

test('updates download once, require an explicit install click and allow cancellation', async (t) => {
  const { page, button, calls, activate } = await desktopWindow(t, {
    updater: {
      enabled: true,
      offer: release,
      hold: 'download_update',
      errors: { install_update: 'update_cancelled' },
    },
  })
  await activate()
  await page.waitForFunction(() => window.finishUpdate && window.updateTick)
  await page.evaluate(() => window.updateTick())
  assert.deepEqual(await updateCalls(page), [checkUpdate, downloadUpdate])
  await page.evaluate(() => window.finishUpdate())
  await page.getByText('Готово к установке · WirePilot ' + release.version).waitFor()
  await page.evaluate(() => window.updateTick())
  await button('Обновления').click()
  await page.getByText('WirePilot ' + release.version + ' · 4 МБ').waitFor()
  assert.match(
    await page.locator('.update-offer').innerText(),
    /прокси, перехват и встроенный VPN.+мастер установки/,
  )
  assert.deepEqual(await updateCalls(page), [checkUpdate, downloadUpdate, checkUpdate])
  const before = await calls()
  await button('Установить…').click()
  await page.waitForFunction(() => window.updateCalls.length === 4)
  assert.equal(await button('Установить…').isEnabled(), true)
  assert.equal(await page.locator('.updates .warn').count(), 0)
  assert.deepEqual(await calls(), before)
  await page.evaluate(() => delete window.updateErrors.install_update)
  await button('Установить…').click()
  assert.deepEqual(await updateCalls(page), [
    checkUpdate,
    downloadUpdate,
    checkUpdate,
    installUpdate,
    installUpdate,
  ])
  assert.equal(await button('Установить…').isDisabled(), true)
  await page.reload()
  await page.waitForFunction(() => window.finishUpdate)
  await page.evaluate(() => window.finishUpdate())
  await page.getByText('Готово к установке · WirePilot ' + release.version).waitFor()
  assert.deepEqual(await updateCalls(page), [checkUpdate, downloadUpdate])
})

test('update preferences persist and manual checks never bypass verification', async (t) => {
  const { page, button, toggle } = await desktopWindow(t, {
    fresh: true,
    updater: { enabled: true, offer: release, hold: 'check_update' },
  })
  await page.waitForFunction(() => window.finishUpdate && window.updateTick)
  await button('Настройки').click()
  assert.equal(await button('Проверить').isDisabled(), true)
  await toggle('Проверять обновления автоматически').press('Space')
  await page.waitForFunction(
    () => localStorage.getItem('wirepilot.updates.check') === 'off' && !window.updateTick,
  )
  await page.evaluate(() => window.finishUpdate())
  await button('Скачать').waitFor()
  assert.deepEqual(await updateCalls(page), [checkUpdate])
  await toggle('Скачивать обновления в фоне').press('Space')
  await page.waitForFunction(() => localStorage.getItem('wirepilot.updates.download') === 'off')
  await page.reload()
  assert.deepEqual(
    await page.evaluate(() =>
      ['check', 'download'].map((k) => localStorage.getItem('wirepilot.updates.' + k)),
    ),
    ['off', 'off'],
  )
  await button('Настройки').click()
  assert.equal(await toggle('Проверять обновления автоматически').isChecked(), false)
  assert.equal(await toggle('Скачивать обновления в фоне').isChecked(), false)
  assert.equal(await page.evaluate(() => typeof window.updateTick), 'undefined')
  assert.deepEqual(await updateCalls(page), [])
  await page.evaluate(() => {
    window.holdUpdate = null
    window.updateErrors.download_update = 'update_invalid'
  })
  await button('Проверить').click()
  await button('Скачать').click()
  await page.getByText(/проверить подлинность/).waitFor()
  assert.equal(await button('Установить…').count(), 0)
  assert.deepEqual(await updateCalls(page), [checkUpdate, downloadUpdate])
  await page.evaluate(() => (window.updateOffer = null))
  await button('Проверить').click()
  await page.getByText('Новых стабильных версий нет.').waitFor()
})

test('updates fail quietly offline, retry at six hours and discard a stale installer', async (t) => {
  const { page, button } = await desktopWindow(t, {
    fresh: true,
    updater: {
      enabled: true,
      offer: release,
      errors: { check_update: 'update_offline', install_update: 'update_stale' },
    },
  })
  await page.waitForFunction(() => window.updateCalls.length === 1)
  assert.equal(await page.locator('.toast,.update-notice').count(), 0)
  await button('Настройки').click()
  await page.getByText(/Нет связи с GitHub/).waitFor()
  await page.evaluate(() => {
    delete window.updateErrors.check_update
    window.updateTick()
  })
  await button('Установить…').click()
  await page.getByText(/Версия изменилась/).waitFor()
  assert.equal(await button('Установить…').count(), 0)
  assert.deepEqual(await updateCalls(page), [checkUpdate, checkUpdate, downloadUpdate, installUpdate])
})

test('updates only run in signed builds and the old demo preference cannot switch off a native session', async (t) => {
  const unsigned = await desktopWindow(t, { fresh: true, updater: { enabled: false, offer: release } })
  await unsigned.button('Настройки').click()
  assert.equal(await unsigned.page.locator('.updates').count(), 0)
  assert.deepEqual(await updateCalls(unsigned.page), [])
  const { page, button, dialog } = await desktopWindow(t, {
    fresh: true,
    updater: { enabled: true, offer: release, hold: 'check_update' },
  })
  await page.waitForFunction(() => window.finishUpdate && window.updateTick)
  assert.equal(await button('Этот компьютер').count(), 0)
  assert.equal(await button('Демо-режим').count(), 0)
  await page.evaluate(() => window.finishUpdate())
  await button('Обновления').click()
  assert.equal(await page.evaluate(() => typeof window.updateTick), 'function')
  await page.locator('.updates').waitFor()
  assert.deepEqual(await updateCalls(page), [checkUpdate, downloadUpdate])
})

test('macOS explicit proxy starts, fails over, persists options and never requests unavailable components', async (t) => {
  const { page, button, toggle, dialog, calls, state, activate } = await desktopWindow(t, {
    mac: { login: true },
    startup: true,
    plan: { autoConnect: true },
  })
  await activate()
  assert.deepEqual(
    (await calls()).map((c) => c.op),
    ['start', 'probe', 'publish'],
  )
  assert.ok(await button('Приложения').isEnabled())
  assert.equal(await button('Рабочий VPN').count(), 0)
  assert.equal(await toggle('Перехват приложений').count(), 0)
  assert.match(await page.locator('body').innerText(), /Для правил по приложениям нужен ProxyBridge 4\.3\.0/)
  assert.match(await page.locator('body').innerText(), /Для OpenConnect установи полный пакет WirePilot/)
  await page.evaluate(() => window.probes.push('probe_timeout'))
  await button('Проверить маршрут').click()
  await page.getByText('Работает резерв', { exact: true }).waitFor()
  assert.deepEqual(
    (await calls()).slice(-3).map((c) => c.op),
    ['probe', 'replace', 'probe'],
  )
  await button('Настройки').click()
  const login = toggle('Запускать при входе в macOS')
  await login.click()
  assert.deepEqual((await calls()).at(-1), { op: 'set_startup_options', login: true })
  assert.equal(await login.isChecked(), true)
  assert.equal(await toggle('Подключать прокси при запуске').count(), 0)
  assert.equal((await state()).autoConnect, true)
  assert.doesNotMatch(await page.locator('body').innerText(), /Windows|UAC|EXE|WinDivert|администратора/)
  await button('Справка').first().click()
  const help = await dialog.innerText()
  assert.match(help, /Установщик не заменяет существующую копию/)
  assert.match(help, /ProxyBridge 4\.3\.0 вручную/)
  assert.doesNotMatch(help, /Windows|UAC|EXE|WinDivert|администратора|WirePilotVPN\.pkg/)
  await button('Закрыть').click()
  await button('Провайдеры').click()
  await button('Добавить провайдера').click()
  assert.equal(await button('Найти на компьютере').count(), 0)
  assert.ok(await button('Из приложений').isEnabled())
  assert.ok(await button('Открыть файл').isEnabled())
  await button('Закрыть').click()
  await button('Журнал').click()
  await page.locator('.diagnostic-lines').waitFor()
  assert.equal(await button('Соединения').count(), 0)
  assert.deepEqual(
    await page.evaluate(() =>
      window.requests.filter((op) =>
        ['bridge_status', 'apply', 'cisco_status', 'connections', 'discover_sources'].includes(op),
      ),
    ),
    [],
  )
  await page.reload()
  await activate()
  assert.deepEqual(
    (await calls()).map((c) => c.op),
    ['start', 'probe', 'publish'],
  )
  await page.waitForFunction(() => [...window.intervals.values()].includes(120000))
})

test('macOS imports local apps on demand and only downloads uncached subscriptions after selection', async (t) => {
  const { page, button, dialog, state, calls } = await desktopWindow(t, {
    mac: true,
    plan: { proxyEnabled: false, interceptionEnabled: false },
  })
  await page.evaluate(() => {
    const api = window.__TAURI_INTERNALS__
    const invoke = api.invoke
    const sources = [
      { id: 'c', provider: 'Hiddify 1', kind: 'subscription', origin: 'c'.repeat(64), title: 'Remote' },
      {
        id: 'd',
        provider: 'V2rayU 1',
        kind: 'config',
        origin: 'd'.repeat(64),
        title: 'Local',
        active: true,
        servers: 2,
      },
    ]
    window.imports = []
    api.invoke = async (method, args) => {
      if (method === 'discover_sources' && args.legacy.length === 0)
        return { sources, warnings: ['hiddify_cache'] }
      if (method === 'save_source' && !('link' in args)) {
        const source = sources.find((s) => s.id === args.source)
        window.imports.push(source.id)
        return {
          kind: source.kind,
          origin: source.origin,
          servers: 2,
          id: source.id.repeat(8) + '-0000-4000-8000-000000000001',
        }
      }
      return invoke(method, args)
    }
  })
  await button('Провайдеры').click()
  await button('Добавить провайдера').click()
  await button('Из приложений').click()
  await dialog.getByText(/Кэш Hiddify недоступен/).waitFor()
  assert.match(await dialog.innerText(), /выбран в V2rayU/)
  const remote = dialog.getByRole('checkbox', { name: /Remote/ })
  assert.ok(!(await remote.isChecked()))
  assert.ok(await dialog.getByRole('checkbox', { name: /Local/ }).isChecked())
  assert.ok(await button('Импортировать · 1').isEnabled())
  assert.doesNotMatch(await dialog.innerText(), /загрузит подписки/)
  await remote.check()
  assert.match(await dialog.innerText(), /загрузит подписки при импорте/)
  assert.deepEqual(await page.evaluate(() => window.imports), [])
  await button('Импортировать · 2').click()
  await dialog.waitFor({ state: 'hidden' })
  assert.deepEqual(await page.evaluate(() => window.imports), ['c', 'd'])
  assert.deepEqual(
    (await state()).providers.slice(2).map((p) => p.source),
    ['Hiddify', 'V2rayU'],
  )
  assert.deepEqual(await calls(), [])
  await button('Добавить провайдера').click()
  await button('Из приложений').click()
  await dialog.getByText('Обновить «Local»').waitFor()
  assert.ok(await button('Импортировать · 0').isDisabled())
})

test('macOS empty import distinguishes denied access and repeats discovery without stale warnings', async (t) => {
  const { page, button, dialog } = await desktopWindow(t, { mac: true, fresh: true })
  await page.evaluate(() => {
    const api = window.__TAURI_INTERNALS__
    const invoke = api.invoke
    let first = true
    api.invoke = async (method, args) => {
      if (method !== 'discover_sources') return invoke(method, args)
      const warnings = first ? ['hiddify_db', 'v2rayu'] : []
      first = false
      return { sources: [], warnings }
    }
  })
  await button('Добавить провайдера').click()
  await button('Из приложений').click()
  await dialog.getByText(/Не удалось прочитать базу Hiddify/).waitFor()
  assert.match(await dialog.innerText(), /прочитать записи V2rayU/)
  assert.ok(await button('Импортировать · 0').isDisabled())
  await button('Повторить поиск').click()
  await dialog.getByRole('status').waitFor({ state: 'hidden' })
  assert.match(await dialog.innerText(), /вставить ссылку или открыть файл/)
  await button('Назад').click()
  assert.ok(await button('Открыть файл').isEnabled())
})

test('macOS hidden window halts status, process, history and diagnostic timers but retains route checks', async (t) => {
  const { page, button, activate, dialog } = await desktopWindow(t, {
    mac: { interception: true, connections: true },
    plan: { autoConnect: true },
    startup: true,
  })
  await activate()
  const visible = async (value) =>
    page.evaluate(
      (shown) => window.dispatchEvent(new CustomEvent('wirepilot-visibility', { detail: shown })),
      value,
    )
  const timers = async (expected) =>
    page.waitForFunction(
      (list) => JSON.stringify([...window.intervals.values()].sort((a, b) => a - b)) === JSON.stringify(list),
      expected,
    )
  await button('Журнал').click()
  await timers([2000, 8000, 120000])
  await visible(false)
  await timers([120000])
  const before = await page.evaluate(() => window.requests.length)
  await visible(true)
  await timers([2000, 8000, 120000])
  const requests = await page.evaluate((old) => window.requests.slice(old), before)
  assert.ok(requests.includes('status') && requests.includes('connections'))
  await button('События').click()
  await timers([2500, 8000, 120000])
  await visible(false)
  await timers([120000])
  await visible(true)
  await button('Приложения').click()
  await button('Добавить приложение').click()
  await timers([3000, 8000, 120000])
  await visible(false)
  await timers([120000])
  await visible(true)
  await dialog.getByText('Test.app', { exact: true }).waitFor()
  await timers([3000, 8000, 120000])
  assert.equal(await page.evaluate(() => window.networkReads), 0)
})

test('macOS distinguishes a running ProxyBridge from an unconfirmed extension launch', async (t) => {
  const { page, button, toggle, dialog, activate } = await desktopWindow(t, {
    mac: { interception: true },
    plan: {
      interceptionEnabled: false,
      rules: [
        { id: 1, path: '/usr/bin/curl', match: 'exact', target: 'proxy', protocol: 'tcp', enabled: true },
      ],
    },
  })
  await activate()
  const notice = page.locator('.intercept')
  const confirm = () => dialog.getByRole('button', { name: 'Применить правила' }).click()
  await page.evaluate(() => (window.conflict = true))
  await button('Разрешить правила').click()
  await dialog.getByText(/разреши сетевое расширение ProxyBridge/).waitFor()
  await confirm()
  await notice.getByText(/Если ProxyBridge запущен отдельно/).waitFor()
  assert.doesNotMatch(await notice.innerText(), /Proxifier|WinDivert/)
  await page.evaluate(() => {
    window.conflict = false
    window.pending.apply = 'mac_bridge_start'
  })
  await button('Применить правила').click()
  await confirm()
  await notice.getByText(/сетевое расширение в системных настройках macOS/).waitFor()
  assert.equal(await button('Остановить перехват').count(), 0)
})

test('macOS imports saved profiles before a compatible bridge is available and stores only selected paths', async (t) => {
  const { page, button, dialog, calls, state } = await desktopWindow(t, {
    mac: {},
    fresh: true,
    ruleSources: [
      {
        id: 'snapshot',
        client: 'ProxyBridge',
        location: 'preferences',
        kind: 'settings',
        active: true,
        title: 'Work',
        count: 3,
      },
    ],
    ruleData: {
      client: 'ProxyBridge',
      rows: [
        { apps: '/Applications/Example.app', protocol: 'both', enabled: true, direct: false },
        { apps: '/usr/bin/curl', protocol: 'udp', enabled: false, direct: true },
        { apps: '/usr/bin/nc', protocol: 'tcp', enabled: true, direct: true },
      ],
    },
  })
  await button('Приложения').click()
  await page.getByText(/можно импортировать и редактировать/).waitFor()
  await button('Импорт правил').click()
  assert.equal(await page.evaluate(() => window.requests.includes('discover_rules')), false)
  await button('Найти на компьютере').click()
  await dialog.getByText('ProxyBridge · Work · Активный').click()
  assert.doesNotMatch(await dialog.innerText(), /EXE|Windows/)
  assert.match(await dialog.innerText(), /Напрямую · UDP · Выкл/)
  await dialog.getByLabel('/usr/bin/nc').uncheck()
  assert.deepEqual((await state()).rules, [])
  await button('Добавить · 2').click()
  await dialog.waitFor({ state: 'hidden' })
  const saved = await state()
  assert.equal(saved.interceptionEnabled, false)
  assert.deepEqual(
    saved.rules.map((r) => [r.path, r.match, r.protocol, r.enabled, r.target]),
    [
      ['/Applications/Example.app', 'exact', 'both', true, 'proxy'],
      ['/usr/bin/curl', 'exact', 'udp', false, 'direct'],
    ],
  )
  assert.doesNotMatch(JSON.stringify(saved), /snapshot|ProxyBridge|Work/)
  assert.deepEqual(await calls(), [])
  await page.reload()
  await button('Приложения').click()
  await page.getByTitle('/Applications/Example.app', { exact: true }).first().waitFor()
  assert.deepEqual((await state()).rules, saved.rules)
  assert.equal(
    await page.evaluate(() =>
      window.requests.some((s) => ['discover_rules', 'read_rules', 'apply'].includes(s)),
    ),
    false,
  )
})

test('macOS manual Proxifier import keeps TCP and disables fallbacks if a selector is ambiguous', async (t) => {
  const { button, dialog, calls, state } = await desktopWindow(t, {
    mac: { interception: true },
    fresh: true,
    ruleFile: {
      client: 'Proxifier',
      rows: [
        { skip: 'unresolved', harmless: false },
        {
          apps: '/Applications/Example.app/Contents/MacOS/Example',
          direct: false,
          protocol: 'tcp',
          enabled: true,
        },
        { apps: '/Applications/WirePilot.app', direct: false, protocol: 'tcp', enabled: true },
        { skip: 'default', harmless: true },
      ],
    },
  })
  await button('Приложения').click()
  await button('Импорт правил').click()
  await button('Выбрать файл').click()
  await dialog.getByText(/будут выключены/).waitFor()
  await dialog.locator('summary').click()
  await dialog.getByText(/однозначно определить/).waitFor()
  assert.equal(await dialog.getByRole('checkbox').count(), 1)
  await button('Добавить · 1').click()
  await dialog.waitFor({ state: 'hidden' })
  assert.deepEqual(
    (await state()).rules.map((r) => [r.path, r.protocol, r.enabled]),
    [['/Applications/Example.app/Contents/MacOS/Example', 'tcp', false]],
  )
  assert.deepEqual(await calls(), [])
})

test('SmartProxy links open on request without submitting the rule or changing the route', async (t) => {
  const { page, button, dialog, state, calls, activate } = await desktopWindow(t, { plan: { port: 18080 } })
  await activate()
  const before = await state()
  const commands = await calls()
  const pages = () => page.evaluate(() => window.smartProxyPages)
  const link = { name: 'SmartProxy', exact: true }
  assert.deepEqual(await pages(), [])
  await page.locator('.hero').getByRole('link', link).click()
  assert.deepEqual(await pages(), [{ page: 'home' }])
  await button('Добавить приложение').click()
  await button('Имя EXE').click()
  const name = dialog.getByLabel('Имя EXE', { exact: true })
  const store = dialog.getByRole('link', link)
  await name.fill('msedgewebview2.exe')
  assert.equal(await store.count(), 0)
  await name.fill('msedge.exe')
  await dialog.getByText('127.0.0.1:18080', { exact: true }).waitFor()
  await store.press('Enter')
  assert.deepEqual(await pages(), [{ page: 'home' }, { page: 'edge' }])
  await page.evaluate(() => (window.pending.open_smartproxy = true))
  await name.fill('firefox.exe')
  await store.click()
  await dialog.getByRole('alert').filter({ hasText: 'SmartProxy' }).waitFor()
  assert.deepEqual((await pages()).at(-1), { page: 'firefox' })
  await name.fill('client.exe')
  assert.equal(await store.count(), 0)
  await button('Отмена').click()
  assert.deepEqual(await state(), before)
  assert.deepEqual(await calls(), commands)
})

test('macOS SmartProxy hint follows the selected app and handles a disabled local port', async (t) => {
  const { page, button, dialog } = await desktopWindow(t, {
    mac: { interception: true },
    plan: { proxyEnabled: false, port: 18080 },
  })
  await button('Приложения').click()
  await button('Добавить приложение').click()
  await button('Ввести путь').click()
  const path = dialog.getByLabel('Полный путь')
  await path.fill('/Applications/Google Chrome.app')
  const hint = dialog.locator('.smartproxy-hint')
  assert.match(await hint.innerText(), /настрой локальный прокси/)
  assert.doesNotMatch(await hint.innerText(), /18080/)
  await hint.getByRole('link').click()
  assert.deepEqual(await page.evaluate(() => window.smartProxyPages), [{ page: 'chrome' }])
  await path.fill('/Applications/Safari.app')
  assert.equal(await hint.count(), 0)
})

test('the English preview links to SmartProxy from Overview and the selected browser process', async (t) => {
  const { page, button, dialog } = await open(t, false, false, 'en-US')
  const home = page.locator('.hero').getByRole('link', { name: 'SmartProxy' })
  assert.equal(await home.getAttribute('href'), 'https://github.com/salarcode/SmartProxy#download-from-store')
  await button('Add application').click()
  await dialog.locator('.picker button').filter({ hasText: 'chrome.exe' }).click()
  const hint = dialog.locator('.smartproxy-hint')
  assert.match(await hint.innerText(), /browser interception off.*SOCKS5.*127\.0\.0\.1:2316/)
  const link = hint.getByRole('link')
  assert.equal(await link.getAttribute('target'), '_blank')
  assert.equal(
    await link.getAttribute('href'),
    'https://chromewebstore.google.com/detail/smartproxy/jogcnplbkgkfdakgdenhlpcfhjioidoj',
  )
})

test('macOS explains DNS retries and the TCP-only workaround for UDP proxy rules in English', async (t) => {
  const { page, button, dialog } = await desktopWindow(t, { mac: { interception: true } })
  await button('Настройки').click()
  await page.locator('#language').selectOption('en')
  await button('Applications').click()
  await button('Add application').click()
  await button('UDP').click()
  const hint = dialog.getByText(/DNS retries use TCP outside the proxy/)
  assert.match(await hint.innerText(), /choose TCP to keep all UDP traffic on the system route/)
  await button('TCP').click()
  assert.equal(await hint.count(), 0)
})

test('macOS application rules use exact app or Unix paths and never send Windows selectors', async (t) => {
  const { page, button, dialog, state, calls, activate, toggle } = await desktopWindow(t, {
    mac: { interception: true },
  })
  await activate()
  await button('Приложения').click()
  assert.ok(await button('Импорт правил').isEnabled())
  await button('Добавить приложение').click()
  assert.equal(await button('Имя EXE').count(), 0)
  assert.equal(await button('Подстрока').count(), 0)
  await button('Выбрать приложение').click()
  assert.equal(await button('TCP и UDP').getAttribute('aria-pressed'), 'true')
  const hint = dialog.getByText(/Провайдер должен поддерживать UDP/)
  assert.match(
    await hint.innerText(),
    /DNS.*по TCP в обход прокси.*выбери «TCP».*весь UDP шёл системным маршрутом/,
  )
  await button('Добавить правило').click()
  await dialog.waitFor({ state: 'hidden' })
  assert.equal((await calls()).at(-1).op, 'publish')
  await button('Добавить приложение').click()
  await button('Ввести путь').click()
  const value = dialog.getByLabel('Полный путь')
  await value.fill('/Applications/WirePilot.app')
  await button('Добавить правило').click()
  await dialog.getByText(/системных компонентов/).waitFor()
  await value.fill('/usr/bin/curl')
  await button('TCP').click()
  assert.equal(await hint.count(), 0)
  await button('Добавить правило').click()
  await dialog.waitFor({ state: 'hidden' })
  assert.equal((await calls()).at(-1).op, 'publish')
  assert.deepEqual(
    (await state()).rules.map((r) => r.path),
    ['/Applications/Choice.app', '/usr/bin/curl'],
  )
  await button('Обзор').click()
  await button('Разрешить правила').click()
  assert.match(await dialog.innerText(), /При сбое возможен прямой выход/)
  assert.match(await dialog.innerText(), /Провайдер должен поддерживать UDP/)
  assert.match(await dialog.innerText(), /Путь к приложению · TCP и UDP/)
  assert.equal((await calls()).at(-1).op, 'publish')
  await button('Применить правила').click()
  await page.locator('.link-status').getByText('ProxyBridge · TCP и UDP/IPv4').waitFor()
  assert.equal((await calls()).at(-1).op, 'apply')
  assert.deepEqual(
    (await calls()).at(-1).rules.map((r) => [r.protocol, r.match]),
    [
      ['both', 'exact'],
      ['tcp', 'exact'],
    ],
  )
  assert.ok(await button('Добавить приложение').isEnabled())
  await toggle('Правило · Choice.app').click()
  await button('Отмена').click()
  assert.equal((await calls()).at(-1).op, 'apply')
  assert.ok(await toggle('Правило · Choice.app').isChecked())
  await toggle('Правило · Choice.app').click()
  await button('Продолжить').click()
  await page
    .locator('.link-status')
    .getByText(/^(Активен|ProxyBridge · TCP\/IPv4)$/)
    .waitFor()
  assert.deepEqual(
    (await calls()).slice(-2).map((c) => c.op),
    ['release', 'apply'],
  )
  assert.ok(!(await toggle('Правило · Choice.app').isChecked()))
  await page.reload()
  await activate()
  await page
    .locator('.link-status')
    .getByText(/^(Активен|ProxyBridge · TCP\/IPv4)$/)
    .waitFor()
  assert.doesNotMatch(await page.locator('body').innerText(), /Windows|EXE|администратора|WinDivert/)
  await page.evaluate(() => {
    window.pending.bridge_status = 'mac_bridge_offline'
    document.dispatchEvent(new Event('visibilitychange'))
  })
  await page.getByText(/ProxyBridge остановился/).waitFor()
  assert.equal(await button('Восстановить перехват').count(), 0)
  await button('Остановить перехват').click()
  await button('Остановить').click()
  assert.equal((await calls()).at(-1).op, 'release')
  assert.ok(await button('Добавить приложение').isEnabled())
})

test('macOS import keeps the active route on cancellation and applies only new rules after confirmation', async (t) => {
  const old = {
    id: 1,
    path: '/Applications/Draft.app',
    match: 'exact',
    target: 'proxy',
    protocol: 'tcp',
    enabled: true,
  }
  const { page, button, dialog, state, calls, activate } = await desktopWindow(t, {
    mac: { interception: true },
    plan: { interceptionEnabled: true, rules: [old] },
    ruleSources: [{ id: 'pb', client: 'ProxyBridge', kind: 'settings', location: 'preferences', count: 2 }],
    ruleData: {
      client: 'ProxyBridge',
      rows: [
        { apps: old.path, enabled: true, direct: false, protocol: 'tcp' },
        { apps: '/usr/bin/curl', enabled: true, direct: false, protocol: 'udp' },
      ],
    },
  })
  await activate()
  await page.locator('.link-status').getByText('ProxyBridge · TCP/IPv4').waitFor()
  await button('Приложения').click()
  await button('Импорт правил').click()
  await button('Найти на компьютере').click()
  await dialog.locator('.detected-rules button').click()
  assert.equal(await dialog.getByRole('checkbox').count(), 1)
  await button('Добавить · 1').click()
  const check = page.getByRole('dialog').filter({ hasText: 'Обновить правила ProxyBridge?' })
  await check.getByRole('button', { name: 'Отмена' }).click()
  assert.deepEqual((await state()).rules, [old])
  assert.equal((await calls()).at(-1).op, 'apply')
  await button('Добавить · 1').click()
  await button('Продолжить').click()
  await dialog.waitFor({ state: 'hidden' })
  assert.deepEqual(
    (await calls()).slice(-2).map((c) => c.op),
    ['release', 'apply'],
  )
  assert.deepEqual((await calls()).at(-1).rules, [
    old,
    { ...old, id: 2, path: '/usr/bin/curl', protocol: 'udp' },
  ])
  assert.deepEqual((await state()).rules, (await calls()).at(-1).rules)
})

test('macOS leaves existing TCP rules intact until edited and keeps UDP out of TCP journal matches', async (t) => {
  const old = {
    id: 1,
    path: '/Applications/Draft.app',
    match: 'exact',
    target: 'proxy',
    protocol: 'tcp',
    enabled: true,
  }
  const { page, button, dialog, state, calls, activate } = await desktopWindow(t, {
    mac: { interception: true, connections: true },
    plan: { interceptionEnabled: true, rules: [old] },
  })
  await activate()
  const status = page.locator('.link-status')
  await status.getByText('ProxyBridge · TCP/IPv4').waitFor()
  assert.deepEqual((await calls()).at(-1).rules, [old])
  await button('Изменить правило · Draft.app').click()
  assert.equal(await button('TCP').getAttribute('aria-pressed'), 'true')
  await button('UDP').click()
  await button('Сохранить').click()
  await button('Продолжить').click()
  await dialog.waitFor({ state: 'hidden' })
  await status.getByText('ProxyBridge · UDP/IPv4').waitFor()
  assert.deepEqual((await state()).rules, [{ ...old, protocol: 'udp' }])
  assert.deepEqual(
    (await calls()).slice(-2).map((c) => c.op),
    ['release', 'apply'],
  )
  await page.reload()
  await activate()
  await status.getByText('ProxyBridge · UDP/IPv4').waitFor()
  assert.deepEqual((await calls()).at(-1).rules, [{ ...old, protocol: 'udp' }])
  await button('Журнал').click()
  await page.locator('.conn-rule').getByText('Нет правила').waitFor()
  await button('Изменить правило · Draft.app').click()
  assert.equal(await button('UDP').getAttribute('aria-pressed'), 'true')
  await button('TCP и UDP').click()
  await button('Сохранить').click()
  await button('Продолжить').click()
  await dialog.waitFor({ state: 'hidden' })
  await page
    .locator('.conn-rule')
    .getByText(/Перехват/)
    .waitFor()
  assert.deepEqual((await calls()).at(-1).rules, [{ ...old, protocol: 'both' }])
})

test('macOS overlapping status checks cannot dismiss the Cisco import or race certificate selection', async (t) => {
  const { page, button, dialog, calls } = await desktopWindow(t, {
    mac: { vpn: true, cisco: true },
    fresh: true,
    ciscoConnected: false,
    vpn: { available: true, configured: false, running: false, importable: true },
  })
  await button('Рабочий VPN').click()
  await button('Из Cisco').click()
  const count = await page.evaluate(() => {
    const api = window.__TAURI_INTERNALS__
    const invoke = api.invoke
    let reads = 0
    api.invoke = async (method, args) => {
      if (method === 'cisco_status') {
        if (++reads > 1 && window.finishRead) throw 'oc_busy'
        if (reads === 1) await new Promise((resolve) => (window.finishRead = resolve))
      }
      return invoke(method, args)
    }
    document.dispatchEvent(new Event('visibilitychange'))
    window.dispatchEvent(new CustomEvent('wirepilot-visibility', { detail: true }))
    return reads
  })
  assert.equal(count, 1)
  await button('Перенести').click()
  assert.deepEqual(await calls(), [])
  await page.evaluate(() => {
    window.finishRead()
    delete window.finishRead
  })
  await dialog.waitFor({ state: 'hidden' })
  assert.deepEqual(await calls(), [{ op: 'openconnect_import' }])
})

test('macOS Cisco import keeps identity selection in Keychain and reports interactive login requests', async (t) => {
  const { page, button, toggle, dialog } = await desktopWindow(t, {
    mac: { vpn: true },
    fresh: true,
    ciscoInstalled: false,
    ciscoConnected: false,
    vpn: { available: true, configured: false, running: false, importable: true },
  })
  await button('Рабочий VPN').click()
  await button('Из Cisco').click()
  assert.match(await dialog.innerText(), /шлюз и группу из Cisco/)
  await page.evaluate(() => (window.vpnFailure = 'oc_ambiguous'))
  await button('Перенести').click()
  await dialog.getByText(/несколько сертификатов/).waitFor()
  assert.doesNotMatch(await dialog.innerText(), /Импортируй настройки/)
  await page.evaluate(() => (window.vpnFailure = 'oc_cancelled'))
  await button('Перенести').click()
  await dialog.getByText(/Выбор сертификата отменён/).waitFor()
  await page.evaluate(() => (window.vpnFailure = null))
  await button('Перенести').click()
  await dialog.waitFor({ state: 'hidden' })
  await toggle('Туннель OpenConnect').click()
  await page.getByText(/Разрешать всегда/).waitFor()
  await page.evaluate(() => (window.vpnFailure = 'oc_keychain'))
  await button('Подключить').click()
  await dialog.getByText(/Нет доступа к профилю OpenConnect/).waitFor()
  await page.evaluate(() => (window.vpnFailure = 'oc_interaction'))
  await button('Подключить').click()
  await dialog.getByText(/дополнительное подтверждение/).waitFor()
})

test('macOS never substitutes another VPN or starts interception when the selected client is unavailable', async (t) => {
  for (const [cisco, vpn, ciscoError] of [
    [false, false],
    [true, false],
    [true, true, 'cisco_state_unknown'],
  ]) {
    const { page, calls, activate } = await desktopWindow(t, {
      mac: { cisco, vpn, interception: true },
      ciscoInstalled: cisco && !ciscoError,
      ciscoError,
      ciscoConnected: false,
      vpnClient: 'openconnect',
      vpn: vpn && { available: false, configured: true, running: false, error: ciscoError },
      plan: {
        autoConnect: true,
        interceptionEnabled: true,
        rules: [
          { id: 1, path: '/usr/bin/curl', match: 'exact', target: 'proxy', protocol: 'tcp', enabled: true },
        ],
      },
    })
    await activate()
    assert.deepEqual(
      (await calls()).map((c) => c.op),
      ['start', 'probe', 'publish'],
    )
    assert.match(
      await page.locator('body').innerText(),
      ciscoError ? /состояние туннеля Cisco/ : /Для OpenConnect установи полный пакет WirePilot/,
    )
  }
})

test('macOS VPN capabilities enable Cisco or OpenConnect independently of Windows elevation', async (t) => {
  for (const open of [false, true]) {
    const { page, button, toggle, calls, activate } = await desktopWindow(t, {
      mac: { vpn: open, cisco: !open },
      ciscoInstalled: !open,
      ciscoConnected: false,
      vpn: open ? { available: true, configured: true, running: false, importable: false } : undefined,
      plan: { autoConnect: true },
      startup: true,
    })
    await activate()
    const op = open ? 'openconnect_set' : 'cisco_set'
    assert.deepEqual(
      (await calls()).map((c) => c.op),
      [op, 'start', 'probe', 'publish'],
    )
    await button('Рабочий VPN').click()
    assert.doesNotMatch(await page.locator('body').innerText(), /Windows|EXE|администратора|WinDivert/)
    const control = toggle(open ? 'Туннель OpenConnect' : 'Туннель Cisco')
    assert.equal(await control.isChecked(), true)
    await control.click()
    await button('Отключить').click()
    assert.deepEqual((await calls()).at(-1), { op, enabled: false })
    await button('Настройки').click()
    assert.equal(await toggle('Запускать при входе в macOS').count(), 0)
    assert.equal(await page.evaluate(() => window.requests.includes('startup_options')), false)
  }
})

test('saved plans automatically publish the fixed port and apply rules without mode or power switches', async (t) => {
  const { page, button, toggle, dialog, calls, state, activate } = await desktopWindow(t)
  await activate()
  const plan = await state()
  const proxy = toggle('Локальный прокси')
  const intercept = toggle('Перехват приложений')
  assert.equal(await proxy.count(), 0)
  assert.equal(await intercept.count(), 0)
  assert.equal(plan.port, 2317)
  assert.equal(plan.proxyEnabled, true)
  assert.equal(plan.interceptionEnabled, true)
  assert.deepEqual(await page.evaluate(() => window.choices), [
    { reserved: [], requested: null },
    { reserved: [2317], requested: null },
  ])
  assert.match(await button('Проверить маршрут').textContent(), /HTTPS · 25 мс/)
  assert.equal(await page.locator('.address span').textContent(), '127.0.0.1:2317')
  assert.doesNotMatch(await page.locator('body').textContent(), /30270/)
  assert.deepEqual(await calls(), [
    ...['start', 'probe'].map((op) => ({
      op,
      provider: 1,
      source: 'aaaaaaaa-0000-4000-8000-000000000001',
      selected: 0,
      port: 30270,
    })),
    { op: 'publish', port: 2317 },
    { op: 'apply', rules: plan.rules.map((r) => ({ match: 'exact', ...r })) },
  ])
  assert.equal(await button('Этот компьютер').count(), 0)
  assert.equal(await button('Демо-режим').count(), 0)
  assert.equal(await button('Остановить перехват').count(), 0)
  await toggle('Туннель Cisco').click()
  await dialog.getByText(/смогут пойти напрямую/).waitFor()
  await button('Отмена').click()
  assert.ok((await calls()).every((r) => !['release', 'cisco_set'].includes(r.op)))
  await toggle('Туннель Cisco').click()
  await button('Отключить').click()
  await dialog.waitFor({ state: 'hidden' })
  assert.deepEqual(
    (await calls()).slice(-3).map((c) => c.op),
    ['release', 'cisco_set', 'apply'],
  )
  await button('Настройки').click()
  assert.equal(await page.getByText('Режим работы').count(), 0)
  await button('Завершить сессию').click()
  await button('Завершить').click()
  await button('Обзор').click()
  await button('Подключить').click()
  await activate()
  assert.deepEqual(
    (await calls()).slice(-5).map((c) => c.op),
    ['quit', 'start', 'probe', 'publish', 'apply'],
  )
})

test('old closed ports need consent, then follow the provider on subsequent launches', async (t) => {
  const { page, button, calls, state, activate } = await desktopWindow(t, { plan: { proxyEnabled: false } })
  await activate()
  assert.deepEqual(
    (await calls()).map((c) => c.op),
    ['start', 'probe', 'apply'],
  )
  await button('Разрешить').click()
  assert.deepEqual((await calls()).at(-1), { op: 'publish', port: 2317 })
  assert.equal((await state()).proxyEnabled, true)
  await page.reload()
  await activate()
  assert.deepEqual(
    (await calls()).map((c) => c.op),
    ['start', 'probe', 'publish', 'apply'],
  )
})

test('VPN changes require a confirmed release, even when the tunnel is already connected', async (t) => {
  const { page, button, toggle, dialog, calls, activate } = await desktopWindow(t)
  await activate()
  await page.evaluate(() => (window.pending.release = 'worker_timeout'))
  await toggle('Туннель Cisco').click()
  await button('Отключить').click()
  await dialog.getByRole('alert').waitFor()
  assert.equal((await calls()).at(-1).op, 'release')
  assert.ok((await calls()).every((c) => c.op !== 'cisco_set'))
})

test('a successful VPN change must not hide a failed relay restart', async (t) => {
  const { page, button, toggle, dialog, calls, activate } = await desktopWindow(t)
  await activate()
  await page.evaluate(() => (window.pending.apply = 'firewall_failed'))
  await button('Рабочий VPN').click()
  await toggle('Туннель Cisco').click()
  await button('Отключить').click()
  await dialog.waitFor({ state: 'hidden' })
  await page
    .locator('.toast.error')
    .getByText(/Правила не применены/)
    .waitFor()
  await page
    .getByRole('alert')
    .filter({ hasText: /брандмауэра/ })
    .waitFor()
  assert.deepEqual(
    (await calls()).slice(-3).map((c) => c.op),
    ['release', 'cisco_set', 'apply'],
  )
})

test('live port changes keep old bind on errors, honor a saved busy port and stay independent from interception', async (t) => {
  const { page, button, dialog, toggle, calls, state, activate } = await desktopWindow(t, {
    busyPort: 18081,
    plan: { port: 18081 },
  })
  await activate()
  await page
    .locator('.proxy-error')
    .getByText(/Порт занят/)
    .waitFor()
  assert.equal((await state()).port, 18081)
  await button('Добавить приложение').click()
  await button('Имя EXE').click()
  await dialog.getByLabel('Имя EXE', { exact: true }).fill('chrome.exe')
  const hint = dialog.locator('.smartproxy-hint')
  assert.match(await hint.innerText(), /настрой локальный прокси/)
  assert.doesNotMatch(await hint.innerText(), /18081/)
  await button('Отмена').click()
  assert.deepEqual(
    (await calls()).map((x) => x.op),
    ['start', 'probe', 'publish', 'apply'],
  )
  await page
    .locator('.link-status')
    .getByText(/^(Активен|ProxyBridge · TCP\/IPv4)$/)
    .waitFor()
  const edit = async (value) => {
    await dialog.getByLabel('Порт HTTP и SOCKS5').fill(String(value))
    await dialog.getByRole('button', { name: 'Сохранить' }).click()
  }
  await button('Изменить порт').click()
  for (const port of [0, 1023, 34010, 34011, 65536]) {
    await edit(port)
    assert.match(await dialog.getByRole('alert').textContent(), /1024/)
  }
  await edit(18080)
  await dialog.waitFor({ state: 'hidden' })
  assert.deepEqual((await calls()).at(-1), { op: 'publish', port: 18080 })
  assert.equal((await state()).port, 18080)
  await button('Изменить порт').click()
  await edit(18081)
  assert.match(await dialog.getByRole('alert').textContent(), /Порт занят/)
  assert.equal((await state()).port, 18080)
  assert.equal(await page.locator('.address span').textContent(), '127.0.0.1:18080')
  await edit(1024)
  await dialog.waitFor({ state: 'hidden' })
  assert.equal((await state()).port, 1024)
  await button('Изменить порт').click()
  await edit(65535)
  await dialog.waitFor({ state: 'hidden' })
  assert.equal((await state()).port, 65535)
  assert.deepEqual((await calls()).at(-1), { op: 'publish', port: 65535 })
  await page.reload()
  await activate()
  assert.equal(await page.locator('.address span').textContent(), '127.0.0.1:65535')
  assert.deepEqual(await page.evaluate(() => window.choices), [{ reserved: [65535], requested: null }])
})

test('the first enabled proxy rule starts both outputs from idle and the last stops only the relay', async (t) => {
  const { page, button, toggle, calls, activate } = await desktopWindow(t, { plan: { autoConnect: false } })
  await button('Подключить').waitFor()
  await toggle('Правило · draft.exe').click()
  assert.deepEqual(await calls(), [])
  await toggle('Правило · draft.exe').click()
  await activate()
  assert.deepEqual(
    (await calls()).map((c) => c.op),
    ['start', 'probe', 'publish', 'apply'],
  )
  await toggle('Правило · draft.exe').click()
  await page.getByText('Перехват не требуется').waitFor()
  assert.equal((await calls()).at(-1).op, 'release')
  assert.match(await page.locator('.link-status').innerText(), /HTTP и SOCKS5/)
})

test('live modifications sync enabled rules, retain the confirmed plan after rejection and release an empty relay', async (t) => {
  const { page, button, toggle, dialog, calls, state, activate } = await desktopWindow(t)
  await activate()
  const old = await state()
  await button('Приложения').click()
  assert.ok(await button('Импорт правил').isEnabled())
  await button('Добавить приложение').click()
  await button('Имя EXE').click()
  await dialog.getByLabel('Имя EXE', { exact: true }).fill('added.exe')
  await page.evaluate(() => (window.pending.sync_rules = 'rules_rolled_back'))
  await button('Добавить правило').click()
  await dialog
    .getByRole('alert')
    .filter({ hasText: /Восстановлены предыдущие/ })
    .waitFor()
  assert.deepEqual(await state(), old)
  await page.evaluate(() => delete window.pending.sync_rules)
  await button('Добавить правило').click()
  await dialog.waitFor({ state: 'hidden' })
  assert.equal((await state()).rules.length, 4)
  assert.deepEqual((await calls()).at(-1), {
    op: 'sync_rules',
    rules: (await state()).rules.map((r) => ({ match: 'exact', ...r })),
  })
  await button('Изменить правило · added.exe').click()
  await toggle('Только TCP').click()
  await button('Сохранить').click()
  await dialog.waitFor({ state: 'hidden' })
  assert.equal((await state()).rules.at(-1).protocol, 'tcp')
  await page.evaluate(() => (window.pending.toggle = 'bridge_unavailable'))
  await toggle('Правило · draft.exe').click()
  assert.ok((await state()).rules[0].enabled)
  await page.evaluate(() => delete window.pending.toggle)
  await toggle('Правило · draft.exe').click()
  assert.equal((await state()).rules[0].enabled, false)
  await button('Выше · monitor.exe').click()
  assert.equal((await state()).rules[0].id, 12)
  await button('Изменить правило · added.exe').click()
  await button('Удалить правило').click()
  await button('Удалить').click()
  await dialog.waitFor({ state: 'hidden' })
  assert.equal((await calls()).at(-1).op, 'release')
  assert.equal((await state()).interceptionEnabled, true)
  await toggle('Правило · draft.exe').click()
  assert.equal((await calls()).at(-1).op, 'apply')
  await button('Изменить правило · monitor.exe').click()
  await button('Удалить правило').click()
  await button('Удалить').click()
  await dialog.waitFor({ state: 'hidden' })
  assert.equal((await calls()).at(-1).op, 'sync_rules')
  assert.equal((await state()).rules.length, 2)
  assert.ok((await calls()).every((r) => !['stop', 'unpublish', 'quit'].includes(r.op)))
})

test('live source selection rebinds by encrypted record and index, automatic reserve does not change policy', async (t) => {
  const { page, button, dialog, calls, state, activate } = await desktopWindow(t)
  await activate()
  await button('Сервер · Primary').click()
  await dialog.locator('.node-row').last().click()
  assert.deepEqual(
    (await calls()).slice(-2),
    ['replace', 'probe'].map((op) => ({
      op,
      port: 30270,
      provider: 1,
      source: 'aaaaaaaa-0000-4000-8000-000000000001',
      selected: 1,
    })),
  )
  assert.equal((await state()).providers[0].selected, 1)
  await page.evaluate(() => window.probes.push('probe_timeout'))
  await button('Проверить маршрут').click()
  await page.getByText('Работает резерв').waitFor()
  assert.deepEqual(
    (await calls()).slice(-2),
    ['replace', 'probe'].map((op) => ({
      op,
      port: 30270,
      provider: 2,
      source: 'bbbbbbbb-0000-4000-8000-000000000001',
      selected: 0,
    })),
  )
  assert.deepEqual((await state()).route, [1, 2])
  await button('Вернуть основной').click()
  await activate()
  assert.equal((await calls()).at(-1).selected, 1)
  await button('Провайдеры').click()
  await button('Редактировать Primary').click()
  assert.ok(await button('Удалить провайдера').isDisabled())
  await button('Закрыть').click()
  await button('Добавить провайдера').click()
  await button('Найти на компьютере').click()
  await dialog.getByRole('checkbox').waitFor()
  assert.ok(await dialog.getByRole('checkbox').isDisabled())
  assert.ok(await button('Импортировать · 0').isDisabled())
})
test('live mode warns about conflicts, fails closed on probe errors and never releases without consent', async (t) => {
  const { page, button, dialog, calls, activate } = await desktopWindow(t, { conflict: true })
  await page.getByText(/При запуске обнаружен ProxyBridge/).waitFor()
  await activate()
  assert.deepEqual(
    (await calls()).map((x) => x.op),
    ['start', 'probe', 'publish'],
  )
  await button('Применить правила').click()
  await dialog.getByText(/WinDivert/).waitFor()
  await dialog.getByText(/34010/).waitFor()
  assert.equal(await dialog.locator('.confirm-rules > div').count(), 2)
  await dialog.getByRole('button', { name: 'Применить правила' }).click()
  await page
    .locator('.intercept')
    .getByText(/Перехват занят ProxyBridge/)
    .waitFor()
  assert.equal(await button('Остановить перехват').count(), 0)
  await page.evaluate(() => {
    window.conflict = false
  })
  await button('Применить правила').click()
  await dialog.getByRole('button', { name: 'Применить правила' }).click()
  await page
    .locator('.link-status')
    .getByText(/^(Активен|ProxyBridge · TCP\/IPv4)$/)
    .waitFor()
  await page.evaluate(() => window.probes.push('probe_unavailable'))
  await button('Проверить маршрут').click()
  await page.getByText('Маршрут не подтверждён').waitFor()
  assert.ok((await calls()).every((r) => r.op !== 'replace'))
  await page.evaluate(() => window.probes.push('probe_failed', 'probe_timeout'))
  await button('Проверить маршрут').click()
  await page.getByText('Маршрут недоступен').waitFor()
  assert.equal(await button('Остановить перехват').count(), 0)
  assert.ok((await calls()).every((r) => !['stop', 'release', 'quit'].includes(r.op)))
})

test('live mode rejects incomplete bundles and profiles; unprivileged sessions use only the public proxy', async (t) => {
  for (const options of [
    { empty: true },
    { bad: true },
    { user: true },
    { conflict: true, plan: { proxyEnabled: false } },
  ]) {
    const { page, calls, activate } = await desktopWindow(t, options)
    if (options.user) {
      await activate()
      await page.getByText(/от имени администратора/).waitFor()
      assert.deepEqual(
        (await calls()).map((x) => x.op),
        ['start', 'probe', 'publish'],
      )
    } else assert.deepEqual(await calls(), [])
    if (options.bad)
      await page.getByText(/Распакуй весь архив WirePilot|Распакуй весь архив в новую папку/).waitFor()
    for (const width of [860, 390]) {
      await page.setViewportSize({ width, height: 700 })
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), width)
    }
  }
})

test('import shows distinct pending states and waits for a complete catalog before connecting', async (t) => {
  const { page, button, dialog, activate, calls } = await desktopWindow(t, {
    fresh: true,
    waitForImport: true,
  })
  await button('Добавить провайдера').click()
  await button('Найти на компьютере').click()
  assert.ok(await button('Ищу провайдеров…').isDisabled())
  assert.equal(await dialog.locator('form').getAttribute('aria-busy'), 'true')
  await page.evaluate(() => window.finishDiscovery())
  await dialog.getByText('Подписка · 2 сервера').waitFor()
  await button('Импортировать · 1').click()
  assert.ok(await button('Импортирую серверы…').isDisabled())
  assert.equal(await dialog.locator('form').getAttribute('aria-busy'), 'true')
  assert.deepEqual(await calls(), [])
  await page.evaluate(() => window.finishImport())
  await activate()
})

test('a fresh subscription tries a second server before publishing and pins only the verified choice', async (t) => {
  const { page, button, activate, calls, state } = await desktopWindow(t, {
    fresh: true,
    confirmed: true,
    hold: true,
  })
  await page.evaluate(() => window.probes.push('probe_timeout'))
  await button('Добавить провайдера').click()
  await button('Найти на компьютере').click()
  await button('Импортировать · 1').click()
  await activate()
  const plan = await state()
  assert.deepEqual(plan.route, [1])
  assert.equal(plan.providers[0].selected, 1)
  assert.equal(plan.providers[0].country, 'de')
  assert.equal(plan.providers[0].initialAlternatives, undefined)
  assert.deepEqual(
    (await calls()).map((c) => [c.op, c.selected]),
    [
      ['start', 0],
      ['probe', 0],
      ['replace', 1],
      ['publish', undefined],
    ],
  )
  await page.reload()
  await activate()
  assert.deepEqual(
    (await calls()).filter((c) => c.provider).map((c) => c.selected),
    [1, 1],
  )
  assert.deepEqual(await state(), plan)
})

test('no more than three new subscription nodes are tried and old selections stay pinned', async (t) => {
  const { page, calls, state, activate } = await desktopWindow(t, {
    mixed: true,
    confirmed: true,
    controlledChecks: true,
    providerOptions: [{ initialAlternatives: ['de', 'fi'] }],
  })
  await activate()
  assert.equal((await state()).providers[0].initialAlternatives, undefined)
  await page.evaluate(() => window.probes.push('config_rejected'))
  await page.getByRole('button', { name: 'Проверить маршрут' }).click()
  await page.locator('.hero-target').filter({ hasText: 'Backup' }).waitFor()
  assert.deepEqual(
    (await calls()).filter((c) => c.op === 'replace').map((c) => [c.provider, c.selected]),
    [[2, 0]],
  )
})

test('first live import starts only the desired services; a stale source cannot confirm a binding', async (t) => {
  const { page, button, dialog, activate, calls, state } = await desktopWindow(t, { fresh: true })
  await button('Добавить провайдера').click()
  await button('Найти на компьютере').click()
  await button('Импортировать · 1').click()
  await dialog.waitFor({ state: 'hidden' })
  assert.deepEqual((await state()).route, [1])
  await activate()
  assert.deepEqual(
    (await calls()).map((x) => x.op),
    ['start', 'probe', 'publish'],
  )
  await page.evaluate(() => {
    window.stale = true
    document.dispatchEvent(new Event('visibilitychange'))
  })
  await page.getByText('Маршрут не подтверждён').waitFor()
  assert.equal(await button('Включить перехват').count(), 0)
  assert.deepEqual(
    (await calls()).map((x) => x.op),
    ['start', 'probe', 'publish'],
  )
  await button('Завершить сессию').click()
  await button('Завершить').click()
  await page.getByText('Нет подключения', { exact: true }).waitFor()
  assert.equal((await calls()).at(-1).op, 'quit')
})

test('live provider changes under interception preserve the last confirmed assignment and serialize polling', async (t) => {
  const { page, button, dialog, activate, calls, state } = await desktopWindow(t)
  await activate()
  const primary = page.getByLabel('Основной провайдер')
  await page.evaluate(() => (window.pending.replace = 'replace_rolled_back'))
  await primary.selectOption('2')
  await page.getByText(/Восстановлен прежний провайдер/).waitFor()
  assert.equal(await primary.inputValue(), '1')
  assert.deepEqual((await state()).route, [1, 2])
  assert.match(await button('Проверить маршрут').innerText(), /25 мс/)
  await page.evaluate(() => {
    delete window.pending.replace
    window.pause = 'replace'
  })
  await primary.selectOption('2')
  await page.waitForFunction(() => !!window.resume)
  assert.ok(await primary.isDisabled())
  await page.evaluate(() => {
    document.dispatchEvent(new Event('visibilitychange'))
    window.resume()
  })
  await page.locator('.hero-target').filter({ hasText: 'Backup' }).waitFor()
  assert.deepEqual((await state()).route, [2, 1])
  assert.equal(await button('Завершить сессию').count(), 0)
  await button('Провайдеры').click()
  await button('Добавить провайдера').click()
  await button('Добавить из буфера').click()
  await button('Импортировать').click()
  await dialog.waitFor({ state: 'hidden' })
  assert.equal((await state()).providers.length, 3)
  await button('Обзор').click()
  await page.getByLabel('Добавить резерв').selectOption('3')
  assert.deepEqual((await state()).route, [2, 1, 3])
  const title = (await state()).providers[2].title
  await button('Резерв выше · ' + title).click()
  assert.deepEqual((await state()).route, [2, 3, 1])
  await button('Убрать из резерва · Primary').click()
  assert.deepEqual((await state()).route, [2, 3])
  assert.deepEqual(
    (await calls()).map((c) => c.op),
    ['start', 'probe', 'publish', 'apply', 'replace', 'probe', 'replace', 'probe'],
  )
})

test('live source edits discard rejected copies and keep a confirmed replacement despite observer failure', async (t) => {
  const { page, button, dialog, activate, calls, state } = await desktopWindow(t)
  await activate()
  const original = await state()
  await button('Провайдеры').click()
  await page.getByLabel('Расход трафика').first().waitFor()
  await button('Редактировать Primary').click()
  await button('Конфигурация').click()
  await button('Показать конфиг').click()
  await dialog.getByLabel('Текст конфигурации').fill('synthetic-edited')
  await page.evaluate(() => (window.pending.replace = 'replace_rolled_back'))
  await button('Сохранить локально').click()
  await dialog.getByRole('alert').waitFor()
  assert.deepEqual(await state(), original)
  const replacement = 'dddddddd-0000-4000-8000-000000000001'
  assert.deepEqual(await page.evaluate(() => window.removed), [replacement])
  await page.evaluate(() => {
    delete window.pending.replace
    window.probes.push('probe_unavailable')
  })
  await button('Сохранить локально').click()
  await dialog.waitFor({ state: 'hidden' })
  assert.deepEqual(await page.evaluate(() => window.removed), [replacement, original.providers[0].sourceId])
  assert.equal((await state()).providers[0].sourceId, replacement)
  assert.equal((await state()).providers[0].total, 4096)
  assert.doesNotMatch(JSON.stringify([await state(), await calls()]), /synthetic-edited/)
  await button('Обзор').click()
  await page.getByText('Маршрут не подтверждён').waitFor()
  assert.equal(await button('Завершить сессию').count(), 0)
  assert.equal((await calls()).at(-1).source, replacement)
})

test('live rule import keeps the preview on rejection and confirms the full updated list on retry', async (t) => {
  const { page, button, dialog, calls, state, activate } = await desktopWindow(t, {
    ruleFile: {
      client: 'ProxyBridge',
      rows: [{ apps: 'imported.exe', enabled: true, direct: false, protocol: 'tcp' }],
    },
  })
  await activate()
  const plan = await state()
  await button('Приложения').click()
  await button('Импорт правил').click()
  await button('Выбрать файл').click()
  await page.evaluate(() => (window.pending.sync_rules = 'rules_rolled_back'))
  await button('Добавить · 1').click()
  await dialog
    .getByRole('alert')
    .filter({ hasText: /Восстановлены предыдущие/ })
    .waitFor()
  assert.deepEqual(await state(), plan)
  await page.evaluate(() => delete window.pending.sync_rules)
  await button('Добавить · 1').click()
  await dialog.waitFor({ state: 'hidden' })
  assert.equal((await state()).rules.at(-1).path, 'imported.exe')
  assert.equal((await calls()).at(-1).op, 'sync_rules')
})

test('live diagnostics keep session events separate, filter failures and clear only on confirmation', async (t) => {
  const { page, button, toggle, calls, activate } = await desktopWindow(t)
  await activate()
  await button('Журнал').click()
  const plan = page.locator('.conn-row .conn-rule')
  await plan.filter({ hasText: /Перехват/ }).waitFor()
  assert.doesNotMatch(await plan.textContent(), /2317|30270/)
  await button('События').click()
  const entries = page.locator('.diagnostic-lines > div')
  await entries.first().waitFor()
  assert.equal(await entries.count(), 2)
  await page.getByLabel('Только ошибки').check()
  assert.equal(await entries.count(), 1)
  assert.match(await entries.first().textContent(), /probe_timeout/)
  await button('Очистить историю').click()
  await button('Отмена').click()
  assert.equal(await entries.count(), 1)
  await button('Очистить историю').click()
  await button('Удалить историю?').click()
  await page.getByText('История очищена').waitFor()
  assert.equal(await entries.count(), 0)
  assert.equal((await calls()).at(-1).op, 'clear_diagnostic_log')
  assert.equal((await page.locator('.log-row').count()) > 0, true)
})

test('live bridge failure keeps an acknowledged encrypted selection but does not confirm the route', async (t) => {
  const { page, button, activate, dialog, state } = await desktopWindow(t)
  await activate()
  await button('Провайдеры').click()
  await button('Редактировать Primary').click()
  await button('Конфигурация').click()
  await button('Показать конфиг').click()
  await dialog.getByLabel('Текст конфигурации').fill('synthetic-only-rebind')
  await page.evaluate(() => (window.rebind = true))
  await button('Сохранить локально').click()
  await dialog.waitFor({ state: 'hidden' })
  assert.equal((await state()).providers[0].sourceId, 'dddddddd-0000-4000-8000-000000000001')
  assert.deepEqual(await page.evaluate(() => window.removed), ['aaaaaaaa-0000-4000-8000-000000000001'])
  await button('Обзор').click()
  await page.getByText('Маршрут не подтверждён').waitFor()
  assert.doesNotMatch(await button('Проверить маршрут').textContent(), /25 мс/)
})

test('startup settings send explicit login and UAC preferences only after toggling', async (t) => {
  const { button, toggle, calls } = await desktopWindow(t, {
    plan: { proxyEnabled: false, interceptionEnabled: false },
  })
  await button('Настройки').click()
  await toggle('Запускать при входе в Windows').click()
  await toggle('Запрашивать права администратора при запуске').click()
  assert.deepEqual(await calls(), [
    { op: 'set_startup_options', login: true, askAdmin: null },
    { op: 'set_startup_options', login: null, askAdmin: false },
  ])
})

const withScheduler = {
  plan: { autoConnect: false },
  startupOptions: { scheduled: false, otherTask: false },
}

test('startup scheduler waits for a choice, supports cancellation and removes only a scheduled login', async (t) => {
  const { button, toggle, dialog, calls, state } = await desktopWindow(t, withScheduler)
  await button('Настройки').click()
  const login = toggle('Запускать при входе в Windows')
  await login.click()
  await dialog.getByText('Как запускать WirePilot?', { exact: true }).waitFor()
  await button('Отмена').click()
  assert.deepEqual(await calls(), [])
  assert.equal(await login.isChecked(), false)
  await login.click()
  await button('Без запроса UAC').click()
  await dialog.waitFor({ state: 'hidden' })
  assert.equal(await login.isChecked(), true)
  assert.equal((await state()).autoConnect, false)
  await login.click()
  assert.equal(await login.isChecked(), false)
  assert.deepEqual(await calls(), [
    { op: 'set_startup_options', login: true, askAdmin: null, scheduled: true },
    { op: 'set_startup_options', login: false, askAdmin: null, scheduled: true },
  ])
})

test('startup scheduler errors keep login off until an explicit ordinary start choice', async (t) => {
  const { page, button, toggle, dialog, calls } = await desktopWindow(t, withScheduler)
  await button('Настройки').click()
  const login = toggle('Запускать при входе в Windows')
  await login.click()
  await page.evaluate(() => (window.startupFailure = 'startup_install'))
  await button('Без запроса UAC').click()
  await dialog
    .getByRole('alert')
    .filter({ hasText: /Program Files/ })
    .waitFor()
  assert.equal(await page.locator('button[aria-label="Запускать при входе в Windows"]').isChecked(), false)
  assert.deepEqual(await calls(), [
    { op: 'set_startup_options', login: true, askAdmin: null, scheduled: true },
  ])
  await page.evaluate(() => (window.startupFailure = null))
  await button('Обычный запуск').click()
  await dialog.waitFor({ state: 'hidden' })
  assert.equal(await login.isChecked(), true)
  await login.click()
  assert.deepEqual((await calls()).slice(1), [
    { op: 'set_startup_options', login: true, askAdmin: null },
    { op: 'set_startup_options', login: false, askAdmin: null },
  ])
})

test('startup scheduler does not let a non-admin disable an elevated task', async (t) => {
  const { page, button, toggle, calls } = await desktopWindow(t, {
    ...withScheduler,
    user: true,
    startupOptions: { login: true, scheduled: true, otherTask: false },
  })
  await button('Настройки').click()
  await page.getByText(/Для настройки планировщика/).waitFor()
  const login = toggle('Запускать при входе в Windows')
  assert.equal(await login.isChecked(), true)
  assert.ok(await login.isDisabled())
  assert.deepEqual(await calls(), [])
})

test('0.6.1 approval does not start a provider until the new DNS plan is confirmed', async (t) => {
  const { page, button, dialog, state, calls } = await desktopWindow(t, {
    previous: true,
    plan: { port: 2345 },
    providerOptions: [{ secureDns: true }, { secureDns: false, paused: true }],
  })
  await button('Подключиться').waitFor()
  assert.deepEqual(await calls(), [])
  assert.match(await page.locator('.review-providers').textContent(), /Cloudflare/)
  await button('Провайдеры').click()
  await button('Редактировать Primary').click()
  const dns = dialog.getByLabel('DNS для адреса VPN-сервера')
  assert.equal(await dns.inputValue(), 'https')
  await button('Отмена').click()
  await button('Редактировать Backup').click()
  assert.equal(await dns.inputValue(), 'auto')
  await dns.selectOption('system')
  await button('Сохранить').click()
  await dialog.waitFor({ state: 'hidden' })
  assert.deepEqual(await calls(), [])
  assert.equal((await state()).providers[1].systemDns, true)
  assert.equal((await state()).providers[1].paused, true)
  assert.equal((await state()).providersReviewedVersion, undefined)
  await page.reload()
  await button('Подключиться').waitFor()
  assert.deepEqual(await calls(), [])
  await button('Подключиться').click()
  await page.locator('.hero-top').filter({ hasText: 'Подключено' }).waitFor()
  assert.equal((await state()).providersReviewedVersion, 2)
  assert.ok(!('providersReviewed' in (await state())))
  assert.equal((await state()).port, 2345)
  assert.ok(
    (await calls())
      .filter((c) => c.provider)
      .every((c) => c.provider === 1 && c.secure_dns === true && !('system_dns' in c)),
  )
  await page.reload()
  await page.locator('.hero-top').filter({ hasText: 'Подключено' }).waitFor()
  assert.equal(await button('Подключиться').count(), 0)
  assert.deepEqual(
    (await calls()).map((c) => c.op),
    ['start', 'probe', 'publish', 'apply'],
  )
})

test('automatic resolver fallback is reported by the backend and never changes the stored preference', async (t) => {
  const { page, button, dialog, calls, state, activate } = await desktopWindow(t, {
    fallback: true,
    confirmed: true,
  })
  await activate()
  await page
    .locator('.route-method')
    .filter({ hasText: /Cloudflare/ })
    .waitFor()
  assert.ok(
    (await calls())
      .filter((c) => c.provider)
      .every((c) => !('system_dns' in c) && !('secure_dns' in c) && !('compat' in c)),
  )
  assert.equal((await state()).providers[0].secureDns, undefined)
  await button('Провайдеры').click()
  await button('Редактировать Primary').click()
  const dns = dialog.getByLabel('DNS для адреса VPN-сервера')
  assert.equal(await dns.inputValue(), 'auto')
  await dns.selectOption('system')
  await button('Сохранить').click()
  await dialog.waitFor({ state: 'hidden' })
  assert.equal((await calls()).at(-1).op, 'replace')
  assert.equal((await calls()).at(-1).system_dns, true)
  assert.ok(!('secure_dns' in (await calls()).at(-1)))
  await button('Обзор').click()
  assert.equal(await page.locator('.route-method').count(), 0)
  assert.match(await button('Проверить маршрут').textContent(), /31 мс/)
})

test('manual DNS repair before the startup retry uses the verified replacement without probing twice', async (t) => {
  const { page, button, dialog, state, calls } = await desktopWindow(t, {
    confirmed: true,
    hold: true,
    plan: { route: [1] },
    initialFailures: ['probe_dns'],
  })
  await page.getByText('Передача приостановлена', { exact: true }).waitFor()
  assert.match(await page.locator('.port-tip').textContent(), /разрешить имя/)
  assert.deepEqual(
    (await calls()).map((c) => c.op),
    ['start', 'probe'],
  )
  await button('Провайдеры').click()
  await button('Редактировать Primary').click()
  await dialog.getByLabel('DNS для адреса VPN-сервера').selectOption('https')
  await button('Сохранить').click()
  await dialog.waitFor({ state: 'hidden' })
  assert.deepEqual(
    (await calls()).map((c) => c.op),
    ['start', 'probe', 'replace', 'publish', 'apply'],
  )
  assert.equal((await state()).providers[0].secureDns, true)
  await button('Обзор').click()
  await page
    .locator('.link-status')
    .getByText(/^(Активен|ProxyBridge · TCP\/IPv4)$/)
    .waitFor()
  assert.match(await button('Проверить маршрут').textContent(), /31 мс/)
})

test('manual DNS rejection leaves live outputs and previous binding intact until another switch succeeds', async (t) => {
  const { page, button, activate, calls, state } = await desktopWindow(t, { confirmed: true, hold: true })
  await activate()
  const plan = await state()
  const primary = page.getByLabel('Основной провайдер')
  await page.evaluate(() => window.preflight.push('candidate_dns'))
  await primary.selectOption('2')
  await page
    .locator('.switch-failure')
    .getByText(/Не удалось подключить «Backup»/)
    .waitFor()
  assert.match(await page.locator('.switch-failure').textContent(), /Подключение осталось на «Primary»/)
  assert.deepEqual(await state(), plan)
  assert.equal(await primary.inputValue(), '1')
  assert.match(await button('Проверить маршрут').textContent(), /25 мс/)
  assert.deepEqual(
    (await calls()).slice(4).map((c) => c.op),
    ['replace'],
  )
  await primary.selectOption('2')
  await page.locator('.hero-target').filter({ hasText: 'Backup' }).waitFor()
  assert.equal(await page.locator('.switch-failure').count(), 0)
  assert.match(await button('Проверить маршрут').textContent(), /31 мс/)
  assert.deepEqual(
    (await calls()).slice(4).map((c) => c.op),
    ['replace', 'replace'],
  )
  assert.deepEqual((await state()).route, [2, 1])
})

test('a manual check can recover a lost worker before the next scheduled retry', async (t) => {
  const { page, button, toggle, activate, calls, state } = await desktopWindow(t, {
    confirmed: true,
    hold: true,
  })
  await activate()
  const plan = await state()
  await page.evaluate(() => {
    window.suspended = true
    document.dispatchEvent(new Event('visibilitychange'))
  })
  await page.getByText('Передача приостановлена', { exact: true }).waitFor()
  await page.evaluate(() => {
    window.probes.push('probe_dns')
    window.preflight.push('candidate_timeout')
  })
  await button('Проверить маршрут').click()
  await page.getByText('Передача приостановлена', { exact: true }).waitFor()
  assert.match(await page.locator('.link-status').innerText(), /HTTP и SOCKS5/)
  await page
    .locator('.link-status')
    .getByText(/^(Активен|ProxyBridge · TCP\/IPv4)$/)
    .waitFor()
  assert.match(await page.locator('.port-tip').textContent(), /Порт прокси открыт, перехват активен/)
  assert.deepEqual(await state(), plan)
  assert.deepEqual(
    (await calls()).slice(4).map((c) => c.op),
    ['probe', 'replace'],
  )
  await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')))
  await button('Проверить маршрут').click()
  await activate()
  assert.deepEqual(
    (await calls()).slice(4).map((c) => c.op),
    ['probe', 'replace', 'probe'],
  )
  assert.equal((await calls()).at(-1).provider, 1)
  assert.equal(await page.locator('.address span').textContent(), '127.0.0.1:2317')
})

test('reviewed 0.6.2 subscriptions keep their choices, expose every supported protocol and send no engine selector', async (t) => {
  const { page, button, dialog, activate, state, calls } = await desktopWindow(t, {
    confirmed: true,
    mixed: true,
    providerOptions: [
      { compat: true, systemDns: true },
      { compat: false, secureDns: true, selected: 2, country: 'fi' },
    ],
    plan: { port: 2356 },
  })
  await activate()
  const plan = await state()
  assert.equal(plan.providersReviewedVersion, 2)
  assert.equal(await button('Подключиться').count(), 0)
  assert.equal(plan.port, 2356)
  assert.equal(plan.providers[0].systemDns, true)
  assert.equal(plan.providers[1].secureDns, true)
  assert.equal(plan.providers[1].selected, 2)
  assert.equal(plan.providers[1].country, 'fi')
  assert.ok(plan.providers.every((p) => !('compat' in p)))
  assert.deepEqual(
    (await calls()).map((c) => c.op),
    ['start', 'probe', 'publish', 'apply'],
  )
  assert.ok((await calls()).every((c) => !('compat' in c)))
  assert.ok((await calls()).filter((c) => c.provider).every((c) => c.system_dns && !('secure_dns' in c)))
  await page.setViewportSize({ width: 1024, height: 768 })
  await button('Провайдеры').click()
  assert.doesNotMatch(
    await page.locator('.provider-row').first().innerText(),
    /движок|совместимости|sing-box/i,
  )
  await button('Редактировать Primary').click()
  assert.equal(await dialog.getByLabel('Движок провайдера').count(), 0)
  assert.doesNotMatch(await dialog.innerText(), /движок|совместимости|sing-box|Hiddify [0-9]/i)
  assert.equal(await dialog.getByLabel('DNS для адреса VPN-сервера').inputValue(), 'system')
  assert.equal(await page.evaluate(() => window.catalogReads), 0)
  const box = await button('Сохранить').boundingBox()
  assert.ok(box && box.y + box.height <= 768)
  await button('Сохранить').click()
  await dialog.waitFor({ state: 'hidden' })
  assert.deepEqual(await state(), plan)
  await button('Сервер · Primary').click()
  await dialog.locator('.node-row').last().waitFor()
  assert.equal(await dialog.locator('.node-row').count(), 4)
  assert.equal(await dialog.locator('.node-row:disabled').count(), 0)
  assert.equal(await dialog.locator('.node-ping:disabled').count(), 0)
  assert.equal(await button('Проверить совместимые').count(), 0)
  await button('Проверить все').click()
  await page.waitForFunction(() => window.pings.length === 4)
  const pings = await page.evaluate(() => window.pings)
  assert.deepEqual(
    pings.sort((a, b) => a.index - b.index),
    [0, 1, 2, 3].map((index) => ({ id: plan.providers[0].sourceId, index, systemDns: true })),
  )
  await dialog.locator('.node-row').filter({ hasText: 'Hysteria2' }).click()
  await dialog.waitFor({ state: 'hidden' })
  const updated = await state()
  assert.equal(updated.providers[0].selected, 3)
  assert.deepEqual(updated.route, plan.route)
  assert.deepEqual(updated.rules, plan.rules)
  assert.equal((await calls()).at(-1).op, 'replace')
  assert.equal((await calls()).at(-1).system_dns, true)
  assert.ok(!('compat' in (await calls()).at(-1)))
  await page.reload()
  await activate()
  assert.deepEqual(await state(), updated)
  assert.ok((await calls()).filter((c) => c.provider).every((c) => c.system_dns && c.selected === 3))
  await page.getByLabel('Основной провайдер').selectOption('2')
  await page.locator('.hero-target').filter({ hasText: 'Backup' }).waitFor()
  const next = (await calls()).at(-1)
  assert.equal(next.selected, 2)
  assert.ok(next.secure_dns && !('system_dns' in next))
  assert.ok((await calls()).every((c) => !('compat' in c)))
})

test('a provider imported with the old selector accepts a refreshed configuration using another protocol', async (t) => {
  const { page, button, dialog, activate, state, calls } = await desktopWindow(t, {
    confirmed: true,
    providerOptions: [{ compat: true, secureDns: true }],
  })
  await activate()
  const original = await state()
  await button('Провайдеры').click()
  await button('Редактировать Primary').click()
  await button('Конфигурация').click()
  await button('Показать конфиг').click()
  await dialog.getByLabel('Текст конфигурации').fill('offline-test-copy')
  await page.evaluate(() => (window.changedProtocol = true))
  await button('Сохранить локально').click()
  await dialog.waitFor({ state: 'hidden' })
  const saved = await state()
  assert.equal(saved.providers[0].sourceId, 'dddddddd-0000-4000-8000-000000000001')
  assert.ok(!('compat' in saved.providers[0]))
  assert.ok(saved.providers[0].secureDns)
  assert.deepEqual(saved.rules, original.rules)
  assert.deepEqual(saved.route, original.route)
  assert.deepEqual(
    (await calls()).map((c) => c.op),
    ['start', 'probe', 'publish', 'apply', 'replace'],
  )
  assert.ok((await calls()).every((c) => !('compat' in c)))
  assert.deepEqual(await page.evaluate(() => window.removed), [original.providers[0].sourceId])
  await button('Сервер · Primary').click()
  await dialog.locator('.node-row').first().filter({ hasText: 'VMess' }).waitFor()
  assert.ok(await dialog.locator('.node-row').first().isEnabled())
})

test('a missing startup component reports a bundle problem without a second engine or an implicit retry', async (t) => {
  const { page, button, calls, state } = await desktopWindow(t, {
    startError: 'unexpected_core',
    providerOptions: [{ compat: true }],
    plan: { port: 2356 },
  })
  await page.getByText(/Файлы подключения не соответствуют/).waitFor()
  assert.equal((await calls()).length, 1)
  assert.equal((await calls())[0].op, 'start')
  assert.ok(!('compat' in (await state()).providers[0]))
  assert.ok(await button('Подключить').isEnabled())
  assert.doesNotMatch(await page.locator('main').innerText(), /выбор движка|sing-box|режим совместимости/i)
})

test('a DNS setting missing from an otherwise valid listener report fails confirmation', async (t) => {
  const { page, button, activate, calls } = await desktopWindow(t, {
    providerOptions: [{ compat: true, systemDns: true }],
  })
  await activate()
  await page.evaluate(() => {
    window.omitSystem = true
    document.dispatchEvent(new Event('visibilitychange'))
  })
  await button('Завершить сессию').waitFor()
  await page.getByText('Маршрут не подтверждён').waitFor()
  assert.deepEqual(
    (await calls()).map((c) => c.op),
    ['start', 'probe', 'publish', 'apply'],
  )
})

test('a provider refresh keeps its pause and DNS and discards an obsolete engine preference', async (t) => {
  const { page, button, dialog, state, calls } = await desktopWindow(t, {
    providerOptions: [{ compat: true, systemDns: true, paused: true }],
    plan: { proxyEnabled: false, interceptionEnabled: false },
    reimport: true,
  })
  const before = await state()
  await button('Провайдеры').click()
  await button('Добавить провайдера').click()
  await button('Найти на компьютере').click()
  await dialog.getByRole('checkbox').check()
  await button('Импортировать · 1').click()
  await dialog.waitFor({ state: 'hidden' })
  const saved = await state()
  assert.equal(saved.providers.length, 2)
  assert.equal(saved.providersReviewedVersion, 2)
  assert.equal(saved.providers[0].id, before.providers[0].id)
  assert.equal(saved.providers[0].sourceId, 'dddddddd-0000-4000-8000-000000000001')
  assert.equal(saved.providers[0].trafficId, before.providers[0].sourceId)
  assert.ok(!('compat' in saved.providers[0]))
  assert.equal(saved.providers[0].systemDns, true)
  assert.equal(saved.providers[0].paused, true)
  assert.deepEqual(await page.evaluate(() => window.removed), [before.providers[0].sourceId])
  assert.deepEqual(await calls(), [])
})

test('upgrading a saved plan waits for an explicit review and excludes the paused main on every launch', async (t) => {
  const { page, button, toggle, dialog, calls, state } = await desktopWindow(t, {
    legacy: true,
    plan: { port: 2356 },
  })
  await button('Подключиться').waitFor()
  assert.deepEqual(await calls(), [])
  await button('Сервер · Primary').click()
  assert.equal(await button('Проверить HTTPS · сервер 1').count(), 0)
  await button('Закрыть').click()
  await button('Пауза · Primary').click()
  assert.equal((await state()).providers[0].paused, true)
  assert.ok(!(await state()).providersReviewedVersion)
  assert.deepEqual(await calls(), [])
  await page.reload()
  await button('Подключиться').waitFor()
  assert.deepEqual(await calls(), [])
  await button('Подключиться').click()
  await page.getByText('Работает резерв').waitFor()
  assert.equal((await state()).providersReviewedVersion, 2)
  assert.deepEqual(
    (await calls()).map((c) => c.op),
    ['start', 'probe', 'publish', 'apply'],
  )
  assert.deepEqual(
    (await calls()).filter((c) => c.provider).map((c) => c.provider),
    [2, 2],
  )
  await page.reload()
  await page.getByText('Работает резерв').waitFor()
  assert.deepEqual(
    (await calls()).filter((c) => c.provider).map((c) => c.provider),
    [2, 2],
  )
  assert.equal(await dialog.count(), 0)
})

test('new engine failures are counted only within one worker and at least 45 seconds after the last check', (t) => {
  let now = 100000
  t.mock.method(Date, 'now', () => now)
  const tracker = new ProbeWindow()
  const sample = (seconds, count, pid = 42) => {
    now += seconds * 1000
    return tracker.observe({
      ok: true,
      listeners: [{ pid, port: 30270 }],
      ...(count === undefined ? {} : { engine_error: { category: 'tls', count } }),
    })
  }
  tracker.checked()
  assert.equal(sample(0, 20), false)
  assert.equal(sample(8, 21), false)
  assert.equal(sample(8, 22), false)
  assert.equal(sample(8, undefined), false)
  assert.equal(sample(8, undefined), false)
  assert.equal(sample(8, undefined), false)
  assert.equal(sample(8, 23), false)
  assert.equal(sample(8, 24), true)
  tracker.checked()
  assert.equal(sample(600, undefined), false)
  assert.equal(sample(8, 25), false)
  assert.equal(sample(8, 25), false)
  assert.equal(sample(8, undefined), false)
  assert.equal(sample(8, 26), false)
  assert.equal(sample(8, 30, 43), false)
  assert.equal(sample(8, 31, 43), false)
  assert.equal(sample(8, 34, 43), true)
})

test('interception failure keeps the initiating cause through polling, shows real port errors and recovers only on demand', async (t) => {
  const { page, button, activate, calls, state } = await desktopWindow(t)
  await activate()
  await page.evaluate(() => {
    window.rebind = true
    window.pending.bridge_status = 'bridge_unavailable'
  })
  await page.getByLabel('Основной провайдер').selectOption('2')
  const fault = page.locator('.session-fault')
  await fault.getByText('bridge_rebind_failed').waitFor()
  await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')))
  assert.match(await fault.textContent(), /После смены сервера/)
  assert.doesNotMatch(await fault.textContent(), /администратор|bridge_unavailable/i)
  assert.deepEqual((await state()).route, [2, 1])
  assert.equal((await calls()).at(-1).op, 'replace')
  await page.evaluate(() => (window.pending.recover = 'relay_udp_busy'))
  await button('Восстановить перехват').click()
  await fault.getByText(/UDP-порт 34011/).waitFor()
  assert.match(await fault.textContent(), /bridge_rebind_failed/)
  await button('Показать диагностику').click()
  await page.getByText('Диагностика сети').waitFor()
  await button('Обзор').click()
  await page.evaluate(() => {
    delete window.pending.recover
    window.probes.push('probe_dns')
  })
  await button('Восстановить перехват').click()
  await fault.waitFor({ state: 'hidden' })
  await page
    .locator('.link-status')
    .getByText(/^(Активен|ProxyBridge · TCP\/IPv4)$/)
    .waitFor()
  await page.getByText('Маршрут недоступен').waitFor()
  assert.deepEqual(
    (await calls()).map((c) => c.op),
    ['start', 'probe', 'publish', 'apply', 'replace', 'recover', 'recover', 'probe'],
  )
  assert.equal((await calls()).at(-1).provider, 2)
  assert.equal((await state()).port, 2317)
})

test('a failed rule update keeps the old list and recover never overwrites it with the draft', async (t) => {
  const { page, button, activate, dialog, calls, state } = await desktopWindow(t)
  await activate()
  const original = await state()
  await button('Добавить приложение').click()
  await button('Имя EXE').click()
  await dialog.getByLabel('Имя EXE', { exact: true }).fill('edit.exe')
  await page.evaluate(() => {
    window.pending.sync_rules = 'rules_failed'
    window.pending.bridge_status = 'bridge_unavailable'
  })
  await button('Добавить правило').click()
  await dialog
    .getByRole('alert')
    .filter({ hasText: /Новые правила не сохранены/ })
    .waitFor()
  await button('Отмена').click()
  await page.locator('.session-fault').getByText('rules_failed').waitFor()
  assert.deepEqual(await state(), original)
  await button('Восстановить перехват').click()
  await page
    .locator('.link-status')
    .getByText(/^(Активен|ProxyBridge · TCP\/IPv4)$/)
    .waitFor()
  assert.deepEqual(
    (await calls()).slice(-3).map((c) => c.op),
    ['sync_rules', 'recover', 'probe'],
  )
  assert.deepEqual(await state(), original)
  assert.ok(await button('Добавить приложение').isEnabled())
})

test('paused providers keep their queue positions, are skipped on restart and cannot be pinged', async (t) => {
  const { page, button, dialog, calls, state, activate } = await desktopWindow(t)
  await activate()
  await button('Пауза · Primary').click()
  await button('Отмена').click()
  assert.equal((await calls()).at(-1).op, 'apply')
  await button('Пауза · Primary').click()
  await button('Переключить и приостановить').click()
  await page.getByText('Работает резерв').waitFor()
  assert.equal((await state()).providers[0].paused, true)
  assert.deepEqual((await state()).route, [1, 2])
  assert.deepEqual(
    (await calls()).slice(-2).map((c) => [c.op, c.provider]),
    [
      ['replace', 2],
      ['probe', 2],
    ],
  )
  assert.equal(await button('Вернуть основной').count(), 0)
  await page.reload()
  await page.getByText('Работает резерв').waitFor()
  assert.deepEqual(
    (await calls()).filter((c) => c.provider).map((c) => c.provider),
    [2, 2],
  )
  await button('Сервер · Primary').click()
  await dialog.getByText(/Провайдер на паузе/).waitFor()
  assert.equal(await button('Проверить HTTPS · сервер 1').count(), 0)
  await dialog.locator('.node-row').last().click()
  await dialog.waitFor({ state: 'hidden' })
  assert.equal((await state()).providers[0].selected, 1)
  await button('Проверить маршрут').click()
  assert.deepEqual(
    (await calls()).filter((c) => c.provider).map((c) => c.provider),
    [2, 2, 2],
  )
  assert.deepEqual(await page.evaluate(() => window.pings), [])
  await button('Провайдеры').click()
  await button('Возобновить · Primary').click()
  assert.equal((await state()).providers[0].paused, false)
  assert.equal((await calls()).at(-1).provider, 2)
  await button('Обзор').click()
  await button('Вернуть основной').click()
  await activate()
  assert.equal((await calls()).at(-1).provider, 1)
  assert.equal((await calls()).at(-1).selected, 1)
})

test('pausing the final provider explicitly closes both outputs and no checks run at restart', async (t) => {
  const { page, button, activate, calls, state } = await desktopWindow(t)
  await activate()
  await button('Пауза · Backup').click()
  assert.equal((await state()).providers[1].paused, true)
  await button('Пауза · Primary').click()
  await button('Завершить и приостановить').click()
  await page.getByText('Нет подключения', { exact: true }).waitFor()
  assert.equal((await calls()).at(-1).op, 'quit')
  assert.ok((await state()).providers.every((p) => p.paused))
  await page.reload()
  await button('Возобновить · Primary').waitFor()
  assert.deepEqual(await calls(), [])
  await button('Возобновить · Primary').click()
  await activate()
  assert.deepEqual(
    (await calls()).map((c) => c.op),
    ['start', 'probe', 'publish', 'apply'],
  )
  await page.evaluate(() => window.probes.push('probe_dns'))
  await button('Проверить маршрут').click()
  await page.getByText('Маршрут недоступен').waitFor()
  assert.deepEqual(
    (await calls()).filter((c) => c.provider).map((c) => c.provider),
    [1, 1, 1],
  )
})

test('rejected manual candidate preserves selection and prevents a false active pause', async (t) => {
  const { page, button, state, activate, calls } = await desktopWindow(t, { three: true })
  await activate()
  const original = await state()
  await page.evaluate(() => window.preflight.push('candidate_timeout', 'candidate_dns'))
  await page.getByLabel('Основной провайдер').selectOption('2')
  await page.getByText(/Новый сервер не ответил вовремя/).waitFor()
  assert.equal(await button('Проверить маршрут').textContent(), 'HTTPS · 25 мс')
  assert.deepEqual(await state(), original)
  await button('Пауза · Primary').click()
  await button('Переключить и приостановить').click()
  await page.getByText(/Пауза не сохранена/).waitFor()
  assert.deepEqual(await state(), original)
  assert.deepEqual(
    (await calls()).slice(4).map((c) => [c.op, c.provider]),
    [
      ['replace', 2],
      ['replace', 2],
    ],
  )
  assert.equal(await page.locator('.hero-target').innerText(), 'Primary')
})

test('automatic failover advances past candidates rejected before bind, only probing confirmed servers', async (t) => {
  const { page, button, state, activate, calls } = await desktopWindow(t, { three: true })
  await activate()
  await page.evaluate(() => {
    window.preflight.push('candidate_failed')
    window.probes.push('probe_dns')
  })
  await button('Проверить маршрут').click()
  await page.locator('.hero-target').filter({ hasText: 'Reserve' }).waitFor()
  assert.deepEqual((await state()).route, [1, 2, 3])
  assert.deepEqual(
    (await calls()).slice(4).map((c) => [c.op, c.provider]),
    [
      ['probe', 1],
      ['replace', 2],
      ['replace', 3],
      ['probe', 3],
    ],
  )
})

test('DNS preference travels with start, probe, replace and ping, and stays isolated by provider', async (t) => {
  const { page, button, dialog, calls, state, activate } = await desktopWindow(t, { secure: true })
  await activate()
  assert.equal((await state()).providers[0].secureDns, true)
  assert.ok((await calls()).filter((c) => c.provider).every((c) => c.secure_dns === true))
  await button('Сервер · Primary').click()
  await button('Проверить HTTPS · сервер 1').click()
  await page.waitForFunction(() => window.pings.length === 1)
  assert.deepEqual(await page.evaluate(() => window.pings[0]), {
    id: (await state()).providers[0].sourceId,
    index: 0,
    secureDns: true,
  })
  await dialog.locator('.node-row').last().click()
  await dialog.waitFor({ state: 'hidden' })
  assert.ok((await calls()).slice(-2).every((c) => c.secure_dns === true))
  await page.getByLabel('Основной провайдер').selectOption('2')
  await page.locator('.hero-target').filter({ hasText: 'Backup' }).waitFor()
  assert.ok((await calls()).slice(-2).every((c) => !('secure_dns' in c)))
})

test('repairing DNS after a failed startup opens the requested outputs', async (t) => {
  const { page, button, dialog, calls } = await desktopWindow(t, {
    plan: { route: [1] },
    initialFailures: ['probe_dns'],
  })
  await page.getByText('Маршрут недоступен').waitFor()
  assert.deepEqual(
    (await calls()).map((c) => c.op),
    ['start', 'probe'],
  )
  await button('Провайдеры').click()
  await button('Редактировать Primary').click()
  await dialog.getByLabel('DNS для адреса VPN-сервера').selectOption('https')
  await button('Сохранить').click()
  await dialog.waitFor({ state: 'hidden' })
  assert.deepEqual(
    (await calls()).slice(-4).map((c) => c.op),
    ['replace', 'probe', 'publish', 'apply'],
  )
})

test('provider DNS changes are transactional, persist explicitly and never remove the same encrypted source', async (t) => {
  const { page, button, dialog, activate, state, calls } = await desktopWindow(t)
  await activate()
  await page.setViewportSize({ width: 1024, height: 768 })
  const original = await state()
  await button('Провайдеры').click()
  await button('Редактировать Primary').click()
  await dialog.getByLabel('DNS для адреса VPN-сервера').selectOption('https')
  const visible = await button('Сохранить').boundingBox()
  assert.ok(visible && visible.y + visible.height <= 768)
  await page.evaluate(() => {
    window.pause = 'replace'
    window.preflight.push('candidate_dns')
  })
  await button('Сохранить').click()
  await page.waitForFunction(() => !!window.resume)
  assert.deepEqual(await state(), original)
  await page.evaluate(() => window.resume())
  await dialog
    .getByRole('alert')
    .filter({ hasText: /Сервер не изменён/ })
    .waitFor()
  assert.deepEqual(await state(), original)
  await button('Сохранить').click()
  await dialog.waitFor({ state: 'hidden' })
  assert.deepEqual(
    (await calls()).slice(-2).map((c) => [c.op, c.provider, c.secure_dns]),
    [
      ['replace', 1, true],
      ['probe', 1, true],
    ],
  )
  assert.equal((await state()).providers[0].secureDns, true)
  await page.reload()
  await activate()
  assert.ok((await calls()).filter((c) => c.provider).every((c) => c.secure_dns === true))
  await button('Пауза · Backup').click()
  const before = await calls()
  await button('Провайдеры').click()
  await button('Редактировать Backup').click()
  await dialog.getByLabel('DNS для адреса VPN-сервера').selectOption('https')
  await button('Сохранить').click()
  await dialog.waitFor({ state: 'hidden' })
  assert.equal((await state()).providers[1].paused, true)
  assert.equal((await state()).providers[1].secureDns, true)
  assert.deepEqual(await calls(), before)
  assert.deepEqual(await page.evaluate(() => window.removed), [])
})

test('diagnostics label candidate failures and relay changes with separate transport and worker causes', async (t) => {
  const diagnostics = [
    { event: 'candidate_confirmed', status: 'ok' },
    { event: 'engine_ready', status: 'ok' },
    { event: 'engine_standard', status: 'ok' },
    { event: 'engine_hiddify', status: 'ok' },
    { event: 'held', status: 'engine_probe_failed' },
    { event: 'dns_fallback', status: 'ok' },
    { event: 'rebind', status: 'relay_tcp_busy' },
    { event: 'candidate_engine', status: 'dns_nxdomain', count: 3 },
    { event: 'candidate_engine', status: 'dns_timeout', count: 1 },
    { event: 'engine', status: 'dns_no_address', count: 2 },
    { event: 'engine', status: 'reality_verification', count: 5 },
  ].map((e) => ({ ...e, at: 175000, elapsed: 24, provider: 2, node: 1 }))
  const { page, button, activate } = await desktopWindow(t, { diagnostics })
  await activate()
  await button('Журнал').click()
  await button('События').click()
  const list = page.locator('.diagnostic-lines')
  await list.getByText('reality_verification').waitFor()
  assert.match(await list.innerText(), /Подключение перехвата.*34010/)
  assert.match(await list.innerText(), /Проверка нового сервера.*NXDOMAIN/)
  assert.match(await list.innerText(), /ожидания ответа DNS/)
  assert.match(await list.innerText(), /нет подходящего IP-адреса/)
  assert.match(await list.innerText(), /подлинности REALITY/)
  assert.match(await list.innerText(), /Передача приостановлена.*не смогло подтвердить/)
  assert.match(await list.innerText(), /Cloudflare/)
  assert.match(await list.innerText(), /прошёл проверку/)
  assert.match(await list.innerText(), /Сервер подключён · провайдер №2/)
  assert.doesNotMatch(await list.innerText(), /engine_ready/)
  assert.match(await list.innerText(), /через Hiddify/)
  assert.match(await list.innerText(), /через sing-box/)
  assert.doesNotMatch(await list.innerText(), /candidate_engine|правил 3|права администратора/)
})

test('a late storage failure after server replacement preserves both the active copy and the old startup source', async (t) => {
  const { page, button, dialog, activate, state, calls } = await desktopWindow(t)
  await activate()
  const original = await state()
  await button('Провайдеры').click()
  await button('Редактировать Primary').click()
  await button('Конфигурация').click()
  await button('Показать конфиг').click()
  await dialog.getByLabel('Текст конфигурации').fill('offline-test-copy')
  await page.evaluate(() => {
    const write = Storage.prototype.setItem
    Storage.prototype.setItem = function (key, value) {
      if (key === 'wirepilot.v3.monitor' && value.includes('dddddddd-0000')) throw Error('test')
      return write.call(this, key, value)
    }
  })
  await button('Сохранить локально').click()
  await dialog.waitFor({ state: 'hidden' })
  await page.getByText(/Сервер переключён только на эту сессию/).waitFor()
  assert.equal((await calls()).at(-1).source, 'dddddddd-0000-4000-8000-000000000001')
  assert.deepEqual(await state(), original)
  assert.deepEqual(await page.evaluate(() => window.removed), [])
})

test('a Cisco transition checks an active auto-resolved hostname once, but never probes an IP', async (t) => {
  for (const autoName of [true, false]) {
    const { page, button, toggle, calls } = await desktopWindow(t, {
      autoName,
      plan: { interceptionEnabled: false },
    })
    await page.locator('.hero-top').filter({ hasText: 'Подключено' }).waitFor()
    await toggle('Туннель Cisco').click()
    await button('Отключить').click()
    await page.waitForFunction(() => window.calls.some((c) => c.op === 'cisco_set'))
    if (autoName) await page.waitForFunction(() => window.calls.some((c) => c.op === 'observe'))
    await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')))
    await page.waitForTimeout(100)
    assert.equal((await calls()).filter((c) => c.op === 'observe').length, autoName ? 1 : 0)
  }
})

test('controller error samples only trigger an extra HTTPS check after recent changes', async (t) => {
  const { page, activate, calls } = await desktopWindow(t)
  await activate()
  await page.evaluate(() => {
    window.clock = Date.now()
    Date.now = () => window.clock
  })
  const sample = async (seconds, counter, pid = 44) => {
    await page.evaluate(
      async ({ seconds, counter, pid }) => {
        window.clock += seconds * 1000
        window.counter = counter
        window.pid = pid
        document.dispatchEvent(new Event('visibilitychange'))
        await new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve())))
      },
      { seconds, counter, pid },
    )
  }
  const probes = async () => (await calls()).filter((c) => ['probe', 'observe'].includes(c.op)).length
  await sample(0, 100)
  await sample(8, 101)
  await sample(8, 102)
  await sample(40, 102)
  await sample(8, 103)
  assert.equal(await probes(), 1)
  await sample(8, 104)
  await page.waitForFunction(() => window.calls.some((c) => c.op === 'observe'))
  await sample(8, 180)
  await sample(80, 180)
  await sample(8, 200, 45)
  await sample(8, 201, 45)
  assert.equal(await probes(), 2)
})

test('a transient automatic failure keeps the active route, listener and interception in place', async (t) => {
  const { page, activate, button, toggle, calls, state } = await desktopWindow(t, { controlledChecks: true })
  await activate()
  const original = await state()
  await healthTick(page, 120000, 'probe_failed')
  await page.getByText('Повторная проверка через 15 с').waitFor()
  assert.equal(await button('Проверить маршрут').innerText(), 'Повторить HTTPS')
  assert.ok(await button('Проверить маршрут').isEnabled())
  assert.equal((await calls()).at(-1).op, 'observe')
  await toggle('Возврат к приоритетному провайдеру').click()
  assert.equal(await page.locator('.hero-top').innerText(), 'Повторная проверка через 15 с')
  await healthTick(page, 15000)
  await activate()
  await page.waitForFunction(() => window.healthMs === 120000)
  assert.deepEqual(
    (await calls()).map((c) => c.op),
    ['start', 'probe', 'publish', 'apply', 'observe', 'probe'],
  )
  assert.deepEqual(await page.evaluate(() => window.changes), [])
  assert.deepEqual(await state(), { ...original, autoReturn: false })
})

test('exhaustion retries the active route and backups automatically, even above the last backup', async (t) => {
  const { page, button, activate, calls, state } = await desktopWindow(t, {
    controlledChecks: true,
    confirmed: true,
    three: true,
    plan: { autoReturn: false },
    providerOptions: [{}, { paused: true }],
  })
  await activate()
  const original = await state()
  await healthTick(page, 120000, 'probe_rejected')
  await healthTick(page, 15000, 'probe_timeout')
  await page.locator('.hero-target').filter({ hasText: 'Reserve' }).waitFor()
  await healthTick(page, 120000, 'probe_dns')
  await healthTick(page, 15000, 'probe_dns')
  const tip = page.locator('.port-tip').filter({ hasText: /разрешить имя/ })
  assert.match(await tip.innerText(), /повторит проверку через 30 с/)
  await page.evaluate(() => window.preflight.push('candidate_timeout'))
  await healthTick(page, 30000, 'probe_timeout')
  await page.getByText('Маршрут недоступен', { exact: true }).waitFor()
  await healthTick(page, 30000, 'probe_failed')
  await activate()
  assert.deepEqual(
    (await calls()).slice(4).map((c) => [c.op, c.provider]),
    [
      ['observe', 1],
      ['probe', 1],
      ['replace', 3],
      ['observe', 3],
      ['probe', 3],
      ['probe', 3],
      ['replace', 1],
      ['probe', 3],
      ['replace', 1],
    ],
  )
  assert.deepEqual(await state(), original)
  assert.deepEqual(await page.evaluate(() => window.trials), [])
  assert.deepEqual(await page.evaluate(() => window.changes), [{ recovered: false }, { recovered: false }])
  assert.equal(await page.locator('.address span').textContent(), '127.0.0.1:2317')
})

test('a held startup retries without publishing until the selected exit is healthy', async (t) => {
  const { page, activate, calls } = await desktopWindow(t, {
    controlledChecks: true,
    hold: true,
    plan: { route: [1] },
    initialFailures: ['probe_timeout', 'probe_failed'],
  })
  await page.getByText('Передача приостановлена', { exact: true }).waitFor()
  await healthTick(page, 30000)
  assert.deepEqual(
    (await calls()).map((c) => c.op),
    ['start', 'probe', 'probe'],
  )
  await healthTick(page, 30000)
  await activate()
  assert.deepEqual(
    (await calls()).map((c) => c.op),
    ['start', 'probe', 'probe', 'probe', 'publish', 'apply'],
  )
})

test('a hidden Mac window can recover a lost engine without status polling', async (t) => {
  const { page, activate, calls } = await desktopWindow(t, {
    controlledChecks: true,
    mac: { interception: true },
    plan: { interceptionEnabled: false },
  })
  await activate()
  await page.evaluate(() => {
    window.dispatchEvent(new CustomEvent('wirepilot-visibility', { detail: false }))
  })
  await page.waitForFunction(() => ![...window.intervals.values()].includes(8000))
  await page.evaluate(() => {
    window.suspended = true
  })
  await healthTick(page, 120000)
  await page.getByText('Передача приостановлена', { exact: true }).waitFor()
  await healthTick(page, 30000)
  await activate()
  assert.deepEqual(
    (await calls()).map((c) => c.op),
    ['start', 'probe', 'publish', 'observe', 'probe'],
  )
})

test('manual selection and ending the session cancel earlier automatic checks', async (t) => {
  const { page, button, activate, calls } = await desktopWindow(t, {
    controlledChecks: true,
    confirmed: true,
  })
  await activate()
  await healthTick(page, 120000, 'probe_timeout')
  await page.waitForFunction(() => window.healthMs === 15000)
  await page.evaluate(() => {
    window.staleCheck = window.healthTimer
  })
  await page.getByLabel('Основной провайдер').selectOption('2')
  await page.locator('.hero-target').filter({ hasText: 'Backup' }).waitFor()
  await page.waitForFunction(() => window.healthMs === 120000)
  const afterSelection = await calls()
  await page.evaluate(() => window.staleCheck())
  assert.deepEqual(await calls(), afterSelection)
  await healthTick(page, 120000, 'probe_failed')
  await page.evaluate(() => window.preflight.push('candidate_failed'))
  await healthTick(page, 15000, 'probe_failed')
  await page.waitForFunction(() => window.healthMs === 30000)
  await page.evaluate(() => {
    window.staleCheck = window.healthTimer
  })
  await button('Настройки').click()
  await button('Завершить сессию').click()
  await button('Завершить').click()
  await page.waitForFunction(() => !window.healthTimer)
  await page.evaluate(() => window.staleCheck())
  assert.equal((await calls()).at(-1).op, 'quit')
})

test('a busy WireGuard pair is skipped automatically but a manual switch preserves the current route', async (t) => {
  const { page, activate, calls, state } = await desktopWindow(t, {
    controlledChecks: true,
    confirmed: true,
    three: true,
  })
  await activate()
  const initial = await state()
  await page.evaluate(() => window.preflight.push('candidate_busy', 'candidate_busy'))
  await page.getByLabel('Основной провайдер').selectOption('2')
  await page
    .locator('.switch-failure')
    .filter({ hasText: /Пара ключей WireGuard/ })
    .waitFor()
  assert.deepEqual(await state(), initial)
  await healthTick(page, 120000, 'probe_timeout')
  await healthTick(page, 15000, 'probe_timeout')
  await page.locator('.hero-target').filter({ hasText: 'Reserve' }).waitFor()
  assert.deepEqual(
    (await calls()).filter((c) => c.op === 'replace').map((c) => c.provider),
    [2, 2, 3],
  )
})

test('priority applies to all proxy rules. Direct assignments and disabled rows survive switches', async (t) => {
  const { page, button, dialog } = await open(t)
  const addr = page.locator('.address span')
  assert.equal(await addr.textContent(), '127.0.0.1:2316')
  assert.equal(await button('Добавить прокси').count(), 0)
  const primary = page.getByLabel('Основной провайдер')
  await page.getByLabel('Выход · Telegram.exe').selectOption('direct')
  const saved = () => page.evaluate(() => JSON.parse(localStorage.getItem('wirepilot.v3.demo')))
  const original = await saved()
  await primary.selectOption('2')
  assert.deepEqual((await saved()).route, [2, 1])
  assert.equal(await page.locator('.hero-target').innerText(), 'Демо 2')
  assert.deepEqual((await saved()).rules, original.rules)
  await button('Журнал').click()
  const rows = page.locator('.conn-row:not(.conn-header)')
  assert.match(await rows.filter({ hasText: 'Discord.exe' }).first().textContent(), /Демо 2/)
  await button('Обзор').click()
  await button('Имитировать сбой').click()
  assert.equal(await page.locator('.hero-target').innerText(), 'Демо 1')
  assert.equal(await primary.inputValue(), '2')
  assert.deepEqual((await saved()).rules, original.rules)
  assert.equal(await page.getByLabel('Выход · Telegram.exe').inputValue(), 'direct')
  await button('Имитировать сбой').click()
  await page.getByText('Маршрут недоступен').waitFor()
  await button('Вернуть основной').click()
  assert.equal(await page.locator('.hero-target').innerText(), 'Демо 2')
  assert.equal(await addr.textContent(), '127.0.0.1:2316')
  await button('Выключить').click()
  await button('Включить').click()
  await button('Настройки').click()
  await button('Восстановить').click()
  await dialog.getByText('Восстановить', { exact: true }).click()
  await button('Обзор').click()
  assert.equal(await primary.inputValue(), '1')
})

test('reserves are opt-in, ordered, removable and survive reload, including an alternate main', async (t) => {
  const { page, button, dialog } = await open(t)
  await button('Провайдеры').click()
  await button('Добавить провайдера').click()
  await button('Вручную').click()
  const name = dialog.getByLabel('Название')
  await name.fill('Демо 1')
  await dialog.getByLabel('Локация').selectOption('gb')
  await dialog.locator('[type="submit"]').click()
  await dialog.getByRole('alert').waitFor()
  await name.fill('Лондон')
  await dialog.locator('[type="submit"]').click()
  await button('Обзор').click()
  const read = () => page.evaluate(() => JSON.parse(localStorage.getItem('wirepilot.v3.demo')).route)
  assert.deepEqual(await read(), [1, 2])
  await page.getByLabel('Добавить резерв').selectOption('3')
  await button('Резерв выше · Лондон').click()
  assert.deepEqual(await read(), [1, 3, 2])
  await page.reload()
  await button('Имитировать сбой').click()
  assert.equal(await page.locator('.hero-target').innerText(), 'Лондон')
  await button('Резерв ниже · Лондон').click()
  await button('Убрать из резерва · Лондон').click()
  assert.deepEqual(await read(), [1, 2])
  assert.equal(await page.locator('.hero-target').innerText(), 'Демо 1')
  await button('Все провайдеры').click()
  await button('Сделать основным · Лондон').click()
  assert.deepEqual(await read(), [3, 2])
  await button('Редактировать Лондон').click()
  await button('Удалить провайдера').click()
  await button('Удалить').click()
  assert.deepEqual(await read(), [2])
  assert.equal(await page.locator('.provider-row').count(), 2)
})

test('add a same-name executable, disable and reorder, reload, delete', async (t) => {
  const { page, button, toggle, dialog } = await open(t)
  await button('Приложения').click()
  await button('Добавить приложение').click()
  await dialog.getByLabel('Поиск процессов').fill('code.exe')
  const options = dialog.locator('.picker button')
  assert.equal(await options.count(), 2)
  assert.ok(await options.last().isDisabled())
  await options.first().click()
  await dialog.getByRole('combobox').selectOption('direct')
  await button('Добавить правило').click()
  await toggle('Правило · Code.exe').last().click()
  await button('Выше · Code.exe').last().click()
  await page.reload()
  await button('Приложения').click()
  const row = page.locator('.rule').nth(3)
  assert.match(await row.textContent(), /Tools\\Code.exe/)
  assert.equal(await row.getByRole('switch').getAttribute('aria-checked'), 'false')
  assert.equal(await row.getByRole('combobox').inputValue(), 'direct')
  await row.getByRole('combobox').selectOption('proxy')
  await row.getByLabel('Изменить правило · Code.exe').click()
  await button('Удалить правило').click()
  await button('Удалить').click()
  assert.equal(await page.locator('.rule').count(), 4)
})

const standalone = {
  fresh: true,
  ciscoConnected: false,
  ciscoInstalled: false,
  vpn: { available: true, importable: false, configured: false, running: false },
}

const withOpenConnect = {
  ...standalone,
  fresh: false,
  vpn: { ...standalone.vpn, configured: true },
}
const autoConnectLabel = 'Подключать рабочий VPN при запуске'

async function pollVpn(page) {
  const reads = await page.evaluate(() => {
    const before = window.vpnReads
    document.dispatchEvent(new Event('visibilitychange'))
    return before
  })
  await page.waitForFunction((before) => window.vpnReads > before, reads)
  await page.evaluate(() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done))))
}

test('auto-connect saves only the next launch preference, independently of Windows login', async (t) => {
  const { page, button, toggle, state, calls, activate } = await desktopWindow(t, {
    ...withOpenConnect,
    plan: { autoConnect: false },
  })
  await button('Подключить').waitFor()
  await button('Настройки').click()
  const auto = toggle(autoConnectLabel)
  const login = toggle('Запускать при входе в Windows')
  assert.equal(await auto.isChecked(), false)
  await auto.click()
  assert.equal(await auto.isChecked(), true)
  assert.equal((await state()).autoConnect, true)
  assert.equal(await login.isChecked(), false)
  await pollVpn(page)
  assert.deepEqual(await calls(), [])
  await login.click()
  assert.deepEqual(await calls(), [{ op: 'set_startup_options', login: true, askAdmin: null }])
  assert.equal((await state()).autoConnect, true)
  await page.reload()
  await activate()
  const started = await calls()
  assert.deepEqual(
    started.map((c) => c.op),
    ['openconnect_set', 'start', 'probe', 'publish', 'apply'],
  )
  await button('Настройки').click()
  assert.equal(await auto.isChecked(), true)
  await auto.click()
  assert.equal((await state()).autoConnect, undefined)
  assert.deepEqual(await calls(), started)
  await page.reload()
  await activate()
  await pollVpn(page)
  assert.deepEqual(
    (await calls()).map((c) => c.op),
    ['start', 'probe', 'publish', 'apply'],
  )
})

test('legacy offline preference needs one confirmation to resume automatic proxy without VPN', async (t) => {
  const { page, button, state, calls, activate } = await desktopWindow(t, {
    ...withOpenConnect,
    plan: { autoConnect: false },
  })
  await button('Настройки').click()
  await button('Вернуть автоподключение').click()
  assert.equal((await state()).autoConnect, undefined)
  assert.deepEqual(await calls(), [])
  await page.reload()
  await activate()
  assert.deepEqual(
    (await calls()).map((c) => c.op),
    ['start', 'probe', 'publish', 'apply'],
  )
})

test('auto-connect waits for both VPN status and successful connection before starting traffic', async (t) => {
  const { page, calls, activate } = await desktopWindow(t, {
    ...withOpenConnect,
    holdVpn: true,
    plan: { autoConnect: true },
  })
  await page.waitForFunction(() => window.vpnReads > 0)
  assert.deepEqual(await calls(), [])
  await page.evaluate(() => window.allowVpnStatus())
  await page.waitForFunction(() => window.calls.length > 0)
  assert.deepEqual(await calls(), [{ op: 'openconnect_set', enabled: true }])
  await page.evaluate(() => window.allowVpnConnect())
  await activate()
  await pollVpn(page)
  assert.deepEqual(
    (await calls()).map((c) => c.op),
    ['openconnect_set', 'start', 'probe', 'publish', 'apply'],
  )
})

test('auto-connect waits for late network readiness before requesting the VPN and starting services', async (t) => {
  const { page, button, calls, activate } = await desktopWindow(t, {
    ...withOpenConnect,
    plan: { autoConnect: true },
    startup: true,
    networkReady: false,
  })
  await button('Пропустить').waitFor()
  assert.deepEqual(await calls(), [])
  await page.evaluate(() => (window.networkReady = true))
  await activate()
  assert.ok(await page.evaluate(() => window.networkReads >= 2))
  assert.deepEqual(
    (await calls()).map((c) => c.op),
    ['openconnect_set', 'start', 'probe', 'publish', 'apply'],
  )
  assert.equal(await button('Пропустить').count(), 0)
})

test('skipping auto-connect cancels this launch only even if the network becomes ready', async (t) => {
  const { page, button, calls, state } = await desktopWindow(t, {
    ...withOpenConnect,
    plan: { autoConnect: true },
    startup: true,
    networkReady: false,
  })
  await button('Пропустить').click()
  await page.evaluate(() => (window.networkReady = true))
  await button('Пропустить').waitFor({ state: 'hidden' })
  await button('Подключить').waitFor()
  await pollVpn(page)
  assert.deepEqual(await calls(), [])
  assert.equal((await state()).autoConnect, true)
})

test('a repeated initialization never performs auto-connect or waits for the network', async (t) => {
  const { page, button, calls } = await desktopWindow(t, {
    ...withOpenConnect,
    plan: { autoConnect: true },
    startup: false,
    networkReady: false,
  })
  await button('Подключить').waitFor()
  await pollVpn(page)
  assert.equal(await page.evaluate(() => window.networkReads), 0)
  assert.deepEqual(await calls(), [])
})

test('auto-connect respects an explicit Cisco choice, already active Cisco and absent VPN profiles', async (t) => {
  const ui = await desktopWindow(t, {
    ciscoConnected: false,
    vpn: withOpenConnect.vpn,
    plan: { autoConnect: false, interceptionEnabled: false },
  })
  await ui.button('Рабочий VPN').click()
  await ui.button('Cisco').click()
  await ui.button('Настройки').click()
  await ui.toggle(autoConnectLabel).click()
  assert.deepEqual(await ui.calls(), [])
  await ui.page.reload()
  await ui.activate()
  const calls = await ui.calls()
  assert.deepEqual(
    calls.map((c) => c.op),
    ['cisco_set', 'start', 'probe', 'publish'],
  )
  assert.equal(calls[0].enabled, true)

  for (const options of [
    { ...withOpenConnect, ciscoConnected: true, ciscoInstalled: true },
    { ...withOpenConnect, vpn: standalone.vpn },
  ]) {
    const current = await desktopWindow(t, { ...options, plan: { autoConnect: true } })
    await current.activate()
    assert.deepEqual(
      (await current.calls()).map((c) => c.op),
      ['start', 'probe', 'publish', 'apply'],
    )
  }
})

test('auto-connect is opt-in for VPN on old plans even when demo auto flags were set', async (t) => {
  const { calls, activate, state } = await desktopWindow(t, withOpenConnect)
  await activate()
  assert.equal((await state()).ciscoAuto, true)
  assert.deepEqual(
    (await calls()).map((c) => c.op),
    ['start', 'probe', 'publish', 'apply'],
  )
  const demo = await open(t)
  await demo.button('Настройки').click()
  assert.equal(await demo.toggle(autoConnectLabel).count(), 0)
})

test('disabled auto-connect leaves interception-only plans ready for manual start', async (t) => {
  const { page, button, state, calls, activate } = await desktopWindow(t, {
    ...standalone,
    fresh: false,
    plan: { autoConnect: false, proxyEnabled: false, interceptionEnabled: true },
  })
  await button('Подключить').waitFor()
  await pollVpn(page)
  assert.deepEqual(await calls(), [])
  await button('Подключить').click()
  await activate()
  assert.deepEqual(
    (await calls()).map((c) => c.op),
    ['start', 'probe', 'apply'],
  )
  assert.equal((await state()).autoConnect, false)
  await page.reload()
  await button('Подключить').waitFor()
  assert.deepEqual(await calls(), [])
})

test('auto-connect supports VPN without a provider and never starts a disabled service', async (t) => {
  for (const options of [{ fresh: true }, { plan: { proxyEnabled: false, interceptionEnabled: false } }]) {
    const { page, calls } = await desktopWindow(t, {
      ...withOpenConnect,
      ...options,
      plan: { ...options.plan, autoConnect: true },
    })
    await page.locator('.cisco-id').getByText('Подключено', { exact: true }).waitFor()
    await pollVpn(page)
    assert.deepEqual(await calls(), [{ op: 'openconnect_set', enabled: true }])
  }
})

test('auto-connect preserves the public proxy after VPN failure or declined elevation without a retry on poll', async (t) => {
  for (const options of [{ vpnFailure: 'oc_trust' }, { user: true }]) {
    const { page, calls, activate } = await desktopWindow(t, {
      ...withOpenConnect,
      ...options,
      plan: { autoConnect: true },
    })
    await activate()
    const expected = [...(options.user ? [] : ['openconnect_set']), 'start', 'probe', 'publish']
    assert.deepEqual(
      (await calls()).map((c) => c.op),
      expected,
    )
    await page.evaluate(() => (window.vpnFailure = null))
    await pollVpn(page)
    assert.deepEqual(
      (await calls()).map((c) => c.op),
      expected,
    )
  }
})

test('restoring the selected VPN applies held rules once after a successful retry', async (t) => {
  const { page, button, toggle, calls, activate, dialog } = await desktopWindow(t, {
    ...withOpenConnect,
    plan: { autoConnect: true },
    vpnFailure: 'oc_trust',
  })
  await activate()
  await page.evaluate(() => (window.vpnFailure = null))
  await toggle('Туннель OpenConnect').click()
  await button('Подключить').click()
  await dialog.waitFor({ state: 'hidden' })
  await pollVpn(page)
  assert.deepEqual(
    (await calls()).map((c) => c.op),
    ['openconnect_set', 'start', 'probe', 'publish', 'openconnect_set', 'apply'],
  )
})

test('auto-connect cannot be silently enabled when saving the plan fails', async (t) => {
  const { page, button, toggle, calls, state } = await desktopWindow(t, {
    ...withOpenConnect,
    plan: { autoConnect: false },
  })
  await button('Подключить').waitFor()
  await button('Настройки').click()
  await page.evaluate(() => {
    const write = Storage.prototype.setItem
    Storage.prototype.setItem = function (key, value) {
      if (key === 'wirepilot.v3.monitor' && JSON.parse(value).autoConnect === true) throw Error('test')
      return write.call(this, key, value)
    }
  })
  await toggle(autoConnectLabel).click()
  assert.equal(await toggle(autoConnectLabel).isChecked(), false)
  assert.equal((await state()).autoConnect, false)
  await page.reload()
  await button('Подключить').waitFor()
  assert.deepEqual(await calls(), [])
})

test('OpenConnect runs independently of Cisco, with native-only settings and explicit transitions', async (t) => {
  const { page, button, toggle, dialog, calls } = await desktopWindow(t, standalone)
  await button('Рабочий VPN').click()
  const tunnel = toggle('Туннель OpenConnect')
  assert.ok(await tunnel.isDisabled())
  assert.equal(await button('Из Cisco').count(), 0)
  await button('Ввести вручную').click()
  const host = 'gateway.example.test'
  const group = 'TestGroup'
  await dialog.getByLabel('DNS-имя шлюза').fill(' ' + host + ' ')
  await dialog.getByLabel('Группа подключения').fill(group)
  await page.evaluate(() => (window.vpnFailure = 'oc_ambiguous'))
  await button('Сохранить').click()
  await dialog.getByText(/несколько сертификатов/).waitFor()
  await page.evaluate(() => (window.vpnFailure = null))
  await button('Сохранить').click()
  await dialog.waitFor({ state: 'hidden' })
  assert.deepEqual((await calls()).at(-1), { op: 'openconnect_configure', host, group })
  assert.doesNotMatch(await page.evaluate(() => JSON.stringify(localStorage)), /gateway\.example|TestGroup/)
  assert.doesNotMatch(await page.locator('body').innerText(), /gateway\.example|TestGroup/)
  await tunnel.click()
  await button('Отмена').click()
  assert.ok((await calls()).every((c) => c.op !== 'openconnect_set'))
  await tunnel.click()
  await button('Подключить').click()
  await dialog.waitFor({ state: 'hidden' })
  assert.equal(await tunnel.isChecked(), true)
  assert.deepEqual((await calls()).at(-1), { op: 'openconnect_set', enabled: true })
  assert.ok(await button('Удалить настройки OpenConnect').isDisabled())
  assert.equal(await button('Этот компьютер').count(), 0)
  await button('Журнал').click()
  await page.getByLabel('Поиск соединений').fill('OpenConnect')
  await page.locator('button.group-summary').click()
  await page.getByText('Адаптер OpenConnect', { exact: true }).waitFor()
  await button('Обзор').click()
  await tunnel.click()
  await button('Отключить').click()
  await dialog.waitFor({ state: 'hidden' })
  assert.deepEqual((await calls()).at(-1), { op: 'openconnect_set', enabled: false })
  await button('Рабочий VPN').click()
  await button('Удалить настройки OpenConnect').click()
  await button('Удалить').click()
  await dialog.waitFor({ state: 'hidden' })
  assert.deepEqual((await calls()).at(-1), { op: 'openconnect_forget' })
  assert.ok(await tunnel.isDisabled())
})

test('importing Cisco settings preserves the active session and reapplies rules after switching VPN', async (t) => {
  const { page, button, toggle, dialog, calls, activate } = await desktopWindow(t, {
    vpn: { ...standalone.vpn, importable: true },
  })
  await activate()
  await button('Рабочий VPN').click()
  assert.ok(await button('OpenConnect').isDisabled())
  await button('Из Cisco').click()
  await button('Перенести').click()
  await dialog.waitFor({ state: 'hidden' })
  assert.deepEqual((await calls()).at(-1), { op: 'openconnect_import' })
  assert.equal(await toggle('Туннель Cisco').isChecked(), true)
  assert.ok(await toggle('Туннель Cisco').isEnabled())
  assert.ok(await button('OpenConnect').isDisabled())
  await button('Обзор').click()
  await toggle('Туннель Cisco').click()
  await button('Отключить').click()
  await toggle('Туннель OpenConnect').waitFor()
  assert.deepEqual(
    (await calls()).slice(-3).map((c) => c.op),
    ['release', 'cisco_set', 'apply'],
  )
  await button('Рабочий VPN').click()
  await button('Cisco').click()
  assert.ok(await toggle('Туннель Cisco').isEnabled())
  await button('OpenConnect').click()
  await toggle('Туннель OpenConnect').click()
  await button('Подключить').click()
  await button('Обзор').click()
  await page
    .locator('.link-status')
    .getByText(/^(Активен|ProxyBridge · TCP\/IPv4)$/)
    .waitFor()
  assert.deepEqual(
    (await calls()).slice(-3).map((c) => c.op),
    ['release', 'openconnect_set', 'apply'],
  )
  assert.ok(await toggle('Туннель OpenConnect').isEnabled())
  assert.ok(await toggle('Туннель OpenConnect').isChecked())
  assert.equal((await calls()).filter((c) => c.op === 'openconnect_set').length, 1)
})

test('a running OpenConnect without a confirmed adapter can stop and a failed start shows a safe error', async (t) => {
  const { page, button, toggle, dialog, calls } = await desktopWindow(t, {
    ...standalone,
    vpn: { ...standalone.vpn, configured: true, running: true, error: 'oc_routes' },
  })
  await button('Рабочий VPN').click()
  await page.getByText('Нет связи', { exact: true }).waitFor()
  await page.getByText(/подтвердить раздельные маршруты/).waitFor()
  await toggle('Туннель OpenConnect').click()
  await button('Отключить').click()
  await dialog.waitFor({ state: 'hidden' })
  assert.deepEqual((await calls()).at(-1), { op: 'openconnect_set', enabled: false })
  await page.evaluate(() => (window.vpnFailure = 'oc_trust'))
  await toggle('Туннель OpenConnect').click()
  await button('Подключить').click()
  await dialog.getByText(/подтвердить сертификат шлюза/).waitFor()
  await button('Отмена').click()
  assert.equal(await toggle('Туннель OpenConnect').isChecked(), false)
  await page.evaluate(() => {
    window.vpn.error = 'oc_stopped'
    document.dispatchEvent(new Event('visibilitychange'))
  })
  await page.getByText(/неожиданно завершился/).waitFor()
  assert.equal((await calls()).filter((c) => c.op === 'openconnect_set').length, 2)
})

test('closing a startup interceptor before VPN recovery restores the held rules once', async (t) => {
  for (const manual of [true, false]) {
    const { page, toggle, dialog, calls, activate } = await desktopWindow(t, {
      ...withOpenConnect,
      conflict: true,
      vpn: { ...withOpenConnect.vpn, conflict: true },
      vpnFailure: 'oc_reset',
      plan: { autoConnect: true },
    })
    await activate()
    await page
      .locator('.notice')
      .filter({ hasText: /оборвалось.*ProxyBridge/ })
      .waitFor()
    assert.ok(!(await calls()).some((c) => c.op === 'apply'))
    if (manual) await toggle('Туннель OpenConnect').click()
    await page.evaluate((manual) => {
      window.conflict = false
      window.vpn.conflict = false
      window.vpnFailure = null
      if (!manual) window.vpn.running = true
    }, manual)
    if (manual) await dialog.getByRole('button', { name: 'Подключить', exact: true }).click()
    else await pollVpn(page)
    await page.waitForFunction(() => window.calls.some((c) => c.op === 'apply'))
    await pollVpn(page)
    assert.equal((await calls()).filter((c) => c.op === 'apply').length, 1)
    assert.equal((await calls()).filter((c) => c.op === 'openconnect_set').length, manual ? 2 : 1)
  }
})

test('a competing interceptor warns before OpenConnect without blocking a retry', async (t) => {
  const { page, button, toggle, dialog, calls } = await desktopWindow(t, {
    ...withOpenConnect,
    vpn: { ...withOpenConnect.vpn, conflict: true },
    plan: { autoConnect: false },
    vpnFailure: 'oc_reset',
  })
  await button('Рабочий VPN').click()
  const warning = page.locator('.corporate .warn').filter({ hasText: /ProxyBridge/ })
  await warning.waitFor()
  assert.match(await warning.innerText(), /powershell\.exe.*openconnect\.exe/)
  await toggle('Туннель OpenConnect').click()
  await dialog.getByText(/ProxyBridge/).waitFor()
  const connect = dialog.getByRole('button', { name: 'Подключить', exact: true })
  await connect.click()
  const error = dialog.getByRole('alert')
  await error.filter({ hasText: /оборвалось/ }).waitFor()
  assert.doesNotMatch(await error.innerText(), /сертификат/)
  await page.evaluate(() => {
    window.vpn.conflict = false
    window.vpnFailure = null
  })
  await pollVpn(page)
  await warning.waitFor({ state: 'hidden' })
  assert.equal(await dialog.getByText(/ProxyBridge/).count(), 0)
  await connect.click()
  await dialog.waitFor({ state: 'hidden' })
  assert.ok(await toggle('Туннель OpenConnect').isChecked())
  assert.equal((await calls()).filter((c) => c.op === 'openconnect_set').length, 2)
})

test('OpenConnect diagnostics explain TLS, DNS and socket failures in both languages', async (t) => {
  const diagnostics = [
    { event: 'oc_preflight', status: 'proxybridge_running' },
    { status: 'oc_reset', detail: 10054 },
    { status: 'oc_dns', detail: 11001 },
    { status: 'oc_tls', detail: 0x80090326 },
    { status: 'oc_cert_name' },
    { status: 'oc_cert_revoked' },
    { status: 'oc_cert_revocation' },
    { event: 'probe', status: 'probe_timeout', detail: 28 },
    { event: 'apply', status: 'no_matches' },
    { status: 'oc_trust' },
  ].map((row, i) => ({ at: 1000 * i, elapsed: 50, event: 'oc_connect', ...row }))
  const { page, button } = await desktopWindow(t, { ...withOpenConnect, diagnostics })
  await button('Журнал').click()
  await button('События').click()
  const rows = page.locator('.diagnostic-lines > div')
  await rows.first().waitFor()
  const lines = await rows.allTextContents()
  assert.match(lines[0], /ProxyBridge.*powershell\.exe/)
  assert.match(lines[1], /оборвалось.*Код Windows 10054/)
  assert.match(lines[2], /DNS.*Код Windows 11001/)
  assert.match(lines[3], /TLS.*Код Windows 0x80090326/)
  assert.doesNotMatch(lines.slice(0, 4).join(' '), /сертификат|HTTP|curl/)
  assert.match(lines[4], /не совпадает/)
  assert.match(lines[5], /отозван/)
  assert.match(lines[6], /проверить, отозван ли/)
  assert.match(lines[7], /Тайм-аут \(28\)/)
  assert.match(lines[8], /не нашлось запущенных программ/)
  assert.match(lines[9], /Точная причина в журнале не указана/)
  await button('Настройки').click()
  await page.locator('#language').selectOption('en')
  await button('Log').click()
  await button('Events').click()
  await rows.first().waitFor()
  const english = await rows.allTextContents()
  assert.match(english[1], /dropped.*Windows code 10054/)
  assert.match(english[3], /TLS.*0x80090326/)
  assert.match(english[5], /revoked/)
  assert.doesNotMatch(english.join(' '), /[а-яё]/i)
})

test('a lost OpenConnect route allows a confirmed release without quitting the proxy or redialing', async (t) => {
  const { page, button, toggle, activate, calls, state } = await desktopWindow(t, {
    ciscoConnected: false,
    ciscoInstalled: false,
    vpn: { ...standalone.vpn, configured: true, running: true },
  })
  await activate()
  await page.evaluate(() => {
    window.vpn.running = false
    window.vpn.error = 'oc_stopped'
    window.pending.bridge_status = 'routes_changed'
    document.dispatchEvent(new Event('visibilitychange'))
  })
  await page.getByText('routes_changed', { exact: true }).waitFor()
  assert.ok(await toggle('Туннель OpenConnect').isDisabled())
  assert.equal(await button('Восстановить перехват').count(), 0)
  await button('Остановить перехват').click()
  await button('Отмена').click()
  assert.equal((await calls()).at(-1).op, 'apply')
  await button('Остановить перехват').click()
  await button('Остановить').click()
  await page.getByText('Перехват выключен', { exact: true }).first().waitFor()
  assert.equal((await calls()).at(-1).op, 'release')
  assert.ok(await toggle('Туннель OpenConnect').isEnabled())
  assert.match(await page.locator('.link-status').innerText(), /HTTP и SOCKS5/)
  assert.equal((await state()).interceptionEnabled, false)
  assert.ok((await calls()).every((c) => !['quit', 'stop', 'openconnect_set'].includes(c.op)))
})

test('OpenConnect without elevation offers profile editing and keeps the tunnel switch off', async (t) => {
  const { page, button, toggle } = await desktopWindow(t, {
    ...standalone,
    user: true,
    vpn: { ...standalone.vpn, configured: true, importable: true },
  })
  await button('Рабочий VPN').click()
  await page.getByText(/Для OpenConnect заверши/).waitFor()
  assert.ok(await toggle('Туннель OpenConnect').isDisabled())
  assert.ok(await button('Заменить вручную').isEnabled())
  for (const width of [860, 390]) {
    await page.setViewportSize({ width, height: 700 })
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), width)
  }
})

test('Cisco remains independent and requires confirmation', async (t) => {
  const { page, button, toggle } = await open(t)
  await button('Cisco VPN').click()
  await toggle('Туннель Cisco').click()
  await button('Отмена').click()
  assert.equal(await toggle('Туннель Cisco').getAttribute('aria-checked'), 'true')
  await toggle('Туннель Cisco').click()
  await button('Отключить').click()
  await button('Обзор').click()
  assert.equal(await toggle('Туннель Cisco').getAttribute('aria-checked'), 'false')
  assert.equal(await page.locator('.hero-target').innerText(), 'Демо 1')
  assert.ok(await button('Выключить').isEnabled())
  await button('Журнал').click()
  await button('События').click()
  assert.equal(await page.locator('.log-row').count(), 2)
})

test('Cisco waits for user confirmation before reporting a connection', async (t) => {
  const { toggle, dialog, calls } = await desktopWindow(t, {
    fresh: true,
    ciscoConnected: false,
    vpnFailure: 'cisco_interaction',
  })
  const control = toggle('Туннель Cisco')
  await control.click()
  await dialog.getByText('Подключить', { exact: true }).click()
  await dialog.getByText(/Понадобится подтверждение/).waitFor()
  assert.equal(await control.getAttribute('aria-checked'), 'false')
  assert.deepEqual(await calls(), [{ op: 'cisco_set', enabled: true }])
})

test('native read-only mode cannot operate either VPN or relay', async (t) => {
  const { page, button, toggle, dialog } = await open(t, true)
  await page.getByText('Подключено', { exact: true }).waitFor()
  assert.ok(await toggle('Туннель Cisco').isDisabled())
  await button('Добавить приложение').click()
  await dialog.getByText('test.exe', { exact: true }).waitFor()
  await button('Выбрать EXE').click()
  await button('Добавить правило').click()
  await page.getByText('C:\\Программы\\Тест.exe', { exact: true }).waitFor()
  const calls = await page.evaluate(() => window.calls)
  assert.ok(calls.includes('choose_path'))
  assert.ok(
    calls.every((op) =>
      ['environment', 'cisco_status', 'processes', 'choose_path', 'choose_port'].includes(op),
    ),
  )
})

test('every page fits a compact desktop and a narrow preview', async (t) => {
  const { page, button } = await open(t)
  for (const width of [860, 390]) {
    await page.setViewportSize({ width, height: 700 })
    for (const name of ['Обзор', 'Провайдеры', 'Приложения', 'Cisco VPN', 'Журнал', 'Настройки']) {
      await button(name).click()
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), width, name)
    }
  }
})

test('journal groups filtered connections, expands per app and remembers the timeline', async (t) => {
  const { page, button } = await open(t, false, true)
  await button('Журнал').click()
  assert.equal(await button('По приложениям').getAttribute('aria-pressed'), 'true')
  const groups = page.locator('button.group-summary')
  const discord = groups.filter({ hasText: 'Discord.exe' })
  const details = page.locator('.conn-detail:not(.conn-header)')
  assert.equal(await discord.count(), 1)
  assert.equal(await groups.filter({ hasText: 'Update.exe' }).count(), 2)
  assert.equal(await discord.getAttribute('aria-expanded'), 'false')
  assert.equal(await details.count(), 0)
  await discord.press('Enter')
  assert.equal(await discord.getAttribute('aria-expanded'), 'true')
  assert.equal(await details.count(), 3)
  assert.equal(await details.filter({ hasText: 'ранее' }).count(), 1)
  assert.deepEqual(await details.locator('.conn-pid').allTextContents(), ['PID 3600', 'PID 3601', 'PID 3600'])
  const protocol = page.getByLabel('Протокол соединений')
  await protocol.selectOption('udp')
  assert.equal(await details.count(), 2)
  assert.equal(await details.filter({ hasText: 'UDP' }).count(), 2)
  await details.getByText('203.0.113.41:443').waitFor()
  await details.getByText('192.0.2.12:52117').waitFor()
  assert.doesNotMatch(await details.last().innerText(), /:0\b/)
  await protocol.selectOption('all')
  for (const width of [860, 390]) {
    await page.setViewportSize({ width, height: 700 })
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), width)
  }
  await page.getByLabel('Фильтр соединений').selectOption('current')
  assert.equal(await details.count(), 2)
  const search = page.getByLabel('Поиск соединений')
  await search.fill('3601')
  assert.equal(await groups.count(), 1)
  assert.equal(await details.count(), 1)
  await details.getByText('203.0.113.41:443').waitFor()
  await search.fill('203.0.113.41')
  assert.equal(await details.count(), 1)
  await discord.click()
  assert.equal(await details.count(), 0)
  await button('Лента').click()
  const feed = page.locator('.conn-row:not(.conn-header)')
  assert.equal(await groups.count(), 0)
  assert.equal(await feed.count(), 1)
  await feed.getByText('203.0.113.41:443').waitFor()
  assert.match(await feed.innerText(), /UDP/)
  await protocol.selectOption('tcp')
  assert.equal(await feed.count(), 0)
  await protocol.selectOption('all')
  await page.reload()
  await button('Журнал').click()
  assert.equal(await button('Лента').getAttribute('aria-pressed'), 'true')
  assert.equal(await feed.filter({ hasText: 'Discord.exe' }).count(), 3)
  assert.doesNotMatch(await page.evaluate(() => JSON.stringify(localStorage)), /203\.0\.113|52115|3601/)
  await button('По приложениям').click()
  assert.equal(await discord.count(), 1)
})

test('journal distinguishes UDP sockets, destinations and proxy observations from TCP for one app', async (t) => {
  const rule = { id: 1, path: '/Applications/Draft.app', target: 'proxy', protocol: 'udp', enabled: true }
  const { page, button } = await desktopWindow(t, {
    mac: { interception: true, connections: true },
    plan: { rules: [rule] },
  })
  await page.evaluate(() => {
    const api = window.__TAURI_INTERNALS__
    const invoke = api.invoke
    api.invoke = async (method, args) => {
      if (method !== 'connections') return invoke(method, args)
      const [legacy] = await invoke(method, args)
      const udp = { ...legacy, protocol: 'udp' }
      return [
        legacy,
        { ...udp, state: 'connected' },
        { ...udp, state: 'bound', localPort: 54321, remote: '', remotePort: 0 },
        {
          ...udp,
          state: 'relayed',
          pid: 0,
          local: '',
          localPort: 0,
          remote: '203.0.113.8',
          remotePort: 8443,
        },
      ]
    }
  })
  await button('Журнал').click()
  const group = page.locator('button.group-summary').filter({ hasText: 'Draft.app' })
  await group.click()
  const plan = group.locator('.conn-rule')
  assert.match(await plan.textContent(), /TCP.*Нет правила/)
  assert.match(await plan.textContent(), /UDP.*Primary/)
  const details = page.locator('.conn-detail:not(.conn-header)')
  assert.equal(await details.count(), 4)
  const search = page.getByLabel('Поиск соединений')
  await search.fill('uDp')
  assert.equal(await details.count(), 3)
  await details.getByText('UDP · сокет').waitFor()
  await details.getByText('Адрес неизвестен').waitFor()
  const relayed = details.filter({ hasText: 'UDP · через прокси' })
  await relayed.getByText('203.0.113.8:8443').waitFor()
  assert.doesNotMatch(await relayed.innerText(), /PID\s*0|:0\b/)
  await search.fill('')
  await button('Лента').click()
  const rows = page.locator('.conn-row:not(.conn-header)')
  const protocol = page.getByLabel('Протокол соединений')
  await protocol.selectOption('tcp')
  assert.equal(await rows.count(), 1)
  await rows.getByText('Нет правила').waitFor()
  await protocol.selectOption('udp')
  assert.equal(await rows.count(), 3)
  assert.equal(await rows.filter({ hasText: 'Нет правила' }).count(), 0)
  await search.fill('54321')
  await rows.getByText('Адрес неизвестен').waitFor()
  await search.fill('203.0.113.8')
  assert.equal(await rows.count(), 1)
  assert.match(await rows.innerText(), /UDP · через прокси/)
  assert.doesNotMatch(await rows.innerText(), /PID\s*0|:0\b|undefined/)
  const before = await page.evaluate(() => window.requests.length)
  await button('Пауза').click()
  await page.waitForFunction((start) => window.requests.slice(start).includes('stop_journal'), before)
})

test('a UDP-only app can be routed by full path from the no-rule shortcut', async (t) => {
  const { page, button, dialog, state } = await desktopWindow(t, {
    plan: { rules: [], proxyEnabled: false, interceptionEnabled: false },
  })
  await page.evaluate(() => {
    const api = window.__TAURI_INTERNALS__
    const invoke = api.invoke
    api.invoke = async (op, args) => {
      if (op !== 'connections') return invoke(op, args)
      const [row] = await invoke(op, args)
      return [
        { ...row, protocol: 'udp', remote: '', remotePort: 0, state: 'bound' },
        { ...row, path: '∗tools∗', protocol: 'udp', state: 'relayed', pid: 0, local: '', localPort: 0 },
      ]
    }
  })
  await button('Журнал').click()
  await page.getByLabel('Протокол соединений').selectOption('udp')
  await button('Без правила · 1').click()
  assert.equal(await page.locator('button.group-summary').count(), 1)
  await button('Добавить правило · draft.exe').click()
  await dialog.getByText('C:\\Apps\\draft.exe', { exact: true }).waitFor()
  await button('Добавить правило').click()
  await dialog.waitFor({ state: 'hidden' })
  const [rule] = (await state()).rules
  assert.equal(rule.path, 'C:\\Apps\\draft.exe')
  assert.equal(rule.target, 'proxy')
  assert.equal(rule.protocol, undefined)
  await page.getByText('Нет подходящих соединений').waitFor()
  await button('Без правила · 0').click()
  await button('Изменить правило · draft.exe').waitFor()
})

test('UDP without coverage opens the existing TCP rule for editing', async (t) => {
  const rule = { id: 1, path: 'C:\\Apps\\draft.exe', target: 'proxy', protocol: 'tcp', enabled: true }
  const { page, button, toggle, dialog, state } = await desktopWindow(t, {
    plan: { rules: [rule], proxyEnabled: false, interceptionEnabled: false },
  })
  await page.evaluate(() => {
    const api = window.__TAURI_INTERNALS__
    const invoke = api.invoke
    api.invoke = async (op, args) => {
      if (op !== 'connections') return invoke(op, args)
      const [row] = await invoke(op, args)
      return [row, { ...row, protocol: 'udp', remote: '', remotePort: 0, state: 'bound' }]
    }
  })
  await button('Журнал').click()
  await button('Без правила · 1').click()
  const group = page.locator('button.group-summary')
  assert.match(await group.textContent(), /UDP/)
  assert.doesNotMatch(await group.textContent(), /TCP/)
  await button('Изменить правило · draft.exe').click()
  const tcp = toggle('Только TCP')
  assert.equal(await tcp.getAttribute('aria-checked'), 'true')
  await tcp.click()
  await button('Сохранить').click()
  await dialog.waitFor({ state: 'hidden' })
  await page.getByText('Нет подходящих соединений').waitFor()
  const { rules } = await state()
  assert.equal(rules.length, 1)
  assert.equal(rules[0].id, rule.id)
  assert.equal(rules[0].protocol, undefined)
})

test('the journal pages apps independently of sockets and keeps an app open across snapshots', async (t) => {
  const { page, button } = await open(t, true, true, 'en-US')
  await page.evaluate(() => {
    const api = window.__TAURI_INTERNALS__
    const invoke = api.invoke
    api.invoke = async (method, args) => {
      if (method !== 'connections') return invoke(method, args)
      const sockets = Array.from({ length: 140 }, (_, i) => ({
        path: i < 80 ? 'C:\\Apps\\Browser.exe' : 'C:\\Apps\\Tool' + i + '.exe',
        pid: 1200 + i,
        local: '192.0.2.1',
        localPort: 5200 + i,
        remote: '192.0.2.12',
        remotePort: 443,
        network: 'other',
        state: 'established',
      }))
      return window.updated ? sockets.slice(79) : sockets
    }
  })
  await button('Log').click()
  await button('By app').waitFor()
  assert.equal(await page.getByLabel('Connection protocol').inputValue(), 'all')
  const groups = page.locator('button.group-summary')
  const app = groups.filter({ hasText: 'Browser.exe' })
  await app.click()
  assert.equal(await groups.count(), 60)
  const details = page.locator('.conn-detail:not(.conn-header)')
  assert.equal(await details.count(), 80)
  assert.ok(await page.locator('.conn-details').evaluate((e) => e.scrollHeight > e.clientHeight))
  await button('Show more').click()
  assert.equal(await groups.count(), 61)
  await page.evaluate(() => {
    window.updated = true
    document.dispatchEvent(new Event('visibilitychange'))
  })
  await details.filter({ hasText: 'earlier' }).first().waitFor()
  assert.equal(await app.getAttribute('aria-expanded'), 'true')
  assert.equal(await details.count(), 80)
  await page.getByLabel('Filter connections').selectOption('current')
  assert.equal(await details.count(), 1)
  await details.getByText('192.0.2.1:5279').waitFor()
})

test('journal → WebStorm adds selected child paths as a batch and scopes Discord update', async (t) => {
  const { page, button, dialog } = await open(t)
  await button('Журнал').click()
  await page.getByLabel('Фильтр соединений').selectOption('new')
  await button('Добавить правило · webstorm64.exe').click()
  assert.equal(await dialog.getByRole('checkbox').count(), 4)
  assert.equal(await dialog.getByRole('checkbox', { checked: true }).count(), 0)
  await button('Выбрать все').click()
  assert.equal(await dialog.getByRole('checkbox', { checked: true }).count(), 4)
  assert.equal(await dialog.getByLabel('Выход').inputValue(), 'proxy')
  await button('Добавить правила · 5').click()
  assert.equal(await page.locator('.conn-row').filter({ hasText: 'webstorm64.exe' }).count(), 0)
  await page.getByLabel('Фильтр соединений').selectOption('known')
  await page.getByLabel('Поиск соединений').fill('language_server')
  const result = page.locator('.conn-row:not(.conn-header)')
  assert.equal(await result.count(), 1)
  assert.match(await result.innerText(), /Демо 1/)
  await page.getByLabel('Поиск соединений').fill('discord')
  await button('Изменить правило · Discord.exe').click()
  const check = dialog.getByRole('checkbox', { name: 'Update.exe' })
  assert.equal(await check.count(), 1)
  assert.equal(await check.isChecked(), false)
  await check.check()
  await button('Сохранить').click()
  await page.reload()
  await button('Журнал').click()
  await page.getByLabel('Поиск соединений').fill('update.exe')
  const updates = await result.allTextContents()
  assert.equal(updates.length, 2)
  assert.match(updates[0], /Discord.+Демо 1/)
  assert.match(updates[1], /Slack.+Напрямую/)
  await button('Очистить соединения').click()
  assert.equal(await result.count(), 0)
  await button('Продолжить').click()
  assert.equal(await result.count(), 2)
})

test('substring matches path, reveals all matches, observes earlier rules and toggle', async (t) => {
  const { page, button, dialog, toggle } = await open(t)
  await button('Приложения').click()
  await button('Добавить приложение').click()
  await button('Подстрока').click()
  await dialog.getByLabel('Подстрока', { exact: true }).fill('late-tool.exe')
  await dialog.getByText('Совпадений сейчас · 0').waitFor()
  await dialog.getByText('Правило сработает и для программ, запущенных позже.').waitFor()
  assert.equal(await button('Добавить правило').isEnabled(), true)
  await dialog.getByLabel('Подстрока', { exact: true }).fill('\\Discord\\')
  await dialog.getByText('Совпадений сейчас · 2').waitFor()
  await dialog.getByLabel('Выход').selectOption('proxy')
  await button('Добавить правило').click()
  await button('Журнал').click()
  await page.getByLabel('Поиск соединений').fill('Discord')
  const found = page.locator('.conn-row:not(.conn-header)')
  assert.match(await found.first().textContent(), /Демо 1/)
  assert.match(await found.last().textContent(), /Демо 1/)
  await button('Приложения').click()
  await toggle('Правило · \\Discord\\').click()
  await page.reload()
  await button('Журнал').click()
  await page.getByLabel('Поиск соединений').fill('Discord')
  assert.match(await found.last().textContent(), /Напрямую/)
})

test('quick import is opt-in, rejects multi-line paste, and keeps provider links out of demo storage', async (t) => {
  const { page, button, dialog } = await open(t)
  await page.evaluate(() => {
    window.reads = 0
    Object.defineProperty(navigator, 'clipboard', {
      value: {
        readText: async () => {
          window.reads++
          return 'https://example.test/secret?token=hidden#private'
        },
      },
    })
  })
  await button('Добавить провайдера').click()
  assert.equal(await page.evaluate(() => window.reads), 0)
  const field = dialog.getByLabel('Ссылка на подписку или сервер')
  await field.evaluate((input) => {
    const dt = new DataTransfer()
    dt.setData('text/plain', 'https://example.test/a\nhttps://example.test/b')
    input.dispatchEvent(new ClipboardEvent('paste', { clipboardData: dt, bubbles: true, cancelable: true }))
  })
  await dialog.getByRole('alert').waitFor()
  assert.equal(await field.inputValue(), '')
  await field.fill('http://example.test/secret')
  await button('Добавить').click()
  await dialog.getByRole('alert').waitFor()
  await button('Добавить из буфера').click()
  await dialog.waitFor({ state: 'detached' })
  assert.equal(await page.evaluate(() => window.reads), 1)
  await button('Все провайдеры').click()
  await button('Добавить провайдера').click()
  await button('Найти на компьютере · демо').click()
  await button('Импортировать · 2').click()
  await button('Редактировать Подписка').waitFor()
  await button('Редактировать Пример сервера').waitFor()
  assert.doesNotMatch(
    await page.evaluate(() => JSON.stringify(localStorage)),
    /secret|token|private|example\.test/,
  )
})

test('native observations remain transient, unverified routes are separate from assigned exits', async (t) => {
  const { page, button, dialog } = await open(t, true)
  await page.evaluate(() => {
    const api = window.__TAURI_INTERNALS__
    const invoke = api.invoke
    api.invoke = async (method, args) => {
      if (method === 'connections') {
        window.calls.push(method)
        return [
          {
            pid: 1357,
            path: 'C:\\Apps\\journal.exe',
            local: '192.0.2.1',
            localPort: 52402,
            remote: '192.0.2.22',
            remotePort: 443,
            network: 'cisco',
            state: 'established',
          },
        ]
      }
      return invoke(method, args)
    }
  })
  assert.equal(await page.evaluate(() => window.calls.includes('connections')), false)
  await button('Журнал').click()
  await page.locator('button.group-summary').filter({ hasText: 'journal.exe' }).click()
  await page.getByText('192.0.2.22:443').waitFor()
  await page.getByText('Адаптер Cisco', { exact: true }).waitFor()
  await page.getByText('Нет правила', { exact: true }).waitFor()
  await button('Пауза').click()
  await button('Добавить правило · journal.exe').click()
  await button('Добавить правило').click()
  await page.getByText('Нет провайдера', { exact: true }).waitFor()
  await page.getByText('Адаптер Cisco', { exact: true }).waitFor()
  assert.doesNotMatch(await page.evaluate(() => JSON.stringify(localStorage)), /192\.0\.2|52402|1357/)
  assert.equal(await page.evaluate(() => window.calls.filter((op) => op === 'connections').length), 1)
})

test('native plan holds only an opaque ID, rolls back failed save, blocks edits while deleting', async (t) => {
  const { page, button, dialog } = await open(t, true)
  await page.evaluate(() => {
    const api = window.__TAURI_INTERNALS__
    const invoke = api.invoke
    const id = '00000000-0000-4000-8000-000000000001'
    const write = Storage.prototype.setItem
    window.denyStorage = true
    Storage.prototype.setItem = function (k, v) {
      if (window.denyStorage && k === 'wirepilot.v3.monitor') throw Error('denied')
      write.call(this, k, v)
    }
    api.invoke = async (method, args) => {
      if (method === 'inspect_source' && args.text === 'https://example.test/not-stored#secret')
        return { id: 'preview:test', kind: 'subscription' }
      if (method === 'save_source' && args.source === 'preview:test') return { id, kind: 'subscription' }
      if (method === 'remove_source') {
        if (args.id !== id) throw 'vault_failed'
        window.calls.push(method)
        if (window.denyStorage) return
        return new Promise((resolve) => {
          window.finish = resolve
        })
      }
      return invoke(method, args)
    }
  })
  await button('Добавить провайдера').click()
  await dialog.getByLabel('Ссылка на подписку или сервер').fill('https://example.test/not-stored#secret')
  await button('Добавить').click()
  await button('Скачать и добавить').click()
  await dialog.getByText(/Не удалось записать план/).waitFor()
  assert.equal(await page.evaluate(() => window.calls.includes('remove_source')), true)
  await page.evaluate(() => {
    window.denyStorage = false
  })
  await button('Добавить').click()
  await button('Скачать и добавить').click()
  await dialog.waitFor({ state: 'detached' })
  const saved = await page.evaluate(() => localStorage.getItem('wirepilot.v3.monitor'))
  assert.match(saved, /sourceId/)
  assert.doesNotMatch(saved, /example\.test|not-stored|secret/)
  await button('Все провайдеры').click()
  await button('Редактировать Подписка').click()
  await button('Удалить провайдера').click()
  await button('Удалить').click()
  await page.keyboard.press('Escape')
  assert.ok(await button('Удалить').isDisabled())
  await page.evaluate(() => window.finish())
  await dialog.waitFor({ state: 'detached' })
  assert.equal(
    await page.evaluate(() => JSON.parse(localStorage.getItem('wirepilot.v3.monitor')).providers.length),
    0,
  )
})

test('native clipboard previews are opaque, cancellable and only saved on confirmation', async (t) => {
  const { page, button, dialog } = await open(t, true)
  await page.evaluate(() => {
    const api = window.__TAURI_INTERNALS__
    const invoke = api.invoke
    api.invoke = async (method, args) => {
      if (method === 'inspect_source' && args.text === null && args.png === null)
        return { id: 'preview:one', kind: 'subscription' }
      if (method === 'save_source' && args.source === 'preview:one') {
        window.calls.push('confirmed')
        return { id: '00000000-0000-4000-8000-000000000002', kind: 'subscription' }
      }
      if (method === 'discard_source' && args.id === 'preview:one') return window.calls.push('cancelled')
      return invoke(method, args)
    }
  })
  await button('Добавить провайдера').click()
  await button('Добавить из буфера').click()
  await button('Скачать и добавить').waitFor()
  assert.equal(await page.evaluate(() => window.calls.includes('confirmed')), false)
  await button('Закрыть').click()
  await dialog.waitFor({ state: 'hidden' })
  assert.ok(await page.evaluate(() => window.calls.includes('cancelled')))
  await button('Добавить провайдера').click()
  await button('Добавить из буфера').click()
  await button('Скачать и добавить').click()
  await dialog.waitFor({ state: 'hidden' })
  const saved = await page.evaluate(() => localStorage.getItem('wirepilot.v3.monitor'))
  assert.match(saved, /sourceId/)
  assert.doesNotMatch(saved, /preview:one/)
})

test('a 50-node subscription is a single provider, server filter and selection survive restart', async (t) => {
  const { page, button, dialog } = await open(t)
  await button('Сервер · Демо 1').click()
  const list = dialog.locator('.node-row')
  assert.equal(await list.count(), 50)
  await dialog.getByLabel('Страна', { exact: true }).selectOption('fi')
  assert.equal(await list.count(), 2)
  await dialog.getByLabel('Поиск серверов').fill('Хельсинки 02')
  assert.equal(await list.count(), 1)
  await list.first().click()
  await page.reload()
  await button('Сервер · Демо 1').click()
  assert.match(await dialog.locator('.current-node').textContent(), /Финляндия.*Хельсинки 02/)
  await button('Закрыть').click()
  assert.match(await button('Сервер · Демо 1').textContent(), /Финляндия/)
  assert.equal(await page.locator('.address').count(), 1)
  await button('Провайдеры').click()
  assert.equal(await page.locator('.provider-row').count(), 2)
})

test('detected sources update an existing 0.2 profile even after renaming, duplicate labels do not change its server', async (t) => {
  const { page, button, dialog } = await open(t, true)
  await page.evaluate(() => {
    const id = '00000000-0000-4000-8000-000000000001'
    localStorage.setItem(
      'wirepilot.v1.monitor',
      JSON.stringify({
        primary: 7,
        profiles: [
          {
            id: 7,
            provider: 'Моя сеть',
            title: 'Мой выход',
            country: 'local',
            port: 12335,
            auto: false,
            kind: 'subscription',
            sourceId: id,
            servers: 2,
          },
        ],
        rules: [{ id: 11, path: 'C:\\Apps\\test.exe', target: 7, enabled: true }],
        paths: true,
        ciscoAuto: false,
      }),
    )
  })
  await page.reload()
  await page.evaluate(() => {
    const api = window.__TAURI_INTERNALS__
    const invoke = api.invoke
    const id = '00000000-0000-4000-8000-000000000001'
    const updated = '00000000-0000-4000-8000-000000000002'
    api.invoke = async (method, args) => {
      if (method === 'discover_sources') {
        if (args.legacy[0] !== id) throw 'source_scan_failed'
        return [
          {
            id: 'temporary',
            previous: id,
            kind: 'subscription',
            provider: 'Hiddify 1',
            origin: 'b'.repeat(64),
            servers: 2,
          },
        ]
      }
      if (method === 'save_source')
        return { id: updated, kind: 'subscription', origin: 'b'.repeat(64), servers: 2 }
      if (method === 'profile_nodes')
        return [0, 1].map((index) => ({ index, country: 'de', label: 'Frankfurt' }))
      if (method === 'match_node' && args.previous === id && args.current === updated && args.selected === 0)
        return 1
      if (method === 'remove_source') {
        if (
          args.id === id &&
          JSON.parse(localStorage.getItem('wirepilot.v3.monitor')).providers[0].sourceId === updated
        )
          window.calls.push('cleaned')
        return
      }
      return invoke(method, args)
    }
  })
  await button('Добавить провайдера').click()
  await button('Найти на компьютере').click()
  await dialog.getByText('Обновить «Мой выход»').waitFor()
  await dialog.getByRole('checkbox').check()
  await button('Импортировать · 1').click()
  await dialog.waitFor({ state: 'detached' })
  const result = await page.evaluate(() => JSON.parse(localStorage.getItem('wirepilot.v3.monitor')))
  assert.equal(result.providers.length, 1)
  assert.equal(result.providers[0].selected, 1)
  assert.equal(result.providers[0].title, 'Мой выход')
  assert.equal(result.providers[0].source, 'Моя сеть')
  assert.equal(result.rules[0].target, 'proxy')
  assert.deepEqual(result.route, [7])
  assert.equal('proxies' in result, false)
  assert.ok(
    await page.evaluate(
      () => window.calls.includes('cleaned') && !localStorage.getItem('wirepilot.v1.monitor'),
    ),
  )
})

test('native bulk import compensates failed writes and creates no listeners just by adding profiles', async (t) => {
  const { page, button, dialog } = await open(t, true)
  await page.evaluate(() => {
    const api = window.__TAURI_INTERNALS__
    const invoke = api.invoke
    const sources = ['a', 'b'].map((id, i) => ({
      id,
      provider: 'Hiddify ' + (i + 1),
      title: 'Example VPN',
      origin: id.repeat(64),
      servers: 2,
      kind: 'subscription',
    }))
    window.failSecond = true
    api.invoke = async (method, args) => {
      if (method === 'discover_sources') return sources
      if (method === 'save_source') {
        if (args.source === 'b' && window.failSecond) throw 'source_missing'
        return {
          ...sources.find((s) => s.id === args.source),
          id: args.source.repeat(8) + '-0000-4000-8000-000000000001',
        }
      }
      if (method === 'profile_nodes')
        return [
          { index: 0, label: 'Amsterdam', country: 'nl' },
          { index: 1, label: 'Frankfurt', country: 'de' },
        ]
      if (method === 'remove_source') {
        window.calls.push('cleanup-' + args.id[0])
        return
      }
      return invoke(method, args)
    }
  })
  await button('Добавить провайдера').click()
  await button('Найти на компьютере').click()
  await button('Импортировать · 2').click()
  await dialog.getByRole('alert').waitFor()
  assert.ok(
    await page.evaluate(
      () => window.calls.includes('cleanup-a') && !localStorage.getItem('wirepilot.v3.monitor'),
    ),
  )
  await page.evaluate(() => {
    window.failSecond = false
  })
  await button('Импортировать · 2').click()
  await dialog.waitFor({ state: 'detached' })
  const result = await page.evaluate(() => JSON.parse(localStorage.getItem('wirepilot.v3.monitor')))
  assert.deepEqual(
    result.providers.map((x) => x.title),
    ['Example VPN', 'Example VPN (2)'],
  )
  assert.deepEqual(result.route, [1])
  assert.equal('proxies' in result, false)
  assert.ok(result.providers.every((x) => !('port' in x) && !('auto' in x)))
  await button('Все провайдеры').click()
  await button('Добавить провайдера').click()
  await button('Найти на компьютере').click()
  assert.ok(await button('Импортировать · 0').isDisabled())
})

test('Windows proposes an address without opening the proxy, reacts to a conflict and never stores a stale port', async (t) => {
  const { page, button, dialog } = await open(t, true)
  await page.evaluate(() => {
    const api = window.__TAURI_INTERNALS__
    const invoke = api.invoke
    window.port = 2317
    api.invoke = (op, args) => (op === 'choose_port' ? Promise.resolve(window.port) : invoke(op, args))
  })
  await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')))
  await page.getByText('127.0.0.1:2317', { exact: true }).waitFor()
  await page.evaluate(() => {
    window.port = 2318
    document.dispatchEvent(new Event('visibilitychange'))
  })
  await page.getByText('127.0.0.1:2318', { exact: true }).waitFor()
  assert.equal(await button('Включить').count(), 0)
  assert.equal(await page.evaluate(() => window.calls.includes('core_request')), false)
  assert.doesNotMatch(await page.evaluate(() => JSON.stringify(localStorage)), /2317|2318/)
})

test('startup follows the system language and uses English for unsupported locales', async (t) => {
  for (const [locale, expected] of [
    ['ru-KZ', 'ru'],
    ['en-GB', 'en'],
    ['de-DE', 'en'],
  ]) {
    const { page, button } = await open(t, false, true, locale)
    assert.equal(await page.locator('html').getAttribute('lang'), expected)
    await button(expected === 'ru' ? 'Настройки' : 'Settings').click()
    assert.equal(await page.locator('#language').inputValue(), expected)
    assert.equal(await page.evaluate(() => localStorage.getItem('wirepilot.language')), null)
  }
})

test('changing the app language re-renders the demo, including menus, rules, and plurals', async (t) => {
  const { page, button, dialog } = await open(t, false, true)
  await button('Настройки').click()
  await page.getByLabel('Язык интерфейса').selectOption('en')
  const checkEnglish = async () => {
    assert.equal(await page.locator('html').getAttribute('lang'), 'en')
    const visible = await page.evaluate(() =>
      [
        document.body.innerText,
        ...[...document.querySelectorAll('[title],[aria-label],[placeholder]')].flatMap((e) =>
          ['title', 'aria-label', 'placeholder'].map((k) => e.getAttribute(k)),
        ),
      ].join(' '),
    )
    assert.doesNotMatch(visible.replaceAll('Русский', ''), /[а-яё]/i)
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth))
  }
  for (const name of ['Overview', 'Applications', 'Providers', 'Cisco VPN', 'Log', 'Settings']) {
    await button(name).click()
    await checkEnglish()
  }
  await button('Providers').click()
  assert.match(await page.locator('main').innerText(), /50 servers/)
  await button('Add provider').click()
  await dialog.waitFor()
  await checkEnglish()
  await button('Close').click()
  await button('Applications').click()
  await button('Import rules').click()
  await button('Find on this computer').click()
  await checkEnglish()
  await page.reload()
  await button('Overview').waitFor()
  await checkEnglish()
  await button('Settings').click()
  await page.getByLabel('Language', { exact: true }).selectOption('ru')
  await button('Обзор').click()
  await page.getByText('Демо 1', { exact: true }).first().waitFor()
})

test('a language override survives reload without restarting the current desktop route', async (t) => {
  const { page, button, calls, state, activate } = await desktopWindow(t, { systemLanguage: 'ru' })
  await activate()
  const plan = await state()
  const before = await calls()
  await button('Настройки').click()
  await page.locator('#language').selectOption('en')
  await button('Overview').click()
  await page.locator('.hero-top').filter({ hasText: 'Connected' }).waitFor()
  assert.deepEqual(await state(), plan)
  assert.deepEqual(await calls(), before)
  assert.deepEqual(await page.evaluate(() => window.languages), ['en'])
  await page.reload()
  await button('Overview').waitFor()
  assert.deepEqual(await page.evaluate(() => window.languages), ['en'])
  await button('Settings').click()
  assert.equal(await page.getByLabel('Language', { exact: true }).inputValue(), 'en')
})

for (const mac of [false, true])
  test('verified failback keeps priority, port, and cooldown on ' + (mac ? 'Mac' : 'Windows'), async (t) => {
    const { page, button, activate, toggle, calls, state } = await desktopWindow(t, {
      confirmed: true,
      controlledChecks: true,
      mac: mac ? { interception: true } : null,
      plan: { interceptionEnabled: false },
    })
    await activate()
    const initial = await state()
    const changes = () => page.evaluate(() => window.changes)
    const trials = () => page.evaluate(() => window.trials)
    const tick = async (failure = false) => {
      await healthTick(page, 120000, failure ? 'probe_timeout' : undefined)
      if (failure) await healthTick(page, 15000, 'probe_timeout')
      await page.waitForFunction(() => window.healthMs === 120000)
    }
    await tick(true)
    await page.getByText('Работает резерв').waitFor()
    assert.deepEqual(await changes(), [{ recovered: false }])
    await tick()
    await tick()
    assert.equal((await trials()).length, 2)
    assert.equal((await calls()).filter((c) => c.op === 'replace').length, 1)
    const setting = toggle('Возврат к приоритетному провайдеру')
    assert.equal(await page.locator('.priority .priority-row + .option [role="switch"]').count(), 1)
    await button('Настройки').click()
    assert.equal(await setting.count(), 0)
    await button('Обзор').click()
    assert.ok(await setting.isChecked())
    await setting.click()
    await tick()
    assert.equal((await trials()).length, 2)
    assert.equal((await state()).autoReturn, false)
    await setting.click()
    for (let i = 0; i < 4; i++) await tick()
    assert.equal((await changes()).length, 1)
    await tick()
    assert.equal((await calls()).filter((c) => c.op === 'replace').length, 1)
    await page.evaluate(() => window.preflight.push('candidate_timeout'))
    await tick()
    await page.getByText('Работает резерв').waitFor()
    assert.equal((await changes()).length, 1)
    for (let i = 0; i < 6; i++) await tick()
    await page.waitForFunction(() => window.changes.length === 2)
    assert.deepEqual(await changes(), [{ recovered: false }, { recovered: true }])
    assert.deepEqual((await state()).route, initial.route)
    assert.equal((await calls()).filter((c) => c.op === 'publish').length, 1)
    assert.ok(
      (await trials()).every(
        (t) => t.active.provider === 2 && t.candidate.provider === 1 && t.active.port === t.candidate.port,
      ),
    )
    await tick(true)
    const count = (await trials()).length
    for (let i = 0; i < 7; i++) await tick()
    assert.equal((await trials()).length, count)
    assert.equal((await changes()).length, 3)
    await tick()
    assert.equal((await trials()).length, count + 1)
    await setting.click()
    await page.reload()
    await activate()
    assert.ok(!(await setting.isChecked()))
  })
