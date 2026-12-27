import test, { after, before } from 'node:test'
import assert from 'node:assert/strict'
import { chromium } from 'playwright-core'
import { pathToFileURL } from 'node:url'
import { resolve } from 'node:path'
import { configKey, initial, restore } from '../src/model.ts'

const demo = initial('demo')
const key = configKey('demo')
const marker = 'private-test-field'
let browser
before(async () => {
  browser = await chromium.launch({
    channel: process.env.WIREPILOT_BROWSER || 'msedge',
    headless: true,
    args: ['--disable-background-networking', '--disable-sync', '--no-first-run'],
  })
})
after(async () => await browser?.close())

async function open(t, native = false, empty = false) {
  const page = await browser.newPage({
    locale: 'ru-RU',
    offline: true,
    viewport: { width: 390, height: 700 },
  })
  page.setDefaultTimeout(4500)
  let failures = 0
  page.on('pageerror', () => failures++)
  page.on('console', (m) => {
    if (m.text().includes(marker)) failures++
  })
  page.on('request', (r) => {
    if (/^https?:/.test(r.url())) failures++
  })
  t.after(async () => {
    const clean = await page.evaluate((s) => !JSON.stringify(localStorage).includes(s), marker)
    await page.close()
    assert.ok(clean)
    assert.equal(failures, 0)
  })
  if (native)
    await page.addInitScript(
      ({ key, config }) => {
        localStorage.setItem('wirepilot.mode', 'monitor')
        localStorage.setItem(key, JSON.stringify(config))
        window.isTauri = true
        window.calls = []
        window.__TAURI_INTERNALS__ = {
          invoke: async (op, args) => {
            if (op === 'environment') return { core: false, cisco: false }
            if (op === 'cisco_status') return { installed: false, connected: false, dns: false, routes: 0 }
            if (op === 'choose_port') return 14200
            if (op === 'connections')
              return ['editor.exe', 'other.exe'].map((name, i) => ({
                path: 'C:\\Apps\\' + name,
                pid: 2700 + i,
                local: '192.0.2.12',
                localPort: 5200 + i,
                remote: '203.0.113.17',
                remotePort: 443,
                state: 'established',
                network: 'other',
              }))
            window.calls.push([op, args])
            if (op === 'discover_rules')
              return [
                { id: 'empty', client: 'ProxyBridge', location: 'roaming', kind: 'settings', count: 0 },
                {
                  id: 'test-backup',
                  client: 'ProxyBridge',
                  location: 'downloads',
                  kind: 'export',
                  count: 2,
                  modified: 1777000000,
                },
                { id: 'stale', client: 'Proxifier', location: 'roaming', kind: 'profile', count: 1 },
              ]
            if (op === 'read_rules' && args.id === 'stale') throw 'rules_changed'
            if (op === 'read_rules' && args.id === 'test-backup')
              return {
                client: 'ProxyBridge',
                rows: [
                  { apps: 'editor.exe;C:\\Apps\\tool.exe', enabled: true, protocol: 'tcp', direct: false },
                  { skip: 'target', harmless: false },
                ],
              }
            throw Error('unexpected command')
          },
        }
      },
      {
        key: configKey('monitor'),
        config: empty
          ? initial('monitor')
          : { ...initial('monitor'), route: demo.route, providers: demo.providers },
      },
    )
  await page.goto(pathToFileURL(resolve('dist-preview/WirePilot.html')).href, { timeout: 15000 })
  const button = (name) => page.getByRole('button', { name, exact: true })
  await button('Приложения').waitFor({ state: 'attached', timeout: 15000 })
  await button('Приложения').click()
  await button('Импорт правил').click()
  const dialog = page.getByRole('dialog')
  const upload = async (name, data) => {
    await dialog.getByLabel('Файл правил').setInputFiles({
      name,
      mimeType: 'application/octet-stream',
      buffer: Buffer.isBuffer(data) ? data : Buffer.from(data),
    })
    await dialog.locator('strong, [role=alert]').first().waitFor()
    assert.ok(!(await dialog.textContent()).includes(marker))
    assert.ok(await dialog.evaluate((d) => d.scrollWidth === d.clientWidth))
  }
  async function save(n) {
    await button('Добавить · ' + n).click()
    await dialog.waitFor({ state: 'hidden' })
    const text = await page.evaluate((k) => localStorage.getItem(k), key)
    return restore('demo', text).rules.slice(demo.rules.length)
  }
  return { page, button, dialog, upload, save }
}

test('a first run can save proxy candidates without converting them to direct rules', async (t) => {
  const { page, button, dialog } = await open(t, true, true)
  await button('Найти на компьютере').click()
  await dialog.locator('.detected-rules button').nth(1).click()
  await dialog.getByText(/Провайдера можно добавить после импорта/).waitFor()
  assert.equal(await dialog.getByRole('checkbox').count(), 2)
  assert.ok(await button('Добавить · 2').isEnabled())
  assert.equal(
    await dialog
      .locator('.import-apps')
      .getByText(/Напрямую/)
      .count(),
    0,
  )
  await button('Добавить · 2').click()
  await dialog.waitFor({ state: 'hidden' })
  const plan = restore('monitor', await page.evaluate((k) => localStorage.getItem(k), configKey('monitor')))
  assert.deepEqual(plan.route, [])
  assert.deepEqual(
    plan.rules.map((r) => r.target),
    ['proxy', 'proxy'],
  )
})

test('the journal distinguishes a proxy without a provider from an explicit direct rule', async (t) => {
  const { page, button, dialog } = await open(t, true, true)
  await page.evaluate(() => {
    const api = window.__TAURI_INTERNALS__
    const invoke = api.invoke
    api.invoke = async (op, args) => {
      if (op === 'choose_rule_file')
        return {
          client: 'ProxyBridge',
          rows: [
            { apps: 'editor.exe', enabled: true, protocol: 'tcp', direct: false },
            { apps: 'other.exe', enabled: true, protocol: 'tcp', direct: true },
          ],
        }
      return invoke(op, args)
    }
  })
  await button('Выбрать файл').click()
  await button('Добавить · 2').click()
  await dialog.waitFor({ state: 'hidden' })
  await button('Журнал').click()
  const rows = page.locator('.conn-row:not(.conn-header)')
  await rows.filter({ hasText: 'editor.exe' }).getByText('Нет провайдера').waitFor()
  const search = page.getByLabel('Поиск соединений')
  await search.fill('напрямую')
  assert.match(await rows.innerText(), /other\.exe/)
  await search.fill('через прокси')
  assert.match(await rows.innerText(), /editor\.exe/)
})

test('demo distinguishes installed settings from an export and supports going back', async (t) => {
  const { button, dialog, save } = await open(t)
  await button('Найти на компьютере').click()
  await dialog.getByText('В демо поиск показывает примеры.').waitFor()
  const buttons = dialog.locator('.detected-rules button')
  assert.ok(await buttons.first().isDisabled())
  assert.match(await buttons.first().textContent(), /Правил нет/)
  assert.ok(await dialog.evaluate((d) => d.scrollWidth === d.clientWidth))
  await buttons.nth(1).click()
  assert.equal(await dialog.getByRole('checkbox').count(), 2)
  await button('Другой источник').click()
  await buttons.nth(2).click()
  const [rule] = await save(1)
  assert.equal(rule.path, 'Zoom.exe')
  assert.equal(rule.target, 'direct')
})

test('empty saved settings are rechecked on focus, preserving user confirmation and the new preview', async (t) => {
  const { page, button, dialog } = await open(t, true, true)
  await button('Найти на компьютере').click()
  const item = dialog.locator('.detected-rules button').first()
  await item.waitFor()
  assert.ok(await item.isDisabled())
  await dialog.getByText('Как прочитать правила ProxyBridge без экспорта?').click()
  await dialog.getByText(/Close to System Tray/).waitFor()
  await page.evaluate(() => {
    const api = window.__TAURI_INTERNALS__
    const invoke = api.invoke
    api.invoke = async (op, args) => {
      if (op === 'discover_rules')
        return [{ id: 'new', client: 'ProxyBridge', kind: 'settings', location: 'roaming', count: 1 }]
      if (op === 'read_rules' && args.id === 'new')
        return {
          client: 'ProxyBridge',
          rows: [{ apps: 'after.exe', enabled: true, protocol: 'tcp', direct: false }],
        }
      return invoke(op, args)
    }
    window.dispatchEvent(new Event('focus'))
  })
  await item
    .getByText(/правил 1/)
    .first()
    .waitFor({ state: 'attached' })
  await item.click()
  await dialog.getByText('after.exe', { exact: true }).waitFor()
  assert.deepEqual(
    await page.evaluate((k) => JSON.parse(localStorage.getItem(k)).rules, configKey('monitor')),
    [],
  )
  await button('Добавить · 1').click()
  await dialog.waitFor({ state: 'hidden' })
  assert.equal(
    await page.evaluate((k) => JSON.parse(localStorage.getItem(k)).rules[0].target, configKey('monitor')),
    'proxy',
  )
})

test('native search explicitly selects a sanitized snapshot by opaque ID and confirms before saving', async (t) => {
  const { page, button, dialog } = await open(t, true)
  const calls = () => page.evaluate(() => window.calls)
  const readPlan = () => page.evaluate((k) => JSON.parse(localStorage.getItem(k)), configKey('monitor'))
  assert.equal((await calls()).length, 0)
  await button('Найти на компьютере').click()
  const buttons = dialog.locator('.detected-rules button')
  await buttons.first().waitFor()
  assert.equal((await calls()).length, 1)
  assert.match(await buttons.nth(1).textContent(), /Загрузки/)
  await buttons.nth(2).click()
  await dialog.getByText(/Файл изменился/).waitFor()
  await buttons.nth(1).click()
  await dialog.getByText(/будут выключены/).waitFor()
  assert.equal((await readPlan()).rules.length, 0)
  assert.equal(await dialog.getByRole('combobox').count(), 0)
  await button('Добавить · 2').click()
  await dialog.waitFor({ state: 'hidden' })
  const plan = await readPlan()
  assert.deepEqual(
    plan.rules.map((r) => [r.path, r.match, r.target, r.enabled]),
    [
      ['editor.exe', 'name', 'proxy', false],
      ['C:\\Apps\\tool.exe', 'exact', 'proxy', false],
    ],
  )
  assert.ok(!JSON.stringify(plan).includes('test-backup'))
  assert.deepEqual((await calls()).slice(1), [
    ['read_rules', { id: 'stale' }],
    ['read_rules', { id: 'test-backup' }],
  ])
})

test('ProxyBridge 3 export keeps paths, names, proxy, TCP, direct and disabled rules', async (t) => {
  const { dialog, upload, save } = await open(t)
  const row = {
    processNames: 'editor.exe; "C:\\Test App\\helper.exe"; ignored.exe',
    protocol: 'TCP',
    targetHosts: '*',
    targetPorts: '*',
    action: 'PROXY',
    enabled: true,
  }
  await upload(
    'rules.json',
    JSON.stringify([
      row,
      {
        ...row,
        processNames: 'other.exe',
        protocol: 'BOTH',
        action: 'DIRECT',
        enabled: false,
      },
    ]),
  )
  assert.equal(await dialog.getByRole('combobox').count(), 0)
  await dialog.getByLabel('ignored.exe').uncheck()
  const rows = await save(3)
  assert.deepEqual(
    rows.map(({ path, match, protocol, target, enabled }) => [path, match, protocol, target, enabled]),
    [
      ['editor.exe', 'name', 'tcp', 'proxy', true],
      ['C:\\Test App\\helper.exe', 'exact', 'tcp', 'proxy', true],
      ['other.exe', 'name', undefined, 'direct', false],
    ],
  )
})

test('flat ProxyBridge names merge identical repeats and require one explicit exit for competing actions', async (t) => {
  const { button, dialog, upload, save } = await open(t)
  const row = (ProcessName, Action = 'PROXY', IsEnabled = true) => ({
    ProcessName,
    Action,
    IsEnabled,
    Protocol: 'BOTH',
    TargetPorts: '*',
    TargetHosts: '*',
  })
  await upload(
    'config.json',
    JSON.stringify({
      ProxyRules: [
        row('sample.exe; Other.exe'),
        row('SAMPLE.exe'),
        row('services.exe', 'DIRECT'),
        row('multi.exe', 'DIRECT'),
        row('"Multi.exe"; other.exe'),
        row('sleep.exe', 'PROXY', false),
      ],
    }),
  )
  assert.equal(await dialog.getByRole('checkbox').count(), 4)
  assert.equal(await dialog.getByRole('combobox').count(), 1)
  assert.ok(await button('Добавить · 4').isDisabled())
  const conflict = dialog.getByLabel('Конфликт · multi.exe', { exact: true })
  const checkbox = dialog.getByRole('checkbox', { name: 'multi.exe', exact: true })
  await checkbox.uncheck()
  assert.ok(await conflict.isDisabled())
  assert.ok(await button('Добавить · 3').isEnabled())
  await checkbox.check()
  assert.ok(await button('Добавить · 4').isDisabled())
  await conflict.selectOption('proxy')
  assert.deepEqual(
    (await save(4)).map((r) => [r.path, r.target, r.enabled]),
    [
      ['sample.exe', 'proxy', true],
      ['Other.exe', 'proxy', true],
      ['multi.exe', 'proxy', true],
      ['sleep.exe', 'proxy', false],
    ],
  )
})

test('ProxyBridge profile excludes unsupported conditions and prevents activating a wider fallback', async (t) => {
  const { dialog, upload, save } = await open(t)
  const row = {
    ProcessName: 'client.exe',
    IsEnabled: true,
    TargetHosts: '*',
    TargetPorts: '*',
    Action: 'PROXY',
    Protocol: 'BOTH',
    ProxyConfigId: 1,
    LocalhostViaProxy: false,
  }
  const rejected = [
    { Action: 'DIRECT', TargetHosts: marker },
    { TargetPorts: '443' },
    { TargetDomains: marker },
    { Protocol: 'UDP' },
    { Action: 'BLOCK' },
    { ProxyConfigId: 2 },
    { LocalhostViaProxy: true },
    { ProcessName: '*' },
    { ProcessName: '*client*' },
    { ProcessName: '"C:\\Parts;partial.exe;end.exe"' },
    { ProcessName: 'vpnagent.exe' },
    { ProcessName: 'svchost.exe' },
    { NewFilter: true },
    { IsEnabled: 'false' },
  ]
  await upload(
    'file.pbprofile',
    JSON.stringify({
      ProxyConfigs: [
        { Id: 1, Type: 'SOCKS5', Password: marker },
        { Id: 2, Type: 'CHAIN' },
      ],
      ProxyRules: [...rejected.map((r) => ({ ...row, ...r })), row, { ...row, ProcessName: 'CLIENT.exe' }],
    }),
  )
  assert.equal(await dialog.getByRole('checkbox').count(), 1)
  assert.match(await dialog.locator('summary').innerText(), new RegExp(String(rejected.length + 1)))
  assert.match(await dialog.innerText(), /будут выключены/)
  const [accepted] = await save(1)
  assert.equal(accepted.path, 'client.exe')
  assert.equal(accepted.enabled, false)
})

test('Proxifier XML matches exact paths and filenames and skips its two built-in defaults', async (t) => {
  const { dialog, upload, save } = await open(t)
  const xml =
    '<ProxifierProfile platform="Windows"><ProxyList><Proxy id="100"><Password>' +
    marker +
    '</Password></Proxy></ProxyList><RuleList>' +
    '<Rule enabled="true"><Action type="Direct"/><Targets>localhost; 127.0.0.1; ::1; %ComputerName%</Targets></Rule>' +
    '<Rule enabled="true"><Name>' +
    marker +
    '</Name><Applications>App.exe; &quot;C:\\Моя программа\\Helper.exe&quot;</Applications><Action type="Proxy">100</Action></Rule>' +
    '<Rule enabled="false"><Applications>chat.exe</Applications><Action type="Direct"/></Rule>' +
    '<Rule enabled="true"><Name>Default</Name><Action type="Direct"/></Rule>' +
    '</RuleList></ProxifierProfile>'
  await upload('sample.ppx', Buffer.from('\ufeff' + xml, 'utf16le'))
  assert.match(await dialog.locator('summary').innerText(), /2/)
  const rows = await save(3)
  assert.ok(rows.every((r) => r.protocol === 'tcp'))
  assert.deepEqual(
    rows.map((r) => [r.path, r.target, r.enabled]),
    [
      ['App.exe', 'proxy', true],
      ['C:\\Моя программа\\Helper.exe', 'proxy', true],
      ['chat.exe', 'direct', false],
    ],
  )
})

test('malformed files clear previous selections, Proxifier filters and chain actions fail closed', async (t) => {
  const { dialog, upload, button } = await open(t)
  const xml = (body) =>
    '<ProxifierProfile><RuleList><Rule enabled="true"><Applications>client.exe</Applications>' +
    body +
    '</Rule></RuleList></ProxifierProfile>'
  const direct = '<Action type="Direct"/>'
  await upload('file.ppx', xml(direct))
  assert.ok(await button('Добавить · 1').isEnabled())
  for (const data of ['<!DOCTYPE test>' + xml(direct), '{"' + marker + '"', Buffer.alloc(1024 * 1024 + 1)]) {
    await upload('file.ppx', data)
    assert.equal(await dialog.getByRole('alert').count(), 1)
    assert.ok(await button('Добавить').isDisabled())
  }
  for (const data of [
    '<Targets>test.invalid</Targets>' + direct,
    '<Ports>443</Ports>' + direct,
    '<Interface>1</Interface>' + direct,
    '<Action type="Chain">1</Action>',
    direct + direct,
  ]) {
    await upload('file.ppx', xml(data))
    assert.equal(await dialog.getByRole('checkbox').count(), 0)
    assert.ok(await button('Добавить').isDisabled())
  }
})

test('large imports keep a visible selection and never exceed the saved plan limit', async (t) => {
  const { dialog, upload, button, save } = await open(t)
  const free = 64 - demo.rules.length
  await upload(
    'config.json',
    JSON.stringify({
      ProxyPassword: marker,
      ProxyRules: Array.from({ length: free + 1 }, (_, i) => ({
        ProcessName: 'agent' + i + '.exe',
        TargetHosts: '*',
        TargetPorts: '*',
        Action: 'DIRECT',
        Protocol: 'TCP',
        IsEnabled: true,
      })),
    }),
  )
  await button('Выбрать первые ' + free).click()
  await dialog.getByRole('checkbox').last().check()
  assert.ok(await button('Добавить · ' + (free + 1)).isDisabled())
  await dialog.getByRole('checkbox').first().uncheck()
  assert.equal((await save(free)).length, free)
})
