import test, { after, before } from 'node:test'
import assert from 'node:assert/strict'
import { chromium } from 'playwright-core'
import { pathToFileURL } from 'node:url'
import { resolve } from 'node:path'

let browser
before(async () => {
  browser = await chromium.launch({
    channel: process.env.WIREPILOT_BROWSER || 'msedge',
    headless: true,
    args: ['--disable-background-networking', '--disable-sync', '--no-first-run'],
  })
})
after(async () => await browser?.close())

// Exercise the real packaged UI with no core, real profiles or network.
async function open(t, { fresh = false, english = false } = {}) {
  const page = await browser.newPage({ locale: english ? 'en-US' : 'ru-RU', offline: true })
  page.setDefaultTimeout(4000)
  const errors = []
  page.on('pageerror', (err) => errors.push(err.message))
  page.on('request', (req) => {
    if (/^https?:/.test(req.url())) errors.push('Unexpected request')
  })
  t.after(async () => {
    await page.close()
    assert.deepEqual(errors, [])
  })
  await page.addInitScript((fresh) => {
    const id = 'aaaaaaaa-0000-4000-8000-000000000001'
    const next = 'bbbbbbbb-0000-4000-8000-000000000002'
    const quota = { upload: 1024, download: 1024, total: 4096, expire: 2209000000, skipped: 2 }
    const data = { kind: 'subscription', servers: 9 }
    const provider = {
      ...data,
      id: 1,
      title: 'Test',
      source: 'HTTPS',
      country: 'de',
      selected: 1,
      sourceId: id,
    }
    localStorage.setItem(
      'wirepilot.v3.monitor',
      JSON.stringify({
        providers: fresh ? [] : [provider],
        route: fresh ? [] : [1],
        auto: false,
        ciscoAuto: false,
        paths: false,
        rules: [],
        proxyEnabled: fresh,
        interceptionEnabled: false,
        providersReviewedVersion: 2,
        port: 2316,
      }),
    )
    window.isTauri = true
    window.calls = []
    window.saves = []
    window.pending = []
    let preview
    let serial = 0
    let nextServers = data.servers
    const local = {
      ...data,
      kind: 'config',
      id: 'local',
      title: 'Cached',
      provider: 'v2rayN 1',
      origin: 'b'.repeat(64),
    }
    window.__TAURI_INTERNALS__ = {
      invoke: async (op, args = {}) => {
        window.calls.push(op)
        if (op === 'environment') return { core: fresh, live: true, cisco: false }
        if (op === 'core_request') {
          if (args.command.op === 'status') return { ok: true, listeners: [] }
          if (args.command.op === 'bridge_status') return { ok: false, error: 'not_started' }
          window.calls.push('unexpected_core_action')
        }
        if (op === 'cisco_status') return { installed: false }
        if (op === 'source_metadata') return { ...quota, id: args.id }
        if (op === 'config_text') return 'synthetic-only\nsecond line'
        if (op === 'refresh_source' && args.id === id) {
          if (window.refreshError) throw window.refreshError
          if (window.deviceRequired) {
            preview = { kind: 'subscription', id: 'preview:' + ++serial, device_required: true }
            return preview
          }
          return { ...data, ...quota, id: next }
        }
        if (op === 'match_node' && args.previous === id && args.selected === 1 && args.current === next)
          return window.changed ? null : 2
        if (op === 'remove_source' && [id, next].includes(args.id)) {
          window.removedId = args.id
          return
        }
        if (op === 'discover_sources' && args.legacy[0] === id) {
          if (args.folder && window.cancelFolder) return null
          if (args.folder === false) return { sources: [], warnings: [] }
          if (args.folder === true)
            return {
              sources: [
                { ...data, id: 'old', title: 'Previous', provider: 'Hiddify 1', previous: id },
                local,
                { id: 'uncached', title: 'Remote', provider: 'Clash Verge Rev 1', kind: 'subscription' },
              ],
              warnings: [],
            }
        }
        if (op === 'inspect_source') {
          if (preview) throw Error('Previous selection still pending')
          const handle = 'preview:' + ++serial
          if (args.text === 'first line\nsecond line' && args.png === null)
            preview = {
              ...data,
              ...quota,
              id: handle,
              kind: 'config',
              ...(window.reasons && { skip_reasons: window.reasons }),
            }
          else if (args.archive === btoa('wireguard-zip'))
            preview = {
              kind: 'config',
              id: handle,
              servers: 2,
              tunnel: 'WireGuard / AmneziaWG',
              title: 'WireGuard',
            }
          else if (args.text === 'vpn://synthetic-only')
            preview = { kind: 'config', id: handle, servers: 1, tunnel: 'AmneziaWG', title: 'AmneziaVPN' }
          else if (args.text === null && args.png === null && window.plainClipboard)
            preview = { kind: 'vless', id: handle, servers: 1, plain_vless: true }
          else if (args.text === null && args.png === null)
            preview = { kind: 'vless', id: handle, servers: 1 }
          else if (args.text === null && args.png === btoa('synthetic-png'))
            preview = { kind: 'subscription', id: handle }
          else if (
            ['https://example.test/private', 'happ://add/https://example.test/private'].includes(args.text) &&
            args.png === null
          )
            preview = { kind: 'subscription', id: handle }
          else throw 'invalid_link'
          return preview
        }
        if (op === 'discard_source' && preview?.id === args.id) {
          preview = undefined
          return
        }
        if (op === 'save_source') {
          window.saves.push(args)
          if (args.source === preview?.id && preview?.plain_vless) {
            if (args.confirmPlain !== true) throw 'missing_confirmation'
            const stored = { ...preview, id: next }
            preview = undefined
            nextServers = stored.servers
            return stored
          }
          if (args.source === preview?.id && preview?.device_required) {
            if (args.confirmDevice !== true) throw 'missing_confirmation'
          } else if (Object.keys(args).length !== 1) throw Error('Unexpected save arguments')
          if (args.source === local.id) return { ...local, id: next }
          if (args.source === 'uncached') {
            if (window.failSave) throw window.failSave
            preview = { kind: 'subscription', id: 'preview:' + ++serial, device_required: true }
            return preview
          }
          if (args.source && args.source === preview?.id) {
            const stored = { ...data, ...preview, id: next }
            preview = undefined
            if (window.failSave) throw window.failSave
            if (stored.kind === 'subscription' && window.deviceRequired && !stored.device_required) {
              preview = { kind: 'subscription', id: 'preview:' + ++serial, device_required: true }
              return preview
            }
            if (stored.kind === 'subscription' && window.plainDownload) {
              preview = { kind: 'subscription', id: 'preview:' + ++serial, servers: 3, plain_vless: true }
              return preview
            }
            nextServers = stored.servers
            return stored
          }
        }
        if (op === 'profile_nodes')
          return Array.from({ length: args.id === next ? nextServers : data.servers }, (_, index) => ({
            index,
            label: 'Server ' + index,
            country: index === 1 ? 'de' : 'it',
            protocol: index === 0 ? 'VMess' : index === 1 ? 'Trojan' : 'TUIC',
          }))
        if (op === 'ping_node') {
          if (window.hold) await new Promise((resolve) => window.pending.push(resolve))
          if (args.index === 1) throw 'ping_timeout'
          return { ms: 10 + args.index, method: window.tcpOnly ? 'tcp' : 'https' }
        }
        throw Error('Unexpected operation')
      },
    }
  }, fresh)
  await page.goto(pathToFileURL(resolve('dist-preview/WirePilot.html')).href, { timeout: 15000 })
  const button = (name) => page.getByRole('button', { name, exact: true })
  const saved = () => page.evaluate(() => JSON.parse(localStorage.getItem('wirepilot.v3.monitor')).providers)
  const providers = button(english ? 'Providers' : 'Провайдеры')
  await providers.waitFor({ state: 'attached', timeout: 15000 })
  await providers.click()
  await button(
    fresh ? (english ? 'Add provider' : 'Добавить провайдера') : english ? 'Server · Test' : 'Сервер · Test',
  ).waitFor()
  return { page, button, saved }
}

test('config disclosure is explicit, closing scrubs edits, refresh preserves matching server and quota', async (t) => {
  const { page, button, saved } = await open(t)
  assert.match(
    await page.locator('.subscription-info').textContent(),
    /До .*2 КБ из 4 КБ.*Пропущено серверов — 2/,
  )
  const editor = async () => {
    await button('Редактировать Test').click()
    await button('Конфигурация').click()
  }
  await editor()
  assert.equal(await page.evaluate(() => window.calls.includes('config_text')), false)
  const field = page.getByLabel('Текст конфигурации')
  await button('Показать конфиг').click()
  assert.equal(await field.inputValue(), 'synthetic-only\nsecond line')
  await field.fill('edited-only')
  const reference = await field.elementHandle()
  await button('Скрыть').click()
  assert.equal(await field.isVisible(), false)
  await button('Показать конфиг').click()
  assert.equal(await field.inputValue(), 'edited-only')
  await button('Закрыть').click()
  await button('Закрыть без сохранения').click()
  assert.equal(await reference.evaluate((el) => el.value), '')
  await editor()
  await button('Обновить подписку').click()
  assert.equal(await page.evaluate(() => window.calls.includes('refresh_source')), false)
  await button('Обновить').click()
  await page.getByRole('dialog').waitFor({ state: 'hidden' })
  const [provider] = await saved()
  assert.deepEqual(
    [provider.selected, provider.country, provider.total, provider.skipped],
    [2, 'it', 4096, 2],
  )
  assert.equal(await page.evaluate(() => window.calls.includes('remove_source')), true)
  assert.doesNotMatch(await page.evaluate(() => JSON.stringify(localStorage)), /edited-only|synthetic-only/)
})

test('refresh and client clones require explicit, single-use HWID approval', async (t) => {
  for (const refresh of [true, false]) {
    const { page, button, saved } = await open(t)
    const original = await saved()
    await page.evaluate(() => (window.deviceRequired = true))
    if (refresh) {
      await button('Редактировать Test').click()
      await button('Конфигурация').click()
    } else {
      await button('Добавить провайдера').click()
      await button('Выбрать папку').click()
      await page.getByRole('checkbox', { name: /Cached/ }).uncheck()
      await page.getByRole('checkbox', { name: /Remote/ }).check()
    }
    for (const cancel of [true, false]) {
      if (refresh) {
        await button('Обновить подписку').click()
        await button('Обновить').click()
      } else await button('Импортировать · 1').click()
      const approve = button('Отправить ID и загрузить')
      await approve.waitFor()
      assert.equal(await approve.isDisabled(), true)
      assert.deepEqual(await saved(), original)
      assert.equal(await page.evaluate(() => window.saves.some((s) => s.confirmDevice)), false)
      if (cancel) {
        await page.keyboard.press('Escape')
        await page.waitForFunction(() => window.calls.includes('discard_source'))
      } else {
        await page.getByRole('checkbox', { name: /Отправлять ID/ }).check()
        await approve.click()
      }
    }
    await page.getByRole('dialog').first().waitFor({ state: 'hidden' })
    assert.deepEqual(await page.evaluate(() => window.saves.filter((s) => s.confirmDevice)), [
      { source: 'preview:2', confirmDevice: true },
    ])
    assert.equal((await saved()).length, refresh ? 1 : 2)
    assert.doesNotMatch(JSON.stringify(await saved()), /hwid|preview:|confirmDevice/i)
  }
})

test('a changed server must be reviewed before replacing the saved copy', async (t) => {
  const { page, button, saved } = await open(t)
  const original = await saved()
  await page.evaluate(() => (window.changed = true))
  await button('Редактировать Test').click()
  await button('Конфигурация').click()
  for (const cancel of [true, false]) {
    await button('Обновить подписку').click()
    await button('Обновить').click()
    await page.getByText(/Сохранить новый выбор/).waitFor()
    await page.getByText(/Server 0/).waitFor()
    assert.deepEqual(await saved(), original)
    if (cancel) {
      await button('Отмена').click()
      await page.waitForFunction(() => window.removedId?.startsWith('bbbbbbbb'))
    } else await button('Сохранить').click()
  }
  await page.waitForFunction(() => window.removedId?.startsWith('aaaaaaaa'))
  assert.equal((await saved())[0].selected, 0)
})

test('bulk import identifies the failed row and rolls back earlier encrypted copies', async (t) => {
  const { page, button, saved } = await open(t)
  const original = await saved()
  await button('Добавить провайдера').click()
  await button('Выбрать папку').click()
  await page.getByRole('checkbox', { name: /Remote/ }).check()
  await page.evaluate(() => (window.failSave = 'subscription_rate_limit'))
  await button('Импортировать · 2').click()
  await page
    .getByRole('alert')
    .filter({ hasText: /Источник № 3 .*429/ })
    .waitFor()
  assert.deepEqual(await saved(), original)
  assert.ok(await page.evaluate(() => window.removedId?.startsWith('bbbbbbbb')))
})

test('only skip counters survive preview, save and the next metadata read', async (t) => {
  const { page, button, saved } = await open(t)
  await page.evaluate(() => (window.reasons = { duplicates: 1, unsupported: 1, secret: 'private-label' }))
  await button('Добавить провайдера').click()
  await page.getByLabel('Файл конфигурации').setInputFiles({
    name: 'synthetic.txt',
    mimeType: 'text/plain',
    buffer: Buffer.from('first line\nsecond line'),
  })
  await button('Добавить').click()
  const details = /Пропущено записей 2 · Повторы 1 · Не поддерживаются 1/
  await page.getByRole('dialog').getByText(details).waitFor()
  await button('Импортировать').click()
  await page.locator('.subscription-info').filter({ hasText: details }).waitFor()
  assert.deepEqual((await saved())[1].skip_reasons, { duplicates: 1, unsupported: 1, notices: 0, invalid: 0 })
  assert.doesNotMatch(JSON.stringify(await saved()), /private-label/)
})

test('a TCP-only reading never counts as an HTTPS success', async (t) => {
  const { page, button } = await open(t)
  await button('Сервер · Test').click()
  await page.evaluate(() => (window.tcpOnly = true))
  const check = button('Проверить HTTPS · сервер 1')
  await check.click()
  await check.filter({ hasText: 'Ошибка' }).waitFor()
})

test('node probes run on demand with at most four requests, cancel the queue on close and retain in-memory readings', async (t) => {
  const { page, button } = await open(t)
  await button('Сервер · Test').click()
  const count = () => page.evaluate(() => window.calls.filter((op) => op === 'ping_node').length)
  assert.equal(await count(), 0)
  await button('Проверить HTTPS · сервер 1').click()
  await button('Проверить HTTPS · сервер 1')
    .filter({ hasText: /10 мс\s*HTTPS/ })
    .waitFor()
  const query = page.getByLabel('Поиск серверов')
  await query.fill('Trojan')
  await button('Проверить найденные').click()
  await page.getByText('Тайм-аут', { exact: true }).waitFor()
  assert.equal(await count(), 2)
  await query.fill('')
  await button('Проверить HTTPS · сервер 3').click()
  await button('Проверить HTTPS · сервер 3')
    .filter({ hasText: /12 мс\s*HTTPS/ })
    .waitFor()
  await page.evaluate(() => (window.hold = true))
  await button('Проверить все').click()
  await page.waitForFunction(() => window.pending.length >= 4)
  await button('Закрыть').click()
  await page.evaluate(() => window.pending.splice(0).forEach((release) => release()))
  await button('Сервер · Test').click()
  await button('Проверить HTTPS · сервер 1')
    .filter({ hasText: /10 мс\s*HTTPS/ })
    .waitFor()
  assert.equal(await count(), 7)
  assert.doesNotMatch(await page.evaluate(() => JSON.stringify(localStorage)), /ping_node|timeout|method/)
})

test('pasting a desktop config preserves newlines and persists only its descriptor', async (t) => {
  const { page, button, saved } = await open(t)
  await button('Добавить провайдера').click()
  const input = page.getByLabel('Ссылка на подписку или сервер')
  await input.evaluate((field) => {
    const clipboardData = new DataTransfer()
    clipboardData.setData('text/plain', 'first line\nsecond line')
    field.dispatchEvent(new ClipboardEvent('paste', { clipboardData, bubbles: true, cancelable: true }))
  })
  assert.equal(await input.inputValue(), '')
  await button('Добавить').click()
  await page.getByText('9 серверов', { exact: true }).waitFor()
  await page
    .getByRole('dialog')
    .getByText(/Пропущено серверов — 2/)
    .waitFor()
  assert.equal(await page.evaluate(() => window.calls.includes('save_source')), false)
  await button('Импортировать').click()
  await page.getByRole('dialog').waitFor({ state: 'hidden' })
  const providers = await saved()
  assert.equal(providers.length, 2)
  assert.equal(providers[1].total, 4096)
  assert.doesNotMatch(JSON.stringify(providers), /first line|second line/)
})

test('file import rejects an oversized file locally and never saves its name or contents', async (t) => {
  const { page, button, saved } = await open(t)
  await button('Добавить провайдера').click()
  const input = page.getByLabel('Файл конфигурации')
  const file = { name: 'synthetic-only.txt', mimeType: 'text/plain' }
  await input.setInputFiles({ ...file, buffer: Buffer.alloc(2 * 1024 * 1024 + 1) })
  await page.getByRole('alert').waitFor()
  assert.equal(await page.evaluate(() => window.calls.includes('inspect_source')), false)
  await input.setInputFiles({ ...file, buffer: Buffer.from('first line\nsecond line') })
  await button('Добавить').click()
  await button('Импортировать').click()
  await page.getByRole('dialog').waitFor({ state: 'hidden' })
  const providers = await saved()
  assert.equal(providers.length, 2)
  assert.doesNotMatch(JSON.stringify(providers), /first line|second line|synthetic-only/)
})

test('native imports send PNG bytes to offline inspection and discard pending subscriptions on back or escape', async (t) => {
  const { page, button, saved } = await open(t)
  const dialog = page.getByRole('dialog')
  await button('Добавить провайдера').click()
  await page.getByLabel('Файл конфигурации').setInputFiles({
    name: 'private.png',
    mimeType: 'image/png',
    buffer: Buffer.from('synthetic-png'),
  })
  await button('Добавить').click()
  await button('Скачать и добавить').waitFor()
  assert.doesNotMatch(await dialog.innerText(), /private|synthetic-png/)
  await button('Назад').click()
  await button('Очистить').click()
  const field = page.getByLabel('Ссылка на подписку или сервер')
  await field.fill('happ://add/https://example.test/private')
  const detached = await field.elementHandle()
  await button('Добавить').click()
  await button('Скачать и добавить').waitFor()
  assert.equal(await detached.evaluate((el) => el.value), '')
  assert.doesNotMatch(await dialog.innerText(), /example\.test|private/)
  await page.keyboard.press('Escape')
  await dialog.waitFor({ state: 'hidden' })
  assert.deepEqual(
    await page.evaluate(() =>
      window.calls.filter((op) => ['inspect_source', 'discard_source', 'save_source'].includes(op)),
    ),
    ['inspect_source', 'discard_source', 'inspect_source', 'discard_source'],
  )
  assert.equal((await saved()).length, 1)
})

test('a failed download requires fresh inspection and approval before retry', async (t) => {
  const { page, button, saved } = await open(t)
  await button('Добавить провайдера').click()
  await page.getByLabel('Ссылка на подписку или сервер').fill('happ://add/https://example.test/private')
  await page.evaluate(() => (window.failSave = 'subscription_timeout'))
  await button('Добавить').click()
  await button('Скачать и добавить').click()
  await page
    .getByRole('alert')
    .filter({ hasText: /время ожидания/i })
    .waitFor()
  assert.equal((await saved()).length, 1)
  await page.evaluate(() => (window.failSave = false))
  await button('Добавить').click()
  await button('Скачать и добавить').click()
  await page.getByRole('dialog').waitFor({ state: 'hidden' })
  assert.equal((await saved())[1].kind, 'subscription')
  assert.doesNotMatch(
    await page.evaluate(() => JSON.stringify(localStorage)),
    /example\.test|private|preview:/,
  )
})

for (const english of [false, true]) {
  test(
    'a device limit after HWID approval explains how to free a slot in ' + (english ? 'English' : 'Russian'),
    async (t) => {
      const { page, button, saved } = await open(t, { fresh: true, english })
      await page.evaluate(() => (window.deviceRequired = true))
      await button(english ? 'Add provider' : 'Добавить провайдера').click()
      await page.locator('#source-link').fill('https://example.test/private')
      await button(english ? 'Add' : 'Добавить').click()
      const download = button(english ? 'Download and add' : 'Скачать и добавить')
      await download.click()
      const dialog = page.getByRole('dialog')
      await dialog.getByRole('checkbox').check()
      await page.evaluate(() => (window.failSave = 'subscription_device_limit'))
      await download.click()
      const alert = dialog.getByRole('alert')
      await alert.waitFor()
      const text = await alert.innerText()
      assert.match(
        text,
        english
          ? /Device limit reached.*Remove an unused device.*provider account.*contact support/i
          : /Достигнут лимит устройств.*Удали неиспользуемое устройство.*кабинете провайдера.*поддержку/i,
      )
      assert.doesNotMatch(text, /private|example\.test|preview:|subscription_device_limit/)
      assert.deepEqual(await saved(), [])
      assert.deepEqual(await page.evaluate(() => window.saves), [
        { source: 'preview:1' },
        { source: 'preview:2', confirmDevice: true },
      ])
    },
  )
}

test('one local clipboard node imports immediately using its opaque preview handle', async (t) => {
  const { page, button, saved } = await open(t)
  await button('Добавить провайдера').click()
  await button('Добавить из буфера').click()
  await page.getByRole('dialog').waitFor({ state: 'hidden' })
  const provider = (await saved())[1]
  assert.equal(provider.servers, 1)
  assert.equal(provider.source, 'Из буфера')
  assert.doesNotMatch(JSON.stringify(provider), /preview:/)
})

for (const { source, download, device } of [
  { source: 'clipboard link', download: false },
  { source: 'HTTPS subscription', download: true },
  { source: 'HTTPS subscription with HWID', download: true, device: true },
]) {
  test(`plain VLESS ${source} requires separate consent and never starts on import`, async (t) => {
    const { page, button, saved } = await open(t, { fresh: true })
    await page.evaluate(
      ({ download, device }) => {
        window.plainDownload = download
        window.plainClipboard = !download
        window.deviceRequired = device
      },
      { download, device },
    )
    const dialog = page.getByRole('dialog')
    const review = dialog.locator('.source-review')
    const consent = review.getByRole('checkbox')
    const submit = review.locator('button[type="submit"]')
    const saves = () => page.evaluate(() => window.saves)
    const expected = []
    let serial = 0
    async function acknowledge(warning) {
      const handle = 'preview:' + ++serial
      await review.filter({ hasText: warning }).waitFor()
      await consent.waitFor()
      assert.doesNotMatch(await dialog.innerText(), /example\.test|private|preview:/)
      assert.equal(await consent.isChecked(), false)
      assert.equal(await submit.isDisabled(), true)
      await review.evaluate((form) => form.requestSubmit())
      assert.deepEqual(await saves(), expected)
      assert.deepEqual(await saved(), [])
      await consent.check()
      assert.equal(await submit.isEnabled(), true)
      return handle
    }
    for (const cancel of [true, false]) {
      await button('Добавить провайдера').click()
      if (download) {
        await page.getByLabel('Ссылка на подписку или сервер').fill('https://example.test/private')
        await button('Добавить').click()
        await button('Скачать и добавить').waitFor()
        assert.equal(await consent.count(), 0)
        await button('Скачать и добавить').click()
        expected.push({ source: 'preview:' + ++serial })
      } else await button('Добавить из буфера').click()
      const handle = await acknowledge(device ? /HWID/i : /VLESS без TLS/i)
      if (cancel) {
        await page.keyboard.press('Escape')
        await dialog.waitFor({ state: 'hidden' })
        assert.equal(await page.evaluate(() => window.calls.includes('discard_source')), true)
        assert.deepEqual(await saves(), expected)
      } else {
        let plain = handle
        if (device) {
          await submit.click()
          expected.push({ source: handle, confirmDevice: true })
          plain = await acknowledge(/VLESS без TLS/i)
        }
        await submit.click()
        await dialog.waitFor({ state: 'hidden' })
        expected.push({ source: plain, confirmPlain: true })
      }
    }
    assert.deepEqual(await saves(), expected)
    const [provider] = await saved()
    assert.equal(provider.kind, download ? 'subscription' : 'vless')
    assert.equal(provider.servers, download ? 3 : 1)
    assert.equal(provider.paused, true)
    assert.doesNotMatch(
      await page.evaluate(() => JSON.stringify(localStorage)),
      /example\.test|private|preview:|confirmDevice|device_required|hwid/i,
    )
    const calls = await page.evaluate(() => window.calls)
    for (const op of ['choose_port', 'unexpected_core_action', 'ping_node', 'probe_candidate'])
      assert.equal(calls.includes(op), false, op)
  })
}

test('folder picker cancellation preserves results, only new cached profiles are preselected', async (t) => {
  const { page, button, saved } = await open(t)
  const dialog = page.getByRole('dialog')
  await button('Добавить провайдера').click()
  assert.match(await dialog.innerText(), /независимую копию/)
  await button('Найти на компьютере').click()
  await dialog.getByText(/Не нашёл совместимых записей/).waitFor()
  await button('Выбрать папку').click()
  const check = (name) => dialog.getByRole('checkbox', { name })
  assert.equal(await check(/Previous/).isChecked(), false)
  assert.equal(await check(/Cached/).isChecked(), true)
  assert.equal(await check(/Remote/).isChecked(), false)
  await check(/Remote/).check()
  await dialog.getByText(/загрузит подписки при импорте/).waitFor()
  await page.evaluate(() => (window.cancelFolder = true))
  await button('Выбрать папку').click()
  assert.equal(await check(/Remote/).isChecked(), true)
  assert.equal(await page.evaluate(() => window.calls.includes('save_source')), false)
  await check(/Remote/).uncheck()
  await button('Импортировать · 1').click()
  await dialog.waitFor({ state: 'hidden' })
  const providers = await saved()
  assert.deepEqual(
    providers.map((p) => p.title),
    ['Test', 'Cached'],
  )
  assert.equal(providers[1].source, 'v2rayN')
  assert.equal(providers[1].origin, 'b'.repeat(64))
})

test('WG archives and Amnezia client links explain per-app scope before creating a copy', async (t) => {
  for (const archive of [true, false]) {
    const { page, button, saved } = await open(t)
    await button('Добавить провайдера').click()
    if (archive)
      await page.getByLabel('Файл конфигурации').setInputFiles({
        name: 'hidden.zip',
        mimeType: 'application/zip',
        buffer: Buffer.from('wireguard-zip'),
      })
    else await page.getByLabel('Ссылка на подписку или сервер').fill('vpn://synthetic-only')
    await button('Добавить').click()
    await button('Импортировать').waitFor()
    const preview = await page.getByRole('dialog').innerText()
    assert.match(preview, /AmneziaWG.+только для выбранных приложений/)
    assert.doesNotMatch(preview, /hidden.zip|synthetic-only|wireguard-zip/)
    assert.equal((await saved()).length, 1)
    await button('Импортировать').click()
    await page.getByRole('dialog').waitFor({ state: 'hidden' })
    const plan = await saved()
    assert.equal(plan[1].title, archive ? 'WireGuard' : 'AmneziaVPN')
    assert.doesNotMatch(JSON.stringify(plan), /hidden.zip|vpn:|synthetic-only|wireguard-zip/)
  }
})
