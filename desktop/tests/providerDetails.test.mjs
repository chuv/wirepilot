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
async function open(t) {
  const page = await browser.newPage({ offline: true })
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
  await page.addInitScript(() => {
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
        providers: [provider],
        route: [1],
        auto: false,
        ciscoAuto: false,
        paths: false,
        rules: [],
        proxyEnabled: false,
        interceptionEnabled: false,
        providersReviewedVersion: 2,
        port: 2316,
      }),
    )
    window.isTauri = true
    window.calls = []
    window.pending = []
    window.__TAURI_INTERNALS__ = {
      invoke: async (op, args = {}) => {
        window.calls.push(op)
        if (op === 'environment') return { core: false, live: true, cisco: false }
        if (op === 'cisco_status') return { installed: false }
        if (op === 'source_metadata') return { ...quota, id: args.id }
        if (op === 'config_text') return 'synthetic-only\nsecond line'
        if (op === 'refresh_source' && args.id === id) return { ...data, ...quota, id: next }
        if (op === 'match_node' && args.previous === id && args.selected === 1 && args.current === next)
          return 2
        if (op === 'remove_source' && args.id === id) return
        if (op === 'save_source' && args.link === 'first line\nsecond line')
          return { ...data, ...quota, id: next, kind: 'config' }
        if (op === 'profile_nodes')
          return Array.from({ length: data.servers }, (_, index) => ({
            index,
            label: 'Server ' + index,
            country: index === 1 ? 'de' : 'it',
            protocol: index === 0 ? 'VMess' : index === 1 ? 'Trojan' : 'TUIC',
          }))
        if (op === 'ping_node') {
          if (window.hold) await new Promise((resolve) => window.pending.push(resolve))
          if (args.index === 1) throw 'ping_timeout'
          return { ms: 10 + args.index, method: args.index === 0 ? 'tcp' : 'https' }
        }
        throw Error('Unexpected operation')
      },
    }
  })
  await page.goto(pathToFileURL(resolve('dist-preview/WirePilot.html')).href, { timeout: 15000 })
  const button = (name) => page.getByRole('button', { name, exact: true })
  const saved = () => page.evaluate(() => JSON.parse(localStorage.getItem('wirepilot.v3.monitor')).providers)
  await button('Провайдеры').waitFor({ state: 'attached', timeout: 15000 })
  await button('Провайдеры').click()
  await button('Сервер · Test').waitFor()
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

test('node probes run on demand with at most four requests, cancel the queue on close and retain in-memory readings', async (t) => {
  const { page, button } = await open(t)
  await button('Сервер · Test').click()
  const count = () => page.evaluate(() => window.calls.filter((op) => op === 'ping_node').length)
  assert.equal(await count(), 0)
  await button('Пинг · сервер 1').click()
  await button('Пинг · сервер 1')
    .filter({ hasText: /10 мс\s*TCP/ })
    .waitFor()
  const query = page.getByLabel('Поиск серверов')
  await query.fill('Trojan')
  await button('Проверить найденные').click()
  await page.getByText('Тайм-аут', { exact: true }).waitFor()
  assert.equal(await count(), 2)
  await query.fill('')
  await button('Пинг · сервер 3').click()
  await button('Пинг · сервер 3')
    .filter({ hasText: /12 мс\s*HTTPS/ })
    .waitFor()
  await page.evaluate(() => (window.hold = true))
  await button('Проверить все').click()
  await page.waitForFunction(() => window.pending.length >= 4)
  await button('Закрыть').click()
  await page.evaluate(() => window.pending.splice(0).forEach((release) => release()))
  await button('Сервер · Test').click()
  await button('Пинг · сервер 1')
    .filter({ hasText: /10 мс\s*TCP/ })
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
  assert.equal(await page.evaluate(() => window.calls.includes('save_source')), false)
  await input.setInputFiles({ ...file, buffer: Buffer.from('first line\nsecond line') })
  await button('Добавить').click()
  await page.getByRole('dialog').waitFor({ state: 'hidden' })
  const providers = await saved()
  assert.equal(providers.length, 2)
  assert.doesNotMatch(JSON.stringify(providers), /first line|second line|synthetic-only/)
})
