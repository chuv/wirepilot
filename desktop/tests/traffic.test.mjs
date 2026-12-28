import test, { after, before } from 'node:test'
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { chromium } from 'playwright-core'

let browser
before(async () => {
  browser = await chromium.launch({
    channel: process.env.WIREPILOT_BROWSER || 'msedge',
    headless: true,
    args: ['--disable-background-networking', '--disable-sync', '--no-first-run'],
  })
})
after(async () => await browser?.close())

async function open(t, locale, setup) {
  const page = await browser.newPage({ locale, offline: true, viewport: { width: 860, height: 620 } })
  const errors = []
  page.on('pageerror', (err) => errors.push(err.message))
  t.after(async () => {
    await page.close()
    assert.deepEqual(errors, [])
  })
  const file = resolve('dist-preview/WirePilot.html')
  // Give localStorage a stable origin across browser versions.
  const url = setup ? 'https://wirepilot.test/index.html' : pathToFileURL(file).href
  if (setup) {
    await page.route(url, (route) => route.fulfill({ path: file, contentType: 'text/html' }))
    await page.addInitScript(setup)
  }
  await page.goto(url)
  page.setDefaultTimeout(4500)
  const button = (name) => page.getByRole('button', { name, exact: true })
  const groups = page.locator('.traffic-group > button')
  const totals = () => page.locator('.traffic-summary strong').allTextContents()
  return { page, button, groups, totals }
}

test('traffic demo ranks apps and providers, preserving the total across drill-downs', async (t) => {
  const { page, button, groups, totals } = await open(t, 'en-US')
  await button('Traffic').click()
  assert.deepEqual(await totals(), ['4.77 MB/s', '3.9 MB/s', '884 KB/s'])
  assert.deepEqual(await groups.locator('b').allTextContents(), ['Firefox', 'Discord', 'Telegram'])
  for (const range of ['5 min', '1 h', '24 h', '7 days', '30 days', '365 days']) {
    await button(range).click()
    assert.ok((await totals()).every((value) => !value.endsWith('/s')))
  }
  const year = await totals()
  await groups.first().click()
  const details = page.locator('.traffic-detail b')
  assert.deepEqual(await details.allTextContents(), ['Demo 1', 'Demo 2'])
  await button('By provider').click()
  assert.deepEqual(await groups.locator('b').allTextContents(), ['Demo 1', 'Demo 2'])
  assert.equal(await details.count(), 0)
  await groups.last().click()
  assert.deepEqual(await details.allTextContents(), ['Firefox', 'Discord'])
  assert.deepEqual(await totals(), year)
  for (const width of [860, 375]) {
    await page.setViewportSize({ width, height: 620 })
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth))
  }
  await button('Clear traffic history').click()
  await button('Cancel').click()
  assert.deepEqual(await totals(), year)
  await button('Clear traffic history').click()
  await button('Clear').click()
  await page.getByText('No proxy traffic in this period.').waitFor()
  await button('Now').click()
  assert.equal(await groups.count(), 0)
})

test('traffic column sorting follows the selected period, grouping and expanded rows', async (t) => {
  const { page, button, groups } = await open(t, 'en-US')
  await button('Traffic').click()
  const header = page.locator('.traffic-header')
  const active = () => header.locator('button[aria-pressed=true]').allTextContents()
  const names = () => groups.locator('b').allTextContents()
  const details = () => page.locator('.traffic-detail b').allTextContents()
  const sort = async (label, expected) => {
    await header.getByText(label, { exact: true }).click()
    assert.deepEqual(await active(), [label])
    assert.deepEqual(await names(), expected)
  }
  const bySize = ['Firefox', 'Discord', 'Telegram']
  const byUpload = ['Discord', 'Firefox', 'Telegram']
  assert.deepEqual(await active(), ['Total'])
  assert.deepEqual(await names(), bySize)
  await sort('Total', bySize.toReversed())
  await sort('Application', byUpload)
  await sort('Application', byUpload.toReversed())
  await sort('Share', bySize)
  await sort('Share', bySize.toReversed())
  await sort('Download', bySize)
  await sort('Upload', byUpload)
  await sort('Upload', byUpload.toReversed())
  await button('7 days').click()
  assert.deepEqual(await names(), byUpload.toReversed())
  await groups.last().click()
  assert.deepEqual(await details(), ['Demo 2', 'Demo 1'])
  await button('By provider').click()
  assert.deepEqual(await active(), ['Upload'])
  assert.deepEqual(await names(), ['Demo 2', 'Demo 1'])
  await page.setViewportSize({ width: 375, height: 620 })
  await groups.last().click()
  assert.deepEqual(await details(), byUpload.toReversed())
  await sort('Upload', ['Demo 1', 'Demo 2'])
  assert.deepEqual(await details(), byUpload)
  await sort('Download', ['Demo 1', 'Demo 2'])
  assert.deepEqual(await details(), bySize)
  await sort('Share', ['Demo 1', 'Demo 2'])
  await sort('Total', ['Demo 1', 'Demo 2'])
  await sort('Provider', ['Demo 1', 'Demo 2'])
  await sort('Provider', ['Demo 2', 'Demo 1'])
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth))
})

test('traffic polling stops on hidden Mac, stale responses are ignored and only confirmed resets clear data', async (t) => {
  const { page, button, groups, totals } = await open(t, 'ru-RU', () => {
    const trafficId = 'aaaaaaaa-0000-4000-8000-000000000001'
    const sourceId = 'bbbbbbbb-0000-4000-8000-000000000002'
    localStorage.setItem(
      'wirepilot.v3.monitor',
      JSON.stringify({
        providers: [
          {
            id: 1,
            title: 'Example',
            country: 'nl',
            source: 'Example',
            servers: 1,
            kind: 'subscription',
            selected: 0,
            trafficId,
            sourceId,
          },
        ],
        route: [1],
        rules: [],
        paths: false,
        auto: false,
        ciscoAuto: false,
        providersReviewedVersion: 2,
      }),
    )
    const { setTimeout, clearTimeout } = window
    const timers = new Map()
    window.timers = timers
    window.setTimeout = (read, ms, ...args) => {
      if (![2000, 10000, 60000].includes(ms)) return setTimeout(read, ms, ...args)
      const id = -1 - timers.size
      timers.set(id, ms)
      return id
    }
    window.clearTimeout = (id) => {
      if (!timers.delete(id)) clearTimeout(id)
    }
    window.requests = []
    window.isTauri = true
    window.__TAURI_INTERNALS__ = {
      invoke: async (op, args) => {
        if (op === 'environment') return { platform: 'macos', live: true, core: true }
        if (op === 'core_request') return { ok: true, listeners: [] }
        if (op === 'clear_traffic') return (window.cleaned = true)
        if (op !== 'traffic_snapshot') throw Error('unapproved native command')
        window.requests.push(args.period)
        if (args.period === '5m')
          return new Promise((resolve) => {
            window.finish = () => resolve({ rows: [], saved: false, since: 0 })
          })
        if (args.period === '1h') throw Error('traffic_unavailable')
        return {
          rows: window.cleaned
            ? []
            : [
                { app: 'Test.app', provider: trafficId, down: 3072, up: 1024 },
                { app: '', provider: 'cccccccc-0000-4000-8000-000000000003', down: 0, up: 2048 },
              ],
          since: 1735689600000,
          saved: args.period !== '7d',
        }
      },
    }
  })
  const timers = async (ms) =>
    page.waitForFunction(
      (expected) => JSON.stringify([...window.timers.values()]) === JSON.stringify(expected),
      ms,
    )
  const show = (detail) =>
    page.evaluate(
      (detail) => window.dispatchEvent(new CustomEvent('wirepilot-visibility', { detail })),
      detail,
    )
  await button('Трафик').click()
  await timers([2000])
  assert.deepEqual(await totals(), ['6 КБ/с', '3 КБ/с', '3 КБ/с'])
  assert.deepEqual(await groups.locator('b').allTextContents(), ['Test', 'Приложение неизвестно'])
  const upload = button('Отдача')
  await upload.press('Enter')
  assert.equal(await upload.getAttribute('aria-description'), 'По убыванию')
  assert.deepEqual(await groups.locator('b').allTextContents(), ['Приложение неизвестно', 'Test'])
  assert.deepEqual(await page.evaluate(() => window.requests), ['live'])
  await show(false)
  await timers([])
  await show(true)
  await timers([2000])
  assert.deepEqual(await page.evaluate(() => window.requests), ['live', 'live'])
  assert.equal(await upload.getAttribute('aria-pressed'), 'true')
  assert.deepEqual(await groups.locator('b').allTextContents(), ['Приложение неизвестно', 'Test'])
  await upload.press('Space')
  assert.equal(await upload.getAttribute('aria-description'), 'По возрастанию')
  await button('5 мин').click()
  await page.waitForFunction(() => window.finish !== undefined)
  await button('7 дней').click()
  await timers([60000])
  await page.evaluate(() => window.finish())
  await page.getByText(/История на диске недоступна/).waitFor()
  await button('По провайдерам').click()
  assert.deepEqual(await groups.locator('b').allTextContents(), ['Example', 'Удалённый провайдер · cccccc'])
  assert.deepEqual(await totals(), ['6 КБ', '3 КБ', '3 КБ'])
  await button('1 ч').click()
  await page.getByText('Не удалось прочитать статистику трафика.').waitFor()
  await button('24 ч').click()
  await button('Очистить статистику трафика').click()
  await timers([])
  assert.ok(!(await page.evaluate(() => window.cleaned)))
  await button('Очистить').click()
  await page.getByText('Нет трафика через прокси за этот период.').waitFor()
  await button('Обзор').click()
  await timers([])
})
