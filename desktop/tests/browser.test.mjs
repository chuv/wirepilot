import test from 'node:test'
import assert from 'node:assert/strict'
import { smartProxyStore } from '../src/browser.ts'

test('Windows rules use the exact EXE name in full paths and filename rules', () => {
  assert.equal(smartProxyStore('C:\\Program Files\\Google\\Chrome\\Application\\Chrome.EXE'), 'chrome')
  assert.equal(smartProxyStore(' msEDGE.exe '), 'edge')
  assert.equal(smartProxyStore('C:\\Programs\\Mozilla Firefox\\firefox.exe'), 'firefox')
  for (const exe of ['chrome', 'chromium', 'brave', 'vivaldi', 'opera', 'arc'])
    assert.equal(smartProxyStore(exe + '.exe'), 'chrome', exe)
})

test('browser.exe requires a recognizable Yandex Browser installation path', () => {
  assert.equal(smartProxyStore('C:\\Yandex\\YandexBrowser\\Application\\browser.exe'), 'chrome')
  assert.equal(smartProxyStore('browser.exe'), undefined)
  assert.equal(smartProxyStore('C:\\Apps\\Browser.exe'), undefined)
  assert.equal(smartProxyStore('C:\\NotYandexBrowser\\Application\\browser.exe'), undefined)
})

test('macOS rules use the outer browser bundle, including for nested helper processes', () => {
  assert.equal(smartProxyStore('/Applications/Google Chrome.app'), 'chrome')
  assert.equal(smartProxyStore('/Applications/Firefox.app/Contents/MacOS/firefox'), 'firefox')
  assert.equal(smartProxyStore('/Applications/Microsoft Edge Beta.APP'), 'edge')
  assert.equal(
    smartProxyStore(
      '/Applications/Microsoft Edge.app/Contents/Frameworks/Microsoft Edge Framework.framework/' +
        'Versions/1/Helpers/Microsoft Edge Helper.app/Contents/MacOS/Microsoft Edge Helper',
    ),
    'edge',
  )
  for (const app of ['Chromium', 'Brave Browser', 'Opera GX', 'Vivaldi', 'Arc', 'Yandex', 'Яндекс Браузер'])
    assert.equal(smartProxyStore('/Applications/' + app + '.app'), 'chrome', app)
})

test('partial matches, WebViews, unrelated helpers and unsupported browsers have no store hint', () => {
  for (const path of [
    '',
    'chrome',
    'mychrome.exe',
    'C:\\Chrome\\chrome_proxy.exe',
    'C:\\Firefox\\updater.exe',
    'msedgewebview2.exe',
    '/Applications/Safari.app',
    '/Applications/Microsoft Edge WebView.app',
    '/Applications/Not Firefox.app',
    '/Applications/Google Chrome.app.backup',
    '/Applications/Other.app/Contents/MacOS/firefox',
    '/Applications/Other.app/Contents/Helpers/Google Chrome.app/Contents/MacOS/Google Chrome',
  ])
    assert.equal(smartProxyStore(path), undefined, path)
})
