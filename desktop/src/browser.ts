export type SmartProxyStore = 'chrome' | 'firefox' | 'edge'

export function smartProxyStore(path: string): SmartProxyStore | undefined {
  const value = path.trim().toLowerCase()
  if (value.startsWith('/')) {
    // A renderer or network helper can live inside a second .app bundle.
    const app = value.match(/\/([^/]+)\.app(?:\/contents\/|$)/)?.[1]
    if (!app) return
    if (/^firefox( developer edition| nightly| esr)?$/.test(app)) return 'firefox'
    if (/^microsoft edge( beta| dev| canary)?$/.test(app)) return 'edge'
    if (
      /^google chrome( beta| dev| canary)?$/.test(app) ||
      /^brave browser( beta| nightly)?$/.test(app) ||
      /^(chromium|arc|opera|opera gx|vivaldi|vivaldi snapshot)$/.test(app) ||
      /^(yandex|яндекс)([ .]?(browser|браузер))?$/.test(app)
    )
      return 'chrome'
    return
  }

  const exe = value.split('\\').at(-1)
  if (exe === 'firefox.exe') return 'firefox'
  if (exe === 'msedge.exe') return 'edge'
  if (exe && /^(chrome|chromium|brave|vivaldi|opera|arc|yandexbrowser)\.exe$/.test(exe)) return 'chrome'
  // The generic browser.exe name alone doesn't identify Yandex Browser.
  if (/\\yandexbrowser(beta)?\\application\\browser\.exe$/.test(value)) return 'chrome'
}
