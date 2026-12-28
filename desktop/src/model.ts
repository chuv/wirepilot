import { t, language } from './i18n.ts'
export type Mode = 'demo' | 'monitor'
export type Page = 'home' | 'providers' | 'apps' | 'cisco' | 'events' | 'traffic' | 'settings'
export const countries = {
  get nl() {
    return t('Нидерланды')
  },
  get de() {
    return t('Германия')
  },
  get fi() {
    return t('Финляндия')
  },
  get us() {
    return t('США')
  },
  get gb() {
    return t('Великобритания')
  },
  get fr() {
    return t('Франция')
  },
  get se() {
    return t('Швеция')
  },
  get pl() {
    return t('Польша')
  },
  get ch() {
    return t('Швейцария')
  },
  get tr() {
    return t('Турция')
  },
  get local() {
    return t('Локальный')
  },
}
export type Country = string
const regions = {
  ru: new Intl.DisplayNames(['ru'], { type: 'region' }),
  en: new Intl.DisplayNames(['en'], { type: 'region' }),
}
const plural = { ru: new Intl.PluralRules('ru'), en: new Intl.PluralRules('en') }
export function serverCount(count: number) {
  const form = plural[language].select(count)
  return (
    count + (form === 'one' ? ' ' + t('сервер') : form === 'few' ? ' ' + t('сервера') : ' ' + t('серверов'))
  )
}
export function countryName(code: string) {
  if (Object.hasOwn(countries, code)) return countries[code as keyof typeof countries]
  if (!/^[a-z]{2}$/.test(code)) return t('Другие')
  return regions[language].of(code.toUpperCase()) ?? code.toUpperCase()
}
export interface ServerNode {
  index: number
  label: string
  country?: Country
  vision?: boolean
  protocol?: string
}
export const BASE_PORT = 2316
// Raise only when existing plans need renewed approval before connecting.
export const PROVIDER_REVIEW = 2
export const autoDnsHint = () =>
  t('Если системный DNS не разрешит публичное имя VPN-сервера, WirePilot запросит его у Cloudflare по HTTPS.')
export const macUdpHint = () =>
  t(
    'Провайдер должен поддерживать UDP. WirePilot отбрасывает UDP-пакеты для IPv6, локальных и рабочих сетей и адресов с отдельным маршрутом. Перехваченные DNS-запросы требуют повтора по TCP в обход прокси. При сбоях DNS выбери «TCP», чтобы весь UDP шёл системным маршрутом.',
  )
export interface ProviderOptions {
  secureDns?: boolean
  systemDns?: boolean
}
export const dnsMode = (p: ProviderOptions) => (p.secureDns ? 'https' : p.systemDns ? 'system' : 'auto')
export type TargetKind = 'proxy' | 'direct'
export type SourceKind = 'vless' | 'subscription' | 'config'
export const kindLabels = {
  vless: 'VLESS',
  get subscription() {
    return t('Подписка')
  },
  get config() {
    return t('Конфигурация')
  },
}
export interface Provider extends ProviderOptions {
  id: number
  paused?: boolean
  title: string
  source: string
  country: Country
  selected: number
  // Countries of nodes 1 and 2, only until a new subscription connects
  // or the user explicitly picks a node. Never infer this for old plans.
  initialAlternatives?: Country[]
  origin?: string
  kind?: SourceKind
  sourceId?: string
  // Keep the first source UUID on refresh. Numeric provider IDs can be reused.
  trafficId?: string
  servers?: number
  upload?: number
  download?: number
  total?: number
  expire?: number
  skipped?: number
  skip_reasons?: { duplicates: number; notices: number; unsupported: number; invalid: number }
}
export interface Application {
  name: string
  path: string
  instances: number
  parents?: string[]
}
export type Match = 'exact' | 'contains' | 'name'
export const ruleProtocols = {
  get both() {
    return t('TCP и UDP')
  },
  tcp: 'TCP',
  udp: 'UDP',
}
export interface Rule {
  id: number
  path: string
  target: TargetKind
  enabled: boolean
  match?: Match
  // Windows omits this field for both protocols. macOS always specifies it.
  protocol?: keyof typeof ruleProtocols
}
export interface Config {
  providers: Provider[]
  // Only explicitly chosen providers may carry traffic. Order is significant.
  route: number[]
  // Absent on older plans. These are preferences, never evidence of a live connection.
  proxyEnabled?: boolean
  interceptionEnabled?: boolean
  providersReviewedVersion?: number
  // Default: proxy and rules only. True also dials the VPN, false starts offline.
  autoConnect?: boolean
  // Older plans opt in to returning after sustained recovery.
  autoReturn?: boolean
  port?: number
  auto: boolean
  rules: Rule[]
  ciscoAuto: boolean
  paths: boolean
}
export interface Cisco {
  ciscoError?: string
  installed: boolean
  connected: boolean
  dns: boolean
  routes: number
  openconnect?: {
    available: boolean
    configured: boolean
    importable: boolean
    running: boolean
    conflict?: boolean
    error?: string | null
  }
}
export type VpnClient = 'cisco' | 'openconnect'
export type VpnProfileChange =
  | { kind: 'configure'; host: string; group: string }
  | { kind: 'import' | 'forget' }
export interface Environment {
  core: boolean
  cisco: boolean
  native: boolean
  language?: 'ru' | 'en'
  updates?: boolean
  live?: boolean
  admin?: boolean
  conflict?: boolean
  startup?: boolean
  platform?: 'macos' | 'windows'
  interception?: boolean
  vpn?: boolean
  login?: boolean
  connections?: boolean
}
export interface Entry {
  time: number
  message: string
  error: boolean
}

export const titles: Record<Page, string> = {
  get home() {
    return t('Обзор')
  },
  get providers() {
    return t('Провайдеры')
  },
  get apps() {
    return t('Приложения')
  },
  cisco: 'Cisco VPN',
  get events() {
    return t('Журнал')
  },
  get traffic() {
    return t('Трафик')
  },
  get settings() {
    return t('Настройки')
  },
}
export function application(path: string) {
  const name = path.split(path.startsWith('/') ? '/' : '\\').pop() || path
  const stem = name.replace(path.startsWith('/') ? /\.app$/i : /\.exe$/i, '')
  const key = stem.toLowerCase()
  const titles: Record<string, string> = {
    discord: 'Discord',
    telegram: 'Telegram',
    firefox: 'Firefox',
    code: 'Visual Studio Code',
    chrome: 'Google Chrome',
    msedge: 'Microsoft Edge',
    spotify: 'Spotify',
    slack: 'Slack',
    explorer: t('Проводник'),
    notepad: t('Блокнот'),
    wt: t('Терминал'),
    brave: 'Brave',
    zoom: 'Zoom',
    webstorm: 'WebStorm',
    webstorm64: 'WebStorm',
    jetbrains_client64: 'JetBrains Client',
    jcef_helper: 'JCEF Helper',
    cef_server: 'CEF Server',
    language_server_windows_x64: 'Language Server',
  }
  return { name, key, title: Object.hasOwn(titles, key) ? titles[key] : stem }
}

export const examples: Application[] = [
  'Discord\\app-1.0\\Discord.exe',
  'Telegram Desktop\\Telegram.exe',
  'Mozilla Firefox\\firefox.exe',
  'Microsoft VS Code\\Code.exe',
  'Google\\Chrome\\Application\\chrome.exe',
  'Spotify\\Spotify.exe',
  'Slack\\slack.exe',
  'Tools\\Code.exe',
  'Microsoft\\Edge\\Application\\msedge.exe',
  'Zoom\\bin\\Zoom.exe',
  'JetBrains\\WebStorm\\bin\\webstorm64.exe',
  'JetBrains\\WebStorm\\bin\\jetbrains_client64.exe',
  'JetBrains\\WebStorm\\jbr\\bin\\jcef_helper.exe',
  'JetBrains\\WebStorm\\jbr\\bin\\cef_server.exe',
  'Plugins\\language_server_windows_x64.exe',
  'Discord\\Update.exe',
  'Slack\\Update.exe',
].map((suffix, index) => {
  const path = 'C:\\Demo\\' + suffix
  const tree: Record<number, string> = {
    11: 'JetBrains\\WebStorm\\bin\\webstorm64.exe',
    12: 'JetBrains\\WebStorm\\bin\\jetbrains_client64.exe',
    13: 'JetBrains\\WebStorm\\bin\\webstorm64.exe',
    14: 'JetBrains\\WebStorm\\bin\\jetbrains_client64.exe',
  }
  return {
    name: application(path).name,
    path,
    instances: [4, 1, 6, 3, 7, 2, 1, 1, 4, 1][index] ?? 1,
    parents: tree[index] ? ['C:\\Demo\\' + tree[index]] : [],
  }
})

export function initial(mode: Mode): Config {
  const demo = mode === 'demo'
  const providers: Provider[] = demo
    ? [
        {
          id: 1,
          title: t('Демо 1'),
          source: t('Демо 1'),
          country: 'nl',
          kind: 'subscription',
          servers: 50,
          selected: 0,
        },
        {
          id: 2,
          title: t('Демо 2'),
          source: t('Сервер'),
          country: 'de',
          kind: 'vless',
          servers: 1,
          selected: 0,
        },
      ]
    : []
  return {
    providers,
    route: providers.map((p) => p.id),
    auto: demo,
    rules: demo
      ? examples.slice(0, 4).map(({ path }, i) => ({ id: i + 1, path, target: 'proxy', enabled: i !== 3 }))
      : [],
    ciscoAuto: demo,
    paths: !demo,
  }
}

// Only translate the original demo rows. Never interpret a real provider
// name or a user's custom label as a message key.
export function localizeExamples(config: Config): Config {
  const examples = initial('demo').providers
  return {
    ...config,
    providers: config.providers.map((p) => {
      const sample = examples.find((q) => q.id === p.id && q.kind === p.kind)
      if (!sample || !/^(?:Демо|Demo) [12]$/.test(p.title) || !p.title.endsWith(String(p.id))) return p
      if (p.id === 1 ? p.source !== p.title : !['Сервер', 'Server'].includes(p.source)) return p
      return { ...p, title: sample.title, source: sample.source }
    }),
  }
}

export const configKey = (mode: Mode) => 'wirepilot.v3.' + mode
export const legacyKeys = (mode: Mode) => ['wirepilot.v2.' + mode, 'wirepilot.v1.' + mode]
export const nextId = (rows: { id: number }[]) => Math.max(0, ...rows.map((r) => r.id)) + 1
export const validPublicPort = (p: number) =>
  Number.isInteger(p) && p >= 1024 && p <= 65535 && p !== 34010 && p !== 34011
function alias(text: string) {
  return typeof text === 'string' && /^[\p{L}\d ._()\-+]{1,42}$/u.test(text) && !!text.trim()
}
export function providerError(provider: Provider, providers: Provider[]) {
  if (!alias(provider.title) || !alias(provider.source))
    return t('Проверь название. Допустимы буквы, цифры, пробелы, точки, скобки и дефисы.')
  if (providers.some((p) => p.id !== provider.id && p.title.toLowerCase() === provider.title.toLowerCase()))
    return t('Такое название уже есть. Выбери другое.')
}

// Promote a reserve by swapping places. A new provider from the library
// replaces only the main one, leaving the explicit reserve list intact.
export function promote(route: number[], id: number) {
  const pos = route.indexOf(id)
  const next = route.slice()
  if (pos > 0) next[pos] = route[0]
  next[0] = id
  return next
}

export function ordered(plan: Config) {
  return plan.route.map((id) => {
    const row = plan.providers.find((x) => x.id === id)
    if (!row) throw Error('invalid_profile')
    return row
  })
}

// Keep the full order for editing and for identifying an existing listener.
// Only this subset is eligible for starting, probing or switching a route.
export function availableProviders(plan: Config) {
  return ordered(plan).filter((item) => !item.paused)
}

const protectedApps = new Set([
  'wirepilot',
  'wirepilot-desktop',
  'wirepilot-bridge',
  'sing-box',
  'vpnagent',
  'vpncli',
  'vpnui',
  'csc_ui',
  'openconnect',
])
function macPathError(path: string) {
  const parts = path.slice(1).split('/')
  if (
    !path.startsWith('/') ||
    /[\x00-\x1f\x7f-\x9f*?,;]/.test(path) ||
    path.trim() !== path ||
    parts.some((part) => !part || part === '.' || part === '..') ||
    new TextEncoder().encode(path).length > 1023
  )
    return t('Укажи абсолютный путь к приложению .app или исполняемому файлу.')
  if (
    parts.some((part) =>
      /^(wirepilot|proxybridge|cisco secure client|cisco anyconnect secure mobility client)\.app$/i.test(
        part,
      ),
    ) ||
    /^(wp-manager|proxybridge|vpn|vpnagentd)$/i.test(parts.at(-1)!)
  )
    return t('Для системных компонентов туннеля нельзя создать правило.')
}
export function pathError(path: string, rules: Rule[], id: number, mode: Mode, mac = false) {
  if (mac && mode === 'monitor') {
    const error = macPathError(path)
    if (error) return error
  } else if (
    !/^[a-z]:\\(?:[^/\\:*?<>"|;,\x00-\x1f]+\\)*[^/\\:*?<>"|;,\x00-\x1f]+\.exe$/i.test(path) ||
    path
      .slice(3)
      .split('\\')
      .some((x) => /[ .]$/.test(x)) ||
    path.length > 259
  )
    return t('Укажи полный путь к файлу .exe на локальном диске.')
  if (protectedApps.has(application(path).key))
    return t('Для системных компонентов туннеля нельзя создать правило.')
  if (
    rules.some(
      (r) => r.id !== id && (r.match ?? 'exact') === 'exact' && r.path.toLowerCase() === path.toLowerCase(),
    )
  )
    return t('Правило для этого файла уже есть.')
}

export function ruleError(r: Rule, rules: Rule[], mode: Mode, mac = false) {
  const match = r.match ?? 'exact'
  if (
    mac
      ? typeof r.protocol !== 'string' || !Object.hasOwn(ruleProtocols, r.protocol)
      : r.protocol !== undefined && r.protocol !== 'tcp'
  )
    return t('Неизвестный протокол.')
  if (match === 'exact') return pathError(r.path, rules, r.id, mode, mac)
  if (mac) return t('На macOS нужен точный путь к приложению или исполняемому файлу.')
  if (match === 'name') {
    if (r.path.includes('\\') || pathError('C:\\' + r.path, [], r.id, mode))
      return t('Укажи имя файла с расширением .exe без папки. Служебные EXE исключены.')
  } else if (match === 'contains') {
    if (
      !/[\p{L}\d]/u.test(r.path) ||
      /[/*?<>"|;,\x00-\x1f]/.test(r.path) ||
      r.path.length > 259 ||
      r.path.trim() !== r.path ||
      /^\.?exe$/i.test(r.path)
    )
      return t('Укажи часть имени или пути без масок * и ?.')
  } else return t('Неизвестный способ сопоставления.')
  if (
    rules.some(
      (other) =>
        other.id !== r.id && other.match === match && other.path.toLowerCase() === r.path.toLowerCase(),
    )
  )
    return t('Такое правило уже есть.')
}

// A single connection uses one protocol. Editors use "both" to find overlap with either.
export function matches(r: Rule, path: string, protocol: keyof typeof ruleProtocols = 'tcp') {
  if (protocol !== 'both' && r.protocol && r.protocol !== 'both' && r.protocol !== protocol) return false
  if (protectedApps.has(application(path).key)) return false
  const needle = r.path.toLowerCase()
  if (r.match === 'contains') return path.toLowerCase().includes(needle)
  if (r.match === 'name') return application(path).name.toLowerCase() === needle
  if (needle.startsWith('/') && needle.endsWith('.app') && path.toLowerCase().startsWith(needle + '/'))
    return true
  return path.toLowerCase() === needle
}

export function proxyProtocols(rules: Rule[]) {
  const active = rules.filter((r) => r.enabled && r.target === 'proxy')
  if (!active.length) return ''
  if (active.every((r) => r.protocol === 'tcp')) return ruleProtocols.tcp
  if (active.every((r) => r.protocol === 'udp')) return ruleProtocols.udp
  return ruleProtocols.both
}

export const firstRule = (rules: Rule[], path: string, protocol: keyof typeof ruleProtocols = 'tcp') =>
  rules.find((r) => r.enabled && matches(r, path, protocol))
// Editors need an existing rule even if it doesn't cover this protocol.
export const exactRule = (rules: Rule[], path: string) =>
  rules.find(
    (r) =>
      (r.match ?? 'exact') === 'exact' &&
      r.path.toLowerCase() === path.toLowerCase() &&
      matches(r, path, 'both'),
  )

// Propose only candidates. Each additional EXE requires an explicit selection.
export function relatedApps(path: string, apps: Application[]) {
  const root = path.toLowerCase()
  const folder = root.match(/^(.+\\(?:discord(?:ptb|canary)?|webstorm[^\\]*?)\\)/)?.[1]
  const family = new Set([root])
  // Walk visible parent edges even if the snapshot arrived in reverse order.
  const children = new Map<string, string[]>()
  for (const a of apps)
    for (const p of a.parents ?? []) {
      const key = p.toLowerCase()
      if (!children.has(key)) children.set(key, [])
      children.get(key)!.push(a.path.toLowerCase())
    }
  for (const parent of family) {
    // Explorer launches many independent programs. A path-level link to it is
    // not useful evidence that those programs belong to one application.
    if (application(parent).key === 'explorer') continue
    for (const child of children.get(parent) ?? []) family.add(child)
  }
  return apps.flatMap((a) => {
    const key = a.path.toLowerCase()
    if (key === root || protectedApps.has(application(key).key)) return []
    const reason = family.has(key)
      ? t('Дочерний процесс')
      : folder && key.startsWith(folder)
        ? t('Папка приложения')
        : ''
    return reason ? [{ ...a, reason }] : []
  })
}

type OldProvider = Omit<Provider, 'source'> & {
  provider: string
  port?: number
  auto?: boolean
  latency?: number
}
interface Earlier {
  profiles: OldProvider[]
  primary: number
  featured?: number
  proxies?: { id: number; auto: boolean }[]
  rules: (Omit<Rule, 'target'> & { target: number })[]
  ciscoAuto: boolean
  paths: boolean
}

function migrate(mode: Mode, old: Earlier): Config {
  const providers = old.profiles.map(({ provider, port, auto, latency, ...p }) => {
    const sample = mode === 'demo' && p.id === 1 && !p.kind && !old.proxies
    return {
      ...p,
      source: provider,
      ...(sample ? { kind: 'subscription' as const, servers: 50 } : {}),
      selected: old.proxies ? p.selected : sample && p.country === 'fi' ? 2 : 0,
    }
  })
  const wasAuto = old.proxies
    ? old.proxies.find((x) => x.id === old.featured)?.auto
    : old.profiles.find((x) => x.id === old.primary)?.auto
  if (providers.length ? !providers.some((p) => p.id === old.primary) : old.primary !== 0)
    throw Error('bad_config')
  // An old assignment is not permission for *other* apps to use that provider
  // as a backup. Never infer the reserve list from the import order.
  return {
    providers,
    route: old.primary ? [old.primary] : [],
    auto: mode === 'demo' && wasAuto === true,
    rules: old.rules.map((r) => {
      if (r.target !== 0 && !providers.some((p) => p.id === r.target)) throw Error('bad_config')
      return { ...r, target: r.target === 0 ? 'direct' : 'proxy' }
    }),
    paths: old.paths,
    ciscoAuto: old.ciscoAuto,
  }
}

export function decodePlan(mode: Mode, text: string | null, mac = false) {
  if (!text) return { plan: initial(mode), retiredSelector: false }
  const raw = JSON.parse(text)
  const c: Config = Array.isArray(raw?.profiles) && !('providers' in raw) ? migrate(mode, raw) : raw
  if (!Array.isArray(c?.providers) || !Array.isArray(c.route)) throw Error('bad_config')
  // Before 0.7 a user could target OpenConnect directly. Retire only those
  // selectors so the newly protected executable cannot invalidate the plan.
  const oldRules = c.rules
  if (!mac && mode === 'monitor' && Array.isArray(oldRules)) {
    c.rules = oldRules.filter(
      (r) =>
        !(
          (r.match === 'name' && /^openconnect\.exe$/i.test(r.path)) ||
          ((r.match ?? 'exact') === 'exact' && /\\openconnect\.exe$/i.test(r.path))
        ),
    )
  }
  const sources = c.providers.flatMap((p) => (p.sourceId === undefined ? [] : [p.sourceId]))
  const usage = c.providers.filter((p) => p.sourceId).map((p) => p.trafficId ?? p.sourceId)
  const uuid = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/
  const id = (v: number) => Number.isSafeInteger(v) && v > 0 && v < 0xffff_ffff
  if (
    typeof c.auto !== 'boolean' ||
    (c.autoReturn !== undefined && typeof c.autoReturn !== 'boolean') ||
    (c.autoConnect !== undefined && (mode !== 'monitor' || typeof c.autoConnect !== 'boolean')) ||
    (c.proxyEnabled !== undefined && typeof c.proxyEnabled !== 'boolean') ||
    (c.interceptionEnabled !== undefined && typeof c.interceptionEnabled !== 'boolean') ||
    (c.providersReviewedVersion !== undefined && !Number.isSafeInteger(c.providersReviewedVersion)) ||
    (c.port !== undefined && !validPublicPort(c.port)) ||
    c.route.length > c.providers.length ||
    new Set(c.route).size !== c.route.length ||
    c.route.some((id) => !c.providers.some((p) => p.id === id)) ||
    !Array.isArray(c.rules) ||
    c.providers.length > 16 ||
    new Set(sources).size !== sources.length ||
    new Set(usage).size !== usage.length ||
    c.rules.length > 64 ||
    [c.providers, c.rules].some((list) => new Set(list.map((r) => r.id)).size !== list.length) ||
    c.providers.some(
      (p) =>
        !id(p.id) ||
        (p.paused !== undefined && (mode !== 'monitor' || typeof p.paused !== 'boolean')) ||
        [p.secureDns, p.systemDns].some(
          (v) => v !== undefined && (mode !== 'monitor' || typeof v !== 'boolean'),
        ) ||
        (p.secureDns && p.systemDns) ||
        providerError(p, c.providers) ||
        (p.country !== 'local' && !/^[a-z]{2}$/.test(p.country)) ||
        (p.origin !== undefined && !/^[0-9a-f]{64}$/.test(p.origin)) ||
        !Number.isSafeInteger(p.selected) ||
        p.selected < 0 ||
        p.selected >= Math.max(p.servers ?? 1, 1) ||
        (p.initialAlternatives !== undefined &&
          (mode !== 'monitor' ||
            p.kind !== 'subscription' ||
            !p.sourceId ||
            p.selected !== 0 ||
            !Array.isArray(p.initialAlternatives) ||
            !p.initialAlternatives.length ||
            p.initialAlternatives.length > Math.min(2, (p.servers ?? 0) - 1) ||
            p.initialAlternatives.some(
              (c) => typeof c !== 'string' || (c !== 'local' && !/^[a-z]{2}$/.test(c)),
            ))) ||
        (p.kind !== undefined && !Object.hasOwn(kindLabels, p.kind)) ||
        (p.trafficId !== undefined &&
          (!p.sourceId || typeof p.trafficId !== 'string' || !uuid.test(p.trafficId))) ||
        (p.sourceId !== undefined && (mode !== 'monitor' || !p.kind || !uuid.test(p.sourceId))) ||
        (p.servers !== undefined && (!Number.isSafeInteger(p.servers) || p.servers < 0)) ||
        (p.skip_reasons !== undefined &&
          (!p.skip_reasons ||
            typeof p.skip_reasons !== 'object' ||
            Object.keys(p.skip_reasons).length !== 4 ||
            [
              p.skip_reasons.duplicates,
              p.skip_reasons.notices,
              p.skip_reasons.unsupported,
              p.skip_reasons.invalid,
            ].some((n) => !Number.isSafeInteger(n) || n < 0))) ||
        [p.upload, p.download, p.total, p.expire, p.skipped].some(
          (n) => n !== undefined && (!Number.isSafeInteger(n) || n < 0),
        ),
    ) ||
    c.rules.some(
      (r) =>
        !id(r.id) ||
        typeof r.path !== 'string' ||
        ruleError(r, c.rules, mode, mac) ||
        typeof r.enabled !== 'boolean' ||
        (r.target !== 'direct' && r.target !== 'proxy'),
    ) ||
    typeof c.ciscoAuto !== 'boolean' ||
    typeof c.paths !== 'boolean'
  )
    throw Error('bad_config')
  // The boolean used in 0.6.1 didn't cover automatic provider DNS.
  if ('providersReviewed' in c) delete c.providersReviewed
  // 0.6.2 stored a per-provider engine switch. Discard only that field.
  // Source IDs, node indexes, route order and DNS consent remain valid.
  let retiredSelector = false
  for (const provider of c.providers) {
    if ('compat' in provider) {
      delete provider.compat
      retiredSelector = true
    }
  }
  return {
    plan: mode === 'demo' ? localizeExamples(c) : c,
    retiredSelector,
    ...(oldRules.length !== c.rules.length && { retiredVpnRules: true }),
  }
}

export function restore(mode: Mode, text: string | null, mac = false): Config {
  return decodePlan(mode, text, mac).plan
}

export function liveRuleCommand(config: Config, op: 'apply' | 'sync_rules' = 'apply') {
  if (!config.rules.some((r) => r.enabled && r.target === 'proxy')) throw Error('no_proxy_rules')
  return {
    op,
    rules: config.rules.map(({ id, path, match = 'exact', target, enabled, protocol }) => ({
      id,
      path,
      match,
      target,
      enabled,
      ...(protocol ? { protocol } : {}),
    })),
  }
}

export function moveRule(rows: Rule[], id: number, to: number) {
  const next = rows.slice()
  const index = next.findIndex((r) => r.id === id)
  if (index < 0 || to < 0 || to >= next.length) return rows
  next.splice(to, 0, ...next.splice(index, 1))
  return next
}
export function filterApps(rows: Application[], query: string) {
  const needle = query.trim().toLowerCase()
  return rows.filter((a) => (a.path + ' ' + application(a.path).title).toLowerCase().includes(needle))
}
export function checkedOrder(
  config: Config,
  report: { rules?: { id: number; enabled: boolean; profile_port?: number }[] },
  livePort?: number,
) {
  const actual = report.rules
  if (!actual || actual.length !== config.rules.length) return false
  return config.rules.every((r, i) => {
    const port = r.target === 'proxy' ? livePort : undefined
    if (r.target === 'proxy' && (!config.route.length || !port || !validPublicPort(port))) return false
    return actual[i].id === r.id && actual[i].enabled === r.enabled && actual[i].profile_port === port
  })
}
