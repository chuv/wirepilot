import { t } from './i18n.ts'
import { nextId, ruleError, type Config, type Mode, type Rule } from './model'

// Keep only the application selectors. The source may also contain credentials.
export interface RulePreview {
  source: 'ProxyBridge' | 'Proxifier'
  rules: Rule[]
  skipped: string[]
  review: boolean
  conflicts: number[]
}
type Input = {
  apps: string
  partial?: keyof typeof errors
  enabled: boolean
  protocol: NonNullable<Rule['protocol']>
  direct: boolean
}
type Skipped = { reason: string; harmless?: boolean }
export interface RuleSource {
  id: string
  client: RulePreview['source']
  kind: 'settings' | 'export' | 'profile' | 'installed'
  location:
    | 'roaming'
    | 'local'
    | 'shared'
    | 'programs'
    | 'desktop'
    | 'documents'
    | 'downloads'
    | 'preferences'
  active?: boolean
  title?: string | null
  count: number | null
  modified?: number | null
}
const invalid = {
  get reason() {
    return t('Неизвестный формат правила')
  },
}
const filter = {
  get reason() {
    return t('Есть ограничения по адресам, доменам или портам')
  },
}
const action = {
  get reason() {
    return t('Действие или цепочка прокси не поддерживается')
  },
}
const wildcard = () => t('Нужно точное имя или полный путь к EXE без маски')
const errors = {
  get invalid() {
    return invalid.reason
  },
  get target() {
    return filter.reason
  },
  get action() {
    return action.reason
  },
  get wildcard() {
    return wildcard()
  },
  get localhost() {
    return t('Проксирование локальных адресов не поддерживается')
  },
  get protocol() {
    return t('Нужен TCP или TCP и UDP вместе')
  },
  get unresolved() {
    return t('Не удалось однозначно определить приложение на этом Mac')
  },
  get default() {
    return t('Правило по умолчанию')
  },
  get loopback() {
    return t('Исключение для этого компьютера')
  },
}
export interface DetectedRules {
  client: RulePreview['source']
  rows: (Input | { skip: keyof typeof errors; harmless: boolean })[]
}
const all = (value: unknown) => typeof value === 'string' && ['', '*'].includes(value.trim())

// Browser-only demo. The desktop file picker and installed profiles both
// use the native parser, so the WebView never receives the original file.
function proxyBridge(json: string): (Input | Skipped)[] {
  const file = JSON.parse(json)
  const exported = Array.isArray(file)
  const rows: unknown = exported ? file : file?.ProxyRules
  if (!Array.isArray(rows) || rows.length > 512) throw Error()
  const allowed = exported
    ? ['processNames', 'enabled', 'targetHosts', 'targetPorts', 'protocol', 'action']
    : [
        'ProcessName',
        'IsEnabled',
        'TargetHosts',
        'TargetPorts',
        'Protocol',
        'Action',
        'TargetDomains',
        'LocalhostViaProxy',
        'ProxyConfigId',
        'Name',
      ]
  return rows.map((r): Input | Skipped => {
    if (!r || typeof r !== 'object' || Object.keys(r).some((k) => !allowed.includes(k))) return invalid
    // ProxyBridge 3 exports an array. Config files and .pbprofile wrap rules in ProxyRules.
    const apps = exported ? r.processNames : r.ProcessName
    const enabled = exported ? r.enabled : r.IsEnabled
    let protocol = exported ? r.protocol : r.Protocol
    const route = exported ? r.action : r.Action
    if (typeof apps !== 'string' || typeof enabled !== 'boolean') return invalid
    if (
      !all(exported ? r.targetHosts : r.TargetHosts) ||
      !all(exported ? r.targetPorts : r.TargetPorts) ||
      (r.TargetDomains !== undefined && !all(r.TargetDomains))
    )
      return filter
    if ((r.LocalhostViaProxy ?? file.LocalhostViaProxy ?? false) !== false)
      return { reason: errors.localhost }
    if (protocol !== 'BOTH' && protocol !== 'TCP') return { reason: errors.protocol }
    if (route !== 'DIRECT' && route !== 'PROXY') return action
    if (route === 'PROXY' && (r.ProxyConfigId !== undefined || file.ProxyConfigs !== undefined)) {
      if (!Number.isSafeInteger(r.ProxyConfigId) || !Array.isArray(file.ProxyConfigs)) return action
      const id =
        r.ProxyConfigId ||
        (file.ProxyConfigs.some((p: { Id: number }) => p.Id === file.DefaultProxyConfigId)
          ? file.DefaultProxyConfigId
          : file.ProxyConfigs[0]?.Id)
      if (!Number.isSafeInteger(id) || id < 1) return action
      const proxy = file.ProxyConfigs.filter(
        (p: unknown) => p && typeof p === 'object' && 'Id' in p && p.Id === id,
      )
      if (
        proxy.length !== 1 ||
        typeof proxy[0].Type !== 'string' ||
        !['socks5', 'http'].includes(proxy[0].Type.toLowerCase())
      )
        return action
      if (proxy[0].Type.toLowerCase() === 'http') protocol = 'TCP'
    }
    return { apps, enabled, protocol: protocol === 'TCP' ? 'tcp' : 'both', direct: route === 'DIRECT' }
  })
}

function proxifier(xml: string): (Input | Skipped)[] {
  if (/<!DOCTYPE|<!ENTITY|<\?xml-stylesheet|xmlns\s*[:=]/i.test(xml)) throw Error()
  const doc = new DOMParser().parseFromString(xml, 'application/xml')
  const root = doc.documentElement
  const lists = root.querySelectorAll(':scope > RuleList')
  if (
    root.tagName !== 'ProxifierProfile' ||
    doc.querySelector('parsererror') ||
    (root.getAttribute('platform') ?? 'Windows') !== 'Windows' ||
    lists.length !== 1 ||
    lists[0].childElementCount > 512
  )
    throw Error()
  const rows = [...lists[0].children]
  return rows.map((r, i): Input | Skipped => {
    const enabled = r.getAttribute('enabled')
    if (r.tagName !== 'Rule' || r.attributes.length !== 1 || (enabled !== 'true' && enabled !== 'false'))
      return invalid
    // Reject extra conditions (including an interface binding) and repeated fields.
    const fields = new Map<string, Element>()
    for (const field of r.children) {
      const key = field.tagName
      if (
        !['Applications', 'Targets', 'Ports', 'Action', 'Name'].includes(key) ||
        fields.has(key) ||
        field.childElementCount ||
        field.attributes.length !== Number(key === 'Action')
      )
        return invalid
      fields.set(key, field)
    }
    const value = (key: string) => fields.get(key)?.textContent?.trim() ?? ''
    const route = fields.get('Action')?.getAttribute('type')
    if (route !== 'Direct' && route !== 'Proxy') return action
    const direct = route === 'Direct'
    if (direct ? !!value('Action') : !/^\d+$/.test(value('Action'))) return invalid
    const apps = value('Applications')
    const hosts = value('Targets')
    if (!apps && all(value('Ports'))) {
      // The final catch-all and the built-in loopback exclusion do not select applications.
      if (all(hosts) && i === rows.length - 1) return { reason: errors.default, harmless: true }
      if (
        direct &&
        hosts &&
        hosts
          .split(';')
          .every((s) => ['localhost', '127.0.0.1', '::1', '%computername%'].includes(s.trim().toLowerCase()))
      )
        return { reason: errors.loopback, harmless: true }
    }
    if (!all(hosts) || !all(value('Ports'))) return filter
    return { apps, enabled: enabled === 'true', protocol: 'tcp', direct }
  })
}

export async function previewRules(file: File, config: Config, mode: Mode): Promise<RulePreview> {
  if (file.size > 1024 * 1024) throw Error()
  const data = new Uint8Array(await file.arrayBuffer())
  const encoding = data[0] === 255 && data[1] === 254 ? 'utf-16le' : 'utf-8'
  const text = new TextDecoder(encoding, { fatal: true }).decode(data).trim()
  const xml = text.startsWith('<')
  const rows = xml ? proxifier(text) : proxyBridge(text)
  return buildPreview(xml ? 'Proxifier' : 'ProxyBridge', rows, config, mode)
}

export function previewDetected(data: DetectedRules, config: Config, mode: Mode, mac = false) {
  const messages = mac
    ? {
        ...errors,
        wildcard: t('Нужен точный путь, имя процесса или идентификатор приложения без масок'),
        protocol: t('Этот протокол не поддерживается для выбранного прокси'),
      }
    : errors
  return buildPreview(
    data.client,
    data.rows.map((row) =>
      'skip' in row ? { reason: messages[row.skip] ?? invalid.reason, harmless: row.harmless } : row,
    ),
    config,
    mode,
    mac,
  )
}

function buildPreview(
  source: RulePreview['source'],
  rows: (Input | Skipped)[],
  config: Config,
  mode: Mode,
  mac = false,
): RulePreview {
  if (rows.length > 512) throw Error()
  const rules: Rule[] = []
  const skipped: string[] = []
  let review = false
  // Only reconcile flat, independent name rules. A filtered or path-based
  // exception could overlap a later rule, so keep the full review there.
  const independentNames =
    !mac && source === 'ProxyBridge' && rows.every((r) => 'apps' in r && !r.apps.includes('\\'))
  const conflicts = new Set<number>()
  let next = nextId(config.rules)
  let inputCount = 0
  rows.forEach((row, i) => {
    function skip(reason: string, harmless = false) {
      skipped.push('№' + (i + 1) + ' · ' + reason)
      if (!harmless) review = true
    }
    if ('reason' in row) return skip(row.reason, row.harmless)
    if (!['tcp', 'udp', 'both'].includes(row.protocol) || (!mac && row.protocol === 'udp'))
      return skip(errors.protocol)
    const parts = row.apps.split(mac || source === 'Proxifier' ? ';' : /[;,]/, 513)
    if (parts.length > 512) throw Error()
    const apps = parts.map((s) => s.trim()).filter(Boolean)
    inputCount += apps.length
    if (inputCount > 512) throw Error()
    // A delimiter inside quotes must not create an unrelated basename rule.
    if (!apps.length || apps.some((s) => s.includes('"') && !/^"[^"]+"$/.test(s))) return skip(wildcard())
    if (row.partial)
      skip(row.partial === 'unresolved' ? errors.unresolved : t('Часть имён задана маской'), !row.enabled)
    for (const app of apps) {
      const path = app.replace(/^"([^"]+)"$/, '$1')
      if (!mac && !/^(?:[a-z]:\\)?[\p{L}\d +()._\\-]+\.exe$/iu.test(path)) {
        skip(wildcard(), !row.enabled)
        continue
      }
      if (
        !mac &&
        /(?:^|\\)(?:system|svchost|services|lsass|wininit|csrss|smss|winlogon|proxifier|proxybridge|vpnui|hiddify)\.exe$/i.test(
          path,
        )
      ) {
        const alreadyRouted = config.rules.some(
          (r) => r.match === 'contains' || r.path.split('\\').at(-1)?.toLowerCase() === path.toLowerCase(),
        )
        skip(t('Служебное приложение'), !row.enabled || (independentNames && row.direct && !alreadyRouted))
        continue
      }
      const rule: Rule = {
        id: next,
        path,
        match: mac || path.includes('\\') ? 'exact' : 'name',
        ...(mac || row.protocol === 'tcp' ? { protocol: row.protocol } : {}),
        enabled: row.enabled,
        target: row.direct ? 'direct' : 'proxy',
      }
      if (mac && /(?:^|\/)(?:Proxifier\.app|Proxifier)(?:\/|$)/i.test(path)) {
        skip(t('Служебное приложение'), !row.enabled)
        continue
      }
      const same = config.rules.some(
        (r) =>
          (r.match ?? 'exact') === rule.match &&
          r.path.toLowerCase() === path.toLowerCase() &&
          r.enabled === rule.enabled &&
          r.target === rule.target &&
          r.protocol === rule.protocol,
      )
      if (same) {
        skip(t('Такое правило уже есть.'), true)
        continue
      }
      if (independentNames || mac) {
        const earlier = rules.find((r) => r.path.toLowerCase() === path.toLowerCase())
        if (earlier && earlier.protocol === rule.protocol && earlier.enabled === rule.enabled) {
          if (earlier.target === rule.target) skip(t('Повторяющееся правило'), true)
          else {
            conflicts.add(earlier.id)
            skip(t('Для приложения указаны разные выходы. Выбери один в окне импорта.'), true)
          }
          continue
        }
      }
      const reason = ruleError(rule, [...config.rules, ...rules], mode, mac)
      if (reason) skip(reason, !row.enabled)
      else if (next >= 0xffff_ffff) skip(t('Закончились номера правил'))
      else {
        rules.push(rule)
        next++
      }
    }
  })
  // An unsupported exception may precede a broader rule for the same application.
  if (review) for (const rule of rules) rule.enabled = false
  return { source, rules, skipped, review, conflicts: [...conflicts] }
}
