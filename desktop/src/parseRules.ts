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
  enabled: boolean
  tcp: boolean
  direct: boolean
}
type Skipped = { reason: string; harmless?: boolean }
export interface RuleSource {
  id: string
  client: RulePreview['source']
  kind: 'settings' | 'export' | 'profile' | 'installed'
  location: 'roaming' | 'local' | 'shared' | 'programs' | 'desktop' | 'documents' | 'downloads'
  count: number | null
  modified?: number | null
}
const invalid = { reason: 'Неизвестный формат правила' }
const filter = { reason: 'Есть ограничения по адресам, доменам или портам' }
const action = { reason: 'Действие или цепочка прокси не поддерживается' }
const wildcard = 'Нужно точное имя или полный путь к EXE без маски'
const errors = {
  invalid: invalid.reason,
  target: filter.reason,
  action: action.reason,
  wildcard,
  localhost: 'Проксирование локальных адресов не поддерживается',
  protocol: 'Нужен TCP или TCP и UDP вместе',
  default: 'Правило по умолчанию',
  loopback: 'Исключение для этого компьютера',
}
export interface DetectedRules {
  client: RulePreview['source']
  rows: (Input | { skip: keyof typeof errors; harmless: boolean })[]
}
const all = (value: unknown) => typeof value === 'string' && ['', '*'].includes(value.trim())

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
      ]
  return rows.map((r): Input | Skipped => {
    if (!r || typeof r !== 'object' || Object.keys(r).some((k) => !allowed.includes(k))) return invalid
    // ProxyBridge 3 exports an array. Config files and .pbprofile wrap rules in ProxyRules.
    const apps = exported ? r.processNames : r.ProcessName
    const enabled = exported ? r.enabled : r.IsEnabled
    const protocol = exported ? r.protocol : r.Protocol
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
      const proxy = file.ProxyConfigs.filter(
        (p: unknown) => p && typeof p === 'object' && 'Id' in p && p.Id === r.ProxyConfigId,
      )
      if (
        proxy.length !== 1 ||
        typeof proxy[0].Type !== 'string' ||
        !['socks5', 'http'].includes(proxy[0].Type.toLowerCase())
      )
        return action
    }
    return { apps, enabled, tcp: protocol === 'TCP', direct: route === 'DIRECT' }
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
    return { apps, enabled: enabled === 'true', tcp: true, direct }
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

export function previewDetected(data: DetectedRules, config: Config, mode: Mode) {
  return buildPreview(
    data.client,
    data.rows.map((row) =>
      'skip' in row ? { reason: errors[row.skip] ?? invalid.reason, harmless: row.harmless } : row,
    ),
    config,
    mode,
  )
}

function buildPreview(
  source: RulePreview['source'],
  rows: (Input | Skipped)[],
  config: Config,
  mode: Mode,
): RulePreview {
  if (rows.length > 512) throw Error()
  const rules: Rule[] = []
  const skipped: string[] = []
  let review = false
  // Only reconcile flat, independent name rules. A filtered or path-based
  // exception could overlap a later rule, so keep the full review there.
  const independentNames =
    source === 'ProxyBridge' && rows.every((r) => 'apps' in r && !r.apps.includes('\\'))
  const conflicts = new Set<number>()
  let next = nextId(config.rules)
  rows.forEach((row, i) => {
    function skip(reason: string, harmless = false) {
      skipped.push('№' + (i + 1) + ' · ' + reason)
      if (!harmless) review = true
    }
    if ('reason' in row) return skip(row.reason, row.harmless)
    const parts = row.apps.split(source === 'Proxifier' ? ';' : /[;,]/, 513)
    if (parts.length > 512) throw Error()
    const apps = parts.map((s) => s.trim()).filter(Boolean)
    if (rules.length + skipped.length + apps.length > 512) throw Error()
    // A delimiter inside quotes must not create an unrelated basename rule.
    if (!apps.length || apps.some((s) => s.includes('"') && !/^"[^"]+"$/.test(s))) return skip(wildcard)
    for (const app of apps) {
      const path = app.replace(/^"([^"]+)"$/, '$1')
      if (!/^(?:[a-z]:\\)?[\p{L}\d +()._\\-]+\.exe$/iu.test(path)) {
        skip(wildcard, !row.enabled)
        continue
      }
      if (
        /(?:^|\\)(?:system|svchost|services|lsass|wininit|csrss|smss|winlogon|proxifier|proxybridge|vpnui|hiddify)\.exe$/i.test(
          path,
        )
      ) {
        const alreadyRouted = config.rules.some(
          (r) => r.match === 'contains' || r.path.split('\\').at(-1)?.toLowerCase() === path.toLowerCase(),
        )
        skip('Служебное приложение', !row.enabled || (independentNames && row.direct && !alreadyRouted))
        continue
      }
      const rule: Rule = {
        id: next,
        path,
        match: path.includes('\\') ? 'exact' : 'name',
        ...(row.tcp ? { protocol: 'tcp' } : {}),
        enabled: row.enabled,
        target: row.direct ? 'direct' : 'proxy',
      }
      if (independentNames) {
        const earlier = rules.find((r) => r.path.toLowerCase() === path.toLowerCase())
        if (earlier && earlier.protocol === rule.protocol && earlier.enabled === rule.enabled) {
          if (earlier.target === rule.target) skip('Повторяющееся правило', true)
          else {
            conflicts.add(earlier.id)
            skip('Разные выходы для одного EXE. Выбери выход в окне импорта.', true)
          }
          continue
        }
      }
      const reason = ruleError(rule, [...config.rules, ...rules], mode)
      if (reason) skip(reason, !row.enabled)
      else if (next >= 0xffff_ffff) skip('Закончились номера правил')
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
