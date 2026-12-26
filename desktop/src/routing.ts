import type { Provider, ProviderOptions } from './model'

export interface Reply {
  engine_pid?: number
  auto_dns?: boolean
  engine_error?: { category: string; count: number }
  ok: boolean
  error?: string
  listeners?: { port: number; pid?: number }[]
  public_port?: number
  server_port?: number
  provider?: number
  source?: string
  selected?: number
  secure_dns?: boolean
  system_dns?: boolean
  suspended?: boolean
  dns_fallback?: boolean
  worker_pid?: number
  guarded?: boolean
  external?: boolean
  rules?: { id: number; enabled: boolean; profile_port?: number }[]
  latency_ms?: number
}
export interface Binding extends ProviderOptions {
  id: number
  port: number
  source?: string
  selected?: number
}

export function sameOptions(a: ProviderOptions, b: ProviderOptions) {
  return (
    (a.secureDns ?? false) === (b.secureDns ?? false) && (a.systemDns ?? false) === (b.systemDns ?? false)
  )
}

export function sameBinding(a?: Binding, b?: Binding) {
  if (!a || !b) return a === b
  return (
    a.port === b.port &&
    a.id === b.id &&
    a.source === b.source &&
    a.selected === b.selected &&
    sameOptions(a, b)
  )
}

export function hasNode(provider?: Provider): provider is Provider & { sourceId: string } {
  return !!provider?.sourceId && provider.selected >= 0 && provider.selected < (provider.servers ?? 0)
}

function endpoint(provider: Provider) {
  if (provider?.paused) throw Error('provider_paused')
  if (!hasNode(provider)) throw Error('missing_source')
  if (provider.secureDns && provider.systemDns) throw Error('invalid_profile')
  return {
    provider: provider.id,
    source: provider.sourceId,
    selected: provider.selected,
    ...(provider.secureDns ? { secure_dns: true } : {}),
    ...(provider.systemDns ? { system_dns: true } : {}),
  }
}

export function sameEndpoint(live: Binding, candidate: Provider) {
  return (
    live.id === candidate.id &&
    live.source === candidate.sourceId &&
    live.selected === candidate.selected &&
    sameOptions(live, candidate)
  )
}

export function requireOk(report: Reply) {
  if (!report.ok) throw Error(report.error)
  return report
}

export function binding(report: Reply, candidates: Provider[]) {
  const listeners = requireOk(report).listeners
  if (!Array.isArray(listeners) || report.server_port !== undefined) throw Error('mismatch')
  if (
    !listeners.length &&
    report.provider === undefined &&
    report.source === undefined &&
    report.selected === undefined &&
    !report.secure_dns &&
    !report.system_dns
  )
    return undefined
  const row = candidates.find((p) => p.id === report.provider)
  if (
    !hasNode(row) ||
    row.sourceId !== report.source ||
    row.selected !== report.selected ||
    (row.secureDns ?? false) !== (report.secure_dns ?? false) ||
    (row.systemDns ?? false) !== (report.system_dns ?? false) ||
    listeners.length !== 1 ||
    !Number.isSafeInteger(listeners[0].pid) ||
    (listeners[0].pid ?? 0) <= 0 ||
    !Number.isInteger(listeners[0].port) ||
    listeners[0].port < 1024 ||
    listeners[0].port > 65535
  )
    throw Error('mismatch')
  return {
    id: row.id,
    port: listeners[0].port,
    source: report.source,
    selected: report.selected,
    ...(report.secure_dns ? { secureDns: true } : {}),
    ...(report.system_dns ? { systemDns: true } : {}),
  }
}

type Send = (command: object) => Promise<Reply>

// Status reports contain a cumulative counter, omitted when it hasn't
// changed. A new process or a long gap starts a fresh observation window.
export class ProbeWindow {
  private pid?: number
  private count = 0
  private sample = 0
  private previous?: number
  private lastCheck = 0

  checked() {
    this.lastCheck = Date.now()
    this.previous = undefined
  }

  observe(report: Reply) {
    const now = Date.now()
    const pid = report.engine_pid ?? report.listeners?.[0]?.pid
    const value = report.engine_error?.count
    const newWorker = !pid || pid !== this.pid
    const reset =
      newWorker ||
      now - this.sample > 20_000 ||
      now < this.sample ||
      (value !== undefined && value < this.count)
    this.pid = pid
    this.sample = now
    if (reset) {
      this.count = value ?? (newWorker ? 0 : this.count)
      this.previous = undefined
      return false
    }
    if (value === undefined || !Number.isSafeInteger(value) || value <= this.count) return false
    const burst = value - this.count >= 2 || (this.previous !== undefined && now - this.previous <= 20_000)
    this.count = value
    this.previous = now
    return burst && now - this.lastCheck >= 45_000
  }
}

// A snapshot may race another binder. Only retry a failed *start* with no
// surviving worker. A replace must never silently change the published port.
export async function startListener(
  send: Send,
  choose: (skip: number[]) => Promise<number>,
  first: Provider,
  reserved: number[] = [],
) {
  const skipped = [...reserved]
  for (let attempt = 0; attempt < 8; attempt++) {
    const port = await choose(skipped)
    if (skipped.includes(port)) throw Error('ports_unavailable')
    const report = await send({ op: 'start', port, ...endpoint(first) })
    if (
      !report.ok &&
      ['port_in_use', 'port_busy', 'start_failed'].includes(report.error ?? '') &&
      report.listeners?.length === 0
    ) {
      skipped.push(port)
      continue
    }
    const live = binding(report, [first])
    if (live?.port !== port) throw Error('mismatch')
    return live
  }
  throw Error('ports_unavailable')
}

// Check the actual route, not just the presence of a TCP listener. Keep
// local diagnostic or control-plane errors out of the provider failover path.
export async function checkRoute(
  send: Send,
  list: Provider[],
  active: Binding,
  onBound?: (live: Binding) => void,
  manualChange = false,
) {
  let live = active
  let failure: string | undefined
  let probeFailure: string | undefined
  for (const candidate of list) {
    const args = { port: active.port, ...endpoint(candidate) }
    let replaced: Reply | undefined
    if (!sameEndpoint(live, candidate)) {
      try {
        const report = await send({ op: 'replace', ...args })
        const confirmed = binding(report, [candidate])
        if (confirmed?.port !== active.port) throw Error('mismatch')
        replaced = report
        live = confirmed
      } catch (e) {
        // Candidate checks run outside the active listener. A rejected
        // manual selection must not commit the edit or switch to a third
        // provider. Automatic failover can advance to the next reserve.
        const code = e instanceof Error ? e.message : String(e)
        if (
          manualChange ||
          !['candidate_dns', 'candidate_timeout', 'candidate_rejected', 'candidate_failed'].includes(code)
        )
          throw e
        failure = code
        continue
      }
    }
    manualChange = false
    // A replacement may succeed even if the subsequent observer is busy.
    onBound?.(live)
    try {
      // The desktop backend can verify the candidate in the same process
      // it promotes. Never repeat the HTTPS request for a confirmed switch.
      const report = replaced?.latency_ms !== undefined
        ? replaced
        : requireOk(await send({ op: 'probe', ...args }))
      if (report.suspended) throw Error('held')
      const ms = report.latency_ms
      if (ms === undefined || !Number.isFinite(ms) || ms < 1) throw Error('mismatch')
      return { live, ms }
    } catch (e) {
      const error = e instanceof Error ? e.message : String(e)
      if (!['probe_dns', 'probe_rejected', 'probe_failed', 'probe_timeout'].includes(error)) throw e
      failure = error
      probeFailure = error
    }
  }
  return {
    live,
    ms: null,
    ...(failure ? { failure } : {}),
    ...(probeFailure && probeFailure !== failure ? { probeFailure } : {}),
  }
}
