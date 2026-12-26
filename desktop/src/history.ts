export interface Socket {
  pid: number
  path: string
  local: string
  localPort: number
  remote: string
  remotePort: number
  network: 'loopback' | 'cisco' | 'openconnect' | 'other' | 'unknown'
  state: 'established' | 'connecting'
}

export type Seen = Socket & { key: string; time: number; present: boolean }

// A snapshot says nothing about sockets shorter than a poll interval. Remember
// the last observation, never synthesize an open/close event or an exit IP.
export function mergeHistory(previous: Seen[], snapshot: Socket[], time: number) {
  const prior = new Map(previous.map((r) => [r.key, r]))
  const next = new Map<string, Seen>()
  for (const s of snapshot) {
    // Untracked sockets beyond the cap would otherwise be detected as "new"
    // on every poll and rotate the visible list even for a stable table.
    if (next.size === 500) break
    const key = [s.pid, s.local, s.localPort, s.remote, s.remotePort, s.path].join('|')
    const old = prior.get(key)
    next.set(key, { ...s, key, time: old?.present && old.state === s.state ? old.time : time, present: true })
  }
  for (const [key, r] of prior) if (!next.has(key)) next.set(key, r.present ? { ...r, present: false } : r)
  return [...next.values()].sort((a, b) => b.time - a.time).slice(0, 500)
}
