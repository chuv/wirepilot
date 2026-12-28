export interface Socket {
  protocol?: 'tcp' | 'udp'
  pid: number
  path: string
  local: string
  localPort: number
  remote: string
  remotePort: number
  network: 'loopback' | 'cisco' | 'openconnect' | 'other' | 'unknown'
  state: 'established' | 'connecting' | 'bound' | 'connected' | 'relayed'
}

export type Seen = Socket & { key: string; time: number; present: boolean }

// Some Windows proxy rules identify only a name or substring. Never use
// their labels as executable paths in the rule editor.
export const ruleLabel = (s: Socket) =>
  s.state === 'relayed' && !s.path.startsWith('/') && !/^[a-z]:\\/i.test(s.path)

// Multiple processes can share an executable. A filename alone would merge
// unrelated helpers (e.g. Update.exe) and give them the wrong rule editor.
export function groupConnections<T extends Seen>(rows: T[]) {
  const groups = new Map<string, { key: string; rows: T[]; present: number }>()
  for (const row of rows) {
    // macOS snapshots already resolve nested helpers to the outer .app.
    const key = row.path.startsWith('/') ? row.path : row.path.toLowerCase()
    let group = groups.get(key)
    if (!group) {
      group = { key, rows: [], present: 0 }
      groups.set(key, group)
    }
    group.rows.push(row)
    if (row.present) group.present++
  }
  return [...groups.values()]
}

// Give each app and protocol a turn before filling the remaining slots.
// Otherwise one busy browser can hide the app the user wants to route.
function* interleave(snapshot: Socket[]) {
  const queues = new Map<string, Socket[]>()
  for (const row of snapshot) {
    const source = row.state === 'relayed' ? 'relay' : (row.protocol ?? 'tcp')
    const key = source + '|' + (row.path.startsWith('/') ? row.path : row.path.toLowerCase())
    const queue = queues.get(key)
    if (queue) queue.push(row)
    else queues.set(key, [row])
  }
  for (let i = 0; queues.size; i++) {
    for (const [key, queue] of queues) {
      yield queue[i]
      if (i + 1 === queue.length) queues.delete(key)
    }
  }
}

// A snapshot says nothing about sockets shorter than a poll interval. Remember
// the last observation, never synthesize an open/close event or an exit IP.
export function mergeHistory(previous: Seen[], snapshot: Socket[], time: number) {
  const prior = new Map(previous.map((r) => [r.key, r]))
  const next = new Map<string, Seen>()
  for (const s of snapshot.length > 500 ? interleave(snapshot) : snapshot) {
    // Untracked sockets beyond the cap would otherwise be detected as "new"
    // on every poll and rotate the visible list even for a stable table.
    if (next.size === 500) break
    const key = [s.protocol ?? 'tcp', s.pid, s.local, s.localPort, s.remote, s.remotePort, s.path].join('|')
    const old = prior.get(key)
    next.set(key, { ...s, key, time: old?.present && old.state === s.state ? old.time : time, present: true })
  }
  for (const [key, r] of prior) {
    if (next.size === 500) break
    if (!next.has(key)) next.set(key, r.present ? { ...r, present: false } : r)
  }
  return [...next.values()].sort((a, b) => b.time - a.time)
}
