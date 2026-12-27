// Check the index, including staged versions of partially edited files.
// Never echo a matched value, even on failure.
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'

const images = new Map([
  ['docs/overview.png', 'f7f138102e37d0e159ff8387a7e114341dd808a12abf71ecc038950a2d3d7cfc'],
  ['desktop/src-tauri/icons/icon.png', '32518f8529ad1ce992f049ab5642f43bf516033c828a27a9a76db70eb6ad914e'],
  ['desktop/src-tauri/icons/small.png', 'fcb92efa4ae70421347c78ea4c61e5adab79fc7433e1d3992b615c902dba0383'],
  ['desktop/src-tauri/icons/icon.ico', 'd42daebf5f873f09936459ae2a7ea4505496007c80c3cb64dd06162769d0818c'],
])
const patterns = [
  ['home directory', /(?:[a-z]:[\\/]+Users[\\/]+|\/(?:Users|home)\/)[^\\/\s"'\x60$]+[\\/]/i],
  ['private key', /-----BEGIN [\w ]*(?:PRIVATE KEY|CERTIFICATE)-----/],
  ['URL with credentials', /https?:\/\/[^/\s"']+:[^/\s"']+@/i],
  [
    'sensitive query',
    /https?:\/\/[^\s"'<>]*[?&](?:access_token|auth|token|key|secret|password)=[a-z0-9._~-]{12,}/i,
  ],
  ['personal email', /[\w.+-]+@(?:[\w-]+\.)+(?!(?:test|invalid|example|localhost)\b)[a-z]{2,}\b/i],
]
const validText =
  /\.(?:c|h|css|go|html|js|json|lock|md|mjs|plist|ps1|rs|sh|sha256|svg|swift|toml|tsx?|ya?ml)$|^(?:LICENSE|\.gitattributes|\.gitignore|desktop\/core\/go\.(?:mod|sum)|desktop\/installer\/windows\/WirePilot\.nsi|desktop\/openconnect\/macos\/postinstall)$/
const git = (args, input) => execFileSync('git', args, { input, maxBuffer: 64 * 1024 * 1024 })
const entries = git(['ls-files', '--stage', '-z', '--full-name', ':/']).toString().split('\0').filter(Boolean)
if (!entries.length) throw Error('Empty index')
let errors = 0
function reject(path, reason) {
  console.error(JSON.stringify(path), reason)
  errors++
}
const files = []
for (const entry of entries) {
  const [mode, hash, stage] = entry.slice(0, entry.indexOf('\t')).split(' ')
  const path = entry.slice(entry.indexOf('\t') + 1)
  if (
    /(^|\/)(?:\.local|private|secrets|profiles|subscriptions|artifacts|node_modules|target|dist|dist-preview|captures|lab)(?:\/|$)/i.test(path) ||
    /(?:^|\/)(?:config|settings|credentials|shared_preferences)\.json$|\.local\.(?:json|md)$/i.test(path)
  )
    reject(path, 'local data')
  else if (stage !== '0' || !/^100(?:644|755)$/.test(mode)) reject(path, 'unexpected index entry')
  else if (!validText.test(path) && !images.has(path)) reject(path, 'unreviewed file type')
  else files.push({ hash, path })
}

const blobs = git(['cat-file', '--batch'], files.map((f) => f.hash + '\n').join(''))
let offset = 0
for (const { hash, path } of files) {
  const newline = blobs.indexOf(10, offset)
  const [id, type, size] = blobs.toString('ascii', offset, newline).split(' ')
  if (id !== hash || type !== 'blob' || !/^\d+$/.test(size)) throw Error('Invalid git object')
  const data = blobs.subarray(newline + 1, newline + 1 + Number(size))
  offset = newline + 2 + Number(size)
  if (images.has(path)) {
    if (createHash('sha256').update(data).digest('hex') !== images.get(path))
      reject(path, 'review pixels and metadata before updating the checksum')
    continue
  }
  if (data.includes(0) || data.length > 1024 * 1024) {
    reject(path, 'binary or oversized source')
    continue
  }
  const lines = new TextDecoder('utf-8', { fatal: true }).decode(data).split('\n')
  for (const [i, line] of lines.entries()) {
    for (const [name, pattern] of patterns) {
      if (pattern.test(line)) reject(path + ':' + (i + 1), name)
    }
    if (
      path.startsWith('desktop/src/') &&
      /(?:https?|vless|vmess|trojan|ss|tuic|hysteria2):\/\/[\w[]/i.test(line) &&
      !line.includes('xmlns="http://www.w3.org/2000/svg"')
    )
      reject(path + ':' + (i + 1), 'embedded UI endpoint')
  }
}
console.log('Checked %d staged files, %d findings', entries.length, errors)
if (errors) process.exitCode = 1
