// Check the index, including staged versions of partially edited files.
// Never echo a matched value, even on failure.
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'

const images = new Map([
  ['docs/overview.png', 'fb244226eb2e529c3f33cbf8c87d01578a12a0f2c8cdbccf43c98aeffbcada90'],
  ['desktop/src-tauri/icons/icon.png', 'c13ffb7361116771187743a1729366b5f4083eef10a7f187b5c6027b2bf2d3f9'],
  ['desktop/src-tauri/icons/icon.ico', '4f47e3ac12744513a507a98c8f37fe69be17ff1f8df650dc635bf36c52fa34d7'],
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
