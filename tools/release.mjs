// Run from the checkout root. Only the signing job needs the private key.
import { execFileSync } from 'node:child_process'
import { createHash, createPrivateKey, createPublicKey, sign, verify } from 'node:crypto'
import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  readFileSync,
  readSync,
  writeFileSync,
} from 'node:fs'
import { join, resolve } from 'node:path'

const product = 'dev.wirepilot.desktop'
const pinPath = 'desktop/update-signing.sha256'
const maxInstaller = 128 * 1024 * 1024
const sha256 = (data) => createHash('sha256').update(data).digest('hex')

class ReleaseError extends Error {}
function requireValid(value, message) {
  if (!value) throw new ReleaseError(message)
}

// Read the package's own fields, ignoring dependency versions and the Cargo
// lockfile format version. Both manifests in this project use quoted strings.
function cargoVersion(file, heading) {
  let section
  const packages = []
  for (const line of readFileSync(file, 'utf8').split(/\r?\n/)) {
    if (/^\s*\[/.test(line)) {
      section = undefined
      if (line.split('#', 1)[0].trim() === heading) {
        section = {}
        packages.push(section)
      }
    } else if (section) {
      const field = /^\s*(name|version)\s*=\s*(["'])([^"']+)\2\s*(?:#.*)?$/.exec(line)
      if (field) {
        requireValid(!Object.hasOwn(section, field[1]), 'Duplicate Cargo package field')
        section[field[1]] = field[3]
      }
    }
  }
  const matches = packages.filter((p) => p.name === 'wirepilot-desktop')
  requireValid(matches.length === 1, 'Expected one wirepilot-desktop package')
  return matches[0].version
}

function validate(tag) {
  requireValid(/^v(?:0|[1-9]\d*)(?:\.(?:0|[1-9]\d*)){2}$/.test(tag), 'Expected a stable vX.Y.Z tag')
  const version = tag.slice(1)
  requireValid(version.split('.').map(Number).every(Number.isSafeInteger), 'Invalid release version')
  const json = (file) => JSON.parse(readFileSync(file, 'utf8'))
  const lock = json('desktop/package-lock.json')
  const versions = [
    json('desktop/package.json').version,
    lock.version,
    lock.packages?.['']?.version,
    json('desktop/src-tauri/tauri.conf.json').version,
    cargoVersion('desktop/src-tauri/Cargo.toml', '[package]'),
    cargoVersion('desktop/src-tauri/Cargo.lock', '[[package]]'),
  ]
  requireValid(
    versions.every((v) => v === version),
    'Release tag and desktop versions must match',
  )
  return version
}

function checkPaths(dir, paths) {
  requireValid(lstatSync(dir).isDirectory(), 'Expected a release directory')
  for (const file of paths) requireValid(lstatSync(file).isFile(), 'Expected regular files')
  if (process.platform !== 'win32') return
  // Node's lstat identifies symlinks and junctions but not every Windows
  // reparse tag. Pass data outside the command and keep secrets out of the child.
  const system = process.env.SystemRoot
  const check = `
    $ErrorActionPreference = 'Stop'
    foreach ($path in (ConvertFrom-Json $env:RELEASE_PATHS)) {
      while ($path) {
        if ([IO.File]::GetAttributes($path) -band [IO.FileAttributes]::ReparsePoint) { exit 1 }
        $path = [IO.Path]::GetDirectoryName($path)
      }
    }
  `
  execFileSync(
    join(system, 'System32/WindowsPowerShell/v1.0/powershell.exe'),
    ['-NoProfile', '-NonInteractive', '-Command', check],
    {
      env: { SystemRoot: system, RELEASE_PATHS: JSON.stringify(paths.map((file) => resolve(file))) },
      stdio: 'ignore',
      windowsHide: true,
      timeout: 15000,
    },
  )
}

function installer(path, magic) {
  const before = lstatSync(path, { bigint: true })
  const size = Number(before.size)
  requireValid(
    before.isFile() && size >= magic.length && size <= maxInstaller,
    'Invalid installer size or type',
  )
  const fd = openSync(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0))
  const unchanged = (stat) => {
    requireValid(
      stat.isFile() &&
        stat.dev === before.dev &&
        stat.ino === before.ino &&
        stat.size === before.size &&
        stat.mtimeNs === before.mtimeNs &&
        stat.ctimeNs === before.ctimeNs,
      'Installer changed during processing',
    )
  }
  try {
    unchanged(fstatSync(fd, { bigint: true }))
    const hash = createHash('sha256')
    const buffer = Buffer.allocUnsafe(64 * 1024)
    for (let offset = 0; offset < size; ) {
      const n = readSync(fd, buffer, 0, Math.min(buffer.length, size - offset))
      requireValid(n > 0, 'Truncated installer')
      if (!offset)
        requireValid(
          n >= magic.length && buffer.subarray(0, magic.length).equals(magic),
          'Wrong installer format',
        )
      hash.update(buffer.subarray(0, n))
      offset += n
    }
    unchanged(fstatSync(fd, { bigint: true }))
    unchanged(lstatSync(path, { bigint: true }))
    return { sha256: hash.digest('hex'), size }
  } finally {
    closeSync(fd)
  }
}

function decode(text, size) {
  requireValid(typeof text === 'string' && text.length > 0 && text.length <= 4096, 'Invalid base64 length')
  const bytes = Buffer.from(text, 'base64')
  requireValid(
    bytes.toString('base64') === text && (!size || bytes.length === size),
    'Invalid base64 encoding',
  )
  return bytes
}

function envelope(payload, signature, publicKey) {
  return Buffer.from(
    JSON.stringify({
      payload: payload.toString('base64'),
      signature: signature.toString('base64'),
      public_key: publicKey.toString('base64'),
    }) + '\n',
  )
}

function signedManifest(payload, pin) {
  const der = decode(process.env.WIREPILOT_UPDATE_PRIVATE_KEY?.trim())
  try {
    const key = createPrivateKey({ key: der, type: 'pkcs8', format: 'der' })
    requireValid(
      key.asymmetricKeyType === 'ed25519' && key.export({ type: 'pkcs8', format: 'der' }).equals(der),
      'Expected an Ed25519 PKCS8 key',
    )
    const raw = Buffer.from(createPublicKey(key).export({ format: 'jwk' }).x, 'base64url')
    requireValid(raw.length === 32 && sha256(raw) === pin, 'Signing key does not match the pinned key')
    return envelope(payload, sign(null, payload, key), raw)
  } finally {
    der.fill(0)
  }
}

function verifyManifest(bytes, expected, pin) {
  const doc = JSON.parse(bytes.toString('utf8'))
  const raw = decode(doc.public_key, 32)
  const payload = decode(doc.payload)
  const signature = decode(doc.signature, 64)
  requireValid(sha256(raw) === pin, 'Unexpected signing key')
  const key = createPublicKey({
    key: { kty: 'OKP', crv: 'Ed25519', x: raw.toString('base64url') },
    format: 'jwk',
  })
  requireValid(verify(null, payload, key, signature), 'Invalid update signature')
  // Exact bytes also reject duplicate fields, extra keys and noncanonical data.
  requireValid(
    payload.equals(expected) && bytes.equals(envelope(payload, signature, raw)),
    'Manifest does not match release',
  )
}

function main([command, tag, directory, ...extra]) {
  const signing = command === 'sign'
  requireValid(
    !extra.length &&
      (command === 'validate' ? directory === undefined : (signing || command === 'verify') && directory),
    'Expected validate <tag> or sign|verify <tag> <directory>',
  )
  const version = validate(tag)
  if (command === 'validate') return
  const dir = resolve(directory)
  const win = `WirePilot-${version}-windows-x64.exe`
  const mac = `WirePilot-${version}-macos-arm64.pkg`
  const manifest = join(dir, 'update.json')
  const sums = join(dir, 'SHA256SUMS.txt')
  const files = [pinPath, join(dir, win), join(dir, mac)]
  if (signing) {
    requireValid(
      ![manifest, sums].some((p) => lstatSync(p, { throwIfNoEntry: false })),
      'Release metadata already exists',
    )
  } else {
    files.push(manifest, sums)
  }
  checkPaths(dir, files)
  requireValid(lstatSync(pinPath).size <= 66, 'Invalid signer pin')
  const pin = readFileSync(pinPath, 'utf8').trim()
  requireValid(/^[0-9a-f]{64}$/.test(pin), 'Invalid signer pin')
  const windows = installer(join(dir, win), Buffer.from('MZ'))
  const macos = installer(join(dir, mac), Buffer.from('xar!'))
  const payload = Buffer.from(JSON.stringify({ schema: 1, product, version, windows, macos }))
  if (!signing)
    requireValid(lstatSync(manifest).size <= 4096 && lstatSync(sums).size <= 4096, 'Metadata too large')
  const bytes = signing ? signedManifest(payload, pin) : readFileSync(manifest)
  verifyManifest(bytes, payload, pin)
  const checksums = `${windows.sha256}  ${win}\n${macos.sha256}  ${mac}\n${sha256(bytes)}  update.json\n`
  if (signing) {
    writeFileSync(manifest, bytes, { flag: 'wx' })
    writeFileSync(sums, checksums, { flag: 'wx' })
  } else {
    requireValid(readFileSync(sums, 'utf8') === checksums, 'Release checksums do not match')
  }
}

try {
  main(process.argv.slice(2))
} catch (error) {
  console.error(error instanceof ReleaseError ? error.message : 'Release processing failed')
  process.exitCode = 1
}
