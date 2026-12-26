import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash, generateKeyPairSync, sign, verify } from 'node:crypto'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  truncateSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

const cli = fileURLToPath(new URL('./release.mjs', import.meta.url))
const tag = 'v1.2.3'
const win = 'WirePilot-1.2.3-windows-x64.exe'
const mac = 'WirePilot-1.2.3-macos-arm64.pkg'
const digest = (bytes) => createHash('sha256').update(bytes).digest('hex')
const encode = (key) => key.export({ type: 'pkcs8', format: 'der' }).toString('base64')

function fixture(t) {
  const cwd = mkdtempSync(join(tmpdir(), 'wirepilot-release-'))
  t.after(() => rmSync(cwd, { force: true, recursive: true }))
  const dir = join(cwd, 'build output')
  mkdirSync(dir)
  mkdirSync(join(cwd, 'desktop/src-tauri'), { recursive: true })
  const { publicKey, privateKey } = generateKeyPairSync('ed25519')
  const raw = Buffer.from(publicKey.export({ format: 'jwk' }).x, 'base64url')
  const key = encode(privateKey)
  const versions = { version: tag.slice(1) }
  const write = (name, data) => writeFileSync(join(cwd, 'desktop', name), data)
  const json = (name, data) => write(name, JSON.stringify(data))
  const cargo = 'name = "wirepilot-desktop"\nversion = "1.2.3"\n'
  json('package.json', versions)
  json('package-lock.json', { ...versions, packages: { '': versions } })
  json('src-tauri/tauri.conf.json', { ...versions, identifier: 'dev.wirepilot.desktop' })
  write('src-tauri/Cargo.toml', '[package]\n' + cargo + '[dependencies]\nversion = "8.0.0"\n')
  write(
    'src-tauri/Cargo.lock',
    'version = 4\n[[package]]\nname = "other"\nversion = "2.0.0"\n[[package]]\n' + cargo,
  )
  write('update-signing.sha256', digest(raw) + '\n')
  const file = (name) => join(dir, name)
  writeFileSync(file(win), Buffer.concat([Buffer.from('MZ'), Buffer.alloc(65537, 1)]))
  writeFileSync(file(mac), 'xar!sample')
  const read = (name) => readFileSync(file(name))

  function run(args, ok, secret) {
    // Never inherit a real signing key into a subprocess running these tests.
    const env = { PATH: process.env.PATH }
    if (process.platform === 'win32') env.SystemRoot = process.env.SystemRoot
    if (secret !== undefined) env.WIREPILOT_UPDATE_PRIVATE_KEY = secret
    const proc = spawnSync(process.execPath, [cli, ...args], {
      cwd,
      env,
      encoding: 'utf8',
      windowsHide: true,
    })
    assert.ok(!proc.error && proc.signal === null)
    assert.ok(!proc.stdout)
    assert.ok(![key, raw.toString('base64'), secret].some((v) => v && proc.stderr.includes(v)))
    assert.ok(!proc.stderr || /^[a-zA-Z0-9 .<>|-]+\r?\n$/.test(proc.stderr))
    assert.equal(proc.status, ok ? 0 : 1, ok ? args[0] + ' ' + proc.stderr.trim() : args[0])
    assert.equal(Boolean(proc.stderr), !ok)
  }
  const publish = () => run(['sign', tag, dir], true, key)
  const check = (ok) => run(['verify', tag, dir], ok)
  return { dir, key, publicKey, privateKey, raw, read, file, write, json, run, publish, check }
}

test('validate checks the tag and all six version fields, scoped to the right Cargo package', (t) => {
  const { run, json, write } = fixture(t)
  run(['validate', tag], true)
  for (const bad of ['1.2.3', 'v1.2.03', 'v1.2.3-beta', 'v1.2.3+build', 'v1.2.4', 'v1.2.3/extra'])
    run(['validate', bad], false)
  run(['validate', tag, 'extra'], false)
  for (const top of [true, false]) {
    json('package-lock.json', {
      version: top ? '9' : '1.2.3',
      packages: { '': { version: top ? '1.2.3' : '9' } },
    })
    run(['validate', tag], false)
  }
  json('package-lock.json', { version: '1.2.3', packages: { '': { version: '1.2.3' } } })
  for (const path of ['package.json', 'src-tauri/tauri.conf.json']) {
    json(path, { version: '2.0.0' })
    run(['validate', tag], false)
    json(path, { version: '1.2.3' })
  }
  const cargo = 'name = "wirepilot-desktop"\nversion = "1.2.3"\n'
  write(
    'src-tauri/Cargo.toml',
    '[package]\n' + cargo.replace('1.2.3', '2.0.0') + '[dependencies]\nversion="1.2.3"',
  )
  run(['validate', tag], false)
  write('src-tauri/Cargo.toml', '[package]\n' + cargo)
  for (const lock of [
    cargo.replace('1.2.3', '9.0.0'),
    cargo.replace('wirepilot-desktop', 'other'),
    cargo + '[[package]]\n' + cargo,
  ]) {
    write('src-tauri/Cargo.lock', '[[package]]\n' + lock)
    run(['validate', tag], false)
  }
})

test('signature covers the exact payload bytes and both release assets', (t) => {
  const { dir, key, file, read, run, raw, publicKey, publish, check } = fixture(t)
  publish()
  check(true)
  const doc = JSON.parse(read('update.json'))
  assert.deepEqual(Object.keys(doc), ['payload', 'signature', 'public_key'])
  for (const value of Object.values(doc)) assert.ok(Buffer.from(value, 'base64').toString('base64') === value)
  assert.ok(raw.equals(Buffer.from(doc.public_key, 'base64')))
  const payload = Buffer.from(doc.payload, 'base64')
  assert.ok(verify(null, payload, publicKey, Buffer.from(doc.signature, 'base64')))
  const asset = (name) => ({ sha256: digest(read(name)), size: read(name).length })
  assert.deepEqual(JSON.parse(payload), {
    schema: 1,
    product: 'dev.wirepilot.desktop',
    version: '1.2.3',
    windows: asset(win),
    macos: asset(mac),
  })
  const expected = [win, mac, 'update.json'].map((name) => digest(read(name)) + '  ' + name + '\n').join('')
  assert.ok(read('SHA256SUMS.txt').toString() === expected)
  run(['sign', tag, dir], false, key)
  writeFileSync(file('SHA256SUMS.txt'), 'invalid')
  check(false)
  writeFileSync(file('SHA256SUMS.txt'), expected)
  for (const name of [win, mac]) {
    const original = read(name)
    const changed = Buffer.from(original)
    changed[changed.length - 1] ^= 1
    writeFileSync(file(name), changed)
    check(false)
    writeFileSync(file(name), original)
  }
})

test('verify rejects invalid signatures, alternate keys, and noncanonical or signed wrong metadata', (t) => {
  const { publish, check, file, read, privateKey, write } = fixture(t)
  publish()
  const doc = JSON.parse(read('update.json'))
  const bytes = Buffer.from(doc.payload, 'base64')
  const wrong = Buffer.from(bytes.toString().replace('1.2.3', '1.2.4'))
  const other = generateKeyPairSync('ed25519')
  for (const change of [
    { extra: 'unexpected' },
    { signature: Buffer.alloc(64).toString('base64') },
    { public_key: doc.public_key.replace(/=+$/, '') },
    { payload: wrong.toString('base64'), signature: sign(null, wrong, privateKey).toString('base64') },
    {
      public_key: Buffer.from(other.publicKey.export({ format: 'jwk' }).x, 'base64url').toString('base64'),
      signature: sign(null, bytes, other.privateKey).toString('base64'),
    },
  ]) {
    writeFileSync(file('update.json'), JSON.stringify({ ...doc, ...change }) + '\n')
    writeFileSync(
      file('SHA256SUMS.txt'),
      [win, mac, 'update.json'].map((name) => digest(read(name)) + '  ' + name + '\n').join(''),
    )
    check(false)
  }
  write('update-signing.sha256', 'invalid')
  check(false)
})

test('sign rejects missing, malformed, non-Ed25519 or unpinned keys without disclosing them', (t) => {
  const { key, dir, file, run } = fixture(t)
  for (const bad of [
    undefined,
    'not-a-key',
    key + '!',
    encode(generateKeyPairSync('ed25519').privateKey),
    encode(generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).privateKey),
  ]) {
    run(['sign', tag, dir], false, bad)
    assert.ok(!existsSync(file('update.json')) && !existsSync(file('SHA256SUMS.txt')))
  }
})

test('sign rejects empty, oversized, malformed and missing installer files', (t) => {
  const { key, dir, file, run } = fixture(t)
  const reject = () => run(['sign', tag, dir], false, key)
  writeFileSync(file(mac), 'bad!')
  reject()
  writeFileSync(file(mac), 'xar!sample')
  writeFileSync(file(win), 'ZZ')
  reject()
  truncateSync(file(win), 0)
  reject()
  writeFileSync(file(win), 'MZ')
  truncateSync(file(win), 128 * 1024 * 1024 + 1)
  reject()
  rmSync(file(win))
  reject()
})

test('rejects a linked release directory and symlinked installer files', (t) => {
  const { key, dir, file, run } = fixture(t)
  if (process.platform === 'win32') {
    const alias = join(dir, '../parent-alias')
    symlinkSync(join(dir, '..'), alias, 'junction')
    run(['sign', tag, join(alias, 'build output')], false, key)
  }
  const link = join(dir, '../link')
  symlinkSync(dir, link, process.platform === 'win32' ? 'junction' : 'dir')
  run(['sign', tag, link], false, key)
  rmSync(file(win))
  writeFileSync(file('copy.exe'), 'MZsample')
  try {
    symlinkSync(file('copy.exe'), file(win), 'file')
  } catch (error) {
    if (process.platform !== 'win32' || error.code !== 'EPERM') throw error
    t.diagnostic('Creating file symlinks requires Developer Mode. Directory junction check passed.')
    return
  }
  run(['sign', tag, dir], false, key)
})
