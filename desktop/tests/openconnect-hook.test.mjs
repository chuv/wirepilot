import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { Script } from 'node:vm'

const hook = new Script(readFileSync(new URL('../openconnect/vpnc-script-win.js', import.meta.url), 'utf8'))
const profile = {
  reason: 'connect',
  SystemRoot: 'C:\\Synthetic Windows',
  TUNDEV: 'WirePilot-VPN-0123456789abcdef',
  VPNGATEWAY: '198.51.100.11',
  INTERNAL_IP4_ADDRESS: '192.0.2.17',
  INTERNAL_IP4_MTU: '1390',
  INTERNAL_IP4_DNS: '10.1.1.53  10.2.2.53',
  CISCO_SPLIT_INC: '2',
  CISCO_SPLIT_INC_0_ADDR: '10.0.0.0',
  CISCO_SPLIT_INC_0_MASKLEN: '8',
  CISCO_SPLIT_INC_1_ADDR: '203.0.113.12',
  CISCO_SPLIT_INC_1_MASKLEN: '32',
}

// Neither the real process environment nor a native shell is exposed to the hook.
function run(overrides = {}, failAt = -1) {
  const env = { ...profile, ...overrides }
  const calls = []
  const quit = Symbol()
  let status = 0
  const WScript = {
    CreateObject(name) {
      assert.equal(name, 'WScript.Shell')
      return {
        Environment(scope) {
          assert.equal(scope, 'Process')
          return (key) => (Object.hasOwn(env, key) ? env[key] : '')
        },
        Run(command, style, wait) {
          assert.equal(style, 0)
          assert.equal(wait, true)
          calls.push(command)
          return calls.length === failAt ? 1 : 0
        },
      }
    },
    Quit(code) {
      status = code
      throw quit
    },
  }
  try {
    hook.runInNewContext(
      { WScript },
      { timeout: 1000, contextCodeGeneration: { strings: false, wasm: false } },
    )
  } catch (error) {
    if (error !== quit) throw error
  }
  return { status, calls }
}

const expected = [
  'set subinterface WirePilot-VPN-0123456789abcdef mtu=1390 store=active',
  'set address name=WirePilot-VPN-0123456789abcdef source=static address=192.0.2.17 mask=255.255.255.255 gateway=none store=active',
  'add route prefix=10.0.0.0/8 interface=WirePilot-VPN-0123456789abcdef store=active',
  'add route prefix=203.0.113.12/32 interface=WirePilot-VPN-0123456789abcdef store=active',
  'add dnsservers name=WirePilot-VPN-0123456789abcdef address=10.1.1.53 validate=no',
  'add dnsservers name=WirePilot-VPN-0123456789abcdef address=10.2.2.53 validate=no',
].map((args) => '"C:\\Synthetic Windows\\System32\\netsh.exe" interface ipv4 ' + args)

test('only the named tunnel receives IPv4, split routes and DNS, with no default gateway or LAN edits', () => {
  assert.deepEqual(run({ TUNIDX: '77', CISCO_BANNER: 'ignore %PATH%', INTERNAL_IP4_NBNS: '192.0.2.99' }), {
    status: 0,
    calls: expected,
  })
  const masked = run({ INTERNAL_IP4_NETMASK: '255.255.255.0', INTERNAL_IP4_NETMASKLEN: '24' })
  assert.equal(masked.status, 0)
  assert.equal(masked.calls[1], expected[1].replace('mask=255.255.255.255', 'mask=255.255.255.0'))
})

test('non-connect events cannot remove routes or reset DNS on any adapter', () => {
  for (const reason of ['pre-init', 'disconnect', 'reconnect', '', 'other']) {
    assert.deepEqual(run({ reason, TUNDEV: 'Ethernet', INTERNAL_IP4_ADDRESS: '' }), { status: 0, calls: [] })
  }
})

test('VPN DNS may be on-link, in a split network, or behind an explicit host route', () => {
  const { status, calls } = run({
    INTERNAL_IP4_NETMASK: '255.255.255.0',
    INTERNAL_IP4_DNS: '192.0.2.53 10.1.1.53 203.0.113.12',
    CISCO_SPLIT_INC_0_MASK: '255.0.0.0',
    CISCO_SPLIT_INC_1_MASK: '255.255.255.255',
  })
  assert.equal(status, 0)
  assert.equal(calls.length, 7)
  assert.match(calls[4], /address=192\.0\.2\.53 /)
  assert.match(calls[5], /address=10\.1\.1\.53 /)
  assert.match(calls[6], /address=203\.0\.113\.12 /)
})

test('invalid or unsupported policies are rejected before the first change', () => {
  for (const invalid of [
    { TUNDEV: 'Ethernet' },
    { TUNDEV: 'WirePilot-VPN-0123456789abcdef & marker' },
    { SystemRoot: 'C:\\Synthetic" marker' },
    { SystemRoot: '\\\\host.invalid\\share' },
    { INTERNAL_IP6_ADDRESS: '2001:db8::1' },
    { INTERNAL_IP6_NETMASK: '2001:db8::/64' },
    { CISCO_SPLIT_EXC: '1' },
    { CISCO_IPV6_SPLIT_INC: '1' },
    { CISCO_IPV6_SPLIT_EXC: '1' },
    { CISCO_SPLIT_INC: '' },
    { CISCO_SPLIT_INC: '0' },
    { CISCO_SPLIT_INC: '3' },
    { CISCO_SPLIT_INC: '129' },
    { CISCO_SPLIT_INC_0_ADDR: '0.0.0.0', CISCO_SPLIT_INC_0_MASKLEN: '0' },
    { CISCO_SPLIT_INC_0_ADDR: '0.0.0.0', CISCO_SPLIT_INC_0_MASKLEN: '1' },
    { CISCO_SPLIT_INC_1_MASKLEN: '33' },
    { CISCO_SPLIT_INC_1_MASKLEN: '24' },
    { CISCO_SPLIT_INC_1_MASK: '255.255.255.0' },
    { CISCO_SPLIT_INC_0_ADDR: '10.1.1.53' },
    { CISCO_SPLIT_INC_1_MASKLEN: '32 & marker' },
    { CISCO_SPLIT_INC_1_ADDR: '203.0.113.12%PATH%' },
    { CISCO_SPLIT_INC_1_ADDR: '198.51.100.0', CISCO_SPLIT_INC_1_MASKLEN: '24' },
    { CISCO_SPLIT_INC_1_ADDR: profile.VPNGATEWAY },
    { VPNGATEWAY: profile.INTERNAL_IP4_ADDRESS },
    { VPNGATEWAY: '192.0.2.33', INTERNAL_IP4_NETMASK: '255.255.255.0', INTERNAL_IP4_NETMASKLEN: '24' },
    { VPNGATEWAY: '192.0.2.33', INTERNAL_IP4_NETMASK: '255.255.255.0' },
    { VPNGATEWAY: 'edge.example.test' },
    { INTERNAL_IP4_ADDRESS: '192.0.2.17" marker' },
    { INTERNAL_IP4_ADDRESS: '0.0.0.0' },
    { INTERNAL_IP4_NETMASK: '255.255.255.0 extra' },
    { INTERNAL_IP4_NETMASK: '255.255.255.0', INTERNAL_IP4_NETMASKLEN: '32' },
    { INTERNAL_IP4_NETMASK: '255.0.255.0' },
    { INTERNAL_IP4_NETMASK: '0.0.0.0' },
    { INTERNAL_IP4_NETMASK: '128.0.0.0' },
    { INTERNAL_IP4_DNS: '' },
    { INTERNAL_IP4_DNS: '10.1.1.53 198.51.100.53' },
    { INTERNAL_IP4_DNS: '203.0.113.13' },
    { INTERNAL_IP4_DNS: '127.0.0.1' },
    { INTERNAL_IP4_DNS: profile.INTERNAL_IP4_ADDRESS },
    { INTERNAL_IP4_DNS: '10.1.1.53 10.1.1.54 10.1.1.55 10.1.1.56' },
    { INTERNAL_IP4_DNS: '10.1.1.53 10.1.1.256' },
    { INTERNAL_IP4_DNS: '10.1.1.53 010.1.1.54' },
    { INTERNAL_IP4_DNS: '10.1.1.53 2001:db8::1' },
    { INTERNAL_IP4_DNS: '10.1.1.53\nmarker' },
    { INTERNAL_IP4_MTU: '575' },
    { INTERNAL_IP4_MTU: '65536' },
    { INTERNAL_IP4_MTU: '1390|marker' },
  ]) {
    assert.deepEqual(run(invalid), { status: 1, calls: [] }, JSON.stringify(invalid))
  }
})

test('any failed operation aborts the remaining sequence, including DNS setup', () => {
  for (let i = 1; i <= expected.length; i++) {
    assert.deepEqual(run({}, i), { status: 1, calls: expected.slice(0, i) })
  }
})
