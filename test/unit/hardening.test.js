import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'fs'
import path from 'path'
import { parseArgs, isPrivateAddress, assertSshUser, assertDeviceName } from '../../lib/utils.js'
import { safeFilename } from '../../lib/share.js'
import { makeTempHome, removeTempHome, runHoleAsync } from '../helpers.js'

test('isPrivateAddress covers every spelling of a private address', () => {
  for (const ip of [
    '127.0.0.1', '10.1.2.3', '172.16.0.1', '192.168.1.1', '169.254.169.254', '0.0.0.0', '100.64.0.1',
    '::1', '0:0:0:0:0:0:0:1', '::', '0:0:0:0:0:ffff:7f00:1', '0000:0000:0000:0000:0000:ffff:0a00:0001', '::ffff:127.0.0.1', '::ffff:7f00:1', '::ffff:a00:1',
    'fe80::1', 'febf::1', 'fc00::1', 'fd12::1', '64:ff9b::7f00:1', '2002:7f00:1::', '', 'localhost', null
  ]) assert.equal(isPrivateAddress(ip), true, String(ip))
  for (const ip of ['1.1.1.1', '100.63.255.255', '172.32.0.1', '2606:4700:4700::1111', '::ffff:1.1.1.1']) {
    assert.equal(isPrivateAddress(ip), false, ip)
  }
})

test('SSH users and device names cannot be options, paths or prototype keys', () => {
  for (const user of ['alice', 'deploy_1', 'a.b-c', 'user@corp', 'CORP\\bob', 'svc$']) assert.equal(assertSshUser(user), user)
  for (const user of ['-oProxyCommand=id', '', 'a b', 'a;b', 'a\nb', undefined, 'x'.repeat(200)]) {
    assert.throws(() => assertSshUser(user), /Invalid SSH user/, String(user))
  }
  for (const name of ['my-server', 'pc.lan', 'A1_b']) assert.equal(assertDeviceName(name), name)
  for (const name of ['__proto__', '-x', '../x', 'a/b', 'a b', '', 'x'.repeat(65)]) {
    assert.throws(() => assertDeviceName(name), /Device name/, name)
  }
})

test('parseArgs leaves everything after -- to the remote command', () => {
  assert.deepEqual(parseArgs(['srv', '--relay', 'h:1', '--', '-oProxyCommand=id', '--user', 'x']), {
    flags: { relay: 'h:1' },
    positional: ['srv']
  })
})

test('safeFilename keeps only a plain file name', () => {
  assert.equal(safeFilename('report.pdf'), 'report.pdf')
  assert.equal(safeFilename('../../.ssh/authorized_keys'), 'authorized_keys')
  assert.equal(safeFilename('/etc/passwd'), 'passwd')
  assert.equal(safeFilename('..\\..\\evil.bat'), 'evil.bat')
  for (const bad of ['..', '.', '', 'dir/', 'a\nb', 42, undefined, 'x'.repeat(300)]) assert.equal(safeFilename(bad), null, String(bad))
})

test('registry refuses hostile names and users, and state files are private', async () => {
  const home = makeTempHome('hole-hardening-')
  const key = 'ab'.repeat(32)
  try {
    await runHoleAsync(home, ['add', 'box', key, '--user', 'alice'])
    for (const args of [['add', '__proto__', key], ['add', 'box2', key, '--user', '-oProxyCommand=id'], ['acl', 'add', '__proto__', key]]) {
      await runHoleAsync(home, args, { expectCode: 1 })
    }
    assert.deepEqual(Object.keys(JSON.parse(fs.readFileSync(path.join(home, '.hole', 'devices.json'), 'utf8'))), ['box'])
    assert.equal(fs.statSync(path.join(home, '.hole')).mode & 0o777, 0o700)
    assert.equal(fs.statSync(path.join(home, '.hole', 'devices.json')).mode & 0o777, 0o600)
    await runHoleAsync(home, ['ssh', 'constructor'], { expectCode: 1 })
  } finally {
    removeTempHome(home)
  }
})

test('an existing world-readable ~/.hole is tightened on first use', async () => {
  const home = makeTempHome('hole-hardening-modes-')
  try {
    fs.mkdirSync(path.join(home, '.hole'), { mode: 0o755 })
    fs.chmodSync(path.join(home, '.hole'), 0o755)
    await runHoleAsync(home, ['status'])
    assert.equal(fs.statSync(path.join(home, '.hole')).mode & 0o777, 0o700)
  } finally {
    removeTempHome(home)
  }
})

test('a damaged ACL stops the agent instead of opening it', async () => {
  const home = makeTempHome('hole-hardening-acl-')
  try {
    fs.mkdirSync(path.join(home, '.hole'))
    for (const content of ['{ not json', '[]', '{"laptop":"short"}']) {
      fs.writeFileSync(path.join(home, '.hole', 'acl.json'), content)
      const out = await runHoleAsync(home, ['up'], { expectCode: 1, timeoutMs: 20000 })
      assert.match(out, /not a valid ACL/, content)
    }
  } finally {
    removeTempHome(home)
  }
})

test('a proxy-only grant opens the exit to that key and closes nothing else', async () => {
  const { aclCheck, aclHasProxyClient } = await import('../../lib/acl.js')
  const paired = Buffer.alloc(32, 5)
  const other  = Buffer.alloc(32, 6)
  const acl = { 'paired-05050505': { key: paired.toString('hex'), services: ['proxy'] } }

  assert.equal(aclCheck(acl, paired, 'proxy', { closedWhenEmpty: true }), true)
  assert.equal(aclCheck(acl, other, 'proxy', { closedWhenEmpty: true }), false)
  assert.equal(aclCheck(acl, other, 'ssh'), true, 'pairing a browse-through device must not lock others out of SSH')
  assert.equal(aclCheck(acl, other, 'web'), true)
  assert.equal(aclHasProxyClient(acl), true)
  assert.equal(aclHasProxyClient({}), false)
  assert.equal(aclHasProxyClient({ friend: { key: other.toString('hex'), services: ['web'] } }), false)

  const mixed = { ...acl, friend: { key: other.toString('hex'), services: ['web'] } }
  assert.equal(aclCheck(mixed, paired, 'ssh'), false, 'once anyone is listed for an ordinary service, the rest are closed')
  assert.equal(aclCheck(mixed, other, 'web'), true)
  assert.equal(aclCheck(mixed, other, 'proxy', { closedWhenEmpty: true }), false)
})

test('parseProxyRequest reads CONNECT and plain HTTP proxy requests', async () => {
  const { parseProxyRequest } = await import('../../lib/http-proxy.js')
  assert.equal(parseProxyRequest(Buffer.from('CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n')), null)

  const tunnel = parseProxyRequest(Buffer.from('CONNECT example.com:8443 HTTP/1.1\r\nHost: x\r\n\r\nTLS'))
  assert.deepEqual([tunnel.connect, tunnel.host, tunnel.port, tunnel.length], [true, 'example.com', 8443, 46])
  assert.equal(parseProxyRequest(Buffer.from('CONNECT [2001:db8::1]:443 HTTP/1.1\r\n\r\n')).host, '2001:db8::1')

  const plain = parseProxyRequest(Buffer.from('GET http://example.com:8080/a?b=1 HTTP/1.1\r\nHost: example.com:8080\r\nProxy-Authorization: Basic c2VjcmV0\r\nProxy-Connection: keep-alive\r\nAccept: */*\r\n\r\n'))
  assert.deepEqual([plain.connect, plain.host, plain.port], [false, 'example.com', 8080])
  assert.equal(plain.head.toString(), 'GET /a?b=1 HTTP/1.1\r\nHost: example.com:8080\r\nAccept: */*\r\nConnection: close\r\n\r\n')
  assert.equal(parseProxyRequest(Buffer.from('GET http://example.com HTTP/1.1\r\n\r\n')).head.toString().startsWith('GET / HTTP/1.1'), true)

  for (const bad of ['GET /local HTTP/1.1', 'GET https://example.com/ HTTP/1.1', 'CONNECT example.com:99999 HTTP/1.1', 'CONNECT user@example.com:443 HTTP/1.1', 'garbage']) {
    assert.throws(() => parseProxyRequest(Buffer.from(`${bad}\r\n\r\n`)), bad)
  }
  assert.throws(() => parseProxyRequest(Buffer.alloc(17 * 1024, 65)))

  const post = (headers) => parseProxyRequest(Buffer.from(`POST http://example.com/ HTTP/1.1\r\n${headers}\r\n\r\n`))
  assert.equal(plain.bodyLength, 0)
  assert.equal(post('Content-Length: 12').bodyLength, 12)
  for (const framing of ['Transfer-Encoding: chunked', 'Content-Length: 1\r\nContent-Length: 2', 'Content-Length: -1', 'Content-Length: 1, 2', 'X-A: b\r\n folded']) {
    assert.throws(() => post(framing), framing)
  }
})

test('forwards and service arguments with shell or unit syntax are refused', async () => {
  const home = makeTempHome('hole-hardening-args-')
  try {
    for (const forward of ['ssh:22', 'proxy:1080', 'web:99999', 'a b:80', 'web:$(id):80', 'web;id:80']) {
      await runHoleAsync(home, ['up', '--forward', forward], { expectCode: 1, timeoutMs: 20000 })
    }
    const out = await runHoleAsync(home, ['install-service', '--name', 'pc;reboot'], { expectCode: 1, timeoutMs: 20000 })
    assert.match(out, /Refusing to install/)
    await runHoleAsync(home, ['add', 'box', 'ab'.repeat(32), '--relay', 'h$(id):1'], { expectCode: 1 })
  } finally {
    removeTempHome(home)
  }
})

test('invite and share codes carry five words and derive distinct keys', async () => {
  const { createInviteCode, isInviteCode, codeSeed } = await import('../../lib/invite.js')
  const code = createInviteCode()
  assert.match(code, /^([a-z]+-){5}\d{4}$/)
  assert.equal(isInviteCode(code), true)
  assert.notDeepEqual(codeSeed('invite', code), codeSeed('share', code))
  assert.deepEqual(codeSeed('invite', code), codeSeed('invite', code))
})

test('aclCheck matches a key per service and keeps the proxy closed when empty', async () => {
  const { aclCheck } = await import('../../lib/acl.js')
  const laptop = Buffer.alloc(32, 1)
  const friend = Buffer.alloc(32, 2)
  const acl = { laptop: laptop.toString('hex'), friend: { key: friend.toString('hex').toUpperCase(), services: ['web'] } }

  assert.equal(aclCheck(acl, laptop, 'ssh'), true)
  assert.equal(aclCheck(acl, laptop, 'web'), true)
  assert.equal(aclCheck(acl, friend, 'web'), true)
  assert.equal(aclCheck(acl, friend, 'ssh'), false)
  assert.equal(aclCheck(acl, Buffer.alloc(32, 3), 'web'), false)
  assert.equal(aclCheck(acl, null, 'web'), false)
  assert.equal(aclCheck({}, friend, 'ssh'), true)
  assert.equal(aclCheck({}, friend, 'proxy', { closedWhenEmpty: true }), false)
})

test('hole acl add --service stores a service-limited entry', async () => {
  const home = makeTempHome('hole-hardening-acl-svc-')
  const key = 'cd'.repeat(32)
  try {
    await runHoleAsync(home, ['acl', 'add', 'friend', key, '--service', 'web', '--service', 'db'])
    assert.deepEqual(JSON.parse(fs.readFileSync(path.join(home, '.hole', 'acl.json'), 'utf8')), { friend: { key, services: ['web', 'db'] } })
    assert.match(await runHoleAsync(home, ['acl', 'list']), /web, db/)
    await runHoleAsync(home, ['acl', 'add', 'x', key, '--service', 'a b'], { expectCode: 1 })
  } finally {
    removeTempHome(home)
  }
})

test('timed ACL entries admit until they expire and never close or lock a machine', async () => {
  const { aclGrantEnd, aclCheck, aclIsOpen, aclHasProxyClient } = await import('../../lib/acl.js')
  const owner = Buffer.alloc(32, 1)
  const guest = Buffer.alloc(32, 2)
  const now = 1_000_000
  const acl = {
    laptop: owner.toString('hex'),
    friend: { key: guest.toString('hex'), services: ['web'], expires: now + 5000 }
  }
  assert.equal(aclGrantEnd(acl, owner, 'ssh', { now }), Infinity)
  assert.equal(aclGrantEnd(acl, guest, 'web', { now }), now + 5000)
  assert.equal(aclGrantEnd(acl, guest, 'ssh', { now }), false, 'a guest for web gets nothing else')
  assert.equal(aclGrantEnd(acl, guest, 'web', { now: now + 5000 }), false, 'access ends at the expiry, not after it')
  assert.equal(aclGrantEnd(acl, owner, 'web', { now: now + 9999 }), Infinity)

  const guestOnly = { friend: { key: guest.toString('hex'), expires: now + 5000 } }
  assert.equal(aclIsOpen(guestOnly), true, 'a timed entry alone must not close the machine')
  assert.equal(aclCheck(guestOnly, owner, 'ssh', { now: now + 9999 }), true, 'the owner is not locked out once the guest expires')
  assert.equal(aclCheck(guestOnly, owner, 'proxy', { closedWhenEmpty: true, now }), false)
  assert.equal(aclHasProxyClient(guestOnly, now), true)
  assert.equal(aclHasProxyClient(guestOnly, now + 5000), false)
  const lapsed = { old: { key: guest.toString('hex'), services: ['proxy'], expires: now - 1 } }
  assert.equal(aclCheck(lapsed, owner, 'proxy', { now }), true, 'an expired entry does not keep an open exit closed')
  assert.equal(aclCheck(lapsed, owner, 'proxy', { closedWhenEmpty: true, now }), false)
  const timedExit = { g: { key: guest.toString('hex'), services: ['proxy'], expires: now + 5000 } }
  assert.equal(aclCheck(timedExit, owner, 'proxy', { now }), true, 'a timed guest does not close an exit started with --proxy-open')
  assert.equal(aclCheck(timedExit, owner, 'proxy', { closedWhenEmpty: true, now }), false)
  assert.equal(aclCheck(timedExit, guest, 'proxy', { closedWhenEmpty: true, now }), true)
  assert.equal(aclCheck({ ...timedExit, pc: owner.toString('hex') }, Buffer.alloc(32, 9), 'proxy', { now }), false)
})

test('limited access is refused on an open machine and expired entries are pruned', async () => {
  const fs = await import('node:fs')
  const os = await import('node:os')
  const path = await import('node:path')
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'hole-acl-'))
  const previous = { HOME: process.env.HOME, USERPROFILE: process.env.USERPROFILE }
  process.env.HOME = home
  process.env.USERPROFILE = home
  try {
    const { aclAdd, aclGrant, aclList, aclRemove, assertCanGrant } = await import('../../lib/acl.js')
    const a = 'a'.repeat(64)
    const b = 'b'.repeat(64)
    const later = Date.now() + 60000
    assert.throws(() => aclAdd('friend', b, [], later), /lists its own devices/)
    assert.throws(() => assertCanGrant(['web']), /lists its own devices/, 'a per-service guest on an open machine would lock the owner out')
    assert.throws(() => aclGrant(Buffer.from(b, 'hex'), { services: ['web'] }), /lists its own devices/)
    assert.equal(Object.keys(aclList()).length, 0, 'a refused grant writes nothing')
    aclAdd('exit-guest', b, ['proxy'], later)
    assert.equal(aclList()['exit-guest'].expires, later, 'timed browse-through is fine: the exit is closed by default')

    aclAdd('laptop', a)
    aclAdd('old', b, ['web'], Date.now() - 1)
    assert.equal(aclGrant(Buffer.from(b, 'hex'), { services: ['web'], expires: later }), 'guest-bbbbbbbb')
    const acl = aclList()
    assert.equal('old' in acl, false, 'an expired entry goes when the ACL is next written')
    assert.deepEqual(acl['guest-bbbbbbbb'], { key: b, services: ['web'], expires: later })
    assert.equal(acl.laptop, a)

    const before = fs.readFileSync(path.join(home, '.hole', 'acl.json'), 'utf8')
    assert.throws(() => aclAdd('laptop', a, [], later), /lists its own devices/, 'a timed entry must not replace the last permanent one and open the machine')
    assert.equal(fs.readFileSync(path.join(home, '.hole', 'acl.json'), 'utf8'), before)

    assert.throws(() => aclAdd('laptop', a, ['proxy']), /last permanent device/, 'narrowing the last permanent device must not silently open the machine')
    assert.equal(fs.readFileSync(path.join(home, '.hole', 'acl.json'), 'utf8'), before)
    assert.throws(() => assertCanGrant(['web site']), /Invalid service name/)
    assert.throws(() => assertCanGrant([true]), /Invalid service name/)

    assert.equal(aclGrant(Buffer.from(b, 'hex'), { services: ['ssh'], expires: later + 1 }), 'guest-bbbbbbbb', 'a new grant replaces the same key\'s earlier timed entries')
    assert.deepEqual(Object.keys(aclList()).sort(), ['guest-bbbbbbbb', 'laptop'])
    assert.deepEqual(aclList()['guest-bbbbbbbb'].services, ['ssh'])
    aclAdd('exit-guest', b, ['proxy'], later)

    const { aclAllowProxy } = await import('../../lib/acl.js')
    assert.equal(aclAllowProxy(Buffer.from(b, 'hex')), 'paired-bbbbbbbb', 'a timed guest entry is not a lasting right to browse through')
    assert.equal(aclAllowProxy(Buffer.from(b, 'hex')), null)
    assert.equal(aclAllowProxy(Buffer.from(a, 'hex')), null, 'a permanent full entry already covers the proxy')

    assert.deepEqual(aclRemove('laptop'), ['guest-bbbbbbbb'], 'guests go with the last permanent device: their limits no longer hold')
    assert.deepEqual(Object.keys(aclList()).sort(), ['exit-guest', 'paired-bbbbbbbb'])
    assert.equal(aclRemove('nobody'), null)
    assert.deepEqual(fs.readdirSync(path.join(home, '.hole')).filter(f => f.includes('.tmp')), [], 'no temp file is left beside the ACL')

    fs.writeFileSync(path.join(home, '.hole', 'acl.json'), JSON.stringify({ x: { key: a } }))
    assert.throws(() => aclList(), /not a valid ACL/)
    fs.writeFileSync(path.join(home, '.hole', 'acl.json'), JSON.stringify({ x: { key: a, expires: 'soon' } }))
    assert.throws(() => aclList(), /not a valid ACL/)
  } finally {
    for (const [k, v] of Object.entries(previous)) v === undefined ? delete process.env[k] : (process.env[k] = v)
    fs.rmSync(home, { recursive: true, force: true })
  }
})

test('parseDuration accepts minutes, hours and days within bounds', async () => {
  const { parseDuration, formatRemaining } = await import('../../lib/utils.js')
  assert.equal(parseDuration('30m'), 30 * 60e3)
  assert.equal(parseDuration('2H'), 2 * 3600e3)
  assert.equal(parseDuration('7d'), 7 * 86400e3)
  for (const bad of ['0m', '31d', '2', 'h', '2 h', '-1h', '1.5h', '99999d', '']) assert.throws(() => parseDuration(bad), /--for takes/)
  assert.equal(formatRemaining(2 * 3600e3), '2h')
  assert.equal(formatRemaining(90 * 60e3), '1h 30m')
  assert.equal(formatRemaining(0), 'expired')
})
