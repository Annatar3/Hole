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

test('--proxy refuses to start without an ACL unless --proxy-open is given', async () => {
  const home = makeTempHome('hole-hardening-proxy-')
  try {
    const out = await runHoleAsync(home, ['up', '--proxy'], { expectCode: 1, timeoutMs: 20000 })
    assert.match(out, /--proxy needs an ACL/)
  } finally {
    removeTempHome(home)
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
