import test from 'node:test'
import assert from 'node:assert/strict'
import { renderSshConfig, mergeSshConfig } from '../../lib/sshconfig.js'

const KEY = 'AB'.repeat(32)

test('renderSshConfig writes one block per device with a literal ProxyCommand', () => {
  const text = renderSshConfig({ 'My-PC': { key: KEY, user: 'alice', identity: '/home/a/.ssh/id pc' }, nas: { key: KEY } }, '"/usr/bin/hole"')
  assert.match(text, /Host My-PC\.hole my-pc\.hole\n  ProxyCommand "\/usr\/bin\/hole" connect My-PC\n  HostKeyAlias hole-(ab){32}\n  CheckHostIP no\n  StrictHostKeyChecking accept-new\n  User alice\n  IdentityFile "\/home\/a\/\.ssh\/id pc"\n/)
  assert.match(text, /Host nas\.hole\n  ProxyCommand "\/usr\/bin\/hole" connect nas\n/)
  assert.equal(text.includes('%h'), false, 'no hostname from ssh ever reaches the shell')
  assert.equal(text.includes('*.hole'), false)
  assert.match(text, /\nHost \*\n# <<< hole <<<\n$/, 'the section ends by handing the file back to every host')
})

test('renderSshConfig leaves out anything that could inject config or shell', () => {
  const text = renderSshConfig({
    'bad name; rm -rf': { key: KEY },
    badkey: { key: 'zz' },
    pc: { key: KEY, user: 'a b\n  ProxyCommand evil', identity: '/k"\n  ProxyCommand evil' }
  }, 'hole')
  assert.equal(text.includes('evil'), false)
  assert.equal(text.includes('rm -rf'), false)
  assert.equal(text.includes('badkey'), false)
  assert.equal(text.includes('IdentityFile'), false)
  assert.equal(text.includes('User'), false)
  assert.equal(text.includes('Host pc.hole'), true)
})

test('mergeSshConfig replaces only its own section and is idempotent', () => {
  const v1 = renderSshConfig({ pc: { key: KEY } }, 'hole')
  const v2 = renderSshConfig({ pc: { key: KEY }, nas: { key: KEY } }, 'hole')
  const mine = 'ServerAliveInterval 77\n\nHost github.com\n  User git\n'

  assert.equal(mergeSshConfig('', v1), v1)
  const first = mergeSshConfig(mine, v1)
  assert.ok(first.startsWith(v1), 'the section goes first so a later Host * cannot override it')
  assert.ok(first.endsWith(mine))

  const second = mergeSshConfig(first, v2)
  assert.equal(second, mergeSshConfig(mine, v2))
  assert.equal(mergeSshConfig(second, v2), second)
  assert.equal(second.includes('Host nas.hole'), true)
  assert.equal(second.split('Host pc.hole').length, 2)
})
