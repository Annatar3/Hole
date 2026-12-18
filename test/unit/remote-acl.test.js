import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { execFile } from 'node:child_process'
import { readRemoteAcl, addRemoteAclEntry, removeRemoteAclEntry } from '../../lib/remote-acl.js'

const A = 'a'.repeat(64)
const B = 'b'.repeat(64)
const C = 'c'.repeat(64)

// Runs each command the way ssh would on the far side: through a shell, with
// that machine's HOME. `before` runs ahead of the nth command, to simulate
// something else changing the file between the read and the write.
function machine (shell = 'sh') {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'hole-remote-acl-'))
  const file = path.join(home, '.hole', 'acl.json')
  const calls = []
  const before = {}
  const run = async (cmd) => {
    calls.push(cmd)
    await before[calls.length]?.()
    return new Promise((resolve, reject) => {
      execFile(shell, ['-c', cmd], { env: { ...process.env, HOME: home } }, (err, stdout, stderr) => {
        err ? reject(new Error(stderr.trim() || `ssh failed with code ${err.code}`)) : resolve(stdout)
      })
    })
  }
  const write = (data) => {
    fs.mkdirSync(path.dirname(file), { recursive: true })
    fs.writeFileSync(file, typeof data === 'string' ? data : JSON.stringify(data))
  }
  const read = () => fs.readFileSync(file, 'utf8')
  const leftovers = () => fs.existsSync(path.dirname(file)) ? fs.readdirSync(path.dirname(file)).filter(f => f !== 'acl.json') : []
  const done = () => fs.rmSync(home, { recursive: true, force: true })
  return { home, file, run, calls, before, write, read, leftovers, done }
}

test('the dashboard edits a remote ACL under the same rules as hole acl', async () => {
  const m = machine()
  try {
    assert.deepEqual({ ...(await readRemoteAcl(m.run, 'pc')).acl }, {}, 'no file means an empty ACL')
    assert.equal(fs.existsSync(m.file), false, 'reading creates nothing')

    const added = await addRemoteAclEntry(m.run, 'pc', 'laptop', A.toUpperCase())
    assert.equal(added.open, false)
    assert.deepEqual(JSON.parse(m.read()), { laptop: A })
    assert.equal(fs.statSync(m.file).mode & 0o777, 0o600)
    assert.deepEqual(m.leftovers(), [], 'no temp file is left beside the ACL')

    const later = Date.now() + 3600e3
    m.write({ laptop: A, 'guest-bbbbbbbb': { key: B, services: ['web'], expires: later }, 'paired-cccccccc': { key: C, services: ['proxy'] } })
    const removed = await removeRemoteAclEntry(m.run, 'pc', 'laptop')
    assert.deepEqual(removed.dropped, ['guest-bbbbbbbb'], 'guests go with the last permanent device')
    assert.equal(removed.open, true)
    assert.deepEqual(JSON.parse(m.read()), { 'paired-cccccccc': { key: C, services: ['proxy'] } })

    const before = m.read()
    for (const [name, key, why] of [['bad name', A, /Device name/], ['ok', 'nothex', /64-character/], ['__proto__', A, /Device name/]]) {
      await assert.rejects(addRemoteAclEntry(m.run, 'pc', name, key), (e) => why.test(e.message) && e.status === 400)
    }
    await assert.rejects(removeRemoteAclEntry(m.run, 'pc', 'nobody'), (e) => /not in the ACL/.test(e.message) && e.status === 404)
    assert.equal(m.read(), before, 'a refused edit writes nothing')
  } finally {
    m.done()
  }
})

test('a corrupt remote ACL is reported, never replaced', async () => {
  const m = machine()
  try {
    m.write('{ "laptop": ')
    await assert.rejects(readRemoteAcl(m.run, 'pc'), /acl.json on pc is not a valid ACL/)
    await assert.rejects(removeRemoteAclEntry(m.run, 'pc', 'laptop'), /not a valid ACL/)
    await assert.rejects(addRemoteAclEntry(m.run, 'pc', 'laptop', A), /not a valid ACL/)
    assert.equal(m.read(), '{ "laptop": ', 'the broken file is left for its owner to fix')
  } finally {
    m.done()
  }
})

test('a remote ACL that changed after it was read is not overwritten', async () => {
  const m = machine()
  try {
    m.write({ laptop: A })
    m.before[2] = () => m.write({ laptop: A, 'paired-cccccccc': { key: C, services: ['proxy'] } })
    await assert.rejects(addRemoteAclEntry(m.run, 'pc', 'desktop', B), (e) => /changed while you were editing/.test(e.message) && e.status === 409)
    assert.deepEqual(JSON.parse(m.read()), { laptop: A, 'paired-cccccccc': { key: C, services: ['proxy'] } }, 'the change made meanwhile survives')
    assert.deepEqual(m.leftovers(), [])

    fs.rmSync(m.file)
    m.before[4] = () => m.write({ x: A })
    await assert.rejects(addRemoteAclEntry(m.run, 'pc', 'desktop', B), /changed while/, 'a file created meanwhile counts as a change')
    assert.deepEqual(JSON.parse(m.read()), { x: A })
  } finally {
    m.done()
  }
})

test('content a login shell could reinterpret is never sent', async () => {
  const m = machine()
  try {
    m.write({ 'we\\ird': A })
    await assert.rejects(addRemoteAclEntry(m.run, 'pc', 'laptop', B), (e) => /cannot write safely/.test(e.message) && e.status === 400)
    assert.deepEqual(JSON.parse(m.read()), { 'we\\ird': A })
    assert.equal(m.calls.length, 1, 'only the read ran: no write was attempted')
  } finally {
    m.done()
  }
})

test('the commands work when the remote login shell is bash', { skip: !fs.existsSync('/bin/bash') && 'no bash' }, async () => {
  const m = machine('bash')
  try {
    await addRemoteAclEntry(m.run, 'pc', 'laptop', A)
    await addRemoteAclEntry(m.run, 'pc', 'desktop', B)
    assert.deepEqual((await removeRemoteAclEntry(m.run, 'pc', 'desktop')).dropped, [])
    assert.deepEqual(JSON.parse(m.read()), { laptop: A })
  } finally {
    m.done()
  }
})
