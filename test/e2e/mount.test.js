import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { spawn, spawnSync, execFileSync } from 'node:child_process'
import {
  freePort,
  makeTempHome,
  removeTempHome,
  runHoleAsync,
  spawnHole,
  stopProcess,
  waitForOutput
} from '../helpers.js'

const SSHD = '/usr/sbin/sshd'
const has = (bin) => spawnSync(bin, ['--version'], { stdio: 'ignore' }).error === undefined
const fusermount = ['fusermount3', 'fusermount'].find(has)
const missing = [
  process.platform !== 'linux' && 'Linux',
  !has('sshfs') && 'sshfs',
  !fusermount && 'fusermount',
  !fs.existsSync(SSHD) && 'sshd',
  !fs.existsSync('/dev/fuse') && '/dev/fuse',
  !has('ssh-keygen') && !fs.existsSync('/usr/bin/ssh-keygen') && 'ssh-keygen'
].filter(Boolean)

async function waitFor (check, what, timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    if (await check()) return
    await new Promise((resolve) => setTimeout(resolve, 200))
  }
  throw new Error(`timed out waiting for ${what}`)
}

// A real sshd run by the test user, with its own keys, so sshfs talks to a
// real SFTP server through the tunnel.
function startSshd (dir, port) {
  for (const name of ['host', 'client']) {
    execFileSync('ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-f', path.join(dir, name)])
  }
  fs.copyFileSync(path.join(dir, 'client.pub'), path.join(dir, 'authorized_keys'))
  fs.writeFileSync(path.join(dir, 'sshd_config'), [
    `Port ${port}`,
    'ListenAddress 127.0.0.1',
    `HostKey ${path.join(dir, 'host')}`,
    `AuthorizedKeysFile ${path.join(dir, 'authorized_keys')}`,
    'PidFile none',
    'UsePAM no',
    'StrictModes no',
    'PasswordAuthentication no',
    'KbdInteractiveAuthentication no',
    'Subsystem sftp internal-sftp',
    ''
  ].join('\n'))
  // Some systems cannot run sshd as an ordinary user (no /run/sshd, say).
  const probe = spawnSync(SSHD, ['-t', '-f', path.join(dir, 'sshd_config')], { encoding: 'utf8' })
  if (probe.status !== 0) return { unusable: (probe.stderr || 'sshd -t failed').trim() }
  const child = spawn(SSHD, ['-D', '-e', '-f', path.join(dir, 'sshd_config')], { stdio: ['ignore', 'pipe', 'pipe'] })
  child.output = ''
  child.stdout.on('data', (d) => { child.output += d })
  child.stderr.on('data', (d) => { child.output += d })
  return child
}

test('hole mount shows a remote folder as a local one and hole unmount removes it', {
  timeout: 180000,
  skip: missing.length ? `needs ${missing.join(', ')}` : false
}, async (t) => {
  const serverHome = makeTempHome('hole-e2e-mount-server-')
  const clientHome = makeTempHome('hole-e2e-mount-client-')
  const relayHome  = makeTempHome('hole-e2e-mount-relay-')
  const work       = fs.mkdtempSync(path.join(os.tmpdir(), 'hole-e2e-mount-'))
  const remoteDir  = path.join(work, 'remote')
  const mountDir   = path.join(clientHome, 'hole', 'ci-mount')
  const sshOpts    = ['--', '-o', `UserKnownHostsFile=${path.join(work, 'known_hosts')}`, '-o', 'IdentitiesOnly=yes']
  const started = []

  try {
    fs.mkdirSync(remoteDir)
    fs.writeFileSync(path.join(remoteDir, 'hello.txt'), 'from the remote machine\n')

    const sshdPort = await freePort()
    const sshd = startSshd(work, sshdPort)
    if (sshd.unusable) return t.skip(`sshd cannot run here: ${sshd.unusable}`)
    started.push(sshd)
    const relayPort = await freePort()
    const relayAddr = `127.0.0.1:${relayPort}`
    const relay = spawnHole(['relay', '--host', '127.0.0.1', '--port', String(relayPort)], { home: relayHome })
    started.push(relay)
    await waitForOutput(relay, /Relay ready/, { timeoutMs: 20000 })

    const up = spawnHole(['up', '--name', 'ci-mount', '--port', String(sshdPort), '--relay', relayAddr], { home: serverHome })
    started.push(up)
    const key = (await waitForOutput(up, /Waiting for connections/, { timeoutMs: 30000 })).match(/key:\s+([0-9a-f]{64})/i)?.[1]
    await runHoleAsync(clientHome, ['add', 'ci-mount', key, '--relay', relayAddr, '--user', os.userInfo().username, '--identity', path.join(work, 'client')])

    assert.match(await runHoleAsync(clientHome, ['mount']), /Nothing mounted/)

    const mounted = await runHoleAsync(clientHome, ['mount', `ci-mount:${remoteDir}`, ...sshOpts], { timeoutMs: 90000 })
    assert.match(mounted, new RegExp(`Mounted ci-mount:${remoteDir} at ${mountDir}`))
    assert.equal(fs.readFileSync(path.join(mountDir, 'hello.txt'), 'utf8'), 'from the remote machine\n')

    fs.writeFileSync(path.join(mountDir, 'reply.txt'), 'written through the mount\n')
    await waitFor(() => fs.existsSync(path.join(remoteDir, 'reply.txt')), 'the file to reach the remote folder')
    assert.equal(fs.readFileSync(path.join(remoteDir, 'reply.txt'), 'utf8'), 'written through the mount\n')

    const big = Buffer.alloc(3 * 1024 * 1024, 7)
    fs.writeFileSync(path.join(remoteDir, 'big.bin'), big)
    assert.ok(fs.readFileSync(path.join(mountDir, 'big.bin')).equals(big), 'a 3 MB file reads back intact')

    assert.match(await runHoleAsync(clientHome, ['mount']), new RegExp(`ci-mount:${remoteDir}\\s+${mountDir}`))
    assert.match(await runHoleAsync(clientHome, ['mount', `ci-mount:${remoteDir}`, ...sshOpts], { expectCode: 1 }), /already mounted/)

    const occupied = path.join(work, 'occupied')
    fs.mkdirSync(occupied)
    fs.writeFileSync(path.join(occupied, 'mine.txt'), 'keep')
    assert.match(await runHoleAsync(clientHome, ['mount', `ci-mount:${remoteDir}`, occupied, ...sshOpts], { expectCode: 1 }), /is not empty/)
    assert.equal(fs.readFileSync(path.join(occupied, 'mine.txt'), 'utf8'), 'keep')

    assert.match(await runHoleAsync(clientHome, ['unmount', 'ci-mount']), /Unmounted/)
    assert.equal(fs.existsSync(mountDir), false, 'the empty mount folder is removed')
    assert.ok(fs.existsSync(path.join(remoteDir, 'hello.txt')), 'unmounting leaves the remote files alone')
    assert.match(await runHoleAsync(clientHome, ['unmount', 'ci-mount'], { expectCode: 1 }), /Nothing from hole is mounted/)
  } catch (e) {
    const sshd = started[0]
    if (sshd?.output) e.message += `\n--- sshd ---\n${sshd.output.slice(-1500)}`
    throw e
  } finally {
    // Before anything is deleted: a folder that is still mounted leads to the remote files.
    for (const dir of [mountDir, path.join(work, 'occupied')]) {
      if (spawnSync(fusermount, ['-u', dir], { stdio: 'ignore' }).status !== 0) spawnSync(fusermount, ['-uz', dir], { stdio: 'ignore' })
    }
    for (const child of started.reverse()) await stopProcess(child)
    const stillMounted = fs.readFileSync('/proc/mounts', 'utf8').includes(work) || fs.readFileSync('/proc/mounts', 'utf8').includes(clientHome)
    assert.equal(stillMounted, false, 'a mount is still live: its folders were left in place, not deleted through it')
    for (const home of [serverHome, clientHome, relayHome]) removeTempHome(home)
    fs.rmSync(work, { recursive: true, force: true })
  }
})
