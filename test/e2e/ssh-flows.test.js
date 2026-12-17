import test from 'node:test'
import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'child_process'
import fs from 'node:fs'
import net from 'node:net'
import path from 'node:path'
import { addDevice } from '../../lib/registry.js'
import {
  freePort,
  makeTempHome,
  removeTempHome,
  runHoleAsync,
  spawnHole,
  stopProcess,
  waitForOutput
} from '../helpers.js'
import { generateSshKeyMaterial, startMiniSshd } from '../mini-sshd.mjs'

const SSH_USER = 'holee2e'
const REMOTE_UPLOAD = '/tmp/hole-ci-upload.bin'

function hasOpensshClient () {
  const sshV = spawnSync('ssh', ['-V'], { encoding: 'utf8' })
  if (sshV.error || sshV.status !== 0) return false
  // `scp -V` is not universal (some distros omit it); require both binaries on PATH.
  // Avoid `sh -l` — login profiles can hang (conda, prompts); PATH is unchanged for `-c`.
  const onPath = spawnSync('sh', ['-c', 'command -v ssh >/dev/null && command -v scp >/dev/null'], {
    encoding: 'utf8'
  })
  return onPath.status === 0 && !onPath.error
}

function writeIdentity (home, privatePem) {
  const dir = path.join(home, '.ssh')
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
  const p = path.join(dir, 'id_ci')
  fs.writeFileSync(p, privatePem, { mode: 0o600 })
  return p
}

function parseHoleUpServices (output) {
  const map = {}
  const re = /\n\s{2}(\S+)\s+→[^\n]+\n\s{2}key:\s+([0-9a-f]{64})/gi
  let m
  while ((m = re.exec(output)) !== null) {
    map[m[1]] = m[2]
  }
  return map
}

function startEchoServer () {
  return new Promise((resolve, reject) => {
    const server = net.createServer((socket) => {
      socket.on('data', (chunk) => socket.write(chunk))
    })
    server.once('error', reject)
    server.listen(0, '127.0.0.1', () => {
      resolve({ server, port: server.address().port })
    })
  })
}

function sendAndReceive (port, payload) {
  return new Promise((resolve, reject) => {
    const chunks = []
    const socket = net.connect(port, '127.0.0.1')
    const timer = setTimeout(() => {
      socket.destroy()
      reject(new Error('Timed out waiting for echo response'))
    }, 15000)

    socket.once('connect', () => socket.write(payload))
    socket.on('data', (chunk) => {
      chunks.push(chunk)
      const data = Buffer.concat(chunks).toString()
      if (data.length >= payload.length) {
        clearTimeout(timer)
        socket.end()
        resolve(data)
      }
    })
    socket.once('error', (e) => {
      clearTimeout(timer)
      reject(e)
    })
  })
}

test('hole exec reaches local SSH over DHT (OpenSSH + mini sshd)', { skip: !hasOpensshClient(), timeout: 180000 }, async () => {
  const serverHome = makeTempHome('hole-e2e-exec-srv-')
  const clientHome = makeTempHome('hole-e2e-exec-cli-')
  const relayHome = makeTempHome('hole-e2e-exec-relay-')
  const keys = generateSshKeyMaterial()
  const identity = writeIdentity(clientHome, keys.clientPrivate)

  let mini
  let relay
  let up

  try {
    mini = await startMiniSshd({
      hostPrivate: keys.hostPrivate,
      allowedPubKey: keys.allowedPubKey,
      username: SSH_USER
    })

    const relayPort = await freePort()
    const relayAddr = `127.0.0.1:${relayPort}`

    relay = spawnHole(['relay', '--host', '127.0.0.1', '--port', String(relayPort)], { home: relayHome })
    await waitForOutput(relay, /Relay ready/, { timeoutMs: 20000 })

    up = spawnHole(['up', '--name', 'ci-exec', '--port', String(mini.port), '--relay', relayAddr], { home: serverHome })
    const upOut = await waitForOutput(up, /Waiting for connections/, { timeoutMs: 35000 })
    const masterKey = upOut.match(/key:\s+([0-9a-f]{64})/i)?.[1]
    assert.match(masterKey, /^[0-9a-f]{64}$/)

    await runHoleAsync(clientHome, ['add', 'ci-exec', masterKey, '--relay', relayAddr], { timeoutMs: 60000 })

    const marker = `hole-exec-e2e-${Date.now()}`
    const out = await runHoleAsync(clientHome, [
      'exec', 'ci-exec', SSH_USER, '--identity', identity, '--relay', relayAddr, '--', 'echo', marker
    ], { timeoutMs: 90000 })
    assert.match(out, new RegExp(marker))
  } finally {
    await stopProcess(up)
    await stopProcess(relay)
    if (mini) await mini.close()
    removeTempHome(serverHome)
    removeTempHome(clientHome)
    removeTempHome(relayHome)
  }
})

test('hole ssh runs remote command over DHT (OpenSSH + mini sshd)', { skip: !hasOpensshClient(), timeout: 180000 }, async () => {
  const serverHome = makeTempHome('hole-e2e-ssh-srv-')
  const clientHome = makeTempHome('hole-e2e-ssh-cli-')
  const relayHome = makeTempHome('hole-e2e-ssh-relay-')
  const keys = generateSshKeyMaterial()
  const identity = writeIdentity(clientHome, keys.clientPrivate)

  let mini
  let relay
  let up

  try {
    mini = await startMiniSshd({
      hostPrivate: keys.hostPrivate,
      allowedPubKey: keys.allowedPubKey,
      username: SSH_USER
    })

    const relayPort = await freePort()
    const relayAddr = `127.0.0.1:${relayPort}`

    relay = spawnHole(['relay', '--host', '127.0.0.1', '--port', String(relayPort)], { home: relayHome })
    await waitForOutput(relay, /Relay ready/, { timeoutMs: 20000 })

    up = spawnHole(['up', '--name', 'ci-ssh', '--port', String(mini.port), '--relay', relayAddr], { home: serverHome })
    const upOut = await waitForOutput(up, /Waiting for connections/, { timeoutMs: 35000 })
    const masterKey = upOut.match(/key:\s+([0-9a-f]{64})/i)?.[1]
    assert.match(masterKey, /^[0-9a-f]{64}$/)

    await runHoleAsync(clientHome, ['add', 'ci-ssh', masterKey, '--relay', relayAddr], { timeoutMs: 60000 })

    const marker = `hole-ssh-e2e-${Date.now()}`
    const out = await runHoleAsync(clientHome, [
      'ssh', 'ci-ssh', SSH_USER, '--identity', identity, '--relay', relayAddr, '--', 'echo', marker
    ], { timeoutMs: 90000 })
    assert.match(out, new RegExp(marker))
  } finally {
    await stopProcess(up)
    await stopProcess(relay)
    if (mini) await mini.close()
    removeTempHome(serverHome)
    removeTempHome(clientHome)
    removeTempHome(relayHome)
  }
})

test('hole up --forward + hole tunnel reaches a named TCP service', { timeout: 180000 }, async () => {
  const serverHome = makeTempHome('hole-e2e-fwd-srv-')
  const clientHome = makeTempHome('hole-e2e-fwd-cli-')
  const relayHome = makeTempHome('hole-e2e-fwd-relay-')
  const keys = generateSshKeyMaterial()
  let mini
  let echoServer
  let relay
  let up
  let tunnel

  try {
    mini = await startMiniSshd({
      hostPrivate: keys.hostPrivate,
      allowedPubKey: keys.allowedPubKey,
      username: SSH_USER
    })

    const echo = await startEchoServer()
    echoServer = echo.server

    const relayPort = await freePort()
    const proxyPort = await freePort()
    const relayAddr = `127.0.0.1:${relayPort}`

    relay = spawnHole(['relay', '--host', '127.0.0.1', '--port', String(relayPort)], { home: relayHome })
    await waitForOutput(relay, /Relay ready/, { timeoutMs: 20000 })

    up = spawnHole([
      'up',
      '--name',
      'ci-fwd',
      '--port',
      String(mini.port),
      '--forward',
      `aux:${echo.port}`,
      '--relay',
      relayAddr
    ], { home: serverHome })
    const upOut = await waitForOutput(up, /Waiting for connections/, { timeoutMs: 35000 })
    const svcKeys = parseHoleUpServices(upOut)
    assert.equal(typeof svcKeys.ssh, 'string')
    assert.equal(typeof svcKeys.aux, 'string')

    const oldHome = process.env.HOME
    process.env.HOME = clientHome
    try {
      addDevice('ci-fwd', svcKeys.ssh, {
        relay: relayAddr,
        services: { ssh: svcKeys.ssh, aux: svcKeys.aux }
      })
    } finally {
      process.env.HOME = oldHome
    }

    const pingOut = await runHoleAsync(clientHome, ['ping', 'ci-fwd', '--count', '1'], { timeoutMs: 90000 })
    assert.match(pingOut, /status=UP/)

    tunnel = spawnHole(['tunnel', 'ci-fwd', 'aux', '--port', String(proxyPort), '--relay', relayAddr], { home: clientHome })
    await waitForOutput(tunnel, new RegExp(`Proxy\\s+:\\s+127\\.0\\.0\\.1:${proxyPort}`), { timeoutMs: 35000 })

    const payload = `fwd-${Date.now()}`
    assert.equal(await sendAndReceive(proxyPort, payload), payload)
  } finally {
    await stopProcess(tunnel)
    await stopProcess(up)
    await stopProcess(relay)
    if (mini) await mini.close()
    await new Promise((resolve) => echoServer?.close(resolve) ?? resolve())
    removeTempHome(serverHome)
    removeTempHome(clientHome)
    removeTempHome(relayHome)
  }
})

test('hole copy uploads through DHT + OpenSSH SFTP', { skip: !hasOpensshClient(), timeout: 180000 }, async () => {
  const serverHome = makeTempHome('hole-e2e-scp-srv-')
  const clientHome = makeTempHome('hole-e2e-scp-cli-')
  const relayHome = makeTempHome('hole-e2e-scp-relay-')
  const keys = generateSshKeyMaterial()
  const identity = writeIdentity(clientHome, keys.clientPrivate)
  const uploaded = new Map()
  const localFile = path.join(clientHome, 'upload-me.txt')
  const body = `copy-e2e-${Date.now()}\n`

  let mini
  let relay
  let up

  try {
    fs.writeFileSync(localFile, body, 'utf8')

    mini = await startMiniSshd({
      hostPrivate: keys.hostPrivate,
      allowedPubKey: keys.allowedPubKey,
      username: SSH_USER,
      uploadPath: REMOTE_UPLOAD,
      uploaded
    })

    const relayPort = await freePort()
    const relayAddr = `127.0.0.1:${relayPort}`

    relay = spawnHole(['relay', '--host', '127.0.0.1', '--port', String(relayPort)], { home: relayHome })
    await waitForOutput(relay, /Relay ready/, { timeoutMs: 20000 })

    up = spawnHole(['up', '--name', 'ci-copy', '--port', String(mini.port), '--relay', relayAddr], { home: serverHome })
    const upOut = await waitForOutput(up, /Waiting for connections/, { timeoutMs: 35000 })
    const masterKey = upOut.match(/key:\s+([0-9a-f]{64})/i)?.[1]
    assert.match(masterKey, /^[0-9a-f]{64}$/)

    await runHoleAsync(clientHome, ['add', 'ci-copy', masterKey, '--relay', relayAddr], { timeoutMs: 60000 })

    await runHoleAsync(clientHome, [
      'copy',
      localFile,
      `ci-copy:${REMOTE_UPLOAD}`,
      SSH_USER,
      '--identity',
      identity,
      '--relay',
      relayAddr
    ], { timeoutMs: 30000 })

    assert.equal(uploaded.get(REMOTE_UPLOAD)?.toString(), body)
  } finally {
    await stopProcess(up)
    await stopProcess(relay)
    if (mini) await mini.close()
    removeTempHome(serverHome)
    removeTempHome(clientHome)
    removeTempHome(relayHome)
  }
})

function runTool (bin, args, env) {
  return new Promise((resolve) => {
    const child = spawn(bin, args, { env, stdio: ['ignore', 'pipe', 'pipe'] })
    let out = ''
    child.stdout.on('data', (d) => { out += d })
    child.stderr.on('data', (d) => { out += d })
    const timer = setTimeout(() => child.kill('SIGKILL'), 90000)
    child.on('close', (code) => { clearTimeout(timer); resolve({ code, out }) })
  })
}

test('plain ssh and scp reach <name>.hole through hole ssh-config', { skip: !hasOpensshClient(), timeout: 240000 }, async () => {
  const serverHome = makeTempHome('hole-e2e-pc-srv-')
  const clientHome = makeTempHome('hole-e2e-pc-cli-')
  const relayHome = makeTempHome('hole-e2e-pc-relay-')
  const keys = generateSshKeyMaterial()
  const identity = writeIdentity(clientHome, keys.clientPrivate)

  const remotePath = `/tmp/hole-proxycommand-${process.pid}.bin`
  const uploaded = new Map()

  let mini
  let relay
  let up

  try {
    mini = await startMiniSshd({ hostPrivate: keys.hostPrivate, allowedPubKey: keys.allowedPubKey, username: SSH_USER, uploadPath: remotePath, uploaded })
    const relayPort = await freePort()
    const relayAddr = `127.0.0.1:${relayPort}`
    relay = spawnHole(['relay', '--host', '127.0.0.1', '--port', String(relayPort)], { home: relayHome })
    await waitForOutput(relay, /Relay ready/, { timeoutMs: 20000 })

    up = spawnHole(['up', '--name', 'ci-pc', '--port', String(mini.port), '--relay', relayAddr], { home: serverHome })
    const upOut = await waitForOutput(up, /Waiting for connections/, { timeoutMs: 35000 })
    const masterKey = upOut.match(/key:\s+([0-9a-f]{64})/i)?.[1]

    await runHoleAsync(clientHome, ['add', 'ci-pc', masterKey, '--relay', relayAddr, '--user', SSH_USER, '--identity', identity])
    await runHoleAsync(clientHome, ['ssh-config', '--install'])
    const config = path.join(clientHome, '.ssh', 'config')
    assert.equal(fs.statSync(config).mode & 0o777, 0o600)

    // OpenSSH finds its files through the passwd entry, not $HOME, so the
    // test names the config and known_hosts. $HOME still reaches the
    // ProxyCommand, which is how hole finds the client's registry.
    const env = { ...process.env, HOME: clientHome }
    const knownHosts = path.join(clientHome, 'known_hosts')
    const common = ['-F', config, '-o', `UserKnownHostsFile=${knownHosts}`, '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes']

    const marker = `hole-proxycommand-${Date.now()}`
    const viaSsh = await runTool('ssh', [...common, 'ci-pc.hole', 'echo', marker], env)
    assert.equal(viaSsh.code, 0, viaSsh.out)
    assert.match(viaSsh.out, new RegExp(marker))
    assert.match(fs.readFileSync(knownHosts, 'utf8'), new RegExp(`^hole-${masterKey} `, 'm'), 'host key is filed under the device key')

    const local = path.join(clientHome, 'upload.bin')
    fs.writeFileSync(local, Buffer.alloc(200 * 1024, 7))
    const viaScp = await runTool('scp', ['-O', ...common, local, `ci-pc.hole:${remotePath}`], env)
    assert.equal(viaScp.code, 0, viaScp.out)
    assert.equal(uploaded.get(remotePath)?.equals(fs.readFileSync(local)), true, 'the uploaded bytes arrive intact')

    // The user's own top-of-file options must still apply to every host.
    fs.writeFileSync(config, 'ServerAliveInterval 77\n' + fs.readFileSync(config, 'utf8').replace(/^[\s\S]*# <<< hole <<<\n/, ''))
    await runHoleAsync(clientHome, ['ssh-config', '--install'])
    // Once installed, the section follows the registry with no second command.
    await runHoleAsync(clientHome, ['add', 'later', 'cd'.repeat(32)])
    assert.match(fs.readFileSync(config, 'utf8'), /^Host later\.hole$/m)
    await runHoleAsync(clientHome, ['remove', 'later'])
    assert.doesNotMatch(fs.readFileSync(config, 'utf8'), /later\.hole/)
    const other = await runTool('ssh', ['-G', '-F', config, 'example.com'], env)
    assert.match(other.out, /^serveraliveinterval 77$/m)
    assert.doesNotMatch(other.out, /^proxycommand /m)
    const ours = await runTool('ssh', ['-G', '-F', config, 'ci-pc.hole'], env)
    assert.match(ours.out, /^proxycommand .* connect ci-pc$/m)
    assert.match(ours.out, /^serveraliveinterval 77$/m)

    // A .hole name that is not a registered device gets no ProxyCommand at all.
    const unknown = await runTool('ssh', ['-G', '-F', config, 'nobody`id`.hole'], env)
    assert.doesNotMatch(unknown.out, /^proxycommand /m)

    // stdout belongs to the SSH stream: a failed connect must leave it empty.
    const dead = await new Promise((resolve) => {
      const child = spawn(process.execPath, ['hole.js', 'connect', 'ef'.repeat(32), '--relay', relayAddr], { env, stdio: ['ignore', 'pipe', 'pipe'] })
      let stdout = ''
      let stderr = ''
      child.stdout.on('data', (d) => { stdout += d })
      child.stderr.on('data', (d) => { stderr += d })
      const timer = setTimeout(() => child.kill('SIGKILL'), 20000)
      child.on('close', (code) => { clearTimeout(timer); resolve({ code, stdout, stderr }) })
    })
    assert.equal(dead.stdout, '', 'nothing but the tunnel may be written to stdout')
  } finally {
    await stopProcess(up)
    await stopProcess(relay)
    if (mini) await mini.close()
    removeTempHome(serverHome)
    removeTempHome(clientHome)
    removeTempHome(relayHome)
  }
})
