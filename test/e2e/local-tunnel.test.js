import test from 'node:test'
import assert from 'node:assert/strict'
import net from 'net'
import {
  freePort,
  makeTempHome,
  removeTempHome,
  runHoleAsync,
  spawnHole,
  stopProcess,
  waitForOutput
} from '../helpers.js'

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

test('local relay + hole up + hole tunnel forwards bytes through a local TCP service', { timeout: 90000 }, async () => {
  const serverHome = makeTempHome('hole-e2e-server-')
  const clientHome = makeTempHome('hole-e2e-client-')
  const relayHome = makeTempHome('hole-e2e-relay-')
  let echoServer
  let relay
  let up
  let tunnel

  try {
    const echo = await startEchoServer()
    echoServer = echo.server
    const relayPort = await freePort()
    const proxyPort = await freePort()
    const relayAddr = `127.0.0.1:${relayPort}`

    relay = spawnHole(['relay', '--host', '127.0.0.1', '--port', String(relayPort)], { home: relayHome })
    await waitForOutput(relay, /Relay ready/, { timeoutMs: 20000 })

    up = spawnHole(['up', '--name', 'ci-local', '--port', String(echo.port), '--relay', relayAddr], { home: serverHome })
    const upOutput = await waitForOutput(up, /Waiting for connections/, { timeoutMs: 30000 })
    const key = upOutput.match(/key:\s+([0-9a-f]{64})/i)?.[1]
    assert.match(key, /^[0-9a-f]{64}$/)

    await runHoleAsync(clientHome, ['add', 'ci-local', key, '--relay', relayAddr], { timeoutMs: 90000 })
    const pingOut = await runHoleAsync(clientHome, ['ping', 'ci-local', '--count', '1'], { timeoutMs: 90000 })
    assert.match(pingOut, /status=UP/)

    tunnel = spawnHole(['tunnel', 'ci-local', '--port', String(proxyPort)], { home: clientHome })
    await waitForOutput(tunnel, new RegExp(`Proxy\\s+:\\s+127\\.0\\.0\\.1:${proxyPort}`), { timeoutMs: 30000 })

    const payload = `hole-e2e-${Date.now()}`
    const response = await sendAndReceive(proxyPort, payload)
    assert.equal(response, payload)
  } finally {
    await stopProcess(tunnel)
    await stopProcess(up)
    await stopProcess(relay)
    await new Promise((resolve) => echoServer?.close(resolve) ?? resolve())
    removeTempHome(serverHome)
    removeTempHome(clientHome)
    removeTempHome(relayHome)
  }
})

test('an ACL admits the listed client key and refuses any other', { timeout: 120000 }, async () => {
  const serverHome   = makeTempHome('hole-e2e-acl-server-')
  const allowedHome  = makeTempHome('hole-e2e-acl-allowed-')
  const strangerHome = makeTempHome('hole-e2e-acl-stranger-')
  const relayHome    = makeTempHome('hole-e2e-acl-relay-')
  let echoServer
  let relay
  let up

  try {
    const echo = await startEchoServer()
    echoServer = echo.server
    const relayPort = await freePort()
    const relayAddr = `127.0.0.1:${relayPort}`

    relay = spawnHole(['relay', '--host', '127.0.0.1', '--port', String(relayPort)], { home: relayHome })
    await waitForOutput(relay, /Relay ready/, { timeoutMs: 20000 })

    const allowedKey = (await runHoleAsync(allowedHome, ['key', '--raw'])).trim()
    await runHoleAsync(serverHome, ['acl', 'add', 'laptop', allowedKey])

    up = spawnHole(['up', '--name', 'ci-acl', '--port', String(echo.port), '--relay', relayAddr], { home: serverHome })
    const upOutput = await waitForOutput(up, /Waiting for connections/, { timeoutMs: 30000 })
    const key = upOutput.match(/key:\s+([0-9a-f]{64})/i)?.[1]

    for (const home of [allowedHome, strangerHome]) {
      await runHoleAsync(home, ['add', 'ci-acl', key, '--relay', relayAddr])
    }
    assert.match(await runHoleAsync(allowedHome, ['ping', 'ci-acl', '--count', '1'], { timeoutMs: 90000 }), /status=UP/)

    const reached = async (home) => {
      const port = await freePort()
      const tunnel = spawnHole(['tunnel', 'ci-acl', '--port', String(port)], { home })
      try {
        await waitForOutput(tunnel, new RegExp(`Proxy\\s+:\\s+127\\.0\\.0\\.1:${port}`), { timeoutMs: 30000 })
        return await Promise.race([
          sendAndReceive(port, 'acl-check').then((r) => r === 'acl-check', () => false),
          new Promise((resolve) => setTimeout(() => resolve(false), 15000))
        ])
      } finally {
        await stopProcess(tunnel)
      }
    }
    assert.equal(await reached(allowedHome), true, 'the listed key must get through')
    assert.equal(await reached(strangerHome), false, 'an unlisted key must not')
  } finally {
    await stopProcess(up)
    await stopProcess(relay)
    await new Promise((resolve) => echoServer?.close(resolve) ?? resolve())
    for (const home of [serverHome, allowedHome, strangerHome, relayHome]) removeTempHome(home)
  }
})

test('a guest invited with --for is cut off when the time runs out, and the owner is not', { timeout: 180000 }, async () => {
  const fs = await import('node:fs')
  const path = await import('node:path')
  const serverHome = makeTempHome('hole-e2e-guest-server-')
  const ownerHome  = makeTempHome('hole-e2e-guest-owner-')
  const guestHome  = makeTempHome('hole-e2e-guest-guest-')
  const relayHome  = makeTempHome('hole-e2e-guest-relay-')
  const started = []
  let echoServer

  try {
    const echo = await startEchoServer()
    echoServer = echo.server
    const relayPort = await freePort()
    const relayAddr = `127.0.0.1:${relayPort}`
    const relay = spawnHole(['relay', '--host', '127.0.0.1', '--port', String(relayPort)], { home: relayHome })
    started.push(relay)
    await waitForOutput(relay, /Relay ready/, { timeoutMs: 20000 })

    // An open machine refuses the invite outright: the guest's limit would stop nobody.
    const refused = await runHoleAsync(serverHome, ['invite', '--for', '1h', '--relay', relayAddr], { expectCode: 1 })
    assert.match(refused, /lists its own devices/)

    // The owner of an open machine lists a first device from a session that
    // is not listed itself. That session must survive: it is the only way in.
    const openUp = spawnHole(['up', '--name', 'ci-guest', '--port', String(echo.port), '--relay', relayAddr], { home: serverHome })
    started.push(openUp)
    const openKey = (await waitForOutput(openUp, /Waiting for connections/, { timeoutMs: 30000 })).match(/key:\s+([0-9a-f]{64})/i)?.[1]
    await runHoleAsync(guestHome, ['add', 'early', openKey, '--relay', relayAddr])
    const earlyPort = await freePort()
    const earlyTunnel = spawnHole(['tunnel', 'early', '--port', String(earlyPort)], { home: guestHome })
    started.push(earlyTunnel)
    await waitForOutput(earlyTunnel, new RegExp(`Proxy\\s+:\\s+127\\.0\\.0\\.1:${earlyPort}`), { timeoutMs: 30000 })
    const early = net.connect(earlyPort, '127.0.0.1')
    early.on('error', () => {})
    let earlyClosed = false
    early.once('close', () => { earlyClosed = true })
    const say = (text) => new Promise((resolve) => { early.once('data', (d) => resolve(String(d))); early.write(text) })
    assert.equal(await say('open-machine'), 'open-machine')

    const ownerKey = (await runHoleAsync(ownerHome, ['key', '--raw'])).trim()
    await runHoleAsync(serverHome, ['acl', 'add', 'laptop', ownerKey])
    await new Promise((resolve) => setTimeout(resolve, 7000))
    assert.equal(earlyClosed, false, 'a session opened while the machine was open survives the first acl add')
    assert.equal(await say('still-here'), 'still-here')

    const invite = spawnHole(['invite', '--name', 'ci-guest', '--for', '1h', '--relay', relayAddr], { home: serverHome })
    started.push(invite)
    const code = (await waitForOutput(invite, /Invite code:\s+(?:[a-z]+-){5}\d{4}/, { timeoutMs: 30000 })).match(/Invite code:\s+(\S+)/)[1]
    assert.match(await runHoleAsync(guestHome, ['accept', code, '--relay', relayAddr], { timeoutMs: 30000 }), /Your access ends in 1h/)
    await waitForOutput(invite, /It may use every service on this machine for 1h/, { timeoutMs: 15000 })

    const aclFile = path.join(serverHome, '.hole', 'acl.json')
    const acl = JSON.parse(fs.readFileSync(aclFile, 'utf8'))
    const guestEntry = Object.keys(acl).find(name => name.startsWith('guest-'))
    assert.ok(guestEntry, 'pairing must add a guest entry')
    assert.ok(Math.abs(acl[guestEntry].expires - (Date.now() + 3600e3)) < 60e3, 'the hour counts from pairing')
    assert.match(await runHoleAsync(serverHome, ['acl', 'list']), /guest-[0-9a-f]{8}.*all services\s+\((59m|1h) left\)/)

    // Shorten the hour so the test can watch it end.
    const expires = Date.now() + 12000
    acl[guestEntry].expires = expires
    fs.writeFileSync(aclFile, JSON.stringify(acl))

    const key = openKey
    await runHoleAsync(ownerHome, ['add', 'ci-guest', key, '--relay', relayAddr])

    const openTunnel = async (home) => {
      const port = await freePort()
      const tunnel = spawnHole(['tunnel', 'ci-guest', '--port', String(port)], { home })
      started.push(tunnel)
      await waitForOutput(tunnel, new RegExp(`Proxy\\s+:\\s+127\\.0\\.0\\.1:${port}`), { timeoutMs: 30000 })
      return port
    }
    const echoes = (port) => Promise.race([
      sendAndReceive(port, 'guest-check').then((r) => r === 'guest-check', () => false),
      new Promise((resolve) => setTimeout(() => resolve(false), 8000))
    ])

    const guestPort = await openTunnel(guestHome)
    const held = net.connect(guestPort, '127.0.0.1')
    const closed = new Promise((resolve) => held.once('close', () => resolve(Date.now())))
    held.on('error', () => {})
    const reply = new Promise((resolve) => held.once('data', (d) => resolve(String(d))))
    held.write('still-open')
    assert.equal(await reply, 'still-open', 'the guest gets through while its time lasts')
    assert.ok(Date.now() < expires, 'the check above ran before the expiry')

    const closedAt = await Promise.race([closed, new Promise((resolve) => setTimeout(() => resolve(null), 30000))])
    assert.ok(closedAt, 'the open connection must be closed at the expiry')
    assert.ok(closedAt >= expires - 500, `the connection must last until the expiry (closed ${expires - closedAt}ms early)`)
    assert.equal(await echoes(guestPort), false, 'a new connection after the expiry must be refused')
    // The session this guest opened back when the machine was open ends too:
    // its key was listed since, and that listing has run out.
    await new Promise((resolve) => setTimeout(resolve, 4000))
    assert.equal(earlyClosed, true, 'an earlier session of a key that was listed and expired is closed')
    const ownerPort = await openTunnel(ownerHome)
    assert.equal(await echoes(ownerPort), true, 'the owner still gets in after the guest expired')

    // Revoking an entry closes its open connections too.
    const ownerHeld = net.connect(ownerPort, '127.0.0.1')
    ownerHeld.on('error', () => {})
    const ownerClosed = new Promise((resolve) => ownerHeld.once('close', () => resolve(true)))
    const ownerReply = new Promise((resolve) => ownerHeld.once('data', (d) => resolve(String(d))))
    ownerHeld.write('before-revoke')
    assert.equal(await ownerReply, 'before-revoke')
    await runHoleAsync(serverHome, ['acl', 'add', 'spare', 'e'.repeat(64)])
    await runHoleAsync(serverHome, ['acl', 'remove', 'laptop'])
    assert.equal(await Promise.race([ownerClosed, new Promise((resolve) => setTimeout(() => resolve(false), 15000))]), true, 'a removed entry loses its open connection')
    assert.equal(await echoes(ownerPort), false)
  } finally {
    for (const child of started.reverse()) await stopProcess(child)
    await new Promise((resolve) => echoServer?.close(resolve) ?? resolve())
    for (const home of [serverHome, ownerHome, guestHome, relayHome]) removeTempHome(home)
  }
})
