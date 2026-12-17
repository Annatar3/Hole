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
