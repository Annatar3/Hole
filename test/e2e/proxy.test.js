import test from 'node:test'
import assert from 'node:assert/strict'
import net from 'net'
import http from 'node:http'
import fs from 'node:fs'
import path from 'node:path'
import DHT from 'hyperdht'
import { codeSeed } from '../../lib/invite.js'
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

// Reads from `socket` until at least `n` bytes have arrived, then resolves
// with the first `n` bytes and any leftover as `rest`.
function recvExact (socket, n) {
  return new Promise((resolve, reject) => {
    let buf = Buffer.alloc(0)
    const onData = (chunk) => {
      buf = Buffer.concat([buf, chunk])
      if (buf.length >= n) {
        cleanup()
        resolve({ head: buf.slice(0, n), rest: buf.slice(n) })
      }
    }
    const onError = (e) => { cleanup(); reject(e) }
    function cleanup () {
      socket.removeListener('data', onData)
      socket.removeListener('error', onError)
    }
    socket.on('data', onData)
    socket.once('error', onError)
  })
}

function buildConnectRequestIPv4 (host, port) {
  const parts = host.split('.').map(Number)
  const buf = Buffer.alloc(10)
  buf[0] = 0x05
  buf[1] = 0x01
  buf[2] = 0x00
  buf[3] = 0x01
  buf[4] = parts[0]; buf[5] = parts[1]; buf[6] = parts[2]; buf[7] = parts[3]
  buf.writeUInt16BE(port, 8)
  return buf
}

// Performs a real SOCKS5 handshake against `hole proxy`'s local listener and
// returns a connected socket ready to exchange application bytes.
async function socks5Connect (socksPort, targetHost, targetPort) {
  const sock = net.connect(socksPort, '127.0.0.1')
  await new Promise((resolve, reject) => {
    sock.once('connect', resolve)
    sock.once('error', reject)
  })

  sock.write(Buffer.from([0x05, 0x01, 0x00])) // version 5, 1 method, no-auth
  const { head: methodReply, rest: r1 } = await recvExact(sock, 2)
  assert.deepEqual(methodReply, Buffer.from([0x05, 0x00]), 'server must accept no-auth')

  sock.write(buildConnectRequestIPv4(targetHost, targetPort))
  let connectReply = r1
  while (connectReply.length < 10) {
    const { head } = await recvExact(sock, 10 - connectReply.length)
    connectReply = Buffer.concat([connectReply, head])
  }
  assert.equal(connectReply[0], 0x05)
  assert.equal(connectReply[1], 0x00, 'CONNECT must succeed')

  return sock
}

test('local relay + hole up --proxy + hole proxy relays a SOCKS5 CONNECT over HyperDHT', { timeout: 90000 }, async () => {
  const serverHome = makeTempHome('hole-e2e-proxy-server-')
  const clientHome = makeTempHome('hole-e2e-proxy-client-')
  const relayHome  = makeTempHome('hole-e2e-proxy-relay-')
  let echoServer
  let relay
  let up
  let proxy

  try {
    const echo = await startEchoServer()
    echoServer = echo.server
    const relayPort = await freePort()
    const socksPort = await freePort()
    const relayAddr = `127.0.0.1:${relayPort}`

    relay = spawnHole(['relay', '--host', '127.0.0.1', '--port', String(relayPort)], { home: relayHome })
    await waitForOutput(relay, /Relay ready/, { timeoutMs: 20000 })

    // --proxy-allow-lan is required here because the test target is 127.0.0.1;
    // real deployments should leave it off unless the exit node's LAN is trusted.
    up = spawnHole(['up', '--name', 'ci-exit', '--proxy', '--proxy-open', '--proxy-allow-lan', '--relay', relayAddr], { home: serverHome })
    const upOutput = await waitForOutput(up, /Waiting for connections/, { timeoutMs: 30000 })
    const keys = [...upOutput.matchAll(/key:\s+([0-9a-f]{64})/gi)].map(m => m[1])
    const proxyKey = keys[keys.length - 1]
    assert.match(proxyKey, /^[0-9a-f]{64}$/)

    proxy = spawnHole(['proxy', proxyKey, '--port', String(socksPort), '--relay', relayAddr], { home: clientHome })
    await waitForOutput(proxy, new RegExp(`SOCKS5\\s+:\\s+127\\.0\\.0\\.1:${socksPort}`), { timeoutMs: 30000 })

    const sock = await socks5Connect(socksPort, '127.0.0.1', echo.port)
    const payload = `hole-proxy-e2e-${Date.now()}`

    const response = await new Promise((resolve, reject) => {
      const chunks = []
      const timer = setTimeout(() => reject(new Error('Timed out waiting for echo response')), 15000)
      sock.on('data', (chunk) => {
        chunks.push(chunk)
        const data = Buffer.concat(chunks).toString()
        if (data.length >= payload.length) {
          clearTimeout(timer)
          sock.end()
          resolve(data)
        }
      })
      sock.once('error', (e) => { clearTimeout(timer); reject(e) })
      sock.write(payload)
    })

    assert.equal(response, payload)
  } finally {
    await stopProcess(proxy)
    await stopProcess(up)
    await stopProcess(relay)
    await new Promise((resolve) => echoServer?.close(resolve) ?? resolve())
    removeTempHome(serverHome)
    removeTempHome(clientHome)
    removeTempHome(relayHome)
  }
})

test('hole up --proxy refuses to dial private addresses unless --proxy-allow-lan is set', { timeout: 90000 }, async () => {
  const serverHome = makeTempHome('hole-e2e-proxy-guard-server-')
  const clientHome = makeTempHome('hole-e2e-proxy-guard-client-')
  const relayHome  = makeTempHome('hole-e2e-proxy-guard-relay-')
  let echoServer
  let relay
  let up
  let proxy

  try {
    const echo = await startEchoServer()
    echoServer = echo.server
    const relayPort = await freePort()
    const socksPort = await freePort()
    const relayAddr = `127.0.0.1:${relayPort}`

    relay = spawnHole(['relay', '--host', '127.0.0.1', '--port', String(relayPort)], { home: relayHome })
    await waitForOutput(relay, /Relay ready/, { timeoutMs: 20000 })

    up = spawnHole(['up', '--name', 'ci-exit-guarded', '--proxy', '--proxy-open', '--relay', relayAddr], { home: serverHome })
    const upOutput = await waitForOutput(up, /Waiting for connections/, { timeoutMs: 30000 })
    const keys = [...upOutput.matchAll(/key:\s+([0-9a-f]{64})/gi)].map(m => m[1])
    const proxyKey = keys[keys.length - 1]

    proxy = spawnHole(['proxy', proxyKey, '--port', String(socksPort), '--relay', relayAddr], { home: clientHome })
    await waitForOutput(proxy, new RegExp(`SOCKS5\\s+:\\s+127\\.0\\.0\\.1:${socksPort}`), { timeoutMs: 30000 })

    const sock = net.connect(socksPort, '127.0.0.1')
    await new Promise((resolve, reject) => {
      sock.once('connect', resolve)
      sock.once('error', reject)
    })
    sock.write(Buffer.from([0x05, 0x01, 0x00]))
    await recvExact(sock, 2)

    sock.write(buildConnectRequestIPv4('127.0.0.1', echo.port))
    const { head: connectReply } = await recvExact(sock, 10)
    assert.equal(connectReply[0], 0x05)
    assert.notEqual(connectReply[1], 0x00, 'CONNECT to a private address must be refused by default')

    // A SOCKS5 client normally resets its side right after a rejected CONNECT.
    // The exit node must not treat that as an unhandled error and crash.
    sock.destroy()
    await new Promise((resolve) => setTimeout(resolve, 2000))
    assert.equal(up.exitCode, null, '`hole up --proxy` must still be running after a rejected + reset connection')
  } finally {
    await stopProcess(proxy)
    await stopProcess(up)
    await stopProcess(relay)
    await new Promise((resolve) => echoServer?.close(resolve) ?? resolve())
    removeTempHome(serverHome)
    removeTempHome(clientHome)
    removeTempHome(relayHome)
  }
})

test('proxy exit ignores a CONNECT header whose port is not a plain port number', { timeout: 90000 }, async () => {
  const serverHome = makeTempHome('hole-e2e-proxy-guard-server-')
  const relayHome  = makeTempHome('hole-e2e-proxy-guard-relay-')
  let relay
  let up
  let dht
  let reached = 0
  const local = net.createServer((socket) => { reached++; socket.destroy() })

  try {
    await new Promise((resolve) => local.listen(0, '127.0.0.1', resolve))
    const relayPort = await freePort()
    const relayAddr = `127.0.0.1:${relayPort}`
    relay = spawnHole(['relay', '--host', '127.0.0.1', '--port', String(relayPort)], { home: relayHome })
    await waitForOutput(relay, /Relay ready/, { timeoutMs: 20000 })

    up = spawnHole(['up', '--name', 'ci-guard', '--proxy', '--proxy-open', '--relay', relayAddr], { home: serverHome })
    const upOutput = await waitForOutput(up, /Waiting for connections/, { timeoutMs: 30000 })
    const proxyKey = [...upOutput.matchAll(/key:\s+([0-9a-f]{64})/gi)].map(m => m[1]).pop()

    dht = new DHT({ bootstrap: [relayAddr] })
    await dht.ready()
    const send = (header) => new Promise((resolve) => {
      const conn = dht.connect(Buffer.from(proxyKey, 'hex'))
      let reply = ''
      conn.on('data', (d) => { reply += d })
      conn.on('error', () => {})
      conn.on('close', () => resolve(reply))
      conn.write(JSON.stringify(header) + '\n')
      setTimeout(() => conn.destroy(), 8000).unref()
    })

    const inside = { host: '127.0.0.1', port: local.address().port }
    for (const port of [inside, `/tmp/x.sock`, 70000, -1, 1.5, null]) {
      const reply = await send({ host: '1.1.1.1', port })
      assert.doesNotMatch(reply, /"ok":true/, JSON.stringify(port))
    }
    assert.match(await send(inside), /private address/)
    assert.equal(reached, 0)
    assert.equal(up.exitCode, null, `agent must survive bad headers:\n${up.output}`)
  } finally {
    await dht?.destroy()
    await stopProcess(up)
    await stopProcess(relay)
    await new Promise((resolve) => local.close(resolve))
    removeTempHome(serverHome)
    removeTempHome(relayHome)
  }
})

// A stand-in for the desktop's settings tool, so the suite never touches the
// real system proxy. Each key is a file in FAKE_GS_DIR.
function fakeGsettings (dir) {
  const bin = path.join(dir, 'bin')
  const store = path.join(dir, 'store')
  fs.mkdirSync(bin)
  fs.mkdirSync(store)
  fs.writeFileSync(path.join(bin, 'gsettings'), `#!/bin/sh
f="$FAKE_GS_DIR/$2.$3"
case "$1" in
  get) if [ -f "$f" ]; then cat "$f"; else echo "''"; fi ;;
  set) printf '%s\\n' "$4" > "$f" ;;
esac
`, { mode: 0o755 })
  const file = (key) => path.join(store, key)
  const get = (key) => fs.readFileSync(file(key), 'utf8').trim()
  const set = (key, value) => fs.writeFileSync(file(key), value + '\n')
  set('org.gnome.system.proxy.mode', "'none'")
  set('org.gnome.system.proxy.http.host', "'corp.example'")
  set('org.gnome.system.proxy.http.port', '3128')
  return {
    get,
    env: { PATH: `${bin}:${process.env.PATH}`, FAKE_GS_DIR: store, XDG_CURRENT_DESKTOP: 'GNOME', HOLE_SYSTEM_PROXY: '' }
  }
}

function proxyGet (proxyPort, url) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port: proxyPort, method: 'GET', path: url, headers: { Host: new URL(url).host } }, (res) => {
      let body = ''
      res.on('data', (d) => { body += d })
      res.on('end', () => resolve({ status: res.statusCode, body }))
    })
    req.setTimeout(20000, () => req.destroy(new Error('proxy request timed out')))
    req.on('error', reject)
    req.end()
  })
}

function proxyConnectGet (proxyPort, host, port, pathName) {
  return new Promise((resolve, reject) => {
    const sock = net.connect(proxyPort, '127.0.0.1')
    let buf = ''
    let tunneled = false
    const timer = setTimeout(() => { sock.destroy(); reject(new Error(`CONNECT timed out: ${buf}`)) }, 20000)
    sock.on('error', (e) => { clearTimeout(timer); reject(e) })
    sock.on('connect', () => sock.write(`CONNECT ${host}:${port} HTTP/1.1\r\nHost: ${host}:${port}\r\n\r\n`))
    sock.on('data', (d) => {
      buf += d
      if (!tunneled && buf.includes('\r\n\r\n')) {
        tunneled = true
        const status = buf.split(' ')[1]
        buf = ''
        if (status !== '200') { clearTimeout(timer); sock.destroy(); return resolve({ status }) }
        sock.write(`GET ${pathName} HTTP/1.1\r\nHost: ${host}\r\nConnection: close\r\n\r\n`)
      }
    })
    sock.on('close', () => { clearTimeout(timer); resolve({ status: '200', body: buf }) })
  })
}

const exited = (child) => new Promise((resolve) => child.exitCode !== null ? resolve() : child.once('exit', resolve))

test('hole up --proxy pairs a device by code, and hole vpn browses through it with the system proxy set and restored', { timeout: 240000 }, async () => {
  const exitHome     = makeTempHome('hole-e2e-vpn-exit-')
  const clientHome   = makeTempHome('hole-e2e-vpn-client-')
  const strangerHome = makeTempHome('hole-e2e-vpn-stranger-')
  const relayHome    = makeTempHome('hole-e2e-vpn-relay-')
  const gs = fakeGsettings(clientHome)
  const statePath = path.join(clientHome, '.hole', 'system-proxy.json')
  const procs = []
  let origin

  const settings = () => ['mode', 'http.host', 'http.port', 'https.host', 'socks.host'].map(k => gs.get(`org.gnome.system.proxy.${k}`).replace(/^'|'$/g, '')).join(' ')
  const startVpn = async (args, port) => {
    const child = spawnHole(['vpn', ...args, '--port', String(port)], { home: clientHome, extraEnv: gs.env })
    procs.push(child)
    await waitForOutput(child, /Press Ctrl\+C to stop/, { timeoutMs: 60000 })
    return child
  }

  try {
    origin = http.createServer((req, res) => res.end(`origin saw ${req.method} ${req.url} host=${req.headers.host} proxy=${req.headers['proxy-connection'] ?? 'none'}`))
    await new Promise((resolve) => origin.listen(0, '127.0.0.1', resolve))
    const originPort = origin.address().port

    const relayPort = await freePort()
    const relayAddr = `127.0.0.1:${relayPort}`
    const relay = spawnHole(['relay', '--host', '127.0.0.1', '--port', String(relayPort)], { home: relayHome })
    procs.push(relay)
    await waitForOutput(relay, /Relay ready/, { timeoutMs: 20000 })

    // No ACL and no --proxy-open: the exit starts closed and offers a code.
    const up = spawnHole(['up', '--name', 'ci-vpn-exit', '--proxy', '--proxy-allow-lan', '--relay', relayAddr], { home: exitHome })
    procs.push(up)
    const upOut = await waitForOutput(up, /hole vpn (?:[a-z]+-){5}\d{4}/, { timeoutMs: 45000 })
    const code = upOut.match(/hole vpn ((?:[a-z]+-){5}\d{4})/)[1]
    const proxyKey = [...upOut.matchAll(/key:\s+([0-9a-f]{64})/gi)].map(m => m[1]).pop()

    // Before anyone is paired, the exit refuses a device that only has its key.
    const strangerPort = await freePort()
    const stranger = spawnHole(['proxy', proxyKey, '--port', String(strangerPort), '--relay', relayAddr], { home: strangerHome })
    procs.push(stranger)
    await waitForOutput(stranger, /Press Ctrl\+C to stop/, { timeoutMs: 30000 })
    assert.equal((await proxyGet(strangerPort, `http://127.0.0.1:${originPort}/stranger`)).status, 502)

    // The key the code derives is visible to DHT nodes, so reaching it must
    // not be enough: without proof of the code itself the exit sends nothing,
    // grants nothing, and the code stays usable.
    const snoop = new DHT({ bootstrap: [relayAddr] })
    try {
      const inviteKey = DHT.keyPair(codeSeed('invite', code)).publicKey
      for (const firstBytes of [null, JSON.stringify({ proof: 'ab'.repeat(32) }) + '\n']) {
        const conn = snoop.connect(inviteKey)
        conn.on('error', () => {})
        let got = ''
        conn.on('data', (d) => { got += d })
        await new Promise((resolve, reject) => { conn.once('open', resolve); conn.once('error', reject) })
        if (firstBytes) conn.write(firstBytes)
        await Promise.race([new Promise((resolve) => conn.once('close', resolve)), new Promise((resolve) => setTimeout(resolve, firstBytes ? 5000 : 1500))])
        conn.destroy()
        assert.equal(got, '', 'a peer without the code learns nothing about the exit')
      }
    } finally {
      await snoop.destroy()
    }
    assert.equal(fs.existsSync(path.join(exitHome, '.hole', 'acl.json')), false)

    const port1 = await freePort()
    const vpn = await startVpn([code, '--relay', relayAddr], port1)
    assert.match(vpn.output, /Your system proxy now points here/)
    assert.match(vpn.output, /Exit\s+: ci-vpn-exit .* at \d+\.\d+\.\d+\.\d+/)
    await waitForOutput(up, /Paired with [0-9a-f]{16}/, { timeoutMs: 10000 })
    const acl = JSON.parse(fs.readFileSync(path.join(exitHome, '.hole', 'acl.json'), 'utf8'))
    const clientKey = (await runHoleAsync(clientHome, ['key', '--raw'])).trim()
    assert.deepEqual(Object.values(acl), [{ key: clientKey, services: ['proxy'] }])

    assert.equal(settings(), `manual 127.0.0.1 ${port1} 127.0.0.1 127.0.0.1`)
    assert.equal(fs.statSync(statePath).mode & 0o777, 0o600)

    const plain = await proxyGet(port1, `http://127.0.0.1:${originPort}/plain?x=1`)
    assert.equal(plain.status, 200)
    assert.equal(plain.body, `origin saw GET /plain?x=1 host=127.0.0.1:${originPort} proxy=none`)
    const tunneled = await proxyConnectGet(port1, '127.0.0.1', originPort, '/tunneled')
    assert.match(tunneled.body, /origin saw GET \/tunneled/)

    // A tunnel opened for one plain-HTTP request carries that request only,
    // even when the origin keeps the connection alive. Otherwise a browser
    // could reuse it and hand this origin a request meant for another site.
    let hostileSaw = ''
    const hostileSockets = new Set()
    let probe
    const hostile = net.createServer((sock) => {
      hostileSockets.add(sock)
      sock.on('error', () => {})
      sock.on('data', (d) => {
        hostileSaw += d
        sock.write('HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok')
      })
    })
    await new Promise((resolve) => hostile.listen(0, '127.0.0.1', resolve))
    try {
      const hp = hostile.address().port
      const sock = probe = net.connect(port1, '127.0.0.1')
      sock.on('error', () => {})
      let answer = ''
      sock.on('data', (d) => { answer += d })
      const closed = new Promise((resolve) => sock.once('close', resolve))
      sock.write(`POST http://127.0.0.1:${hp}/first HTTP/1.1\r\nHost: 127.0.0.1:${hp}\r\nContent-Length: 4\r\n\r\nbody`)
      for (let i = 0; i < 100 && !answer.includes('ok'); i++) await new Promise((resolve) => setTimeout(resolve, 100))
      assert.match(answer, /200 OK[\s\S]*ok$/)
      sock.write(`GET http://other.example/second HTTP/1.1\r\nHost: other.example\r\nCookie: secret=1\r\n\r\n`)
      await Promise.race([closed, new Promise((resolve) => setTimeout(resolve, 5000))])
      assert.equal(sock.destroyed, true, 'the connection is closed, not reused')
      sock.destroy()
      assert.match(hostileSaw, /^POST \/first HTTP\/1\.1\r\n[\s\S]*\r\n\r\nbody$/)
      assert.doesNotMatch(hostileSaw, /second|secret/)
    } finally {
      probe?.destroy()
      for (const sock of hostileSockets) sock.destroy()
      await new Promise((resolve) => hostile.close(resolve))
    }

    // The stranger is still refused after someone else paired.
    assert.equal((await proxyGet(strangerPort, `http://127.0.0.1:${originPort}/stranger2`)).status, 502)

    // Ctrl+C puts the previous settings back, including ones hole never set.
    vpn.kill('SIGINT')
    await exited(vpn)
    assert.equal(settings(), 'none corp.example 3128  ')
    assert.equal(fs.existsSync(statePath), false)

    // A hard kill cannot restore. The settings stay pointed at the dead port
    // (nothing leaks), and the next start restores before it saves again.
    const port2 = await freePort()
    const second = await startVpn([], port2)
    assert.equal(settings(), `manual 127.0.0.1 ${port2} 127.0.0.1 127.0.0.1`)
    second.kill('SIGKILL')
    await exited(second)
    assert.equal(settings(), `manual 127.0.0.1 ${port2} 127.0.0.1 127.0.0.1`)

    const port3 = await freePort()
    const third = await startVpn(['ci-vpn-exit'], port3)
    assert.equal(settings(), `manual 127.0.0.1 ${port3} 127.0.0.1 127.0.0.1`)
    third.kill('SIGTERM')
    await exited(third)
    assert.equal(settings(), 'none corp.example 3128  ', 'the original settings survive a crash in between')

    // And `hole vpn off` is the manual way out after a crash.
    const fourth = await startVpn([], await freePort())
    fourth.kill('SIGKILL')
    await exited(fourth)
    assert.match(await runHoleAsync(clientHome, ['vpn', 'off'], { extraEnv: gs.env }), /System proxy restored/)
    assert.equal(settings(), 'none corp.example 3128  ')
    assert.match(await runHoleAsync(clientHome, ['vpn', 'off'], { extraEnv: gs.env }), /Nothing to restore/)

    // `hole vpn off` also stops a running one, which restores on its way out.
    const fifth = await startVpn([], await freePort())
    assert.match(await runHoleAsync(clientHome, ['vpn', 'off'], { extraEnv: gs.env }), /System proxy restored/)
    await exited(fifth)
    assert.match(fifth.output, /System proxy restored/)
    assert.equal(settings(), 'none corp.example 3128  ')
  } finally {
    for (const child of procs.reverse()) await stopProcess(child)
    await new Promise((resolve) => origin?.close(resolve) ?? resolve())
    for (const home of [exitHome, clientHome, strangerHome, relayHome]) removeTempHome(home)
  }
})
