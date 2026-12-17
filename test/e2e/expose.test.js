import test from 'node:test'
import assert from 'node:assert/strict'
import crypto from 'crypto'
import fs from 'fs'
import http from 'http'
import net from 'net'
import os from 'os'
import path from 'path'
import { once } from 'events'
import DHT from 'hyperdht'
import { WebSocket, WebSocketServer } from 'ws'
import { deriveServiceKeyPair } from '../../lib/identity.js'
import {
  freePort,
  makeTempHome,
  removeTempHome,
  runHoleAsync,
  spawnHole,
  stopProcess,
  waitForOutput
} from '../helpers.js'

const lanAddress = Object.values(os.networkInterfaces()).flat().find((i) => i.family === 'IPv4' && !i.internal)?.address

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))

// HTTP + WebSocket echo origin that records what each request looked like on arrival.
function startOrigin () {
  const seen = new Map()
  const server = http.createServer((req, res) => {
    const chunks = []
    req.on('data', (c) => chunks.push(c))
    req.on('end', () => {
      seen.set(req.url, req.headers)
      res.end(req.method === 'POST' ? Buffer.concat(chunks) : `hello from origin ${req.url}`)
    })
  })
  const wss = new WebSocketServer({ server })
  wss.on('connection', (ws, req) => {
    seen.set(req.url, req.headers)
    ws.on('message', (data) => ws.send(String(data)))
  })
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve({ server, wss, seen, port: server.address().port }))
  })
}

async function stopOrigin (origin) {
  if (!origin?.server.listening) return
  for (const ws of origin.wss.clients) ws.terminate()
  origin.server.closeAllConnections()
  await new Promise((resolve) => origin.server.close(resolve))
}

function request (port, host, { method = 'GET', path = '/', headers = {}, body, address = '127.0.0.1' } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: address, port, method, path, agent: false, headers: { host, ...headers } }, (res) => {
      const chunks = []
      res.on('data', (c) => chunks.push(c))
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks) }))
    })
    req.on('error', reject)
    req.setTimeout(15000, () => req.destroy(new Error(`request to ${host}${path} timed out`)))
    req.end(body)
  })
}

// Sends raw bytes and resolves with everything the gateway answers until it
// goes quiet, so a test controls framing the http client would normalise.
function rawExchange (port, bytes) {
  return new Promise((resolve, reject) => {
    const sock = net.connect(port, '127.0.0.1')
    let out = ''
    let quiet
    sock.on('data', (d) => {
      out += d
      clearTimeout(quiet)
      quiet = setTimeout(() => { sock.destroy(); resolve(out) }, 1500)
    })
    sock.once('error', reject)
    sock.once('connect', () => sock.write(bytes))
    setTimeout(() => { sock.destroy(); resolve(out) }, 10000).unref()
  })
}

async function pollRequest (port, host, path, done, timeoutMs) {
  const deadline = Date.now() + timeoutMs
  let last
  while (Date.now() < deadline) {
    last = await request(port, host, { path }).catch((e) => ({ status: 0, body: Buffer.from(e.message) }))
    if (done(last)) return last
    await sleep(250)
  }
  return last
}

async function startExpose (home, args) {
  const child = spawnHole(['expose', ...args], { home })
  const out = await waitForOutput(child, /Press Ctrl\+C to stop/, { timeoutMs: 45000 })
  const match = out.match(/^\s+(http:\/\/[a-z2-7]{10}-\d+\.localhost:\d+)\s*$/m)
  assert.ok(match, `expose must print a public URL:\n${out}`)
  return { child, host: new URL(match[1]).host }
}

function wsEcho (gwPort, host, message) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(`ws://127.0.0.1:${gwPort}/ws-echo`, { headers: { Host: host } })
    const timer = setTimeout(() => { ws.terminate(); reject(new Error('WebSocket echo timed out')) }, 15000)
    ws.once('open', () => ws.send(message))
    ws.once('message', (data) => { clearTimeout(timer); ws.close(); resolve(String(data)) })
    ws.once('unexpected-response', (req, res) => { clearTimeout(timer); ws.terminate(); resolve(`HTTP ${res.statusCode}`) })
    ws.once('error', (e) => { clearTimeout(timer); reject(e) })
  })
}

test('hole gateway + hole expose serve a local web server at a public URL', { timeout: 240000 }, async (t) => {
  const relayHome   = makeTempHome('hole-e2e-expose-relay-')
  const gatewayHome = makeTempHome('hole-e2e-expose-gateway-')
  const exposeHome  = makeTempHome('hole-e2e-expose-client-')
  const strayHome   = makeTempHome('hole-e2e-expose-stray-')
  const procs = []
  let web
  let admin

  try {
    web   = await startOrigin()
    admin = await startOrigin()
    const relayPort = await freePort()
    const gwPort    = await freePort()
    const relayAddr = `127.0.0.1:${relayPort}`
    const gatewayOrigin = `http://127.0.0.1:${gwPort}`
    const gatewayArgs = ['gateway', '--domain', 'localhost', '--port', String(gwPort), '--relay', relayAddr]

    const relay = spawnHole(['relay', '--host', '127.0.0.1', '--port', String(relayPort)], { home: relayHome })
    procs.push(relay)
    await waitForOutput(relay, /Relay ready/, { timeoutMs: 20000 })

    let gateway = spawnHole(gatewayArgs, { home: gatewayHome })
    procs.push(gateway)
    const gatewayOut = await waitForOutput(gateway, /Gateway ready/, { timeoutMs: 30000 })
    const token = gatewayOut.match(/--token ([0-9a-f]{32})/)?.[1]
    assert.ok(token, `gateway must print its generated token:\n${gatewayOut}`)

    await t.test('a wrong token is refused and nothing is saved', async () => {
      const out = await runHoleAsync(strayHome, ['expose', String(web.port), '--gateway', gatewayOrigin, '--token', 'not-the-token', '--relay', relayAddr], { expectCode: 1, timeoutMs: 60000 })
      assert.match(out, /refused the tunnel: invalid token/)
      assert.equal(fs.existsSync(path.join(strayHome, '.hole', 'gateway.json')), false)
    })

    await t.test('a token saved for one gateway is not sent to another', async () => {
      const dir = path.join(strayHome, '.hole')
      fs.mkdirSync(dir, { recursive: true })
      fs.writeFileSync(path.join(dir, 'gateway.json'), JSON.stringify({ gateway: 'http://127.0.0.1:1', token }))
      const out = await runHoleAsync(strayHome, ['expose', String(web.port), '--gateway', gatewayOrigin, '--relay', relayAddr], { expectCode: 1, timeoutMs: 60000 })
      assert.match(out, /requires a token/)
      fs.rmSync(path.join(dir, 'gateway.json'))
    })

    await t.test('without --bind or TLS the gateway is reachable on loopback only', { skip: !lanAddress && 'no non-loopback IPv4 interface' }, async () => {
      await assert.rejects(request(gwPort, 'localhost', { address: lanAddress }), /ECONNREFUSED/)
    })

    const site = await startExpose(exposeHome, [String(web.port), '--gateway', gatewayOrigin, '--token', token, '--relay', relayAddr])
    procs.push(site.child)

    await t.test('a request body cannot become the next visitor request', async () => {
      const inner = 'GET /smuggled HTTP/1.1\r\nHost: x\r\nX-Pad: '
      const chunked = `GET /carrier-te HTTP/1.1\r\nHost: ${site.host}\r\nTransfer-Encoding: chunked\r\n\r\n${inner.length.toString(16)}\r\n${inner}\r\n0\r\n\r\n`
      const unframed = `GET /carrier-cl HTTP/1.1\r\nHost: ${site.host}\r\nConnection: content-length\r\nContent-Length: ${inner.length}\r\n\r\n${inner}`

      for (const [name, bytes] of [['te', chunked], ['cl', unframed]]) {
        assert.match(await rawExchange(gwPort, bytes), /^HTTP\/1\.1 200 /, name)
        const next = await request(gwPort, site.host, { path: `/victim-${name}`, headers: { cookie: 'session=secret' } })
        assert.equal(String(next.body), `hello from origin /victim-${name}`)
        assert.equal(web.seen.get(`/victim-${name}`)?.cookie, 'session=secret')
      }
      assert.equal(web.seen.has('/smuggled'), false)
    })

    await t.test('an Upgrade the origin does not accept is not spliced into a raw pipe', async () => {
      const paths = []
      const plain = http.createServer((req, res) => { paths.push(req.url); res.end('plain') })
      await new Promise((resolve) => plain.listen(0, '127.0.0.1', resolve))
      t.after(() => { plain.closeAllConnections(); plain.close() })
      const tun = await startExpose(strayHome, [String(plain.address().port), '--gateway', gatewayOrigin, '--token', token, '--relay', relayAddr])
      procs.push(tun.child)

      const out = await rawExchange(gwPort,
        `GET /first HTTP/1.1\r\nHost: ${tun.host}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n` +
        `GET /second HTTP/1.1\r\nHost: ${tun.host}\r\nX-Forwarded-For: 6.6.6.6\r\n\r\n`)
      assert.match(out, /^HTTP\/1\.1 200 /)
      await sleep(500)
      assert.deepEqual(paths, ['/first'])
      await stopProcess(tun.child)
    })

    await t.test('gateway and token are saved with mode 0600 after the first success', () => {
      const file = path.join(exposeHome, '.hole', 'gateway.json')
      assert.deepEqual(JSON.parse(fs.readFileSync(file, 'utf8')), { gateway: gatewayOrigin, token })
      assert.equal(fs.statSync(file).mode & 0o777, 0o600)
    })

    await t.test('GET returns the origin body with forwarding headers', async () => {
      const res = await request(gwPort, site.host, { path: '/get-check' })
      assert.equal(res.status, 200)
      assert.equal(res.body.toString(), 'hello from origin /get-check')
      const seen = web.seen.get('/get-check')
      assert.equal(seen.host, site.host)
      assert.equal(seen['x-forwarded-host'], site.host)
      assert.equal(seen['x-forwarded-proto'], 'http')
      assert.equal(seen['x-forwarded-for'], '127.0.0.1')
    })

    await t.test('a 150 KB POST body round-trips byte for byte', async () => {
      const payload = crypto.randomBytes(150 * 1024)
      const res = await request(gwPort, site.host, { method: 'POST', path: '/post-check', body: payload, headers: { 'content-type': 'application/octet-stream' } })
      assert.equal(res.status, 200)
      assert.equal(res.body.length, payload.length)
      assert.ok(res.body.equals(payload), 'echoed body differs from the one sent')
    })

    await t.test('only the gateway can open a stream to the exposer', async () => {
      const master = fs.readFileSync(path.join(exposeHome, '.hole', 'keypair')).subarray(32)
      const exposerKey = deriveServiceKeyPair(master, `expose:${web.port}`).publicKey
      const dht = new DHT({ bootstrap: [relayAddr] })
      try {
        const conn = dht.connect(exposerKey)
        const outcome = await new Promise((resolve) => {
          const timer = setTimeout(() => resolve('timeout'), 20000)
          conn.once('data', (d) => { clearTimeout(timer); resolve(`data: ${String(d).split('\r\n')[0]}`) })
          conn.once('error', (e) => { clearTimeout(timer); resolve(`error: ${e.code ?? e.message}`) })
          conn.once('open', () => conn.write(`GET /stranger HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n`))
        })
        conn.destroy()
        assert.match(outcome, /^error: /, `a stranger must be firewalled, got ${outcome}`)
        assert.equal(web.seen.has('/stranger'), false)
      } finally {
        await dht.destroy()
      }
    })

    await t.test('an unknown label is a 404 for HTTP and WebSocket', async () => {
      const stranger = `aaaaaaaaaa-1.localhost:${gwPort}`
      assert.equal((await request(gwPort, stranger)).status, 404)
      assert.equal(await wsEcho(gwPort, stranger, 'x'), 'HTTP 404')
    })

    await t.test('a WebSocket echoes through the tunnel', async () => {
      assert.equal(await wsEcho(gwPort, site.host, 'ping through hole'), 'ping through hole')
      assert.equal(web.seen.get('/ws-echo')['x-forwarded-host'], site.host)
    })

    // Same HOME and no --gateway/--token, so the saved settings must be used.
    const guarded = await startExpose(exposeHome, [String(admin.port), '--auth', 'u:p', '--rewrite-host', '--relay', relayAddr])
    procs.push(guarded.child)

    await t.test('--auth: 401 without or with wrong credentials', async () => {
      const none = await request(gwPort, guarded.host, { path: '/no-creds' })
      assert.equal(none.status, 401)
      assert.equal(none.headers['www-authenticate'], 'Basic realm="hole"')
      const wrong = await request(gwPort, guarded.host, { path: '/wrong-creds', headers: { authorization: `Basic ${Buffer.from('u:nope').toString('base64')}` } })
      assert.equal(wrong.status, 401)
      assert.equal(admin.seen.has('/no-creds') || admin.seen.has('/wrong-creds'), false, 'refused requests must not reach the origin')
    })

    await t.test('--auth: correct credentials reach the origin without Authorization', async () => {
      const res = await request(gwPort, guarded.host, { path: '/with-creds', headers: { authorization: `Basic ${Buffer.from('u:p').toString('base64')}` } })
      assert.equal(res.status, 200)
      assert.equal('authorization' in admin.seen.get('/with-creds'), false)
    })

    await t.test('--rewrite-host: the origin sees Host localhost:<port>', () => {
      const seen = admin.seen.get('/with-creds')
      assert.equal(seen.host, `localhost:${admin.port}`)
      assert.equal(seen['x-forwarded-host'], guarded.host)
    })

    await t.test('expose reconnects after the gateway restarts', async () => {
      gateway.kill('SIGTERM')
      const [code] = await once(gateway, 'exit')
      assert.equal(code, 0, 'gateway exits cleanly on SIGTERM')
      gateway = spawnHole(gatewayArgs, { home: gatewayHome })
      procs.push(gateway)
      await waitForOutput(gateway, /Gateway ready/, { timeoutMs: 30000 })
      const res = await pollRequest(gwPort, site.host, '/after-restart', (r) => r.status === 200, 45000)
      assert.equal(res.status, 200, `tunnel did not come back: ${res.body}`)
    })

    await t.test('origin stopped while the tunnel is up: 502 from the exposer', async () => {
      await stopOrigin(web)
      const res = await pollRequest(gwPort, site.host, '/after-stop', (r) => r.status === 502 && /Nothing is listening/.test(r.body), 10000)
      assert.equal(res.status, 502)
      assert.match(res.body.toString(), new RegExp(`Nothing is listening on localhost:${web.port}`))
    })

    await t.test('expose stopped with SIGTERM: 404 within a few seconds', async () => {
      site.child.kill('SIGTERM')
      const [code] = await once(site.child, 'exit')
      assert.equal(code, 0, 'expose exits cleanly on SIGTERM')
      const res = await pollRequest(gwPort, site.host, '/', (r) => r.status === 404, 5000)
      assert.equal(res.status, 404)
    })

    await t.test('a visitor on a non-loopback address cannot spoof X-Forwarded-*', { skip: !lanAddress && 'no non-loopback IPv4 interface' }, async () => {
      const fresh = await startOrigin()
      t.after(() => stopOrigin(fresh))
      const port = await freePort()
      const wide = spawnHole(['gateway', '--domain', 'localhost', '--port', String(port), '--bind', '0.0.0.0', '--open', '--relay', relayAddr], { home: strayHome })
      procs.push(wide)
      await waitForOutput(wide, /Gateway ready/, { timeoutMs: 30000 })
      const pub = await startExpose(strayHome, [String(fresh.port), '--gateway', `http://127.0.0.1:${port}`, '--relay', relayAddr])
      procs.push(pub.child)

      const spoof = { 'x-forwarded-for': '6.6.6.6', 'x-forwarded-proto': 'https' }
      const res = await request(port, pub.host, { path: '/spoof', address: lanAddress, headers: spoof })
      assert.equal(res.status, 200)
      assert.equal(fresh.seen.get('/spoof')['x-forwarded-for'], lanAddress)
      assert.equal(fresh.seen.get('/spoof')['x-forwarded-proto'], 'http')

      await request(port, pub.host, { path: '/local', headers: spoof })
      assert.equal(fresh.seen.get('/local')['x-forwarded-for'], '6.6.6.6, 127.0.0.1')
    })

    await t.test('expose killed without warning: the gateway notices the dead peer', async () => {
      guarded.child.kill('SIGKILL')
      const res = await pollRequest(gwPort, guarded.host, '/', (r) => r.status === 404, 40000)
      assert.equal(res.status, 404)
    })
  } finally {
    for (const child of procs.reverse()) await stopProcess(child)
    await stopOrigin(web)
    await stopOrigin(admin)
    for (const home of [relayHome, gatewayHome, exposeHome, strayHome]) removeTempHome(home)
  }
})

test('hole expose with no gateway shares a port by code, and hole open reaches it', { timeout: 120000 }, async () => {
  const relayHome  = makeTempHome('hole-e2e-open-relay-')
  const exposeHome = makeTempHome('hole-e2e-open-src-')
  const openHome   = makeTempHome('hole-e2e-open-dst-')
  const procs = []
  let web

  try {
    web = await startOrigin()
    const relayPort = await freePort()
    const relayAddr = `127.0.0.1:${relayPort}`
    const relay = spawnHole(['relay', '--host', '127.0.0.1', '--port', String(relayPort)], { home: relayHome })
    procs.push(relay)
    await waitForOutput(relay, /Relay ready/, { timeoutMs: 20000 })

    const expose = spawnHole(['expose', String(web.port), '--relay', relayAddr], { home: exposeHome })
    procs.push(expose)
    const out = await waitForOutput(expose, /Press Ctrl\+C to stop/, { timeoutMs: 45000 })
    const code = out.match(/Share code:\s+((?:[a-z]+-){5}\d{4})/)?.[1]
    assert.ok(code, `expose must print a share code:\n${out}`)

    const openAt = async (shareCode) => {
      const port = await freePort()
      const child = spawnHole(['open', shareCode, '--port', String(port), '--relay', relayAddr], { home: openHome })
      procs.push(child)
      await waitForOutput(child, new RegExp(`http://127\\.0\\.0\\.1:${port}`), { timeoutMs: 45000 })
      return port
    }

    const port = await openAt(code)
    // The first connection can race the exposer's DHT announce.
    const res = await pollRequest(port, 'localhost', '/shared', (r) => r.status === 200, 40000)
    assert.equal(res.status, 200, String(res.body))
    assert.equal(String(res.body), 'hello from origin /shared')

    const wrong = code.replace(/\d{4}$/, (d) => String((Number(d) + 1) % 10000).padStart(4, '0'))
    const deadPort = await openAt(wrong)
    await assert.rejects(request(deadPort, 'localhost', { path: '/nope' }))
    assert.equal(web.seen.has('/nope'), false)
  } finally {
    for (const child of procs.reverse()) await stopProcess(child)
    await stopOrigin(web)
    for (const home of [relayHome, exposeHome, openHome]) removeTempHome(home)
  }
})
