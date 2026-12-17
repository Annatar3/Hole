import fs     from 'fs'
import path   from 'path'
import http   from 'http'
import https  from 'https'
import crypto from 'crypto'
import { Duplex } from 'stream'
import DHT    from 'hyperdht'
import { log, warn, die, onShutdown, readJsonLine } from './utils.js'
import { holeDir } from './registry.js'
import { loadOrCreateKeyPair, deriveServiceKeyPair } from './identity.js'
import {
  tunnelId,
  labelFromHost,
  stripHopByHop,
  upstreamHeaders,
  basicAuthMatches,
  bodyFraming,
  claimError,
  isLoopback,
  safeEqual,
  parseRegister
} from './tunnel-url.js'

const WELL_KNOWN   = '/.well-known/hole-gateway'
const KEEPALIVE_MS = 5000
// Control streams that have not registered yet. Anyone who knows the gateway
// key can open one, so they are capped apart from --max-tunnels.
const MAX_PENDING  = 64

const REFUSALS = {
  400: { body: 'Bad request.\n' },
  401: { body: 'Authentication required.\n', headers: { 'www-authenticate': 'Basic realm="hole"' } },
  404: { body: 'No tunnel here. It may have stopped, or the URL is wrong.\n' },
  502: { body: 'The tunnel did not answer.\n' }
}

function refuse (res, status) {
  const { body, headers = {} } = REFUSALS[status]
  res.writeHead(status, { ...headers, 'content-type': 'text/plain; charset=utf-8', 'content-length': Buffer.byteLength(body) })
  res.end(body)
}

function rawRefusal (status) {
  const { body, headers = {} } = REFUSALS[status]
  const lines = [`HTTP/1.1 ${status} ${http.STATUS_CODES[status]}`]
  for (const [name, value] of Object.entries(headers)) lines.push(`${name}: ${value}`)
  lines.push('content-type: text/plain; charset=utf-8', `content-length: ${Buffer.byteLength(body)}`, 'connection: close')
  return `${lines.join('\r\n')}\r\n\r\n${body}`
}

// HyperDHT streams (streamx) ignore write callbacks, so a request written to
// one never emits 'finish' and http.Agent never pools the connection. A real
// Duplex in front fixes that: one DHT handshake per tunnel, not per request.
function asSocket (raw) {
  const sock = new Duplex({
    read () { raw.resume() },
    write (chunk, enc, cb) { if (raw.write(chunk)) cb(); else raw.once('drain', cb) },
    final (cb) { raw.end(); cb() },
    destroy (err, cb) { raw.destroy(); cb(err) }
  })
  raw.on('data', d => { if (!sock.push(d)) raw.pause() })
  raw.on('end', () => sock.push(null))
  raw.on('error', e => sock.destroy(e))
  raw.on('close', () => sock.destroy())
  sock.setKeepAlive = sock.setNoDelay = sock.setTimeout = sock.ref = sock.unref = () => sock
  return sock
}

function loadOrCreateToken () {
  const file = path.join(holeDir(), 'gateway-token')
  try {
    const saved = fs.readFileSync(file, 'utf8').trim()
    if (saved) return saved
  } catch {}
  const token = crypto.randomBytes(16).toString('hex')
  fs.writeFileSync(file, token + '\n', { mode: 0o600 })
  return token
}

// ---------------------------------------------------------------------------
// run({ domain, port, bind, tlsCert, tlsKey, relay, token, open, maxTunnels })
//
// The public HTTP edge for `hole expose`. Browsers reach <label>.<domain>;
// each request is forwarded over HyperDHT to the exposer that owns the label.
// ---------------------------------------------------------------------------
export async function run ({ domain, port = 8080, bind = '127.0.0.1', tlsCert = null, tlsKey = null, relay = null, token = null, open = false, maxTunnels = 100, trustProxy = false }) {
  let tls = null
  if (tlsCert) {
    try {
      tls = { cert: fs.readFileSync(tlsCert), key: fs.readFileSync(tlsKey) }
    } catch (e) {
      die(`Could not read TLS files: ${e.message}`)
    }
  }

  const keyPair       = deriveServiceKeyPair(loadOrCreateKeyPair().secretKey, 'gateway')
  const requiredToken = open ? null : (token ?? loadOrCreateToken())
  const proto         = tls ? 'https' : 'http'
  const wellKnown     = JSON.stringify({
    key: keyPair.publicKey.toString('hex'),
    domain,
    relay,
    tokenRequired: requiredToken !== null
  })

  // label → { label, publicKey, port, auth, rewriteHost, control, agent, connectedAt }
  const tunnels = new Map()

  // Data streams must come from the gateway's own key. Exposers firewall
  // every other key.
  const dht = new DHT({ keyPair, ...(relay ? { bootstrap: [relay] } : {}) })
  await dht.ready()

  function register (tunnel) {
    const stale = tunnels.get(tunnel.label)
    tunnels.set(tunnel.label, tunnel)
    if (stale) unregister(stale)
    log(`[+] ${tunnel.label} ${stale ? 're-registered' : 'registered'} (${tunnels.size} active)`)
  }

  // Safe to call twice, and for a tunnel that was already replaced. Only the
  // label's current owner removes it from the map.
  function unregister (tunnel) {
    tunnel.control.destroy()
    tunnel.agent.destroy()
    if (tunnels.get(tunnel.label) !== tunnel) return
    tunnels.delete(tunnel.label)
    log(`[-] ${tunnel.label} unregistered (${tunnels.size} active)`)
  }

  function tunnelAgent (publicKey) {
    const agent = new http.Agent({ keepAlive: true })
    agent.createConnection = () => {
      const sock = asSocket(dht.connect(publicKey, { keyPair }))
      // Per-request errors reach the request; an idle pooled socket whose
      // exposer vanished must not become an unhandled 'error'.
      sock.on('error', () => {})
      return sock
    }
    return agent
  }

  async function onControl (conn) {
    const who = tunnelId(conn.remotePublicKey)
    const reject = (error) => {
      warn(`[control] refused ${who}: ${error}`)
      conn.end(JSON.stringify({ ok: false, error }) + '\n')
      // A peer that never closes its side would otherwise hold the stream open.
      setTimeout(() => conn.destroy(), 5000).unref()
    }

    let req
    try {
      req = parseRegister(await readJsonLine(conn, { maxBytes: 4096, timeoutMs: 10000 }))
    } catch (e) {
      return reject(e.message)
    }
    if (requiredToken !== null && !safeEqual(req.token ?? '', requiredToken)) return reject('invalid token')

    const label = `${who}-${req.port}`
    const refusal = claimError(tunnels, label, conn.remotePublicKey, maxTunnels)
    if (refusal) return reject(refusal)
    if (conn.destroying) return // the exposer hung up while we validated

    const tunnel = {
      label,
      publicKey:   conn.remotePublicKey,
      port:        req.port,
      auth:        req.auth,
      rewriteHost: req.rewriteHost,
      control:     conn,
      agent:       tunnelAgent(conn.remotePublicKey),
      connectedAt: Date.now()
    }
    register(tunnel)
    conn.on('close', () => unregister(tunnel))
    conn.write(JSON.stringify({ ok: true, label, domain }) + '\n')
    conn.resume()
  }

  let pending = 0
  const control = dht.createServer((conn) => {
    conn.on('error', () => {})
    if (pending >= MAX_PENDING) return conn.destroy()
    pending++
    conn.setKeepAlive(KEEPALIVE_MS)
    onControl(conn)
      .catch((e) => {
        warn(`[control] ${e.message}`)
        conn.destroy()
      })
      .finally(() => { pending-- })
  })
  await control.listen(keyPair)

  // Route per request, never per TCP connection. A TLS terminator in front
  // reuses one upstream connection for many hosts.
  function admit (req) {
    const tunnel = tunnels.get(labelFromHost(req.headers.host, domain))
    if (!tunnel) return { status: 404 }
    if (tunnel.auth && !basicAuthMatches(req.headers.authorization, tunnel.auth)) return { status: 401 }
    return { tunnel }
  }

  function headersFor (req, tunnel) {
    return upstreamHeaders(req.headers, {
      clientAddress: req.socket.remoteAddress,
      proto,
      rewriteHost:   tunnel.rewriteHost,
      port:          tunnel.port,
      stripAuth:     tunnel.auth !== null,
      trustForwarded: trustProxy || isLoopback(req.socket.remoteAddress)
    })
  }

  function onRequest (req, res) {
    if (req.url === WELL_KNOWN && !labelFromHost(req.headers.host, domain)) {
      res.writeHead(200, { 'content-type': 'application/json' })
      return res.end(wellKnown)
    }

    const { tunnel, status } = admit(req)
    if (!tunnel) return refuse(res, status)

    const framing = bodyFraming(req.headers)
    const headers = headersFor(req, tunnel)
    if (framing === 'chunked') {
      delete headers['content-length']
      headers['transfer-encoding'] = 'chunked'
    }

    let upstream
    try {
      upstream = http.request({ agent: tunnel.agent, method: req.method, path: req.url, headers })
    } catch {
      return refuse(res, 400)
    }

    upstream.on('response', (up) => {
      up.on('error', () => res.destroy())
      try {
        res.writeHead(up.statusCode, up.statusMessage, stripHopByHop(up.headers))
      } catch {
        up.destroy()
        return refuse(res, 502)
      }
      up.pipe(res)
    })
    upstream.on('error', () => {
      if (res.headersSent) res.destroy()
      else refuse(res, 502)
    })
    req.on('error', () => upstream.destroy())
    res.on('error', () => upstream.destroy())
    res.on('close', () => { if (!res.writableFinished) upstream.destroy() })
    if (framing === 'none') {
      req.resume()
      upstream.end()
    } else {
      req.pipe(upstream)
    }
  }

  // An upgraded connection can never return to a pool, so it gets its own
  // DHT stream.
  function onUpgrade (req, socket, head) {
    socket.on('error', () => {})
    const { tunnel, status } = admit(req)
    if (!tunnel) return socket.end(rawRefusal(status))

    const headers = { ...headersFor(req, tunnel), connection: 'Upgrade', upgrade: req.headers.upgrade }
    const lines = [`${req.method} ${req.url} HTTP/1.1`]
    for (const [name, value] of Object.entries(headers)) {
      for (const v of [].concat(value)) lines.push(`${name}: ${v}`)
    }

    const raw = dht.connect(tunnel.publicKey, { keyPair })
    let answered = false
    let done = false
    const finish = (err) => {
      if (done) return
      done = true
      if (!answered) socket.end(rawRefusal(502))
      else if (err) socket.destroy()
      else socket.end()
      raw.destroy()
    }
    raw.on('error', finish)
    raw.on('close', () => finish())
    socket.on('close', () => finish())

    // Visitor bytes flow to the origin only once it has switched protocols.
    // An origin that answers a normal response keeps speaking HTTP, and a raw
    // splice would let the visitor's next request skip auth stripping and
    // X-Forwarded-* scrubbing. That response is relayed and the stream closed.
    let headBuf = Buffer.alloc(0)
    const onHead = (chunk) => {
      headBuf = Buffer.concat([headBuf, chunk])
      const end = headBuf.indexOf('\r\n\r\n')
      if (end === -1) {
        if (headBuf.length > 16384) finish(new Error('response head too large'))
        return
      }
      raw.off('data', onHead)
      answered = true
      const switched = /^HTTP\/1\.[01] 101[ \r]/.test(headBuf.toString('latin1', 0, 16))
      socket.write(headBuf)
      raw.pipe(socket)
      if (switched) {
        if (head.length) raw.write(head)
        socket.pipe(raw)
      }
      else setTimeout(() => finish(), 15000).unref()
    }
    raw.on('data', onHead)

    raw.write(Buffer.from(`${lines.join('\r\n')}\r\n\r\n`))
  }

  const server = tls ? https.createServer(tls, onRequest) : http.createServer(onRequest)
  server.on('upgrade', onUpgrade)
  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(port, bind, () => {
      server.off('error', reject)
      resolve()
    })
  }).catch((e) => die(`Could not listen on ${bind}:${port}: ${e.message}`))
  server.on('error', (e) => warn(`[gateway] ${e.message}`))

  console.log('')
  console.log('=== Hole gateway ===')
  console.log(`Domain  : *.${domain}`)
  console.log(`Listen  : ${proto}://${bind}:${port}${tls ? '' : '  (put a TLS terminator with a wildcard cert in front)'}`)
  console.log(`Key     : ${keyPair.publicKey.toString('hex')}`)
  if (relay) console.log(`Relay   : ${relay}`)
  console.log(`Token   : ${requiredToken ?? 'none (--open: anyone can register tunnels)'}`)
  console.log(`Limit   : ${maxTunnels} tunnels`)
  if (!tls && !isLoopback(bind)) warn(`Serving plain HTTP on ${bind}. Passwords and traffic are readable on the wire unless a TLS terminator is the only thing that can reach this port.`)
  console.log('')
  console.log('Give a local port a public URL through this gateway:')
  console.log(`  hole expose <port> --gateway ${domain}${requiredToken ? ` --token ${requiredToken}` : ''}`)
  console.log('')
  log('Gateway ready.\n')

  onShutdown(async () => {
    log('Shutting down...')
    server.close()
    for (const tunnel of tunnels.values()) unregister(tunnel)
    await dht.destroy()
  })
}
