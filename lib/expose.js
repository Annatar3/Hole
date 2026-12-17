import fs   from 'fs'
import path from 'path'
import net  from 'net'
import DHT  from 'hyperdht'
import { log, warn, die, onShutdown, backoffDelay, checkTarget, readJsonLine, normalizeRelayAddress } from './utils.js'
import { holeDir } from './registry.js'
import { loadOrCreateKeyPair, deriveServiceKeyPair } from './identity.js'
import { tunnelId, gatewayUrl, publicUrl, normalizeDomain, isLoopback } from './tunnel-url.js'
import { createInviteCode, codeSeed } from './invite.js'

const KEEPALIVE_MS = 5000

function settingsPath () {
  return path.join(holeDir(), 'gateway.json')
}

function loadSettings () {
  try {
    return JSON.parse(fs.readFileSync(settingsPath(), 'utf8'))
  } catch {
    return {}
  }
}

// Asks the gateway's HTTP side for its DHT key, domain and relay.
async function discover (url) {
  const wellKnown = new URL('/.well-known/hole-gateway', url)
  let res
  try {
    res = await fetch(wellKnown, { signal: AbortSignal.timeout(10000) })
  } catch (e) {
    throw new Error(`Could not reach the gateway at ${url.origin}: ${e.cause?.message ?? e.message}`)
  }
  const info = res.ok ? await res.json().catch(() => null) : null
  if (!/^[0-9a-f]{64}$/.test(info?.key ?? '')) {
    throw new Error(`${wellKnown} did not describe a hole gateway (HTTP ${res.status}).`)
  }
  return {
    key:           Buffer.from(info.key, 'hex'),
    domain:        normalizeDomain(info.domain),
    relay:         normalizeRelayAddress(info.relay, 'gateway relay'),
    tokenRequired: info.tokenRequired === true
  }
}

function badGateway (where) {
  const body = `Nothing is listening on ${where}. Start your server, then reload.\n`
  return 'HTTP/1.1 502 Bad Gateway\r\n' +
    'Content-Type: text/plain; charset=utf-8\r\n' +
    `Content-Length: ${Buffer.byteLength(body)}\r\n` +
    'Connection: close\r\n\r\n' + body
}

// Each gateway stream becomes one connection to the local port. When nothing
// listens there, answer 502 here so the visitor learns why.
function serveLocal (conn, host, port) {
  conn.on('error', () => {})
  const local = net.connect(port, host)
  let connected = false
  local.once('connect', () => {
    connected = true
    conn.pipe(local)
    local.pipe(conn)
  })
  local.on('error', () => { if (connected) conn.destroy() })
  local.on('close', () => {
    if (connected) return
    conn.resume()
    conn.end(badGateway(`${host === '127.0.0.1' ? 'localhost' : host}:${port}`))
  })
  conn.on('close', () => local.destroy())
}

// Peer-to-peer sharing with no server at all. A one-time code is the whole
// address: it derives the keypair this side listens on, and `hole open <code>`
// on the other machine derives the same key and connects. Nothing is public,
// and the code dies with this process.
async function shareByCode ({ port, host, relay }) {
  const code    = createInviteCode()
  const keyPair = DHT.keyPair(codeSeed('open', code))
  const dht     = new DHT(relay ? { bootstrap: [relay] } : {})
  await dht.ready()

  let peers = 0
  const server = dht.createServer((conn) => {
    log(`[+] peer ${conn.remotePublicKey.toString('hex').slice(0, 8)} connected (${++peers} total)`)
    serveLocal(conn, host, port)
  })
  await server.listen(keyPair)

  console.log('')
  console.log('=== Hole expose ===')
  console.log(`Local  : ${host}:${port}`)
  if (relay) console.log(`Relay  : ${relay}`)
  console.log('')
  console.log(`Share code: ${code}`)
  console.log('')
  console.log('On the other machine:')
  console.log(`  hole open ${code}${relay ? ` --relay ${relay}` : ''}`)
  console.log('')
  console.log('Anyone with the code can reach this port until you stop. Press Ctrl+C to stop.\n')
  if (!await checkTarget(host, port)) warn(`Nothing is listening on ${host}:${port} yet.`)

  onShutdown(async () => {
    log('Shutting down...')
    await dht.destroy()
  })
}

// ---------------------------------------------------------------------------
// run({ port, host, gateway, token, auth, rewriteHost, relay, p2p })
//
// Shares a local port. With a gateway configured it gets a public URL.
// Without one, or with --p2p, it gets a one-time code for `hole open`.
// ---------------------------------------------------------------------------
export async function run ({ port, host = '127.0.0.1', gateway = null, token = null, auth = null, rewriteHost = false, relay = null, p2p = false }) {
  const saved = loadSettings()
  const gatewayValue = gateway || process.env.HOLE_GATEWAY || saved.gateway
  if (p2p || !gatewayValue) {
    if (auth || rewriteHost) die('--auth and --rewrite-host apply to public URLs through a gateway, not to a share code.')
    return shareByCode({ port, host, relay })
  }
  // The saved token belongs to the saved gateway. Never send it to another one.
  const savedToken   = gatewayValue === saved.gateway ? saved.token : null
  const tokenValue   = token || process.env.HOLE_GATEWAY_TOKEN || savedToken || null
  let url
  try {
    url = gatewayUrl(gatewayValue)
  } catch {
    die(`Invalid gateway "${gatewayValue}". Use a domain (t.example.com) or an origin (https://t.example.com:8443).`)
  }

  if (url.protocol === 'http:' && url.hostname !== 'localhost' && !isLoopback(url.hostname)) {
    warn(`Gateway discovery over plain HTTP (${url.origin}). Anyone on the network path can impersonate the gateway and read your token. Use https.`)
  }

  let info
  try {
    info = await discover(url)
  } catch (e) {
    die(e.message)
  }
  if (info.tokenRequired && !tokenValue) {
    die(`The gateway at ${url.origin} requires a token.\nPass --token <token>. The gateway prints it when it starts.`)
  }

  const keyPair   = deriveServiceKeyPair(loadOrCreateKeyPair().secretKey, `expose:${port}`)
  const label     = `${tunnelId(keyPair.publicKey)}-${port}`
  const bootstrap = relay ?? info.relay
  const dht       = new DHT(bootstrap ? { bootstrap: [bootstrap] } : {})
  await dht.ready()

  const server = dht.createServer({
    // Only the gateway may open data streams to this port.
    firewall: (remotePublicKey) => !remotePublicKey.equals(info.key)
  }, (conn) => serveLocal(conn, host, port))
  await server.listen(keyPair)

  if (!await checkTarget(host, port)) {
    warn(`Nothing is listening on ${host}:${port} yet. Visitors get 502 until it starts.`)
  }

  const register = JSON.stringify({ v: 1, type: 'register', port, token: tokenValue, auth, rewriteHost }) + '\n'
  // starting → online ⇄ offline, or starting → unreachable → online.
  // Transitions log once; repeated failures in the same state stay quiet.
  let state = 'starting'
  let attempt = 0
  let stopping = false
  let control = null

  function printBanner () {
    console.log('')
    console.log('=== Hole expose ===')
    console.log(`Local   : http://${host}:${port}`)
    console.log(`Gateway : ${url.origin}`)
    if (bootstrap) console.log(`Relay   : ${bootstrap}`)
    console.log(`Auth    : ${auth ? `basic (user "${auth.split(':')[0]}")` : 'off'}`)
    if (rewriteHost) console.log(`Host    : rewritten to localhost:${port}`)
    console.log('')
    console.log('Public URL:')
    console.log(`  ${publicUrl(url, label, info.domain)}`)
    console.log('')
    if (!auth) warn(`No --auth: anyone with the URL can reach ${host}:${port}.`)
    console.log('Press Ctrl+C to stop.\n')
  }

  function saveSettings () {
    if (!gateway && !token) return
    const next = { gateway: gatewayValue, token: tokenValue }
    fs.writeFileSync(settingsPath(), JSON.stringify(next, null, 2) + '\n', { mode: 0o600 })
    log(`Saved gateway settings to ${settingsPath()}`)
  }

  function onLost () {
    if (stopping) return
    if (state === 'online') warn('Lost the gateway connection. Reconnecting...')
    if (state === 'starting') warn('Cannot reach the gateway over HyperDHT yet. Retrying...')
    state = (state === 'online' || state === 'offline') ? 'offline' : 'unreachable'
    setTimeout(connect, backoffDelay(++attempt))
  }

  async function connect () {
    if (stopping) return
    const conn = dht.connect(info.key, { keyPair })
    control = conn
    conn.on('error', () => {})
    conn.on('close', onLost)
    conn.setKeepAlive(KEEPALIVE_MS)
    conn.write(register)

    let reply
    try {
      reply = await readJsonLine(conn, { timeoutMs: 30000 })
    } catch {
      conn.destroy()
      return
    }
    if (!reply?.ok) die(`The gateway refused the tunnel: ${reply?.error ?? 'no reason given'}`)

    attempt = 0
    if (state === 'offline') {
      log('Reconnected to the gateway.')
    } else {
      saveSettings()
      printBanner()
    }
    state = 'online'
  }

  connect()

  onShutdown(async () => {
    stopping = true
    log('Shutting down...')
    control?.destroy()
    await dht.destroy()
  })
}
