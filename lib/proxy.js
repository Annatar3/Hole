import net from 'net'
import DHT from 'hyperdht'
import { log, warn, hintForConnectionStatus, onShutdown } from './utils.js'
import { resolveTarget, connectWithRetry, findFreePort } from './client.js'
import { clientDhtOptions } from './identity.js'
import { parseGreeting, parseConnectRequest, buildMethodReply, buildConnectReply, REP } from './socks5.js'
import { parseProxyRequest } from './http-proxy.js'
import { applySystemProxy, restoreSystemProxy, systemProxySupported } from './sysproxy.js'

// ---------------------------------------------------------------------------
// Reads from `socket` until `parseFn(buf)` returns a non-null { length, ... },
// then resolves with that result plus any bytes past `length` as `rest`.
// ---------------------------------------------------------------------------
function readParsed (socket, parseFn, initial = Buffer.alloc(0)) {
  return new Promise((resolve, reject) => {
    let buf = initial

    const tryParse = () => {
      let parsed
      try {
        parsed = parseFn(buf)
      } catch (e) {
        cleanup()
        reject(e)
        return true
      }
      if (parsed) {
        cleanup()
        resolve({ ...parsed, rest: buf.slice(parsed.length) })
        return true
      }
      return false
    }

    const onData  = (chunk) => { buf = Buffer.concat([buf, chunk]); tryParse() }
    const onError = (e) => { cleanup(); reject(e) }
    const onClose = () => { cleanup(); reject(new Error('connection closed')) }
    function cleanup () {
      socket.removeListener('data', onData)
      socket.removeListener('error', onError)
      socket.removeListener('close', onClose)
    }

    if (tryParse()) return
    socket.on('data', onData)
    socket.once('error', onError)
    socket.once('close', onClose)
  })
}

function parseProxyResponse (buf) {
  const nl = buf.indexOf(10)
  if (nl === -1 ? buf.length > 4096 : nl > 4096) throw new Error('Oversized response from proxy service')
  if (nl === -1) return null
  let resp
  try {
    resp = JSON.parse(buf.slice(0, nl).toString())
  } catch (e) {
    throw new Error('Invalid response from proxy service')
  }
  return { resp, length: nl + 1 }
}

// Opens a tunnel to the exit and asks it to dial host:port. Resolves with the
// stream and any bytes that arrived after the exit's answer.
async function openTunnel (dht, serverPubKey, relay, host, port) {
  let remote
  try {
    remote = await connectWithRetry(dht, serverPubKey)
  } catch (e) {
    const hint = hintForConnectionStatus(e.code, relay)
    throw new Error(`could not reach the exit: ${e.message}${hint ? ` — ${hint}` : ''}`)
  }
  remote.on('error', () => {})
  remote.write(Buffer.from(JSON.stringify({ host, port }) + '\n'))
  const timer = setTimeout(() => remote.destroy(), 30000)
  try {
    const reply = await readParsed(remote, parseProxyResponse)
    // The reason comes from the exit: keep it to one printable line.
    if (!reply.resp.ok) throw new Error(String(reply.resp.error || 'connection failed').replace(/[^\x20-\x7e]/g, '?').slice(0, 200))
    return { remote, rest: reply.rest }
  } catch (e) {
    remote.destroy()
    throw new Error(`${host}:${port} — ${e.message}`)
  } finally {
    clearTimeout(timer)
  }
}

function splice (client, remote) {
  client.pipe(remote)
  remote.pipe(client)
  let done = false
  const cleanup = () => {
    if (done) return
    done = true
    client.destroy()
    remote.destroy()
  }
  client.on('error', cleanup)
  client.on('close', cleanup)
  remote.on('error', cleanup)
  remote.on('close', cleanup)
}

async function handleSocks (client, initial, open) {
  const greeting = await readParsed(client, parseGreeting, initial)
  client.write(buildMethodReply(0x00))
  const { host, port, rest } = await readParsed(client, parseConnectRequest, greeting.rest)

  let tunnel
  try {
    tunnel = await open(host, port)
  } catch (e) {
    warn(`[proxy] ${e.message}`)
    client.write(buildConnectReply(REP.HOST_UNREACHABLE))
    client.end()
    return
  }
  client.write(buildConnectReply(REP.SUCCESS))
  if (tunnel.rest.length) client.write(tunnel.rest)
  if (rest.length) tunnel.remote.write(rest)
  splice(client, tunnel.remote)
}

// The same port also speaks HTTP proxy. A browser using it sends the host
// name in the request, so the name is resolved at the exit and never by the
// local resolver, whatever the browser does with SOCKS.
async function handleHttp (client, initial, open) {
  const req = await readParsed(client, parseProxyRequest, initial)
  let tunnel
  try {
    tunnel = await open(req.host, req.port)
  } catch (e) {
    warn(`[proxy] ${e.message}`)
    client.end('HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n')
    return
  }
  if (tunnel.rest.length) client.write(tunnel.rest)
  if (req.connect) {
    client.write('HTTP/1.1 200 Connection Established\r\n\r\n')
    if (req.rest.length) tunnel.remote.write(req.rest)
    return splice(client, tunnel.remote)
  }

  // Plain HTTP: this request's head and body go to the origin, and nothing
  // the client sends after that does. A client that sends more (a browser
  // reusing the connection for its next request) is cut off and reconnects.
  const { remote } = tunnel
  const cleanup = () => { client.destroy(); remote.destroy() }
  let budget = req.bodyLength
  const forward = (chunk) => {
    if (chunk.length > budget) return cleanup()
    budget -= chunk.length
    if (chunk.length) remote.write(chunk)
  }
  client.on('close', cleanup)
  remote.on('close', cleanup)
  remote.write(req.head)
  remote.pipe(client)
  forward(req.rest)
  client.on('data', forward)
}

// SOCKS5 starts with the byte 5. Anything else is read as an HTTP proxy request.
async function handleClient (client, open) {
  // readParsed removes its own listener between phases. A reset in that gap
  // must not be an unhandled 'error'.
  client.on('error', () => {})
  const first = await readParsed(client, buf => buf.length ? { length: 0 } : null)
  return first.rest[0] === 0x05 ? handleSocks(client, first.rest, open) : handleHttp(client, first.rest, open)
}

// Connects once before any traffic. Gives the address the exit is reached at,
// and catches the common failure early: the exit drops a device it has not
// been told to allow straight after the handshake.
async function probeExit (dht, serverPubKey) {
  const conn = await connectWithRetry(dht, serverPubKey)
  conn.on('error', () => {})
  const refused = await new Promise((resolve) => {
    const timer = setTimeout(() => resolve(false), 1500)
    conn.once('close', () => { clearTimeout(timer); resolve(true) })
  })
  const address = conn.rawStream?.remoteHost ?? null
  conn.destroy()
  if (refused) {
    throw new Error('The exit refused this device. On the exit machine run `hole invite`, then here: hole vpn <code>')
  }
  return address
}

// ---------------------------------------------------------------------------
// run({ target, relay, port, system })
//
// Starts a local proxy (SOCKS5 and HTTP on one port). Each connection is
// tunneled over HyperDHT to a peer running `hole up --proxy`, which dials the
// real destination. With `system` (hole vpn) the desktop's system proxy is
// pointed at it for as long as this runs.
// ---------------------------------------------------------------------------
export async function run ({ target, relay = null, port = 1080, system = false }) {
  const hexKey = resolveTarget(target, 'proxy')
  const serverPubKey = Buffer.from(hexKey, 'hex')
  const dht = new DHT(clientDhtOptions(relay))
  await dht.ready()
  log(`DHT bootstrapped${relay ? ` (relay: ${relay})` : ''}`)

  let exitAddress = null
  if (system) {
    try {
      exitAddress = await probeExit(dht, serverPubKey)
    } catch (e) {
      await dht.destroy()
      const hint = hintForConnectionStatus(e.code, relay)
      throw new Error(e.code ? `Could not reach ${target}: ${e.message}. Is \`hole up --proxy\` running there?${hint ? `\n${hint}` : ''}` : e.message)
    }
  }

  const localPort = await findFreePort(port)
  const open = (host, targetPort) => openTunnel(dht, serverPubKey, relay, host, targetPort)

  const server = net.createServer((client) => {
    handleClient(client, open).catch(e => {
      if (e.message !== 'connection closed') warn(`[proxy] ${e.message}`)
      client.destroy()
    })
  })

  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(localPort, '127.0.0.1', () => {
      server.removeListener('error', reject)
      resolve()
    })
  })

  server.on('error', (e) => warn(`[proxy] ${e.message}`))

  // Registered before the system proxy changes: a signal that lands in between
  // must still put the old settings back.
  const automatic = system && systemProxySupported()
  onShutdown(async () => {
    log('Shutting down...')
    if (automatic) {
      try {
        if (restoreSystemProxy()) log('System proxy restored.')
      } catch (e) {
        warn(`Could not restore the system proxy: ${e.message}. Run: hole vpn off`)
      }
    }
    server.close()
    await dht.destroy()
  }, { hangup: automatic })
  if (automatic) applySystemProxy(localPort)

  console.log('')
  console.log(system ? '=== Hole VPN ===' : '=== Hole Proxy ===')
  console.log(`${system ? 'Exit  ' : 'Remote'} : ${target}  (${hexKey.slice(0, 12)}...)${exitAddress ? `  at ${exitAddress}` : ''}`)
  if (relay) console.log(`Relay  : ${relay}`)
  console.log(`${system ? 'Proxy ' : 'SOCKS5'} : 127.0.0.1:${localPort}${system ? '  (SOCKS5 and HTTP)' : ''}`)
  console.log('')
  if (automatic) {
    console.log('Your system proxy now points here. Browsers and apps that follow it')
    console.log(`go out through ${target}. If the exit drops, they stop: nothing falls back`)
    console.log('to your own connection. Terminal tools, UDP and WebRTC calls are not covered.')
  } else if (system) {
    console.log('Set this as the proxy in your system or browser settings:')
    console.log(`  HTTP and HTTPS proxy: 127.0.0.1  port ${localPort}`)
    console.log('Remove it again when you stop. Terminal tools, UDP and WebRTC calls are not covered.')
  } else {
    console.log('Point a browser or app at this SOCKS5 proxy, e.g.:')
    console.log(`  curl --socks5-hostname 127.0.0.1:${localPort} https://example.com`)
  }
  console.log('')
  console.log('Press Ctrl+C to stop.\n')

}
