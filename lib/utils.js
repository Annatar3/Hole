import os from 'os'
import net from 'net'

export function ts () {
  return new Date().toISOString().replace('T', ' ').slice(0, 19)
}

export function log (msg)  { console.log(`[${ts()}] ${msg}`) }
export function warn (msg) { console.warn(`[${ts()}] [!] ${msg}`) }
export function die (msg, code = 1) {
  console.error(`\nError: ${msg}\n`)
  process.exit(code)
}

// `systemctl stop` sends SIGTERM, and a process that dies without
// dht.destroy() stays announced on the DHT. Listeners are removed first so a
// second signal falls through to the default and kills the process.
// Runs `fn` once on SIGINT or SIGTERM, then exits. `hangup` adds SIGHUP (a
// closed terminal) for commands that must undo something on the way out.
// It is opt-in so the other long-lived commands behave as they always have.
export function onShutdown (fn, { hangup = false } = {}) {
  const signals = ['SIGINT', 'SIGTERM', ...(hangup ? ['SIGHUP'] : [])]
  const handler = async () => {
    for (const signal of signals) process.off(signal, handler)
    try { await fn() } finally { process.exit(0) }
  }
  for (const signal of signals) process.on(signal, handler)
}

// ---------------------------------------------------------------------------
// Minimal arg parser — no external deps
// Handles: positional args, --flag value, --flag (boolean)
// ---------------------------------------------------------------------------
export function parseArgs (argv) {
  const flags = {}
  const positional = []
  // Everything after `--` belongs to ssh or the remote command, never to hole.
  const ddash = argv.indexOf('--')
  if (ddash !== -1) argv = argv.slice(0, ddash)
  for (let i = 0; i < argv.length; i++) {
    if (argv[i].startsWith('--')) {
      const key = argv[i].slice(2)
      const next = argv[i + 1]
      const val = (next && !next.startsWith('--')) ? (i++, next) : true
      if (key in flags) {
        // Accumulate repeated flags as an array
        flags[key] = [].concat(flags[key], val)
      } else {
        flags[key] = val
      }
    } else {
      positional.push(argv[i])
    }
  }
  return { flags, positional }
}

// ---------------------------------------------------------------------------
// Retry policy for DHT connection attempts.
//
// These are all transient: the peer is announced but a single hole-punch
// attempt raced/failed, the peer hasn't announced yet, or the network blipped.
// A retry with backoff usually succeeds. ECONNREFUSED and friends are NOT here
// because they're terminal — retrying just wastes the user's time.
// ---------------------------------------------------------------------------
export const RETRYABLE = new Set([
  'HOLEPUNCH_ABORTED',
  'HOLEPUNCH_TIMEOUT',
  'PEER_NOT_FOUND',
  'PEER_CONNECTION_FAILED',
  'ETIMEDOUT'
])
export const MAX_RETRIES    = 4
export const RETRY_BASE_MS  = 1000
export const RETRY_MAX_MS   = 6000
export const CONNECT_TIMEOUT_MS = 12000

export function isRetryable (code) {
  return RETRYABLE.has(code)
}

// Exponential backoff with full-range +25% jitter, capped at RETRY_MAX_MS.
// Jitter spreads out retries so many clients racing the same peer after a
// network change don't all re-punch in lockstep.
export function backoffDelay (attempt, base = RETRY_BASE_MS, max = RETRY_MAX_MS) {
  const exp = Math.min(max, base * 2 ** (attempt - 1))
  return exp + Math.floor(Math.random() * exp * 0.25)
}

export function hostname () { return os.hostname() }

export function checkTarget (host, port) {
  return new Promise(resolve => {
    const probe = net.connect(port, host)
    probe.once('connect', () => { probe.destroy(); resolve(true) })
    probe.once('error',   () => { probe.destroy(); resolve(false) })
    probe.setTimeout(3000, () => { probe.destroy(); resolve(false) })
  })
}

// Reads one newline-terminated JSON header, the framing our DHT protocols use
// before any raw bytes. Rejects on oversize, timeout, close, or bad JSON.
export function readJsonLine (stream, { maxBytes = 4096, timeoutMs = 10000 } = {}) {
  return new Promise((resolve, reject) => {
    let buf = Buffer.alloc(0)
    const timer = setTimeout(() => fail(new Error('timed out waiting for header')), timeoutMs)
    const onClose = () => fail(new Error('connection closed'))
    const onData = (chunk) => {
      buf = Buffer.concat([buf, chunk])
      const nl = buf.indexOf(10)
      if (nl === -1 ? buf.length > maxBytes : nl > maxBytes) return fail(new Error('header too large'))
      if (nl === -1) return
      cleanup()
      try {
        resolve(JSON.parse(buf.subarray(0, nl).toString()))
      } catch {
        reject(new Error('malformed header'))
      }
    }
    function fail (e) { cleanup(); reject(e) }
    function cleanup () {
      clearTimeout(timer)
      stream.off('data', onData)
      stream.off('close', onClose)
      stream.off('error', onClose)
    }
    stream.on('data', onData)
    stream.on('close', onClose)
    stream.on('error', onClose)
  })
}

export function normalizeRelayAddress (relay, label = '--relay') {
  if (relay == null || relay === '') return null
  if (typeof relay !== 'string') {
    throw new Error(`${label} must be host:port`)
  }

  const parts = relay.split(':')
  if (parts.length !== 2) {
    throw new Error(`${label} must be host:port, e.g. 203.0.113.10:49737`)
  }

  const [host, rawPort] = parts
  const port = Number(rawPort)
  if (!/^[A-Za-z0-9.-]{1,253}$/.test(host)) {
    throw new Error(`${label} host must be a hostname or IPv4 address`)
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`${label} port must be an integer from 1 to 65535`)
  }

  return `${host}:${port}`
}

export function normalizePort (raw, label = '--port') {
  const port = Number(raw)
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`${label} must be an integer from 1 to 65535`)
  }
  return port
}

// ---------------------------------------------------------------------------
// Private/loopback/link-local IP guard — used by `hole proxy` so an exit
// node doesn't accidentally become a pivot into its own LAN by default.
// ---------------------------------------------------------------------------
const PRIVATE = new net.BlockList()
for (const [prefix, bits] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8],
  ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.168.0.0', 16]
]) PRIVATE.addSubnet(prefix, bits, 'ipv4')
for (const [prefix, bits] of [
  ['::', 127], ['fc00::', 7], ['fe80::', 10],
  ['64:ff9b::', 96], ['2002::', 16]
]) PRIVATE.addSubnet(prefix, bits, 'ipv6')

// BlockList compares parsed addresses, so every spelling of an address is
// covered, and it judges an IPv4-mapped IPv6 address by the IPv4 rules.
// Anything that is not an IP literal counts as private.
export function isPrivateAddress (ip) {
  if (net.isIPv4(ip)) return PRIVATE.check(ip, 'ipv4')
  return net.isIPv6(ip) ? PRIVATE.check(ip, 'ipv6') : true
}

// Names and SSH users end up as object keys, argv words and file content.
// One strict shape, checked where they enter, keeps `-oProxyCommand=...`,
// `__proto__` and path separators out of all three.
export function assertDeviceName (name) {
  if (typeof name !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(name)) {
    throw new Error('Device name must be 1-64 characters: letters, digits, dot, dash, underscore, starting with a letter or digit.')
  }
  return name
}

export function assertSshUser (user) {
  if (typeof user !== 'string' || !/^[A-Za-z0-9_][A-Za-z0-9._@\\$-]{0,127}$/.test(user)) {
    throw new Error(`Invalid SSH user "${String(user).slice(0, 40)}".`)
  }
  return user
}

export function hintForConnectionStatus (status, relay) {
  const relayHint = relay
    ? `Relay configured (${relay}); verify both sides use the same reachable relay.`
    : 'If both sides are behind strict NAT/CGNAT, try --relay <host:port>.'
  const hints = {
    PEER_CONNECTION_FAILED: `The service key was found but no announced peer accepted the connection. Is hole up running? ${relayHint}`,
    PEER_NOT_FOUND: `No peer announced this key on HyperDHT. Is hole up running on the remote machine? ${relayHint}`,
    HOLEPUNCH_ABORTED: `NAT traversal failed. ${relayHint}`,
    HOLEPUNCH_TIMEOUT: `Hole punch timed out. Check outbound UDP/firewall rules. ${relayHint}`,
    ETIMEDOUT: `Network timeout. Check connectivity and firewall rules. ${relayHint}`,
    ECONNREFUSED: 'Connection was refused by the remote DHT node.'
  }
  return hints[status] ?? null
}

// "30m", "2h", "7d" → milliseconds. Between one minute and 30 days.
export function parseDuration (raw, label = '--for') {
  const m = /^(\d{1,5})(m|h|d)$/.exec(String(raw).trim().toLowerCase())
  const ms = m ? Number(m[1]) * { m: 60e3, h: 3600e3, d: 86400e3 }[m[2]] : 0
  if (ms < 60e3 || ms > 30 * 86400e3) throw new Error(`${label} takes a time like 30m, 2h or 7d (one minute to 30 days).`)
  return ms
}

export function formatRemaining (ms) {
  if (ms <= 0) return 'expired'
  const min = Math.ceil(ms / 60e3)
  if (min < 60) return `${min}m`
  if (min < 48 * 60) return `${Math.floor(min / 60)}h${min % 60 ? ` ${min % 60}m` : ''}`
  return `${Math.round(min / 1440)}d`
}

// One argument for a POSIX shell, single-quoted.
export function shQuote (s) {
  return `'${String(s).replace(/'/g, `'"'"'`)}'`
}
