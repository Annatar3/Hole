import crypto from 'crypto'

// Pure helpers shared by `hole gateway` and `hole expose`.

const BASE32_ALPHABET = 'abcdefghijklmnopqrstuvwxyz234567'
const LABEL_RE = /^[a-z2-7]{10}-\d{1,5}$/
const DOMAIN_RE = /^[a-z0-9-]+(\.[a-z0-9-]+)*$/

// Headers that describe one connection, not the message (RFC 9110 7.6.1).
const HOP_BY_HOP = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade'
])

// Lowercase RFC 4648 base32 without padding.
export function base32 (buf) {
  let out = ''
  let bits = 0
  let value = 0
  for (const byte of buf) {
    value = (value << 8) | byte
    bits += 8
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31]
      bits -= 5
    }
    value &= (1 << bits) - 1
  }
  if (bits > 0) out += BASE32_ALPHABET[(value << (5 - bits)) & 31]
  return out
}

export function tunnelId (publicKey) {
  return base32(crypto.createHash('sha256').update(publicKey).digest()).slice(0, 10)
}

export function normalizeDomain (raw) {
  const domain = String(raw).toLowerCase().replace(/^\*\./, '').replace(/\.$/, '')
  if (!DOMAIN_RE.test(domain)) throw new Error(`Invalid domain "${raw}"`)
  return domain
}

// Host header → tunnel label, or null when the host is not exactly one
// well-formed label under `domain`. `domain` must already be normalized.
export function labelFromHost (host, domain) {
  if (typeof host !== 'string') return null
  const name = host.toLowerCase().replace(/:\d+$/, '').replace(/\.$/, '')
  const suffix = `.${domain}`
  if (!name.endsWith(suffix)) return null
  const label = name.slice(0, -suffix.length)
  return LABEL_RE.test(label) ? label : null
}

// `--gateway t.example.com` means https://t.example.com. An explicit
// http(s):// origin, port included, is used as given.
export function gatewayUrl (value) {
  return new URL(/^https?:\/\//i.test(value) ? value : `https://${value}`)
}

export function publicUrl (gateway, label, domain) {
  return `${gateway.protocol}//${label}.${domain}${gateway.port ? `:${gateway.port}` : ''}`
}

// A sender may list extra per-connection headers in `Connection`. It must not
// be able to list these: dropping content-length unframes the body (request
// smuggling on the pooled tunnel socket), and the rest carry routing, auth or
// the gateway's own forwarding facts.
const NEVER_HOP = /^(content-length|content-type|host|authorization|cookie|set-cookie|forwarded|x-forwarded-.*)$/

export function stripHopByHop (headers) {
  const named = new Set(String(headers.connection ?? '').toLowerCase().split(',').map(s => s.trim()).filter(n => !NEVER_HOP.test(n)))
  const out = {}
  for (const [name, value] of Object.entries(headers)) {
    if (HOP_BY_HOP.has(name) || named.has(name)) continue
    out[name] = value
  }
  return out
}

// Headers for the request the gateway sends down a tunnel.
// A visitor can send any X-Forwarded-* it likes, so incoming values survive
// only when the peer is a proxy the operator trusts.
export function upstreamHeaders (headers, { clientAddress, proto, rewriteHost, port, stripAuth, trustForwarded = false }) {
  const out = stripHopByHop(headers)
  if (stripAuth) delete out.authorization
  if (!trustForwarded) {
    delete out['x-forwarded-for']
    delete out['x-forwarded-proto']
    delete out.forwarded
  }
  out.host = rewriteHost ? `localhost:${port}` : headers.host
  if (clientAddress) {
    out['x-forwarded-for'] = out['x-forwarded-for'] ? `${out['x-forwarded-for']}, ${clientAddress}` : clientAddress
  }
  out['x-forwarded-host'] = headers.host
  out['x-forwarded-proto'] = out['x-forwarded-proto'] ?? proto
  return out
}

// Why a registration cannot take `label`, or null when it can. The id is a
// 50-bit prefix of the key hash, so a label is owned by the exact key that
// holds it: a different key that hashes to the same id is refused, never
// swapped in. The same key may re-register (a reconnect replaces itself).
export function claimError (tunnels, label, publicKey, maxTunnels) {
  const holder = tunnels.get(label)
  if (holder) return holder.publicKey.equals(publicKey) ? null : 'label is in use by another key'
  return tunnels.size >= maxTunnels ? `gateway is full (${maxTunnels} tunnels)` : null
}

export function isLoopback (address) {
  return address === '::1' || /^(::ffff:)?127\./.test(address ?? '')
}

// How the gateway must frame the body it forwards. The tunnel socket is pooled
// and shared by every visitor, so a body the origin cannot delimit becomes the
// start of the next visitor's request. Node only chunks POST/PUT/PATCH on its
// own, so the framing is decided here for every method.
export function bodyFraming (headers) {
  if (headers['transfer-encoding'] !== undefined) return 'chunked'
  return Number(headers['content-length']) > 0 ? 'length' : 'none'
}

export function safeEqual (a, b) {
  const digest = (s) => crypto.createHash('sha256').update(String(s)).digest()
  return crypto.timingSafeEqual(digest(a), digest(b))
}

export function basicAuthMatches (header, credentials) {
  const match = /^Basic\s+(\S+)$/i.exec(header ?? '')
  return safeEqual(match ? Buffer.from(match[1], 'base64').toString() : '', credentials)
}

// Validates the control header an exposer sends. Throws a message that goes
// back to the exposer verbatim.
export function parseRegister (msg) {
  if (msg?.v !== 1 || msg.type !== 'register') throw new Error('unsupported request (upgrade hole?)')
  const { port, token = null, auth = null, rewriteHost = false } = msg
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('port must be an integer from 1 to 65535')
  if (token !== null && typeof token !== 'string') throw new Error('token must be a string')
  if (auth !== null && (typeof auth !== 'string' || !auth.includes(':'))) throw new Error('auth must be "user:pass"')
  if (typeof rewriteHost !== 'boolean') throw new Error('rewriteHost must be a boolean')
  return { port, token, auth, rewriteHost }
}
