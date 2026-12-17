// Parses the head of a request made to an HTTP forward proxy.
//
//   CONNECT example.com:443 HTTP/1.1      → a raw tunnel (HTTPS, anything)
//   GET http://example.com/a HTTP/1.1     → plain HTTP, forwarded to the origin
//
// Returns null until the whole head has arrived, then
// { length, connect, host, port, head, bodyLength }. For plain HTTP, `head` is
// what the origin should receive: origin-form path, no Proxy-* headers, and
// `Connection: close`. `bodyLength` is how many request-body bytes may follow.
// The caller forwards exactly that many and nothing after, so a tunnel opened
// for one host can never carry a later request meant for another, whatever
// the origin answers.

const MAX_HEAD = 16 * 1024

function hostAndPort (authority, defaultPort) {
  const m = /^(\[[0-9a-fA-F:.]+\]|[^:\s/@]+)(?::(\d{1,5}))?$/.exec(authority)
  if (!m) throw new Error('bad proxy request target')
  const port = m[2] ? Number(m[2]) : defaultPort
  if (!(port >= 1 && port <= 65535)) throw new Error('bad proxy request port')
  return { host: m[1].replace(/^\[|\]$/g, ''), port }
}

export function parseProxyRequest (buf) {
  const end = buf.indexOf('\r\n\r\n')
  if (end === -1) {
    if (buf.length > MAX_HEAD) throw new Error('proxy request head too large')
    return null
  }
  if (end > MAX_HEAD) throw new Error('proxy request head too large')
  const lines = buf.slice(0, end).toString('latin1').split('\r\n')
  const m = /^([A-Z]+) (\S+) HTTP\/1\.[01]$/.exec(lines[0])
  if (!m) throw new Error('not a SOCKS5 or HTTP proxy request')
  const [, method, target] = m
  const length = end + 4

  if (method === 'CONNECT') return { length, connect: true, ...hostAndPort(target, 443), head: null, bodyLength: 0 }

  const url = /^http:\/\/([^/?#]+)([^#]*)$/i.exec(target)
  if (!url) throw new Error('proxy request must be CONNECT or an http:// URL')
  const { host, port } = hostAndPort(url[1], 80)
  const path = url[2].startsWith('/') ? url[2] : `/${url[2]}`
  const fields = lines.slice(1)
  // Folded header lines and chunked bodies would make the body length ours to
  // guess. Refuse both.
  if (fields.some(l => /^[ \t]/.test(l) || /^transfer-encoding\s*:/i.test(l))) throw new Error('unsupported proxy request framing')
  const lengths = fields.filter(l => /^content-length\s*:/i.test(l)).map(l => l.slice(l.indexOf(':') + 1).trim())
  if (lengths.length > 1 || (lengths.length && !/^\d{1,15}$/.test(lengths[0]))) throw new Error('bad Content-Length in proxy request')
  const bodyLength = lengths.length ? Number(lengths[0]) : 0
  const headers = fields.filter(l => !/^(proxy-[a-z-]+|connection|keep-alive)\s*:/i.test(l))
  const head = Buffer.from([`${method} ${path} HTTP/1.1`, ...headers, 'Connection: close', '', ''].join('\r\n'), 'latin1')
  return { length, connect: false, host, port, head, bodyLength }
}
