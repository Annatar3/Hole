import test from 'node:test'
import assert from 'node:assert/strict'
import crypto from 'crypto'
import {
  base32,
  tunnelId,
  normalizeDomain,
  labelFromHost,
  gatewayUrl,
  publicUrl,
  stripHopByHop,
  upstreamHeaders,
  isLoopback,
  claimError,
  bodyFraming,
  basicAuthMatches,
  parseRegister
} from '../../lib/tunnel-url.js'

test('base32 matches the RFC 4648 vectors, lowercase and unpadded', () => {
  assert.equal(base32(Buffer.from('foobar')), 'mzxw6ytboi')
  assert.equal(base32(Buffer.from('f')), 'my')
  assert.equal(base32(Buffer.from('fooba')), 'mzxw6ytb')
  assert.equal(base32(Buffer.alloc(0)), '')
})

test('tunnelId is 10 base32 chars, deterministic, and differs per key', () => {
  const a = crypto.randomBytes(32)
  const b = crypto.randomBytes(32)
  assert.match(tunnelId(a), /^[a-z2-7]{10}$/)
  assert.equal(tunnelId(a), tunnelId(Buffer.from(a)))
  assert.notEqual(tunnelId(a), tunnelId(b))
  assert.equal(tunnelId(a), base32(crypto.createHash('sha256').update(a).digest()).slice(0, 10))
})

test('labelFromHost accepts exactly one well-formed label under the domain', () => {
  const domain = 't.example.com'
  assert.equal(labelFromHost('abcdefgh23-8773.t.example.com', domain), 'abcdefgh23-8773')
  assert.equal(labelFromHost('abcdefgh23-8773.t.example.com:443', domain), 'abcdefgh23-8773')
  assert.equal(labelFromHost('ABCDEFGH23-8773.T.Example.COM', domain), 'abcdefgh23-8773')
  assert.equal(labelFromHost('abcdefgh23-8773.t.example.com.', domain), 'abcdefgh23-8773')

  assert.equal(labelFromHost('abcdefgh23-8773.other.com', domain), null, 'wrong domain')
  assert.equal(labelFromHost('abcdefgh23-8773.evilt.example.com', domain), null, 'suffix without dot boundary')
  assert.equal(labelFromHost('t.example.com', domain), null, 'apex')
  assert.equal(labelFromHost('x.abcdefgh23-8773.t.example.com', domain), null, 'nested subdomain')
  assert.equal(labelFromHost('abcdefgh1-8773.t.example.com', domain), null, '1 is not base32')
  assert.equal(labelFromHost('abcdefgh2-8773.t.example.com', domain), null, 'id too short')
  assert.equal(labelFromHost('abcdefgh23-123456.t.example.com', domain), null, 'port too long')
  assert.equal(labelFromHost('abcdefgh23.t.example.com', domain), null, 'no port')
  assert.equal(labelFromHost(undefined, domain), null)
})

test('normalizeDomain lowercases, drops a wildcard prefix and trailing dot, rejects junk', () => {
  assert.equal(normalizeDomain('T.Example.com.'), 't.example.com')
  assert.equal(normalizeDomain('*.t.example.com'), 't.example.com')
  assert.throws(() => normalizeDomain('https://t.example.com'))
  assert.throws(() => normalizeDomain('a..b'))
  assert.throws(() => normalizeDomain(''))
})

test('gatewayUrl treats a bare domain as https and keeps explicit origins', () => {
  const bare = gatewayUrl('t.example.com')
  assert.equal(bare.origin, 'https://t.example.com')
  assert.equal(publicUrl(bare, 'abcdefgh23-80', 't.example.com'), 'https://abcdefgh23-80.t.example.com')

  const local = gatewayUrl('http://127.0.0.1:8080')
  assert.equal(local.origin, 'http://127.0.0.1:8080')
  assert.equal(publicUrl(local, 'abcdefgh23-80', 'localhost'), 'http://abcdefgh23-80.localhost:8080')

  assert.equal(publicUrl(gatewayUrl('https://t.example.com:443'), 'abcdefgh23-80', 't.example.com'), 'https://abcdefgh23-80.t.example.com')
  assert.throws(() => gatewayUrl('not a host'))
})

test('stripHopByHop drops hop-by-hop headers and any named in Connection', () => {
  const out = stripHopByHop({
    connection: 'keep-alive, X-Secret',
    'keep-alive': 'timeout=5',
    'transfer-encoding': 'chunked',
    upgrade: 'websocket',
    te: 'trailers',
    'proxy-authorization': 'Basic x',
    'x-secret': '1',
    'content-type': 'text/plain',
    'set-cookie': ['a=1', 'b=2']
  })
  assert.deepEqual(out, { 'content-type': 'text/plain', 'set-cookie': ['a=1', 'b=2'] })
})

test('upstreamHeaders sets Host and forwarding headers, strips auth when asked', () => {
  const incoming = {
    host: 'abcdefgh23-5173.t.example.com',
    authorization: 'Basic dTpw',
    'x-forwarded-for': '203.0.113.9',
    connection: 'close',
    accept: '*/*'
  }

  const plain = upstreamHeaders(incoming, { clientAddress: '10.0.0.1', proto: 'https', rewriteHost: false, port: 5173, stripAuth: false })
  assert.deepEqual(plain, {
    host: 'abcdefgh23-5173.t.example.com',
    authorization: 'Basic dTpw',
    'x-forwarded-for': '10.0.0.1',
    'x-forwarded-host': 'abcdefgh23-5173.t.example.com',
    'x-forwarded-proto': 'https',
    accept: '*/*'
  })

  const spoofed = upstreamHeaders({ host: 'h', 'x-forwarded-proto': 'https', 'x-forwarded-for': '1.2.3.4', forwarded: 'for=1.2.3.4' }, { clientAddress: '198.51.100.7', proto: 'http', rewriteHost: false, port: 1, stripAuth: false })
  assert.equal(spoofed['x-forwarded-for'], '198.51.100.7')
  assert.equal(spoofed['x-forwarded-proto'], 'http')
  assert.equal('forwarded' in spoofed, false)

  const rewritten = upstreamHeaders(incoming, { clientAddress: '10.0.0.1', proto: 'http', rewriteHost: true, port: 5173, stripAuth: true })
  assert.equal(rewritten.host, 'localhost:5173')
  assert.equal(rewritten['x-forwarded-host'], 'abcdefgh23-5173.t.example.com')
  assert.equal('authorization' in rewritten, false)

  const behindProxy = upstreamHeaders({ host: 'h', 'x-forwarded-proto': 'https', 'x-forwarded-for': '203.0.113.9' }, { clientAddress: '127.0.0.1', proto: 'http', rewriteHost: false, port: 1, stripAuth: false, trustForwarded: true })
  assert.equal(behindProxy['x-forwarded-proto'], 'https')
  assert.equal(behindProxy['x-forwarded-for'], '203.0.113.9, 127.0.0.1')
})

test('basicAuthMatches accepts only the exact credentials', () => {
  const header = (s) => `Basic ${Buffer.from(s).toString('base64')}`
  assert.equal(basicAuthMatches(header('u:p'), 'u:p'), true)
  assert.equal(basicAuthMatches(`basic ${Buffer.from('u:p').toString('base64')}`, 'u:p'), true)
  assert.equal(basicAuthMatches(header('u:wrong'), 'u:p'), false)
  assert.equal(basicAuthMatches('Bearer abc', 'u:p'), false)
  assert.equal(basicAuthMatches(undefined, 'u:p'), false)
})

test('parseRegister validates the control header at the gateway boundary', () => {
  assert.deepEqual(
    parseRegister({ v: 1, type: 'register', port: 8773, token: 't', auth: null, rewriteHost: true }),
    { port: 8773, token: 't', auth: null, rewriteHost: true }
  )
  assert.throws(() => parseRegister({ v: 2, type: 'register', port: 80 }), /unsupported/)
  assert.throws(() => parseRegister({ v: 1, type: 'register', port: 0 }), /port/)
  assert.throws(() => parseRegister({ v: 1, type: 'register', port: '80' }), /port/)
  assert.throws(() => parseRegister({ v: 1, type: 'register', port: 80, token: 5 }), /token/)
  assert.throws(() => parseRegister({ v: 1, type: 'register', port: 80, auth: 'nocolon' }), /auth/)
  assert.throws(() => parseRegister({ v: 1, type: 'register', port: 80, rewriteHost: 'yes' }), /rewriteHost/)
  assert.throws(() => parseRegister(null), /unsupported/)
})

test('isLoopback recognises only loopback peers', () => {
  for (const a of ['127.0.0.1', '127.8.9.1', '::1', '::ffff:127.0.0.1']) assert.equal(isLoopback(a), true, a)
  for (const a of ['10.0.0.1', '203.0.113.9', '::ffff:10.0.0.1', '1127.0.0.1', undefined]) assert.equal(isLoopback(a), false, String(a))
})

test('claimError lets only the holding key re-register a label', () => {
  const owner = crypto.randomBytes(32)
  const other = crypto.randomBytes(32)
  const tunnels = new Map([['abcdefgh23-80', { publicKey: owner }]])

  assert.equal(claimError(tunnels, 'abcdefgh23-80', Buffer.from(owner), 1), null)
  assert.match(claimError(tunnels, 'abcdefgh23-80', other, 10), /in use/)
  assert.equal(claimError(tunnels, 'zzzzzzzz22-80', other, 2), null)
  assert.match(claimError(tunnels, 'zzzzzzzz22-80', other, 1), /full/)
})

test('Connection cannot nominate framing, routing or auth headers for removal', () => {
  const out = stripHopByHop({
    connection: 'Content-Length, Host, Cookie, Authorization, X-Forwarded-For, x-custom',
    'content-length': '5',
    host: 'h',
    cookie: 'a=1',
    authorization: 'Basic x',
    'x-forwarded-for': '1.1.1.1',
    'x-custom': 'gone'
  })
  assert.deepEqual(out, { 'content-length': '5', host: 'h', cookie: 'a=1', authorization: 'Basic x', 'x-forwarded-for': '1.1.1.1' })
})

test('bodyFraming picks explicit framing for any method', () => {
  assert.equal(bodyFraming({ 'transfer-encoding': 'chunked' }), 'chunked')
  assert.equal(bodyFraming({ 'transfer-encoding': 'chunked', 'content-length': '3' }), 'chunked')
  assert.equal(bodyFraming({ 'content-length': '3' }), 'length')
  assert.equal(bodyFraming({ 'content-length': '0' }), 'none')
  assert.equal(bodyFraming({}), 'none')
})
