import crypto from 'crypto'
import DHT from 'hyperdht'
import { addDevice, loadRegistry } from './registry.js'
import { loadOrCreateKeyPair, deriveServiceKeyPair, clientDhtOptions } from './identity.js'
import { aclAllowProxy } from './acl.js'
import { hostname, normalizeRelayAddress, normalizePort } from './utils.js'

// 256 words — exactly 2^8 so bytes[n] indexes without modulo bias.
const WORDS = [
  'acorn', 'alder', 'amber', 'apex', 'arc', 'arch', 'ash', 'aspen', 'atlas', 'atom', 'axle', 'azure',
  'bay', 'beam', 'birch', 'blaze', 'bloom', 'blue', 'bluff', 'bold', 'bolt', 'brave', 'brine', 'bronze', 'brook', 'brush', 'byte',
  'cable', 'calm', 'canyon', 'cape', 'cave', 'cedar', 'chalk', 'char', 'chip', 'chord', 'chrome', 'cinder', 'cliff', 'cloud', 'cobalt', 'coil', 'comet', 'copper', 'coral', 'core', 'cove', 'creek', 'crest', 'curl',
  'dale', 'dawn', 'delta', 'dome', 'drift', 'drum', 'dune', 'dusk', 'dust',
  'ebb', 'echo', 'edge', 'elder', 'elm', 'ember', 'epoch',
  'fade', 'fawn', 'fern', 'fiber', 'field', 'fir', 'fjord', 'flame', 'flint', 'flock', 'flow', 'flux', 'foam', 'fog', 'fold', 'forest', 'frost',
  'gale', 'gate', 'gem', 'glen', 'glow', 'gold', 'gorge', 'grain', 'grass', 'grid', 'grove', 'gulf', 'gust',
  'halo', 'harbor', 'haze', 'hazel', 'heath', 'helm', 'hill', 'hinge', 'hollow', 'hub', 'hue',
  'indigo', 'iris', 'ivory',
  'jade', 'jolt', 'juniper',
  'kelp', 'kite', 'knot',
  'lace', 'lagoon', 'lake', 'larch', 'lava', 'leaf', 'ledge', 'lens', 'lily', 'lime', 'link', 'loch', 'loft', 'loop', 'lunar',
  'maple', 'marsh', 'maze', 'mesa', 'mesh', 'mint', 'mire', 'mist', 'moon', 'moor', 'moss', 'mote', 'mound',
  'node', 'notch', 'nova', 'null',
  'oak', 'olive', 'opal', 'orbit',
  'palm', 'peak', 'peat', 'pearl', 'petal', 'pine', 'pixel', 'plain', 'plum', 'pool', 'pore', 'port', 'prairie', 'prism', 'probe', 'pulse',
  'quartz',
  'rain', 'rapid', 'ray', 'reef', 'relay', 'ridge', 'rift', 'rim', 'ring', 'rime', 'rise', 'river', 'rock', 'root', 'rose', 'ruby', 'rush', 'rust',
  'sage', 'salt', 'sand', 'sap', 'scale', 'sea', 'seal', 'seep', 'shade', 'shard', 'shore', 'signal', 'silver', 'silt', 'skew', 'sky', 'slab', 'slate', 'sleet', 'slope', 'smoke', 'snow', 'soil', 'solar', 'soot', 'spark', 'spin', 'spring', 'spruce', 'spur', 'stack', 'star', 'steel', 'stem', 'stone', 'storm', 'stream', 'summit', 'surge', 'swamp',
  'tarn', 'teal', 'thorn', 'thread', 'tick', 'tide', 'timber', 'trace', 'trail', 'trunk', 'tube', 'tundra',
  'umbra',
  'vale', 'vault', 'veil', 'vent', 'violet', 'volt',
  'wake', 'wave', 'wheat', 'willow', 'wind', 'wire', 'wood',
  'zephyr', 'zone'
]

// The code is the only secret: whoever knows it can derive this keypair and
// answer as the inviter. Anyone can see the public key on the DHT and try
// codes offline, so the code carries 53 bits (5 words + 4 digits) and each
// guess costs one scrypt run (~32 MB, tens of ms). `purpose` keeps invite and
// share codes apart so one string never yields the same keypair for both.
export function codeSeed (purpose, code) {
  return crypto.scryptSync(code, `hole-${purpose}:v2`, 32, { N: 2 ** 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 })
}

export function createInviteCode () {
  const bytes  = crypto.randomBytes(8)
  const words  = [...bytes.subarray(0, 5)].map(b => WORDS[b])   // 256 words → direct index, no modulo bias
  const digits = (bytes.readUIntBE(5, 3) % 10000).toString().padStart(4, '0')
  return `${words.join('-')}-${digits}`
}

export function isInviteCode (code) {
  return typeof code === 'string' && /^([a-z]+-){5}\d{4}$/.test(code)
}

function keyPairForCode (code) {
  if (!isInviteCode(code)) {
    throw new Error('Invite code must look like blue-river-cedar-moss-tide-4821 (codes from hole 0.5 and older are not accepted)')
  }
  return DHT.keyPair(codeSeed('invite', code))
}

const INVITE_RETRYABLE = new Set([
  'PEER_NOT_FOUND',
  'PEER_CONNECTION_FAILED',
  'HOLEPUNCH_TIMEOUT',
  'HOLEPUNCH_ABORTED',
  'ETIMEDOUT',
  'INVITE_ATTEMPT_TIMEOUT'
])

async function readInvitePayload (dht, inviteKey, timeoutMs) {
  return new Promise((resolve, reject) => {
    const conn = dht.connect(inviteKey)
    let out = ''
    let done = false
    let timer
    const finish = (fn, value) => {
      if (done) return
      done = true
      clearTimeout(timer)
      fn(value)
    }
    timer = setTimeout(() => {
      conn.destroy()
      const err = new Error('Invite attempt timed out')
      err.code = 'INVITE_ATTEMPT_TIMEOUT'
      finish(reject, err)
    }, timeoutMs)

    conn.on('data', (chunk) => {
      out += String(chunk)
      if (out.length > 8192) conn.destroy()
    })
    conn.once('end', () => finish(resolve, out))
    conn.once('close', () => finish(resolve, out))
    conn.once('error', (e) => finish(reject, e))
  })
}

// What the other side learns about this machine. The proxy key is always
// included: it only leads anywhere while `hole up --proxy` runs.
function invitePayload (master, { name, relay, user }) {
  const key = master.publicKey.toString('hex')
  return JSON.stringify({
    version: 1,
    name,
    key,
    host: hostname(),
    relay: relay || undefined,
    user: user || undefined,
    services: { ssh: key, proxy: deriveServiceKeyPair(master.secretKey, 'proxy').publicKey.toString('hex') }
  }) + '\n'
}

// Answers one accept on the keypair derived from `code`, on a DHT the caller
// owns. The device that accepts is allowed to use this machine's proxy exit:
// its key is the one it authenticated with, never something it sent.
// Returns a function that stops listening.
export async function listenForPairing (dht, { code, name = hostname(), relay = null, user = null, ttlMs = 10 * 60 * 1000, onPaired = () => {}, onExpired = () => {} }) {
  const payload = invitePayload(loadOrCreateKeyPair(), { name, relay, user })
  let done = false
  const server = dht.createServer((conn) => {
    // A peer that resets mid-handshake must not crash us.
    conn.on('error', () => {})
    if (done) return conn.destroy()
    done = true
    clearTimeout(timer)
    const entry = aclAllowProxy(conn.remotePublicKey)
    conn.end(payload)
    setTimeout(() => stop().then(() => onPaired({ key: conn.remotePublicKey.toString('hex'), entry })), 50)
  })
  const stop = async () => {
    clearTimeout(timer)
    try { await server.close() } catch {}
  }
  const timer = setTimeout(() => {
    if (done) return
    done = true
    stop().then(onExpired)
  }, ttlMs)
  timer.unref()
  await server.listen(keyPairForCode(code))
  return stop
}

export async function invite ({
  name = null,
  relay = null,
  user = null,
  ttlMs = 10 * 60 * 1000,
  code = createInviteCode()
} = {}) {
  relay = normalizeRelayAddress(relay)
  ttlMs = normalizePort(String(Math.ceil(ttlMs / 1000)), '--ttl') * 1000

  const displayName = name ?? hostname()
  const key = loadOrCreateKeyPair().publicKey.toString('hex')
  const dht = new DHT(relay ? { bootstrap: [relay] } : {})
  await dht.ready()

  const finish = async (exitCode) => {
    try { await dht.destroy() } catch {}
    process.exit(exitCode)
  }
  const stop = await listenForPairing(dht, {
    code,
    name: displayName,
    relay,
    user,
    ttlMs,
    onPaired: ({ key: peer, entry }) => {
      console.log(`Paired with ${peer.slice(0, 16)}...`)
      if (entry) console.log(`It may browse through this machine while \`hole up --proxy\` runs. Revoke: hole acl remove ${entry}`)
      finish(0)
    },
    onExpired: () => {
      console.error('\nInvite expired without an accept.\n')
      finish(1)
    }
  })

  console.log('\n=== Hole Invite ===')
  console.log(`Name   : ${displayName}`)
  console.log(`Key    : ${key.slice(0, 16)}...`)
  if (relay) console.log(`Relay  : ${relay}`)
  console.log(`Expires: ${Math.round(ttlMs / 60000)} minute(s)`)
  console.log('')
  console.log(`Invite code: ${code}`)
  console.log('')
  console.log('On the other machine:')
  console.log(`  hole accept ${code}${relay ? ` --relay ${relay}` : ''}`)
  console.log('')
  console.log('Waiting for one accept...\n')

  process.on('SIGINT', async () => {
    await stop()
    finish(0)
  })
}

export async function accept ({ code, name = null, relay = null, user = null, timeoutMs = 30000 } = {}) {
  if (!code) throw new Error('Usage: hole accept <invite-code> [--name N] [--relay host:port]')
  relay = normalizeRelayAddress(relay)
  const inviteKey = keyPairForCode(code).publicKey
  // The machine key, so the inviting side learns which device it paired with.
  const dht = new DHT(clientDhtOptions(relay))
  await dht.ready()

  let data
  let lastErr = null
  const deadline = Date.now() + timeoutMs
  try {
    while (Date.now() < deadline) {
      const remaining = deadline - Date.now()
      const attemptTimeout = Math.min(8000, Math.max(1000, remaining))
      try {
        data = await readInvitePayload(dht, inviteKey, attemptTimeout)
        break
      } catch (e) {
        lastErr = e
        const code = e?.code ?? 'error'
        if (!INVITE_RETRYABLE.has(code)) throw e
        if (Date.now() + 1200 >= deadline) break
        await new Promise(resolve => setTimeout(resolve, 1200))
      }
    }
    if (!data) {
      const reason = lastErr?.code ? ` (${lastErr.code})` : ''
      throw new Error(`Invite timed out${reason}. Is \`hole invite\` still running, and are both sides using the same relay?`)
    }
  } finally {
    await dht.destroy()
  }

  let payload
  try {
    payload = JSON.parse(data)
  } catch {
    throw new Error('Invite returned invalid data')
  }
  if (payload.version !== 1 || !/^[0-9a-f]{64}$/i.test(payload.key)) {
    throw new Error('Invite returned an invalid device key')
  }

  const deviceName = name ?? payload.name
  if (!deviceName) throw new Error('Invite did not include a device name; pass --name <name>')

  // Everything below came from whoever answered the invite code.
  const key = payload.key.toLowerCase()
  const known = loadRegistry()[deviceName]
  if (known && known.key !== key) {
    throw new Error(`A different device is already registered as "${deviceName}". Pass --name <other-name>, or run: hole remove ${deviceName}`)
  }
  const services = payload.services ?? { ssh: key }
  const servicesOk = services && typeof services === 'object' && !Array.isArray(services) &&
    Object.entries(services).every(([svc, k]) => /^[A-Za-z0-9._-]{1,32}$/.test(svc) && typeof k === 'string' && /^[0-9a-f]{64}$/i.test(k))
  if (!servicesOk) throw new Error('Invite returned an invalid service list')
  if (payload.host != null && (typeof payload.host !== 'string' || !/^[\w.-]{1,253}$/.test(payload.host))) {
    throw new Error('Invite returned an invalid host name')
  }
  const inviteRelay = relay ?? normalizeRelayAddress(payload.relay, 'invite relay') ?? undefined

  addDevice(deviceName, key, {
    host: payload.host ?? deviceName,
    relay: inviteRelay,
    user: user ?? payload.user ?? undefined,
    services
  })

  console.log(`Added "${deviceName}" from invite → ${key.slice(0, 16)}...`)
  if (inviteRelay) console.log(`Relay: ${inviteRelay}`)
  console.log(`Try: hole ssh ${deviceName}   or   hole vpn ${deviceName}`)
  return deviceName
}
