import fs   from 'fs'
import path  from 'path'
import { holeDir } from './registry.js'
import { assertDeviceName } from './utils.js'

// ---------------------------------------------------------------------------
// ACL — stores allowed client public keys in ~/.hole/acl.json
// Format: { "nick": "64-char-hex-key" }              → every service
//         { "nick": { "key": "...", "services": ["web"] } } → those only
//         { "nick": { "key": "...", "expires": 1797600000000 } } → until then
// If the ACL is empty, all clients are allowed (open mode).
// If the ACL has permanent entries, only listed clients can connect.
// ---------------------------------------------------------------------------

const SERVICE_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$/
const isKey = (k) => typeof k === 'string' && /^[0-9a-f]{64}$/i.test(k)

// An entry is a key (every service, for good) or { key, services?, expires? }.
function validEntry (entry) {
  if (isKey(entry)) return true
  if (entry === null || typeof entry !== 'object' || !isKey(entry.key)) return false
  if (entry.services === undefined && entry.expires === undefined) return false
  if (entry.services !== undefined &&
    !(Array.isArray(entry.services) && entry.services.length > 0 && entry.services.every(s => typeof s === 'string' && SERVICE_RE.test(s)))) return false
  return entry.expires === undefined || (Number.isSafeInteger(entry.expires) && entry.expires > 0)
}

function aclPath () {
  return path.join(holeDir(), 'acl.json')
}

// Only a missing file means "no ACL". A file that cannot be read or parsed
// must stop the agent: treating it as empty would let every client in.
export function loadAcl () {
  const acl = Object.create(null)
  let raw
  try {
    raw = fs.readFileSync(aclPath(), 'utf8')
  } catch (e) {
    if (e.code === 'ENOENT') return acl
    throw new Error(`Cannot read ${aclPath()}: ${e.message}`)
  }
  let data
  try { data = JSON.parse(raw) } catch {}
  const ok = data && typeof data === 'object' && !Array.isArray(data) && Object.values(data).every(validEntry)
  if (!ok) throw new Error(`${aclPath()} is not a valid ACL. Fix or delete it.`)
  return Object.assign(acl, data)
}

// Written beside the file and renamed over it: a running agent re-reads the
// ACL every few seconds and must never see it half written.
function saveAcl (data) {
  const tmp = `${aclPath()}.${process.pid}.tmp`
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2) + '\n', { mode: 0o600 })
  fs.renameSync(tmp, aclPath())
}

const OPEN_HINT = 'Limited access needs a machine that lists its own devices. Right now any client may connect, ' +
  'so a limit would stop nobody. List your devices first: run `hole key` on each, then here `hole acl add <name> <key>`.'

// Writes one entry. A timed entry is refused when it would leave the machine
// open: it would not limit anyone, and it must never be the thing that closes
// a machine, or its owner is locked out the moment the guest expires. The
// check runs on the ACL as it will be, so a timed entry cannot replace the
// last permanent one either.
function put (acl, name, key, services, expires) {
  for (const svc of services) {
    if (!SERVICE_RE.test(svc)) throw new Error(`Invalid service name "${svc}".`)
  }
  const now = Date.now()
  for (const n of Object.keys(acl)) {
    if (expired(parse(acl[n]), now)) delete acl[n]
  }
  const entry = { key: key.toLowerCase(), ...(services.length ? { services } : {}), ...(expires ? { expires } : {}) }
  const next = { ...acl, [name]: services.length || expires ? entry : entry.key }
  if (expires && !proxyOnly(entry) && aclIsOpen(next)) throw new Error(OPEN_HINT)
  // Overwriting the last permanent device with a narrower entry would open
  // the machine to every client without anyone having asked for that.
  if (!aclIsOpen(acl) && aclIsOpen(next)) {
    throw new Error(`"${name}" is the last permanent device here. Replacing it this way would open the machine to any client. To do that on purpose: hole acl remove ${name}`)
  }
  saveAcl(next)
}

export function aclAdd (name, key, services = [], expires = null) {
  if (!/^[0-9a-f]{64}$/i.test(key)) throw new Error('Key must be a 64-character hex string.')
  assertDeviceName(name)
  put(loadAcl(), name, key, services, expires)
}

// Throws when an invite could not grant limited access right now. On an open
// machine a guest entry would either limit nobody (timed) or lock every other
// client out, the owner included (per service).
export function assertCanGrant (services) {
  for (const svc of services) {
    if (typeof svc !== 'string' || !SERVICE_RE.test(svc)) throw new Error(`Invalid service name "${svc}".`)
  }
  if (!(services.length && services.every(s => s === 'proxy')) && aclIsOpen(loadAcl())) throw new Error(OPEN_HINT)
}

// Access for a device that just paired with an invite made with --for or
// --service. Returns the entry name.
export function aclGrant (remotePublicKey, { services = [], expires = null }) {
  const hex = remotePublicKey.toString('hex')
  const acl = loadAcl()
  // A new grant replaces this key's earlier timed ones, so inviting a guest
  // again can narrow its access and the printed entry is the one to revoke.
  for (const n of Object.keys(acl)) {
    const e = parse(acl[n])
    if (e.key.toLowerCase() === hex && e.expires !== undefined) delete acl[n]
  }
  let name = `guest-${hex.slice(0, 8)}`
  for (let n = 2; name in acl; n++) name = `guest-${hex.slice(0, 8)}-${n}`
  assertCanGrant(services)
  put(acl, name, hex, services, expires)
  return name
}

// Returns null when there is no such entry, else the names of guest entries
// removed with it. When the last permanent device goes the machine is open
// again, and a guest's limit would be a promise nothing keeps: a web-only
// guest could then reach SSH. Those entries go in the same write.
export function aclRemove (name) {
  const acl = loadAcl()
  if (!acl[name]) return null
  delete acl[name]
  const dropped = aclIsOpen(acl) ? Object.keys(acl).filter(n => !proxyOnly(parse(acl[n]))) : []
  for (const n of dropped) delete acl[n]
  saveAcl(acl)
  return dropped
}

export function aclList () {
  return loadAcl()
}

const parse = (entry) => typeof entry === 'string' ? { key: entry } : entry
const covers = (entry, service) => !entry.services || entry.services.includes(service)
const proxyOnly = (entry) => !!entry.services && entry.services.every(s => s === 'proxy')
const expired = (entry, now) => entry.expires !== undefined && entry.expires <= now
// An entry that closes SSH and the forwards to unlisted clients.
const lists = (entry) => !proxyOnly(entry) && entry.expires === undefined

// Until when `remotePublicKey` may use `service`: false (not at all), Infinity
// (no limit) or a timestamp in ms.
//
// A service nobody is listed for is open to every client. The proxy exit is
// the exception (`closedWhenEmpty`): it is never open by accident.
//
// Only a permanent entry lists anyone. An entry that grants only `proxy`, or
// one that expires, never closes SSH or the forwards by itself: pairing a
// device to browse through this machine must not lock other clients out, and
// a guest whose time ran out must not leave the machine closed to its owner.
export function aclGrantEnd (acl, remotePublicKey, service, { closedWhenEmpty = false, now = Date.now() } = {}) {
  // An entry whose time ran out counts for nothing, emptiness included.
  const all = Object.values(acl).map(parse).filter(e => !expired(e, now))
  if (service === 'proxy') {
    // An exit started with --proxy-open stays open unless a permanent entry
    // exists. A timed guest must not close it for a while and then let it
    // swing open again when the guest expires.
    if (!closedWhenEmpty && !all.some(e => e.expires === undefined)) return Infinity
  } else if (!all.some(lists)) {
    return closedWhenEmpty ? false : Infinity
  }
  if (!remotePublicKey) return false
  const hex = remotePublicKey.toString('hex')
  const ends = all
    .filter(e => e.key.toLowerCase() === hex && covers(e, service) && !expired(e, now))
    .map(e => e.expires ?? Infinity)
  return ends.length ? Math.max(...ends) : false
}

export function aclCheck (acl, remotePublicKey, service, opts) {
  return aclGrantEnd(acl, remotePublicKey, service, opts) !== false
}

// True when SSH and the forwards accept any client: nobody is listed for them.
export function aclIsOpen (acl) {
  return !Object.values(acl).map(parse).some(lists)
}

// True when at least one device may use the proxy exit.
export function aclHasProxyClient (acl, now = Date.now()) {
  return Object.values(acl).map(parse).some(e => covers(e, 'proxy') && !expired(e, now))
}

// Lets a paired device browse through this machine, and nothing else.
// Returns the entry name, or null when that key already had the right for
// good. A guest entry that expires does not count: pairing must outlast it.
export function aclAllowProxy (remotePublicKey) {
  const hex = remotePublicKey.toString('hex')
  const acl = loadAcl()
  if (Object.values(acl).map(parse).some(e => e.key.toLowerCase() === hex && covers(e, 'proxy') && e.expires === undefined)) return null
  let name = `paired-${hex.slice(0, 8)}`
  for (let n = 2; name in acl; n++) name = `paired-${hex.slice(0, 8)}-${n}`
  acl[name] = { key: hex, services: ['proxy'] }
  saveAcl(acl)
  return name
}
