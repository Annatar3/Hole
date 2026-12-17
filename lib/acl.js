import fs   from 'fs'
import path  from 'path'
import { holeDir } from './registry.js'
import { assertDeviceName } from './utils.js'

// ---------------------------------------------------------------------------
// ACL — stores allowed client public keys in ~/.hole/acl.json
// Format: { "nick": "64-char-hex-key" }              → every service
//         { "nick": { "key": "...", "services": ["web"] } } → those only
// If the ACL is empty, all clients are allowed (open mode).
// If the ACL has entries, only those clients can connect.
// ---------------------------------------------------------------------------

const SERVICE_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$/
const isKey = (k) => typeof k === 'string' && /^[0-9a-f]{64}$/i.test(k)

// An entry is a key (every service) or { key, services: [...] }.
function validEntry (entry) {
  if (isKey(entry)) return true
  return entry !== null && typeof entry === 'object' && isKey(entry.key) &&
    Array.isArray(entry.services) && entry.services.length > 0 && entry.services.every(s => typeof s === 'string' && SERVICE_RE.test(s))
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

function saveAcl (data) {
  fs.writeFileSync(aclPath(), JSON.stringify(data, null, 2) + '\n', { mode: 0o600 })
  fs.chmodSync(aclPath(), 0o600)
}

export function aclAdd (name, key, services = []) {
  if (!/^[0-9a-f]{64}$/i.test(key)) throw new Error('Key must be a 64-character hex string.')
  assertDeviceName(name)
  for (const svc of services) {
    if (!SERVICE_RE.test(svc)) throw new Error(`Invalid service name "${svc}".`)
  }
  const acl = loadAcl()
  acl[name] = services.length ? { key: key.toLowerCase(), services } : key.toLowerCase()
  saveAcl(acl)
}

export function aclRemove (name) {
  const acl = loadAcl()
  if (!acl[name]) return false
  delete acl[name]
  saveAcl(acl)
  return true
}

export function aclList () {
  return loadAcl()
}

const parse = (entry) => typeof entry === 'string' ? { key: entry } : entry
const covers = (entry, service) => !entry.services || entry.services.includes(service)
const proxyOnly = (entry) => !!entry.services && entry.services.every(s => s === 'proxy')

// Whether `remotePublicKey` may use `service`.
//
// A service nobody is listed for is open to every client. The proxy exit is
// the exception (`closedWhenEmpty`): it is never open by accident.
//
// An entry that grants only `proxy` does not count as listing anyone for the
// other services. Pairing a device so it can browse through this machine
// therefore never locks other clients out of SSH or the forwards. Any other
// entry closes every ordinary service to keys that are not listed for it.
export function aclCheck (acl, remotePublicKey, service, { closedWhenEmpty = false } = {}) {
  const entries = Object.values(acl).map(parse).filter(e => service === 'proxy' || !proxyOnly(e))
  if (!entries.length) return !closedWhenEmpty
  if (!remotePublicKey) return false
  const hex = remotePublicKey.toString('hex')
  return entries.some(e => e.key.toLowerCase() === hex && covers(e, service))
}

// True when SSH and the forwards accept any client: nobody is listed for them.
export function aclIsOpen (acl) {
  return Object.values(acl).map(parse).every(proxyOnly)
}

// True when at least one device may use the proxy exit.
export function aclHasProxyClient (acl) {
  return Object.values(acl).map(parse).some(e => covers(e, 'proxy'))
}

// Lets a paired device browse through this machine, and nothing else.
// Returns the entry name, or null when that key already had the right.
export function aclAllowProxy (remotePublicKey) {
  const hex = remotePublicKey.toString('hex')
  const acl = loadAcl()
  if (Object.values(acl).map(parse).some(e => e.key.toLowerCase() === hex && covers(e, 'proxy'))) return null
  let name = `paired-${hex.slice(0, 8)}`
  for (let n = 2; name in acl; n++) name = `paired-${hex.slice(0, 8)}-${n}`
  acl[name] = { key: hex, services: ['proxy'] }
  saveAcl(acl)
  return name
}
