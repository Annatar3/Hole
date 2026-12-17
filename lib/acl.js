import fs   from 'fs'
import path  from 'path'
import { holeDir } from './registry.js'
import { assertDeviceName } from './utils.js'

// ---------------------------------------------------------------------------
// ACL — stores allowed client public keys in ~/.hole/acl.json
// Format: { "nick": "64-char-hex-key", ... }
// If the ACL is empty, all clients are allowed (open mode).
// If the ACL has entries, only those clients can connect.
// ---------------------------------------------------------------------------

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
  const ok = data && typeof data === 'object' && !Array.isArray(data) &&
    Object.values(data).every(k => typeof k === 'string' && /^[0-9a-f]{64}$/i.test(k))
  if (!ok) throw new Error(`${aclPath()} is not a valid ACL ({ "name": "<64-hex key>" }). Fix or delete it.`)
  return Object.assign(acl, data)
}

function saveAcl (data) {
  fs.writeFileSync(aclPath(), JSON.stringify(data, null, 2) + '\n', { mode: 0o600 })
  fs.chmodSync(aclPath(), 0o600)
}

export function aclAdd (name, key) {
  if (!/^[0-9a-f]{64}$/i.test(key)) throw new Error('Key must be a 64-character hex string.')
  assertDeviceName(name)
  const acl = loadAcl()
  acl[name] = key.toLowerCase()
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

// Returns true if connection is allowed
export function aclCheck (acl, remotePublicKeyBuffer) {
  const keys = Object.values(acl)
  if (!keys.length) return true  // open mode
  if (!remotePublicKeyBuffer) return false
  const hex = remotePublicKeyBuffer.toString('hex')
  return keys.some(k => k.toLowerCase() === hex)
}
