import fs   from 'fs'
import path from 'path'
import os   from 'os'
import { assertDeviceName, assertSshUser } from './utils.js'
import { refreshSshConfig } from './sshconfig.js'

// ---------------------------------------------------------------------------
// All state lives in ~/.hole/
//   keypair       — this machine's HyperDHT keypair (binary, 96 bytes)
//   devices.json  — name → { key, host, addedAt, lastSeen }
// ---------------------------------------------------------------------------

export function holeDir () {
  const dir = path.join(os.homedir(), '.hole')
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
  // mkdir's mode only applies to a new directory. Installs from before 0.6
  // have a world-readable one, and the files inside inherit that exposure.
  try { fs.chmodSync(dir, 0o700) } catch {}
  return dir
}

export function keypairPath () {
  return path.join(holeDir(), 'keypair')
}

function registryPath () {
  return path.join(holeDir(), 'devices.json')
}

// ---------------------------------------------------------------------------
// Registry CRUD
// ---------------------------------------------------------------------------

// A null-prototype object: looking up `constructor` or `__proto__` finds
// nothing, and assigning to them cannot reach Object.prototype.
export function loadRegistry () {
  const reg = Object.create(null)
  try {
    Object.assign(reg, JSON.parse(fs.readFileSync(registryPath(), 'utf8')))
  } catch {}
  return reg
}

function saveRegistry (data) {
  const target = registryPath()
  const tmp = target + '.tmp'
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2) + '\n', { mode: 0o600 })
  fs.renameSync(tmp, target)
  refreshSshConfig(data)
}

export function addDevice (name, key, meta = {}) {
  assertDeviceName(name)
  if (meta.user !== undefined) assertSshUser(meta.user)
  const reg = loadRegistry()
  const existing = reg[name] ?? {}
  const cleanMeta = Object.fromEntries(
    Object.entries(meta).filter(([, value]) => value !== undefined)
  )
  reg[name] = {
    ...existing,
    key,
    host:      cleanMeta.host ?? existing.host ?? name,
    addedAt:   existing.addedAt ?? new Date().toISOString(),
    lastSeen:  new Date().toISOString(),
    ...cleanMeta
  }
  saveRegistry(reg)
  return reg[name]
}

export function removeDevice (name) {
  const reg = loadRegistry()
  if (!reg[name]) return false
  delete reg[name]
  saveRegistry(reg)
  return true
}

export function touchDevice (name, meta = {}) {
  const reg = loadRegistry()
  if (reg[name]) {
    reg[name].lastSeen = new Date().toISOString()
    Object.assign(reg[name], meta)
    saveRegistry(reg)
  }
}

// ---------------------------------------------------------------------------
// Key resolution: accepts either a device name or a raw 64-char hex key
// ---------------------------------------------------------------------------
export function resolveKey (nameOrKey) {
  if (/^[0-9a-f]{64}$/i.test(nameOrKey)) return nameOrKey
  const reg = loadRegistry()
  return reg[nameOrKey]?.key ?? null
}

export function listDevices () {
  return loadRegistry()
}
