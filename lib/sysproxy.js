import fs   from 'fs'
import path from 'path'
import { execFileSync } from 'child_process'
import { holeDir } from './registry.js'

// Points the desktop's system proxy at a local port and puts it back after.
//
// The previous settings are written to disk before anything changes. A crash
// or SIGKILL leaves the desktop pointing at a dead port, which fails closed
// (nothing leaks around the tunnel), and the next `hole vpn` or `hole vpn off`
// reads that file and restores it.
//
// Only GNOME is handled. Other desktops and systems get printed instructions:
// changing network settings with code that was never run there is not safe.

const ROOT = 'org.gnome.system.proxy'
const KEYS = [
  [ROOT, 'mode'],
  ...['http', 'https', 'ftp', 'socks'].flatMap(kind => [[`${ROOT}.${kind}`, 'host'], [`${ROOT}.${kind}`, 'port']])
]

const KNOWN = new Set(KEYS.map(k => k.join(' ')))
// What gsettings prints for these keys: a quoted string or a port number.
const restorable = (value) => typeof value === 'string' && /^('[^'\\]{0,255}'|\d{1,5})$/.test(value)

const statePath = () => path.join(holeDir(), 'system-proxy.json')

function gsettings (...args) {
  return execFileSync('gsettings', args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 5000 }).trim()
}

export function systemProxySupported () {
  if (process.env.HOLE_SYSTEM_PROXY === 'off') return false
  if (process.platform !== 'linux' || !/GNOME|Unity/i.test(process.env.XDG_CURRENT_DESKTOP || '')) return false
  try {
    gsettings('get', ROOT, 'mode')
    return true
  } catch {
    return false
  }
}

// Whether `pid` is a running `hole vpn`. A bare liveness check would mistake
// an unrelated process that reused the pid after a reboot.
function vpnRunning (pid) {
  if (!Number.isInteger(pid) || pid <= 1 || pid === process.pid) return false
  try {
    return fs.readFileSync(`/proc/${pid}/cmdline`, 'utf8').split('\0').includes('vpn')
  } catch {
    return false
  }
}

function readState () {
  let state
  try {
    state = JSON.parse(fs.readFileSync(statePath(), 'utf8'))
  } catch (e) {
    if (e.code === 'ENOENT') return null
    throw new Error(`${statePath()} is unreadable. Check your system proxy settings by hand, then delete it.`)
  }
  // Only the keys this module sets, with values shaped like what gsettings prints.
  const ok = state && Array.isArray(state.saved) && state.saved.every(e =>
    Array.isArray(e) && KNOWN.has(`${e[0]} ${e[1]}`) && restorable(e[2]))
  if (!ok) throw new Error(`${statePath()} is not valid. Check your system proxy settings by hand, then delete it.`)
  return state
}

// Puts back whatever a previous run saved. Returns true if there was anything.
export function restoreSystemProxy () {
  const state = readState()
  if (!state) return false
  for (const [schema, key, value] of state.saved) gsettings('set', schema, key, value)
  fs.unlinkSync(statePath())
  return true
}

// `hole vpn off`: stops a running hole vpn (which restores on its way out),
// or restores directly when a crash left the settings behind.
export async function turnOffSystemProxy () {
  const state = readState()
  if (!state) return false
  if (vpnRunning(state.pid)) {
    process.kill(state.pid, 'SIGTERM')
    for (let i = 0; i < 30 && fs.existsSync(statePath()); i++) await new Promise(resolve => setTimeout(resolve, 100))
  }
  if (fs.existsSync(statePath())) restoreSystemProxy()
  return true
}

export function applySystemProxy (port) {
  const previous = readState()
  if (previous && vpnRunning(previous.pid)) {
    throw new Error(`hole vpn is already running (pid ${previous.pid}). Stop it first: hole vpn off`)
  }
  restoreSystemProxy()

  const saved = KEYS.map(([schema, key]) => [schema, key, gsettings('get', schema, key)])
  // Checked before anything changes: a value that could not be put back later
  // must stop us here, not after the desktop already points at the tunnel.
  if (!saved.every(e => restorable(e[2]))) throw new Error('Your current system proxy settings have a form hole cannot restore. Nothing was changed.')
  fs.writeFileSync(statePath(), JSON.stringify({ pid: process.pid, saved }) + '\n', { mode: 0o600 })

  for (const kind of ['http', 'https', 'socks']) {
    gsettings('set', `${ROOT}.${kind}`, 'host', "'127.0.0.1'")
    gsettings('set', `${ROOT}.${kind}`, 'port', String(port))
  }
  gsettings('set', `${ROOT}.ftp`, 'host', "''")
  gsettings('set', ROOT, 'mode', "'manual'")
}
