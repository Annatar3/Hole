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

function alive (pid) {
  try {
    process.kill(pid, 0)
    return true
  } catch (e) {
    return e.code === 'EPERM'
  }
}

// Puts back whatever a previous run saved. Returns true if there was anything.
export function restoreSystemProxy () {
  let state
  try {
    state = JSON.parse(fs.readFileSync(statePath(), 'utf8'))
  } catch (e) {
    if (e.code === 'ENOENT') return false
    throw new Error(`${statePath()} is unreadable. Check your system proxy settings by hand, then delete it.`)
  }
  for (const [schema, key, value] of state.saved) gsettings('set', schema, key, value)
  fs.unlinkSync(statePath())
  return true
}

export function applySystemProxy (port) {
  let previous = null
  try { previous = JSON.parse(fs.readFileSync(statePath(), 'utf8')) } catch {}
  if (previous && previous.pid !== process.pid && alive(previous.pid)) {
    throw new Error(`hole vpn is already running (pid ${previous.pid}). Stop it first.`)
  }
  restoreSystemProxy()

  const saved = KEYS.map(([schema, key]) => [schema, key, gsettings('get', schema, key)])
  fs.writeFileSync(statePath(), JSON.stringify({ pid: process.pid, saved }) + '\n', { mode: 0o600 })

  for (const kind of ['http', 'https', 'socks']) {
    gsettings('set', `${ROOT}.${kind}`, 'host', "'127.0.0.1'")
    gsettings('set', `${ROOT}.${kind}`, 'port', String(port))
  }
  gsettings('set', `${ROOT}.ftp`, 'host', "''")
  gsettings('set', ROOT, 'mode', "'manual'")
}
