import fs   from 'fs'
import os   from 'os'
import path from 'path'
import { execFileSync, spawnSync } from 'child_process'
import { loadRegistry } from './registry.js'
import { resolveTarget } from './client.js'
import { holeCommand } from './sshconfig.js'
import { assertSshUser, assertDeviceName } from './utils.js'

// hole mount <device>[:path] [dir]
//
// Shows a folder of another machine as a local folder, through sshfs. sshfs
// starts ssh, and ssh reaches the device through `hole connect`, the same
// ProxyCommand `hole ssh-config` writes. Nothing here needs root.

const has = (bin) => spawnSync(bin, ['--version'], { stdio: 'ignore' }).error === undefined

// sshfs splits -o values on commas, so a value holding one cannot be passed.
function option (name, value) {
  if (/[,\\\r\n]/.test(value)) throw new Error(`Cannot pass "${value}" to sshfs: it contains a comma or a backslash.`)
  return ['-o', `${name}=${value}`]
}

export function defaultMountDir (device) {
  return path.join(os.homedir(), 'hole', /^[0-9a-f]{64}$/i.test(device) ? device.slice(0, 12) : device)
}

// "my-pc" → the remote home folder; "my-pc:/var/www" → that folder.
export function parseMountTarget (arg) {
  const at = arg.indexOf(':')
  return at === -1 ? { device: arg, remotePath: '' } : { device: arg.slice(0, at), remotePath: arg.slice(at + 1) }
}

export function sshfsArgs ({ device, hexKey, user = null, identity = null, remotePath = '', dir, command = holeCommand(), extra = [] }) {
  if (user) assertSshUser(user)
  if (/[\r\n]/.test(remotePath)) throw new Error('Invalid remote path.')
  if (!/^[0-9a-f]{64}$/i.test(hexKey)) throw new Error('Invalid device key.')
  return [
    `${user ? `${user}@` : ''}${device}.hole:${remotePath}`,
    dir,
    ...option('ProxyCommand', `${command} connect ${device}`),
    ...option('HostKeyAlias', `hole-${hexKey.toLowerCase()}`),
    ...option('StrictHostKeyChecking', 'accept-new'),
    ...option('CheckHostIP', 'no'),
    ...option('ServerAliveInterval', '15'),
    ...option('ServerAliveCountMax', '3'),
    '-o', 'reconnect',
    ...(identity ? option('IdentityFile', identity) : []),
    ...extra
  ]
}

const SOURCE_RE = /^(?:[^:\s]+@)?([A-Za-z0-9._-]+)\.hole:(.*)$/s
export const printable = (s) => s.replace(/[\x00-\x1f\x7f-\x9f]/g, '?')

function decodeMountField (field) {
  return field.replace(/\\([0-7]{3})/g, (_, oct) => String.fromCharCode(parseInt(oct, 8)))
}

// Folders mounted by `hole mount`: sshfs mounts whose source host ends in .hole.
export function listMounts () {
  let table
  try { table = fs.readFileSync('/proc/mounts', 'utf8') } catch { return [] }
  return table.split('\n')
    .map(line => line.split(' '))
    .filter(f => f[2] === 'fuse.sshfs')
    .map(f => ({ match: SOURCE_RE.exec(decodeMountField(f[0])), dir: decodeMountField(f[1]) }))
    .filter(m => m.match)
    // Another account's mount shows up here too: nothing it named may reach the terminal raw.
    .map(m => ({ source: printable(`${m.match[1]}:${m.match[2]}`), dir: m.dir }))
}

// The path the kernel lists a mount under: symlinks resolved. A dead mount
// cannot be resolved itself, so its parent is resolved and the name kept.
function canonical (p) {
  try { return fs.realpathSync(p) } catch {}
  try { return path.join(fs.realpathSync(path.dirname(p)), path.basename(p)) } catch {}
  return path.resolve(p)
}

export function mount ({ target, dir = null, user = null, identity = null, extra = [] }) {
  if (process.platform === 'win32') throw new Error('hole mount is not available on Windows.')
  if (!has('sshfs')) throw new Error('hole mount needs sshfs. Debian/Ubuntu: sudo apt install sshfs   Fedora: sudo dnf install fuse-sshfs   macOS: install macFUSE and sshfs')

  const { device, remotePath } = parseMountTarget(target)
  // The name goes into the ProxyCommand ssh hands to a shell.
  if (!/^[0-9a-f]{64}$/i.test(device)) assertDeviceName(device)
  const hexKey = resolveTarget(device, 'ssh')
  const dev = loadRegistry()[device]
  const wanted = path.resolve(dir ?? defaultMountDir(device))
  // Checked before the folder is touched: a mount whose far side is gone
  // answers every file call with an error.
  if (listMounts().some(m => m.dir === canonical(wanted))) throw new Error(`${wanted} is already mounted. Unmount it first: hole unmount ${dir ?? device}`)
  const created = fs.mkdirSync(wanted, { recursive: true, mode: 0o700 }) !== undefined
  const mountDir = fs.realpathSync(wanted)
  // Mounting over a folder with files in it would hide them.
  if (fs.readdirSync(mountDir).length) throw new Error(`${mountDir} is not empty. Pick an empty folder: hole mount ${target} <dir>`)

  const args = sshfsArgs({ device, hexKey, user: user ?? dev?.user ?? null, identity: identity ?? dev?.identity ?? null, remotePath, dir: mountDir, extra })
  const run = spawnSync('sshfs', args, { stdio: 'inherit' })
  if (run.status !== 0) {
    if (created) { try { fs.rmdirSync(mountDir) } catch {} }
    throw new Error(`Could not mount ${target}. Check that \`hole ssh ${device}\` works first.`)
  }
  console.log(`Mounted ${device}:${remotePath || '~'} at ${mountDir}`)
  console.log(`Unmount with: hole unmount ${dir ?? device}`)
}

export function unmount (arg) {
  const mounted = listMounts()
  const asDevice = canonical(defaultMountDir(arg))
  const linux = process.platform === 'linux'
  // Without /proc/mounts there is no list to check against, so a bare name
  // means the folder hole made for that device, never one under the cwd.
  const dir = mounted.some(m => m.dir === asDevice) || (!linux && !/[\\/]/.test(arg)) ? asDevice : canonical(path.resolve(arg))
  if (linux && !mounted.some(m => m.dir === dir)) throw new Error(`Nothing from hole is mounted at ${dir}. See: hole mount`)

  const tool = linux ? (has('fusermount3') ? 'fusermount3' : 'fusermount') : 'umount'
  try {
    execFileSync(tool, linux ? ['-u', dir] : [dir], { stdio: ['ignore', 'ignore', 'pipe'] })
  } catch (e) {
    throw new Error(`Could not unmount ${dir}: ${String(e.stderr || e.message).trim()}. Close files and terminals that are inside it and try again.`)
  }
  // Only the empty folder hole made is removed; rmdir refuses anything else.
  if (dir === asDevice) { try { fs.rmdirSync(dir) } catch {} }
  console.log(`Unmounted ${dir}`)
}
