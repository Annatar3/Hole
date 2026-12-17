import fs   from 'fs'
import os   from 'os'
import path from 'path'

const BEGIN = '# >>> hole (managed by `hole ssh-config --install`) >>>'
const END   = '# <<< hole <<<'

// How ssh should start hole. A packaged binary is the program itself; from
// source it is node plus hole.js. Quoted because ssh hands this to a shell.
export function holeCommand () {
  const argv = process.pkg ? [process.execPath] : [process.execPath, path.resolve(process.argv[1])]
  if (argv.some(part => /["$`%\r\n]/.test(part))) throw new Error('hole is installed under a path ssh cannot quote safely')
  return argv.map(part => `"${part}"`).join(' ')
}

const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/

// One block per device, each with its own ProxyCommand and the device name
// written out. There is no `Host *.hole` wildcard on purpose: ssh would paste
// whatever hostname it was given into a shell command, and a hostile
// `ssh://x`whoami`.hole/` URL (a git submodule, say) would run it.
//
// ssh matches Host patterns case-sensitively against what was typed, so a
// name with capitals is listed in both spellings. HostKeyAlias files the
// host key under the device's DHT key, the same name `hole ssh` uses, so a
// device that starts answering with another host key is refused.
//
// The closing `Host *` hands the rest of the file back to every host. Without
// it, options the user keeps above their first Host line would fall inside
// the last block here and stop applying anywhere else.
export function renderSshConfig (registry, command = holeCommand()) {
  const blocks = []
  for (const [name, device] of Object.entries(registry)) {
    if (!NAME_RE.test(name) || !/^[0-9a-f]{64}$/i.test(device.key)) continue
    const lower = name.toLowerCase()
    const lines = [
      `Host ${lower === name ? '' : `${name}.hole `}${lower}.hole`,
      `  ProxyCommand ${command} connect ${name}`,
      `  HostKeyAlias hole-${device.key.toLowerCase()}`,
      '  CheckHostIP no',
      '  StrictHostKeyChecking accept-new'
    ]
    if (device.user && /^[A-Za-z0-9_][A-Za-z0-9._@\\$-]{0,127}$/.test(device.user)) lines.push(`  User ${device.user}`)
    // A quote or line break in the path would let it add its own config lines.
    if (device.identity && !/["\r\n]/.test(device.identity)) lines.push(`  IdentityFile "${device.identity}"`)
    blocks.push(lines.join('\n'))
  }
  blocks.push('Host *')
  return `${BEGIN}\n${blocks.join('\n\n')}\n${END}\n`
}

// Replaces the managed section, or adds it at the top so it wins over any
// later `Host *` block (ssh keeps the first value it finds). Everything outside the markers is left as it was.
export function mergeSshConfig (existing, section) {
  const start = existing.indexOf(BEGIN)
  const end   = existing.indexOf(END)
  if (start !== -1 && end > start) {
    return existing.slice(0, start) + section + existing.slice(end + END.length).replace(/^\n/, '')
  }
  return existing ? `${section}\n${existing}` : section
}

export function installSshConfig (registry, file = path.join(os.homedir(), '.ssh', 'config')) {
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 })
  let existing = ''
  try { existing = fs.readFileSync(file, 'utf8') } catch (e) { if (e.code !== 'ENOENT') throw e }
  fs.writeFileSync(file, mergeSshConfig(existing, renderSshConfig(registry)), { mode: 0o600 })
  return file
}

// Keeps an installed section in step with the registry, so adding or removing
// a device needs no second command. Does nothing until the user has run
// `hole ssh-config --install` once, and never fails the registry write.
export function refreshSshConfig (registry, file = path.join(os.homedir(), '.ssh', 'config')) {
  try {
    const existing = fs.readFileSync(file, 'utf8')
    if (!existing.includes(BEGIN)) return
    const next = mergeSshConfig(existing, renderSshConfig(registry))
    if (next !== existing) fs.writeFileSync(file, next, { mode: 0o600 })
  } catch {}
}
