import { parseAcl, serializeAcl, withEntry, withoutEntry, aclIsOpen } from './acl.js'
import { shQuote } from './utils.js'

// Edits ~/.hole/acl.json on another machine with the same rules as
// `hole acl`. `run(cmd)` runs one shell command there and resolves to its
// stdout (the dashboard passes its SSH helper). Each script runs under
// `sh -c`, whatever the login shell is, and uses only POSIX tools.
//
// The remote file is replaced only if it still holds what was read, so a
// pairing or `hole acl` on that machine in the meantime is never overwritten.
// The check uses the remote `cksum` both times, so nothing has to agree on
// the algorithm.

// First line: the file's cksum, or "none". Then the contents.
const READ = 'f="$HOME/.hole/acl.json"; if [ -e "$f" ]; then cksum < "$f"; cat "$f"; else echo none; printf "{}"; fi'

// $1: new contents, $2: the cksum line the edit was based on.
const WRITE = [
  'set -e',
  'umask 077',
  'd="$HOME/.hole"',
  'mkdir -p "$d"',
  'if [ -e "$d/acl.json" ]; then now=$(cksum < "$d/acl.json"); else now=none; fi',
  'if [ "$now" != "$2" ]; then echo "hole-acl: changed meanwhile" >&2; exit 3; fi',
  't="$d/acl.json.$$.tmp"',
  'printf %s "$1" > "$t"',
  'mv -f "$t" "$d/acl.json"'
].join('\n')

// What a valid ACL needs, and nothing a login shell (fish treats a backslash
// inside single quotes specially) could reinterpret on the way.
const SAFE = /^[A-Za-z0-9 \n{}[\]":,._-]*$/

function fail (message, status) {
  return Object.assign(new Error(message), { status })
}

export async function readRemoteAcl (run, device) {
  const out = await run(`sh -c ${shQuote(READ)}`)
  const nl = out.indexOf('\n')
  const sum = out.slice(0, nl)
  if (nl === -1 || !/^(none|\d+ \d+)$/.test(sum)) throw new Error(`Unexpected answer from ${device} while reading its ACL.`)
  return { sum, acl: parseAcl(out.slice(nl + 1), `~/.hole/acl.json on ${device}`) }
}

async function edit (run, device, change) {
  const { sum, acl } = await readRemoteAcl(run, device)
  const { next, ...extra } = change(acl)
  const body = serializeAcl(next)
  if (!SAFE.test(body)) throw fail(`The ACL on ${device} has entry names the dashboard cannot write safely. Edit it there with hole acl.`, 400)
  try {
    await run(`sh -c ${shQuote(WRITE)} hole-acl ${shQuote(body)} ${shQuote(sum)}`)
  } catch (e) {
    if (/hole-acl: changed meanwhile/.test(e.message)) throw fail(`The ACL on ${device} changed while you were editing it. Reload it and try again.`, 409)
    throw e
  }
  return { acl: next, open: aclIsOpen(next), ...extra }
}

// A permanent entry for every service, as `hole acl add <name> <key>`.
export function addRemoteAclEntry (run, device, name, key) {
  return edit(run, device, (acl) => {
    try {
      return { next: withEntry(acl, name, key) }
    } catch (e) {
      throw fail(e.message, 400)
    }
  })
}

export function removeRemoteAclEntry (run, device, name) {
  return edit(run, device, (acl) => {
    const result = withoutEntry(acl, name)
    if (!result) throw fail(`"${name}" is not in the ACL on ${device}.`, 404)
    return { next: result.acl, dropped: result.dropped }
  })
}
