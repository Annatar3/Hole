import { parseAcl, serializeAcl, withEntry, withoutEntry, aclIsOpen, aclGrantEnd } from './acl.js'
import { shQuote, assertDeviceName } from './utils.js'

// Edits ~/.hole/acl.json on another machine with the same rules as
// `hole acl`. `run(cmd)` runs one shell command there and resolves to its
// stdout (the dashboard passes its SSH helper). Each script runs under
// `sh -c`, whatever the login shell is, and uses only POSIX tools.
//
// The remote file is replaced only if it still holds what was read: a
// pairing or `hole acl` on that machine after the read is detected (409) and
// nothing is written. One that lands in the few milliseconds between that
// check and the rename is not; the two sides share no lock. The check uses
// the remote `cksum` both times, so nothing has to agree on the algorithm.

// Line 1: that machine's clock. Line 2: the file's cksum, or "none". Then
// the contents. Only a missing file counts as an empty ACL: a ~/.hole that
// cannot be searched is an error, as it is for the agent there.
const READ = [
  'set -e',
  'd="$HOME/.hole"',
  'f="$d/acl.json"',
  'date +%s',
  'if [ -e "$f" ]; then cksum < "$f"; cat "$f"',
  'elif [ ! -e "$d" ] || { [ -d "$d" ] && [ -x "$d" ]; }; then echo none; printf "{}"',
  'else echo "hole-acl: cannot read $f" >&2; exit 4; fi'
].join('\n')

// $1: new contents, $2: the cksum line the edit was based on, $3: the length
// of $1 as sent. A login shell that mangles quoted text, or a short write,
// leaves a temp file of the wrong size, and it is never moved into place.
const WRITE = [
  'set -e',
  'umask 077',
  'd="$HOME/.hole"',
  'mkdir -p "$d"',
  't="$d/acl.json.$$.tmp"',
  'cleanup() { rm -f "$t"; }',
  'trap cleanup EXIT',
  'printf %s "$1" > "$t"',
  'if [ "$(wc -c < "$t" | tr -d " ")" != "$3" ]; then echo "hole-acl: content arrived damaged" >&2; exit 5; fi',
  'if [ -e "$d/acl.json" ]; then now=$(cksum < "$d/acl.json"); else now=none; fi',
  'if [ "$now" != "$2" ]; then echo "hole-acl: changed meanwhile" >&2; exit 3; fi',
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
  const [clock, sum] = out.split('\n', 2)
  if (!/^\d+$/.test(clock) || !/^(none|\d+ \d+)$/.test(sum ?? '')) throw new Error(`Unexpected answer from ${device} while reading its ACL.`)
  return { now: Number(clock) * 1000, sum, acl: parseAcl(out.slice(clock.length + sum.length + 2), `~/.hole/acl.json on ${device}`) }
}

// An edit that would take this dashboard's own SSH access to the device away
// (or start a limit on it) needs `force`: afterwards the dashboard could not
// reach that machine to undo it. `selfKey` is the key the dashboard presents.
function guardSelf (device, acl, next, now, selfKey, force) {
  if (!selfKey || force) return
  const self = Buffer.from(selfKey, 'hex')
  if (aclGrantEnd(acl, self, 'ssh', { now }) === false || aclGrantEnd(next, self, 'ssh', { now }) === Infinity) return
  throw Object.assign(fail(`After this change this dashboard can no longer reach ${device} over SSH, so it could not edit the ACL there again. List this machine there first (hole key: ${selfKey}), or go ahead anyway.`, 409), { confirm: true })
}

async function edit (run, device, change, { selfKey = null, force = false } = {}) {
  const { now, sum, acl } = await readRemoteAcl(run, device)
  const { next, ...extra } = change(acl, now)
  guardSelf(device, acl, next, now, selfKey, force)
  const body = serializeAcl(next)
  if (!SAFE.test(body)) throw fail(`The ACL on ${device} has entry names the dashboard cannot write safely. Edit it there with hole acl.`, 400)
  try {
    await run(`sh -c ${shQuote(WRITE)} hole-acl ${shQuote(body)} ${shQuote(sum)} ${body.length}`)
  } catch (e) {
    if (/hole-acl: changed meanwhile/.test(e.message)) throw fail(`The ACL on ${device} changed while you were editing it. Reload it and try again.`, 409)
    throw e
  }
  return { acl: next, open: aclIsOpen(next), now, ...extra }
}

// A permanent entry for every service, as `hole acl add <name> <key>`.
export async function addRemoteAclEntry (run, device, name, key, opts = {}) {
  try {
    assertDeviceName(name)
  } catch (e) {
    throw fail(e.message, 400)
  }
  if (!/^[0-9a-f]{64}$/i.test(key)) throw fail('Key must be a 64-character hex string.', 400)
  return edit(run, device, (acl, now) => {
    try {
      return { next: withEntry(acl, name, key, [], null, { now }) }
    } catch (e) {
      throw fail(e.message, 400)
    }
  }, opts)
}

export function removeRemoteAclEntry (run, device, name, opts = {}) {
  return edit(run, device, (acl) => {
    const result = withoutEntry(acl, name)
    if (!result) throw fail(`"${name}" is not in the ACL on ${device}.`, 404)
    return { next: result.acl, dropped: result.dropped }
  }, opts)
}
