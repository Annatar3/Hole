import { loadRegistry } from './registry.js'
import { isInviteCode, accept } from './invite.js'
import { turnOffSystemProxy } from './sysproxy.js'
import { normalizeRelayAddress } from './utils.js'

// hole vpn [device|code|off]
//
// Browse through another machine: yours at home, or a friend's. The first
// time, pass the pairing code that `hole up --proxy` printed there. After
// that the device name is enough, and with one exit paired, nothing at all.
export async function vpn ({ arg = null, relay = null, port = 1080 }) {
  if (arg === 'off') {
    console.log(await turnOffSystemProxy() ? 'System proxy restored.' : 'Nothing to restore: the system proxy is not set by hole.')
    return
  }

  let target = arg
  if (arg && isInviteCode(arg)) target = await accept({ code: arg, relay })

  const devices = loadRegistry()
  if (!target) {
    const exits = Object.keys(devices).filter(name => devices[name].services?.proxy)
    if (exits.length !== 1) {
      throw new Error(exits.length
        ? `Which exit? hole vpn <${exits.join('|')}>`
        : 'No exit paired yet. On the machine to browse through run `hole up --proxy`, then here: hole vpn <code>')
    }
    target = exits[0]
  }

  const { run } = await import('./proxy.js')
  await run({
    target,
    port,
    relay: relay ?? normalizeRelayAddress(devices[target]?.relay ?? null, 'registered relay'),
    system: true
  })
}
