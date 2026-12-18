#!/usr/bin/env node
/**
 * Hole — P2P service access via HyperDHT. No port forwarding required.
 */
import { parseArgs, die, normalizeRelayAddress, normalizePort, parseDuration, formatRemaining } from './lib/utils.js'
import { addDevice, removeDevice, listDevices, holeDir, keypairPath, loadRegistry } from './lib/registry.js'
import { aclAdd, aclRemove, aclList, aclIsOpen } from './lib/acl.js'
import { existsSync } from 'fs'

const COMMAND_ALIASES = {
  up: 'agent',
  tunnel: 'client'
}

const [,, rawCmd, ...rest] = process.argv
const cmd = COMMAND_ALIASES[rawCmd] ?? rawCmd
const { flags, positional } = parseArgs(rest)

// ---------------------------------------------------------------------------
// Help
// ---------------------------------------------------------------------------
const USAGE = `
Hole — P2P service access over HyperDHT. No port forwarding. No VPN.

Usage:
  hole up                      Announce this machine's services on HyperDHT
  hole ssh <target> [user]     SSH over a Holepunch tunnel
  hole exec <target> <user>    Run a single command on a remote host (tunnel + ssh -c)
  hole copy <src> <dest>       Copy files to/from a remote host via scp
  hole mount <device>[:path]   Show a remote folder as a local one, at ~/hole/<device> (hole unmount <device>)
  hole ping <target>           Check if a remote service is reachable (DHT latency)
  hole tunnel <target> [svc]   Open a local port to a remote service
  hole ssh-config              Print (or --install) SSH config so plain ssh/scp/git reach <name>.hole
  hole vpn [device|code]       Browse through another machine, yours or a friend's (hole vpn off undoes it)
  hole proxy <target>          Local SOCKS5 proxy that reaches any service on a remote network
  hole expose <port>           Share a local port: a one-time code, or a public URL with a gateway
  hole open <code>             Open a port shared with \`hole expose\` on a local port
  hole gateway --domain <d>    Run the public HTTP edge for hole expose (on a VPS)
  hole relay --host <ip>       Start a relay node (for CGNAT / mobile hotspot)
  hole invite                  Create a short-lived pairing invite (--for 2h makes a guest whose access ends)
  hole accept <code>           Accept a pairing invite and add the device
  hole share <file>            Send a file via a short one-time code (no pre-registration)
  hole receive <code>          Receive a file from a \`hole share\` sender
  hole install-service         Install "hole up" as a system service
  hole uninstall-service       Remove the system service
  hole completion              Generate shell completion script (bash)

  hole list                    List known devices
  hole add <name> <key>        Add a device to the registry
  hole remove <name>           Remove a device from the registry
  hole status                  Show config paths and registry summary
  hole key                     Show this machine's Hole public key
  hole services [device]       Show registered service keys
  hole audit                   Show recent connection audit log
  hole dashboard               Open the web fleet dashboard (localhost:4321)

  hole acl list                List allowed client keys (empty = all allowed)
  hole acl add <name> <key>    Allow a client key (--service <svc> limits it to that service, --for 2h to that long)
  hole acl remove <name>       Remove a client key from the ACL

  hole doctor                  Run network diagnostics (TCP, UDP, HyperDHT)

Options for up:
  --name    <name>             Register this machine with a friendly name
  --relay   <host:port>        Use a custom relay node
  --port    <n>                SSH port on this host (default: 22)
  --forward <svc:port>         Add a named forward, e.g. --forward rdp:3389
  --proxy                      Announce a SOCKS5 exit service (for hole proxy)
  --proxy-allow-lan            Allow the proxy to dial private/LAN addresses (default: refused)
  --proxy-open                 Run --proxy without an ACL (default: refused, anyone with the key could use it)

Options for ssh:
  --user    <name>             SSH username (default: current OS user)
  --relay   <host:port>        Use a custom relay node
  -- <args>                    Extra args passed to ssh, e.g. -- -L 8080:localhost:3000

Options for exec:
  -- <cmd>                     Command to run, e.g. hole exec server user -- ls /

Options for copy:
  Remote paths use device:/path syntax, e.g.:
    hole copy file.txt my-server:/tmp/ user
    hole copy my-server:/tmp/file.txt . user

Options for ping:
  --count   <n>                Number of probes (default: 4)
  --relay   <host:port>        Use a custom relay node

Options for audit:
  --tail    <n>                Show last N entries (default: 50)

Options for add:
  --user    <name>             Default SSH username for this device
  --relay   <host:port>        Default relay to use for this device
  --identity <path>            Default SSH identity file (private key) for this device
  --tag     <label>            Tag this device (repeatable: --tag homelab --tag web)

Options for list:
  --tag     <label>            Filter by tag
  --ping                       Check live latency for each device
  --relay   <host:port>        Override stored relay for --ping checks

Options for key:
  --raw                         Print only the 64-char public key

Options for tunnel:
  --port    <n>                Local proxy port (default: 2222)
  --relay   <host:port>        Use a custom relay node

Options for ssh-config:
  --install                    Write it into ~/.ssh/config (kept up to date from then on)

Options for proxy:
  --port    <n>                Local SOCKS5 port (default: 1080)
  --relay   <host:port>        Use a custom relay node

Options for expose:
  --p2p                        Share by one-time code even when a gateway is configured
  --gateway <domain|url>       Gateway domain, or an http(s)://host:port origin (saved for next time)
  --token   <token>            Gateway registration token (saved for next time)
  --auth    <user:pass>        Require HTTP basic auth on the public URL
  --rewrite-host               Send Host: localhost:<port> (for dev servers that check Host)
  --host    <ip>               Local address to forward to (default: 127.0.0.1)
  --relay   <host:port>        Use a custom relay node (default: the gateway's relay)

Options for open:
  --port    <n>                Local port (default: first free from 8080)
  --relay   <host:port>        Use a custom relay node

Options for gateway:
  --domain  <domain>           Wildcard domain; tunnels get <id>-<port>.<domain>
  --port    <n>                HTTP(S) port (default: 8080)
  --bind    <ip>               Address to listen on (default: 127.0.0.1, or 0.0.0.0 with --tls-cert)
  --trust-proxy                Trust X-Forwarded-* from non-local peers (a TLS terminator on another host)
  --tls-cert <path>            Serve HTTPS directly with this wildcard certificate
  --tls-key  <path>            Private key for --tls-cert
  --relay   <host:port>        Relay for the gateway; exposers use it too
  --token   <token>            Registration token (default: generated, kept in ~/.hole/gateway-token)
  --open                       Let anyone register tunnels without a token
  --max-tunnels <n>            Most tunnels at once (default: 100)

Options for dashboard:
  --port    <n>                Port to listen on (default: 4321)

Options for relay:
  --host    <ip>               Public IPv4 address to bind as relay
  --port    <n>                UDP port to listen on (default: 49737)

Options for invite:
  --name    <name>             Device name to share (default: hostname)
  --relay   <host:port>        Use and include a custom relay node
  --user    <name>             Default SSH username to include in the invite
  --ttl     <seconds>          Invite lifetime (default: 600)
  --for     <30m|2h|7d>        The device that accepts keeps its access only this long
  --service <svc>              ...and only to this service (repeatable)

Options for accept:
  --name    <name>             Override invited device name
  --relay   <host:port>        Use a relay to reach the invite
  --user    <name>             Override default SSH username

Options for share:
  --relay   <host:port>        Use a custom relay node
  --ttl     <seconds>          Share lifetime in seconds (default: 600)

Options for receive:
  --out     <path>             Destination file or directory (default: current dir)
  --relay   <host:port>        Use a relay to reach the sender

Options for install-service:
  --name    <name>             Device name to pass to "hole up"
  --relay   <host:port>        Relay to pass to "hole up"
  --port    <n>                SSH port to pass to "hole up"
  --forward <svc:port>         Forward to pass to "hole up" (repeatable)

Examples:
  # Announce a machine, then use it:
  hole up --name my-server                 # on the remote machine
  hole add my-server <printed-key>         # on your laptop
  hole ssh my-server alice                 # SSH in
  hole exec my-server alice -- uptime      # run one command
  hole copy file.txt my-server:/tmp/ alice # upload a file
  hole copy my-server:/var/log/app.log . alice  # download a file
  hole ping my-server                      # check if it's up
  hole key                                 # show this machine's Hole public key
  hole services my-server                  # inspect registered service keys

  # Use plain ssh, scp, rsync, git or VS Code Remote-SSH:
  hole ssh-config --install                # once
  ssh alice@my-server.hole
  rsync -a ./site/ my-server.hole:/var/www/

  # Browse through your home PC or a friend's machine (no VPN provider):
  hole up --proxy                          # on that machine; prints a pairing code
  hole vpn cedar-blue-oak-fern-dusk-7823   # on yours, the first time
  hole vpn                                 # afterwards

  # Multiple services on one host:
  hole up --name my-pc --forward rdp:3389 --forward web:3000
  hole tunnel my-pc rdp   # opens local port for RDP
  hole tunnel my-pc web   # opens local port for browser

  # SOCKS5 into a remote network (reach internal services on demand):
  hole up --name my-net --proxy          # on the machine with access
  hole proxy my-net                      # locally: 127.0.0.1:1080

  # Share a local port with a friend, no server needed:
  hole expose 3000                         # prints a one-time share code
  hole open cedar-blue-oak-fern-dusk-7823  # on their machine: http://127.0.0.1:8080

  # Public URL for a local web server (needs your own gateway):
  hole gateway --domain t.example.com      # once, on a VPS behind a wildcard cert
  hole expose 3000 --gateway t.example.com --token <token>
                                           # prints https://<id>-3000.t.example.com

  # Relay mode (for CGNAT / mobile networks):
  hole relay --host 203.0.113.10 --port 49737       # on a VPS with UDP 49737 open
  hole up --name my-pc --relay 203.0.113.10:49737   # on the remote machine
  hole add my-pc <printed-key> --relay 203.0.113.10:49737
  hole doctor --relay 203.0.113.10:49737            # validate the relay path

  # Pair without copying a 64-character key:
  hole invite --name my-pc                 # on the remote machine
  hole accept blue-river-cedar-moss-tide-4821             # on your laptop

  # Lock down who can connect:
  hole acl add laptop <my-laptop-public-key>
  hole up --name my-pc        # now only 'laptop' can connect

  # Install as a service (auto-start on boot):
  hole install-service --name my-pc

  # Audit recent connections:
  hole audit
  hole audit --tail 20

Config: ${holeDir()}
`.trim()

if (flags.help && positional.length === 0) {
  console.log(USAGE)
  process.exit(0)
}

// ---------------------------------------------------------------------------
// Parse --forward flags → array of { name, host, port }
// --forward rdp:3389  or  --forward web:127.0.0.1:3000
// ---------------------------------------------------------------------------
function parseForwards (rawForwards) {
  if (!rawForwards) return []
  const list = Array.isArray(rawForwards) ? rawForwards : [rawForwards]
  return list.map(raw => {
    const m = /^([A-Za-z0-9][A-Za-z0-9._-]{0,31}):(?:([A-Za-z0-9.-]{1,253}):)?(\d{1,5})$/.exec(String(raw))
    if (!m) die(`Invalid --forward value "${raw}". Use: name:port or name:host:port`)
    const [, name, host = '127.0.0.1', port] = m
    // ssh and proxy have their own keys. A forward with either name would shadow them.
    if (name === 'ssh' || name === 'proxy') die(`--forward name "${name}" is reserved`)
    return { name, host, port: portOrDie(port, `--forward ${name} port`) }
  })
}

function relayOrNull (relay, source = '--relay') {
  if (!relay) return null
  try {
    return normalizeRelayAddress(relay, source)
  } catch (e) {
    die(e.message)
  }
}

function portOrDie (raw, label = '--port') {
  try {
    return normalizePort(raw, label)
  } catch (e) {
    die(e.message)
  }
}

// A flag given without a value parses as `true`, and a repeated one as an array.
function serviceFlags () {
  const list = flags.service === undefined ? [] : [].concat(flags.service)
  if (list.some(s => typeof s !== 'string')) die('--service needs a service name, e.g. --service web')
  return list
}

function stringFlag (name) {
  const value = flags[name]
  if (value === undefined) return null
  if (typeof value !== 'string') die(`--${name} takes exactly one value`)
  return value
}

function serviceNames (device) {
  return Object.keys(device.services ?? {})
}

function printServiceRow (name, device) {
  const svcs = serviceNames(device)
  const host = device.host ?? name
  const key = (device.key ?? '').slice(0, 16) + '...'
  console.log(`${name.padEnd(20)} ${key.padEnd(18)} ${host.slice(0, 18).padEnd(20)} ${svcs.length ? svcs.join(', ') : '—'}`)
}

function printServices ({ target = null }) {
  const reg = loadRegistry()
  if (target) {
    if (/^[0-9a-f]{64}$/i.test(target)) {
      console.log('\n=== Hole Services ===')
      console.log(`Target key : ${target}`)
      console.log('Source     : raw key (no local service map)')
      console.log('\nAdd it with a name to track service keys: hole add <name> <key>\n')
      return
    }

    const device = reg[target]
    if (!device) die(`Unknown device "${target}". Add it with: hole add ${target} <64-char-key>`)
    console.log('\n=== Hole Services ===')
    console.log(`Device : ${target}`)
    console.log(`Host   : ${device.host ?? target}`)
    console.log(`Key    : ${device.key}`)
    if (device.relay) console.log(`Relay  : ${device.relay}`)
    console.log('')

    const services = Object.entries(device.services ?? {})
    if (!services.length) {
      console.log('No service keys registered.')
      console.log('Run `hole up --forward name:port` on the remote machine and register the printed service key.')
      console.log('')
      return
    }

    console.log(`${'SERVICE'.padEnd(16)} KEY`)
    console.log('─'.repeat(82))
    for (const [service, key] of services) {
      console.log(`${service.padEnd(16)} ${key}`)
    }
    console.log('')
    return
  }

  const entries = Object.entries(reg)
  if (!entries.length) {
    console.log('No devices registered.\nAdd one with: hole add <name> <64-char-key>')
    return
  }

  console.log(`\n${'NAME'.padEnd(20)} ${'KEY (16)'.padEnd(18)} ${'HOST'.padEnd(20)} SERVICES`)
  console.log('─'.repeat(84))
  for (const [name, device] of entries) printServiceRow(name, device)
  console.log('')
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------
async function main () {
  switch (cmd) {

    // ── up / agent ─────────────────────────────────────────────────────────
    case 'agent': {
      const { run } = await import('./lib/agent.js')
      await run({
        name:     flags.name    ?? null,
        relay:    relayOrNull(flags.relay),
        forwards: parseForwards(flags.forward),
        sshHost:  process.env.SSH_HOST ?? '127.0.0.1',
        sshPort:  portOrDie(flags.port ?? process.env.SSH_PORT ?? '22', '--port'),
        proxy:         flags.proxy === true,
        proxyAllowLan: flags['proxy-allow-lan'] === true,
        proxyOpen:     flags['proxy-open'] === true
      })
      break
    }

    // ── ssh ────────────────────────────────────────────────────────────────
    case 'ssh': {
      const target = positional[0]
      if (!target) die('Usage: hole ssh <name|key> [user] [--relay host:port] [-- extra-ssh-args]')
      const devices = loadRegistry()
      const dev     = /^[0-9a-f]{64}$/i.test(target) ? null : devices[target]
      const user    = positional[1] ?? flags.user ?? dev?.user ?? null
      const relay   = relayOrNull(flags.relay ?? dev?.relay ?? null, flags.relay ? '--relay' : 'registered relay')
      const identity = flags.identity ?? dev?.identity ?? null
      // Everything after `--` is forwarded directly to ssh
      const ddash    = process.argv.indexOf('--')
      const sshArgs  = ddash !== -1 ? process.argv.slice(ddash + 1) : []
      const { ssh } = await import('./lib/client.js')
      await ssh({
        target,
        user,
        relay,
        identity,
        sshArgs
      })
      break
    }

    // ── ping ───────────────────────────────────────────────────────────────
    case 'ping': {
      const target = positional[0]
      if (!target) die('Usage: hole ping <name|key> [--count 4] [--relay host:port]')
      const devices = loadRegistry()
      const dev     = /^[0-9a-f]{64}$/i.test(target) ? null : devices[target]
      const { ping } = await import('./lib/ping.js')
      await ping({
        target,
        count: parseInt(flags.count ?? '4', 10),
        relay: relayOrNull(flags.relay ?? dev?.relay ?? null, flags.relay ? '--relay' : 'registered relay')
      })
      break
    }

    // ── exec ───────────────────────────────────────────────────────────────
    case 'exec': {
      const target = positional[0]
      if (!target) die('Usage: hole exec <name|key> <user> [--relay host:port] -- <command>')
      const devices = loadRegistry()
      const dev     = /^[0-9a-f]{64}$/i.test(target) ? null : devices[target]
      const user    = positional[1] ?? flags.user ?? dev?.user ?? null
      const relay   = relayOrNull(flags.relay ?? dev?.relay ?? null, flags.relay ? '--relay' : 'registered relay')
      const identity = flags.identity ?? dev?.identity ?? null
      const ddash = process.argv.indexOf('--')
      const cmd_  = ddash !== -1 ? process.argv.slice(ddash + 1) : []
      const { exec } = await import('./lib/client.js')
      await exec({ target, user, relay, identity, cmd: cmd_ })
      break
    }

    // ── copy ───────────────────────────────────────────────────────────────
    case 'copy': {
      // hole copy <src> <dest> [user]
      // remote paths: device:/path
      const src  = positional[0]
      const dest = positional[1]
      const userFlag = positional[2] ?? flags.user ?? null
      if (!src || !dest) die('Usage: hole copy <src> <dest> [user]\n  Remote: device:/path  e.g. hole copy file.txt my-server:/tmp/ alice')
      // Derive target device name from whichever arg is remote (device:/path)
      const REMOTE_RE = /^([^/:\\]+):/
      const srcDev  = src.match(REMOTE_RE)?.[1]
      const destDev = dest.match(REMOTE_RE)?.[1]
      const target  = srcDev ?? destDev
      if (!target) die('One of src or dest must be a remote path in the form device:/path')
      const devices = loadRegistry()
      const dev     = /^[0-9a-f]{64}$/i.test(target) ? null : devices[target]
      const user    = userFlag ?? dev?.user ?? null
      const relay   = relayOrNull(flags.relay ?? dev?.relay ?? null, flags.relay ? '--relay' : 'registered relay')
      const identity = flags.identity ?? dev?.identity ?? null
      const { copy } = await import('./lib/client.js')
      await copy({ target, src, dest, user, relay, identity })
      break
    }

    // ── dashboard ──────────────────────────────────────────────────────────
    case 'dashboard': {
      const { run } = await import('./lib/dashboard.js')
      await run({ port: parseInt(flags.port ?? '4321', 10) })
      break
    }

    // ── audit ──────────────────────────────────────────────────────────────
    case 'audit': {
      const { printAuditLog } = await import('./lib/audit.js')
      printAuditLog({ tail: parseInt(flags.tail ?? '50', 10) })
      break
    }

    // ── tunnel / client ────────────────────────────────────────────────────
    case 'client': {
      const target  = positional[0]
      const service = positional[1] ?? null   // optional: ssh | rdp | web | ...
      if (!target) die('Usage: hole tunnel <name|key> [service] [--port 2222] [--relay host:port]')
      const { run } = await import('./lib/client.js')
      const devices = loadRegistry()
      const dev     = /^[0-9a-f]{64}$/i.test(target) ? null : devices[target]
      await run({
        target,
        service,
        port:  portOrDie(flags.port ?? '2222', '--port'),
        relay: relayOrNull(flags.relay ?? dev?.relay ?? null, flags.relay ? '--relay' : 'registered relay')
      })
      break
    }

    // ── connect (ssh ProxyCommand; internal, not listed in help) ───────────
    case 'connect': {
      if (!positional[0]) die('Usage: hole connect <name|key> [--service svc] [--relay host:port]')
      // ssh passes the host as typed: my-pc.hole
      const target  = positional[0].replace(/\.hole$/i, '')
      const devices = loadRegistry()
      const dev     = /^[0-9a-f]{64}$/i.test(target) ? null : devices[target]
      const { connect } = await import('./lib/client.js')
      await connect({
        target,
        service: stringFlag('service'),
        relay:   relayOrNull(flags.relay ?? dev?.relay ?? null, flags.relay ? '--relay' : 'registered relay')
      })
      break
    }

    // ── ssh-config ─────────────────────────────────────────────────────────
    case 'mount': {
      const { mount, listMounts, printable } = await import('./lib/mount.js')
      if (!positional[0]) {
        const mounted = listMounts()
        if (!mounted.length) console.log('Nothing mounted. Usage: hole mount <device>[:path] [dir]')
        for (const m of mounted) console.log(`${m.source.padEnd(32)} ${printable(m.dir)}`)
        break
      }
      const ddash = process.argv.indexOf('--')
      mount({
        target:   positional[0],
        dir:      positional[1] ?? null,
        user:     stringFlag('user'),
        identity: stringFlag('identity'),
        extra:    ddash !== -1 ? process.argv.slice(ddash + 1) : []
      })
      break
    }

    case 'unmount': {
      if (!positional[0]) die('Usage: hole unmount <device|dir>')
      const { unmount } = await import('./lib/mount.js')
      unmount(positional[0])
      break
    }

    case 'ssh-config': {
      const { renderSshConfig, installSshConfig } = await import('./lib/sshconfig.js')
      const devices = loadRegistry()
      if (flags.install) {
        const file = installSshConfig(devices)
        const names = Object.keys(devices)
        console.log(`Updated ${file}`)
        console.log(names.length ? `Try: ssh ${names[0]}.hole` : 'No devices yet. Add one, then run this again.')
      } else {
        process.stdout.write(renderSshConfig(devices))
        console.error('\nTo write this into ~/.ssh/config: hole ssh-config --install')
      }
      break
    }

    // ── vpn ────────────────────────────────────────────────────────────────
    case 'vpn': {
      const { vpn } = await import('./lib/vpn.js')
      await vpn({
        arg:   positional[0] ?? null,
        port:  portOrDie(flags.port ?? '1080', '--port'),
        relay: relayOrNull(flags.relay)
      })
      break
    }

    // ── proxy ──────────────────────────────────────────────────────────────
    case 'proxy': {
      const target = positional[0]
      if (!target) die('Usage: hole proxy <name|key> [--port 1080] [--relay host:port]')
      const { run } = await import('./lib/proxy.js')
      const devices = loadRegistry()
      const dev     = /^[0-9a-f]{64}$/i.test(target) ? null : devices[target]
      await run({
        target,
        port:  portOrDie(flags.port ?? '1080', '--port'),
        relay: relayOrNull(flags.relay ?? dev?.relay ?? null, flags.relay ? '--relay' : 'registered relay')
      })
      break
    }

    // ── expose ─────────────────────────────────────────────────────────────
    case 'expose': {
      if (!positional[0]) die('Usage: hole expose <port> [--gateway <domain|url>] [--token t] [--auth user:pass] [--rewrite-host] [--relay host:port] [--host 127.0.0.1]')
      const auth = stringFlag('auth')
      if (auth && !/^[^:]+:.+$/.test(auth)) die('--auth must be user:pass')
      const { run } = await import('./lib/expose.js')
      await run({
        port:        portOrDie(positional[0], 'port'),
        host:        stringFlag('host') ?? '127.0.0.1',
        gateway:     stringFlag('gateway'),
        token:       stringFlag('token'),
        auth,
        rewriteHost: flags['rewrite-host'] === true,
        p2p:         flags.p2p === true,
        relay:       relayOrNull(flags.relay)
      })
      break
    }

    // ── open ───────────────────────────────────────────────────────────────
    case 'open': {
      if (!positional[0]) die('Usage: hole open <share-code> [--port 8080] [--relay host:port]')
      const { open } = await import('./lib/client.js')
      await open({
        code:  positional[0],
        port:  portOrDie(flags.port ?? '8080', '--port'),
        relay: relayOrNull(flags.relay)
      })
      break
    }

    // ── gateway ────────────────────────────────────────────────────────────
    case 'gateway': {
      const rawDomain = stringFlag('domain')
      if (!rawDomain) die('Usage: hole gateway --domain <domain> [--port 8080] [--bind ip] [--tls-cert path --tls-key path] [--trust-proxy] [--relay host:port] [--token t | --open] [--max-tunnels 100]')
      const tlsCert = stringFlag('tls-cert')
      const tlsKey  = stringFlag('tls-key')
      if (!tlsCert !== !tlsKey) die('--tls-cert and --tls-key must be given together')
      const token = stringFlag('token')
      if (token && flags.open) die('--token and --open cannot be combined')
      const { normalizeDomain } = await import('./lib/tunnel-url.js')
      let domain
      try {
        domain = normalizeDomain(rawDomain)
      } catch (e) {
        die(e.message)
      }
      const { run } = await import('./lib/gateway.js')
      await run({
        domain,
        port:       portOrDie(flags.port ?? '8080', '--port'),
        bind:       stringFlag('bind') ?? (tlsCert ? '0.0.0.0' : '127.0.0.1'),
        trustProxy: flags['trust-proxy'] === true,
        tlsCert,
        tlsKey,
        relay:      relayOrNull(flags.relay),
        token,
        open:       flags.open === true,
        maxTunnels: portOrDie(flags['max-tunnels'] ?? '100', '--max-tunnels')
      })
      break
    }

    // ── relay ──────────────────────────────────────────────────────────────
    case 'relay': {
      const { run } = await import('./lib/relay.js')
      await run({
        port: portOrDie(flags.port ?? '49737', '--port'),
        host: flags.host ?? null
      })
      break
    }

    // ── doctor ───────────────────────────────────────────────────────────────
    case 'doctor': {
      const { run } = await import('./lib/doctor.js')
      await run({ relay: relayOrNull(flags.relay) })
      break
    }

    // ── invite / accept ───────────────────────────────────────────────────
    case 'invite': {
      const { invite } = await import('./lib/invite.js')
      await invite({
        name: flags.name ?? null,
        relay: relayOrNull(flags.relay),
        user: flags.user ?? null,
        ttlMs: portOrDie(flags.ttl ?? '600', '--ttl') * 1000,
        services: serviceFlags(),
        forMs: flags.for === undefined ? null : parseDuration(flags.for)
      })
      break
    }

    case 'accept': {
      const code = positional[0]
      const { accept } = await import('./lib/invite.js')
      await accept({
        code,
        name: flags.name ?? null,
        relay: relayOrNull(flags.relay),
        user: flags.user ?? null
      })
      break
    }

    // ── share / receive ────────────────────────────────────────────────────
    case 'share': {
      const filePath = positional[0]
      if (!filePath) die('Usage: hole share <file> [--relay host:port] [--ttl seconds]')
      const { share } = await import('./lib/share.js')
      await share({
        filePath,
        relay: relayOrNull(flags.relay),
        ttlMs: flags.ttl ? portOrDie(flags.ttl, '--ttl') * 1000 : undefined
      })
      break
    }

    case 'receive': {
      const code = positional[0]
      if (!code) die('Usage: hole receive <share-code> [--out <path>] [--relay host:port]')
      const { receive } = await import('./lib/share.js')
      await receive({
        code,
        dest:  flags.out   ?? '.',
        relay: relayOrNull(flags.relay)
      })
      break
    }

    // ── key / whoami ───────────────────────────────────────────────────────
    case 'key':
    case 'whoami': {
      const { loadOrCreateKeyPair, publicKeyHex } = await import('./lib/identity.js')
      const keyPair = loadOrCreateKeyPair()
      const key = publicKeyHex(keyPair)
      if (flags.raw) {
        console.log(key)
        break
      }
      console.log('\n=== Hole Key ===')
      console.log(`Public key : ${key}`)
      console.log(`Keypair    : ${keypairPath()}`)
      console.log('')
      console.log('Share with another machine:')
      console.log('  hole add <name> ' + key)
      console.log('')
      break
    }

    // ── services ───────────────────────────────────────────────────────────
    case 'services': {
      printServices({ target: positional[0] ?? null })
      break
    }

    // ── install-service ────────────────────────────────────────────────────
    case 'install-service': {
      const { install } = await import('./lib/installer.js')
      const agentArgs = []
      if (flags.name)  agentArgs.push('--name',  flags.name)
      if (flags.relay) agentArgs.push('--relay', relayOrNull(flags.relay))
      if (flags.port)  agentArgs.push('--port', String(portOrDie(flags.port, '--port')))
      if (flags.forward) {
        for (const forward of [].concat(flags.forward)) agentArgs.push('--forward', forward)
      }
      install(agentArgs)
      break
    }

    case 'uninstall-service': {
      const { uninstall } = await import('./lib/installer.js')
      uninstall()
      break
    }

    // ── completion ─────────────────────────────────────────────────────────
    case 'completion': {
      console.log(`
# Hole bash completion
_hole_completion() {
  local cur prev opts
  COMPREPLY=()
  cur="\${COMP_WORDS[COMP_CWORD]}"
  prev="\${COMP_WORDS[COMP_CWORD-1]}"
  opts="up ssh exec copy mount unmount ping tunnel ssh-config vpn proxy expose open gateway relay invite accept share receive install-service uninstall-service list add remove status key whoami services audit dashboard acl doctor help completion"

  case "\${prev}" in
    ssh|exec|copy|ping|tunnel|proxy|client|services|remove|add)
      local devices=$(hole list | awk 'NR>2 {print $1}' | grep -v '^─' | grep -v '^$')
      COMPREPLY=( $(compgen -W "\${devices}" -- \${cur}) )
      return 0
      ;;
    *)
      ;;
  esac

  COMPREPLY=( $(compgen -W "\${opts}" -- \${cur}) )
}
complete -F _hole_completion hole
`.trim())
      break
    }

    // ── list ───────────────────────────────────────────────────────────────
    case 'list': {
      let devices = listDevices()
      const filterTag = flags.tag ?? null
      if (filterTag) {
        const tag = String(filterTag)
        devices = Object.fromEntries(
          Object.entries(devices).filter(([, d]) => (d.tags ?? []).includes(tag))
        )
      }
      const names = Object.keys(devices)
      if (!names.length) {
        console.log(filterTag
          ? `No devices with tag "${filterTag}".`
          : 'No devices registered.\nAdd one with: hole add <name> <64-char-key>')
      } else {
        const showPing = flags.ping === true
        const { pingOne } = showPing ? await import('./lib/ping.js') : {}

        const header = `\n${'NAME'.padEnd(20)} ${'KEY (16)'.padEnd(18)} ${'HOST'.padEnd(18)} ${'TAGS'.padEnd(18)} ${'SERVICES'.padEnd(20)} ${showPing ? 'PING'.padEnd(10) : ''}LAST SEEN`
        console.log(header)
        console.log('─'.repeat(showPing ? 118 : 108))

        for (const [name, d] of Object.entries(devices)) {
          const key  = (d.key ?? '').slice(0, 16) + '...'
          const host = (d.host ?? '').slice(0, 16)
          const tags = (d.tags ?? []).join(', ').slice(0, 16) || '—'
          const svcs = Object.keys(d.services ?? {}).join(', ') || '—'
          const seen = (d.lastSeen ?? '').slice(0, 16).replace('T', ' ') || 'never'

          let pingCol = ''
          if (showPing) {
            const res = await pingOne({ target: name, relay: relayOrNull(flags.relay ?? d.relay ?? null, flags.relay ? '--relay' : 'registered relay') })
            pingCol = (res.online ? `${res.ms}ms` : 'DOWN').padEnd(10)
          }

          console.log(`${name.padEnd(20)} ${key.padEnd(18)} ${host.padEnd(18)} ${tags.padEnd(18)} ${svcs.padEnd(20)} ${pingCol}${seen}`)
        }
        console.log('')
      }
      break
    }

    // ── add ────────────────────────────────────────────────────────────────
    case 'add': {
      const [name, key] = positional
      if (!name || !key) die('Usage: hole add <name> <64-char-hex-key>')
      if (!/^[0-9a-f]{64}$/i.test(key)) die('Key must be a 64-character hex string.')
      const rawTags = flags.tag ?? null
      const tags    = rawTags ? [].concat(rawTags) : undefined
      addDevice(name, key, {
        user:     flags.user     ?? undefined,
        relay:    relayOrNull(flags.relay) ?? undefined,
        identity: flags.identity ?? undefined,
        tags
      })
      const extras = []
      if (flags.user)     extras.push(`user=${flags.user}`)
      if (flags.relay)    extras.push(`relay=${flags.relay}`)
      if (flags.identity) extras.push(`identity=${flags.identity}`)
      if (tags?.length)   extras.push(`tags=${tags.join(',')}`)
      console.log(`Added "${name}" → ${key.slice(0, 16)}...${extras.length ? ` (${extras.join(', ')})` : ''}`)
      break
    }

    // ── remove ─────────────────────────────────────────────────────────────
    case 'remove': {
      const [name] = positional
      if (!name) die('Usage: hole remove <name>')
      removeDevice(name) ? console.log(`Removed "${name}".`) : die(`Device "${name}" not found.`)
      break
    }

    // ── status ─────────────────────────────────────────────────────────────
    case 'status': {
      const dir = holeDir()
      const kp  = keypairPath()
      const reg = loadRegistry()
      console.log('\n=== Hole Status ===')
      console.log(`Config dir : ${dir}`)
      console.log(`Keypair    : ${kp} (${existsSync(kp) ? 'exists' : 'not generated'})`)
      console.log(`Devices    : ${Object.keys(reg).length} registered`)
      console.log('')
      break
    }

    // ── acl ────────────────────────────────────────────────────────────────
    case 'acl': {
      const sub = positional[0]

      if (sub === 'list') {
        const acl = aclList()
        const entries = Object.entries(acl)
        if (!entries.length) {
          console.log('ACL is empty — all clients are allowed.')
        } else {
          console.log(`\n${'NAME'.padEnd(20)} KEY`)
          console.log('─'.repeat(70))
          for (const [name, entry] of entries) {
            const { key, services, expires } = typeof entry === 'string' ? { key: entry } : entry
            console.log(`${name.padEnd(20)} ${key}  ${services ? services.join(', ') : 'all services'}${expires ? `  (${expires > Date.now() ? `${formatRemaining(expires - Date.now())} left` : 'expired'})` : ''}`)
          }
          console.log('')
          if (aclIsOpen(acl)) console.log('No permanent device is listed: SSH and the forwards accept any client.\n')
        }
        break
      }

      if (sub === 'add') {
        const [, name, key] = positional
        if (!name || !key) die('Usage: hole acl add <name> <64-char-key>')
        const services = serviceFlags()
        const forMs = flags.for === undefined ? null : parseDuration(flags.for)
        aclAdd(name, key, services, forMs ? Date.now() + forMs : null)
        console.log(`ACL: added "${name}" → ${key.slice(0, 16)}... (${services.length ? services.join(', ') : 'all services'}${forMs ? `, for ${formatRemaining(forMs)}` : ''})`)
        break
      }

      if (sub === 'remove') {
        const [, name] = positional
        if (!name) die('Usage: hole acl remove <name>')
        const dropped = aclRemove(name)
        if (!dropped) die(`"${name}" not in ACL.`)
        console.log(`ACL: removed "${name}".`)
        if (aclIsOpen(aclList())) {
          console.log('No permanent device is listed now: SSH and the forwards accept any client.')
          if (dropped.length) console.log(`Guest entries removed with it, since their limits no longer held: ${dropped.join(', ')}`)
        }
        break
      }

      die('Usage: hole acl <list|add|remove>')
    }

    // ── help ───────────────────────────────────────────────────────────────
    case undefined:
    case '--help':
    case 'help':
      console.log(USAGE)
      break

    default:
      console.error(`Unknown command: ${rawCmd}\nRun 'hole help' for usage.`)
      process.exit(1)
  }
}

main().catch(e => {
  console.error(`\nFatal: ${e.message}`)
  process.exit(1)
})
