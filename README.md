# Hole — P2P service access over HyperDHT

**Zero port-forwarding. Zero VPN. Zero accounts.**

Hole connects machines over the [Holepunch / HyperDHT](https://holepunch.to) stack. Run one binary to announce SSH, RDP, HTTP, or any TCP service; connect from another machine by name without port-forwarding, VPN setup, or accounts.

```
hole ssh/tunnel ──[HyperDHT]── hole up
                    (or)
hole ssh/tunnel ──[relay]──── hole up
```

**Fixed in 0.8.1:** the [dashboard's ACL tab](#web-dashboard) now follows the same rules as `hole acl` on the other machine. It used to rewrite that machine's `acl.json` directly: a corrupt file read as empty and the next edit replaced it with one that let any client in, and a removal could leave guests on an open machine. It now refuses a corrupt file, never overwrites a change made there since it read the file, and asks before an edit that would cut off its own SSH access. The dashboard also no longer crashes on a malformed address, and its automated ssh calls ignore agent forwarding, shared connections and jump hosts from your ssh config. Only the machine running `hole dashboard` needs the update.

**New in 0.8.0:** [`hole mount`](#a-remote-folder-as-a-local-folder-hole-mount) shows a folder of another machine as a local one, and [access can expire](#acls): `hole invite --for 2h --service web` or `hole acl add <name> <key> --for 2h`. Upgrade notes:

- Upgrade the machine that runs `hole up` first, and restart it. A 0.7.0 agent does not understand a timed entry: it ignores the expiry or refuses every client.
- `hole acl remove` and an expiry now also close connections that are already open.
- Replacing your last permanent ACL entry with a narrower one is refused, and removing it also removes the guest entries. Both used to leave the machine open to any client without saying so.

**New in 0.7.0:** [`hole vpn`](#browse-through-another-machine--hole-vpn) browses through a paired machine with one command, and [`hole ssh-config`](#use-plain-ssh-scp-rsync-git-and-vs-code) makes plain `ssh my-server.hole` work. Upgrade notes:

- `hole invite` / `hole accept` need 0.7.0 on both sides. The accepting side now proves it knows the code, and the inviting side lets it browse through that machine while `hole up --proxy` runs there.
- `hole up --proxy` starts with nobody allowed and prints a one-time `hole vpn <code>`. Pass `--proxy-open` to let any client through.
- An ACL entry that grants only `proxy` no longer closes SSH and the forwards to everyone else. If you relied on that, list a device for SSH too (`hole acl add <name> <key>`). `hole up` prints at startup whether SSH and the forwards are open.

**New in 0.6.0:** [`hole expose`](#share-a-port-with-a-friend-hole-expose--hole-open) shares a local port with one command: a one-time code your friend opens with `hole open`, or a public HTTPS URL through [your own `hole gateway`](#public-urls-hole-gateway--hole-expose). ACLs work per service (`hole acl add friend <key> --service web`). It was also a security release:

- Invite and share codes are longer (`blue-river-cedar-moss-tide-4821`).
- `ssh` now pins each device's host key to its Hole key. The first connection after the upgrade records it again.
- `hole receive` never overwrites an existing file.
- Clients now identify themselves with the machine key (`hole key`). Earlier versions sent a random key, so an ACL entry never matched. If you relied on an ACL, it now does what it says.
- The dashboard page needs its token. Open the URL that `hole dashboard` prints.

**Upgrading from 0.3.x (0.4+):** Prefer `hole up` / `hole tunnel` (`agent` / `client` remain as aliases). Re-run `hole install-service --name …` so your unit runs `hole up` instead of `hole agent`.

---

## What you get

| Feature | Description |
|---|---|
| `hole ssh` | One-command interactive SSH through the tunnel |
| `hole exec` | Run a command remotely, get output, exit |
| `hole copy` | `scp`-style file transfer over P2P |
| `hole mount` | A remote folder as a local folder (needs `sshfs`) |
| `hole tunnel` | Expose any TCP service (RDP, HTTP, DB…) locally |
| `hole vpn` | Browse through another machine, yours or a friend's: no VPN provider, one command each side |
| `hole proxy` | Local SOCKS5 proxy that reaches any service on a remote network |
| `hole expose` / `hole open` | Share a local port with a one-time code, or get a public HTTPS URL through your own `hole gateway` |
| `hole gateway` | Self-hosted public edge for `hole expose` (run on a VPS) |
| `hole share` | Send a file to anyone with a short one-time code — no pre-registration |
| `hole key` | Show this machine's Hole public key for pairing/ACL setup |
| `hole services` | Inspect registered service keys |
| `hole dashboard` | Browser fleet UI — terminals, tunnels, exec, files, ACLs |
| `hole relay` | Self-hosted relay for CGNAT / mobile networks |
| `hole invite` | Pair a device with a short one-time invite code |
| `hole up` | Announce this machine's services on HyperDHT |

State lives in `~/.hole/` — keypair, device registry, ACL, audit log.

---

## Install

### From source

```bash
git clone https://github.com/Annatar3/Hole && cd Hole
nvm use            # optional: uses .nvmrc (Node 22) for dev / packaging
npm install
npm link          # puts `hole` on your PATH
hole help
```

### Prebuilt binary

Grab the binary for your OS from the [Releases page](https://github.com/Annatar3/Hole/releases), then:

```bash
chmod +x hole
./hole help
```

To build your own binaries:

```bash
npm run build     # outputs to dist/
```

**Release builds** need **Node 22+** (matching GitHub Actions and `.nvmrc`). Older Node can still run the CLI from source; `npm install` runs a small **postinstall** script so `@yao-pkg/pkg` always resolves a CommonJS-compatible `into-stream` when packaging.

---

## Testing

Tests run entirely on the local machine / CI runner. They do not use GCP instances or external SSH hosts. E2E exercises the real `node hole.js` code path (HyperDHT + local relay). The **packaged Linux binary** is smoke-tested in the release workflow after `npm run build`; it is not part of the regular test suite.

```bash
npm run test:unit  # pure helpers: args, registry, identity, SOCKS5, tunnel URLs
npm run test:cli   # CLI command smoke tests with isolated HOME
npm run test:e2e   # P2P stacks: invite, tunnel, share, proxy, gateway + expose, --forward, hole exec/ssh/copy (needs OpenSSH ssh+scp in PATH)
npm test           # all of the above
```

E2E runs test files one at a time to avoid flakiness. Every spawned `hole` subprocess and the in-test relay are stopped when the test finishes. `hole exec`, `hole ssh`, and `hole copy` use OpenSSH against a tiny in-process SSH/SFTP server (`ssh2`), not your real `sshd`. The `hole mount` test starts its own `sshd` as your user on a loopback port, with throwaway keys, and mounts with `sshfs`; it is skipped where either is missing.

If your machine has no `ssh`/`scp` binaries, those SSH-related E2E cases are skipped automatically.

---

## Quick start

### Easiest pairing — invite code

On the machine you want to reach:

```bash
hole invite --name my-server
# Invite code: blue-river-cedar-moss-tide-4821
```

On your laptop:

```bash
hole accept blue-river-cedar-moss-tide-4821
hole ssh my-server
```

The invite is short-lived, one-shot, and stores the remote device key in
`~/.hole/devices.json`. If you are using a relay, pass the same relay on both
sides:

```bash
hole invite --name my-server --relay <vps-ip>:49737
hole accept blue-river-cedar-moss-tide-4821 --relay <vps-ip>:49737
```

### Send a file without any setup — hole share

No registered device, no SSH key, no prior pairing needed. Works between any two machines that can reach the same relay (or the public DHT).

On the sender:

```bash
hole share report.pdf
# Share code: amber-stone-cedar-fern-dusk-7823
# Waiting for one receiver...
```

On the receiver:

```bash
hole receive amber-stone-cedar-fern-dusk-7823
# → Saved to report.pdf
```

The code is one-shot: after one successful download the sender exits. The file is transferred directly over the encrypted HyperDHT tunnel — no size limit, no intermediary. Use `--relay` on both sides if either machine is behind strict NAT:

```bash
hole share report.pdf --relay <vps-ip>:49737
hole receive amber-stone-cedar-fern-dusk-7823 --relay <vps-ip>:49737
```

Save to a specific path with `--out`:

```bash
hole receive amber-stone-cedar-fern-dusk-7823 --out ~/Downloads/report.pdf
```

### Browse through another machine — hole vpn

Your own home PC, or a friend's machine in another country, becomes your way out to the internet. There is no VPN company in between: the traffic goes directly between the two machines, encrypted, and leaves from the other machine's ordinary connection.

On the machine to browse through:

```bash
hole up --proxy
# No device may browse through this machine yet. On the device that should:
#   hole vpn cedar-blue-oak-fern-dusk-7823
```

On your machine:

```bash
hole vpn cedar-blue-oak-fern-dusk-7823    # the first time: pairs, then connects
hole vpn                                  # every time after that
```

Press Ctrl+C to stop. The code works once, for 10 minutes; to pair another device later, run `hole invite` on the exit machine and pass that code to `hole vpn`.

What it does and does not do:

- **On GNOME (Linux) it sets the system proxy for you** and puts your previous settings back when you stop. On other systems it prints the proxy address to enter in your system or browser settings; setting it automatically there is not implemented yet.
- **It covers apps that follow the system proxy**: browsers and most desktop apps. It is not a full VPN. Terminal tools, UDP traffic, and WebRTC calls (which can reveal your real address to a site) do not go through it.
- **Host names are looked up at the exit**, not on your machine, for anything using the HTTP/HTTPS proxy setting.
- **Addresses in your desktop's proxy ignore list go direct**, as they did before. By default that is only this machine itself.
- **If the exit drops, traffic stops.** Nothing falls back to your own connection while `hole vpn` runs. After a crash or a hard kill the system proxy still points at the dead port; run `hole vpn off` (or `hole vpn` again) to restore your settings.
- **The exit owner is the one the internet sees.** Everything you do appears to come from their address. Only pair devices you trust, and only use an exit whose owner has agreed.
- **The pairing code alone is the secret.** Send it over a channel you trust. Someone who merely sees the network traffic cannot use it: the other side has to prove it knows the code.
- **Pairing grants browsing only.** The paired device can use the exit and nothing else on that machine. It shows up in `hole acl list` as `paired-…`; `hole acl remove` revokes it.
- **This is not built to defeat network censorship.** Hole's traffic is plain HyperDHT over UDP and is easy for a filtering system to recognise and block.

### Reach any service on a remote network — hole proxy

`hole proxy` gives you a local SOCKS5 proxy whose exit is a machine running
`hole up --proxy`. Instead of declaring a `--forward` for every port ahead of
time, you get **one tunnel that can reach anything the remote host can reach** —
internal dashboards, a database, a Kubernetes API, an admin panel on the remote
LAN — resolved on demand. Think of it as a jump host without any SSH config.

On the remote machine (the one with access to the services you want):

```bash
hole acl add laptop <key printed by `hole key` on your laptop>
hole up --name my-net --proxy
```

Locally:

```bash
hole proxy my-net
# SOCKS5 : 127.0.0.1:1080
```

Point a client at it:

```bash
curl --socks5-hostname 127.0.0.1:1080 http://internal-dashboard.lan
psql "host=10.0.0.5 ..."   # via a SOCKS-aware client / proxychains
```

The tunnel itself is the same Noise-encrypted HyperDHT transport as the rest of
Hole — no separate VPN protocol, no new stack. It also carries ordinary web
traffic, so it works as a personal "browse through another machine" proxy; just
be aware it is **not** a hardened censorship-circumvention tool — HyperDHT has no
traffic obfuscation and is fingerprintable, so don't rely on it against an
adversary doing active protocol analysis.

**Security notes:**

- Reaching internal/LAN targets on the remote side (e.g. `10.x`, `192.168.x`) is
  often the whole point, but it's opt-in: by default the exit refuses to dial
  private/loopback/link-local addresses (RFC1918, `127.0.0.0/8`,
  `169.254.0.0/16`, `fc00::/7`, `fe80::/10`) so an untrusted client can't pivot
  into the network. Add `--proxy-allow-lan` on `hole up` to allow them.
- The exit lets nobody through until a device is paired with it or listed
  with `hole acl add <name> <key>`. `--proxy-open` overrides this and accepts
  any client that has the proxy key.
- Only `CONNECT`-style TCP proxying is supported (no UDP ASSOCIATE, no BIND) —
  enough for HTTP(S), most TCP services, and `curl`/browser/proxychains clients.

### Use plain ssh, scp, rsync, git and VS Code

`hole ssh-config --install` teaches OpenSSH to reach every registered device as `<name>.hole`. After that you don't need hole's own wrappers:

```bash
hole ssh-config --install        # once

ssh my-server.hole
scp report.pdf my-server.hole:/tmp/
rsync -a ./site/ my-server.hole:/var/www/
git clone my-server.hole:repos/project.git
```

VS Code Remote-SSH, JetBrains Gateway, Ansible and anything else that reads `~/.ssh/config` work the same way: use `my-server.hole` as the host.

The command writes one marked section at the top of `~/.ssh/config` and leaves the rest of the file alone. Run it without `--install` to print the section instead. It is tested on Linux only.

Each registered device gets its own `Host <name>.hole` block with its saved user and identity file. Its SSH host key is pinned to its Hole key, so a device that starts answering with a different host key is refused. Only registered names work: there is no `*.hole` wildcard, so a hostname from an untrusted source (a git submodule URL, for example) never reaches a shell. Once installed, the section follows your device list: `hole add`, `hole accept` and `hole remove` update it. Under the hood ssh runs `hole connect <name>`, which carries one tunnel over stdin and stdout.

### A remote folder as a local folder: hole mount

```bash
hole mount my-server              # its home folder, at ~/hole/my-server
hole mount my-server:/var/www     # another folder
hole mount my-server:projects ~/work
hole mount                        # what is mounted
hole unmount my-server
```

The folder behaves like a local one: open it in your file manager or editor, and changes are written to the other machine. It needs `sshfs` on your machine (Debian/Ubuntu: `sudo apt install sshfs`) and no root. It logs in over SSH like `hole ssh` does, with the device's saved user and identity file, and reconnects after a drop.

Hole refuses to mount over a folder that has files in it. The mount stays after the command returns, until `hole unmount` or a reboot. It is tested on Linux only and is not available on Windows.

### Share a port with a friend: hole expose + hole open

No server, no account, nothing public. On your machine:

```bash
hole expose 3000
# Share code: cedar-blue-oak-fern-dusk-7823
```

On your friend's machine:

```bash
hole open cedar-blue-oak-fern-dusk-7823
# http://127.0.0.1:8080
```

The connection goes directly between the two machines over HyperDHT, so it carries any TCP service, not only HTTP. The code is created fresh on every run and stops working when you press Ctrl+C. Anyone who has the code can reach the port while it runs, so send it over a channel you trust.

### Public URLs: hole gateway + hole expose

`hole expose` gives a local web server a public HTTPS URL that any browser can open, like VS Code dev tunnels or ngrok. You host the public side yourself. `hole gateway` runs on a VPS, takes the browser's request, and carries it over HyperDHT to the machine running `hole expose`. That machine needs no open ports.

```
browser ──HTTPS──> Caddy ──> hole gateway ══[HyperDHT]══> hole expose ──> localhost:3000
```

Each URL has the form `https://<id>-<port>.t.example.com`. The id comes from a key derived from this machine's keypair and the port, so a port keeps its URL across restarts. The gateway computes the id from the key the exposer proves it holds. Nobody can claim another machine's URL.

**One-time VPS setup:**

1. Point DNS for both `t.example.com` and `*.t.example.com` at the VPS. `hole expose` reads `https://t.example.com/.well-known/hole-gateway` to find the gateway.
2. Get one certificate that covers `t.example.com` and `*.t.example.com`. Wildcard certificates need the ACME DNS challenge. Caddy does this with your DNS provider's plugin:

   ```
   t.example.com, *.t.example.com {
   	tls {
   		dns cloudflare {env.CLOUDFLARE_API_TOKEN}
   	}
   	reverse_proxy 127.0.0.1:8080
   }
   ```

3. Start the gateway on loopback, behind Caddy:

   ```bash
   hole gateway --domain t.example.com
   ```

   Without `--tls-cert` it listens on `127.0.0.1` only, so nothing reaches it except the terminator on the same host. If the terminator runs on another host, pass `--bind` and `--trust-proxy`, and firewall the port so only the terminator can connect.

   It prints a registration token and the exact `hole expose` command to run. The token is generated once and kept in `~/.hole/gateway-token`.

To skip Caddy, serve TLS from the gateway itself with a wildcard certificate you renew yourself (for example certbot with a DNS plugin). Restart the gateway after each renewal. Port 443 needs root or `CAP_NET_BIND_SERVICE`.

```bash
hole gateway --domain t.example.com --port 443 \
  --tls-cert /etc/letsencrypt/live/t.example.com/fullchain.pem \
  --tls-key  /etc/letsencrypt/live/t.example.com/privkey.pem
```

**Daily use:**

```bash
hole expose 3000 --gateway t.example.com --token <token>
# Public URL:
#   https://k3v7q2m4xa-3000.t.example.com
```

After the first successful run the gateway and token are saved in `~/.hole/gateway.json`, so `hole expose 3000` is enough from then on. `HOLE_GATEWAY` and `HOLE_GATEWAY_TOKEN` take precedence over the saved values. The local server may start later. Until it does, visitors get a 502. WebSockets work. If the gateway restarts, `hole expose` reconnects on its own.

- `--auth alice:s3cret` puts HTTP basic auth in front of the URL. The gateway checks it and removes the `Authorization` header before forwarding.
- `--rewrite-host` sends `Host: localhost:<port>` to your server. Vite, webpack-dev-server and similar tools reject requests for hosts they don't know. The public host stays available in `X-Forwarded-Host`.

**Security notes:**

- The gateway terminates TLS, so it sees every request and response in plaintext. Run it on a machine you trust. The hop from the gateway to your machine is encrypted end to end by HyperDHT.
- A URL is public. Anyone who has it can reach your port unless you set `--auth`. The id is hard to guess, but URLs leak through browser history, referrers and chat logs.
- Use a wildcard certificate. A certificate per host publishes every tunnel hostname in Certificate Transparency logs.
- Only the gateway can open a stream to an exposing machine. `hole expose` firewalls every other HyperDHT key.
- Registering a tunnel needs the gateway's token unless the gateway runs with `--open`. Anyone who can register can serve content under your domain, so keep the token private. The saved token is only ever sent to the gateway it was saved for.
- Give tunnels a domain of their own. Sibling subdomains can set cookies for the parent domain, so do not hang tunnels under a domain that also hosts a site with logins.
- `--auth` has no lockout or rate limit. Use a long random password.
- `X-Forwarded-For` and `X-Forwarded-Proto` from visitors are discarded. They are kept only when the request comes from a terminator on loopback, or when the gateway runs with `--trust-proxy`.
- Always use an `https` gateway. `hole expose --gateway http://...` to a remote host lets anyone on the network path impersonate the gateway and read the token.

### Manual pairing — copy the key

### Step 1 — bring the remote machine online

```bash
./hole up --name my-server
# Key : 9320641058af2f76abd1...  ← copy this
```

Leave it running. Optionally [install it as a service](#run-as-a-service).

### Step 2 — register the key (on your laptop)

```bash
hole add my-server 9320641058af2f76abd1... \
  --user alice \
  --identity ~/.ssh/id_ed25519   # optional
```

### Step 3 — connect

```bash
hole ssh my-server
```

That's it. Hole opens the HyperDHT/Holepunch tunnel and drops you into an SSH session. The tunnel closes when you exit.

---

## Relay mode (CGNAT / mobile)

When direct hole-punching fails, run a relay on any VPS with a public IP:

```bash
# On the VPS — open UDP 49737 inbound in your firewall first
hole relay --host <vps-public-ipv4> --port 49737

# Remote machine — use the same relay while announcing
./hole up --name my-server --relay <vps-ip>:49737

# Laptop — store the same relay with the device
hole add my-server <key> --relay <vps-ip>:49737
hole ssh my-server
```

`hole add ... --relay` stores the relay in your registry, so later `hole ssh`,
`hole exec`, `hole copy`, `hole tunnel`, and `hole ping` can use it without
repeating `--relay`. You can also pass `--relay <host:port>` per command to
override the stored value.

For an always-on remote behind CGNAT, install the service with the relay baked in:

```bash
hole install-service --name my-server --relay <vps-ip>:49737
```

Traffic is still end-to-end encrypted; the relay only shuffles UDP packets.

---

## Multiple services per host

Each forwarded service gets its own key derived from the machine's master key:

```bash
# Remote machine
./hole up --name my-pc \
  --forward rdp:3389 \
  --forward web:127.0.0.1:3000

# Laptop — SSH works as before
hole ssh my-pc

# Open a local port for RDP
hole tunnel my-pc rdp
# → connect your RDP client to localhost:<printed-port>

# Open a local port for the web service
hole tunnel my-pc web --port 8080
```

If a forwarded service isn't running yet, `hole up` warns and skips it instead of aborting — the remaining services are still announced.

---

## Web dashboard

```bash
hole dashboard
# → http://localhost:4321/?token=<auto-generated-token>
```

The token is generated once and stored in `~/.hole/dashboard-token`. It's embedded in the URL printed on start, so just open that link.

**What the dashboard gives you:**

- **Fleet sidebar** — all registered devices, online/offline status, latency, search and tag filter
  - **+ Add device** — register a new device from the browser, no CLI needed
  - **Remove** button in the Details tab to delete a device
- **Details tab** — edit per-device `user`, `relay`, `identity`, tags, and service-key mappings
- **Terminal tab** — full interactive SSH session in the browser (xterm.js + node-pty)
- **Tunnels tab** — open / close local tunnel ports from the UI; tunnels survive dashboard restarts
- **Exec tab** — run a shell command on the current device, all devices, or a tag-filtered subset; results shown per-device with timing
- **Files tab** — browse and transfer files (15 s timeout per operation)
- **ACL tab** — manage `~/.hole/acl.json` on the remote host from the browser, under the same rules as `hole acl` there. It shows each entry's services and time left, refuses a corrupt file instead of replacing it, and asks before listing the first device on an open machine, since from then on the dashboard itself can no longer reach that machine unless it is listed. It edits the file of the SSH login user, so it only takes effect if `hole up` runs as that same user.
- **Audit tab** — recent connection events, exportable to CSV

---

## ACLs

By default any client that knows a service key can connect. To restrict access:

```bash
# On the machine running `hole up`
hole acl add laptop <64-char-client-public-key>
hole acl list
hole acl remove laptop
```

The client's key is what `hole key` prints on the client machine. Every hole client identifies itself with that key when it connects.

Limit a key to some services with `--service` (repeatable). A friend can then reach your web forward but not SSH:

```bash
hole acl add friend <their-key> --service web
```

Give access that ends by itself with `--for` (`30m`, `2h`, `7d`; one minute to 30 days):

```bash
hole acl add friend <their-key> --service web --for 2h
hole invite --for 2h --service web     # the device that accepts gets exactly that
```

With `hole invite`, the time counts from the moment the other device pairs. When it runs out, new connections are refused and open ones are closed within a few seconds. The same goes for `hole acl remove`. One exception: a session that was opened while the machine was still open, by a key that was never listed, stays until it disconnects, so you cannot cut off your own session by adding the first device. `hole up` logs each such session. `hole acl list` shows the time left.

Timed entries need 0.8.0 on the machine that runs `hole up`. Restart it on the new version before you add one: a 0.7.0 agent does not understand it and either ignores the expiry or refuses every client.

Limited access only means something on a machine that lists its own devices. On an open machine anyone with the key can connect anyway, so `--for` and `hole invite --service` are refused there until you add your devices with `hole acl add <name> <key>`. A timed entry never closes a machine by itself, so a guest whose time ran out cannot leave you locked out. If you remove the last permanent device, the machine is open again and Hole removes the guest entries with it and says so. Inviting the same guest again replaces its earlier timed access.

Changes apply to new connections without restarting `hole up`. With no permanent entry the machine is in open mode: any key is accepted, except for `--proxy`, which then refuses everyone unless started with `--proxy-open`.

Entries that grant only the `proxy` service (what `hole vpn` pairing creates) are separate from the rest: they let that device browse through this machine and do not close SSH or the forwards to anyone else. As soon as you list a device for anything else, only listed devices can reach SSH and the forwards.

---

## Run as a service

### Linux (systemd user service)

```bash
# On the machine you want to keep online
hole install-service --name my-server
systemctl --user status hole-agent

# Remove
hole uninstall-service
```

Creates `~/.config/systemd/user/hole-agent.service`. It runs `hole up`, starts on login, and restarts on failure.

### Windows (Task Scheduler)

```powershell
hole.exe install-service --name my-server
# Remove
hole.exe uninstall-service
```

---

## Diagnostics

```bash
hole doctor              # config, local SSH target, outbound TCP/UDP, DHT bootstrap
hole doctor --relay <vps-ip>:49737  # validate a custom relay bootstrap path
hole key                 # this machine's Hole public key
hole services my-server  # registered service keys for one device
hole ping my-server      # latency + reachability with relay/NAT hints
hole audit --tail 20     # recent connection events
```

If `doctor` passes and `ping` returns a latency, everything is working. If `ping` shows the device as offline, read the printed hint first; strict NAT/CGNAT usually means adding `--relay <host>:<port>` to both sides.

---

## Commands

| Command | What it does |
|---|---|
| `hole up [--name N] [--relay host:port] [--forward svc:port] [--proxy] [--proxy-allow-lan] [--proxy-open]` | Announce this machine's services on HyperDHT |
| `hole ssh <device> [user] [-- extra-ssh-args]` | Open an interactive SSH session |
| `hole exec <device> <user> -- <cmd>` | Run a command, capture output, exit |
| `hole copy <src> <dest> [user]` | Copy files (`device:/path` for remote side) |
| `hole mount <device>[:path] [dir]` | Mount a remote folder at `~/hole/<device>` or `dir`; with no arguments, list mounts |
| `hole unmount <device\|dir>` | Unmount it |
| `hole tunnel <device> [service] [--port N]` | Expose a TCP service locally |
| `hole vpn [device\|code\|off]` | Browse through a paired machine; sets and restores the system proxy on GNOME |
| `hole proxy <device> [--port N] [--relay host:port]` | Local SOCKS5 proxy reaching any service on a remote network |
| `hole expose <port> [--p2p] [--gateway G] [--token T] [--auth user:pass] [--rewrite-host]` | Share a local port by one-time code, or by public URL through a gateway |
| `hole ssh-config [--install]` | Print or install SSH config so plain `ssh`/`scp`/`git` reach `<name>.hole` |
| `hole open <code> [--port N]` | Open a port shared with `hole expose` on a local port |
| `hole gateway --domain D [--port N] [--bind IP] [--tls-cert C --tls-key K] [--trust-proxy] [--token T \| --open]` | Run the public HTTP edge for `hole expose` |
| `hole relay --host <ip> [--port N]` | Run a relay server |
| `hole invite [--name N] [--relay R]` | Create a short-lived pairing invite |
| `hole accept <code> [--relay R]` | Accept an invite and register the device |
| `hole share <file> [--relay R] [--ttl N]` | Send a file via a short one-time code |
| `hole receive <code> [--out path] [--relay R]` | Receive a file from a `hole share` sender |
| `hole dashboard` | Start the web dashboard |
| `hole add <name> <key> [--user U] [--relay R] [--identity I]` | Register a device |
| `hole remove <name>` | Remove a device |
| `hole list` | List registered devices |
| `hole key [--raw]` | Show this machine's Hole public key |
| `hole services [device]` | Inspect registered service keys |
| `hole ping <device>` | Check reachability |
| `hole status <device>` | Detailed device status |
| `hole install-service [--name N]` | Install `hole up` as a system service |
| `hole uninstall-service` | Remove the system service |
| `hole acl list \| add \| remove` | Manage connection ACL on this machine |
| `hole audit [--tail N]` | View audit log |
| `hole doctor` | Environment health check |

Legacy `hole agent` and `hole client` commands still work as aliases for `hole up` and `hole tunnel`.
