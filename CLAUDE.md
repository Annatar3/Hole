# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Commands

```bash
npm install          # install deps (also runs postinstall to fix into-stream for pkg)
npm link             # put `hole` on PATH for local dev

# Tests
npm run test:unit    # unit tests: args parser, registry, identity, socks5, tunnel-url
npm run test:cli     # CLI smoke tests with isolated HOME dirs
npm run test:e2e     # E2E: tunnel, invite/accept, ssh/exec/copy, share, proxy, mount, gateway/expose
npm test             # all three suites in sequence

# Run a single test file
node --test test/unit/utils.test.js

# Build standalone binaries
npm run build        # outputs to dist/hole-{platform}-{arch}[.exe]
```

E2E tests skip SSH-related cases if `ssh`/`scp` are not in `PATH`. E2E files run one at a time to avoid flakiness. Each one is listed by name in the `test:e2e` script and in `.github/workflows/ci.yml`, so a new e2e file goes in both.

## Architecture

**Entry point:** `hole.js` is a monolithic CLI dispatcher. It parses args with the custom `parseArgs()` in `lib/utils.js` (no external deps), resolves the `up`→`agent` and `tunnel`→`client` aliases, validates flags (`portOrDie`, `relayOrNull`, `stringFlag`), then dynamically `import()`s the relevant `lib/*.js` module.

**Transport:** All tunnels go over [HyperDHT](https://holepunch.to). The server side calls `dht.createServer()` and the client calls `dht.connect(serverPublicKey)`. When direct hole-punching fails (CGNAT), a relay node (`lib/relay.js`) runs `DHT.bootstrapper()` on a VPS and both sides pass `{ bootstrap: [relay] }` to their DHT constructors.

**Shutdown:** long-lived commands register cleanup with `onShutdown()` from `lib/utils.js`. It runs on SIGINT and SIGTERM, so `systemctl stop` still calls `dht.destroy()` and the process leaves the DHT cleanly. `ssh`/`exec`/`copy` instead forward signals to the spawned OpenSSH child.

**Key data flow:**

- `hole up` (`lib/agent.js`): loads/creates `~/.hole/keypair` (96-byte Ed25519, HyperDHT format), creates one DHT server per service. The SSH forward always uses the master keypair. Each additional `--forward` service gets a derived keypair via `deriveServiceKeyPair()` in `lib/identity.js`: `sha256(masterSecretKey + ':' + serviceName)` → `DHT.keyPair(seed)`. With `--proxy` it also announces a dynamic `proxy` service (derived key) whose connections carry a `{host,port}\n` JSON header the agent dials on demand. `isPrivateAddress()` (a `net.BlockList`) guards those targets unless `--proxy-allow-lan`, and the header's host and port are validated before `net.connect`. With nobody listed for it, the proxy refuses every client (`aclCheck` with `closedWhenEmpty`) unless `--proxy-open`, and the agent runs `listenForPairing()` from `lib/invite.js` on its own DHT and prints a one-time code. The accepting side must first send an HMAC of its own public key keyed by `codeSeed('pair-proof', code)`, because DHT nodes can see the code-derived key and connect to it; without a valid proof the inviter sends and grants nothing and the code stays usable. Whoever proves it is added by `aclAllowProxy()` as `{ key, services: ['proxy'] }`, keyed by `conn.remotePublicKey`. Proxy-only entries are ignored when deciding whether an ordinary service is open, so pairing never locks other clients out of SSH. A corrupt `acl.json` is fatal, never treated as empty. The ACL is read per connection and checked per service: an entry is a key (all services) or `{ key, services?, expires? }`. `aclGrantEnd()` in `lib/acl.js` returns `false`, `Infinity` or the expiry, and the agent's `watch()` re-checks every admitted connection against the ACL every few seconds, so an expiry or `hole acl remove` also closes connections that are already open. A connection admitted while the machine was open, whose key has never been listed, is left alone and logged (it may be the owner adding the first device); once that key has been listed and loses access it is closed. While the ACL is unreadable only connections whose recorded expiry has passed are closed. An exit started with `--proxy-open` stays open unless a permanent entry exists. `put()` refuses any write that would turn a closed machine open, `aclRemove()` drops guest entries together with the last permanent one, and `saveAcl()` writes through a temp file and rename because the agent re-reads the file while it runs. Only a permanent entry closes SSH and the forwards to unlisted keys: a timed entry never does, so an expired guest cannot lock the owner out. For the same reason `put()` and `assertCanGrant()` refuse timed or per-service invite grants while the machine is open. `hole invite --for/--service` passes `grant` to `listenForPairing()`, which calls `aclGrant()` instead of `aclAllowProxy()`. Every outgoing DHT is built with `clientDhtOptions()` from `lib/identity.js` so the client presents the machine key the ACL lists. HyperDHT self-heals on network change and sleep/wake, so the agent only logs those events.

- `hole tunnel/ssh/exec/copy` (`lib/client.js`): resolves device name → hex public key via `lib/registry.js`, then `openProxy()` starts a local TCP proxy on a free port that pipes each accepted connection through a DHT tunnel. `ssh`/`exec`/`copy` spawn the OS `ssh`/`scp` binary pointing at the local proxy port. `hostKeyArgs()` adds `HostKeyAlias=hole-<device key>` so known_hosts pins each device's SSH host key to its DHT key. SSH users pass `assertSshUser()` and device names pass `assertDeviceName()` (both in `lib/utils.js`) before they reach the registry or an argv. `connectWithRetry()` retries transient DHT errors (`isRetryable()`) with exponential+jitter backoff (`backoffDelay()`).

- `hole connect` / `hole ssh-config` (`connect()` in `lib/client.js`, `lib/sshconfig.js`): `connect` pipes one DHT stream over stdin/stdout for ssh's `ProxyCommand`, so it must never write to stdout (messages go to stderr). `renderSshConfig()` emits one `Host <name>.hole` block per device (literal `ProxyCommand ... connect <name>`, HostKeyAlias, User, IdentityFile) and ends with a bare `Host *` so the user's own top-of-file options keep applying to every host. There is deliberately no `*.hole` wildcard with `%h`: that would put an attacker-chosen hostname into a shell command. `mergeSshConfig()` replaces only the marked section in `~/.ssh/config`. `saveRegistry()` calls `refreshSshConfig()`, which rewrites that section only if it is already installed. `connect` is internal and not listed in `hole help`.

- `hole mount` / `hole unmount` (`lib/mount.js`): runs `sshfs` with the same `ProxyCommand ... connect <name>` that `hole ssh-config` writes, plus the pinned `HostKeyAlias`. It refuses a non-empty mount folder, validates the device name before it reaches the ProxyCommand, and rejects option values containing a comma (sshfs splits `-o` values on commas). `listMounts()` reads `/proc/mounts` for `fuse.sshfs` sources ending in `.hole:`. `test/e2e/mount.test.js` runs a real unprivileged `sshd` and real `sshfs`, and skips where either is missing. A test must unmount before it deletes its folders.

- `hole vpn` (`lib/vpn.js`): `hole proxy` plus pairing and the system proxy. A code argument goes through `accept()` first; no argument picks the only device with a `proxy` service; `off` restores a stale system proxy. It calls `run({ system: true })` in `lib/proxy.js`, which probes the exit, then `applySystemProxy()` from `lib/sysproxy.js` (GNOME `gsettings` only, via `execFileSync`). That module saves the previous values to `~/.hole/system-proxy.json` before changing anything and restores them on shutdown, on the next start, or on `hole vpn off`. The shutdown handler is registered before the settings change. Tests spawn hole with `HOLE_SYSTEM_PROXY=off`; the vpn e2e puts a fake `gsettings` on `PATH`. Never let a test reach the real one.

- `hole proxy` (`lib/proxy.js`): runs a local proxy on one port: SOCKS5 (parser in `lib/socks5.js`, CONNECT-only) and HTTP proxy (`parseProxyRequest()` in `lib/http-proxy.js`, CONNECT and plain `http://`). A plain-HTTP tunnel forwards one request (head plus `Content-Length` bytes) and closes if the client sends more, so it cannot be reused for another host. Each CONNECT opens a DHT tunnel to a peer running `hole up --proxy`, sends the `{host,port}\n` header, and splices the sockets once the agent confirms. Reuses `resolveTarget`/`connectWithRetry`/`findFreePort` from `client.js`.

- `hole gateway` (`lib/gateway.js`): the public HTTP(S) edge for `hole expose`, run on a VPS. Its DHT keypair is `deriveServiceKeyPair(master, 'gateway')`. On any Host that is not a tunnel label it serves `GET /.well-known/hole-gateway` → `{ key, domain, relay, tokenRequired }`. Exposers register over a DHT control connection with `{"v":1,"type":"register","port",...}\n` (validated by `parseRegister()`). The gateway checks the token, then computes the label `<tunnelId(conn.remotePublicKey)>-<port>` itself and never trusts a client-supplied id. `claimError()` lets only the key that holds a label re-register it. Without `--tls-cert` the gateway binds `127.0.0.1`. Visitor-supplied `X-Forwarded-*` headers are dropped unless the peer is loopback or `--trust-proxy` is set. The control connection stays open for the life of the tunnel. State is one `Map<label, Tunnel>`, written only by `register()` and `unregister()`. A re-registration of the same label by the same key replaces the old entry. Each HTTP request is routed by its Host header (`labelFromHost()`), checked against optional basic auth, and forwarded through the tunnel's keep-alive `http.Agent`. That agent's sockets are DHT streams wrapped by `asSocket()` in a real `Duplex`. Raw streamx streams ignore write callbacks, so without the wrapper the agent never pools and every request pays a DHT handshake. WebSocket upgrades get a fresh, unpooled DHT stream.

- `hole expose` (`lib/expose.js`) has two modes. With no gateway configured, or with `--p2p`, `shareByCode()` listens on a keypair derived from a fresh one-time code (`codeSeed('open', code)`) and pipes each stream to the local port; `hole open <code>` (`open()` in `lib/client.js`) derives the same key and maps it to a local port through `openProxy()`. With a gateway it fetches the gateway's well-known JSON, derives a per-port keypair `deriveServiceKeyPair(master, 'expose:' + port)`, and listens on it with a `firewall` that rejects every key except the gateway's. Each accepted stream is piped to the local port. When nothing listens there, the exposer writes the 502 itself. It registers over a control connection from the same keypair (keepalive 5s) and reconnects forever with `backoffDelay()`. A refused registration is fatal. Pure helpers for both sides (base32 ids, Host parsing, hop-by-hop header filtering, forwarding headers, basic auth, register validation) live in `lib/tunnel-url.js`.

- `hole invite/accept` (`lib/invite.js`): derives a temporary DHT keypair from the invite code with `codeSeed()` (scrypt, 5 words + 4 digits ≈ 53 bits, because the code alone is the key). `accept` validates every payload field and refuses to replace a device that has a different key. The inviting side listens on that keypair and sends a JSON payload. The accepting side connects, receives it, and calls `addDevice()`.

- `hole share/receive` (`lib/share.js`): one-shot file transfer on a short code. The code seeds a DHT keypair the same way as invite, with a different prefix so the same string never collides. The sender writes a `{filename,size}\n` header and the bytes to the first receiver, then exits.

- `hole ping` (`lib/ping.js`): measures DHT connect latency to a device or key. `pingOne()` backs `hole list --ping`.

- `hole doctor` (`lib/doctor.js`): checks config, the local SSH target, outbound TCP/UDP and DHT bootstrap, optionally through `--relay`.

- `hole install-service` (`lib/installer.js`): installs `hole up` as a systemd unit (Linux), a LaunchAgent (macOS) or a scheduled task (Windows).

- `hole relay` (`lib/relay.js`): just `DHT.bootstrapper(port, host)`, a UDP relay/bootstrap node.

- `hole dashboard` (`lib/dashboard.js`): HTTP + WebSocket server (default :4321). Uses `openProxy()` from `client.js` for tunnels and `node-pty` (optional) for web SSH terminals. Tunnel state persists across restarts in `~/.hole/tunnels.json`. The ACL tab edits another machine's `acl.json` only through `lib/remote-acl.js`, which applies the same `withEntry()`/`withoutEntry()` rules from `lib/acl.js` as `hole acl`, refuses a corrupt remote file instead of replacing it, writes with temp file and rename, and replaces the file only if its remote `cksum` is unchanged since the read. Its commands run under `sh -c`, contain no quotes or backslashes, and use POSIX tools plus `date +%s`. Content outside a safe character set is never sent, because the remote login shell (fish, say) parses the command first, and the written temp file must match the length sent before it is moved into place. Expiry is judged by the remote clock from READ. On an open machine, an entry that would lock out the dashboard's own key needs `force` (the UI asks). Every automated ssh call from the dashboard passes `NO_FORWARDING`, and `handleRequest` errors are caught per request. `test/unit/remote-acl.test.js` runs those commands through a local shell with a temporary HOME; `test/cli/dashboard-auth.test.js` loads the real page and runs the tab's render code in a `vm`.

**State storage** (`lib/registry.js`, `holeDir()`):
- `~/.hole/keypair`: 96-byte binary (32 public + 64 secret), mode 0600
- `~/.hole/devices.json`: device registry `{ name: { key, host, relay, user, identity, tags, services, metrics, addedAt, lastSeen } }`
- `~/.hole/acl.json`: ACL map of `name` to a hex key or `{ key, services?, expires? }`. No permanent entry means all clients are allowed. Applies to `hole up` only, not to `hole expose`.
- `~/.hole/audit.log`: JSONL of connect/close events
- `~/.hole/dashboard-token`: auth token for the dashboard
- `~/.hole/tunnels.json`: persisted tunnel state for the dashboard
- `~/.hole/gateway.json`: `{ gateway, token }` that `hole expose` saves after a successful registration, mode 0600. Flags beat `HOLE_GATEWAY`/`HOLE_GATEWAY_TOKEN`, which beat this file.
- `~/.hole/gateway-token`: the registration token `hole gateway` generates on first start, mode 0600
- `~/.hole/system-proxy.json`: the desktop proxy settings `hole vpn` replaced, with its pid, mode 0600. Present only while it runs or after a crash.

**Testing helpers** (`test/helpers.js`): `makeTempHome()` creates an isolated `~/.hole` per test process via `HOME=<tmpdir>`. `spawnHole()` / `runHoleAsync()` spawn `node hole.js` with that HOME. `waitForOutput()` polls stdout/stderr for a regex pattern. Tests stop every long-lived process (`hole up`, relay, gateway, expose) in `finally`/`after()` via `stopProcess()` (SIGINT, then SIGKILL after 2.5s). `test/e2e/expose.test.js` runs a local relay, a gateway and two exposers against local origin servers. It asserts on real HTTP and WebSocket traffic, the exposer firewall, a gateway restart, and SIGTERM/SIGKILL of an exposer. `test/unit/tunnel-url.test.js` covers the pure helpers.

**Build pipeline** (`scripts/build.js`): esbuild bundles to `dist/bundle.cjs` (sodium-native and udx-native left as external native requires), then `@yao-pkg/pkg` wraps it into five platform binaries. Node 22 is required for packaging (`.nvmrc`). Node ≥18 works for running from source.
