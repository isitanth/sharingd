# airdrop_probe.py

A single-file harness for learning how macOS **`sharingd`** works, by speaking its
AirDrop transport directly: **TCP 8770, over the `awdl0` interface, wrapped in TLS,
carrying HTTP/1.1 with Apple binary-plist bodies.**

It plays both roles — receiver and sender — so you can watch the daemon from
either side, and it drives the daemon's lifecycle so you can catch it in the act.

Stdlib only. No dependencies, no build step, no `sudo`. Written to be read and
changed, not treated as a black box.

```bash
python3 airdrop_probe.py env
```

Companion documents: **[RECON.md](RECON.md)** holds the raw intelligence extracted
from the system binaries — the full AirDrop payload key inventory, the server
architecture, the transfer state machine.

---

## Contents

1. [Start here](#start-here) — a first session, in order
2. [Command reference](#command-reference) — every subcommand and flag
3. [How the harness works](#how-the-harness-works) — the layers, and where to read
4. [How to investigate a daemon like this](#how-to-investigate-a-daemon-like-this) — the method
5. [What has been established](#what-has-been-established) — findings
6. [The mutual-TLS wall](#the-mutual-tls-wall)
7. [Open questions](#open-questions)
8. [Experiments worth running](#experiments-worth-running)
9. [Troubleshooting](#troubleshooting)

---

## Start here

Five minutes, in this order. Each step tells you something the next one depends on.

**1. See the ground truth.**

```bash
python3 airdrop_probe.py env
```

Prints the `awdl0` address and scope id, whether AWDL is up, `sharingd`'s PID,
the AirDrop discoverability mode, and whether anything is listening on 8770.
Run this whenever something behaves oddly — the `awdl0` address rotates, and
half of all confusion here traces back to that.

**2. Watch the daemon restart.**

```bash
python3 airdrop_probe.py watch --seconds 60
```

Restarts `sharingd`, confirms the PID changed, streams its log, and polls for a
listener on 8770. You will almost certainly see *no listener appear* — that is
the expected result and the central finding of this project. Getting a feel for
the daemon's idle behaviour is the point.

**3. Prove the transport works, with no second device.**

```bash
python3 airdrop_probe.py serve --peer-cert skip &
python3 airdrop_probe.py probe --endpoints /Discover /Ask /Bogus
```

The harness talks to itself over `awdl0`: TLS handshake, certificate exchange,
HTTP/1.1 keep-alive, binary plists decoded in both directions. Note how `/Bogus`
is flagged loudly as an unknown path — that mechanism is how a real sender would
reveal the true endpoint set.

Bring the server back to the foreground with `fg`, or stop it with `kill %1`.

**4. Read the source.** It's 759 lines and layered deliberately — see
[How the harness works](#how-the-harness-works) for the map.

---

## Command reference

### `env` — show the current state

```bash
python3 airdrop_probe.py env
```

No options. Reports `awdl0` address/scope/status, `sharingd` PID,
`DiscoverableMode`, and any listener on 8770.

### `restart` — restart the daemon

```bash
python3 airdrop_probe.py restart
```

Runs `launchctl kickstart -k gui/501/com.apple.sharingd` and confirms the PID
changed. **No `sudo` needed** — it's a per-user LaunchAgent.

Note: `launchctl unload` would fail here; the job's plist lives in
`/System/Library/LaunchAgents` and is SIP-protected. `kickstart -k` is the
correct verb.

Restarting briefly interrupts AirDrop, Handoff and Universal Clipboard. They
recover on their own.

### `watch` — restart, then watch for the listener

```bash
python3 airdrop_probe.py watch [--seconds N] [--no-restart] [--no-log] [--stop-on-listener]
```

| Flag | Default | Effect |
|---|---|---|
| `--seconds N` | `120` | How long to watch |
| `--no-restart` | off | Watch without restarting first — use when a transfer is already in flight and you don't want to disturb it |
| `--no-log` | off | Skip the log stream; just poll the socket table |
| `--stop-on-listener` | off | Exit the moment a listener appears, instead of watching the whole window |

This is the instrument for the main open question. It restarts the daemon,
streams its log, and polls for 8770. When a listener appears it prints
`★ 8770 LISTENER APPEARED` along with the address — feed that straight into
`probe`.

`sharingd`'s log is heavily `<private>`-redacted by default. Unredacting needs a
configuration profile and admin rights, so what you get is timing and structure
rather than payloads. Timing alone is informative here.

### `serve` — be the AirDrop receiver

```bash
python3 airdrop_probe.py serve [--port N] [--interface IF] [--timeout S]
                               [--advertise] [--peer-cert {ask,skip}]
```

| Flag | Default | Effect |
|---|---|---|
| `--port N` | `8770` | Listening port |
| `--interface IF` | `awdl0` | Bind to `awdl0`, or `any` to listen on all interfaces |
| `--timeout S` | `30.0` | Per-connection idle timeout |
| `--advertise` | off | Also register `_airdrop._tcp` so peers can discover you |
| `--peer-cert ask` | `ask` | Request and **verify** the peer's certificate |
| `--peer-cert skip` | — | Don't request one — required for the loopback self-test |

Binds 8770 on `awdl0` with TLS and serves the AirDrop endpoints. Everything a
peer sends is dumped: request line, all headers, the decoded plist body, and
their TLS certificate (saved as DER under `certs/`).

Use `--interface any` to take AWDL out of the equation while debugging — helpful
for isolating whether a problem is transport or protocol.

`/Upload` bodies are written verbatim to `received/`. They are **not** assumed to
be cpio; `Sharing.framework` has a `UsePKZip` key, so run `file` on them.

### `probe` — be the AirDrop sender

```bash
python3 airdrop_probe.py probe [--host ADDR] [--port N] [--timeout S]
                               [--client-cert] [--endpoints PATH ...]
```

| Flag | Default | Effect |
|---|---|---|
| `--host ADDR` | our own `awdl0` address | Peer to connect to, e.g. `fe80::1%awdl0` |
| `--port N` | `8770` | Peer port |
| `--timeout S` | `10.0` | Connect/read timeout |
| `--client-cert` | off | Offer our certificate — makes it a **mutual** TLS handshake |
| `--endpoints ...` | `/Discover` | One or more paths to POST, in order, on one connection |

Connects, **dumps the peer's full certificate chain**, then issues each endpoint
and pretty-prints the decoded response. The certificate dump is the single most
informative artifact available against the real daemon.

The `%awdl0` scope suffix on a link-local address is mandatory — without it the
kernel cannot tell which interface `fe80::` refers to.

### `browse` — find AirDrop peers

```bash
python3 airdrop_probe.py browse [--seconds N]
```

Browses for `_airdrop._tcp`, including over AWDL. Watch the interface index
column: `1` is loopback, `19` is Wi-Fi, `20` is `awdl0`. Seeing a result on
index 20 would resolve one of the open questions below.

### `advertise` — publish ourselves as a peer

```bash
python3 airdrop_probe.py advertise [--port N]
```

Registers `_airdrop._tcp` on 8770 so a sender can find us. Registration succeeds
unentitled, but was never observed reaching `awdl0` — see
[Open questions](#open-questions). Pair with `serve --advertise` to do both at once.

---

## How the harness works

Four layers, bottom to top. Each is a contiguous block in the source, so the file
reads in dependency order.

| Layer | Lines | What it does |
|---|---|---|
| **Environment** | 69–137 | Reads live state: `awdl0` address and scope, AWDL status, `sharingd` PID, listener table, discoverability mode |
| **TLS** | 140–196 | Generates the self-signed identity on first run; captures, describes and saves peer certificates |
| **Wire** | 198–297 | Binary-plist encode/decode/pretty-print; minimal HTTP/1.1 reader (incl. chunked) and response writer |
| **Roles** | 300–700 | `serve` (receiver), `probe` (sender), Bonjour browse/advertise, restart and watch |

Three design decisions worth knowing, because they're the non-obvious ones:

**Everything re-reads the environment.** No address is cached between operations.
`awdl0` rotates its MAC for privacy, so a cached address becomes `EADDRNOTAVAIL`
without warning.

**`IPV6_BOUND_IF` is set on every socket, both sides.** Sockopt `125` on Darwin.
Pinning a socket to one interface regardless of routing is the same mechanism
`Sharing.framework` uses via `kCFHTTPServerBoundInterfaceIdentifier`. Skipping it
on either side produces a silent timeout rather than an error — see
[What has been established](#what-has-been-established).

**HTTP is hand-rolled, not `http.server`.** The point is to see and control every
byte on the wire, including malformed requests from a real peer. A framework that
normalises the traffic would hide exactly what we're here to observe.

The three AirDrop endpoints are handled explicitly and **any unknown path is
logged loudly** — that's deliberate instrumentation, not a fallback. See
[Open questions](#open-questions).

---

## How to investigate a daemon like this

The method matters more than this particular tool, and it's most of what took the
time. Seven rules, each earned the hard way here.

**1. Establish ground truth before forming a theory.** The first useful act was
`lsof` on the running daemon, not reading about AirDrop. That single command
found the central result — no TCP socket at all — and reframed the whole project.
Measure the system in front of you first.

**2. Run two independent tracks and let them check each other.** Black-box
probing of the live daemon (`lsof`, `netstat`, `dns-sd`, `launchctl`) and static
extraction from the binaries (dyld shared cache strings, Swift symbol demangling
via `dyld_info -exports`). Each caught things the other missed: the socket
behaviour is invisible in the binary, and the state machine is invisible on the
wire.

**3. Label every claim by how you know it.** Measured on this machine, documented
elsewhere, inferred, or uncertain. The failure mode in this kind of work is an
inference quietly becoming a fact three steps later, and then a tool being built
on it. Both this file and RECON.md keep the labels visible.

**4. A negative result needs a positive control.** "No `_airdrop._tcp` record
exists" is worthless alone — it could be a broken browse, a permissions problem,
or a typo. Browsing `_companion-link._tcp` **from the same daemon in the same
command form** and seeing it appear instantly is what turns the absence into
evidence. Always find the control.

**5. Absence of evidence needs an explanation before it counts.** `/Discover`,
`/Ask` and `/Upload` are not in the binaries as strings — which sounds damning
until you notice `Sharing.framework` is Swift now (short Swift literals aren't
stored as separate cstrings) and that port 8770 is an integer that was never a
string at all. Both absences are fully explained, so neither is evidence.
Explain the gap or don't cite it.

**6. Make the tool report *which side* failed.** In a mutual-TLS exchange, "the
handshake failed" is nearly useless. "We rejected them" and "they rejected us"
mean opposite things and point at different next steps. Build directional
diagnostics into the instrument from the start.

**7. Ruling things out is progress; know when you've hit a wall.** Four candidate
triggers were eliminated. That genuinely narrowed the problem, and it identified
the one remaining hypothesis as needing hardware this machine doesn't have. That
is a real finding. Stating it plainly beats manufacturing a result.

---

## What has been established

### The headline finding

**`sharingd` does not listen on 8770 when idle, and never advertises
`_airdrop._tcp` when idle. The AirDrop receiver is entirely dormant until a real
sender engages it.**

This holds with `DiscoverableMode = Everyone` and `awdl0` up and active.
Measured repeatedly:

| Probe | Result |
|---|---|
| `lsof -nP -iTCP:8770 -sTCP:LISTEN` | empty, always |
| `sharingd`'s own sockets (`lsof -p`) | **UDP only** — no TCP whatsoever |
| `dns-sd -includeAWDL -B _airdrop._tcp local` | **no results at all** |
| `dns-sd -includeAWDL -B _companion-link._tcp local` | this Mac appears immediately |

That last pair is the control described in rule 4 above. The same daemon
advertises Continuity *continuously* but publishes no AirDrop record — so the
absence is real behaviour, not an artifact. AirDrop's discovery record and its
8770 listener are both created on demand and torn down after.

Triggers ruled out, each after a fresh restart:

- plain `dns-sd -B _airdrop._tcp` browse — no listener after 20 s
- `dns-sd -includeAWDL` / `-p2p` browse — no listener, no peers
- `DiscoverableMode = Everyone` alone — insufficient
- `awdl0` being UP and active alone — insufficient

> `x-apple-finder://AirDrop` no longer resolves on macOS 26
> (`kLSApplicationNotFoundErr`), so the old scripted route to the AirDrop
> receiving window is gone.

### Verified capabilities

- **Binding TCP 8770 on `awdl0` needs no entitlement.** `sharingd` holds
  `com.apple.wifi.awdl`; the harness holds nothing and binds fine. That
  entitlement gates *bringing AWDL up*, not *using* an interface already up.
- **Full round-trip works**: TLS 1.3 (`TLS_AES_256_GCM_SHA384`), HTTP/1.1 with
  keep-alive across requests, binary plists both directions, peer certificate
  captured.
- **`dns-sd -R` registers `_airdrop._tcp` on 8770 unentitled** — "Name now
  registered and active".

### Two Darwin behaviours worth knowing

**The `awdl0` address rotates.** It changed completely mid-session during
development — AWDL cycles its MAC for privacy, and the link-local address is
derived from it. Never hardcode it.

**`awdl0` self-connection needs `IPV6_BOUND_IF` on *both* sockets.** All four
combinations tested:

| Server | Client | Result |
|---|---|---|
| — | — | times out |
| `IPV6_BOUND_IF` | — | times out |
| — | `IPV6_BOUND_IF` | `ECONNREFUSED` |
| `IPV6_BOUND_IF` | `IPV6_BOUND_IF` | **works** |

Silent timeouts, not clear errors — an expensive trap. Sockopt **125** on Darwin
(`<netinet/in.h>`).

---

## The mutual-TLS wall

AirDrop is **mutual TLS**. `Sharing.framework` configures its CFHTTPServer with
both `kCFHTTPServerConnectionClientTrust` and `kCFHTTPServerConnectionPeerCerts`
— the receiver requests *and evaluates* the sender's certificate. The symbols
also expose a `senderIdentityAuthTag` field on the send request.

Our self-signed certificate is not Apple-issued. **A rejection is therefore an
expected outcome and a real result, not a tool failure.** The harness is built to
document that wall precisely rather than pretend to get past it.

It always reports which side rejected whom:

- **`CERTIFICATE_VERIFY_FAILED`** → *we* rejected *them*; their certificate
  doesn't chain to a system root. Get past it with `--peer-cert skip`.
- **a TLS alert from the peer** → *they* rejected *us*. That is the real
  authentication wall, and the informative result.

`serve --peer-cert ask` (the default) requests and validates against the system
trust store, so a genuine Apple-issued sender certificate should verify. Python's
`ssl` cannot "request but don't verify" — under `CERT_OPTIONAL` any presented
certificate *is* verified and failure aborts the handshake. Hence the flag.

---

## Open questions

Stated plainly, because the measured/assumed distinction is the whole value here.

- **The 8770 trigger is unconfirmed.** Everything testable from one machine is
  ruled out. The surviving hypothesis — that a nearby sender initiating over AWDL
  creates the listener (BTLE → AWDL bring-up → mDNS → 8770) — needs a second
  Apple device.
- **`/Discover` and `/Upload` are unconfirmed on macOS 26.** They come from the
  public reverse-engineering literature (OpenDrop, PrivateDrop) and are not
  corroborated by anything in the binaries. `serve` logs unknown paths loudly for
  exactly this reason — a real sender will reveal the true set.
- **`/Ask` is effectively confirmed.** The receiver exposes an
  `SFAirDropReceive.AskRequest` / `AskResponse` type pair with a full field model
  (see RECON.md §7), on top of the `waitingForAskResponse` send state. That is the
  receiver's own request/response model for the endpoint, which is about as close
  to confirmation as static analysis gets.
- **`dns-sd` registration was never observed reaching `awdl0`.** Registrations
  browsed back on lo0 (index 1) and en0 (index 19), never index 20, even with
  `-includeAWDL`. So `advertise` makes you discoverable over Wi-Fi; AWDL is
  unverified.
- **The archive format is not necessarily cpio**, because of `UsePKZip`.

---

## Experiments worth running

**1. Populate a realistic `/Ask` body.** RECON.md §7 now has the complete
`AskRequest` field model with exact types. Building that plist and sending it via
`probe --endpoints /Ask` against a real listener is the most protocol-accurate
request this harness can make — every field is fillable except
`senderIdentityAuthTag`, which is precisely the point.

**2. The decisive experiment.** Needs a second Apple device, and closes the
investigation — it settles the trigger, the certificate chain and the true
endpoint set at once.

```bash
python3 airdrop_probe.py watch --seconds 300
```

Then AirDrop a file from an iPhone. When `★ 8770 LISTENER APPEARED` fires, take
the address it prints and, in another terminal:

```bash
python3 airdrop_probe.py probe --host <that-address>%awdl0
```

**3. `EnableDirectIP`.** The `com.apple.NetworkBrowser` domain has this key. If
AirDrop can be driven over ordinary IP instead of AWDL, it removes both the
second-device and the AWDL constraints — potentially the biggest unlock
available. It changes how AirDrop behaves on your machine (reversible with
`defaults delete`), so decide deliberately.

**4. Packet capture.** `sudo tcpdump -i awdl0` shows AWDL bring-up and mDNS
timing — but **not** the certificate, because TLS 1.3 encrypts the certificate
exchange. `probe` remains the only route to that.

---

## Troubleshooting

**`AWDL is down — no link-local address on awdl0`**
AWDL sleeps when unused. Start a browse in another terminal to wake it:
`dns-sd -B _airdrop._tcp`, then retry.

**Connection times out over `awdl0`**
Almost always a rotated address or a missing `IPV6_BOUND_IF`. Run `env` to get
the current address. If you're testing your own code, check both sockets.

**`EADDRNOTAVAIL` when binding**
The `awdl0` address rotated since you last read it. Re-run `env`.

**`CERTIFICATE_VERIFY_FAILED` in the loopback self-test**
Expected — our certificate is self-signed. Use `serve --peer-cert skip`.

**`Address already in use` on 8770**
Something else holds the port. Check with `lsof -nP -iTCP:8770`. If it's
`sharingd`, that itself is a notable finding — capture it.

**Scripts in `scratch/` fail**
They're earlier one-off spikes and several hardcode the old `awdl0` address.
`airdrop_probe.py` is the maintained artifact; `scratch/` is kept only as a
record of what was tried.

---

## Layout

```
airdrop_probe.py   the harness
README.md          this document
RECON.md           what was extracted from the system binaries
certs/             generated self-signed identity; captured peer certs (DER)
received/          bodies captured by /Upload
scratch/           throwaway experiment scripts, kept as a record
```

Nothing here requires `sudo`, writes outside this directory, or modifies system
state. The only system interaction is restarting a per-user LaunchAgent, which
macOS is designed to do and which recovers on its own.
