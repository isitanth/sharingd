#!/usr/bin/env python3
"""
airdrop_probe.py — a small harness for learning how macOS `sharingd` works.

Speaks the AirDrop transport: TCP 8770, over the awdl0 (Apple Wireless Direct
Link) interface, wrapped in TLS, carrying HTTP/1.1 with Apple binary-plist bodies.

Both directions:
  serve  — we are the RECEIVER. Bind 8770 on awdl0, serve the AirDrop endpoints,
           and dump everything a peer sends us (including its TLS certificate).
  probe  — we are the SENDER. Connect to a listener, dump ITS certificate chain,
           and issue /Discover.

Plus the lifecycle tooling: restart sharingd and watch for its listener appearing.

Stdlib only. No build step. Run it, read it, change it.

    python3 airdrop_probe.py env
"""

import argparse
import binascii
import os
import plistlib
import re
import select
import signal
import socket
import ssl
import subprocess
import sys
import time

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

AIRDROP_PORT = 8770
AWDL_IF = "awdl0"
SERVICE_TYPE = "_airdrop._tcp"

# Darwin <netinet/in.h>. Pins a socket to one interface regardless of routing.
# This is the sockopt behind CFHTTPServer's kCFHTTPServerBoundInterfaceIdentifier.
IPV6_BOUND_IF = 125

HERE = os.path.dirname(os.path.abspath(__file__))
CERT = os.path.join(HERE, "certs", "harness-cert.pem")
KEY = os.path.join(HERE, "certs", "harness-key.pem")

# ANSI, disabled when not a tty so piping into a file stays clean.
_tty = sys.stdout.isatty()
def _c(code, s):
    return f"\033[{code}m{s}\033[0m" if _tty else s
def bold(s):   return _c("1", s)
def dim(s):    return _c("2", s)
def red(s):    return _c("31", s)
def green(s):  return _c("32", s)
def yellow(s): return _c("33", s)
def blue(s):   return _c("36", s)

def say(*a):   print(*a, flush=True)
def hdr(t):    say("\n" + bold(f"── {t} " + "─" * max(0, 66 - len(t))))


# ---------------------------------------------------------------------------
# Environment discovery
# ---------------------------------------------------------------------------

def awdl_address():
    """Current awdl0 link-local IPv6 address, or None if AWDL is down.

    MUST be re-read every time. AWDL rotates its MAC (and therefore its
    link-local address) periodically for privacy — this was observed changing
    mid-session during development. Never cache or hardcode it.
    """
    try:
        out = subprocess.run(["ifconfig", AWDL_IF], capture_output=True, text=True).stdout
    except FileNotFoundError:
        return None
    m = re.search(rf"inet6 (fe80::[0-9a-f:]+)%{AWDL_IF}", out)
    return m.group(1) if m else None


def awdl_scope():
    try:
        return socket.if_nametoindex(AWDL_IF)
    except OSError:
        return None


def awdl_up():
    out = subprocess.run(["ifconfig", AWDL_IF], capture_output=True, text=True).stdout
    return "status: active" in out and "UP" in out


def sharingd_pid():
    out = subprocess.run(["pgrep", "-x", "sharingd"], capture_output=True, text=True).stdout.strip()
    return int(out.split()[0]) if out else None


def listener_8770():
    """Who, if anyone, is listening on 8770. Returns list of lsof description lines."""
    out = subprocess.run(
        ["lsof", "-nP", f"-iTCP:{AIRDROP_PORT}", "-sTCP:LISTEN"],
        capture_output=True, text=True).stdout.strip().splitlines()
    return out[1:] if len(out) > 1 else []


def discoverable_mode():
    out = subprocess.run(["defaults", "read", "com.apple.sharingd", "DiscoverableMode"],
                         capture_output=True, text=True)
    return out.stdout.strip() or "(unset)"


def cmd_env(args):
    hdr("Environment")
    addr, scope = awdl_address(), awdl_scope()
    say(f"  {AWDL_IF:<22} {'UP/active' if awdl_up() else red('down')}")
    say(f"  {'link-local':<22} {addr or red('none — AWDL is not up')}")
    say(f"  {'scope id':<22} {scope}")
    say(f"  {'DiscoverableMode':<22} {discoverable_mode()}")
    pid = sharingd_pid()
    say(f"  {'sharingd pid':<22} {pid if pid else red('not running')}")

    listeners = listener_8770()
    if listeners:
        say(f"  {'port 8770':<22} {green('LISTENING')}")
        for line in listeners:
            say(f"      {dim(line)}")
    else:
        say(f"  {'port 8770':<22} {yellow('no listener')}")
        say(dim("      sharingd opens 8770 lazily, not at startup. Try `watch`."))
    return 0


# ---------------------------------------------------------------------------
# TLS material
# ---------------------------------------------------------------------------

def ensure_certs():
    """Self-signed cert+key via openssl. Ours is deliberately NOT Apple-issued —
    what sharingd does when it sees it is one of the things we're measuring."""
    if os.path.exists(CERT) and os.path.exists(KEY):
        return
    os.makedirs(os.path.dirname(CERT), exist_ok=True)
    say(dim("  generating self-signed certificate..."))
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-sha256", "-days", "365",
        "-nodes", "-keyout", KEY, "-out", CERT,
        "-subj", "/CN=airdrop-probe-harness",
    ], check=True, capture_output=True)
    os.chmod(KEY, 0o600)
    say(dim(f"  wrote {CERT}"))


def describe_cert(der: bytes) -> str:
    """Render a DER certificate as human-readable text via openssl."""
    p = subprocess.run(["openssl", "x509", "-inform", "DER", "-noout",
                        "-subject", "-issuer", "-dates", "-fingerprint", "-sha256"],
                       input=der, capture_output=True)
    return p.stdout.decode(errors="replace").strip() or "(unparseable)"


def dump_peer_cert(sock: ssl.SSLSocket, who: str):
    """Dump whatever certificate the other side presented.

    This is the single most informative thing the harness does. AirDrop is
    mutual TLS — Sharing.framework's server config exposes both
    kCFHTTPServerConnectionClientTrust and kCFHTTPServerConnectionPeerCerts,
    i.e. the receiver asks for and evaluates the SENDER's certificate. Seeing
    the real chain tells you exactly which identity sharingd presents.
    """
    hdr(f"TLS — {who}")
    say(f"  version      {sock.version()}")
    ci = sock.cipher()
    if ci:
        say(f"  cipher       {ci[0]}  ({ci[1]}, {ci[2]} bit)")
    der = sock.getpeercert(binary_form=True)
    if not der:
        say(yellow("  peer presented NO certificate."))
        say(dim("  For a server peer this is unusual. For a client peer it means the"))
        say(dim("  peer declined our certificate request (we ask, we don't require)."))
        return
    say(f"  peer cert    {len(der)} bytes DER")
    for line in describe_cert(der).splitlines():
        say(f"    {blue(line)}")
    out = os.path.join(HERE, "certs", f"peer-{who.replace(' ', '_')}.der")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "wb") as f:
        f.write(der)
    say(dim(f"  saved -> {out}"))


# ---------------------------------------------------------------------------
# Body codec — Apple binary plist
# ---------------------------------------------------------------------------

def decode_body(body: bytes):
    """AirDrop bodies are Apple plists. plistlib reads binary (bplist00) and XML
    natively, which is the main reason this harness is in Python."""
    if not body:
        return None, "empty"
    try:
        return plistlib.loads(body), "bplist" if body[:6] == b"bplist" else "xml-plist"
    except Exception as e:
        return None, f"not a plist ({e.__class__.__name__})"


def encode_body(obj) -> bytes:
    return plistlib.dumps(obj, fmt=plistlib.FMT_BINARY)


def show_body(body: bytes, indent="    "):
    obj, kind = decode_body(body)
    say(f"{indent}{dim(f'body: {len(body)} bytes, {kind}')}")
    if obj is not None:
        text = plistlib.dumps(obj, fmt=plistlib.FMT_XML).decode(errors="replace")
        for line in text.splitlines():
            if line.startswith("<?xml") or line.startswith("<!DOCTYPE"):
                continue
            say(f"{indent}  {line}")
    elif body:
        head = binascii.hexlify(body[:64]).decode()
        say(f"{indent}  hex[:64] {head}")


# ---------------------------------------------------------------------------
# Minimal HTTP/1.1
# ---------------------------------------------------------------------------

def read_http_message(sock, timeout=15.0):
    """Read one HTTP message. Returns (start_line, headers_dict, body) or None."""
    sock.settimeout(timeout)
    buf = b""
    while b"\r\n\r\n" not in buf:
        try:
            chunk = sock.recv(4096)
        except (socket.timeout, TimeoutError):
            return None
        if not chunk:
            return None if not buf else (None, {}, buf)
        buf += chunk
        if len(buf) > 1 << 20:
            raise ValueError("header section exceeded 1 MiB")

    head, _, rest = buf.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    start = lines[0]
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, _, v = line.partition(":")
            headers[k.strip().lower()] = v.strip()

    body = rest
    if headers.get("transfer-encoding", "").lower() == "chunked":
        body = _read_chunked(sock, body)
    else:
        n = int(headers.get("content-length", 0) or 0)
        while len(body) < n:
            chunk = sock.recv(min(65536, n - len(body)))
            if not chunk:
                break
            body += chunk
    return start, headers, body


def _read_chunked(sock, buf):
    body = b""
    while True:
        while b"\r\n" not in buf:
            c = sock.recv(4096)
            if not c:
                return body
            buf += c
        size_line, _, buf = buf.partition(b"\r\n")
        try:
            size = int(size_line.split(b";")[0].strip(), 16)
        except ValueError:
            return body
        if size == 0:
            return body
        while len(buf) < size + 2:
            c = sock.recv(65536)
            if not c:
                return body + buf[:size]
            buf += c
        body += buf[:size]
        buf = buf[size + 2:]


def write_http_response(sock, status, body=b"", content_type="application/octet-stream"):
    head = (f"HTTP/1.1 {status}\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"Content-Type: {content_type}\r\n"
            f"Connection: keep-alive\r\n\r\n").encode("latin-1")
    sock.sendall(head + body)


# ---------------------------------------------------------------------------
# serve — we are the AirDrop receiver
# ---------------------------------------------------------------------------

def receiver_identity():
    name = subprocess.run(["scutil", "--get", "ComputerName"],
                          capture_output=True, text=True).stdout.strip() or "probe-harness"
    # Key names are verbatim from Sharing.framework's string table (see RECON.md).
    return {
        "ReceiverComputerName": f"{name} (probe)",
        "ReceiverModelName": "Mac",
    }


def handle_request(conn, start, headers, body, peer):
    say("")
    say(bold(f"  ◀ {start}"))
    for k, v in headers.items():
        say(f"    {dim(k + ':')} {v}")
    show_body(body)

    path = start.split()[1] if start and len(start.split()) > 1 else ""

    # These three endpoints are the AirDrop set reported by the public
    # reverse-engineering literature (OpenDrop / PrivateDrop). They could NOT be
    # confirmed by string-mining macOS 26 — Sharing.framework is Swift now, and
    # short Swift literals aren't separate cstrings. So: treat as unconfirmed
    # until a real sender hits them. That's what the `?` logging below is for.
    if path == "/Discover":
        payload = receiver_identity()
        say(green("  ▶ 200 /Discover — replying as a discoverable receiver"))
    elif path == "/Ask":
        payload = receiver_identity()
        say(green("  ▶ 200 /Ask — auto-accepting so the sender proceeds to /Upload"))
    elif path == "/Upload":
        out = os.path.join(HERE, "received", f"upload-{int(time.time())}.bin")
        os.makedirs(os.path.dirname(out), exist_ok=True)
        with open(out, "wb") as f:
            f.write(body)
        say(green(f"  ▶ 200 /Upload — {len(body)} bytes saved to {out}"))
        say(dim("     (archive format is negotiable: Sharing.framework has a UsePKZip"))
        say(dim("      key, so this may be cpio OR pkzip. Check with `file`.)"))
        payload = {}
    else:
        say(yellow(f"  ▶ 200 {path} — UNKNOWN endpoint, echoing empty plist."))
        say(yellow("     ^ note this path: it is not in the documented set."))
        payload = {}

    write_http_response(conn, "200 OK", encode_body(payload))


def cmd_serve(args):
    ensure_certs()
    addr, scope = awdl_address(), awdl_scope()

    if args.interface == AWDL_IF:
        if not addr:
            say(red(f"AWDL is down — no link-local address on {AWDL_IF}."))
            say("Bring it up by starting a browse in another terminal, then retry:")
            say(bold("    dns-sd -B _airdrop._tcp"))
            return 1
        bind_addr, bind_scope = addr, scope
    else:
        bind_addr, bind_scope = "::", 0

    hdr("Serving as AirDrop receiver")
    say(f"  bind        [{bind_addr}]:{args.port}"
        + (f"%{AWDL_IF}" if bind_scope else "  (all interfaces)"))

    srv = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if bind_scope:
        # Pin to awdl0 so we cannot accidentally serve over Wi-Fi/Ethernet.
        srv.setsockopt(socket.IPPROTO_IPV6, IPV6_BOUND_IF, bind_scope)
    try:
        srv.bind((bind_addr, args.port, 0, bind_scope))
        srv.listen(8)
    except OSError as e:
        say(red(f"  bind failed: errno {e.errno} ({e.strerror})"))
        if e.errno == 48:  # EADDRINUSE
            say("  Something already holds this port:")
            for line in listener_8770():
                say(f"    {line}")
            say(dim("  If that is sharingd, it has opened its own listener — which is"))
            say(dim("  itself the event you were waiting for. Use `probe` to talk to it."))
        elif e.errno == 49:  # EADDRNOTAVAIL
            say(dim("  The awdl0 address changed under us (it rotates). Re-run."))
        return 1

    say(f"  cert        {CERT}")
    say(dim("  We present a self-signed cert. AirDrop is mutual TLS, so a real"))
    say(dim("  sharingd sender may reject us at handshake — that rejection IS the"))
    say(dim("  result. It will be printed in full."))

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CERT, KEY)
    ctx.check_hostname = False
    if args.peer_cert == "ask":
        # Ask the client for its certificate so we can inspect it.
        #
        # Caveat worth understanding: Python's ssl cannot "request but not
        # verify". With CERT_OPTIONAL, any cert the peer sends IS verified, and
        # a failure aborts the handshake. So we load the system trust store —
        # sharingd presents an Apple-issued identity, which should chain to a
        # root macOS already trusts. A self-signed peer will fail here; that is
        # expected, and `--peer-cert skip` is the way past it.
        ctx.verify_mode = ssl.CERT_OPTIONAL
        ctx.load_default_certs(ssl.Purpose.CLIENT_AUTH)
    else:
        # Never ask. The handshake always completes, but we learn nothing about
        # the peer's identity. Use this to get to the HTTP layer unconditionally.
        ctx.verify_mode = ssl.CERT_NONE

    adv = None
    if args.advertise:
        adv = start_advertise(args.port)

    say(green(f"\n  listening on {args.port}. Ctrl-C to stop.\n"))
    try:
        while True:
            try:
                raw, peer = srv.accept()
            except KeyboardInterrupt:
                break
            say(bold(f"\n▼ TCP connection from [{peer[0]}]:{peer[1]}"))
            try:
                conn = ctx.wrap_socket(raw, server_side=True)
            except ssl.SSLError as e:
                say(red(f"  TLS handshake FAILED: {e}"))
                # Be precise about WHO rejected WHOM — these mean opposite things.
                text = str(e)
                if "CERTIFICATE_VERIFY_FAILED" in text:
                    say(yellow("  ↳ WE rejected THEIR certificate."))
                    say(dim("    The peer did present one, but it does not chain to a root in"))
                    say(dim("    the system trust store. Informative in itself. To get past"))
                    say(dim("    this and reach the HTTP layer, re-run with:"))
                    say(bold("        --peer-cert skip"))
                elif "ALERT" in text.upper() or "TLSV1_ALERT" in text.upper():
                    say(yellow("  ↳ THEY rejected OUR certificate (TLS alert from the peer)."))
                    say(dim("    This is the mutual-TLS wall: the peer requires an identity we"))
                    say(dim("    cannot forge. A genuine result about how AirDrop authenticates."))
                else:
                    say(dim("    Record this verbatim — the exact alert tells you which side"))
                    say(dim("    gave up and why."))
                raw.close()
                continue
            except OSError as e:
                say(red(f"  connection error during handshake: {e}"))
                raw.close()
                continue

            with conn:
                dump_peer_cert(conn, "sender")
                try:
                    while True:
                        msg = read_http_message(conn, timeout=args.timeout)
                        if not msg or not msg[0]:
                            break
                        handle_request(conn, *msg, peer)
                except (ssl.SSLError, OSError, ValueError) as e:
                    say(dim(f"  connection ended: {e}"))
            say(dim("▲ connection closed"))
    finally:
        srv.close()
        if adv:
            adv.terminate()
    return 0


# ---------------------------------------------------------------------------
# probe — we are the AirDrop sender
# ---------------------------------------------------------------------------

def cmd_probe(args):
    ensure_certs()

    host, scope = args.host, 0
    if host is None:
        host, scope = awdl_address(), awdl_scope()
        if not host:
            say(red("AWDL is down and no --host given."))
            return 1
        say(dim(f"no --host given, defaulting to our own awdl0 address {host}"))
    elif "%" in host:
        host, _, ifname = host.partition("%")
        scope = socket.if_nametoindex(ifname)

    hdr(f"Probing [{host}]:{args.port}")

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    # We want to reach ANY listener and read its certificate, so we neither
    # verify nor hostname-check. This is a diagnostic tool, not a secure client.
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if args.client_cert:
        ctx.load_cert_chain(CERT, KEY)
        say(dim("  offering our self-signed client certificate (mutual-TLS test)"))

    raw = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    raw.settimeout(args.timeout)
    if scope:
        raw.setsockopt(socket.IPPROTO_IPV6, IPV6_BOUND_IF, scope)
    try:
        raw.connect((host, args.port, 0, scope))
    except OSError as e:
        say(red(f"  TCP connect failed: errno {e.errno} ({e.strerror})"))
        if e.errno == 61:  # ECONNREFUSED
            say(dim("  Nothing is listening. sharingd creates 8770 lazily — run"))
            say(dim("  `airdrop_probe.py watch` to catch the moment it appears."))
        return 1
    say(green("  TCP connected"))

    try:
        conn = ctx.wrap_socket(raw, server_hostname=None)
    except ssl.SSLError as e:
        say(red(f"  TLS handshake FAILED: {e}"))
        say(dim("  Record this verbatim. If the peer demanded a client certificate"))
        say(dim("  we could not supply, that is AirDrop's mutual-TLS wall — a"))
        say(dim("  genuine result, not a bug in this tool. Retry with --client-cert."))
        raw.close()
        return 1

    with conn:
        dump_peer_cert(conn, "listener")

        for endpoint in args.endpoints:
            hdr(f"POST {endpoint}")
            payload = {
                "SenderComputerName": "airdrop-probe-harness",
                "SenderModelName": "Mac",
            }
            body = encode_body(payload)
            req = (f"POST {endpoint} HTTP/1.1\r\n"
                   f"Content-Length: {len(body)}\r\n"
                   f"Content-Type: application/octet-stream\r\n"
                   f"Connection: keep-alive\r\n\r\n").encode("latin-1")
            say(dim(f"  ▶ POST {endpoint}  ({len(body)} byte bplist body)"))
            show_body(body, indent="      ")
            try:
                conn.sendall(req + body)
                msg = read_http_message(conn, timeout=args.timeout)
            except (ssl.SSLError, OSError) as e:
                say(red(f"  request failed: {e}"))
                break
            if not msg or not msg[0]:
                say(yellow("  peer closed the connection without responding."))
                say(dim("  A silent close after a valid request usually means the peer"))
                say(dim("  rejected us at the application layer (unknown identity)."))
                break
            start, headers, rbody = msg
            say(bold(f"  ◀ {start}"))
            for k, v in headers.items():
                say(f"      {dim(k + ':')} {v}")
            show_body(rbody, indent="      ")
    return 0


# ---------------------------------------------------------------------------
# Bonjour
# ---------------------------------------------------------------------------

def start_advertise(port):
    """Register _airdrop._tcp so a sharingd sender can find us.

    Measured caveat: dns-sd registrations were observed being browsed back on
    lo0 (index 1) and en0 (index 19) but NOT on awdl0 (index 20) on this
    machine. So this makes us discoverable over normal Wi-Fi, and may or may
    not reach AWDL. Check the interface column in `browse` output.
    """
    name = f"probe-{os.getpid()}"
    say(dim(f"  advertising {name}.{SERVICE_TYPE} on port {port}"))
    return subprocess.Popen(
        ["dns-sd", "-R", name, SERVICE_TYPE, "local", str(port), "flags=1"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def cmd_browse(args):
    hdr(f"Browsing {SERVICE_TYPE}")
    say(dim(f"  interface indices: lo0=1  en0={socket.if_nametoindex('en0')}  "
            f"awdl0={awdl_scope()}"))
    say(dim("  watch the 'if' column — index 20 means it really is over AWDL."))
    say(dim(f"  running for {args.seconds}s...\n"))
    p = subprocess.Popen(["dns-sd", "-B", SERVICE_TYPE, "local"])
    try:
        p.wait(timeout=args.seconds)
    except subprocess.TimeoutExpired:
        p.terminate()
    return 0


def cmd_advertise(args):
    hdr("Advertising as an AirDrop peer")
    p = start_advertise(args.port)
    say(green(f"  registered. Ctrl-C to stop."))
    try:
        p.wait()
    except KeyboardInterrupt:
        p.terminate()
    return 0


# ---------------------------------------------------------------------------
# Lifecycle: restart + watch
# ---------------------------------------------------------------------------

def cmd_restart(args):
    hdr("Restarting sharingd")
    before = sharingd_pid()
    say(f"  pid before   {before}")
    target = f"gui/{os.getuid()}/com.apple.sharingd"
    say(dim(f"  launchctl kickstart -k {target}"))
    # kickstart -k is the correct verb. `launchctl unload` on a System
    # LaunchAgent is blocked by SIP. No sudo needed: sharingd runs as the user.
    r = subprocess.run(["launchctl", "kickstart", "-k", target],
                       capture_output=True, text=True)
    if r.returncode != 0:
        say(red(f"  kickstart failed ({r.returncode}): {r.stderr.strip()}"))
        return 1

    for _ in range(50):
        time.sleep(0.2)
        now = sharingd_pid()
        if now and now != before:
            say(green(f"  pid after    {now}  (restarted)"))
            break
    else:
        say(yellow(f"  pid unchanged ({sharingd_pid()}) — it may have respawned fast."))

    say(dim("\n  Note: this briefly interrupts AirDrop / Handoff / Universal"))
    say(dim("  Clipboard. They re-establish on their own."))
    return 0


def cmd_watch(args):
    """Restart sharingd, then poll for the 8770 listener while streaming its log.

    This is the core experiment: it answers WHEN sharingd decides to open its
    AirDrop listener, which it does lazily rather than at startup.
    """
    if not args.no_restart:
        cmd_restart(args)

    hdr("Watching for the 8770 listener")
    say(dim("  Trigger ideas, to run in another terminal or the UI:"))
    say(dim("    dns-sd -B _airdrop._tcp          # start a browse"))
    say(dim("    open 'x-apple-finder://AirDrop'  # open the AirDrop window"))
    say(dim("    ...or share a file from another Apple device nearby."))
    say("")

    log = None
    if not args.no_log:
        pred = ('subsystem BEGINSWITH "com.apple.sharing" '
                'OR subsystem CONTAINS "AirDrop" OR process == "sharingd"')
        say(dim(f"  streaming log: {pred}\n"))
        log = subprocess.Popen(
            ["log", "stream", "--style", "compact", "--level", "info", "--predicate", pred],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)

    deadline = time.time() + args.seconds
    seen = False
    try:
        while time.time() < deadline:
            if log and log.stdout:
                # Drain any log lines without blocking the poll loop.
                while select.select([log.stdout], [], [], 0)[0]:
                    line = log.stdout.readline()
                    if not line:
                        break
                    say(dim("  log │ ") + line.rstrip())

            listeners = listener_8770()
            if listeners and not seen:
                seen = True
                say(green(bold("\n  ★ 8770 LISTENER APPEARED")))
                for line in listeners:
                    say(f"      {line}")
                say(dim(f"      awdl0 is currently {awdl_address()}"))
                say(bold("\n  Now, in another terminal:"))
                say(f"      python3 {os.path.basename(__file__)} probe --host <addr>%awdl0")
                if args.stop_on_listener:
                    break
            elif not listeners and seen:
                seen = False
                say(yellow("\n  ☆ listener went away again (it is transient)"))
            time.sleep(0.4)
    except KeyboardInterrupt:
        pass
    finally:
        if log:
            log.terminate()

    if not seen:
        say(yellow(f"\n  No listener appeared in {args.seconds}s."))
        say(dim("  That is itself a finding: DiscoverableMode=Everyone and awdl0 up"))
        say(dim("  are NOT sufficient. Something more specific triggers it."))
    return 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    p = argparse.ArgumentParser(
        description="Probe macOS sharingd's AirDrop transport (TCP 8770 / awdl0 / TLS / HTTP-1.1).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Start with:  python3 airdrop_probe.py env")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("env", help="show awdl0, sharingd and port 8770 state")
    s.set_defaults(fn=cmd_env)

    s = sub.add_parser("restart", help="restart sharingd via launchctl kickstart")
    s.set_defaults(fn=cmd_restart)

    s = sub.add_parser("watch", help="restart sharingd, then watch for its 8770 listener")
    s.add_argument("--seconds", type=int, default=120)
    s.add_argument("--no-restart", action="store_true", help="watch without restarting first")
    s.add_argument("--no-log", action="store_true", help="skip the log stream")
    s.add_argument("--stop-on-listener", action="store_true", help="exit once one appears")
    s.set_defaults(fn=cmd_watch)

    s = sub.add_parser("serve", help="be an AirDrop receiver on 8770/awdl0")
    s.add_argument("--port", type=int, default=AIRDROP_PORT)
    s.add_argument("--interface", default=AWDL_IF, help=f"{AWDL_IF} (default) or 'any'")
    s.add_argument("--timeout", type=float, default=30.0)
    s.add_argument("--advertise", action="store_true", help="also register _airdrop._tcp")
    s.add_argument("--peer-cert", choices=["ask", "skip"], default="ask",
                   help="'ask' requests+inspects the peer cert (default); "
                        "'skip' never asks, so any handshake succeeds")
    s.set_defaults(fn=cmd_serve)

    s = sub.add_parser("probe", help="be an AirDrop sender against a listener")
    s.add_argument("--host", default=None, help="peer address, e.g. 'fe80::1%%awdl0'")
    s.add_argument("--port", type=int, default=AIRDROP_PORT)
    s.add_argument("--timeout", type=float, default=10.0)
    s.add_argument("--client-cert", action="store_true", help="offer our cert (mutual TLS)")
    s.add_argument("--endpoints", nargs="*", default=["/Discover"],
                   help="default: /Discover")
    s.set_defaults(fn=cmd_probe)

    s = sub.add_parser("browse", help="browse for _airdrop._tcp peers")
    s.add_argument("--seconds", type=int, default=15)
    s.set_defaults(fn=cmd_browse)

    s = sub.add_parser("advertise", help="advertise ourselves as an AirDrop peer")
    s.add_argument("--port", type=int, default=AIRDROP_PORT)
    s.set_defaults(fn=cmd_advertise)

    args = p.parse_args()
    try:
        return args.fn(args)
    except KeyboardInterrupt:
        say("\ninterrupted")
        return 130


if __name__ == "__main__":
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    sys.exit(main())
