# Pivoting / tunneling

[← Back to the README](../../README.md)

## Stealth mode (`--stealth`)

For evasion-focused labs. Everything is much slower.

- **nmap:** the port sweep (phase 1) uses `-T2 --data-length 24` instead of `-T4 --min-rate`; enumeration
  (phase 2) and UDP (phase 3) run at `-T2`. Phases 1 and 2 add `-f` **only as root** (with `-sT` and no root,
  `-f` would make nmap abort).
- **ffuf:** 5 threads, a 0.5-1.5s delay between requests and a browser User-Agent instead of its own, which is
  recognizable in logs and WAFs.

`--proxy http://host:port` routes ffuf through a proxy (Burp, SOCKS...), with or without `--stealth`.

## Pivoting / tunnel mode (`--tunnel`)

Alias `--pivoting`/`--pivot`. For scanning through a pivot (ligolo-ng, chisel, SOCKS, Meterpreter,
WSL2+VPN...).

In a tunnel the TCP stack runs in userland and saturates easily: the default `-T4 --min-rate 5000` **floods
the relay**, and nmap marks as `filtered` ports that are open (e.g. WinRM's 5985) because their response got
lost in the tunnel.

With `--tunnel`:

- Connect scan (`-sT`).
- No `--min-rate`: without that fixed floor, nmap's congestion control slows down as soon as it detects loss.
- `--max-retries 10` (nmap's default), which recovers the lost probes, and `-T3` in phases 1 and 2.
- Banner grabbing at 4 threads (from 16), so it doesn't flood the relay.
- Full `-p-` sweep, including a DC's high dynamic RPC ports (49xxx) that a top-1000 would miss. If you just
  want the usual ones, faster, add `--top` (includes 5985).

It is much faster than `--stealth`. UDP over a tunnel is generally unreliable (many relays don't even pass it
through). Put it in `~/.palantirrc` if you always pivot.

**Don't combine it with `--jobs >1`:** the tunnel is a shared bottleneck and nmap's congestion control is
per-process, it doesn't coordinate across threads. Several scans at once saturate it and you lose ports again.
Use `--jobs 1`; palantir warns if you combine both.

## `--tunnel` doesn't route anything

It only tunes the scan. How your traffic reaches the target depends on the type of tunnel, and that changes
what works:

- **Route-based** (ligolo-ng, sshuttle, WSL2+VPN): the target network goes into your routing table (ligolo-ng
  creates an L3 TUN interface; sshuttle does transparent NAT with iptables). You run `palantir ... --tunnel`
  normally and everything goes through the pivot (nmap, banners, `nxc`, `ffuf`). No need for `proxychains`.
- **SOCKS-based** (chisel `socks`, `ssh -D`, Meterpreter `socks`): the pivot only opens a local SOCKS port
  (e.g. `127.0.0.1:1080`). You have to wrap the whole of palantir: `proxychains palantir ... --tunnel`.
  - `proxychains` intercepts libc's `connect()` (every child process inherits its `LD_PRELOAD`: nmap, Python,
    nxc...), but **only TCP via `connect()`**.
  - nmap's raw-socket scans (SYN, UDP, ICMP) bypass it and either fail or come back filtered. That is why
    `--tunnel` forces `-sT`.
  - Without `proxychains`, only `ffuf` (with `--proxy socks5://127.0.0.1:1080`) would go through the pivot;
    everything else would leave through your direct interface and never reach the target.

An `ssh -L` (it forwards **one** port) is no good for general scanning: point palantir at that port with
`--port`.

What survives each tunnel type:

| | ligolo-ng (L3 TUN) | sshuttle (NAT) | chisel/ssh -D/proxychains (SOCKS) |
|---|---|---|---|
| **How you run palantir** | normally (there's a route) | normally (there's a route) | `proxychains palantir ...` |
| **`-sT` connect scan** | ✅ (the only one that makes sense) | ✅ | ✅ |
| **SYN `-sS` / stealth** | ❌ (the agent runs unprivileged → it ends up being a `connect()` anyway, no stealth) | ❌ | ❌ |
| **Ping sweep `-sn` (phase 0)** | ⚠️ may run but gives **false positives** (known invalid-ACK bug) | ❌ no ICMP | ❌ ICMP doesn't cross SOCKS |
| **UDP (`--udp`)** | ⚠️ sometimes (the agent relays the datagram) | ❌ DNS only | ❌ SOCKS almost never does UDP-ASSOCIATE |
| **`--source-port`** | ✅ (a real packet leaves from your host) | ❌ NAT rewrites the source | ❌ decided by the proxy, not nmap |

That is why `--tunnel`:

- **turns off phase 0**: on a CIDR, an `-sn` that said "everyone's dead" would abort the run before scanning
  anything;
- **warns** if you also pass `--source-port`, which doesn't survive a SOCKS hop.

## How long it takes

Through a tunnel, `-sT -p- --max-retries 10` with no `--min-rate` is **slow** (not flooding the relay means
not losing ports).

- Phase 1 (`-p-`, 65535 ports) against one host over ligolo-ng: ~6-7 min.
- Over SOCKS/proxychains it is even slower (every `connect()` pays the pivot's RTT).
- The other phases run over the few ports found, so they are fast.
- If you don't need all 65535: `--top` (top-1000, ~1 min) or `--port N` if you already know which one.

## Source port (`--source-port PORT`)

For firewalls that trust a specific port (the classic one is 53/DNS). It applies to the nmap scans and to the
banner grabbing: the connection that grabs the banner has to leave from that port too, like `nc -p 53` or
`ncat --source-port 53`. Ports <1024 need root.

## Several targets in parallel (`--jobs N`)

By default targets are scanned one at a time; with `--jobs N` up to N run at once (useful for a `/24` or a
large list).

- Each target runs in its own thread, with its own `report.html` and `commands.log`, and its lines are tagged
  `[ip]`.
- With `--jobs >1` there are no prompts: the `/etc/hosts` line is left for you to add.
- Live nmap/ffuf output interleaves: to review each target, use its report.

## What it leaves when it finishes

After any scan (unless `--no-html`) palantir also updates
`<outdir>/index.html`: a table linking to each target's `report.html`, its ports and findings by
severity, and whether any failed (with its `error.log`). No need to open folder after folder.

Each row shows the IP and, in parentheses, the hostname if you gave it (`--targets`/CLI) or if the scan
discovered it (SMB/LDAP/DNS/certificate).

Also:

- a sorted ANSI table;
- a **★ highlighted findings** block;
- a per-protocol footprinting summary with ✓/· per command;
- a suggested `/etc/hosts` line;
- everything saved under `~/htb/<ip>/`: `nmap/` (with `-oA`), `web/` (ffuf's JSON), `report.html`,
  `report.md`, `findings.json`, `commands.log` and, if a target fails, `error.log` with the traceback.
