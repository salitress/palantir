# Pivoting / tunneling

[← Back to the README](../../README.md)

**Stealth mode** (`--stealth`, for evasion-focused labs) — nmap gets more cautious (`-T2` instead of `-T4 --min-rate`, more fragmentation): the port sweep (phase 1) runs `-T2 --data-length 24` and enumeration (phase 2) runs `-T2`, both with `-f` **only as root** (with `-sT` and no root, `-f` would make nmap abort), and UDP (phase 3) runs `-T2`. ffuf drops to 5 threads, adds a 0.5-1.5s delay between requests and swaps its default User-Agent (a recognizable signature in logs/WAFs) for a regular browser one.

Everything is deliberately much slower. `--proxy http://host:port` routes ffuf through a proxy (Burp, SOCKS...), with or without `--stealth`.

**Pivoting / tunnel mode** (`--tunnel`, alias `--pivoting`/`--pivot`) — for scanning through a pivot (ligolo-ng, chisel, SOCKS, Meterpreter, WSL2+VPN...). Through a tunnel the TCP stack runs in userland and saturates easily: the default `-T4 --min-rate 5000` **floods the relay**, and nmap marks as `filtered` ports that are actually **open** but whose responses got lost in the tunnel (a real case: a direct `nmap -sT` found both 3389 **and** 5985/WinRM, but palantir only saw 3389 — 5985 got lost).

`--tunnel` forces connect scan (`-sT`) and changes the timing: **drops `--min-rate`** (without that fixed floor, nmap's own congestion control slows down on its own the moment it detects loss — exactly what the fixed `--min-rate` used to prevent) and uses **`--max-retries 10`** (nmap's default, the one that actually recovers those probes — the plain `nmap -sT` that DID find 5985 used it; dropping it to 3, like the flag's first version did, was exactly the wrong move).

**Keeps the full `-p-` sweep**: confirmed live that `nmap -sT -p-` over ligolo-ng finds both 3389 **and** 5985, including a DC's high dynamic RPC ports (49xxx) that a top-1000 scan would miss. If you just want the usual ports fast, add **`--top`** (top-1000, includes 5985). Much faster than `--stealth`.

UDP over a tunnel is generally unreliable (many relays don't even pass it through). Put it in `~/.palantirrc` if you always pivot. **Don't combine it with `--jobs >1`**: the tunnel is a shared bottleneck, and scanning several targets through it at once saturates it (nmap's congestion control is per-process, it doesn't coordinate across threads) → you lose ports again, exactly what `--tunnel` exists to avoid. Through a pivot, use `--jobs 1` (sequential); palantir warns if you combine both.

**`--tunnel` ONLY tunes the scan, it does NOT route anything.** How your traffic actually reaches the target depends on the tunnel's **type**, and that changes what works and what doesn't:

- **Route-based** (ligolo-ng, sshuttle, WSL2+VPN): the pivot puts the target network into your **routing table** (ligolo-ng creates an **L3 TUN** interface; sshuttle does **transparent NAT** via iptables). You run `palantir ... --tunnel` **normally** and the OS routes EVERYTHING through the pivot: nmap, the banner grabbing, `nxc`, `ffuf`, all of it. No need for `proxychains`.

- **SOCKS-based** (chisel `socks`, `ssh -D`, Meterpreter `socks`): the pivot only opens a local **SOCKS port** (e.g. `127.0.0.1:1080`). For palantir to use it you have to **wrap the whole thing**: `proxychains palantir ... --tunnel`. `proxychains` intercepts libc's `connect()` (its `LD_PRELOAD` is inherited by every child process: nmap, Python, nxc...), **but only TCP via `connect()`** — nmap's raw-socket scans (SYN, UDP, ICMP) **bypass it** and either fail or get filtered, which is why `--tunnel` forces `-sT`.

  If you DON'T wrap it with `proxychains`, only `ffuf` (with `--proxy socks5://127.0.0.1:1080`) would go through the pivot; everything else would go out your direct interface and never reach the target.

What survives each tunnel type:

| | ligolo-ng (L3 TUN) | sshuttle (NAT) | chisel/ssh -D/proxychains (SOCKS) |
|---|---|---|---|
| **How you run palantir** | normally (there's a route) | normally (there's a route) | `proxychains palantir ...` |
| **`-sT` connect scan** | ✅ (the only one that makes sense) | ✅ | ✅ |
| **SYN `-sS` / stealth** | ❌ (the agent runs unprivileged → it ends up being a `connect()` anyway, no stealth) | ❌ | ❌ |
| **Ping sweep `-sn` (phase 0)** | ⚠️ may run but gives **false positives** (known invalid-ACK bug) | ❌ no ICMP | ❌ ICMP doesn't cross SOCKS |
| **UDP (`--udp`)** | ⚠️ sometimes (the agent relays the datagram) | ❌ DNS only | ❌ SOCKS almost never does UDP-ASSOCIATE |
| **`--source-port`** | ✅ (a real packet leaves from your host) | ❌ NAT rewrites the source | ❌ decided by the proxy, not nmap |

That's why `--tunnel` **disables phase 0 on its own** (on a CIDR, an `-sn` that reports "everyone's dead" would abort the whole run before it actually scans anything) and **warns** if you combine `--source-port` (it doesn't survive a SOCKS hop). An `ssh -L` (forwarding **one** port) isn't a general scanning path: point palantir at that port with `--port` instead.

**How long it takes.** Through a tunnel, `-sT -p- --max-retries 10` with no `--min-rate` is **deliberately slow** (not flooding the relay = not losing ports). Measured live: **~6-7 min for phase 1** (`-p-`, 65535 ports) against ONE host over ligolo-ng; over a SOCKS/proxychains setup it's even slower (every `connect()` pays the pivot's RTT).

The rest of the phases run over the few ports already found, so they're fast. If you don't need all 65535 ports: **`--top`** (top-1000, ~1 min, includes 5985) or **`--port N`** if you already know which one. `--tunnel` also drops banner grabbing to 4 threads (from 16) so it doesn't flood the relay.

**Source port** (`--source-port PORT`) — for firewalls that trust a specific port (the classic one is 53/DNS). Applies to both the nmap scans **and** the manual banner grabbing: the trick doesn't just need the scan to use that port, the real connection used to grab the banner has to leave from it too, same as `nc -p 53`/`ncat --source-port 53`. Ports <1024 need root.

**Several targets in parallel** (`--jobs N`) — by default targets are scanned one at a time; with `--jobs N` up to N run at once (useful for a `/24` or a large list). Each target runs in its own thread, with its own `report.html`/`commands.log`, and its output lines get tagged `[ip]`; with `--jobs>1` there are no interactive prompts (the `/etc/hosts` suggestion is just left for you to add by hand).

Live nmap/ffuf output from several targets interleaves — for a calm review of each one, use its report. With more than one target in the run (either via `--jobs N` or a `--targets` file with several lines), an extra **`<outdir>/index.html`** gets written: a table linking to each target's `report.html`, its ports/findings by severity, and whether any of them failed (with its `error.log` handy) — so you don't have to open folder after folder for several machines.

Each row shows the IP and, in parentheses, the **hostname** if it was given via `--targets`/CLI or if the scan itself discovered it (SMB/LDAP/DNS/certificate) — you don't have to have passed it by hand.

Also: a sorted ANSI table, a **★ highlighted findings** block, a per-protocol footprinting summary with ✓/· per command, a suggested `/etc/hosts` line, and everything saved under `~/htb/<ip>/` (`nmap/` with `-oA`, `web/` with ffuf's JSON output, `report.html`, `report.md`, `findings.json`, `commands.log` and, if a target fails, `error.log` with the traceback).
