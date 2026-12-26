# Notes

[← Back to the README](../../README.md)

- Every target is resolved/validated (IP, CIDR, range or hostname) before being handed to nmap (avoids traversal/option injection). The list gets **deduplicated by `(ip, name)`**, not by bare IP: two different hostnames that resolve to the same IP (e.g. behind a CDN) are **both** scanned. **Multi-target**: by default **sequential** (one at a time, clean output and prompts); with **`--jobs N`**, up to N **in parallel** (one thread per target, `[ip]`-tagged output, no prompts).

  Results normally go to `<outdir>/<ip>/`; if **several targets in the same run share an IP** (the case above), the named ones get namespaced to `<outdir>/<ip>_<hostname>/` so they don't clobber each other — the normal case (one target per IP) still uses plain `<outdir>/<ip>/`. **The real folder never gets renamed** (that would break `--resume`): as soon as its own hostname is discovered (e.g. `file01.nexura.htb`), palantir additionally creates a **convenience symlink** `<outdir>/<hostname> -> <outdir>/<ip>/` so you can `cd` by name if you prefer — never for the bare base domain (`nexura.htb`), which every box in the same AD domain shares and would clobber.

- **Tool check (pre-flight):** before touching the target, if tools **needed by your flags** are missing, it warns once (listing what would be skipped, and WHERE each one would be installed/downloaded from) and lets you choose: **[i]nstall**, **[c]ontinue** without them (those services just get skipped, the rest of the scan runs the same), or **[a]bort**.

  In a non-interactive shell it continues without asking. `--install-missing` installs without asking; `--no-preflight` only lists what's missing and carries on. `[i]nstall` covers two paths: `apt` for what's in the repos (nmap, nxc, seclists...), and automatic download/install for what isn't — `pip`/`pipx` (certipy, creds, adidnsdump, bloodyAD) or a GitHub download: a pinned version checked by SHA-256 for the binaries (kerbrute, crt.sh, brutespray), and the wordlists (jsmith.txt) — always showing the exact source (URL or package) BEFORE asking, never after.

  If a download fails (or even raises an exception), it warns with the reason and the rest of the check continues the same — it never crashes the scan. Whatever isn't automated with confidence stays manual instructions, same as before: `droopescan` (a PyPI package, not in apt) and `mongosh` (installing via npm would need sudo without privilege, but under sudo root's restricted PATH probably doesn't see an npm installed via nvm — and even if it installed fine, nothing in the file knows how to find it afterward: unlike certipy/kerbrute, `mongosh` has no resolver with a `.local/bin` fallback).

- **Does everything recommended by default:** just `sudo ./palantir.py <ip>` already runs scan + vuln scripts (detection only) + deep footprint + **default credentials (phase 5c)** + searchsploit + fuzzing + UDP (if root). It prints the *active phases* on startup. To go lighter, disable with `--no-aggressive`, `--no-udp`, `--no-creds`, `--no-fuzz`, etc. `--default-creds` does the opposite: ONLY default credentials.

- Footprinting is **read-only and default-credentials-only** (anonymous/null/guest/`Administrator`/`sa`, all with no password): **a single attempt per account** to catch misconfigurations — not brute force, not password spraying, and never a write to the target. Validating username/password lists always stays a **manual suggestion** in the report, never executed.

  The **one deliberate exception** is `--user-list`/`-U` + `--pass-list`/`-P` together (phase 5d): that really does cross both lists — you ask for it explicitly, with your own files, and with large lists palantir warns about lockout risk and asks you to confirm before starting. The **other** one, **only with `--no-oscp-safe`**, is the automatic credential dump (SAM/LSA/lsass…, also phase 5d) once a credential **you** provided (`--user`/`-U`/`--creds-file`) returns `(Pwn3d!)` over SMB. Use only against authorized targets (HTB/CPTS labs, engagements with permission).

- **Phase 2 can "lose" a port phase 1 found open** — they're two separate nmap runs, and phase 2 **replaces** phase 1's port list, it doesn't merge with it: if the target flaps between the two (rate limiting after two back-to-back 65535-port sweeps, a stateful firewall...) and a port no longer shows "open" on the re-scan, it silently drops out of the rest of the recon.

  If this happens, palantir explicitly warns which port(s) disappeared and why, with the command to check by hand — **`--resume` won't help here**, it would just reuse that same already-"filtered" XML.

- **Educational mode:** every command is printed with its *why* (a `↳ why:` line on screen and in the HTML), so the report doubles as a learning aid for why each thing runs.

- **`~/.palantirrc` config:** if it exists, its lines are treated as default flags (one or more per line, `#` comments) and get prepended to the CLI ones → a value given on the command line wins. A `#` inside quotes or glued to a word (`-p Pa#ss`) is literal, not a comment. If the file can't be read in full (unclosed quotes, not UTF-8), palantir stops and names the line instead of scanning without some of your flags. Under `sudo` it reads the real user's file. Example: a line with `--profile big --no-udp` and you always scan with that profile without repeating it.

- **`--resume`:** reuses the `*.xml` files already in `<outdir>/<ip>/nmap/` instead of rescanning (if the XML isn't there, it scans normally). **On top of that**, if the detected ports/services are EXACTLY the same as in the previous run's `findings.json` (and no nmap run had to actually rescan), it **doesn't repeat** footprinting (phase 5, incl. `whois`/`crt.sh`)/searchsploit (5b)/default credentials (5c) — reuses them from the previous run and says so on screen.

  **Provided credentials** (phase 5d, `-u/-p/-H/-U/-P`) are the exception: they never get skipped, they're exactly what you usually want to re-run with `--resume` after finding a new credential. If you changed flags that affect the footprint (`--nikto`/`--nuclei`/`--cms-scan`/`--crawl`, which need a fresh `whatweb`) or the ports don't match, it reruns those phases anyway — it's a shortcut, never at the cost of showing stale data. A web scanner that finished with the same command is reused (`web/<tool>_<port>.log.done`); a partial one runs again.

- **Forgetting `--resume` on a folder that already has a scan:** if `<outdir>/<ip>/findings.json` already exists from a previous run and this run does **not** have `--resume`, palantir warns loudly **before** nmap touches anything — overwriting starts with nmap's own XML, well before any report gets rewritten, so a `Ctrl-C` once you notice is already too late (operator-reported, twice in a row: "I forget `--resume` and it wipes everything").

  From a terminal it asks for explicit confirmation (default: abort); non-interactive runs (no TTY, or `--jobs`) just get the warning and continue, same as every other confirmation prompt in palantir.

- `searchsploit` is an **offline** query against a local exploit-db copy: it never downloads or runs anything. Version-based matching gives false positives — **verify every EDB-ID by hand** (`searchsploit -x EDB-ID` to read it, `-m EDB-ID` to copy it).

- If run with `sudo`, ownership of `~/htb/<ip>/` gets handed back to the real user (`SUDO_UID`): the **folders** right as they're created (so you can delete/read their contents even if you Ctrl-C), and the **files** (nmap, logs, reports) once it's done — so you can edit reports without `sudo`.

- **Correct `Host:` header behind a WAF/CDN with SNI** (Cloudflare, Cloudfront...): the whole web pipeline (`whatweb`, `wafw00f`, the `.git`/`.env`/etc. checks, nikto, wpscan, joomscan, katana, ffuf and the `http-*` NSE scripts) uses the target's **real hostname**, not the bare IP — hitting the IP without the right Host gives a generic 403/block for EVERYTHING and the recon comes back "clean" by mistake. If the target was given as a bare IP (no known hostname), it still uses the IP like before.

- If you suspect vhost fuzzing is hiding a hit (a known `-ac` bug in ffuf, issue #387), rerun by hand with `-fs <default response size>`.

- **Recursion:** ffuf goes into the directories it finds on its own, up to 3 levels (`-recursion -recursion-depth 3`), except under `--stealth`.

- **OSCP use**: palantir is **OSCP-safe by default** — it enumerates, but doesn't auto-exploit or harvest credentials: it leaves out the dump after a `(Pwn3d!)`, the `krbtgt` DCSync, the exploiting NSE scripts and the Zerologon check (you get the finding and the command). **`--no-oscp-safe`** turns them back on. The other flags to watch are **`--nuclei`**, **`--lfi`** and **`--odat-brute`** (all three opt-in, off by default): `--nuclei` can run the full PoC of some templates; `--lfi` is the only crawl probe that sends a payload (`?param=/etc/passwd`) — without it, LFI candidates are only listed as NOT checked; `--odat-brute` tries Oracle's full default-account list with `odat passwordguesser`. See [exam use](exam.md).

  What IS an active escalation (requesting/forging a certificate, impersonating with `noPac.py`, a full NTDS dump) is always left as a manual suggestion, never run on its own, not even with `--no-oscp-safe` — see [CHANGELOG.md](../../CHANGELOG.md).
