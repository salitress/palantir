# Notes

[← Back to the README](../../README.md)

## Targets and results

- Every target (IP, CIDR, range or hostname) is resolved and validated before it is handed to nmap, to avoid
  path traversal and option injection.
- The list is deduplicated by `(ip, name)`, not by bare IP: two hostnames that resolve to the same IP (e.g.
  behind a CDN) are both scanned.
- By default they run one at a time (clean output and prompts). With `--jobs N`, up to N in parallel: one
  thread per target, `[ip]` tag and no prompts.
- Results go to `<outdir>/<ip>/`. If several targets in the same run share an IP, the named ones go to
  `<outdir>/<ip>_<hostname>/` so they don't clobber each other.
- The real folder is never renamed (that would break `--resume`). When it discovers the target's hostname
  (e.g. `file01.nexura.htb`), palantir also creates the link `<outdir>/<hostname>` to that folder, so you can
  get in by name. Never for the base domain (`nexura.htb`), which every machine in the domain shares.
- Under `sudo`, `~/htb/<ip>/` is handed back to the real user (`SUDO_UID`): folders as they are created (you
  can read or delete them even if you Ctrl-C) and files when it finishes (you can edit reports without
  `sudo`).

## Tool check

Before touching the target, if tools your flags need are missing, it warns once (what would be skipped and
where each one would come from) and lets you choose:

- **[i]nstall**
- **[c]ontinue** without them (those services are skipped and the rest runs the same)
- **[a]bort**

With no terminal it continues without asking. `--install-missing` installs without asking; `--no-preflight`
only lists what is missing and carries on.

To install it uses `apt` for what is in the repos. The rest comes from `pip`/`pipx` (certipy, creds,
adidnsdump, bloodyAD) or GitHub: the binaries (kerbrute, crt.sh, brutespray) at a pinned version checked by
SHA-256, and the wordlists (jsmith.txt). The source (URL or package) is shown before asking.

If a download fails, it warns with the reason and carries on: it never crashes the scan. `droopescan` and
`mongosh` are installed by hand, because they are not in apt and there is no reliable way to automate them.

## Configuration (`~/.palantirrc`)

- If it exists, its lines are default flags (one or more per line, `#` comments) and are prepended to the
  command-line ones: a value given on the command line wins (a switch set in the
  file with no opposite flag, such as `--stealth`, can't be turned off from the command line).
- A `#` inside quotes or glued to a word (`-p Pa#ss`) is literal, not a comment.
- If the file can't be read in full (unclosed quotes, not UTF-8), palantir stops and names the line instead of
  scanning without some of your flags.
- Under `sudo` it reads the real user's file.
- Example: with a line `--profile big --no-udp` you always scan with that profile.

## What it does by default

- Just `sudo ./palantir.py <ip>` already runs the scan, vuln scripts (detection only), deep footprinting,
  default credentials (phase 5c), searchsploit, fuzzing and UDP (if root). It prints the active phases on
  startup.
- To go lighter: `--no-aggressive`, `--no-udp`, `--no-creds`, `--no-fuzz`, etc. `--default-creds` does the
  opposite: only default credentials.
- Footprinting is **read-only and default-credentials-only** (anonymous, null, guest, `Administrator`,
  `sa`…): **one attempt per user:password pair** (some services get several passwords for the same
  user), with no brute force, no password spraying and no writes to the
  target. Validating username and password lists stays a manual suggestion.
- There are two exceptions:
  - `--user-list`/`-U` and `--pass-list`/`-P` together: they cross both lists (spraying). You ask for it with
    your own files, and with large lists it warns about the lockout risk and asks you to confirm.
  - Only with `--no-oscp-safe`, the automatic credential dump (SAM/LSA/lsass…) when a credential you provided
    (`--user`/`-U`/`--creds-file`) returns `(Pwn3d!)` over SMB.
- Use it only against authorized targets (HTB/CPTS labs, engagements with permission).

## Resuming and not overwriting scans

`--resume` reuses the `*.xml` files in `<outdir>/<ip>/nmap/` instead of rescanning (if the XML isn't there, it
scans normally).

- If the ports (number and protocol) are exactly the same as in the previous `findings.json` (and no nmap had to rescan), it
  doesn't repeat footprinting (phase 5, including `whois`/`crt.sh`), searchsploit (5b) or default credentials
  (5c): it reuses them and says so.
- Credentials you provide (phase 5d, `-u/-p/-H/-U/-P`) are never skipped.
- If you add `--nikto`/`--nuclei`/`--cms-scan`/`--crawl` (they need a fresh `whatweb`) or the ports don't
  match, those phases run again.
- A web scanner that finished with the same command is reused (`web/<tool>_<port>.log.done`); a partial one
  runs again.

If you forget `--resume` on a folder that already has a scan, palantir warns **before** nmap overwrites
anything. The nmap XML is the first thing to be overwritten, so a Ctrl-C once you notice is already too late.
From a terminal it asks for confirmation (by default it aborts that target); with no terminal or with `--jobs`
it only warns and carries on.

## Other details

- **Phase 2 can "lose" a port** that phase 1 saw. They are two separate nmap runs and the second one wins: if
  the target fails between them (rate limiting after two full sweeps in a row, a stateful firewall), the port
  drops out of the rest of the recon. palantir says which ones, with the command to check them by hand.
  `--resume` doesn't help there: it would reuse the same XML.
- **Educational mode:** every command is printed with its *why*, on screen and in the HTML.
- `searchsploit` is an offline query: it never downloads or runs anything. Matching by version gives false
  positives: verify every `EDB-ID` by hand (`searchsploit -x EDB-ID` to read it, `-m EDB-ID` to copy it).
- **Correct `Host:` header behind a WAF/CDN with SNI** (Cloudflare, CloudFront…): all the web work (`whatweb`,
  `wafw00f`, the `.git`/`.env` checks, nikto, wpscan, joomscan, katana, ffuf and the `http-*` NSE scripts)
  uses the real hostname, not the bare IP. Without the right `Host` the WAF blocks everything (403) and the
  recon comes back "clean" by mistake. If you gave only the IP (no known hostname), it uses the IP.
- If you suspect vhost fuzzing is hiding a result (a known `-ac` bug in ffuf), rerun by hand with
  `-fs <default response size>`.
- **Recursion:** ffuf goes into the directories it finds on its own, up to 3 levels
  (`-recursion -recursion-depth 3`), except under `--stealth`.

## OSCP use

palantir is **OSCP-safe by default**: it enumerates, but doesn't auto-exploit or harvest credentials. It
leaves out the dump after a `(Pwn3d!)`, the `krbtgt` DCSync, the exploiting NSE scripts and the Zerologon
check (you get the finding and the command). `--no-oscp-safe` turns them back on.

The other flags to watch, all three opt-in and off by default:

- `--nuclei` can run the full PoC of some templates.
- `--lfi` is the only crawl probe that sends a payload (`?param=/etc/passwd`). Without it, LFI candidates are
  only listed as NOT checked.
- `--odat-brute` tries Oracle's full default-account list with `odat passwordguesser`.

See [exam use](exam.md).

Active escalations (requesting or forging a certificate, impersonating with `noPac.py`, a full NTDS dump) are
always left as manual suggestions: they never run on their own, not even with `--no-oscp-safe`. See
[CHANGELOG.md](../../CHANGELOG.md).
