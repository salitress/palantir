# Flags

[← Back to the README](../../README.md)

## Targets

| Flag | What it does |
|---|---|
| `target` | IP, CIDR (`10.10.10.0/24`), range (`10.10.10.1-20`), hostname, or several separated by commas (space-separated only inside quotes: `'10.10.10.5 10.10.10.6'`). |
| `--targets FILE` | File with targets (one per line; `#` comments). |
| `--add-hosts` / `--no-add-hosts` | Add (without asking / never) discovered domains to `/etc/hosts`. Asks by default. Names pointing at another machine are left out. |
| `--no-sweep` | Disables **phase 0** (the `nmap -sn` ping sweep over CIDRs/ranges that prunes dead hosts before sweeping them one by one). Use it if targets block ICMP. **ON by default except under `--tunnel`**, where it disables itself (see `--tunnel`). |
| `--jobs N` / `-j` | Targets to scan **in parallel** (default `1` = sequential). For a `/24` or a large list. Each target in its own thread, with its own `report.html`/`commands.log`, `[ip]`-tagged lines, no interactive prompts. [more](#--jobs) |

## Scanning

| Flag | What it does |
|---|---|
| `--top` | Top-1000 ports only in phase 1 (faster). |
| `--aggressive` / `--no-aggressive` | A 2nd nmap run with `vuln`/backdoor scripts (detection only; see `--no-oscp-safe`) **and** deep footprinting (`enum4linux-ng`, `onesixtyone`). **ON by default**; `--no-aggressive` disables it (faster/quieter). |
| `--no-oscp-safe` | Turns off **OSCP-safe** mode (on by default) and goes back to doing automatically: the credential dump after a `(Pwn3d!)` over SMB (`--sam`, `--lsa`, `-M lsassy`, `-M iis` and the loot/posture batches); the `krbtgt` DCSync; the NSE scripts that exploit (`http-shellshock`, `http-vuln-cve2017-5638`, `http-put`, `ftp-vsftpd-backdoor`, `ftp-proftpd-backdoor`, `ssl-heartbleed`); the Zerologon check; and the probe write of `nxc smb --shares` (NetExec 1.5.x). See [exam use](exam.md). |
| `--udp` / `--no-udp` | UDP sweep of the key ports (SNMP, IPMI...). **ON by default as root**; `--no-udp` disables it. |
| `--stealth` | nmap `-T2 -f`; ffuf with fewer threads, a delay, and a normal UA. Much slower. |
| `--source-port PORT` | Source port for nmap and the manual banner grabbing (port-based evasion like `53`/DNS). |
| `--tcp-connect` (`--connect`) | Forces connect scan (nmap `-sT`) even as root, instead of the default SYN (`-sS`). For WSL2 mirrored networking + a VPN, where raw SYN packets get dropped in the tunnel (nmap sees "host up" with 0 ports). Without this, palantir already retries with `-sT` on its own if the SYN scan finds nothing. |
| `--tunnel` (`--pivoting`, `--pivot`) | Tunes the scan for **pivoting/tunneling** (ligolo-ng, chisel, sshuttle, `ssh -D`, SOCKS/proxychains, Meterpreter, WSL2+VPN...). [more](#--tunnel) |
| `--resume` | Reuses the nmap XML, the directory fuzzing that already finished and, if ports/services didn't change, the footprint/searchsploit/default-creds results from the previous `findings.json`. Credentials you provide (`-u/-p/-H/-U/-P`) are always tried. [more](#--resume) |
| `--port PORTS` | Restricts the ENTIRE scan to these ports (comma-separated: `80,443,38490`) instead of `-p-`/`--top-ports` — for when you already know the port (e.g. HTB Academy labs). Ignores `--top`. No short alias on purpose (not to be confused with `--pass`'s `-p`). |
| `--min-rate N` | Minimum nmap packets/second (default `5000`). Higher = faster and noisier. **Ignored with `--stealth` and with `--tunnel`** (through a pivot, a fixed rate is exactly what loses ports). |
| `--no-scripts` / `--no-banner` / `--no-footprint` / `--no-searchsploit` / `--no-fuzz` / `--no-html` | Skip that phase. `--no-html` drops every report, not just the HTML: `report.html`, `report.md`, `findings.json` and the targets index — so a later `--resume` has no `findings.json` to reuse phases from. |

## Web

| Flag | What it does |
|---|---|
| `--proxy URL` | Proxy for ffuf (`http://host:port` or `socks5://host:port`). |
| `--profile quick\|medium\|big` | Wordlist set (default `big`, uses several; `medium` brings a single, faster one). All three also add `dirb/big.txt`, unless `--no-big-wordlist`. |
| `-w L [L ...]` / `--wordlist` | Explicit wordlists (overrides `--profile`). |
| `--no-big-wordlist` | Don't add `dirb/big.txt` (~20k lines) on top of whatever `--profile`/`-w` picked — it's otherwise always added regardless of profile. For real (non-lab) targets where every extra port multiplies the time. |
| `--fuzz-budget MIN` | Total ffuf time budget **per web port**, in minutes (min. 1). Default: 3× each list's own `-maxtime` cap (30 min normal · 60 min with `--tunnel` · 90 min with `--stealth`). [more](#--fuzz-budget) |
| `--ext .php,.txt` | Force extensions (otherwise guessed from the server). |
| `--vhost DOMAIN` | Forces vhost fuzzing **and** DNS AXFR/WHOIS/crt.sh (otherwise the domain is auto-discovered). No effect on phase 7 if you also pass `--vhost-names` (only still used for AXFR/WHOIS). |
| `--vhost-names LIST` | Vhosts you ALREADY KNOW, comma-separated (e.g. `app.x.local,dev.x.local`). Skips phase 7's dictionary fuzzing and goes straight to confirming/fingerprinting each one. |
| `--vhost-wordlist FILE` | Subdomain wordlist for vhost fuzzing (phase 7) and for DNS subdomain fuzzing (phase 5). Default: seclists' subdomain list. |
| `--no-vhost-fuzz` | Skips guessing **names**: vhosts (phase 7) and DNS subdomains (phase 5). Keeps phase 6 (directory fuzzing). For bug-bounty scopes where hostnames are explicitly listed and the rest of the subdomains (`*.domain.com`) are out of scope. |
| `--nikto` | Actually runs `nikto` against every web service (phase 5e, in the background), not just suggests it. Without its default-password guessing or its PUT/DELETE test, which stay as suggestions. OFF by default: slow (several minutes per service) and noisy. |
| `--cms-scan` | If `whatweb` detected WordPress/Joomla/Drupal (or `ffuf` found one under a directory), runs `wpscan`/`joomscan`/`droopescan` (plugins/themes/users/vulns, config backups and DB dumps on WordPress). OFF by default: just as slow/noisy as `--nikto`. |
| `--crawl` | Real crawling with `katana`: real links/JS/forms (not guessed). Capped (`-d 3`, max 60 pages). Runs in the background once ffuf is done with that port, over the root and the directories it discovered. OFF by default. |
| `--nuclei` | Runs `nuclei` (ProjectDiscovery) against every web service: CVE/exposure/misconfig templates, filtered to `low+` severity (runs in the background once ffuf is done with that port, over the root and the directories it discovered). [more](#--nuclei) |
| `--web-sequential` | Runs those four one at a time and **after** fuzzing, instead of up to 3 at once in the background. For a fragile target. `--stealth` and `--tunnel` already do this. [more](#--web-sequential) |
| `--lfi` | **Opt-in.** Actually tests the **LFI/path-traversal** candidates `--crawl` finds inside a `.js` (e.g. `index.php?referer=`): sends `?param=/etc/passwd` and, if confirmed with the REAL `/etc/passwd` signature, reads `php.ini` via `php://filter` and classifies the RCE branch. It's the **only** crawl probe that sends an exploitation payload (everything else is read-only) — OFF by default so palantir stays OSCP-safe. Without `--lfi` those parameters are listed as a **NOT-checked candidate** with the ready `curl`. Needs `--crawl`. |

## Credentials

| Flag | What it does |
|---|---|
| `--user USER` / `-u` | Phase 5d: username to reuse against every `nxc`-detected service. Combines with `--pass` (or with `--pass-list`/`-P`). |
| `--pass PASS` / `-p` | Phase 5d: password for `--user` (omit it to try an empty one). |
| `--hash NTLM` / `-H` | Phase 5d: **pass-the-hash** — an NTLM hash (`NTHASH` or `LMHASH:NTHASH`) instead of a password (`nxc -H`). Used with `--user`/`-u` (or `--user-list`/`-U`) against every NTLM service (SMB/WinRM/RDP/WMI/MSSQL/LDAP); with `--local-auth` for a local account. [more](#--hash) |
| `--user-list FILE` / `-U` | Phase 5d: a file with one username per line (`#` comments). With `--pass-list`/`-P` at the same time, **crosses** both lists (every combination) — that's already real spraying, not the one-attempt-per-account rest of phase 5d; with large lists it checks the lockout policy if it can and asks you to confirm. |
| `--pass-list FILE` / `-P` | Phase 5d: a file with one password per line (`#` comments). See `--user-list`. |
| `--no-bruteforce` | With both `-U` **and** `-P`: pairs them line by line instead of crossing — N pairs instead of N×M. `-U list.txt -P list.txt --no-bruteforce` tries every user with their own name as the password. |
| `--creds-file FILE` | Phase 5d: a `user:password` file (one per line, `#` comments) — explicit pairs, **never** crossed. Combine with `--resume`. |
| `--local-auth` | Phase 5d: adds `--local-auth` to `nxc` (SMB/WinRM/RDP/WMI/MSSQL/LDAP; **not** SSH/FTP/VNC, which don't have that distinction). [more](#--local-auth) |
| `--hide-secrets` / `--hide-passwords` | Masks with `***` the password/hash **you provided** in the command previews of the report (terminal + HTML/MD/JSON). Shown in clear by default, for direct copy-paste; use it when the report is going to be shared. Valid credentials palantir **discovers** are still shown in clear — they're loot, not your input. |
| `--default-creds` (`--creds`) | **Only** verified default credentials across every service; skips footprinting, searchsploit, fuzzing and `--aggressive`'s vuln scripts. Incompatible with `--no-creds`. What you ask for explicitly still runs on top: credentials passed with `-u/-p/-H/-U/-P` (phase 5d), `--cve` and `--spray`. |
| `--no-creds` | Don't try default credentials (skips phase 5c). |
| `--odat-brute` | **Opt-in.** Oracle (phase 5c): tries the default accounts/passwords with `odat passwordguesser` against each discovered SID (odat's full list, ~550 accounts per SID, up to 3 SIDs). OFF by default: though these are factory credentials, it's far noisier/slower (up to 500 s/SID) than the rest of phase 5c. **SID discovery** (`odat sidguesser`) still always runs; without `--odat-brute` the command is left as a suggestion marked NOT tried. With `--resume` it forces phase 5c to re-run. |

## SMB and Active Directory

| Flag | What it does |
|---|---|
| `-D DOMAIN` / `--domain` | Alias of `--vhost` meant for DNS-only/AD boxes: sets the domain for the apex AXFR + subzone brute, WHOIS and crt.sh (and vhost fuzzing if there's a web port). [more](#-d) |
| `--snmp-wordlist FILE` | Community-string wordlist for the SNMP brute force with `onesixtyone` (on by default; not with `--no-aggressive`. Default: seclists'). |
| `--userenum-wordlist FILE` | Username wordlist for phase 5's `kerbrute userenum` (AD user enum over Kerberos pre-auth; **never locks accounts**). [more](#--userenum-wordlist) |
| `--no-userenum` | Don't run phase 5's automatic `kerbrute userenum` (leaves it as a suggestion only). |
| `--spray PASS` | **Automatic password spraying** against the AD users palantir discovers **live** (`kerbrute userenum` + SMB/LDAP enum → `ad_users.txt`): sprays **this** password against all of them with `kerbrute passwordspray --safe`. [more](#--spray) |
| `--loot [MB]` | SMB **share looting — ON by default**: downloads (read-only) every file under a per-file size cap from each readable share to `<output>/loot/<share>/` and greps **inside** them for secrets, surfacing the finds under a dedicated **"🗂️ Botín de shares SMB"** report section (HTML, Markdown and findings.json). [more](#--loot) |
| `--no-loot` | Disables the default share looting (no download/grep of share *contents*). Use for quick recon or to avoid the download traffic/disk. With `--no-loot` you can enable the legacy nxc content-spider via `--spider`. |
| `--spider` | *(Legacy — requires `--no-loot`.)* SMB **content** spidering of readable shares via `nxc` (`--spider SHARE --content`). Default looting already reads inside files, and in more detail; this is the old nxc method, kept for when you specifically want its output. Ignored (with a one-line notice) while looting is active. |
| `--pattern PATTERN` | Pattern(s) for `--spider` (`nxc --pattern`), comma-separated. If not given, `--spider` searches a default secrets regex (`passw`/`secret`/`cred`/keys). Passing `--pattern` implies `--spider` (and, like `--spider`, requires `--no-loot`). |

## Exploits and CVEs

| Flag | What it does |
|---|---|
| `--cve` | Phase 5b-bis: for every product+version nmap detected, queries the public NVD API for known CVEs — complements `searchsploit` (offline, exploits with a public PoC only) with CVEs that have no public exploit and **official CVSS severity** (not a title-based estimate), and says whether the detected version falls **inside** the CVE's vulnerable range per its own CPE data (`en rango` / `fuera de rango` / `sin verificar` if NVD never pinned a version). Those already used in real attacks (CISA's KEV catalogue) are flagged, listed first and shown in Quick wins. OFF by default: real network traffic to a third party and its rate limit (5 requests/30s without `--nvd-key`). [more](#--cve) |
| `--nvd-key APIKEY` | Free NVD API key (nvd.nist.gov/developers/request-an-api-key) — with `--cve`, raises the rate limit from 5 to 50 requests/30s. Without it `--cve` still works, just slower on a target with many distinct services. |

## Tools and reports

| Flag | What it does |
|---|---|
| `--install-missing` | Installs whatever's missing without asking: `apt` for what's in the repos, and automatically for what isn't (pip/pipx for certipy, creds, adidnsdump and bloodyAD; downloaded from GitHub for kerbrute, brutespray, crt.sh, linux-exploit-suggester, jsmith.txt and awesome-mix-vol1.txt), always naming what's about to be downloaded and from where before doing it. [more](#--install-missing) |
| `--check-tools` | Only lists what's missing and how to install it (apt / automatic download / manual) — doesn't install, doesn't scan — and exits. Takes priority over `--install-missing` if you pass both. |
| `--no-preflight` | Don't ask or install anything at startup: list the missing tools and carry on. |
| `-o DIR` / `--outdir DIR` | Base output folder (default `~/htb`). |
| `-v` / `--verbose` | Live echo of every raw command and its raw output as it runs, bypassing the pretty summary (and the quiet mode of `--jobs`/large lists). For diagnosing a run that looks hung or empty. |
| `--selftest` | Runs the internal test suite (parsers + HTML/Markdown generator, no network) and exits. |
| `-h` / `--help` | `-h`: a summary, one line per option. `--help`: every option in full detail, plus examples. |
| `-V` / `--version` | Prints the version and exits. |

## Without scanning

| Flag | What it does |
|---|---|
| `--winpeas FILE` | Offline, post-foothold: distils a saved winPEAS dump (or raw pastes of `whoami /priv`, `whoami /groups`, `reg query`, `sc qc`) into the Windows privesc vectors and exits. [more](#--winpeas) |
| `--linpeas FILE` | Linux sibling: distils a linPEAS dump (or pastes of `sudo -l`, `id`, `getcap -r /`, SUID `ls -l`) and exits. Besides sudo/groups/capabilities/SUID: what linPEAS itself highlights as a "95% PE vector", sudo keeping `LD_PRELOAD`, sudo version inside a CVE range (heuristic), world-writable `/etc/passwd`/`docker.sock`, readable `/etc/shadow`, NFS `no_root_squash`, root cron jobs in writable-looking paths, high-exposure CVEs from the embedded linux-exploit-suggester, cleartext secrets. Scans nothing. [more](#--linpeas) |
| `--diff OLD NEW` | Compares two scans and prints what changed — ports/services that appeared, closed or changed version; findings added, resolved or with a different severity; and the exposure delta — then exits, without scanning anything. [more](#--diff) |

## Options in more detail

### --tunnel

Tunes the scan for **pivoting/tunneling** (ligolo-ng, chisel, sshuttle, `ssh -D`, SOCKS/proxychains, Meterpreter, WSL2+VPN...). Forces `-sT`, **drops `--min-rate`** (its fixed pace floods the relay's userland TCP stack → nmap marks **open** ports as `filtered`) and uses **`--max-retries 10`** (nmap's own default; lowering it to 3 was the first version's bug); `-T3` in phases 1/2; drops banner grabbing to 4 threads (from 16) so it doesn't flood the relay.

**Keeps the full `-p-` sweep** (through a tunnel it takes several minutes but doesn't lose ports, not even a DC's high dynamic RPC ports, 49xxx); with `--top` you get just the fast top-1000. **Doesn't route anything by itself**: for a route-based pivot (ligolo/sshuttle) you run palantir normally, for a SOCKS one (chisel/`ssh -D`) you wrap it in `proxychains`.

**Disables phase 0 (ping sweep) on its own** and warns about `--source-port` (doesn't survive a SOCKS hop). See [Pivoting / tunneling](pivoting.md) for the full breakdown by tunnel type and measured timings.

### --resume

Reuses the existing nmap XML (doesn't rescan), the **directory** fuzzing that finished (same port and wordlist; a half-done list runs again) and, if ports/services didn't change, the previous footprint/searchsploit/default-creds results from `findings.json`. Credentials you provide (`-u/-p/-H/-U/-P`) are always tried.

Useful for iterating on the same box. Two things it does **not** reuse: the vhost fuzzing (phase 7 runs again unless you pass `--no-fuzz`/`--no-vhost-fuzz`), and the footprint when you add `--nikto`/`--nuclei`/`--cms-scan`/`--crawl` (those need a fresh `whatweb`, so the whole phase-5 footprint is repeated). Each of those scanners that finished with the same command **is** reused; one that was cut short, or whose command changed, runs again, and the results of the ones you don't ask for this time are kept. A run without `--resume`, or with different ports, reuses nothing.

### --fuzz-budget

Total ffuf time budget **per web port**, in minutes (min. 1). Default: 3× each list's own `-maxtime` cap (30 min normal · 60 min with `--tunnel` · 90 min with `--stealth`). The default wordlists run **smallest first**; once the budget runs out the remaining ones are skipped and the report flags it as **partial coverage**. A list cut short by `-maxtime` is marked partial too: `--resume` no longer treats it as complete.

### -D

Alias of `--vhost` meant for DNS-only/AD boxes: sets the domain for the apex AXFR + subzone brute, WHOIS and crt.sh (and vhost fuzzing if there's a web port). Use it when the lab gives you the domain and no web page/certificate leaks it. With both `--vhost` and `-D` they must match (same field).

Given with `-D`, it is also used as the AD domain for the credentialed/Kerberos phases, ahead of any domain discovered on the target (a plain `--vhost` is only a fallback there).

### --userenum-wordlist

Username wordlist for phase 5's `kerbrute userenum` (AD user enum over Kerberos pre-auth; **never locks accounts**). Without this, on a DC with a known domain it automatically uses `jsmith.txt` if installed (realistic employee names, minutes — see [Requirements](requirements.md)) or otherwise a **small** seclists list (seconds); give it a big one (e.g. xato-10M) for a thorough sweep (it'll take a while, up to 2h).

### --spray

**Automatic password spraying** against the AD users palantir discovers **live** (`kerbrute userenum` + SMB/LDAP enum → `ad_users.txt`): sprays **this** password against all of them with `kerbrute passwordspray --safe`. **No `-u` needed** — palantir finds the users on its own.

Several passwords, comma-separated; if the password itself has a comma, write it as `\,` (`--spray 'Hello\,2025!'`). Only against a **DC with a resolved domain**. An **active** step: a failed pre-auth counts as a failed login and **can lock accounts** — `--safe` aborts as soon as it detects a lockout, and palantir warns beforehand. The password and the hits show **in clear** in the report and in `commands.log`, same as `--pass`; `--hide-secrets` masks the password.

A hit is a **critical** finding and is reused against the other protocols. What was sprayed is recorded in `spray_history.json`, so `--resume` doesn't repeat it.

### --jobs

Targets to scan **in parallel** (default `1` = sequential). For a `/24` or a large list. Each target in its own thread, with its own `report.html`/`commands.log`, `[ip]`-tagged lines, no interactive prompts. Live nmap/ffuf output from several targets interleaves. **Don't combine with `--tunnel`** (it saturates the shared tunnel → you lose ports; palantir warns).

### --hash

Phase 5d: **pass-the-hash** — an NTLM hash (`NTHASH` or `LMHASH:NTHASH`) instead of a password (`nxc -H`). Used with `--user`/`-u` (or `--user-list`/`-U`) against every NTLM service (SMB/WinRM/RDP/WMI/MSSQL/LDAP); with `--local-auth` for a local account. A valid credential enumerates the domain just like `--pass` does. Incompatible with `--pass`/`--pass-list`/`--creds-file`.

### --loot

SMB **share looting — ON by default**: downloads (read-only) every file under a per-file size cap from each readable share to `<output>/loot/<share>/` and greps **inside** them for secrets, surfacing the finds under a dedicated **"🗂️ Botín de shares SMB"** report section (HTML, Markdown and findings.json). At most 800 files per share; if there are more, the report says how many were left out.

Catches value-bearing assignments, private keys, `$ANSIBLE_VAULT`, GPP `cpassword`, `scheme://user:pass@` URLs, AWS keys, NTLM/Kerberos hashes, `Authorization:` headers and JWTs — the matched value goes in the **finding text**, and only real crack recipes become **commands** (`ansible2john`+`hashcat -m 16900` for a vault, `ssh -i`/`ssh2john` for a key, `gpp-decrypt` for a GPP `cpassword`); a plain-cleartext hit carries its value and attaches no command.

High-value binaries are flagged by name (`.kdbx`, `.pfx`, `id_rsa`, `.keytab`, `web.config`…) with a per-type cracking step. Installer/Windows-Update logs are filtered out. **This flag only changes the per-file size cap** (looting is already on): `--loot 10` = 10 MB/file, `--loot 0.5` = 512 KB (default 2 MB). Works anonymously and with a credential (`-u/-p/-H`).

### --local-auth

Phase 5d: adds `--local-auth` to `nxc` (SMB/WinRM/RDP/WMI/MSSQL/LDAP; **not** SSH/FTP/VNC, which don't have that distinction). Needed when the target **is** domain-joined but the credential you're testing is a **local** account on that machine — without it, `nxc` validates it against the domain and it fails even if it's valid locally.

On a **standalone** Windows box (no domain) it's not needed: it already validates against the local SAM by default. Also applies to the dump commands (SAM/LSA/lsass) palantir suggests after a `(Pwn3d!)`, and to the automatic dump if you pass `--no-oscp-safe`.

### --install-missing

Installs whatever's missing without asking: `apt` for what's in the repos, and automatically for what isn't (pip/pipx for certipy, creds, adidnsdump and bloodyAD; downloaded from GitHub for kerbrute, brutespray, crt.sh, linux-exploit-suggester, jsmith.txt and awesome-mix-vol1.txt), always naming what's about to be downloaded and from where before doing it.

`mongosh`/`droopescan` stay manual-install instructions (PyPI/environment-dependent, not in apt). **With no target**, it acts as an installer: checks everything, installs, and exits.

### --nuclei

Runs `nuclei` (ProjectDiscovery) against every web service: CVE/exposure/misconfig templates, filtered to `low+` severity (runs in the background once ffuf is done with that port, over the root and the directories it discovered). The DoS, fuzzing, brute-force and default-login templates are left out; `-tags default-login` stays as a suggestion. OAST templates contact ProjectDiscovery's `interactsh` servers. OFF by default: a full template scan is slow/noisy — opt-in. **Templates:** auto-downloaded the first time (needs internet; or `nuclei -update-templates` by hand); once on disk, palantir adds `-duc` to skip the update check on every run (no network needed). If it runs with no templates, it warns with the fix. No API key needed.

### --web-sequential

`nikto`, `nuclei`, the CMS scanner and `katana` are the slowest part of a run, and most of that time is spent waiting for the target. By default they run in the background while the rest goes on, up to **3 at once per target** (6 in total with `--jobs`) not counting `nikto`, which only uses one connection. With this flag they run one at a time, after the fuzzing.

If the site stops answering or gets saturated (429/502/503/504), palantir marks those scanners as PARCIAL and doesn't treat them as finished: repeat with `--resume --web-sequential`.

### --cve

Phase 5b-bis: for every product+version nmap detected, queries the public NVD API for known CVEs — complements `searchsploit` (offline, exploits with a public PoC only) with CVEs that have no public exploit and **official CVSS severity** (not a title-based estimate), and says whether the detected version falls **inside** the CVE's vulnerable range per its own CPE data (`en rango` / `fuera de rango` / `sin verificar` if NVD never pinned a version). CVEs in CISA's catalogue of vulnerabilities used in real attacks (KEV) are flagged **`YA EXPLOTADO`** (already exploited) and listed first, with an «Empieza por…» (start with) line, and they reach **Quick wins**, the findings (`alta`) and the final summary. Those that only take the service down (`(DoS)`) or need you to be on the box already (`(local)`) don't count. If the service itself says it is a distro package (`Apache/2.4.41 (Ubuntu)`), it stays at `info`: those usually carry the patch under the same number. OFF by default: real network traffic to a third party and its rate limit (5 requests/30s without `--nvd-key`).

### --winpeas

Offline, post-foothold: distils a saved winPEAS dump (or raw pastes of `whoami /priv`, `whoami /groups`, `reg query`, `sc qc`) into the Windows privesc vectors and exits. Understands winPEASexe's own format, old and current: token privileges (including held-but-disabled ones), services you can modify, writable service binaries and PATH folders, unquoted paths as flagged by winPEAS, AlwaysInstallElevated, cleartext AutoLogon, privileged groups by SID, cleartext secrets anywhere in the dump. Reads UTF-16 files (what PowerShell's `>` writes). Scans nothing.

### --linpeas

Linux sibling: distils a linPEAS dump (or pastes of `sudo -l`, `id`, `getcap -r /`, SUID `ls -l`) and exits. Besides sudo/groups/capabilities/SUID: what linPEAS itself highlights as a "95% PE vector", sudo keeping `LD_PRELOAD`, sudo version inside a CVE range (heuristic), world-writable `/etc/passwd`/`docker.sock`, readable `/etc/shadow`, NFS `no_root_squash`, root cron jobs in writable-looking paths, high-exposure CVEs from the embedded linux-exploit-suggester, cleartext secrets. Scans nothing.

### --diff

Compares two scans and prints what changed — ports/services that appeared, closed or changed version; findings added, resolved or with a different severity; and the exposure delta — then exits, without scanning anything. Each argument is a path to a `findings.json` or to a run's `<outdir>/<target>/` folder. For re-tests and campaigns: see what showed up or got closed since the previous run.

If the NEW scan is incomplete (Ctrl-C, a phase that failed, a service that didn't answer…), it warns with the reason and whatever is missing is printed as «no comprobado o ya no detectado» (not checked or no longer detected) instead of «resuelto» (resolved): not showing up doesn't prove it was fixed. Complete it with `--resume` and compare again.

## Examples

Run the single file directly, or install it as a `palantir` command (the repo ships a `pyproject.toml` → console script `palantir`, Python ≥3.10):

```bash
# install as a `palantir` command on PATH
pipx install git+https://github.com/salitress/palantir   # isolated (recommended)
pip install .                                            # or from a local clone
```

```bash
chmod +x palantir.py

# Full recon by default (recommended with sudo): scan + vuln scripts +
# deep footprint + default creds + searchsploit + fuzzing + UDP (if root) + HTML
sudo ./palantir.py 10.129.21.27

# Faster/quieter: no vuln scripts, no deep footprint, no UDP
sudo ./palantir.py 10.129.21.27 --no-aggressive --no-udp

# Big wordlist profile + vhost/AXFR for a known domain
sudo ./palantir.py 10.129.21.27 --profile big --vhost inlanefreight.htb

# Scan + footprint only, no fuzzing or reports
./palantir.py 10.129.21.27 --no-fuzz --no-html

# ONLY verified default credentials, every service
sudo ./palantir.py 10.129.21.27 --default-creds

# Multi-target: CIDR, range, list or file (+ add hosts to /etc/hosts without asking)
sudo ./palantir.py 10.129.21.0/24 --add-hosts
sudo ./palantir.py "10.129.21.27, 10.129.21.40, target.htb" --top
sudo ./palantir.py --targets targets.txt

# Several targets IN PARALLEL (e.g. a /24, 4 at a time; [ip]-tagged output)
sudo ./palantir.py 10.129.21.0/24 --jobs 4

# Stealth lab: slow/fragmented nmap + delayed ffuf, through Burp
sudo ./palantir.py 10.129.21.27 --stealth --proxy http://127.0.0.1:8080

# Through a pivot (ligolo-ng/chisel/SOCKS): doesn't lose ports
sudo ./palantir.py 172.16.119.7 --tunnel

# Firewall that trusts a specific port (e.g. 53/DNS)
sudo ./palantir.py 10.129.21.27 --source-port 53

# Known port (HTB Academy "Virtual Hosts" lab: skip sweeping all 65535 ports)
sudo ./palantir.py 10.129.21.27 --port 38490 --vhost inlanefreight.htb

# Already-known vhosts (the lab gives you the names): straight to fingerprinting
sudo ./palantir.py 10.129.21.27 --vhost-names app.inlanefreight.local,dev.inlanefreight.local

# Reuse a credential against EVERY service (phase 5d), without rescanning
sudo ./palantir.py 10.129.21.27 --resume --user svc_admin --pass Passw0rd!
sudo ./palantir.py 10.129.21.27 --resume -U users.txt -P passwords.txt   # crosses both lists (real spraying)

# Valid domain credential: enumerate WITH it (shares/users/groups/kerberoasting) + share looting (default)
sudo ./palantir.py 10.129.234.121 --resume -u mendres -p 'Inlanefreight2025!'
# Pass-the-hash with an NTLM hash (no password)
sudo ./palantir.py 10.129.21.27 --resume -u Administrator -H 31d6cfe0d16ae931b73c59d7e0c089c0 --local-auth

# Internal test of the parsers and HTML generator (no network)
./palantir.py --selftest

# Golden corpus: replays REAL tool output (nxc/certipy/kerbrute/snmpwalk/... from public HTB
# writeups, see tests/fixtures/PROVENANCE.md) through the real parsers — plus a parser-coverage
# report, a robustness pass (garbage in → nothing out, no crash) and an end-to-end --diff check.
python3 tests/test_golden.py
```
