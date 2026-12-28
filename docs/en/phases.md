# What it does

[← Back to the README](../../README.md)

## Phase 0 · Ping sweep

(CIDR/ranges, `nmap -sn`, one process) — checks who's alive first and drops dead hosts from the rest of the run (a /24 with 50 live hosts saves 200 full `-p-` sweeps against dead ones). Only prunes IPs that came from a CIDR/range; a single IP or hostname given by hand is always scanned (an HTB box often doesn't answer ping, hence `-Pn` for the rest).

`--no-sweep` disables it (targets that block ICMP). **Auto-disabled under `--tunnel`**: ICMP rarely crosses a pivot/SOCKS, so trying it there would report "everyone's dead" instead of actually pruning anything.

## Phase 1 · Port discovery

Full `-p- --min-rate --max-retries 2 --open` sweep. Top-1000 with `--top`.

## Phase 2 · Enumeration

`-sV` + a curated list of **safe** NSE scripts on open ports (nmap routes each script to its service via its portrule), with `--script-timeout`. With `--aggressive`, a **second, separate** nmap run adds **detection** `vuln`/backdoor scripts (ms17-010, double-pulsar, MS15-034...; the ones that exploit — heartbleed, shellshock, Struts2, `http-put`, FTP backdoors — only with `--no-oscp-safe`), so a hang in one of those — and its timeout — never costs you the safe results. No `dos`/`unsafe`, no `vulners` (doesn't phone home).

## Phase 3 · UDP

(on by default as root; `--no-udp` turns it off) — a sweep of the UDP ports that matter (SNMP 161, TFTP 69, NTP 123, IPMI 623, DNS 53...) with `-sV --version-intensity 0`. Right after enumeration and before banner grabbing/footprinting, so SNMP/IPMI over UDP are already available when phase 5 footprints them.

## Phase 4 · Manual banner grabbing

A raw socket probe against every open port, catching services nmap left as `unknown` (e.g. an FTP on 31337 that answers `220 ...`). The HTTP `HEAD` probe only goes to web ports.

## Phase 5 · Per-protocol footprinting

For every recognized service, the manual enumeration that covers the CPTS Footprinting path: **read-only and default credentials only** (anonymous / null / guest / `Administrator` with no password / `sa` with no password / `public`): **one attempt per account**, never password brute force, never a write to the target.

Every command is printed with its *why*. `nxc` protocols share a **default- credential fallback chain** (`null → guest → Administrator`), and `(Pwn3d!)` is always a critical finding. One line per protocol:

| Protocol / port | What happens |
|---|---|
| FTP | Anonymous login + listing (`ftplib`); **mod_copy** (ProFTPD, CVE-2015-3306: unauthenticated `SITE CPFR` → RCE, read-only) and **FTP bounce** (NSE `ftp-bounce`). |
| SMB / RPC | Null-session `smbclient`/`rpcclient` (incl. **`enumdomgroups` + membership** of Domain Admins/custom groups via SAMR, no credentials needed), `nxc` with the default-credential fallback, **content looting of readable shares (on by default; `--loot`/`--no-loot`)**; **Zerologon** (CVE-2020-1472, no credentials; only checked with `--no-oscp-safe`, otherwise you get the command), **SMB signing not required** (NTLM relay surface, combined with MSRPC) and full AD enum if it's a DC **and** a session gets in. With `-u/-p/-H` (phase 5d): enum WITH the credential + **`--loggedon-users`** + **GPP cpassword** in SYSVOL + **noPac** (CVE-2021-42278/42287, standard domain account → Domain Admin). |
| LDAP | `nxc` with fallback (if the bind gets in) + `ldapsearch` naming contexts/**domain-forest trusts**/**MachineAccountQuota** (`-M maq`). With a credential (phase 5d): users/groups/roasting + **LAPS** (local admin) + `certipy find` (AD CS, vulnerable templates) + **DCSync-rights** (suggests checking it with `-M daclread`; the krbtgt hash only with `--no-oscp-safe`) + **SCCM/MECM** + **adidnsdump** (internal DNS over LDAP) + MAQ/trusts again with the credential. |
| WinRM / RDP / VNC / WMI | `nxc` with the default-credential fallback. |
| MSSQL | `nxc` with `sa`/no password → `xp_cmdshell`. |
| NFS | `showmount` + `nxc nfs --shares`; NFSv4 pseudo-root path + NIS/`ypserv` exposure (spotted in `rpcinfo`, `ypcat` map-dump recipe). |
| DNS | AXFR + `dig any`; WHOIS, Certificate Transparency (`crt.sh`), passive DNS (hackertarget.com) and **DMARC spoofability** if a domain is known. |
| Kerberos / Docker API | Confirms it's a DC + **real user enumeration over Kerberos** (`kerbrute userenum`, no lockout risk) if a domain is known, plus, with **`--spray PASS`**, **automatic password spraying** (`kerbrute passwordspray --safe`) against the discovered accounts; unauthenticated Docker API → trivial RCE if it answers. |
| SMTP | `EHLO`+`VRFY`, user enumeration/open relay. |
| IMAP / POP3 / SSH | Banner/algorithms + next steps; SSH also flags Terrapin (CVE-2023-48795) and weak CBC/MAC/host-key/KEX algorithms, plus post-foothold recs (linpeas/pspy) after a confirmed credential. |
| SNMP | `snmpwalk` + a targeted walk of juicy OIDs (processes, software, users, other networks, disks) and SNMPv3 users. If `public` doesn't answer, community brute force with `onesixtyone` (on by default; `--no-aggressive` turns it off). |
| Web / IIS | `whatweb`+`wafw00f`+sensitive-file checks + missing security headers (HSTS/CSP/X-Frame-Options/X-Content-Type-Options); `--nikto`/`--cms-scan`/`--crawl`/`--nuclei` opt-in. |
| MySQL / PostgreSQL / Oracle / IPMI / Redis / rsync | NSE + next steps. |
| Elasticsearch / CouchDB / Memcached | Unauthenticated access. |
| AJP / RMI / MongoDB / Telnet / TFTP / NTP | Exploitation next steps / NSE. |
| Cassandra / distccd / SIP-VoIP | Cassandra (9042/9160, default `cassandra`/`cassandra`); distccd (3632, CVE-2004-2687 unauth RCE PoC); SIP/VoIP (5060/5061, `svwar`/`svmap` extension enum, default PBX creds). |
| Finger / IPP-CUPS / X11 / git daemon | Unauthenticated user enum (`finger`) / CUPS version (CVE-2024-47176 chain) / open display `xhost +` (screenshot/keylogging) / clonable exported repos without auth. |

Detail: [What it does for each protocol](protocols.md).

## Phase 5b · Known exploits (`searchsploit`, OFFLINE)

For every `product`+`version` nmap detected, queries the local exploit-db copy (never downloads or runs anything). Searches from the most specific term down to the loosest (`OpenSSH 8.2p1` → `OpenSSH 8.2`; `Apache httpd 2.4.29` → `Apache 2.4.29`). Each exploit gets an **estimated severity** (CRITICAL/HIGH/ MEDIUM/LOW) from a heuristic over its **type** (`remote`→critical if it's code execution, `local`/privesc→high, `dos`→low) and title keywords — **not an official CVSS score**, just enough to prioritize.

Exploits and services get sorted by that severity, a service's overall finding inherits the worst one, and version-based matching is noisy → **verify every `EDB-ID` by hand** with `searchsploit -x EDB-ID`.

## Phase 5b-bis · Known CVEs via NVD (`--cve`, opt-in)

Same product+version set as 5b, but queries the public NVD API instead of the local exploit-db copy: CVEs with **no public exploit** too, and **official CVSS severity** instead of an estimate. NVD's own CPE applicability data says whether the detected version falls **inside** the CVE's vulnerable range (`en rango`) or outside it (`fuera de rango`, dropped from the listing — confirmed not applicable); without a pinned version in that data it's `sin verificar`. CVEs in CISA's catalogue of vulnerabilities used in real attacks (KEV) are flagged **`YA EXPLOTADO`** (already exploited) and listed first, with an «Empieza por…» (start with) line, and they reach **Quick wins**, the findings (`alta`) and the final summary. Those that only take the service down (`(DoS)`) or need you to be on the box already (`(local)`) don't count. If the service itself says it is a distro package (`Apache/2.4.41 (Ubuntu)`), it stays at `info`: those usually carry the patch under the same number. Your version being in range doesn't prove it's vulnerable: Debian, Ubuntu and Red Hat ship patches without changing the number.

The lookup uses the product identifier (CPE) nmap reports; if there is none or NVD doesn't know it, the name, which misses some CVEs. OFF by default: real network traffic to a third party, rate-limited (5 requests/30s, 50 with `--nvd-key`).

## Phase 5c · Verified default credentials

For every service, tries **only** known factory/installation credentials and **confirms access** with a minimal read operation to **rule out false positives**: it never stops at "it connected" — it runs `SELECT 1` (MySQL/PostgreSQL), `PING` (Redis), `chassis status` (IPMI), a real *Manager* app load (Tomcat), a real *varbind* (SNMP), or `nxc`'s own `[+]`/`(Pwn3d!)` marker.

**Short, curated per-service list, one attempt per pair, a single target → this is NOT brute force** (hydra/medusa with wordlists stays a manual suggestion). Covers **FTP, SSH, SMB, WinRM, RDP, LDAP, WMI, VNC** (`nxc`), **MySQL** (`mysql`), **PostgreSQL** (`psql`), **MSSQL** (`nxc`), **Redis** (`redis-cli`), **SNMP** (community strings, `snmpwalk`), **Oracle** (`odat`), **IPMI** (`ipmitool`) and **Tomcat Manager** (stdlib, HTTP Basic); **MongoDB** and **Telnet** as suggestions.

Passwords go through the environment (`MYSQL_PWD`/`PGPASSWORD`/`REDISCLI_AUTH`/ `IPMI_PASSWORD`), never on the command line. With **`--default-creds`** (alias `--creds`) this is the **only** phase that runs (footprinting, searchsploit, fuzzing and `--aggressive`'s vuln scripts are skipped; as root it adds the usual UDP sweep so it doesn't miss SNMP/IPMI); **`--no- creds`** disables it (incompatible with `--default-creds`).

For **Oracle**, SID discovery (`odat sidguesser`) always runs, but trying the default accounts/passwords with `odat passwordguesser` (odat's FULL list, ~550 per SID, up to 3 SIDs) is **opt-in** via **`--odat-brute`** — because of noise and time (up to 500 s/SID), not because it's any less "factory". Without `--odat-brute` the command is left as a suggestion, marked NOT tried.

## Phase 5d · Provided-credential reuse

With `--user`/`--pass`, `--user-list`/ `-U` + `--pass-list`/`-P`, or `--creds-file` (a `user:password` file, one per line), reuses the pair(s) against **every** service detected with `nxc`. **A valid SMB/LDAP credential doesn't stop at "login OK": palantir then enumerates the domain WITH it** (what you actually want from `-u/-p/-H`, and what was missing before) — SMB: `--shares` (+ content looting by default; `--spider` is the legacy fallback), `--users`/`--pass-pol`/`--rid-brute` (domain accounts on a DC, **local** ones on a standalone host — it's SAMR/LSA over the SAM either way, no longer gated on being a DC) and **`--loggedon-users`** (who has a session open RIGHT NOW on the target — needs local admin; tells you where a privileged user is logged in = a lateral-movement target) and, if it's a DC, **GPP cpassword** in SYSVOL and **noPac** (with this SAME domain account, no admin needed, confirms whether the DC lets you impersonate a Domain Admin); LDAP: `--users`/ `--groups`/`--pass-pol`/`--admin-count`/delegation (and, on a DC, ** `Domain Admins`/`Enterprise Admins` membership** via `--groups "Domain Admins"` — knowing **who** controls the domain focuses the rest of the attack), **MachineAccountQuota**, **domain/forest trusts** (via `ldapsearch` with a simple bind — `nxc` has no `--trusts` flag, and it only works with a plaintext secret, never a hash), **`-M get-desc- users`**, **LAPS**, **DCSync-rights** (krbtgt only with `--no-oscp-safe`), **adidnsdump** (+ hidden DNS names), **DNS zones allowing unsigned dynamic updates** (`-M dns-nonsecure`) and **Entra ID / Azure AD Connect sync server** (`-M entra-id`), and the big prize, **AS-REP roasting** (`impacket-GetNPUsers ... -request`) and **Kerberoasting** (`impacket-GetUserSPNs ... -request`) — both query the DC directly for every vulnerable account, no wordlist needed, and dump hashcat-ready hashes to a file — and, with `certipy` installed and the domain already resolved, `certipy find -vulnerable` (AD CS).

**If the DC has NTLM restricted/disabled** (GPO `Network security: Restrict NTLM`), `nxc` rejects an otherwise-CORRECT credential with `STATUS_NOT_SUPPORTED` instead of a normal `STATUS_LOGON_FAILURE` — palantir recognizes this distinct failure and **fixes it on its own, in the same run, no prompts**: it writes `/etc/krb5.conf` itself (realm/KDC derived from the already- known domain and the target's own IP — no FQDN or `/etc/hosts` entry needed), same non-interactive `sudo -n` pattern as the automatic clock sync in the [Kerberos (88) section](protocols.md) (fails instantly with no cached `sudo`, never hangs waiting on a password nobody will type), and retries the **same** credential with `-k`.

If **`/etc/krb5.conf` already has content** (another engagement's realm), it's backed up first to a timestamped copy (`/etc/krb5.conf.palantir-bak.<date>-<time>`) before being overwritten — its `[realms]`/`[libdefaults]` sections can't be safely merged the way an `/etc/hosts` line can just be appended.

If the retry authenticates, the finding says so explicitly and **the rest of that credential's enumeration (shares, groups, pass-pol, rid-brute, LAPS, gMSA, PSO, deleted AD objects, `certipy find`, …) switches to Kerberos too**, not just the login; if it can't be fixed (no domain known yet, no cached `sudo`, the retry also fails…), it falls back to a **manual** next-step with the full `/etc/krb5.conf` content and the exact `-k` command to run by hand.

With **`--hash`/`-H`** it's **pass-the-hash** (an NTLM hash instead of a password), applied to the login, the enumeration, and the dump alike — it goes literally on the argv while `nxc` runs (its `-H` doesn't support the same file trick `-p` does — that's `nxc`'s own interface), and it shows in clear in the report and `commands.log`, same as a password, unless you pass `--hide-secrets`. Treat it like one: an NTLM hash is just as reusable as a plaintext password, it needs no cracking.

**`-U`/`-P` cross both lists** (every username×password combination) — past a certain size that's already real password spraying, not the one-attempt-per-account rest of the phase, so against a single target palantir first checks whether there's a real lockout policy (`nxc smb --pass-pol` with a null/guest/ Administrator session) and then asks you to confirm before starting (once, not per target).

Once a large combo is confirmed, the **list brute force runs via `hydra`** for **SSH/FTP/SMB** (quite a bit faster than `nxc` and without the `paramiko` bug `nxc` carries over SSH, which used to hang the spray until timeout): writes the lists to files and calls `hydra` once per protocol (SSH with `-t 4` to avoid connection resets).

For the **rest** of the protocols, for **pass-the-hash** (`-H`, which `hydra` doesn't do), or if `hydra` isn't installed, it falls back to `nxc` in bulk (`-u file -p file --continue-on-success`, plus `--no-bruteforce` if you asked for it). Two caveats `hydra` needs and palantir already handles: for **SMB**, if `hydra` warns "might accept any credential" (a Samba that maps any user to guest → everything comes back "valid", a false positive) palantir **retries with `nxc`**, which does distinguish a real login, and every `hydra` SMB hit gets **confirmed with `nxc`** (to know if it's admin and, with `--no-oscp-safe`, chain the dump); for **SSH**, if the server only allows public-key auth, `hydra` says so and palantir **reports it** instead of insisting.

It doesn't print every attempt on screen, just a summary per protocol — the detail stays in `commands.log`. **`--no-bruteforce`** turns the N×M cross into N pairs, matching line by line (`user[i]` with `password[i]`) — with the **same file** passed to `-U` and `-P`, it tries every user with their own name as the password.

`--creds-file` is explicit pairs instead, never crossed, always one `nxc` process per pair (there are few of them, by design). The password shows in clear in the report and `commands.log`, for copy-paste (`--hide-secrets` masks it), and is passed to `nxc` via file (never on the subprocess's argv: `ps aux`/`/proc` never see it while it runs). Warns about RDP lockout. Combine with `--resume` to reuse an existing scan without re-scanning.

**If any of these credentials returns `(Pwn3d!)` over SMB** (confirmed admin), palantir by default **dumps nothing**: it leaves the finding and the commands (`nxc smb --sam`, `--lsa`, `-M lsassy`). With `--no-oscp-safe` it chains them automatically with that same credential (plus `-M iis` and the loot/posture batches): local-account NTLM hashes (blank-password ones flagged separately), DPAPI keys, and, the most valuable part, plaintext service credentials stored in LSA.

With `--no-oscp-safe`, the dump reuses the exact authentication that just earned the Pwn3d! seconds earlier (no `--local-auth`), doesn't fire over WinRM/WMI even though they imply the same access level (those `nxc` modules are SMB-only), and the secrets/hashes the dump **discovers** are shown **in full** (masking them would make them useless for pass-the-hash/cracking). `--hide-secrets` only masks the credential **you** provided to get there (password or `-H` hash, alike).

If you need to force `--local-auth` (a local account on a target that **is** domain-joined; on a standalone Windows box it's not needed, it already validates locally by default), pass palantir's own `--local-auth` flag, which applies to both the credential check and this dump. **AD CS (`certipy`):** with a valid LDAP domain credential **and** the AD domain already resolved at that point in the scan, palantir runs `certipy find -u user@domain -p/-hashes ... -vulnerable -stdout` — READ-ONLY, writes nothing to the AD.

If it flags any **ESC1-16**, a CRITICAL finding with the **manual** steps for that ESC (a plain `certipy req` only for ESC1/ESC6/ESC13): unlike the SAM/LSA dump above (which `--no-oscp-safe` re-enables), requesting or forging a certificate (`certipy req`/`certipy shadow`) is an **active** escalation — palantir never chains it on its own.

If the domain **isn't known yet** at this point in the scan (the normal case: it resolves later, after the footprint), the `certipy find` command is left as a suggestion with the domain filled in once it's discovered, instead of running against a guessed one. **Databases (MSSQL/MySQL/PostgreSQL):** with a valid provided credential, lists databases and, for the non-system ones, their tables (read-only); MSSQL additionally covers impersonation/linked servers/sysadmin.

MySQL isn't an `nxc` protocol; PostgreSQL uses the `psql` client as the primary path, and NetExec 1.6.0's new `nxc psql` protocol only as a fallback when the client is missing (default creds, provided creds and the database/table listing all go through it then). Both take only explicit `--user`/`--pass`/`--creds-file` pairs — the `-U`/`-P` list spray isn't supported yet for these two. MSSQL does go through `nxc` like the rest. **Telnet/POP3/IMAP/Redis/SNMP/SMTP (via `brutespray`):** the only protocols phase 5d has no credential-testing path for at all otherwise — no `nxc` module, and not a database with its own CLI client either — so `--user`/`--pass`/`--creds-file` and `--user-list`/`--pass-list` used to silently skip them if `brutespray` wasn't installed.

If it is, it runs (one invocation per detected service, user/password always via a `0600` temp file, never in argv). Two quirks of `brutespray` itself, confirmed by actually running it against a real server, not assumed from its docs: **SNMP** community strings only get tried correctly in the pair's **username** position (its own `password` field gets MD5-hashed before being tried) — so every candidate palantir has, from either `--user`/`--user-list` or `--pass`/`--pass-list`, gets tried as the username; and **Redis** only authenticates correctly in **crossed** mode (`-u`/`-p`) — explicit pairs mode (`-C`) sends a Redis 6+ ACL-style two-argument `AUTH user pass` that fails against a plain `requirepass` server even with the right password, so Redis always goes through crossed mode regardless of how the credentials were supplied.

Separately, whenever two or more of `brutespray`'s other supported services (SSH/FTP/SMB/MySQL/MSSQL/ Redis/VNC/RDP/WinRM/LDAP/SNMP/SMTP/IMAP/POP3) are open on the same target, palantir suggests one `brutespray` pass against the `.gnmap` nmap already saved instead of running `hydra` once per protocol by hand — and, separately again, points to `brutespray`'s own lockout-aware `-spray` mode as a better-paced alternative whenever a `-U`/`-P` combo is large enough to already be real password spraying (see above).

None of this is `nxc`/`hydra`'s path getting replaced — it's additional coverage layered on top, and `brutespray` not being installed never blocks anything else. **FEEDBACK LOOP (no loose ends):** once phase 5d finishes, every credential palantir has discovered — a valid login on ANY service, or a plaintext credential / NTLM hash dumped from SAM/LSA (with `--no-oscp-safe`) — gets **retried against the rest of the detected services** and, if it opens a new one over SMB/LDAP, gets enumerated with it (which can surface even more credentials → feeding back into the loop).

Bounded: 3 rounds, 20 credentials, **one attempt per pair and protocol** (never a spray → no lockout risk beyond 1/account/protocol), deduplicated. So a password found over SSH also gets tried over SMB/LDAP, and a service credential dumped from LSA gets tried against every service — without you having to reuse it by hand.

## Phase 6 · Web fuzzing (ffuf)

Directories/files with **extensions guessed from the server** (IIS→`asp,aspx,...`; PHP→`php`; Tomcat→`jsp`; Apache→`cgi, php`). `-ac -ic -maxtime`. Wordlists via `--profile` or `-w`. If the target has **several web ports**, they're fuzzed **in parallel** (up to 4 at once); under `--stealth`, `--tunnel` or with a single port, one at a time.

**Live feedback:** ffuf runs with `-json` and palantir reads its stdout as it goes, so every hit lands in `report.html`/`report.md`/`findings.json` within seconds (throttled to one refresh per ~5 s) and a one-line progress notice shows the newest paths — a `Ctrl-C` mid-fuzz keeps everything found so far (it only ends the directory fuzzing; a 2nd `Ctrl-C` aborts the whole run).

**CGI follow-up (HTB Shocker):** ffuf only recurses into redirects, so a `403 /cgi-bin/` is found but never entered, and Apache's default extension list has no `.sh`. When the root pass finds a CGI directory (`cgi-bin`, `cgi`, …), palantir fuzzes **inside** it (short CGI wordlist ∪ `dirb/common.txt`, extensions `.sh,.pl,.cgi,.py`) and turns each script into a finding — `.sh` → **[high] Shellshock candidate (CVE-2014-6271)** — with manual commands (`curl`, the `User-Agent: () { :; }; …` probe via `/bin/bash -c "id"`, and `nmap --script http-shellshock --script-args uri=…`). palantir never fires the exploit itself.

**Opt-in scanners in the background (phase 5e):** `nikto` and the CMS scanner start on the root of each site as soon as its fingerprint is known, first thing in phase 5, and run while the other protocols, credentials, `ffuf` and vhosts go on. `nuclei` and `katana` start when `ffuf` finishes **that** port, in a single pass over the root and the directories/interesting paths it found (not before: on top of `ffuf`, a server with a connection limit made them lose findings). Up to 3 run at once per target, plus the `nikto` ones, which only use one connection each. palantir waits for them before the final report.

- **Follow them live** from another terminal: `tail -F <outdir>/<ip>/web/*.log` (`nikto_80.log`, `nuclei_80.log`, `katana_80.log`…). What they find also enters the live report, and a line every minute says what is still running. If the browser crawl fails, the static fallback goes to its own `katana_80_estatico.log`, and palantir says so when it starts it.
- **`Ctrl-C`:** during `ffuf` it only cuts `ffuf`. While palantir is just waiting for the scanners, it cuts them, keeps what they had found and goes on to the report; another `Ctrl-C` aborts the run. In any other phase it aborts. `Ctrl-Z` pauses them along with palantir and `fg` resumes them.
- **Partial is not clean:** a scanner cut by timeout or `Ctrl-C` is marked **PARCIAL** in its finding and in the coverage section, and one that failed, or exited with no sign of having done its job, says it could not check. palantir checks that the site answers before and after each scanner (and every 30 s while several run): if it stops answering, or starts returning 429/502/503/504, that scanner is **PARCIAL** and `--resume` runs it again.
- **One at a time, after `ffuf`,** with `--web-sequential`, `--stealth` or `--tunnel`.
- **LFI in the crawl:** if `--crawl` spots a parameter like `index.php?referer=` inside a `.js` (which katana won't visit as a URL on its own), it's listed as a **candidate**. **`--lfi`** (opt-in) actually tests it — sends `?param=/etc/passwd` and, if confirmed with the REAL `/etc/passwd` signature, reads `php.ini` via `php://filter` and classifies the RCE branch. It's the only crawl probe that sends an exploitation payload; without `--lfi` it stays a **NOT-checked** candidate with the ready `curl` — see [exam use](exam.md).

## Phase 7 · Vhost / subdomains

`ffuf -H "Host: FUZZ.domain" -ac`. The **domain is auto-discovered** from certificates/redirects/enumerated SMB; can be forced with `--vhost`. If phase 5 pulled subdomains from `crt.sh` for that domain, they're confirmed **first** (a tiny wordlist, already known from a certificate) before the big dictionary.

With **`--vhost-names LIST`** (vhosts you already know — the lab statement hands them to you, e.g. CPTS's "Virtual Hosts") it skips the whole dictionary fuzz and goes straight to confirming. **Any confirmed vhost** (by dictionary, by `crt.sh`, or by `--vhost-names`) gets **automatically fingerprinted** separately with `whatweb --header "Host: <vhost>"` — without this, phase 5's `whatweb` only ever sees the server's **default** vhost, never the others (which can run a completely different Apache/CMS/OS).

Against a **pure catch-all** (the server answers the same to any `Host`, and `-ac` filters EVERYTHING), it measures the wildcard's response size and retries with `-fs <len>` to recover the real vhosts.

## Phase 7b · Per-vhost directory fuzzing

For every confirmed vhost, its **directory tree** also gets fuzzed, sending `Host: <vhost>` as a header against the IP (doesn't depend on DNS), because each vhost can serve different content that phase 7's (default-vhost) fuzzing never sees. Capped to avoid runaway runs: if fuzzing discovers **more than 6 vhosts**, none of those get their directories fuzzed. The ones you gave with `--vhost-names` always do, up to 6.

## Phase 8 · Reports

Besides the on-screen ANSI output, now **boxed** by context, all at the **same width** (they line up, nothing "jumps around"): every **phase header** gets its own single-line box (cyan) with the *why* inside; the **★ Quick wins** box (double-lined, red) at the end gathers the most actionable findings — valid credentials, RCE, readable shares, AXFR... — with the exact command (long ones wrap inside the frame instead of getting cut off) and, for the most common categories, a **💡 tip** underneath (what approach to follow BY HAND — never a new command, just reasoning text: see [Safe for exam use](exam.md)); and the **final per-target summary** gets a box with a gradient border (`RESUMEN · <ip>`: total time, number of ports/protocols, finding counts by severity, the single most critical "start here" item with its command and tip if any, and the `report.html` path — everything you need at a glance, without scrolling back up after a long scan):

### PRELIMINARY report (before fuzzing)

As soon as scanning, footprinting and searchsploit finish, and **before** web/vhost fuzzing (the longest phase) starts, `report.html`/`report.md`/`findings.json` already get written with everything found so far. The preliminary HTML carries a banner and **auto-refreshes every 60s**, and **keeps growing** with every path/port/vhost fuzzing finds (live, while ffuf is still running); the final report (no banner) replaces it once everything's done.

That final report is **always** written, even if you `Ctrl-C` or a fuzzing command fails — you never end up without a report.

### `report.html`

A self-contained report (no CDNs), dark amber theme, with **Quick wins** up top, a **sidebar** index with per-severity counts (a drawer on phones; opens the target `<details>` and scrolls to it), **native `<details>` collapsibles** grouped by **real protocol** (the anonymous footprint + default credentials (phase 5c) + provided credentials (phase 5d) for the SAME protocol live in one collapsible, with sub-sections), summary cards, **findings sorted by severity** (critical/high/medium/info color-coded) with a **per-severity count strip** right under the heading (N critical · N high · N medium · ...), a **copy button** on every command, a text filter, and expand/collapse-all buttons.

Attempts with **zero success** (a null session/default credential that opened nothing) collapse under an "N attempts tried, none successful" — nothing gets deleted, it just stops taking up screen space when it found nothing; anything that DID find something is always shown in full, expanded. The known AD domain shows up in the header and auto-fills the commands that need it (AS-REP roast/Kerberoasting/`impacket-wmiexec`), same for the DC's NetBIOS name in the Zerologon exploit — no `DOMAIN`/`DC-NETBIOS` placeholders left for you to fill in by hand once palantir already knows them.

The suggested impacket scripts (`GetNPUsers`/`GetUserSPNs`) use whatever name you actually have installed: `impacket-GetNPUsers` (the `impacket-scripts` apt package, the Kali default) or bare `GetNPUsers` (the `pip install impacket` entry point), falling back to `GetNPUsers.py` only if neither is detected.

### `report.md`

The same report in **Markdown** (Quick wins + findings + ports + footprint + exploits + web), grouped by protocol just like the HTML, ready to paste straight into CPTS notes/writeups.

### `findings.json`

The full result as machine-readable JSON (ports, NSE scripts, footprints, findings — each with `sev` and a `confidence` level —, the `posture` exposure breakdown, the `mitre` ATT&CK map, domains, web; with `"preliminary": true/false`) for reprocessing or feeding into a pentest report.

### Scoring & transparency

Every finding carries a **severity** and, orthogonally, a **confidence** level (`confirmed` / `inferred` / `heuristic`: not how much damage, but how sure the finding is — observed first-hand vs derived vs a pattern-match you still have to hand-validate), shown as a chip in the HTML, a `Conf.` column in the Markdown and the `confidence` field in JSON.

The report also computes an **exposure score (0–100)** from detected signals (a transparent triage heuristic, not confirmed compromise), prints a **CVSS v3.1** base score next to each CVE whose official NVD vector is known (the only verifiable number — nothing is invented), a **MITRE ATT&CK** appendix (pattern-mapped) and a **severity-methodology** appendix that publishes how all of the above is derived.

### Coverage ledger ("absent ≠ clean")

A closing section listing, explicitly, what was **not** checked and why (opt-in phase off, sweep skipped, no credential): katana crawl, ffuf fuzzing, nikto, dedicated CMS scan, nuclei, the UDP sweep and the authenticated path — so a thin report no longer reads as "the target is clean".

### AD attack-path reasoner

When the AD abuses palantir already detects line up (DCSync, Zerologon — only checked with `--no-oscp-safe` —, noPac, AD CS ESC1-16, abusable ACLs over privileged groups/accounts, privileged-group membership, delegation, reflexive relay, MSOL/AADConnect creds, AS-REP roasting), it builds an in-memory directed graph `(foothold) -[abuse]-> (target)` and runs a hand-rolled Dijkstra (no neo4j, no BloodHound) to the shortest, most reliable chain to Domain Admin/krbtgt from your current foothold (anonymous, or authenticated once a domain credential is supplied).

The path is rendered both as a numbered recommendation chain (step 1→2→3, each with its own exact command) and as a **Mermaid diagram** in `report.md` (renders natively on GitHub/VS Code; an inert code block elsewhere). Recommend-only like everything else — it proposes the chain and the command, it never runs it — and when there's only partial AD abuse with no complete chain from the current foothold, it says so honestly instead of staying silent.

### Version → CVE banner matching

(`_banner_cves`). Versions/banners palantir already captures (`-sV`, FTP/SMTP/SSH welcome banners, whatweb, SNMP installed-software OIDs) are cross-checked against a curated product+version → CVE table: ProFTPD mod_copy, CoreFTP <727, OpenSMTPD ≤6.6.2, RDP BlueKeep, SMBGhost, PRTG <18.2.39, ColdFusion 8, OpenSSH <7.8 userenum, vsftpd 2.3.4 backdoor, Apache CGI Shellshock — each with its own copy-paste next step. A CVE with a known NVD vector also gets the verifiable CVSS v3.1 score described above next to it.
