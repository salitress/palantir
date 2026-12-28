# What it does

[← Back to the README](../../README.md)

## Phase 0 · Ping sweep

With a CIDR or range, a single `nmap -sn` process first checks who's alive and drops the IPs that don't answer
from the rest of the run. In a /24 with 50 live hosts that saves 200 full `-p-` sweeps against dead ones.

- It only drops IPs that came from a CIDR or range. A single IP or hostname given by hand is always scanned:
  an HTB box often doesn't answer ping, which is why the rest runs with `-Pn`.
- `--no-sweep` turns it off (targets that block ICMP).
- It turns itself off under `--tunnel` (see [Pivoting / tunneling](pivoting.md)): ICMP rarely crosses a
  pivot/SOCKS, so it would report "everyone's dead".

## Phase 1 · Port discovery

Full `-p- --min-rate --max-retries 2 --open` sweep. Top-1000 with `--top`.

## Phase 2 · Enumeration

`-sV` plus a short list of safe NSE scripts on the open ports (nmap routes each script to its service via its
portrule), with `--script-timeout`.

By default (turn it off with `--no-aggressive`), a second, separate nmap run adds the detection `vuln`/backdoor scripts (ms17-010,
double-pulsar, MS15-034...). Because it is separate, a script that hangs and hits its timeout never costs you
the safe results. The scripts that exploit (heartbleed, shellshock, Struts2, `http-put`, FTP backdoors) only
run with `--no-oscp-safe`.

No `dos`/`unsafe` and no `vulners` (it doesn't send data anywhere).

## Phase 3 · UDP

On by default as root; `--no-udp` turns it off. Sweeps the UDP ports that matter (SNMP 161, TFTP 69, NTP 123,
IPMI 623, DNS 53...) with `-sV --version-intensity 0`.

It runs right after phase 2, before banner grabbing and footprinting, so phase 5 already has SNMP or IPMI if
they show up over UDP.

## Phase 4 · Manual banner grabbing

Opens its own socket to every open port and catches services nmap left as `unknown` (e.g. an FTP on 31337 that
answers `220 ...`). The HTTP `HEAD` probe only goes to web ports,
`http-proxy` and TCP ports nmap couldn't identify.

## Phase 5 · Per-protocol footprinting

For every recognized service it runs the manual enumeration of the CPTS Footprinting path, **read-only and
with default credentials only** (anonymous / null / guest / `Administrator` with no password / `sa` with no
password / `public`). **One attempt per user:password pair**: no password brute force and no writes to the target.

Every command is printed with its *why*. The `nxc` protocols share a default-credential fallback chain
(`null → guest → Administrator`), and `(Pwn3d!)` is always a critical finding.

Per protocol:

| Protocol / port | What happens |
|---|---|
| FTP | Anonymous login + listing (`ftplib`); mod_copy (ProFTPD, CVE-2015-3306: unauthenticated `SITE CPFR` → RCE, read-only) and FTP bounce (NSE `ftp-bounce`). |
| SMB / RPC | Null session with `smbclient`/`rpcclient` (with `enumdomgroups` and the membership of Domain Admins and custom groups via SAMR, no credentials) and `nxc` with fallback. Looting of readable shares, on by default (`--loot`/`--no-loot`). Zerologon (CVE-2020-1472, no credentials): only checked with `--no-oscp-safe`, otherwise you get the command. SMB signing not required (NTLM relay, combined with MSRPC). AD enum if it's a DC and a session gets in. With `-u/-p/-H`, see phase 5d. |
| LDAP | `nxc` with fallback (if the bind gets in), `ldapsearch` for naming contexts and domain/forest trusts, and MachineAccountQuota (`-M maq`). With a credential, see phase 5d. |
| WinRM / RDP / VNC / WMI | `nxc` with the default-credential fallback. |
| MSSQL | `nxc` with `sa`/no password → `xp_cmdshell`. |
| NFS | `showmount` + `nxc nfs --shares`; NFSv4 pseudo-root path + NIS/`ypserv` exposure (spotted in `rpcinfo`, `ypcat` map-dump recipe). |
| DNS | AXFR + `dig any`; WHOIS, Certificate Transparency (`crt.sh`), passive DNS (hackertarget.com) and DMARC spoofability if a domain is known. |
| Kerberos / Docker API | Confirms a DC; with a domain, user enumeration (`kerbrute userenum`, no lockout risk) and, with `--spray PASS`, automatic spraying (`kerbrute passwordspray --safe`) against those users. Unauthenticated Docker API → trivial RCE if it answers. |
| SMTP | `EHLO`+`VRFY`, user enumeration/open relay. |
| IMAP / POP3 / SSH | Banner/algorithms + next steps; SSH also flags Terrapin (CVE-2023-48795) and weak CBC/MAC/host-key/KEX algorithms, and gives post-foothold recommendations (linpeas/pspy) after a confirmed credential. |
| SNMP | `snmpwalk` + a targeted walk of juicy OIDs (processes, software, users, other networks, disks) and SNMPv3 users. If `public` doesn't answer, community brute force with `onesixtyone` (on by default; `--no-aggressive` turns it off). |
| Web / IIS | `whatweb` + `wafw00f` + sensitive-file checks + missing security headers (HSTS/CSP/X-Frame-Options/X-Content-Type-Options); `--nikto`/`--cms-scan`/`--crawl`/`--nuclei` are opt-in. |
| MySQL / PostgreSQL / Oracle / IPMI / Redis / rsync | NSE + next steps. |
| Elasticsearch / CouchDB / Memcached | Unauthenticated access. |
| AJP / RMI / MongoDB / Telnet / TFTP / NTP | Exploitation next steps / NSE. |
| Cassandra / distccd / SIP-VoIP | Cassandra (9042/9160, default `cassandra`/`cassandra`); distccd (3632, CVE-2004-2687 unauth RCE PoC); SIP/VoIP (5060/5061, `svwar`/`svmap` extension enum, default PBX creds). |
| Finger / IPP-CUPS / X11 / git daemon | Unauthenticated user enum (`finger`) / CUPS version (CVE-2024-47176 chain) / open display `xhost +` (screenshot/keylogging) / exported repos you can clone without auth. |

Detail: [What it does for each protocol](protocols.md).

## Phase 5b · Known exploits (`searchsploit`, OFFLINE)

For every `product`+`version` nmap detected, it queries the local exploit-db copy (it never downloads or runs
anything). It searches from the most specific term down to the loosest: `OpenSSH 8.2p1` → `OpenSSH 8.2`;
`Apache httpd 2.4.29` → `Apache 2.4.29`.

Each exploit gets an estimated severity (CRITICAL/HIGH/MEDIUM/LOW) from its type (`remote` → critical if it's
code execution, `local`/privesc → high, `dos` → low) and keywords in the title. **It is not an official CVSS
score**, just enough to prioritize.

Exploits and services are sorted by that severity, and a service's overall finding takes the worst one.
Version matching is noisy: **verify every `EDB-ID` by hand** with `searchsploit -x EDB-ID`.

## Phase 5b-bis · Known CVEs via NVD (`--cve`, opt-in)

The same product+version set as 5b, but it asks the public NVD API instead of the local exploit-db copy. That
brings in CVEs with no public exploit too, and the official CVSS severity instead of an estimate.

NVD's own CPE data says where the detected version falls:

- `en rango`: inside the vulnerable range.
- `fuera de rango`: confirmed not applicable; dropped from the listing.
- `sin verificar`: that data doesn't pin down a version.

CVEs in CISA's catalogue of vulnerabilities used in real attacks (KEV):

- are flagged **`YA EXPLOTADO`** (already exploited) and listed first, with an «Empieza por…» (start with)
  line;
- reach Quick wins, the findings (`alta`) and the final summary.

Those that only take the service down (`(DoS)`) or need you to be on the box already (`(local)`) don't count.

If the service itself says it is a distro package (`Apache/2.4.41 (Ubuntu)`), it stays at `info`: those
usually carry the patch under the same number. Your version being in range doesn't prove it's vulnerable:
Debian, Ubuntu and Red Hat ship patches without changing the number.

The lookup uses the product identifier (CPE) nmap reports. If there is none or NVD doesn't know it, it uses
the name, which misses some CVEs.

OFF by default: it is real network traffic to a third party, rate-limited (5 requests/30s, 50 with
`--nvd-key`).

## Phase 5c · Verified default credentials

For every service it tries only known factory or installation credentials and confirms access with a minimal
read operation, to rule out false positives. Connecting is not enough:

- MySQL/PostgreSQL: `SELECT 1`.
- Redis: `PING`.
- IPMI: `chassis status`.
- Tomcat: a real *Manager* app load.
- SNMP: a real *varbind*.
- `nxc`: its `[+]`/`(Pwn3d!)` marker.

The list is short and picked per service, with **one attempt per pair and a single target, so this is not
brute force** (hydra/medusa with wordlists stays a manual suggestion).

It covers:

- FTP, SSH, SMB, WinRM, RDP, LDAP, WMI, VNC (`nxc`).
- MySQL (`mysql`), PostgreSQL (`psql`), MSSQL (`nxc`), Redis (`redis-cli`).
- SNMP (community strings, `snmpwalk`), Oracle (`odat`), IPMI (`ipmitool`), Tomcat Manager (stdlib, HTTP
  Basic).
- MongoDB, if you have `mongosh` or `mongo` (unauthenticated `listDatabases`); with no client it stays a
  suggestion.
- Telnet, as a suggestion.

For `mysql`, `psql`, `redis-cli` and `ipmitool` the password goes through the environment (`MYSQL_PWD`/
`PGPASSWORD`/`REDISCLI_AUTH`/`IPMI_PASSWORD`). `nxc` gets it with `-p`, on the command line.

- `--default-creds` (alias `--creds`): this is the only phase that runs. Footprinting, searchsploit, fuzzing
  and `--aggressive`'s vuln scripts are skipped; as root it does the usual UDP sweep so it doesn't miss
  SNMP/IPMI.
- `--no-creds`: turns this phase off (not compatible with `--default-creds`).

For Oracle, SID discovery (`odat sidguesser`) always runs. Trying the default accounts with
`odat passwordguesser` (odat's full list, ~550 per SID, up to 3 SIDs) is opt-in with **`--odat-brute`**,
because of noise and time (up to 500 s/SID), not because it's any less "factory". Without `--odat-brute` the
command is left as a suggestion, marked NOT tried.

## Phase 5d · Provided-credential reuse

With `--user`/`--pass`, `--user-list`/`-U` + `--pass-list`/`-P`, or `--creds-file` (a `user:password` file,
one per line), it reuses the pair or pairs against every service detected with `nxc`.

### Enumeration with the credential

A valid SMB or LDAP credential doesn't stop at "login OK": palantir then enumerates the domain with it.

- SMB:
  - `--shares`, with content looting by default (`--spider` is the legacy fallback).
  - `--users`, `--pass-pol`, `--rid-brute`: domain accounts on a DC, local ones on a standalone host (in both
    cases it's SAMR/LSA over the SAM).
  - `--loggedon-users`: who has a session open on the target right now. Needs local admin, and shows where a
    privileged user is logged in (a lateral-movement target).
  - On a DC: GPP cpassword in SYSVOL and noPac (CVE-2021-42278/42287, standard domain account → Domain Admin:
    checks, with this same account and no admin rights, whether the DC lets you impersonate a Domain Admin).
- LDAP:
  - `--users`, `--groups`, `--pass-pol`, `--admin-count` and delegation.
  - On a DC, `Domain Admins`/`Enterprise Admins` membership (via `--groups "Domain Admins"`): knowing who
    controls the domain focuses the rest of the attack.
  - MachineAccountQuota and domain/forest trusts. Trusts use `ldapsearch` with a simple bind (`nxc` has no
    `--trusts` flag), only with a plaintext password, never a hash.
  - `-M get-desc-users`, LAPS (local admin), SCCM/MECM and adidnsdump (internal DNS over LDAP, plus hidden DNS
    names).
  - DCSync-rights: suggests checking it with `-M daclread`; the krbtgt hash only with `--no-oscp-safe`.
  - DNS zones allowing unsigned dynamic updates (`-M dns-nonsecure`) and the Entra ID / Azure AD Connect sync
    server (`-M entra-id`).
  - Deleted AD objects (`-M tombstone`, read-only; restoring them writes to AD and stays a manual step).
- AS-REP roasting (`impacket-GetNPUsers ... -request`) and Kerberoasting
  (`impacket-GetUserSPNs ... -request`): both ask the DC for every vulnerable account, with no wordlist, and
  save hashcat-ready hashes to a file.
- AD CS: with `certipy` installed and the domain already resolved, `certipy find -vulnerable` (vulnerable
  templates, see below).

With `--hash`/`-H` it's pass-the-hash (an NTLM hash instead of a password), for the login, the enumeration and
the dump. The hash goes as is on `nxc`'s argv (its `-H` doesn't take a file) and shows in clear in the report
and `commands.log` unless you pass `--hide-secrets`. Treat it like a password: it works just the same and
needs no cracking.

### NTLM restricted on the DC

If the DC has NTLM restricted or disabled (GPO `Network security: Restrict NTLM`), `nxc` rejects a correct
credential with `STATUS_NOT_SUPPORTED`, not `STATUS_LOGON_FAILURE`. palantir recognizes that failure and fixes
it in the same run, without asking:

1. It writes `/etc/krb5.conf` on **your** machine (realm/KDC derived from the already-known domain and the
   DC's FQDN, or the target IP when the FQDN isn't known) and, with `sudo -n`, adds the DC to `/etc/hosts`
   if it's missing. If the file already had content, it first saves a
   copy to `/etc/krb5.conf.palantir-bak.<date>-<time>`: its `[realms]`/`[libdefaults]` sections can't be
   merged the way a line can be appended to `/etc/hosts`.
2. It retries the **same** credential with `-k`.
3. If that authenticates, the finding says so and the rest of that credential's enumeration (shares, groups,
   pass-pol, rid-brute, LAPS, gMSA, PSO, deleted AD objects, `certipy find`...) uses Kerberos too.

It needs cached `sudo` (`sudo -n`, like the clock sync in [Kerberos (88)](protocols.md)): without it, it fails
right away instead of hanging on a password prompt. If it can't be fixed (no domain known yet, no `sudo`, the
retry also fails...), it leaves a manual step with the full `/etc/krb5.conf` content and the exact `-k`
command.

### Lists (`-U`/`-P`)

`-U`/`-P` cross the two lists (every username×password combination). Past a certain size that is password
spraying: with a single target, palantir first checks whether there is a lockout policy (`nxc smb --pass-pol`
with a null/guest/Administrator session) and asks you to confirm before starting (once, not per target).

Once a large combination is confirmed, the list brute force runs with `hydra` on SSH/FTP/SMB. It is much
faster than `nxc` and avoids the `paramiko` bug `nxc` has over SSH, which can hang the spray until it times
out. palantir writes the lists to files and calls `hydra` once per protocol (SSH with `-t 4` to avoid
connection resets).

The other protocols, pass-the-hash (`-H`, which `hydra` can't do) and machines without `hydra` use `nxc` in
bulk (`-u file -p file --continue-on-success`, plus `--no-bruteforce` if you asked for it). Two cases palantir
handles:

- SMB: if `hydra` warns that the server "might accept any credential" (a Samba that maps everyone to guest, so
  everything looks "valid"), it retries with `nxc`, which does tell a real login apart. Every SMB hit from
  `hydra` is confirmed with `nxc` (to learn whether it is admin and, with `--no-oscp-safe`, chain the dump).
- SSH: if the server only allows public-key auth, palantir says so instead of insisting.

It doesn't print every attempt on screen, just a summary per protocol; the detail stays in `commands.log`.

`--no-bruteforce` turns the N×M cross into N pairs, matching line by line (`user[i]` with `password[i]`). With
the same file for `-U` and `-P`, it tries every user with their own name as the password.

### `--creds-file` and secrets on screen

`--creds-file` is explicit pairs, never crossed, with one `nxc` process per pair. It warns about RDP lockout.
Combine it with `--resume` to reuse an existing scan without scanning again.

The password shows in clear in the report and `commands.log`, for copy-paste; `--hide-secrets` masks it. It is
passed to `nxc` through a file, not on argv, so `ps aux`/`/proc` never see it while it runs.

If the account is local on a domain-joined machine, add `--local-auth` (a standalone Windows box doesn't need
it, it already validates locally). It applies to both the credential check and the dump.

### If SMB returns `(Pwn3d!)`

With admin confirmed, palantir **dumps nothing** by default: it leaves the finding and the commands
(`nxc smb --sam`, `--lsa`, `-M lsassy`). With **`--no-oscp-safe`** it chains them automatically with that same
credential, plus `-M iis` and the loot/posture batches:

- local account NTLM hashes (blank-password ones flagged separately);
- DPAPI keys;
- plaintext service credentials stored in LSA, the most valuable part.

About that automatic dump:

- It reuses the authentication that just earned the `(Pwn3d!)`, without adding `--local-auth` on its own.
- It doesn't run over WinRM/WMI even though they give the same access level: those `nxc` modules are SMB-only.
- The secrets it discovers are shown in full (masked, they would be useless for pass-the-hash or cracking).
  `--hide-secrets` only masks the credential **you** provided (password or `-H` hash).

### AD CS (`certipy`)

With a valid LDAP domain credential and the AD domain already resolved, palantir runs
`certipy find -u user@domain -p/-hashes ... -vulnerable -stdout`: read-only, it writes nothing to AD.

- If it flags any **ESC1-16**, you get a critical finding with the manual steps for that ESC (a plain
  `certipy req` only for ESC1/ESC6/ESC13).
- Requesting or forging a certificate (`certipy req`/`certipy shadow`) is an active escalation: palantir
  **never chains it on its own**, not even with `--no-oscp-safe` (unlike the SAM/LSA dump).
- If the domain isn't known yet at that point (the normal case: it resolves later, after the footprint),
  `certipy find` is left as a suggestion, with the domain filled in once discovered, instead of running
  against a guessed one.

### Databases (MSSQL/MySQL/PostgreSQL)

With a valid provided credential it lists the databases and, for the non-system ones, their tables
(read-only). MSSQL also gets impersonation, linked servers and sysadmin checks.

- MSSQL goes through `nxc` like the rest.
- MySQL isn't an `nxc` protocol. PostgreSQL uses the `psql` client as the main path, and `nxc psql` (new in
  NetExec 1.6.0) only when the client is missing, for default creds, provided creds and the database/table
  listing.
- MySQL and PostgreSQL only take explicit `--user`/`--pass`/`--creds-file` pairs, not the `-U`/`-P` spray.

### `brutespray` (Telnet/POP3/IMAP/Redis/SNMP/SMTP/MongoDB)

These protocols have no `nxc` module and no database client, so `--user`/`--pass`/`--creds-file` and
`--user-list`/`--pass-list` only try them if `brutespray` is installed. It runs once per detected service,
with username and password always in a `0600` temp file, never in argv.

Two `brutespray` quirks:

- SNMP: a community string is only tried correctly in the pair's **username** position (the password field
  gets MD5-hashed first). Every candidate, from `--user`/`--user-list` or `--pass`/`--pass-list`, is tried as
  the username.
- Redis: it only authenticates correctly in crossed mode (`-u`/`-p`). Explicit pairs mode (`-C`) sends a Redis
  6+ ACL-style `AUTH user pass` that fails against a plain `requirepass` server even with the right password.
  Redis always goes through crossed mode, wherever the credential came from.

Separately, when two or more of the services `brutespray` can attack
(SSH/FTP/SMB/MySQL/MSSQL/Redis/VNC/RDP/WinRM/LDAP/SNMP/SMTP/IMAP/POP3) are open on the same target, palantir
suggests one `brutespray` pass against the `.gnmap` nmap already saved, instead of running `hydra` once per
service. When a `-U`/`-P` combination is already real spraying, it also points to the `-spray` mode, which
paces attempts better.

This is extra coverage: it doesn't replace `nxc`/`hydra`, and a missing `brutespray` blocks nothing else.

### Feedback loop

When phase 5d ends, every credential palantir has discovered (a valid login on any service or, with
`--no-oscp-safe`, a plaintext password or NTLM hash dumped from SAM/LSA) is retried against the other detected
services. If it opens a new one over SMB/LDAP, that service is enumerated with it, which can turn up more
credentials.

It is bounded: 3 rounds, 20 credentials, **one attempt per pair and protocol** (never a spray, so no lockout
risk beyond 1 per account and protocol), deduplicated. So a password found over SSH also gets tried over
SMB/LDAP without you reusing it by hand.

## Phase 6 · Web fuzzing (ffuf)

Directories and files with extensions guessed from the server (IIS→`asp,aspx,...`; PHP→`php`; Tomcat→`jsp`;
Apache→`cgi,php`), with `-ac -ic -maxtime`. Wordlists via `--profile` or `-w`.

If the target has several web ports, they are fuzzed in parallel (up to 4 at once). Under `--stealth`,
`--tunnel` or with a single port, one at a time.

Live: ffuf runs with `-json` and palantir reads its output as it goes, so every hit lands in
`report.html`/`report.md`/`findings.json` within seconds (at most one refresh per ~5 s) and a progress line
shows the newest paths. A `Ctrl-C` mid-fuzz keeps everything found so far (it only ends the directory fuzzing;
a 2nd `Ctrl-C` aborts the whole run).

CGI follow-up: ffuf only recurses into redirects, so a `403 /cgi-bin/` is found but never entered, and
Apache's extension list has no `.sh`. When the root pass finds a CGI directory (`cgi-bin`, `cgi`...):

- palantir fuzzes inside it (short CGI wordlist ∪ `dirb/common.txt`, extensions `.sh,.pl,.cgi,.py`);
- each script becomes a finding; `.sh` → **[high] Shellshock candidate (CVE-2014-6271)**;
- it leaves commands to run by hand (`curl`, the `User-Agent: () { :; }; …` probe via `/bin/bash -c "id"`, and
  `nmap --script http-shellshock --script-args uri=…`). **It never fires the exploit.**

Opt-in scanners in the background (phase 5e):

- `nikto` and the CMS scanner start on the root of each site as soon as its fingerprint is known, first thing
  in phase 5, and run while the other protocols, credentials, `ffuf` and vhosts go on.
- `nuclei` and `katana` start when `ffuf` finishes **that** port, in a single pass over the root and the
  directories/interesting paths it found. They don't run on top of `ffuf`: with a connection limit on the
  server they would lose findings.
- Up to 3 run at once per target, plus the `nikto` ones, which only use one connection each. palantir waits
  for them before the final report.
- Follow them live from another terminal: `tail -F <outdir>/<ip>/web/*.log` (`nikto_80.log`, `nuclei_80.log`,
  `katana_80.log`…). What they find also enters the live report, and a line every minute says what is still
  running.
- If the browser crawl fails, the static fallback goes to its own `katana_80_estatico.log`, and palantir says
  so when it starts it.
- `Ctrl-C`: during `ffuf` it only cuts `ffuf`. While palantir is just waiting for the scanners, it cuts them,
  keeps what they had found and goes on to the report; another `Ctrl-C` aborts the run. In any other phase it
  aborts. `Ctrl-Z` pauses them along with palantir and `fg` resumes them.
- **Partial is not clean:** a scanner cut by timeout or `Ctrl-C` is marked **PARCIAL** in its finding and in
  the coverage section, and one that failed, or exited with no sign of having done its job, says it could not
  check.
- palantir checks that the site answers before and after each scanner (and every 30 s while several run): if
  it stops answering, or starts returning 429/502/503/504, that scanner is **PARCIAL** and `--resume` runs it
  again.
- They run one at a time, after `ffuf`, with `--web-sequential`, `--stealth` or `--tunnel`.

LFI in the crawl: if `--crawl` spots a parameter like `index.php?referer=` inside a `.js` (which katana won't
visit as a URL on its own), it's listed as a candidate.

- **`--lfi`** (opt-in) tests it: sends `?param=/etc/passwd` and, if the `/etc/passwd` signature confirms it,
  reads `php.ini` via `php://filter` and classifies the RCE branch. **It's the only crawl probe that sends an
  exploitation payload.**
- Without `--lfi` it stays a **NOT-checked** candidate with the `curl` ready (see [exam use](exam.md)).

## Phase 7 · Vhost / subdomains

`ffuf -H "Host: FUZZ.domain" -ac`. The domain is auto-discovered from certificates, redirects and enumerated
SMB; you can force it with `--vhost`.

- If phase 5 pulled subdomains from `crt.sh` for that domain, they are confirmed first (a tiny wordlist of
  names already seen in certificates), before the big dictionary.
- With `--vhost-names LIST` (vhosts you already know, e.g. the ones the lab statement gives you, as in CPTS's
  "Virtual Hosts") it skips the dictionary fuzz and goes straight to confirming them.
- Any confirmed vhost (by dictionary, `crt.sh` or `--vhost-names`) is fingerprinted separately with
  `whatweb --header "Host: <vhost>"`. Without this, phase 5's `whatweb` only sees the default vhost, and the
  others can run a different Apache/CMS/OS.
- Against a pure catch-all (the server answers the same to any `Host`, and `-ac` filters everything), it
  measures the wildcard's response size and retries with `-fs <len>`.

## Phase 7b · Per-vhost directory fuzzing

Every confirmed vhost also gets its directory tree fuzzed, sending `Host: <vhost>` as a header to the IP (no
DNS needed): each vhost can serve content that fuzzing the default vhost never sees.

There is a cap to keep the run time under control: if fuzzing discovers **more than 6 vhosts**, none of those
get their directories fuzzed. The ones you gave with `--vhost-names` always do, up to 6.

## Phase 8 · Reports

The ANSI output on screen is boxed by context, all boxes the same width:

- Each phase header gets its own single-line box (cyan) with the *why* inside.
- The **★ Quick wins** box (double-lined, red) at the end gathers the most actionable findings (valid
  credentials, RCE, readable shares, AXFR...) with the exact command; long commands wrap inside the frame.
- For the most common categories it adds a 💡 tip underneath: what approach to follow by hand, never a new
  command (see [Safe for exam use](exam.md)).
- The final per-target summary gets a box with a gradient border (`RESUMEN · <ip>`): total time, number of
  ports and protocols, finding counts by severity, the most critical "start here" item with its command and
  tip if any, and the `report.html` path.

### PRELIMINARY report (before fuzzing)

As soon as scanning, footprinting and searchsploit finish, and **before** web/vhost fuzzing (the longest
phase) starts, `report.html`/`report.md`/`findings.json` are already written.

The preliminary HTML has a banner, **auto-refreshes every 60s** and keeps growing live with every path, port
or vhost fuzzing finds, while ffuf is still running. The final report (no banner) replaces it when everything
is done.

That final report is **always** written, even if you `Ctrl-C` or a fuzzing command fails.

### `report.html`

A self-contained report (no CDNs), dark amber theme, with:

- Quick wins at the top.
- A sidebar index with per-severity counts (a drawer on phones); it opens the chosen `<details>` and scrolls
  to it.
- Native `<details>` collapsibles grouped by real protocol: the anonymous footprint, default credentials (5c)
  and provided credentials (5d) for the same protocol share one, with sub-sections.
- Summary cards.
- Findings sorted by severity (critical/high/medium/info color-coded) with a per-severity count strip under
  the heading.
- A copy button on every command. Commands are kept apart from notes, and "Copy commands" (labelled «Copiar
  comandos») only copies the runnable ones.
- A text filter and expand/collapse-all buttons.

Attempts with no success at all (a null session or default credential that opened nothing) collapse under an
"N attempts tried, none successful" line. Nothing is deleted; anything that did find something is shown in
full, expanded.

The known AD domain appears in the header and fills in the commands that need it (AS-REP
roast/Kerberoasting/`impacket-wmiexec`), and so does the DC's NetBIOS name in the Zerologon exploit: no
`DOMAIN`/`DC-NETBIOS` placeholders left to fill in by hand.

The suggested impacket scripts (`GetNPUsers`/`GetUserSPNs`) use the name you actually have installed:
`impacket-GetNPUsers` (the `impacket-scripts` apt package, the Kali default) or bare `GetNPUsers`
(`pip install impacket`), and `GetNPUsers.py` only if neither is found.

### `report.md`

The same report in **Markdown** (Quick wins, findings, ports, footprint, exploits and web), grouped by
protocol like the HTML, ready to paste into CPTS notes or writeups.

### `findings.json`

The full result as JSON, to reprocess it or feed it into a pentest report:

- ports, NSE scripts, footprints, domains and web;
- findings, each with `sev` and a `confidence` level;
- the `posture` exposure breakdown and the `mitre` ATT&CK map;
- `"preliminary": true/false`.

### Scoring & transparency

Every finding has a severity and, separately, a confidence level: not how much damage, but how sure it is.

- `confirmed`: observed first-hand.
- `inferred`: derived.
- `heuristic`: a pattern match you still have to check by hand.

It shows as a chip in the HTML, a `Conf.` column in the Markdown and the `confidence` field in JSON.

The report also has:

- an **exposure score (0–100)** from the detected signals (a triage heuristic, not confirmed compromise);
- a **CVSS v3.1** base score next to each CVE whose official NVD vector is known (the only verifiable number:
  nothing is made up);
- a **MITRE ATT&CK** appendix (mapped by pattern) and a severity-methodology appendix that explains how all of
  the above is derived.

### Coverage ledger ("absent ≠ clean")

A closing section lists **what was not checked and why** (opt-in phase off, sweep skipped, no credential):
katana crawl, ffuf fuzzing, nikto, dedicated CMS scan, nuclei, the UDP sweep and the authenticated path. That
way a thin report doesn't read as "the target is clean".

### AD attack-path reasoner

When the AD abuses palantir detects line up, it builds an in-memory directed graph
`(foothold) -[abuse]-> (target)` and runs its own Dijkstra (no neo4j, no BloodHound) to find the shortest,
most reliable chain to Domain Admin/krbtgt from your current foothold (anonymous, or authenticated once you
supply a domain credential).

Abuses it considers: DCSync, Zerologon (only checked with `--no-oscp-safe`), noPac, AD CS ESC1-16, abusable
ACLs over privileged groups or accounts, privileged group membership, delegation, reflective relay,
MSOL/AADConnect creds and AS-REP roasting.

The path comes out as a numbered chain of recommendations (step 1→2→3, each with its exact command) and as a
**Mermaid diagram** in `report.md` (GitHub and VS Code draw it; other viewers show a code block).

**It only recommends**: it proposes the chain and the command, and never runs it. When there are isolated AD
abuses but no complete chain from your current foothold, it says so.

### Version → CVE banner matching

(`_banner_cves`). The versions and banners palantir already captures (`-sV`, FTP/SMTP/SSH welcome banners,
whatweb, SNMP installed-software OIDs) are checked against a curated product+version → CVE table, each with a
copy-paste next step:

- ProFTPD mod_copy, CoreFTP <727, OpenSMTPD ≤6.6.2, vsftpd 2.3.4 backdoor.
- RDP BlueKeep, SMBGhost.
- PRTG <18.2.39, ColdFusion 8, Apache CGI Shellshock.
- OpenSSH <7.8 userenum.

A CVE with a known NVD vector also gets the CVSS v3.1 score described above.

> Change history in [`CHANGELOG.md`](../../CHANGELOG.md).
