# What it does for each protocol

[← Back to the README](../../README.md)

## FTP

Anonymous login + `LIST` (via `ftplib`, no external binary needed; works where nmap's `ftp-anon` fails against a non-standard FTP).

## SMB / RPC

`smbclient -N -L`, null-session `rpcclient`, `nxc smb --shares` with a null/guest/Administrator fallback (no probe file written: `--no-write-check` on NetExec 1.5.x, unless `--no-oscp-safe`); **content spidering of readable shares** (`smbclient recurse ON; ls`, read-only) flagging juicy files (keys, configs, GPP `Groups.xml`, backups, flags...); if it's a **Domain Controller** (Kerberos/LDAP), **Zerologon** (`nxc smb -M zerologon`, CVE-2020-1472, **no credentials needed**, against any DC — **by default only the command is suggested**, because the module runs the CVE's authentication bypass; with `--no-oscp-safe` it runs, and if it comes back VULNERABLE it's usually the shortest path to Domain Admin in the whole run) and, **if any anonymous session got in** (null/guest), **read-only AD enum**: `--rid-brute` (users via IPC$) and, **only if that session actually returns real data** (RID cycling pulls users, or `--shares` already showed a readable share), `--users` and `--pass-pol` (minimum length, complexity, history and lockout always come back as an `info` finding — it used to only fire when lockout was weak — with a separate warning if there's no account lockout at all).

Without `nxc`/`netexec`, `rpcclient getdompwinfo` (added to the `rpcclient` chain above at zero extra cost) still gets minimum length + complexity from a null session. That same null-session `rpcclient` chain also runs **`enumdomgroups`** and, on a DC, for the **high-value** groups (Domain/Enterprise/Schema Admins, GPO Creators) and the domain's **custom** groups (RID≥1000, e.g. `Interns`), queries their **membership** with `querygroupmem` and resolves member RIDs to names already returned by `enumdomusers`/`enumdomgroups` (no extra calls) — knowing **who** is a Domain Admin without any credentials at all, something neither `nxc`'s RID cycling nor a bare `enumdomusers` gave you.

A modern DC **accepts** the null/anonymous session (`[+]`) but then **denies every read** (RestrictAnonymous): in that case `[+]` only means "session accepted", not "authorized", so palantir doesn't insist with `--users/--pass-pol` (they'd return nothing anyway) and flags that credentials are needed instead.

Same if null/guest don't get in at all. **SMB signing**: read from `nxc`'s banner (which it ALWAYS prints, even if the login fails) — if it's NOT required, `media` finding; if MSRPC (below) also confirms a coercion primitive (MS-RPRN/PrinterBug or MS-EFSR/PetitPotam) on the SAME host, palantir escalates to a CRITICAL **reflective relay** finding: coercing the machine to authenticate to a listener you control and relaying that same authentication straight back to its OWN SMB with `ntlmrelayx` gets you a session as that machine's own computer account, without cracking or stealing any password (the combination happens after the full footprint, in `run_one`, so it works the same on a fresh run as after `--resume`).

**Share looting is ON by default**: palantir **downloads** (read-only) every file under a per-file size cap from each readable share to `<output>/loot/` and greps their *contents* locally for value-bearing secrets (private keys, `$ANSIBLE_VAULT`, GPP `cpassword`, AWS keys, hashes, `user:pass@` URLs…), also flagging high-value binaries by name (`.kdbx`, `.pfx`, `id_rsa`, `.keytab`…) with a per-type cracking next step.

The finds get their own **"🗂️ Botín de shares SMB"** report section, the matched value goes in the finding text (not rendered as a fake command), and only real crack recipes become commands. `--loot N` just sets the per-file cap (default 2 MB; `--loot 10` = 10 MB); `--no-loot` turns it off. The legacy nxc content-spider (`--spider`, `nxc --spider SHARE --content`) still exists but only runs with `--no-loot`, since default looting already reads inside files and in more detail.

With `--aggressive`, `enum4linux-ng -A`. With a domain credential (phase 5d, see below) it also looks for **GPP cpassword** in SYSVOL (`-M gpp_password`/`gpp_autologin`, MS14-025: old GPO passwords encrypted with an AES key Microsoft published) and checks **noPac** (`-M nopac`, CVE-2021-42278/42287: with ANY domain account, no admin needed, confirms whether the DC lets you impersonate a Domain Admin).

Once it gets a session (no admin needed), palantir adds two read-only posture checks from **NetExec 1.6.0**: **onelogon** (`-M onelogon`, reads SYSVOL GPOs for a Netlogon `VulnerableChannelAllowList` that leaves an insecure secure channel → machine-account takeover) and **ntlmsign** (`-M ntlmsign`, does the target REQUIRE NTLM signing, KB5005413? — it makes two probe NTLM authentications, so it's **not run over Kerberos or on a guest session**; if signing isn't required, authentications are relayable). And if a **deployment share** (REMINST/`DeploymentShare$`) is readable with the credential, **wds_mdt** (`-M wds_mdt`) pulls the deployment credentials from the config files (Bootstrap.ini/CustomSettings.ini/unattend.xml, **even inside the `.wim` images**, without downloading them): the domain-join account, the local admin, DSRM… It's reading files the account can already see, like share looting.

## LDAP

`nxc ldap` with fallback: `--users` is the **probe**, and `--groups`/`--pass-pol`/`-M get-desc-users`/**`-M maq`** only fire **if that `--users` actually returns users** (an anonymous bind the DC accepts but doesn't authorize to read returns nothing — palantir then flags that credentials are needed instead of insisting with flags that would return the same nothing) + `ldapsearch` naming contexts/**trusts**.

**MachineAccountQuota** (`-M maq`): if MAQ>0 (Microsoft's default is 10), ANY domain account can create machine accounts — a precondition for noPac/RBCD/Shadow Credentials (`alta` finding); MAQ=0 is the recommended hardening (`info`). **Domain/forest trusts**: `nxc` has NO `--trusts` flag for ldap (confirmed by reading its source — the method exists but no CLI argument calls it), so palantir uses `ldapsearch` instead (same base DN as `namingContexts`, READ-ONLY): direction, type, and whether the trust spans the partner's ENTIRE forest (key to the scope of an extra-SID/cross-forest Kerberoasting attack).

With a credential (phase 5d) both repeat: MAQ via `nxc` again, trusts via a simple `ldapsearch` bind (`-D user@domain -y FILE` — plaintext secret ONLY, never with `-H`/hash, password never on argv). **`-M get-desc-users`** looks for forgotten passwords in the `description` field (a classic AD hygiene failure — a real `nxc` module, actually run, not just suggested; **phase 5d repeats it with the provided credential too**, for when anonymous bind is disabled).

With a valid credential (`-u/-p/-H`), phase 5d also runs **AS-REP roasting** (`impacket-GetNPUsers ... -request`) and **Kerberoasting** (`impacket-GetUserSPNs ... -request`): each one queries the DC directly for EVERY vulnerable account (no-preauth / has-SPN) and dumps the hashes, with no dependency on a username wordlist.

It also checks **LAPS** (`-M laps`: can this credential read the local admin password LAPS rotates automatically? If any domain account can, it's misconfigured — critical finding, often reused across machines), **DCSync-rights** (by default it suggests the read-only check `nxc ldap ... -M daclread ... RIGHTS=DCSync`; with `--no-oscp-safe` it runs `secretsdump.py -just-dc-user krbtgt`, which dumps ONLY that one hash, never a full NTDS — see [exam use](exam.md)) and **adidnsdump** (internal domain DNS over LDAP, without depending on the zone allowing AXFR).

On a DC, the LDAP batch adds two cheap reads from **NetExec 1.6.0**: **get-scriptpath** (`-M get-scriptpath`, each account's `scriptPath` — the logon script in SYSVOL/NETLOGON often carries a cleartext `net use … /user:account password`) and **wds_mdt** over LDAP (`-M wds_mdt`, WDS servers published in AD as a `connectionPoint` object; their deployment shares are looted over SMB afterwards, see above). LAPS, gMSA and GPP cpassword read attributes/files the credential is already authorized to see: that's **enumeration** (allowed on the OSCP), not exploitation, so they run by default; review it if your scope is stricter.

**SCCM/MECM**: with a cleartext password, one `ldapsearch` query scoped to the `CN=System Management,CN=System` container tells whether the domain has SCCM, with its site code and *management points* (`media` finding). The follow-ups are printed as commands (`nxc -M sccm`, `sccmhunter find`/`smb`). If the container doesn't exist it isn't mentioned; if it couldn't be checked (hash, no `ldapsearch`), the manual check is left, marked as NOT done.

That same phase 5d, with `certipy` installed and the AD domain already resolved, also runs `certipy find -vulnerable` (AD CS: READ-ONLY, enumerates CAs/templates over LDAP) — if it flags any **ESC1-16**, that's a CRITICAL finding with the next step (`certipy req`, requesting the certificate) left as a **manual suggestion**, never chained automatically (requesting/forging a certificate is an active escalation, qualitatively the same as a full NTDS dump — see Notes).

## WinRM / RDP / VNC / WMI (MSRPC)

`nxc` with the default-credential fallback; VNC checks unauthenticated access; MSRPC adds `impacket-rpcdump` (RPC endpoints) — if it exposes **MS-RPRN/MS-PAR** (network print spooler) or **MS-EFSR** (the EFSRPC interface, exposed on almost any DC by default, unlike the spooler), an `alta` finding with the `petitpotam.py`/`coercer` command ready to go (PrinterBug/PrintNightmare CVE-2021-34527 / PetitPotam CVE-2021-36942 surface) — and, if SMB also doesn't require signing (above), palantir escalates to `critica` with the exact **reflective relay** command (`ntlmrelayx.py` against the machine's own SMB).

## MSSQL

`nxc mssql` with `sa`/no password (→ `xp_cmdshell` → RCE) and a null session.

## NFS

`showmount -e` + `nxc nfs --shares` (exports and permissions); if no NFSv3 export is visible but 2049 is listening, suggests the NFSv4 pseudo-root mount path (with an idmap note). Also reads `rpcinfo` output for **NIS/`ypserv`** exposure and, if found, gives the `ypcat` map-dump recipe (NIS maps can leak hashed/plaintext credentials).

## DNS

`version.bind`, `dig axfr` (zone transfer) + `dig any` for every discovered domain or one passed with `--vhost`. If a domain is known (discovered, or via `--vhost`/hostname): **WHOIS** (registrar/creation-expiry dates/name servers), **Certificate Transparency** via `crt.sh` (real subdomains confirmed by an issued certificate, never guessed) and **passive DNS** via hackertarget.com (public, unauthenticated API: subdomains with a seen DNS record, even if they never had HTTPS — complements `crt.sh`) — both sources feed phase 7's vhost fuzzing before the big wordlist.

If one of those subdomains points (CNAME) at an external service —S3, GitHub Pages, Heroku, Azure…— and nobody owns the name any more, it flags a possible *subdomain takeover*: **crítica** (critical) if registering the name is enough, **alta** (high) if the provider sets some condition (it says which), **baja** (low) if it can't be claimed and only the DNS record is left over. If the site answers normally there's no finding. It claims nothing.

A subdomain doesn't necessarily belong to **this** machine: only the ones pointing at the target go to `/etc/hosts` with its IP. Those resolving to another IP are listed with theirs, and the ones seen only in public sources wait until phase 7 confirms them.

Also reads the domain's `_dmarc.<domain>` TXT record: an absent record or `p=none` flags the domain as **spoofable** (with an authorized `swaks` PoC), `p=quarantine` is informational, `p=reject` is clean.

## Kerberos (88)

Confirms it's a Domain Controller and, before anything else in this block, **auto-syncs the local clock** against it (`sudo -n ntpdate <target>`, non-interactive — fails instantly with no cached `sudo` rather than hanging on a password prompt): Kerberos rejects tickets with more than ~5 minutes of clock skew (`MaxClockSkew`), and a stale clock is the #1 reason `kerbrute`/`GetNPUsers`/`GetUserSPNs`/`secretsdump -k` fail here with `KRB_AP_ERR_SKEW` even when the credentials/attack are otherwise correct; on success it's logged as an `info` finding, on failure it falls back to a manual `ntpdate`/`rdate` suggestion.

Then, if the AD domain is known (discovered, or via `--vhost`/`-D`) and `kerbrute` is installed, **really enumerates users over Kerberos pre-auth** (`kerbrute userenum`): the fallback that finds users on a **hardened DC** where null SMB / anonymous LDAP give you nothing — and it's genuinely a last resort, not the first thing tried: Kerberos (88) is now processed *after* SMB/LDAP in this same phase, so if the anonymous session already enumerated users, kerbrute doesn't even run; and if you passed credentials (`-u`/`-p`/`-H`/`--creds-file`), it waits for phase 5d's authoritative SMB `--rid-brute`/LDAP `--users` with that credential first, only falling back to kerbrute afterward if that credential didn't turn up anyone.

It's **read-only with zero lockout risk**: it sends an AS-REQ per name and checks whether the KDC says "unknown principal" or "needs pre-auth" — **it never tries a password, never increments `badPwdCount`, never locks an account** (unlike `passwordspray`). It automatically tries **`jsmith.txt`** first ([insidetrust/statistically-likely-usernames](https://github.com/insidetrust/statistically-likely-usernames): `first.last`/`flast`/`lastf`... patterns built from the most common given/family names — guesses real **employee** accounts, not just the obvious `administrator`-style ones RID cycling/anonymous enum already give you) if it's installed at `/usr/share/wordlists/statistically-likely-usernames/jsmith.txt` (not bundled in seclists; `--install-missing` downloads it on its own — see below — or install it by hand); otherwise it falls back to a **small** seclists wordlist (seconds; jsmith.txt takes minutes, not seconds, but nowhere near the hours an xato-10M run would — the time cap adjusts itself depending on which one is in use).

Pass **`--userenum-wordlist`** a big one (e.g. xato-10M) if you want a thorough sweep, and **`--no-userenum`** disables it. Users found get dumped to `ad_users.txt` (ready for AS-REP roasting / spraying) and accounts with **no pre-auth** get flagged as **AS-REP roastable** (a crackable hash with zero credentials).

Without credentials, palantir also leaves two commands ready to run **by hand**:

- **Username = password** (`kerbrute passwordspray --user-as-pass`): one attempt per account. Every failure counts towards account lockout, so check the policy first. The list is filtered: `krbtgt` and `Guest` are disabled out of the box and would make `--safe` abort before trying the rest.
- **Blind Kerberoasting** (`GetUserSPNs -no-preauth ACCOUNT -usersfile ad_users.txt`): if any account doesn't require pre-authentication, it can be used to request everyone else's service tickets without a password. The ones with an SPN return a crackable hash (hashcat 13100/19700). It uses `-dc-host` rather than `-dc-ip`, because impacket 0.13.1 ignores `-dc-ip` in that mode.

With **`--spray PASS`** (see the flags table) palantir automatically sprays that password against those same `ad_users.txt` entries with `kerbrute passwordspray --safe` right after footprinting — no need to give it `-u`. **Docker API (2375/2376)** → a read-only GET to `/version`; if it answers unauthenticated, a CRITICAL finding with the host-mount command ready (trivial RCE).

## SMTP

`EHLO` + `VRFY` (via `smtplib`); detects user enumeration and open relay.

## IMAP/POP3

Banner + a plaintext-mail warning (no TLS). **SSH** → algorithms/methods/hostkeys (NSE) + next steps; from that same `ssh2-enum-algos` output it also flags **Terrapin** (CVE-2023-48795) and weak CBC/MAC/host-key/KEX algorithms, with an `ssh-audit` follow-up. After a confirmed SSH credential, adds **post-foothold** enumeration recommendations (`linpeas`/`pspy`/`lse.sh`).

## SNMP

`snmpwalk -c public` and, if it answers, a **targeted walk of juicy OIDs**: processes and **their arguments** (credentials on the command line), installed software, Windows users and local ports; with `--aggressive`, `onesixtyone` (community brute force).

**Networks and disks:** from the agent's tables it pulls the host's **other IPs** (a second network to pivot into), its **IPv6** (firewalls sometimes only filter IPv4), the **routes**, the **neighbours** in the ARP table, and **disks and folders mounted** from another server. Whatever adds nothing is dropped: loopback, the default route, the target's own network and stock mounts.

**SNMPv3:** if no community shows everything, it checks whether the agent speaks v3 and, with no password, **which users exist** (about thirty common names, plus any found in the contact email) and whether any of them **reads without authenticating**; if so, it walks the tree with that user. It tries a made-up name first: if the agent doesn't reject it, it can't tell users apart and none is reported as valid. Passwords are not tried: the command is printed instead. Don't use `hydra` for that, because in SNMPv3 it reports the first one it tries as valid. `--no-aggressive` skips the name check.

## Web / IIS

A quick recon pass: `whatweb` (fingerprint) + NSE headers + **`wafw00f`** (WAF detection BEFORE phase 6/7 fuzz; if there's one, suggests `--stealth`); if it's **IIS/ASP.NET**, **8.3 short-name** enumeration and a **WebDAV** check. Plus an **automatic read-only check**: `OPTIONS` (which methods are actually allowed + WebDAV) and a content-**verified** GET of typical sensitive files (`trace.axd`, `elmah.axd`, `web.config`, `.git/HEAD`, `server-status`, `.env`, `phpinfo`) **and of `.well-known/security.txt` + `.well-known/openid-configuration`** — the content check avoids the false positive of a server that answers 200 to everything.

Also read-only, a handful of extra GETs: **OpenAPI/Swagger** spec discovery; **`.svn`/`.hg`/`.DS_Store`** VCS exposure with content confirmation; a reflected-**Origin CORS** check (sends an attacker `Origin` header, flags it if it's echoed back); a **favicon hash** (pure MurmurHash3, no `mmh3` dependency — Shodan-style, for infrastructure pivoting); **GraphQL** endpoint detection with an introspection hint; and passive **JWT** detection (flags `alg:none`/`HS*` tokens in the body or `Set-Cookie`, each with its own `jwt_tool` command).

From **`robots.txt`** it requests every path (on the root site and on each vhost) and shows the ones that answer. If it's the stock WordPress, Joomla or Drupal file, only the paths someone added.

**Missing security headers**: HSTS (only over https), X-Content-Type-Options, Content-Security-Policy, and X-Frame-Options **or** CSP with `frame-ancestors` (either counts — it's only a finding if both are missing, i.e. clickjacking is actually possible). Anything that **writes** to the target (`davtest`) stays a suggestion.

`nikto` also stays a suggestion **unless you pass `--nikto`** (opt-in: a full vuln/config scan, several minutes per service — with the flag it actually runs, without its default-password guessing or its PUT/DELETE test, and its item count and the most interesting items become findings). If `whatweb` detected **WordPress**, **Joomla** or **Drupal**, `--cms-scan` (opt-in, same time cost) runs `wpscan`/`joomscan`/`droopescan`: version, vulnerable plugins/themes/modules, enumerated users, and on WordPress the reachable `wp-config.php` backups and database dumps. A CMS living under a directory `ffuf` found (`/blog/`, `/wordpress/`…) is detected too: it becomes a finding with its command and, with `--cms-scan`, it gets scanned.

For **any other product `whatweb` recognizes with its own signature** (Jenkins, Grafana, Tomcat, phpMyAdmin, Webmin...), it's left as a **manual suggestion** to check [DefaultCreds-cheat-sheet](https://github.com/ihebski/DefaultCreds-cheat-sheet) — palantir only points you to the tool, it doesn't run the lookup for you.

**`--crawl`** (opt-in) runs `katana`: follows links/JS/forms for real (doesn't guess paths like ffuf), capped at depth 3 / 60 pages — and on top of the pages/forms it finds, flags **SSTI/SSRF candidate parameters** by name (with a detection polyglot / OOB+metadata recipe), JWTs inside crawled JS bundles, hidden parameters via `arjun`/`paramspider`, and header/stack-gated hints for cache poisoning, request smuggling and WebSocket (CSWSH) testing.

**`--nuclei`** (opt-in) runs `nuclei` (ProjectDiscovery): community templates for known CVEs, exposures and misconfigurations, filtered to `low+` severity (dropping the `info`-level tech-detection noise).

## MySQL / PostgreSQL / Oracle / IPMI / Redis / rsync

Consolidates NSE + next steps (`LOAD_FILE`/`INTO OUTFILE`, `COPY ... FROM PROGRAM`, `oracle-sid-brute`, `ipmi_dumphashes`, unauthenticated Redis, rsync modules). PostgreSQL uses the `psql` client; if it isn't installed and NetExec ships the `psql` protocol (1.6.0+), `nxc psql` is used as a fallback (login, superuser via `(Pwn3d!)`, and database/table listing).

## Elasticsearch (9200) / CouchDB (5984) / Memcached (11211)

**unauthenticated**-access check (direct read: banner/indices, `_all_dbs`, `stats`) + a dump command as next step.

## AJP (8009) / Java RMI (1099)

Exploitation next steps (Ghostcat CVE-2020-1938; `rmi-dumpregistry`/deserialization). **MongoDB / Telnet** → anonymous access / banner + default credentials. **TFTP (69) / NTP (123)** → NSE + read-only next steps.

## Finger (79)

**unauthenticated** user enumeration (a short list of typical account names, one query per name — not brute force) + the `finger` NSE script; any users found feed spraying/AS-REP/SSH (`alta` finding). **IPP / CUPS (631)** → `cups-info`/`cups-queue-info` + CUPS version (a hint at the CVE-2024-4717x `cups-browsed` chain: RCE via a malicious printer — manual verification).

**X11 (6000-6009)** → `x11-access`: if the display accepts clients with no access control (`xhost +`), an `alta` finding with the screen-capture/keylogging commands. **git daemon (9418)** → an exported repo (`--export-all`/`git-daemon-export-ok`) can be **cloned unauthenticated, full history included** (secrets in old commits); commands to try typical repo names.

## Every protocol prints concrete next steps

(a ready-to-copy command; e.g. the real `mount` command for an NFS export, or the `no_root_squash` escalation).
