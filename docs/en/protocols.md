# What it does for each protocol

[← Back to the README](../../README.md)

## FTP

Anonymous login + `LIST` (via `ftplib`, no external binary needed; works where nmap's `ftp-anon` fails against
a non-standard FTP).

## SMB / RPC

### Without credentials

- `smbclient -N -L` and a null session with `rpcclient`.
- `nxc smb --shares` with a null/guest/Administrator fallback. No probe file is written (`--no-write-check` on
  NetExec 1.5.x), unless `--no-oscp-safe`.
- Content spidering of readable shares (`smbclient recurse ON; ls`, read-only), flagging juicy files (keys,
  configs, GPP `Groups.xml`, backups, flags...).
- On a Domain Controller (Kerberos/LDAP), **Zerologon** (`nxc smb -M zerologon`, CVE-2020-1472, no credentials
  needed, against any DC). **By default only the command is suggested**, because the module runs the CVE's
  authentication bypass; with `--no-oscp-safe` it runs. If it comes back VULNERABLE it's usually the shortest
  path to Domain Admin in the whole run.
- If any anonymous session got in (null/guest), read-only AD enumeration: `--rid-brute` (users via IPC$) and,
  only if that session returns real data (RID cycling pulls users, or `--shares` already showed a readable
  share), `--users` and `--pass-pol`.
- Minimum length, complexity, history and lockout always come back as an `info` finding, with a separate
  warning if there's no account lockout at all.

The null-session `rpcclient` chain also:

- Runs `rpcclient getdompwinfo` at no extra cost: without `nxc`/`netexec` installed it still gets minimum
  length and complexity.
- Runs `enumdomgroups` and, on a DC, uses `querygroupmem` to get the membership of the high-value groups
  (Domain/Enterprise/Schema Admins, GPO Creators) and the domain's custom groups (RID≥1000, e.g. `Interns`).
- Resolves member RIDs to names already returned by `enumdomusers`/`enumdomgroups`, with no extra calls. That
  tells you who is a Domain Admin without any credentials, which neither `nxc`'s RID cycling nor a bare
  `enumdomusers` does.

A modern DC accepts the null/anonymous session (`[+]`) but then denies every read (RestrictAnonymous). There
`[+]` only means "session accepted", not "authorized", so palantir doesn't insist with `--users/--pass-pol`
(they'd return nothing) and flags that credentials are needed. Same if null/guest don't get in.

### SMB signing

It is read from `nxc`'s banner, which is always printed, even if the login fails.

- If signing is not required, `media` finding.
- If MSRPC (below) also confirms a coercion primitive (MS-RPRN/PrinterBug or MS-EFSR/PetitPotam) on the same
  host, it escalates to a critical **reflective relay** finding: you coerce the machine to authenticate to a
  listener you control and relay that authentication back to its own SMB with `ntlmrelayx`. That gives a
  session as the machine account, without cracking or stealing any password.

The combination happens after the full footprint (`run_one`), so it works the same after `--resume`.

### Share looting (on by default)

palantir downloads (read-only) to `<output>/loot/` every file under the per-file size cap from each readable
share, and greps their contents locally:

- secrets: private keys, `$ANSIBLE_VAULT`, GPP `cpassword`, AWS keys, hashes, `user:pass@` URLs...;
- high-value binaries, flagged by name (`.kdbx`, `.pfx`, `id_rsa`, `.keytab`...) with a per-type cracking next
  step.

Finds get their own "🗂️ Botín de shares SMB" report section. The matched value goes in the finding text (not
rendered as a fake command), and only real cracking recipes become commands.

- `--loot N` sets the per-file cap (default 2 MB; `--loot 10` = 10 MB).
- At most 800 files per share; `ADMIN$`, `C$`, `IPC$` and `print$` are not downloaded.
- `--no-loot` turns it off.
- The legacy nxc content spider (`--spider`, `nxc --spider SHARE --content`) still exists but only runs with
  `--no-loot`: looting already reads inside files, in more detail.

With `--aggressive` (on by default), also `enum4linux-ng -A`.

### With a domain credential

In phase 5d (see below):

- GPP cpassword in SYSVOL (`-M gpp_password`/`gpp_autologin`, MS14-025: old GPO passwords encrypted with an
  AES key Microsoft published).
- noPac (`-M nopac`, CVE-2021-42278/42287): with any domain account, no admin needed, checks whether the DC
  lets you impersonate a Domain Admin.

Once it gets a session (no admin needed), it adds two read-only posture checks from **NetExec 1.6.0**:

- onelogon (`-M onelogon`): reads SYSVOL GPOs for a Netlogon `VulnerableChannelAllowList` that leaves a secure
  channel insecure (machine account takeover).
- ntlmsign (`-M ntlmsign`): does the target require NTLM signing (KB5005413)? It makes two probe NTLM
  authentications, so **it doesn't run over Kerberos or on a guest session**. If signing isn't required,
  authentications can be relayed.

If a deployment share (REMINST/`DeploymentShare$`) is readable with the credential, wds_mdt (`-M wds_mdt`)
pulls the deployment credentials from the config files (Bootstrap.ini/CustomSettings.ini/unattend.xml, even
inside the `.wim` images, without downloading them): the domain-join account, the local admin, DSRM... It only
reads files the account can already see, like share looting.

## LDAP

`nxc ldap` with fallback. `--users` is the probe: `--groups`, `--pass-pol`, `-M get-desc-users` and `-M maq`
only run if it returns users. If the DC accepts an anonymous bind but doesn't allow reading, palantir says
credentials are needed and doesn't insist. Plus `ldapsearch` for naming contexts and trusts.

- **MachineAccountQuota** (`-M maq`): with MAQ>0 (Microsoft's default is 10), any domain account can create
  machine accounts, a precondition for noPac/RBCD/Shadow Credentials (`alta` finding). MAQ=0 is the
  recommended hardening (`info`).
- **Domain/forest trusts**: `nxc` has no `--trusts` flag for ldap (the method exists in its source, but no
  argument calls it), so palantir uses `ldapsearch` with the same base DN as `namingContexts`, read-only. It
  gives direction, type and whether the trust spans the partner's entire forest (key to the scope of an
  extra-SID or cross-forest Kerberoasting attack).
- `-M get-desc-users`: looks for forgotten passwords in the `description` field (a classic AD hygiene
  failure). It's a real `nxc` module that is run, not just suggested.

### With a credential (phase 5d)

With a valid credential (`-u/-p/-H`):

- MAQ (via `nxc`) and trusts run again, the latter with a simple `ldapsearch` bind (`-D user@domain -y FILE`):
  plaintext secret only, never with `-H`/hash, and the password is never on argv.
- `-M get-desc-users` runs again with the credential, for when anonymous bind is disabled.
- AS-REP roasting (`impacket-GetNPUsers ... -request`) and Kerberoasting
  (`impacket-GetUserSPNs ... -request`): each one asks the DC for every vulnerable account (no pre-auth / has
  SPN) and dumps the hashes, with no username wordlist.
- LAPS (`-M laps`): can this credential read the local admin password that LAPS rotates? If any domain account
  can, it's misconfigured (critical finding, often reused across machines).
- DCSync-rights: by default it suggests the read-only check `nxc ldap ... -M daclread ... RIGHTS=DCSync`; with
  `--no-oscp-safe` it runs `secretsdump.py -just-dc-user krbtgt`, which dumps only that one hash, never a full
  NTDS (see [exam use](exam.md)).
- adidnsdump: internal domain DNS over LDAP, without needing the zone to allow AXFR.

On a DC, the LDAP batch adds two cheap reads from **NetExec 1.6.0**:

- get-scriptpath (`-M get-scriptpath`): each account's `scriptPath`. The logon script in SYSVOL/NETLOGON often
  carries a cleartext `net use … /user:account password`.
- wds_mdt over LDAP (`-M wds_mdt`): WDS servers published in AD as a `connectionPoint` object. Their
  deployment shares are looted over SMB afterwards (see above).

LAPS, gMSA and GPP cpassword read attributes or files the credential is already allowed to see: that's
**enumeration** (allowed on the OSCP), not exploitation, so they run by default. Review this if your scope is
stricter.

### SCCM/MECM

With a cleartext password, one `ldapsearch` query on the `CN=System Management,CN=System` container tells
whether the domain has SCCM, with its site code and *management points* (`media` finding). The follow-ups are
printed as commands (`nxc -M sccm`, `sccmhunter find`/`smb`). If the container doesn't exist it isn't
mentioned; if it couldn't be checked (hash, no `ldapsearch`), the manual check is left, marked as NOT done.

### AD CS

With `certipy` installed and the AD domain already resolved, the same phase 5d runs `certipy find -vulnerable`
(read-only, lists CAs and templates over LDAP). If it flags any **ESC1-16**, that's a critical finding, and
the next step (`certipy req`, requesting the certificate) is left as a manual suggestion.

It is never chained automatically: requesting or forging a certificate is an active escalation, qualitatively
the same as a full NTDS dump (see Notes).

## WinRM / RDP / VNC / WMI (MSRPC)

`nxc` with the default-credential fallback. VNC checks unauthenticated access. MSRPC adds `impacket-rpcdump`
(RPC endpoints):

- If it exposes MS-RPRN/MS-PAR (network print spooler) or MS-EFSR (the EFSRPC interface, exposed on almost any
  DC by default, unlike the spooler), an `alta` finding with the `petitpotam.py`/`coercer` command ready
  (PrinterBug/PrintNightmare CVE-2021-34527 / PetitPotam CVE-2021-36942 surface).
- If SMB also doesn't require signing (above), it escalates to `critica` with the exact **reflective relay**
  command (`ntlmrelayx.py` against the machine's own SMB).

## MSSQL

`nxc mssql` with `sa`/no password (→ `xp_cmdshell` → RCE) and a null session.

## NFS

`showmount -e` + `nxc nfs --shares` (exports and permissions).

- If no NFSv3 export is visible but 2049 is listening, it suggests the NFSv4 pseudo-root mount path (with an
  idmap note).
- It reads `rpcinfo` output for NIS/`ypserv` exposure and, if found, gives the `ypcat` map-dump recipe (NIS
  maps can leak hashed or plaintext credentials).

## DNS

`version.bind`, `dig axfr` (zone transfer) and `dig any` for every discovered domain or one passed with
`--vhost`. If a domain is known (discovered, or via `--vhost`/hostname):

- **WHOIS**: registrar, creation and expiry dates, name servers.
- **Certificate Transparency** via `crt.sh`: real subdomains confirmed by an issued certificate, not guessed.
- **Passive DNS** via hackertarget.com (public API, no auth): subdomains with a DNS record that was seen, even
  if they never had HTTPS; complements `crt.sh`.
- The `_dmarc.<domain>` TXT record: if absent or `p=none`, the domain is **spoofable** (with an authorized
  `swaks` PoC); `p=quarantine` is informational; `p=reject` is clean.

Both subdomain sources feed phase 7's vhost fuzzing before the big wordlist.

If one of those subdomains points (CNAME) at an external service (S3, GitHub Pages, Heroku, Azure…) and nobody
owns the name any more, it flags a possible *subdomain takeover*:

- **crítica** (critical): registering the name is enough;
- **alta** (high): the provider sets some condition (it says which);
- **baja** (low): it can't be claimed and only the DNS record is left over.

If the site answers normally there's no finding. It claims nothing.

A subdomain doesn't necessarily belong to **this** machine. Only the ones pointing at the target go to
`/etc/hosts` with its IP. Those resolving to another IP are listed with theirs, and the ones seen only in
public sources wait until phase 7 confirms them.

## Kerberos (88)

Confirms it's a Domain Controller and, before anything else in this block, **auto-syncs the local clock**
against it (`sudo -n ntpdate <target>`, non-interactive: with no cached `sudo` it fails at once instead of
hanging on a password prompt).

Kerberos rejects tickets with more than ~5 minutes of clock skew (`MaxClockSkew`), and a stale clock is the #1
reason `kerbrute`/`GetNPUsers`/`GetUserSPNs`/`secretsdump -k` fail with `KRB_AP_ERR_SKEW` even when the
credentials are correct. On success it's logged as an `info` finding; on failure it falls back to a manual
`ntpdate`/`rdate` suggestion.

### User enumeration

If the AD domain is known (discovered, or via `--vhost`/`-D`) and `kerbrute` is installed, it enumerates users
over Kerberos pre-auth (`kerbrute userenum`). It is the last resort, for a **hardened DC** where null SMB and
anonymous LDAP give you nothing:

- Kerberos is processed after SMB/LDAP in this phase: if the anonymous session already enumerated users,
  `kerbrute` doesn't run.
- If you passed credentials (`-u`/`-p`/`-H`/`--creds-file`), it first waits for phase 5d to try them (the
  authoritative SMB `--rid-brute`/LDAP `--users`), and only falls back to `kerbrute` if that credential found
  nobody.

It is **read-only with no lockout risk**: it sends an AS-REQ per name and checks whether the KDC says "unknown
principal" or "needs pre-auth". It never tries a password, never increments `badPwdCount` and never locks an
account (unlike `passwordspray`).

Wordlists:

- It tries `jsmith.txt` first
  ([insidetrust/statistically-likely-usernames](https://github.com/insidetrust/statistically-likely-usernames)):
  `first.last`/`flast`/`lastf`... patterns built from the most common given and family names. It guesses real
  employee accounts, not just the obvious `administrator`-style ones that RID cycling or anonymous enumeration
  already give you.
- It must be at `/usr/share/wordlists/statistically-likely-usernames/jsmith.txt`: it isn't bundled in seclists
  (`--install-missing` downloads it, or install it by hand).
- Otherwise it falls back to a small seclists wordlist (seconds). `jsmith.txt` takes minutes, nowhere near the
  hours of an xato-10M run, and the time cap adjusts to whichever is used.
- Pass `--userenum-wordlist` a big one (e.g. xato-10M) for a thorough sweep; `--no-userenum` disables it.

Users found are dumped to `ad_users.txt` (ready for AS-REP roasting or spraying) and accounts with no pre-auth
are flagged as **AS-REP roastable** (a crackable hash with no credentials).

### Spraying and blind Kerberoasting

Without credentials, palantir also leaves two commands ready to run **by hand**:

- Username = password (`kerbrute passwordspray --user-as-pass`): one attempt per account. **Every failure
  counts towards account lockout**, so check the policy first. The list is filtered: `krbtgt` and `Guest` are
  disabled out of the box and would make `--safe` abort before trying the rest.
- Blind Kerberoasting (`GetUserSPNs -no-preauth ACCOUNT -usersfile ad_users.txt`): if any account doesn't
  require pre-authentication, it can be used to request everyone else's service tickets without a password.
  The ones with an SPN return a crackable hash (hashcat 13100/19700). It uses `-dc-host` rather than `-dc-ip`,
  because impacket 0.13.1 ignores `-dc-ip` in that mode.

With **`--spray PASS`** (see the flags table), after footprinting palantir sprays that password against those
same `ad_users.txt` entries with `kerbrute passwordspray --safe`, with no need for `-u`.

**Docker API (2375/2376)**: a read-only GET to `/version`. If it answers unauthenticated, a critical finding
with the host-mount command ready (trivial RCE).

## SMTP

`EHLO` + `VRFY` (via `smtplib`); detects user enumeration and open relay.

## IMAP/POP3

Banner + a plaintext-mail warning (no TLS).

**SSH**: algorithms, methods and hostkeys (NSE) + next steps.

- From that same `ssh2-enum-algos` output it flags **Terrapin** (CVE-2023-48795) and weak CBC/MAC/host-key/KEX
  algorithms, with an `ssh-audit` follow-up.
- After a confirmed SSH credential, it adds post-foothold recommendations (`linpeas`/`pspy`/`lse.sh`).

## SNMP

`snmpwalk -c public` and, if it answers, a targeted walk of juicy OIDs: processes and their arguments
(credentials on the command line), installed software, Windows users and local ports. With `--aggressive`
(on by default), `onesixtyone` (community brute force).

**Networks and disks.** From the agent's tables it pulls:

- the host's other IPs (a second network to pivot into) and its IPv6 (firewalls sometimes only filter IPv4);
- the routes and the neighbours in the ARP table;
- disks and folders mounted from another server.

It drops what adds nothing: loopback, the default route, the target's own network and stock mounts.

**SNMPv3.** If no community shows everything, it checks whether the agent speaks v3 and, with no password,
which users exist (about thirty common names, plus any found in the contact email) and whether any of them
reads without authenticating. If so, it walks the tree with that user.

- It tries a made-up name first: if the agent doesn't reject it, it can't tell users apart and none is
  reported as valid.
- Passwords are not tried: the command is printed instead. Don't use `hydra` for that, because in SNMPv3 it
  reports the first one it tries as valid.
- `--no-aggressive` skips the name check.

## Web / IIS

A quick recon pass:

- `whatweb` (fingerprint) + NSE headers.
- `wafw00f`: detects a WAF before phase 6/7 fuzz; if there is one, it suggests `--stealth`.
- On IIS/ASP.NET: 8.3 short-name enumeration and a WebDAV check.

### Read-only checks

- `OPTIONS` (which methods are actually allowed + WebDAV).
- A content-verified GET of typical sensitive files: `trace.axd`, `elmah.axd`, `web.config`, `.git/HEAD`,
  `server-status`, `.env`, `phpinfo`, `.well-known/security.txt` and `.well-known/openid-configuration`.
  Checking the content avoids false positives from servers that answer 200 to everything.
- **OpenAPI/Swagger** spec discovery.
- **`.svn`/`.hg`/`.DS_Store`** exposure, confirmed by content.
- A reflected-**Origin CORS** check: sends an attacker `Origin` header and flags it if it's echoed back.
- A favicon hash (own MurmurHash3, no `mmh3` dependency; Shodan-style, for infrastructure pivoting).
- **GraphQL** endpoint detection with an introspection hint.
- Passive **JWT** detection: flags `alg:none`/`HS*` tokens in the body or `Set-Cookie`, each with its own
  `jwt_tool` command.
- `robots.txt`: requests every path (on the root site and on each vhost) and shows the ones that answer. If
  it's the stock WordPress, Joomla or Drupal file, only the paths someone added.
- Missing security headers: HSTS (only over https), X-Content-Type-Options, Content-Security-Policy, and
  X-Frame-Options or CSP with `frame-ancestors` (either counts: it's only a finding if both are missing, i.e.
  clickjacking is actually possible).

Anything that **writes** to the target (`davtest`) stays a suggestion.

### Opt-in scanners

- `nikto` stays a suggestion unless you pass `--nikto` (a full vulnerability and configuration scan, several
  minutes per service). With the flag it runs, without its default-password guessing or its PUT/DELETE test,
  which are suggested by hand; its item count and the most interesting items become findings.
- `--cms-scan`: if `whatweb` detected **WordPress**, **Joomla** or **Drupal**, runs
  `wpscan`/`joomscan`/`droopescan`, at the same time cost. It reports version, vulnerable
  plugins/themes/modules and users; on WordPress, also the reachable `wp-config.php` backups and database
  dumps.
- A CMS under a directory `ffuf` found (`/blog/`, `/wordpress/`…) is detected too: it becomes a finding with
  its command and, with `--cms-scan`, it gets scanned.
- `--crawl` runs `katana`, which follows links, JS and forms (it doesn't guess paths like ffuf), capped at
  depth 3 / 60 pages. On what it finds it flags SSTI/SSRF candidate parameters by name (with a detection
  polyglot / OOB+metadata recipe), JWTs inside crawled JS bundles, hidden parameters via
  `arjun`/`paramspider`, and header/stack-based hints for cache poisoning, request smuggling and WebSocket
  (CSWSH) testing.
- `--nuclei` runs `nuclei` (ProjectDiscovery): community templates for known CVEs, exposures and
  misconfigurations, filtered to `low+` severity (dropping the `info` tech-detection noise).

For any other product `whatweb` recognizes with its own signature (Jenkins, Grafana, Tomcat, phpMyAdmin,
Webmin...), it's left as a manual suggestion to check
[DefaultCreds-cheat-sheet](https://github.com/ihebski/DefaultCreds-cheat-sheet). palantir only points you to
the tool, it doesn't run the lookup.

## MySQL / PostgreSQL / Oracle / IPMI / Redis / rsync

NSE + next steps (`LOAD_FILE`/`INTO OUTFILE`, `COPY ... FROM PROGRAM`, `oracle-sid-brute`, `ipmi_dumphashes`,
unauthenticated Redis, rsync modules).

PostgreSQL uses the `psql` client; if it isn't installed and NetExec ships the `psql` protocol (1.6.0+),
`nxc psql` is the fallback (login, superuser via `(Pwn3d!)`, and database/table listing).

## Elasticsearch (9200) / CouchDB (5984) / Memcached (11211)

**Unauthenticated** access check (direct read: banner/indices, `_all_dbs`, `stats`) + a dump command as next
step.

## AJP (8009) / Java RMI (1099)

Exploitation next steps (Ghostcat CVE-2020-1938; `rmi-dumpregistry`/deserialization).

**MongoDB / Telnet**: anonymous access / banner + default credentials.

**TFTP (69) / NTP (123)**: NSE + read-only next steps.

## Finger (79)

**Unauthenticated** user enumeration (a short list of typical account names, one query per name, not brute
force) + the `finger` NSE script. Any users found are useful for spraying, AS-REP or SSH (`alta` finding).

**IPP / CUPS (631)**: `cups-info`/`cups-queue-info` + CUPS version (a hint at the CVE-2024-4717x
`cups-browsed` chain: RCE via a malicious printer, to be verified by hand).

**X11 (6000-6009)**: `x11-access`. If the display accepts clients with no access control (`xhost +`), an
`alta` finding with the screen-capture and keylogging commands.

**git daemon (9418)**: an exported repo (`--export-all`/`git-daemon-export-ok`) can be **cloned without
authentication, full history included** (secrets in old commits). It leaves commands to try typical repo
names.

## Every protocol prints concrete next steps

(a ready-to-copy command; e.g. the real `mount` command for an NFS export, or the `no_root_squash`
escalation).
