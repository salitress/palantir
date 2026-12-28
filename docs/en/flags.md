# Flags

[← Back to the README](../../README.md)

## Targets

| Flag | What it does |
|---|---|
| `target` | IP, CIDR (`10.10.10.0/24`), range (`10.10.10.1-20`), hostname, or several separated by commas (space-separated only inside quotes: `'10.10.10.5 10.10.10.6'`). |
| `--targets FILE` | File with targets (one per line; `#` comments). |
| `--add-hosts` / `--no-add-hosts` | Add discovered domains to `/etc/hosts` without asking, or never. Asks by default. Names pointing at another machine are left out. |
| `--no-sweep` | Turns off phase 0, the ping sweep (`nmap -sn`) that drops dead IPs from a CIDR or range. Use it if targets block ICMP. Phase 0 is on by default, except under `--tunnel`. |
| `--jobs N` / `-j` | Targets to scan in parallel (default `1`). [more](#--jobs) |

## Scanning

| Flag | What it does |
|---|---|
| `--top` | Only the 1000 most common ports in phase 1 (faster). |
| `--aggressive` / `--no-aggressive` | A second nmap with `vuln`/backdoor scripts (detection only; see `--no-oscp-safe`) and deep footprinting (`enum4linux-ng`, `onesixtyone`). On by default; `--no-aggressive` turns it off (faster and quieter). |
| `--no-oscp-safe` | Turns off OSCP-safe mode (on by default) and brings back automatic post-exploitation. [more](#--no-oscp-safe) |
| `--udp` / `--no-udp` | UDP sweep of the key ports (SNMP, IPMI…). On by default as root. |
| `--stealth` | nmap `-T2 -f`; ffuf with fewer threads, a delay and a normal User-Agent. Much slower. |
| `--source-port PORT` | Source port for nmap and the banner grabbing (evasion with ports like 53/DNS). |
| `--tcp-connect` (`--connect`) | Forces connect scan (`-sT`) even as root, instead of SYN (`-sS`). For WSL2 mirrored networking + VPN, where raw SYN packets get lost and nmap sees the host up with 0 ports. Without this flag, palantir already retries with `-sT` if the SYN scan finds nothing. |
| `--tunnel` (`--pivoting`, `--pivot`) | Scan suited to pivoting/tunneling (ligolo-ng, chisel, sshuttle, `ssh -D`, SOCKS/proxychains, Meterpreter, WSL2+VPN…). [more](#--tunnel) |
| `--resume` | Reuses what an earlier scan already did. Credentials you provide are always tried. [more](#--resume) |
| `--port PORTS` | Restricts the whole scan to these ports (`80,443,38490`) instead of `-p-`/`--top-ports`, and ignores `--top`. For when you already know the port (e.g. HTB Academy labs). It has no short alias because `-p` is `--pass`. |
| `--min-rate N` | Minimum nmap packets per second (default `5000`). Higher is faster and noisier. Ignored with `--stealth` and with `--tunnel`. |
| `--no-scripts` / `--no-banner` / `--no-footprint` / `--no-searchsploit` / `--no-fuzz` / `--no-html` | Skip that phase. `--no-html` drops every report, not just the HTML (`report.html`, `report.md`, `findings.json` and the targets index): a later `--resume` will have nothing to reuse phases from. |

## Web

| Flag | What it does |
|---|---|
| `--proxy URL` | Proxy for ffuf (`http://host:port` or `socks5://host:port`). |
| `--profile quick\|medium\|big` | Wordlist set (default `big`, uses several; `medium` brings a single, faster one). All three add `dirb/big.txt`, unless `--no-big-wordlist`. |
| `-w L [L ...]` / `--wordlist` | Explicit wordlists (they override `--profile`). |
| `--no-big-wordlist` | Don't add `dirb/big.txt` (~20k lines), which is otherwise always added. For real (non-lab) targets, where every extra port multiplies the time. |
| `--fuzz-budget MIN` | Total ffuf time per web port, in minutes (min. 1). [more](#--fuzz-budget) |
| `--ext .php,.txt` | Force extensions (otherwise guessed from the server). |
| `--vhost DOMAIN` | Forces vhost fuzzing and DNS AXFR/WHOIS/crt.sh (otherwise the domain is auto-discovered). With `--vhost-names` it is only used for AXFR/WHOIS. |
| `--vhost-names LIST` | Vhosts you already know, comma-separated (e.g. `app.x.local,dev.x.local`). Skips phase 7's dictionary fuzzing and goes straight to confirming them. |
| `--vhost-wordlist FILE` | Subdomain wordlist for vhost fuzzing (phase 7) and DNS subdomains (phase 5). Default: seclists'. |
| `--no-vhost-fuzz` | Doesn't guess names: neither vhosts (phase 7) nor DNS subdomains (phase 5). Phase 6 (directories) still runs. For bug bounty scopes with listed hostnames and the other subdomains (`*.domain.com`) out of scope. |
| `--nikto` | Runs `nikto` against every web service (phase 5e, in the background) instead of only suggesting it. Without its default-password guessing or its PUT/DELETE test, which stay as suggestions. Off by default: slow (several minutes per service) and noisy. |
| `--cms-scan` | If `whatweb` detects WordPress/Joomla/Drupal (or `ffuf` finds one under a directory), runs `wpscan`/`joomscan`/`droopescan`: plugins, themes, users, vulnerabilities and, on WordPress, config backups and DB dumps. Off by default: as slow and noisy as `--nikto`. |
| `--crawl` | Crawling with `katana`: real links, JS and forms, not guessed ones. Capped (`-d 3`, max 60 pages). Runs in the background once ffuf is done with that port, over the root and the directories it discovered. Off by default. |
| `--nuclei` | Runs `nuclei` (ProjectDiscovery) against every web service, with templates of `low` severity and up. [more](#--nuclei) |
| `--web-sequential` | Runs those four one at a time and after fuzzing. For a fragile target. `--stealth` and `--tunnel` already do this. [more](#--web-sequential) |
| `--lfi` | **Opt-in.** Tests the LFI candidates `--crawl` finds inside a `.js`. It is the only crawl probe that sends an exploitation payload. Needs `--crawl`. [more](#--lfi) |

## Credentials

| Flag | What it does |
|---|---|
| `--user USER` / `-u` | Phase 5d: username to reuse against every service detected with `nxc`. Goes with `--pass` or `--pass-list`. |
| `--pass PASS` / `-p` | Phase 5d: password for `--user` (if you omit it, an empty one is tried). |
| `--hash NTLM` / `-H` | Phase 5d: **pass-the-hash**. [more](#--hash) |
| `--user-list FILE` / `-U` | Phase 5d: one username per line (`#` comments). With `-P` at the same time it **crosses** both lists, and that is spraying. With large lists it checks the lockout policy if it can and asks you to confirm. |
| `--pass-list FILE` / `-P` | Phase 5d: one password per line (`#` comments). See `--user-list`. |
| `--no-bruteforce` | With `-U` and `-P`: pairs them line by line instead of crossing (N pairs instead of N×M). `-U list.txt -P list.txt --no-bruteforce` tries each user with their own name as the password. |
| `--creds-file FILE` | Phase 5d: a `user:password` file (one per line, `#` comments). Explicit pairs, never crossed. Combine it with `--resume`. |
| `--local-auth` | Phase 5d: local account on a domain-joined target. [more](#--local-auth) |
| `--hide-secrets` / `--hide-passwords` | Masks with `***` the password/hash you provided in the command previews (terminal and HTML/MD/JSON). Shown in clear by default, for copy-paste. Credentials palantir discovers are always shown in clear. |
| `--default-creds` (`--creds`) | **Only** default credentials: no footprinting, searchsploit, fuzzing or `vuln` scripts. Incompatible with `--no-creds`. What you ask for explicitly (`-u/-p/-H/-U/-P`, `--cve`, `--spray`) still runs. |
| `--no-creds` | Don't try default credentials (skips phase 5c). |
| `--odat-brute` | **Opt-in.** Oracle: tries the default accounts with `odat passwordguesser`. [more](#--odat-brute) |

## SMB and Active Directory

| Flag | What it does |
|---|---|
| `-D DOMAIN` / `--domain` | Alias of `--vhost` for DNS-only/AD boxes. [more](#-d) |
| `--snmp-wordlist FILE` | Community string wordlist for the SNMP brute force with `onesixtyone` (on by default; not run with `--no-aggressive`). Default: seclists'. |
| `--userenum-wordlist FILE` | Username wordlist for phase 5's `kerbrute userenum` (never locks accounts). [more](#--userenum-wordlist) |
| `--no-userenum` | Doesn't run the automatic `kerbrute userenum`; leaves it as a suggestion. |
| `--spray PASS` | Automatic password spraying against the AD users it discovers. **Can lock accounts.** [more](#--spray) |
| `--loot [MB]` | SMB share looting, **on by default**; the value changes the per-file size cap (default 2 MB). [more](#--loot) |
| `--no-loot` | Doesn't download or grep share contents (quick recon, less traffic and disk). Lets you use `--spider`. |
| `--spider` | Legacy, requires `--no-loot`: content spidering with `nxc` (`--spider SHARE --content`). Default looting already reads inside files, in more detail. Ignored, with a notice, while looting is on. |
| `--pattern PATTERN` | Patterns for `--spider` (`nxc --pattern`), comma-separated. Without them it searches a secrets regex (`passw`/`secret`/`cred`/keys). Passing `--pattern` implies `--spider` (and requires `--no-loot`). |

## Exploits and CVEs

| Flag | What it does |
|---|---|
| `--cve` | Also queries the NVD API for CVEs of each product and version. Off by default. [more](#--cve) |
| `--nvd-key APIKEY` | Free NVD key (nvd.nist.gov/developers/request-an-api-key). With `--cve`, raises the limit from 5 to 50 requests/30s. Without it `--cve` still works, slower if there are many distinct services. |

## Tools and reports

| Flag | What it does |
|---|---|
| `--install-missing` | Installs whatever is missing without asking. With no target, it acts as an installer. [more](#--install-missing) |
| `--check-tools` | Only lists what is missing and how to install it (apt, automatic download or by hand); doesn't install or scan. Takes priority over `--install-missing`. |
| `--no-preflight` | Don't ask or install anything at startup: list the missing tools and carry on. |
| `-o DIR` / `--outdir DIR` | Base output folder (default `~/htb`). |
| `-v` / `--verbose` | Shows every command and its unsummarized output live, also with `--jobs` or large lists. For a run that looks hung or empty. |
| `--selftest` | Runs the internal tests (parsers and HTML/Markdown generator, no network) and exits. |
| `-h` / `--help` | `-h`: a summary, one line per option. `--help`: every option in full detail, plus examples. |
| `-V` / `--version` | Prints the version and exits. |

## Without scanning

| Flag | What it does |
|---|---|
| `--winpeas FILE` | Boils a winPEAS dump down to the Windows privesc vectors and exits. [more](#--winpeas) |
| `--linpeas FILE` | The same with a linPEAS dump (Linux). [more](#--linpeas) |
| `--diff OLD NEW` | Compares two scans and shows what changed, without scanning anything. [more](#--diff) |

## Options in more detail

### --jobs

For a `/24` or a long list.

- Each target runs in its own thread, with its own `report.html` and `commands.log`.
- Lines are tagged `[ip]` and there are no interactive prompts.
- Live nmap/ffuf output from several targets interleaves.
- **Don't combine it with `--tunnel`:** it saturates the shared tunnel and ports go missing (palantir warns).

### --no-oscp-safe

Turns off OSCP-safe mode and goes back to doing automatically:

- the credential dump after a `(Pwn3d!)` over SMB (`--sam`, `--lsa`, `-M lsassy`, `-M iis` and the loot and
  posture batches);
- the `krbtgt` DCSync;
- the NSE scripts that exploit (`http-shellshock`, `http-vuln-cve2017-5638`, `http-put`,
  `ftp-vsftpd-backdoor`, `ftp-proftpd-backdoor`, `ssl-heartbleed`);
- the Zerologon check;
- the probe write of `nxc smb --shares` (NetExec 1.5.x).

See [exam use](exam.md).

### --tunnel

For scanning through a pivot. The detail by tunnel type and the timings are in
[Pivoting / tunneling](pivoting.md).

- Forces connect scan (`-sT`).
- Drops `--min-rate`: its fixed pace saturates the relay and nmap marks open ports as `filtered`.
- Uses `--max-retries 10` (nmap's default) and `-T3` in phases 1 and 2.
- Drops banner grabbing to 4 threads (from 16).
- Keeps the full `-p-` sweep: it takes several minutes but loses no ports, not even a DC's high dynamic RPC
  ports (49xxx). With `--top` it only checks the 1000 most common.
- **It doesn't route anything.** With ligolo-ng or sshuttle run palantir normally; with SOCKS (chisel,
  `ssh -D`), inside `proxychains`.
- Turns off phase 0 and warns if you use `--source-port`, which doesn't survive a SOCKS hop.

### --resume

Useful for iterating on the same box. It reuses:

- the existing nmap XML (no rescan);
- the **directory** fuzzing that finished (same port and wordlist; a half-done list runs again);
- if ports/services didn't change, the footprint, searchsploit and default credentials from the previous
  `findings.json`.

Credentials you provide (`-u/-p/-H/-U/-P`) are always tried.

What it does **not** reuse:

- vhost fuzzing (phase 7 runs again unless you pass `--no-fuzz`/`--no-vhost-fuzz`);
- the footprint when you add `--nikto`/`--nuclei`/`--cms-scan`/`--crawl`: they need a fresh `whatweb`, so the
  whole phase 5 footprint is repeated.

Of those scanners, one that finished with the same command is reused. One that was cut short, or whose command
changed, runs again, and the results of the ones you don't ask for this time are kept.

A run without `--resume`, or with different ports, reuses nothing.

### --fuzz-budget

- Total ffuf time per web port, in minutes (min. 1).
- The default is 3 lists at their `-maxtime` cap: 30 min normal, 60 with `--tunnel` and 90 with `--stealth`.
- The default wordlists run smallest first. When the time runs out, the remaining ones are skipped and the
  report flags **partial coverage**.
- A list cut short by `-maxtime` is partial too: `--resume` doesn't treat it as complete.

### --nuclei

- CVE, exposure and misconfiguration templates, of `low` severity and up.
- Runs in the background once ffuf is done with that port, over the root and the directories it discovered.
- The DoS, fuzzing, brute-force and default-login templates are left out; `-tags default-login` shows up as a
  suggestion.
- OAST templates contact ProjectDiscovery's `interactsh` servers.
- Off by default: it is slow and noisy.

Templates are downloaded automatically the first time (needs internet), or by hand with
`nuclei -update-templates`. Once they are on disk, palantir adds `-duc` to skip the update check on every run.
If it runs with no templates, it warns and says how to fix it. No API key needed.

### --web-sequential

`nikto`, `nuclei`, the CMS scanner and `katana` are the slowest part, and most of that time is spent waiting
for the target.

- By default they run in the background while the rest goes on, up to 3 at once per target (6 in total with
  `--jobs`), not counting `nikto`, which only uses one connection.
- With this flag they run one at a time, after the fuzzing.
- If the site stops answering or gets saturated (429/502/503/504), palantir marks those scanners as PARCIAL
  and doesn't treat them as finished: repeat with `--resume --web-sequential`.

### --lfi

- Sends `?param=/etc/passwd` to parameters seen inside a `.js` (e.g. `index.php?referer=`).
- If the `/etc/passwd` signature confirms it, reads `php.ini` via `php://filter` and classifies the RCE
  branch.
- Off by default so palantir stays OSCP-safe: the rest of the crawl only reads.
- Without `--lfi`, those parameters are listed as a **NOT-checked candidate**, with the `curl` ready.

### --hash

- Phase 5d: an NTLM hash (`NTHASH` or `LMHASH:NTHASH`) instead of a password (`nxc -H`).
- Used with `--user`/`-u` (or `--user-list`/`-U`) against every NTLM service (SMB/WinRM/RDP/WMI/MSSQL/LDAP),
  and with `--local-auth` for a local account.
- A valid credential enumerates the domain just like `--pass` does.
- Incompatible with `--pass`/`--pass-list`/`--creds-file`.

### --local-auth

Phase 5d: adds `--local-auth` to `nxc` (SMB/WinRM/RDP/WMI/MSSQL/LDAP; not SSH/FTP/VNC, which don't make that
distinction).

- Needed when the target is domain-joined but the credential is a **local** account on that machine: without
  it, `nxc` validates it against the domain and it fails even if it is good.
- On a Windows box with no domain it isn't needed: it already validates against the local SAM.
- It also applies to the dump commands (SAM/LSA/lsass) palantir suggests after a `(Pwn3d!)`, and to the
  automatic dump if you pass `--no-oscp-safe`.

### --odat-brute

- Phase 5c: tries the default accounts and passwords with `odat passwordguesser` against each discovered SID
  (odat's full list, ~550 accounts per SID, up to 3 SIDs).
- Off by default: these are factory credentials, but it is far noisier and slower (up to 500 s per SID) than
  the rest of phase 5c.
- SID discovery (`odat sidguesser`) always runs. Without `--odat-brute`, the command is left as a suggestion
  marked NOT tried.
- With `--resume` it forces phase 5c to run again.

### -D

Alias of `--vhost` for DNS-only/AD boxes: sets the domain for the apex AXFR, the subzone brute, WHOIS and
crt.sh (and vhost fuzzing if there is a web port).

- Use it when the lab gives you the domain and no web page or certificate leaks it.
- If you pass both `--vhost` and `-D`, they must match: they are the same field.
- Given with `-D`, it is also used as the AD domain in the credentialed and Kerberos phases, ahead of any
  domain discovered on the target (a plain `--vhost` is only a last resort there).

### --userenum-wordlist

Wordlist for phase 5's `kerbrute userenum`, which enumerates AD users over Kerberos pre-authentication and
**never locks accounts**.

- Without this flag, on a DC with a known domain it uses `jsmith.txt` if installed (realistic employee names,
  minutes; see [Requirements](requirements.md)).
- Then, if `awesome-mix-vol1.txt` is installed, it does a second pass with it.
- Without `jsmith.txt` it uses a small seclists list (seconds).
- Give it a big one (e.g. xato-10M) for a thorough sweep: it can take up to 2 h.

### --spray

Tries the password against every AD user palantir discovers during the scan (`kerbrute userenum` and SMB/LDAP
enumeration → `ad_users.txt`), with `kerbrute passwordspray --safe`. No `-u` needed.

- For several passwords, separate them with commas. If the password itself has a comma, write it as `\,`
  (`--spray 'Hello\,2025!'`).
- Only against a DC with a resolved domain.
- **It can lock accounts:** a failed pre-authentication counts as a failed login. `--safe` aborts as soon as
  it detects a lockout, and palantir warns beforehand.
- The password and the hits show in clear in the report and in `commands.log`, same as `--pass`;
  `--hide-secrets` masks the password.
- A hit is a critical finding and is reused against the other protocols.
- What was tried is recorded in `spray_history.json`, so `--resume` doesn't repeat it.

### --loot

From every readable share it downloads (read-only) the files under the size cap to `<output>/loot/<share>/`
and searches **inside** them for secrets, locally.

- The finds go to their own report section, **"🗂️ Botín de shares SMB"** (HTML, Markdown and findings.json).
- At most 800 files per share; if there are more, the report says how many were not downloaded.
- It looks for assignments with a value, private keys, `$ANSIBLE_VAULT`, GPP `cpassword`,
  `scheme://user:pass@` URLs, AWS keys, NTLM/Kerberos hashes, `Authorization:` headers and JWTs.
- The matched value goes in the finding text. Only cracking recipes become commands: `ansible2john` +
  `hashcat -m 16900` for a vault, `ssh -i`/`ssh2john` for a key, `gpp-decrypt` for a GPP `cpassword`. A
  cleartext hit carries its value and attaches no command.
- High-value binaries are flagged by name (`.kdbx`, `.pfx`, `id_rsa`, `.keytab`, `web.config`…) with their
  recipe.
- Installer and Windows Update logs are filtered out.
- The flag only changes the per-file size cap (looting is already on): `--loot 10` = 10 MB, `--loot 0.5` =
  512 KB (default 2 MB).
- Works anonymously and with a credential (`-u/-p/-H`).

### --cve

Phase 5b-bis: for every product and version nmap detected, queries the public NVD API. It complements
`searchsploit`, which is offline and only has exploits with a public PoC:

- adds CVEs with no public exploit;
- brings the official CVSS severity, not an estimate from the title;
- says whether the detected version falls inside the vulnerable range according to the CVE's own CPE data:
  `en rango` (in range), `fuera de rango` (out of range) or `sin verificar` (NVD pinned no version).

CVEs already used in real attacks (CISA's KEV catalogue):

- are flagged **`YA EXPLOTADO`** (already exploited) and listed first, with an «Empieza por…» (start with)
  line;
- reach **Quick wins**, the findings (`alta`) and the final summary.

Those that only take the service down (`(DoS)`) or need you to be on the box already (`(local)`) don't count.
If the service itself says it is a distro package (`Apache/2.4.41 (Ubuntu)`), it stays at `info`: those
usually carry the patch under the same number.

Off by default: it is real traffic to a third party, with a rate limit (5 requests/30s without `--nvd-key`).

### --install-missing

- With `apt`, what is in the repos.
- With pip/pipx: `certipy`, `creds`, `adidnsdump`, `bloodyAD`.
- Downloaded from GitHub: `kerbrute`, `brutespray`, `crt.sh`, `linux-exploit-suggester`, `jsmith.txt`,
  `awesome-mix-vol1.txt`.
- Before downloading anything it says what it is and where it comes from.
- `mongosh` and `droopescan` are installed by hand.
- **With no target** it acts as an installer: checks everything, installs and exits.

### --winpeas

Offline, for after you get in: boils a saved winPEAS dump (or raw pastes of `whoami /priv`, `whoami /groups`,
`reg query`, `sc qc`) down to the Windows privesc vectors and exits. Scans nothing.

It understands winPEASexe's own format, old and current:

- token privileges, including held-but-disabled ones;
- services you can modify, writable service binaries and PATH folders;
- unquoted paths as flagged by winPEAS;
- AlwaysInstallElevated and cleartext AutoLogon;
- privileged groups by SID;
- cleartext secrets anywhere in the dump.

Reads UTF-16 files (what PowerShell's `>` writes).

### --linpeas

The Linux counterpart: boils a linPEAS dump (or pastes of `sudo -l`, `id`, `getcap -r /`, the SUID `ls -l`)
down and exits. Scans nothing.

Besides sudo, groups, capabilities and SUID, it pulls out:

- what linPEAS itself highlights as a "95% PE vector";
- sudo keeping `LD_PRELOAD`;
- a sudo version inside a CVE range (heuristic);
- writable `/etc/passwd` or `docker.sock` and readable `/etc/shadow`;
- NFS with `no_root_squash`;
- root cron jobs in writable-looking paths;
- high-exposure CVEs from the embedded linux-exploit-suggester;
- cleartext secrets.

### --diff

Compares two scans and shows what changed, without scanning anything:

- ports and services that appeared, closed or changed version;
- findings added, resolved or with a different severity;
- the exposure delta.

Each argument is the path to a `findings.json` or to a run's `<outdir>/<target>/` folder. For re-tests and
campaigns: see what showed up or got closed since the previous run.

If the new scan is incomplete (Ctrl-C, a phase that failed, a service that didn't answer…), it warns with the
reason. Whatever is missing is printed as «no comprobado o ya no detectado» (not checked or no longer
detected), not «resuelto» (resolved): not showing up doesn't prove it was fixed. Complete it with `--resume`
and compare again.

## Examples

Run the file directly, or install it as a `palantir` command (the repo ships a `pyproject.toml` → console
script `palantir`, Python ≥3.10):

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

# Only verified default credentials, every service
sudo ./palantir.py 10.129.21.27 --default-creds

# Multi-target: CIDR, range, list or file (+ add hosts to /etc/hosts without asking)
sudo ./palantir.py 10.129.21.0/24 --add-hosts
sudo ./palantir.py "10.129.21.27, 10.129.21.40, target.htb" --top
sudo ./palantir.py --targets targets.txt

# Several targets in parallel (e.g. a /24, 4 at a time; [ip]-tagged output)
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

# Reuse a credential against every service (phase 5d), without rescanning
sudo ./palantir.py 10.129.21.27 --resume --user svc_admin --pass Passw0rd!
sudo ./palantir.py 10.129.21.27 --resume -U users.txt -P passwords.txt   # crosses both lists (spraying)

# Valid domain credential: enumerate with it (shares/users/groups/kerberoasting) + share looting
sudo ./palantir.py 10.129.234.121 --resume -u mendres -p 'Inlanefreight2025!'
# Pass-the-hash with an NTLM hash (no password)
sudo ./palantir.py 10.129.21.27 --resume -u Administrator -H 31d6cfe0d16ae931b73c59d7e0c089c0 --local-auth

# Internal test of the parsers and HTML generator (no network)
./palantir.py --selftest

# Golden corpus: replays real tool output (nxc/certipy/kerbrute/snmpwalk/... from public HTB
# writeups, see tests/fixtures/PROVENANCE.md) through the parsers, with a coverage report, a
# robustness pass (garbage in → nothing out, no crash) and an end-to-end --diff check.
python3 tests/test_golden.py
```
