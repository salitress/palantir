<picture>
  <source media="(max-width: 600px)" srcset="img/cover-en-mobile.svg">
  <img src="img/cover-en.svg" width="100%" alt="palantir: see the whole target before you touch it">
</picture>

[![selftest](https://github.com/salitress/palantir/actions/workflows/selftest.yml/badge.svg)](https://github.com/salitress/palantir/actions/workflows/selftest.yml)
[![Release](https://img.shields.io/github/v/release/salitress/palantir?label=release)](https://github.com/salitress/palantir/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![PRs welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)
[![Stars](https://img.shields.io/github/stars/salitress/palantir)](https://github.com/salitress/palantir/stargazers)
[![Español](https://img.shields.io/badge/README-Español-red.svg)](README.es.md)

**Automated recon for authorized labs (HTB, CPTS, OSCP).**

Give it an IP and you get ports, services, per-protocol enumeration, known exploits and web surface, with a report that tells you where to start.

- **It shows its work:** every command is printed along with why it runs.
- **It never exploits anything on its own:** the next step is written out for you, ready to copy. It's *OSCP-safe* by default; `--no-oscp-safe` brings back the classic automatic post-exploitation (credential dump after a `(Pwn3d!)`, `krbtgt` DCSync, exploiting NSE scripts and the Zerologon check).
- **A single Python file**, no dependencies. It only needs `nmap`; every other tool is used if you have it.

![palantir's HTML report: sidebar, summary cards and Quick wins with the command ready to copy](img/report-overview.png)

<sub>Every screenshot uses made-up data. The tool's own output is in Spanish; this README is a full translation of [README.es.md](README.es.md).</sub>

## Contents

[Why](#why) · [Quick start](#quick-start) · [The report](#the-report) · [What it does, step by step](#what-it-does-step-by-step) · [What it checks on each service](#what-it-checks-on-each-service) · [With a credential](#with-a-credential) · [Flags](#flags) · [Recipes](#recipes) · [Tunnels](#tunnels) · [Safe for exam use](#safe-for-exam-use) · [Requirements](#requirements) · [Tips](#tips) · [Documentation](#documentation)

## Why

Recon on a lab box tends to end the same way: dozens of `nmap`, `nxc` and `ffuf` commands copied from a cheat sheet and retyped for every machine. It's easy to skip one, and hard to know afterwards what was tried.

`palantir` does that repetitive part for you and stops where exploitation starts. In return you get three things:

- **Order:** always the same checks, in the same order.
- **Memory:** everything that ran, with its output, ends up in the report.
- **Visible gaps:** if something couldn't be checked, it says so instead of calling it clean.

## Quick start

Install it:

```bash
pipx install git+https://github.com/salitress/palantir
```

Run it against your target:

```bash
sudo palantir 10.129.21.27
```

That's already the full recon, no other options needed. Results go to `~/htb/<ip>/`.

- **The target** can be an IP, a range, a CIDR, a hostname or a file with several (`--targets`).
- **Missing tools?** It warns you before starting and lets you install them, go on without them or stop. With `--install-missing` it installs them without asking.
- **No `sudo`?** It still works, just slower and without UDP.
- **In a hurry?** With `--top` it only looks at the 1000 most common ports.

## The report

### Summary in the console

When it finishes, it sums up the most useful findings and tells you where to start.

![Console: the Quick wins box and the final summary for the target](img/console-summary.png)

### Each protocol in its place

Findings first, then what was run and its output, and the next steps at the end.

![SMB section of the report: findings, command run, output and next steps](img/report-protocol.png)

### How to read it

| What you see | What it means |
|---|---|
| **Quick wins** | The most useful findings of the whole scan. Start here. |
| **Severity** | How much damage it could do: critical (*crítica*), high (*alta*), medium (*media*) or info. |
| **Confirmed** (*confirmado*) | palantir saw it first-hand. |
| **Inferred** (*inferido*) | It follows from something else it did see. |
| **Heuristic** (*heurístico*) | It matches a pattern. Check it yourself before trusting it. |
| **·dirigido** / **·genérico** | The command targets that finding, or it's a usual step for that protocol. |
| **MANUAL** / **PLANTILLA** | Read it before running it, or fill in the blanks first. |
| **Posture 0–100** | A rough guide to help you prioritize. It doesn't mean the machine is compromised. |

At the end there's a list of **what wasn't checked and why**. Few findings doesn't mean the target is clean.

### It fills up as it works

The report shows up before web fuzzing starts, which is the slowest part. Leave it open: it reloads by itself and keeps adding every new path and subdomain. If you stop it with `Ctrl-C`, you keep what it found.

### On your phone

The index becomes a menu and the cards rearrange themselves.

<p align="center"><img src="img/report-mobile.png" width="560" alt="The report on a phone, with the menu closed and open"></p>

### What it leaves you

| File | What it's for |
|---|---|
| `report.html` | The report in the screenshots. A single file that works offline. |
| `report.md` | The same in Markdown, for your notes or writeup. |
| `findings.json` | Everything as JSON, to process it or compare two scans. |
| `nmap/` | The original `nmap` results. |
| `loot/` | What it downloaded from the SMB shares it could read. |

## What it does, step by step

### 1. Finds the ports

- On a range, it first checks which machines are up and drops the rest.
- It sweeps all 65535 TCP ports and, with `sudo`, the UDP ones that matter (SNMP, TFTP, NTP, IPMI, DNS).

### 2. Identifies the services

- It gets versions and runs a selection of safe `nmap` scripts.
- Then it runs the `vuln` scripts separately, which look for known flaws. Never the denial-of-service ones and, unless you pass `--no-oscp-safe`, not the ones that exploit the flaw either. Turn them off with `--no-aggressive`.
- It also asks each port directly, in case `nmap` left it as unknown.

### 3. Enumerates each protocol

- It does what you'd do by hand on each service: anonymous session, listings, users, configuration.
- It only reads, and it tries each factory user:password pair just once.
- The detail is in [what it checks on each service](#what-it-checks-on-each-service).

### 4. Looks for exploits and CVEs

- It matches each version against your local copy of exploit-db (`searchsploit`), offline.
- With `--cve` it also asks the NVD database, which brings the official score and says whether your version is within the affected range. Those already used in real attacks come first.
- A matching version doesn't make it vulnerable: check each result by hand.

### 5. Tries factory credentials

- A short list per service, one attempt per pair. It isn't brute force.
- A login only counts if a real operation confirms it, such as a `SELECT 1`.

### 6. Explores the web

- It looks for directories and files with `ffuf`, using the extensions that fit that server.
- It takes domains from certificates and redirects, and tries subdomains.
- It searches again inside each confirmed subdomain.
- `--nikto`, `--cms-scan`, `--crawl` and `--nuclei` add slower scanners. They're off by default, and when you ask for them they run in the background while the rest goes on. You can follow them with `tail -F <results folder>/web/*.log`.

### 7. Reuses what it finds

- A name found in a certificate is used for web fuzzing.
- A password found on one service is tried on the others, with a single attempt per service.
- When several Active Directory flaws fit together, it lays out the shortest path as a list of steps for you to follow.

With all the nuances, in [phases](docs/en/phases.md).

## What it checks on each service

| Service | What it checks |
|---|---|
| **SMB / RPC** | Null session, readable shares, users and groups, SMB signing. Looks for secrets inside the files it can read. |
| **LDAP** | Anonymous access, domain, trusts and machine account quota. |
| **Kerberos** | Confirms whether it's a domain controller and which users exist, without locking accounts. |
| **Web / IIS** | Technologies, web firewall, exposed sensitive files and missing headers. |
| **FTP** | Anonymous access, listing and known flaws for the version. |
| **SSH** | Weak algorithms and known flaws for the version. |
| **WinRM, RDP, VNC, WMI** | Access with the default accounts. |
| **MSSQL, MySQL, PostgreSQL, Oracle** | Factory accounts and version. |
| **Redis, Elasticsearch, CouchDB, Memcached** | Whether they let you in without a password. |
| **DNS** | Zone transfer and email protection. With a domain, also WHOIS, public certificates and passive DNS. |
| **SNMP** | Default communities, system information, the host's other networks and SNMPv3 users. |
| **NFS / rsync** | Which folders are shared and with what permissions. |
| **SMTP, IMAP, POP3** | Users, open relay and unencrypted mail. |
| **MongoDB, Cassandra, Docker, distccd, X11, git, CUPS, Finger, SIP, IPMI…** | Unauthenticated access and next steps. |

Exactly what it runs on each one is in [protocols](docs/en/protocols.md).

## With a credential

If you already have a user, hand it over and it tries it on every service. With `--resume` it doesn't repeat the scan:

```bash
sudo palantir 10.129.21.27 --resume -u user -p 'password'
```

- **Where it gets in, it enumerates more:** shares, users, groups, databases and, on a domain, permissions, delegations, certificates and deleted objects.
- **It saves the hashes** of the domain accounts that can be cracked offline, with the command to do it.
- **New ones are reused:** every credential that turns up is tried on the rest, with limits so it never becomes a password attack.
- **Got a hash?** Use `-H` instead of `-p`.
- **Several pairs?** `--creds-file` reads a file with one `user:password` per line.
- **Lists of users and passwords?** `-U` and `-P` cross them. That can lock accounts; with large lists it warns you and asks for confirmation.
- **Sharing the report?** `--hide-secrets` masks the password you gave. The ones palantir finds stay visible.

## Flags

The ones you'll use most. All of them, by topic, are in [flags](docs/en/flags.md).

| Flag | What it's for |
|---|---|
| **Scanning** | |
| `--top` | Only the 1000 most common ports. |
| `--port PORTS` | When you already know which port to look at. |
| `--no-aggressive` | No `vuln` scripts and no deep enumeration. |
| `--stealth` | Slower and quieter. |
| `--tunnel` | Scans through a pivot without losing ports. |
| `--jobs N` | Several targets at once. |
| **Web** | |
| `--vhost DOMAIN` | Looks for subdomains of that domain. |
| `--vhost-names LIST` | Goes straight to the ones you already know. |
| `--profile quick\|medium\|big` | Wordlist size. Default: `big`. |
| `--proxy URL` | Sends the fuzzing through Burp or another proxy. |
| **Credentials** | |
| `-u` / `-p` / `-H` | User, password or hash. |
| `--default-creds` | Factory credentials only, nothing else. |
| `--spray PASS` | Tries one password on every user it discovered. Can lock accounts. |
| **SMB** | |
| `--loot MB` | Maximum size of each file it downloads. Default: 2 MB. |
| `--no-loot` | Downloads nothing from the SMB shares. |
| **Results** | |
| `--resume` | Picks up an earlier scan without repeating what's done. |
| `-o FOLDER` | Where to store results. Default: `~/htb`. |
| `--add-hosts` | Adds the domains to `/etc/hosts` without asking. |

## Recipes

| I want… | Command |
|---|---|
| A quick first look | `sudo palantir 10.129.21.27 --top --no-udp` |
| To scan without touching the web | `sudo palantir 10.129.21.27 --no-fuzz` |
| A whole network, 4 at a time | `sudo palantir 10.129.21.0/24 --jobs 4` |
| Subdomains on a specific port | `sudo palantir 10.129.21.27 --port 8080 --vhost example.htb` |
| Factory credentials only | `sudo palantir 10.129.21.27 --default-creds` |
| Every web scanner | `sudo palantir 10.129.21.27 --nikto --cms-scan --crawl --nuclei` |
| The same, one at a time, on a fragile target | `sudo palantir 10.129.21.27 --nikto --nuclei --web-sequential` |
| Less noise, going through Burp | `sudo palantir 10.129.21.27 --stealth --proxy http://127.0.0.1:8080` |
| To compare two scans | `palantir --diff OLD NEW` |

## Tunnels

`--tunnel` slows down so it doesn't flood the pivot, which is what makes ports go missing. It doesn't create the tunnel: you set that up.

| Your tunnel | How to run it | UDP |
|---|---|---|
| **ligolo-ng** | `sudo palantir 172.16.119.7 --tunnel` | Sometimes |
| **sshuttle** | `sudo palantir 172.16.119.7 --tunnel` | DNS only |
| **chisel, `ssh -D`** (SOCKS) | `proxychains palantir 172.16.119.7 --tunnel` | Hardly ever |

- **Be patient:** the full sweep over ligolo-ng takes about 6 or 7 minutes per machine. With `--top` it drops to one.
- **One at a time:** don't mix it with `--jobs`, because they all share the same tunnel.

More detail in [pivoting](docs/en/pivoting.md).

## Safe for exam use

| When | What |
|---|---|
| **Does on its own** | Scan (including `nmap`'s detection-only `vuln` scripts), enumerate by reading, try a short list of factory credentials, look up exploits by version and fuzz the web. |
| **Only if you ask** | `--spray`, crossing lists with `-U` and `-P`, `--nuclei`, `--lfi`, `--odat-brute`, `--nikto`, `--cms-scan`, `--crawl`, `--cve` and `--no-oscp-safe`. |
| **Doesn't do by default** | Dump credentials after a `(Pwn3d!)`, DCSync `krbtgt`, run the exploiting NSE scripts or check Zerologon: only with `--no-oscp-safe`. |
| **Never does** | Impersonate a user, request certificates or dump the whole domain. It leaves you the command and you decide. |

Worth knowing beforehand:

- **`--nuclei`:** some community templates go as far as running the proof of concept. Review them or don't use it.
- **`--lfi`:** it's the only crawl probe that sends a payload (`?param=/etc/passwd`). Without it, LFI candidates seen in a `.js` are only listed as NOT checked, with the ready `curl`.
- **`--odat-brute`:** tries Oracle's full default-account list (`odat passwordguesser`). SID discovery still always runs; this is kept separate for noise/time.
- **With an administrator credential** (`(Pwn3d!)` over SMB) it doesn't dump SAM, LSA or lsass memory, and it doesn't replicate `krbtgt` either: it leaves the finding and the commands. With `--no-oscp-safe` it does so on its own (never the whole domain).
- **On your own machine** it may adjust `/etc/krb5.conf` (with a backup), add the DC to `/etc/hosts` and set the
  clock, because Kerberos needs it.

The edge cases, one by one, are in [exam](docs/en/exam.md). Always check the current rules.

## Requirements

Python 3.10 or later and `nmap`. Everything else is optional: if it's missing, that part is skipped and the report says so.

| For… | Tools |
|---|---|
| **Windows and Active Directory** | `netexec`, `smbclient`, `rpcclient`, `enum4linux-ng`, `impacket`, `ldapsearch`, `kerbrute`, `certipy`, `adidnsdump` |
| **Web** | `ffuf` with `seclists`, `whatweb`, `wafw00f` |
| **Optional web scanners** | `nikto`, `wpscan`, `joomscan`, `droopescan`, `katana`, `nuclei` |
| **Exploits** | `searchsploit` (the `exploitdb` package) |
| **Network and DNS** | `dig`, `whois`, `showmount`, `snmpwalk`, `onesixtyone`, `crt.sh` |
| **Databases** | The `mysql`, `psql`, `redis-cli` and `odat` clients |

On Kali, most of it ships by default. To see what you're missing, without scanning anything:

```bash
palantir --check-tools
```

How to install the ones that aren't in `apt` is in [requirements](docs/en/requirements.md).

## Tips

- **Your usual options:** write them in `~/.palantirrc` and they apply on their own. A value given on the command line wins over the one in the file.
- **Don't overwrite a scan:** if the folder already has results and you forget `--resume`, it asks before overwriting it. With no terminal or with `--jobs` it only warns and carries on.
- **After you get in:** `--winpeas` and `--linpeas` read a dump you already saved and keep what matters, without connecting to anything.
- **Looks stuck?** `-v` shows every command and its output live.
- **Is everything working?** `--selftest` runs its own tests without touching the network.

## Documentation

| Page | What you'll find |
|---|---|
| [Phases](docs/en/phases.md) | What it does at each step, and in what order. |
| [Protocols](docs/en/protocols.md) | What it checks on each service. |
| [Flags and examples](docs/en/flags.md) | Every option, by topic. |
| [Pivoting](docs/en/pivoting.md) | Tunnels, stealth and multiple targets. |
| [Requirements](docs/en/requirements.md) | Optional tools and how to install them. |
| [Exam](docs/en/exam.md) | What it does on its own and what it doesn't. |
| [Notes](docs/en/notes.md) | Configuration, `--resume` and how things work. |

## Contributing

[CONTRIBUTING.md](CONTRIBUTING.md) has the code layout and how to add a protocol. Each version's changes are in [CHANGELOG.md](CHANGELOG.md).

## License

[MIT](LICENSE).
