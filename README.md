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
- **It never exploits anything on its own:** the next step is written out for you, ready to copy.
- **A single Python file**, no dependencies. It only needs `nmap`; every other tool is used if you have it.

![palantir's HTML report: sidebar, summary cards and Quick wins with the command ready to copy](img/report-overview.png)

<sub>Every screenshot uses made-up data. The tool's own output is in Spanish, on purpose; this README is a full translation of [README.es.md](README.es.md).</sub>

## Contents

[Quick start](#quick-start) · [What it looks like](#what-it-looks-like) · [What it does](#what-it-does) · [Everyday flags](#everyday-flags) · [Tunnels](#tunnels) · [Safe for exam use](#safe-for-exam-use) · [Documentation](#documentation)

## Quick start

Install it:

```bash
pipx install git+https://github.com/salitress/palantir
```

Run it against your target:

```bash
sudo palantir 10.129.21.27
```

That alone does the full recon. Results go to `~/htb/<ip>/`.

- **Missing tools?** Add `--install-missing` and it installs them.
- **No `sudo`?** It still works, just slower and without UDP.

## What it looks like

### In the console

When it finishes, it sums up the most useful findings and tells you where to start.

![Console: the Quick wins box and the final summary for the target](img/console-summary.png)

### Each protocol in its place

Findings first, then what was run and its output, and the next steps at the end.

![SMB section of the report: findings, command run, output and next steps](img/report-protocol.png)

### On your phone

The index becomes a menu and the cards rearrange themselves.

<p align="center"><img src="img/report-mobile.png" width="560" alt="The report on a phone, with the menu closed and open"></p>

### What it leaves you

| File | What it's for |
|---|---|
| `report.html` | The report in the screenshots. It fills up while fuzzing is still running. |
| `report.md` | The same in Markdown, for your notes or writeup. |
| `findings.json` | Everything as JSON, to process it or compare two scans with `--diff`. |

## What it does

| Step | What you get |
|---|---|
| **1. Ports and services** | Full `nmap` sweep, versions, checking scripts (the `vuln` ones too) and UDP. |
| **2. Per-protocol enumeration** | SMB, LDAP, Kerberos, web, databases, DNS, SNMP, NFS and more, using only reads and default credentials. |
| **3. Exploits and CVEs** | `searchsploit` offline and, if you ask with `--cve`, the NVD database. |
| **4. Credentials** | Tries the factory ones and reuses the ones you provide across every service. |
| **5. Web** | Directories, files and subdomains with `ffuf`. |
| **6. Report** | Findings by severity, with their confidence and what could **not** be checked. |

The detail is in [phases](docs/en/phases.md) and [protocols](docs/en/protocols.md).

## Everyday flags

| Flag | What it's for |
|---|---|
| `--top` | Only the 1000 most common ports. A quick first look. |
| `--port PORTS` | When you already know which port to look at. |
| `--resume` | Picks up an earlier scan without repeating what's done. |
| `-u USER -p PASS` | Reuses a credential across every service (`-H` for a hash). |
| `--vhost DOMAIN` | Looks for subdomains of that domain. |
| `--tunnel` | Scans through a pivot without losing ports. |
| `--no-aggressive` | Skips the `vuln` scripts and the deep enumeration: faster and quieter. |
| `--stealth` | Slower and quieter. |
| `--jobs N` | Several targets at once. |

The full table and more examples are in [flags](docs/en/flags.md).

## Tunnels

With ligolo-ng or sshuttle, run it as usual and add `--tunnel`:

```bash
sudo palantir 172.16.119.7 --tunnel
```

With a SOCKS tunnel (chisel, `ssh -D`), put `proxychains` in front:

```bash
proxychains palantir 172.16.119.7 --tunnel
```

What works with each kind of tunnel, and how long it takes, is in [pivoting](docs/en/pivoting.md).

## Safe for exam use

- **It enumerates, it doesn't exploit.** By default it runs no exploit at all.
- **Active steps are yours.** It leaves them as commands to copy and never runs them itself.
- **Watch out for `--nuclei`.** It's off by default: some community templates go as far as running the proof of concept.
- **With an administrator credential you provide**, it does read secrets that account can already see.

Before an exam, read the [edge cases, one by one](docs/en/exam.md) and check the current rules.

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
