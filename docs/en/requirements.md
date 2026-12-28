# Requirements

[← Back to the README](../../README.md)

- **Core:** `python3` and **nmap** (required). Everything else is optional and detected at runtime.
- Run as **root** for SYN scan (`-sS`) and UDP; without root it falls back to connect scan (`-sT`).

## Recommended on Kali

On Kali most of it ships by default.

- `ffuf` + `seclists` (web/vhost).
- `exploitdb` (`searchsploit`).
- `netexec` (`nxc`: SMB/LDAP/WinRM/RDP/VNC/WMI/MSSQL/NFS/SSH/FTP), the key piece for Windows and AD.
- `smbclient`/`rpcclient`/`smbmap`/`enum4linux-ng` (SMB).
- `impacket-scripts` (`impacket-rpcdump`, `GetNPUsers`/`GetUserSPNs`, `impacket-secretsdump`).
- `nfs-common` (`showmount`), `dnsutils` (`dig`), `whois`, `ldap-utils` (`ldapsearch`).
- `whatweb`, `wafw00f` (WAF detection).
- `snmp`/`onesixtyone` (SNMP), `tnscmd10g`, `redis-tools` (`redis-cli`).

For **default credentials** (phase 5c), also:

- `default-mysql-client`/`mariadb-client` (`mysql`), `postgresql-client` (`psql`), `odat` (Oracle) and
  `ipmitool` (IPMI).
- `mongosh` for MongoDB: **not in apt** (it comes from the official MongoDB repo) and `--install-missing`
  doesn't cover it.

Optional for less common protocols: `rusers`/`rstat-client` (R-Services) and `rsync`.

## Opt-in web tools

They only run if you pass their flag; if missing, they are skipped.

| Tool | Flag | Install |
|---|---|---|
| `nikto` | `--nikto` | apt: `nikto` |
| `wpscan` | `--cms-scan` (WordPress) | apt: `wpscan` |
| `joomscan` | `--cms-scan` (Joomla) | apt: `joomscan` |
| `droopescan` | `--cms-scan` (Drupal) | **not in apt**: `pip/pipx install droopescan` |
| `katana` | `--crawl` | apt: `katana` |
| `nuclei` | `--nuclei` | apt: `nuclei` |

`nuclei` downloads its templates the first time (needs internet that once, or `nuclei -update-templates` by
hand). Once they are on disk, palantir adds `-duc` so it doesn't re-validate them on every run. No API key
needed.

## What is not in apt

Under `sudo`, palantir also looks for these tools outside root's restricted `PATH`.

### crt.sh

Certificate Transparency (phase 5): the [az7rb/crt.sh](https://github.com/az7rb/crt.sh) tool.

- `--install-missing` downloads the precompiled binary of a pinned version, checked by SHA-256, with no need
  for Go.
- By hand: `go install github.com/az7rb/crt.sh@latest` (it lands in `$HOME/go/bin` or wherever `$GOPATH`
  points).
- Under `sudo` it looks in the real user's `$HOME/go/bin` and in `/opt/go/bin`.

### certipy

AD CS (phase 5d). `pipx install certipy-ad`, it lands in `$HOME/.local/bin`. `--install-missing` installs it
on its own (with pipx if present, else `pip install --user`).

### adidnsdump

Internal DNS over LDAP (phase 5d). `pip install adidnsdump`. `--install-missing` installs it the same way as
`certipy`.

### kerbrute

Kerberos user enumeration (phase 5): [ropnop/kerbrute](https://github.com/ropnop/kerbrute), a Go binary that
usually ends up in `$HOME/go/bin`, `/usr/local/bin` or `~/.local/bin`. `--install-missing` downloads it
(pinned version, precompiled and checked by SHA-256; no Go needed).

For automatic userenum it helps to have **seclists** (it uses its `top-usernames-shortlist.txt` if nothing
better is available; it is an apt package and `--install-missing` installs it too) and, above all,
**`jsmith.txt`**
([insidetrust/statistically-likely-usernames](https://github.com/insidetrust/statistically-likely-usernames),
not bundled in seclists).

`--install-missing` downloads it to `/usr/share/wordlists/statistically-likely-usernames/jsmith.txt`. By hand:

```bash
mkdir -p /usr/share/wordlists/statistically-likely-usernames
curl -o /usr/share/wordlists/statistically-likely-usernames/jsmith.txt \
  https://raw.githubusercontent.com/insidetrust/statistically-likely-usernames/master/jsmith.txt
```

With `jsmith.txt` at that path, palantir uses it without `--userenum-wordlist` (see Kerberos in
[What it does](phases.md)).

### brutespray

Phase 5d. It tries against telnet/POP3/IMAP/Redis/SNMP/SMTP/MongoDB (the only phase 5d protocols with no `nxc` module
and no database client of their own):

- the credentials you provide (`-u`/`-p` and `--creds-file` as exact pairs; `-U`×`-P` as a cross/spray);
- the pairs already discovered along the way.

It ships no wordlist of its own.

- It is [x90skysn3k/brutespray](https://github.com/x90skysn3k/brutespray), the current Go rewrite, not the old
  Python/Hydra wrapper of the same name.
- `--install-missing` downloads the precompiled binary of a pinned version, checked by SHA-256, with no Go.
- By hand: `go install github.com/x90skysn3k/brutespray/v2@latest` or its release binaries.
- Under `sudo` it also looks in the real user's `$HOME/go/bin`.

palantir also suggests it as a better-paced alternative to a large `-U`/`-P`, and as a single pass over every
crackable service on a target instead of running `hydra` once per protocol (see [What it does](phases.md)).
