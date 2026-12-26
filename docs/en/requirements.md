# Requirements

[← Back to the README](../../README.md)

- **Core:** `python3` and **nmap** (required). Everything else is optional and auto-detected at runtime.

- **Recommended on Kali:** `ffuf` + `seclists` (web/vhost), `exploitdb` (`searchsploit`), `netexec` (`nxc`: SMB/LDAP/WinRM/RDP/VNC/WMI/MSSQL/ NFS/SSH/FTP), `smbclient`/`rpcclient`/`smbmap`/`enum4linux-ng` (SMB), `impacket-scripts` (`impacket-rpcdump`, `GetNPUsers`/`GetUserSPNs`), `nfs-common` (`showmount`), `dnsutils` (`dig`), `whois`, `ldap-utils` (`ldapsearch`), `whatweb`, `wafw00f` (WAF detection), `snmp`/`onesixtyone` (SNMP), `tnscmd10g`, `redis-tools` (`redis-cli`).

  For **verified default credentials** (phase 5c), also: `default-mysql-client`/`mariadb-client` (`mysql`), `postgresql-client` (`psql`), `odat` (Oracle), `ipmitool` (IPMI) and, for MongoDB, `mongosh` (**not in apt** — the official MongoDB repo; manual install, `--install-missing` doesn't cover it). Optional for less common protocols: `rusers`/`rstat-client` (R-Services) and `rsync`. On Kali most of this ships by default; `nxc` is the key piece for Windows/AD footprinting.

- **Opt-in web tools** (only run if you pass their flag; skipped gracefully if absent): `nikto` (`--nikto`, apt: `nikto`), `wpscan` (`--cms-scan` on WordPress, apt: `wpscan`), `joomscan` (`--cms-scan` on Joomla, apt: `joomscan`), `droopescan` (`--cms-scan` on Drupal — **not in apt**: `pip/pipx install droopescan`), `katana` (`--crawl`, apt: `katana`) and `nuclei` (`--nuclei`, apt: `nuclei`).

  **`nuclei`** downloads its templates on the **first run** (needs internet once; or `nuclei -update-templates` by hand); once they're on disk, palantir adds `-duc` so it doesn't re-validate them on every run. No API key needed.

- **`crt.sh`** (Certificate Transparency, phase 5): **NOT an apt package** — it's the [az7rb/crt.sh](https://github.com/az7rb/crt.sh) CLI, installed via Go (`go install github.com/az7rb/crt.sh@latest`), ending up in `$HOME/go/bin` or wherever `$GOPATH` points. Under `sudo`, palantir already knows to look for it outside root's restricted PATH (tries the real user's `$HOME/go/bin` and `/opt/go/bin`).

  `--install-missing` installs it without needing Go: it downloads the precompiled binary of a pinned version, checked by SHA-256.

- **`certipy`** (AD CS, phase 5d): **NOT an apt package** — installed via pip/pipx (`pipx install certipy-ad`), same as `nxc` ends up in `$HOME/.local/bin`. Under `sudo`, palantir already knows to look outside root's restricted PATH. `--install-missing` installs it on its own (pipx if present, else `pip install --user`).

- **`adidnsdump`** (internal DNS over LDAP, phase 5d): also not an apt package — `pip install adidnsdump` (same case as `certipy`, same PATH handling under `sudo`; `--install-missing` installs it the same way as `certipy`). `impacket-secretsdump` (DCSync-rights) **does** ship in apt, in the same `impacket-scripts` package that already brings `impacket-rpcdump`.

- **`kerbrute`** (Kerberos user enum, phase 5): **NOT an apt package** — the [ropnop/kerbrute](https://github.com/ropnop/kerbrute) Go binary; usually ends up in `$HOME/go/bin`, `/usr/local/bin` or `~/.local/bin`. Under `sudo`, palantir looks outside root's restricted PATH. `--install-missing` downloads it on its own (precompiled binary of a pinned version, checked by SHA-256; no Go toolchain needed).

  For automatic userenum, having **seclists** helps (it uses its `top-usernames-shortlist.txt` if nothing better is available; `--install-missing` installs that too, it's an apt package) and, above all, **`jsmith.txt`** ([insidetrust/statistically-likely-usernames](https://github.com/insidetrust/statistically-likely-usernames) — NOT bundled in seclists).

  With `--install-missing`, palantir downloads it on its own to `/usr/share/wordlists/statistically-likely-usernames/jsmith.txt`; by hand it would be:

  ```bash
  mkdir -p /usr/share/wordlists/statistically-likely-usernames
  curl -o /usr/share/wordlists/statistically-likely-usernames/jsmith.txt \
    https://raw.githubusercontent.com/insidetrust/statistically-likely-usernames/master/jsmith.txt
  ```

With jsmith.txt at that path (either way), palantir uses it automatically (no need to pass `--userenum-wordlist`) — see the Kerberos row in [What it does](phases.md).

- **`brutespray`** (phase 5d: tries the credentials **you provide** — `-u`/`-p` and `--creds-file` as exact pairs; `-U`×`-P` as a cross/spray — plus the pairs already discovered along the way, against telnet/POP3/IMAP/Redis/SNMP/SMTP — the only phase-5d protocols with no `nxc` module and no database CLI client of their own; **it ships no wordlist of its own**): **NOT an apt package** — [x90skysn3k/brutespray](https://github.com/x90skysn3k/brutespray) (the current Go rewrite, not the older Python/Hydra wrapper of the same name), installed via `go install github.com/x90skysn3k/brutespray/v2@latest` or its precompiled release binaries.

  Under `sudo`, palantir already knows to look outside root's restricted PATH (tries the real user's `$HOME/go/bin` too). `--install-missing` installs it without needing Go: it downloads the precompiled binary of a pinned version, checked by SHA-256, same as `crt.sh`/`kerbrute` above. It's also what palantir suggests as a faster-paced alternative to a large `-U`/`-P` spray, and as a single pass across every dictionary-crackable service on a target instead of running `hydra` once per protocol by hand — see [What it does](phases.md).

- Run as **root** for SYN scan (`-sS`) and UDP; without root it falls back to connect scan (`-sT`).
