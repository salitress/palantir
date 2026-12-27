# Safe for exam use

[← Back to the README](../../README.md)

`palantir` is **OSCP-safe by default**: it enumerates and tries credentials (factory ones or the ones you provide), but it **does not auto-exploit, nor harvest credentials after compromising a machine**. The criterion is OffSec's, which states verbatim: *"penetration testing tools that perform automatic enumeration are allowed during the exam. However, tools that perform automatic exploitation are not allowed during the exam"* and *"Automated exploitation tools are not allowed, and you will not be provided points for the flags obtained through the use of these tools."* Nor does the tool use or wrap Nessus/OpenVAS/Metasploit `autopwn`/sqlmap.

## What is left out by default

In each case palantir **reports the finding and prints the exact command** for you to run by hand:

- **Credential dump after a `(Pwn3d!)` over SMB** (phase 5d): it doesn't run `--sam`, `--lsa`, `-M lsassy`, `-M iis` or the two batched loot/posture module sets (gpp_autologin, eventlog_creds, veeam, keepass_discover, winscp/putty, rclone, printnightmare, msol, bitlocker, etc.).
- **DCSync of the `krbtgt` account** (`impacket-secretsdump -just-dc-user krbtgt`): instead it suggests checking the right read-only with `nxc ldap ... -M daclread ... RIGHTS=DCSync`; the `secretsdump` is left as a manual step.
- **NSE scripts that exploit**: `http-shellshock`, `http-vuln-cve2017-5638` (Struts2), `http-put`, `ftp-vsftpd-backdoor`, `ftp-proftpd-backdoor` and `ssl-heartbleed`. The detection-only ones (ms17-010, double-pulsar, MS15-034, smtp-open-relay, ssl-poodle/ccs, ms12-020) still run with `--aggressive`.
- **Zerologon** (`nxc -M zerologon`): the module runs the CVE-2020-1472 authentication bypass (up to 2000 spoofed Netlogon logins) to "detect".
- **Test write on shares**: `nxc smb --shares` runs with `--no-write-check` on NetExec 1.5.x (without it, it writes a probe file); 1.6.0 is already read-only, by ACL.

**`--no-oscp-safe`** brings back the classic automatic behavior for all of the above, for operators who want it **outside an exam**.

## Spoofing and poisoning

The exam guide explicitly forbids *spoofing* ("IP, ARP, DNS, NBNS, etc."), by hand too. palantir **never** poisons or spoofs anything, not even with `--no-oscp-safe`. Suggested commands that come close to that line say so:

- **Responder** is always suggested with `-A`, which listens without poisoning LLMNR/NBT-NS/mDNS. Without `-A` it is forbidden in the exam.
- **Unencrypted mail**: it only captures logins if that traffic already goes through your machine. Forcing it with ARP spoofing is forbidden.
- **DNS zones that accept unsigned updates**: the flaw is reported; creating or overwriting records is DNS spoofing.

## What stays on

nmap `-sV` and detection NSE, ffuf, share listing and looting (the download is read-only), default/anonymous credentials, SNMP community brute force if `public` doesn't answer and an SNMPv3 user-name check, no passwords (`--no-aggressive` turns both off), Kerberoast/AS-REP hash requests (only writes local files), the mod_copy `SITE CPFR` probe (never does `CPTO`), `certipy find` and LDAP enumeration. With a credential of yours, that enumeration also reads secrets the account can already see (LAPS, gMSA, GPP `cpassword`): check it if your scope is stricter.

The flags worth double-checking before an exam are **`--nuclei`**, **`--lfi`** and **`--odat-brute`** — all three opt-in, off by default:

- **`--nuclei`**: some community templates don't just detect, they run a full PoC — review which templates would run before using it in an exam, or skip it altogether. palantir leaves out its DoS, fuzzing, brute-force and default-login templates, and runs `nikto` without its default-password and PUT/DELETE tests; both are printed as commands for you to decide. Its OAST templates contact ProjectDiscovery's `interactsh` servers: when you run it by hand, `-ni` leaves them out.
- **`--lfi`**: it's the ONLY crawl probe that sends an exploitation payload to the target (`?param=/etc/passwd` and, if confirmed, reading `php.ini` via `php://filter`). **By default, without `--lfi`, that payload is never sent**: candidate parameters seen inside a `.js` are listed as "NOT checked" with the ready `curl` for you to decide. With `--lfi`, confirmation becomes active.
- **`--odat-brute`**: tries Oracle's full default account/password list (~550 per SID) with `odat passwordguesser`. These are factory credentials — same criterion as the rest of phase 5c (see below) — but much noisier, so it's kept separate. **SID discovery** (`odat sidguesser`) still always runs; without `--odat-brute` the `passwordguesser` is left as a suggested command, marked NOT tried.

**`certipy find`** (phase 5d, AD CS) is just as passive: it only enumerates over LDAP with an already-validated credential, writes nothing. **noPac** (phase 5d, SMB) doesn't exploit anything either: it only compares the size of two TGTs to CONFIRM whether the DC is vulnerable (CVE-2021-42278/42287), without ever impersonating anyone — actually exploiting it (`noPac.py --impersonate`) stays a manual suggestion.

What IS an active escalation — requesting (`certipy req`) or forging (`certipy shadow`) a certificate after finding an AD CS weakness (ESC1-16), actually impersonating with `noPac.py`, or a full NTDS dump (`secretsdump.py -just-dc`) after a confirmed DCSync — palantir **never** runs on its own: it's always left as a manual suggestion with the ready command, so you decide when to take that step (not even with `--no-oscp-safe`, see [CHANGELOG.md](../../CHANGELOG.md)).

**Writing `/etc/krb5.conf`** (the automatic Kerberos fallback after `STATUS_NOT_SUPPORTED`, phase 5d) and **auto-syncing the clock** with `ntpdate` (Kerberos, phase 5) are the one pair of exceptions to "nothing runs without your say-so": both touch your **own attacking machine's** local config, not the target, only run non-interactively when `sudo` is already cached (never prompt for a password), and exist purely to let a credential **you already provided** authenticate the way it's actually configured to (Kerberos instead of NTLM) — no different in kind from palantir choosing which flag to pass `nxc`.

Existing content in `/etc/krb5.conf` is always backed up first, never silently discarded. What's still never automated is what you DO once Kerberos authenticates: the rest of phase 5d's enumeration for that credential switches to `-k` on its own, but requesting a certificate, forging a ticket, or dumping NTDS stays manual exactly as above.

The **💡 tips** in the Quick Wins box (what approach to follow for a finding category — AXFR, Zerologon, writable shares...) are just as passive as everything above: plain text explaining the reasoning, never a new command or a suggestion palantir wasn't already making manually — designed specifically so palantir stays usable in the OSCP exam without anything crossing into "automated exploitation".
