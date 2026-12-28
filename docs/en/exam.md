# Safe for exam use

[← Back to the README](../../README.md)

`palantir` is **OSCP-safe by default**: it enumerates and tries credentials (factory ones or the ones you
provide), but it does not auto-exploit or harvest credentials after compromising a machine.

The criterion is OffSec's, which states verbatim:

- *"penetration testing tools that perform automatic enumeration are allowed during the exam. However, tools that perform automatic exploitation are not allowed during the exam"*
- *"Automated exploitation tools are not allowed, and you will not be provided points for the flags obtained through the use of these tools."*

Nor does the tool use or wrap Nessus/OpenVAS/Metasploit `autopwn`/sqlmap.

## What is left out by default

In each case palantir reports the finding and prints the exact command for you to run by hand:

- **Credential dump after a `(Pwn3d!)` over SMB** (phase 5d): it doesn't run `--sam`, `--lsa`, `-M lsassy`,
  `-M iis` or the two batches of loot and posture modules (gpp_autologin, eventlog_creds, veeam,
  keepass_discover, winscp/putty, rclone, printnightmare, msol, bitlocker, etc.).
- **DCSync of the `krbtgt` account** (`impacket-secretsdump -just-dc-user krbtgt`): the right is
  checked read-only (`nxc ldap ... -M daclread ... RIGHTS=DCSync`) and the `secretsdump` is left as a manual
  step.
- **NSE scripts that exploit:** `http-shellshock`, `http-vuln-cve2017-5638` (Struts2), `http-put`,
  `ftp-vsftpd-backdoor`, `ftp-proftpd-backdoor` and `ssl-heartbleed`. The detection-only ones (ms17-010,
  double-pulsar, MS15-034, smtp-open-relay, ssl-poodle/ccs, ms12-020) still run with `--aggressive`.
- **Zerologon** (`nxc -M zerologon`): to "detect" it, the module runs the CVE-2020-1472 authentication bypass
  (up to 2000 spoofed Netlogon logins).
- **Test write on shares:** `nxc smb --shares` runs with `--no-write-check` on NetExec 1.5.x (without it, it
  writes a probe file); 1.6.0 is already read-only, by ACL.

`--no-oscp-safe` brings back the automatic behavior for all of the above, for those who want it
**outside an exam**.

## Spoofing and poisoning

The exam guide explicitly forbids *spoofing* ("IP, ARP, DNS, NBNS, etc."), by hand too. palantir **never**
poisons or spoofs anything, not even with `--no-oscp-safe`. Suggested commands that come close to that line
say so:

- **Responder** is always suggested with `-A`, which listens without poisoning LLMNR/NBT-NS/mDNS. Without
  `-A` it is forbidden in the exam.
- **Unencrypted mail:** it only captures logins if that traffic already goes through your machine. Forcing it
  with ARP spoofing is forbidden.
- **DNS zones that accept unsigned updates:** the flaw is reported; creating or overwriting records is DNS
  spoofing.

## What stays on

- nmap `-sV` and detection NSE.
- ffuf.
- Share listing and looting (the download is read-only).
- Default and anonymous credentials.
- SNMP community brute force if `public` doesn't answer, and an SNMPv3 user-name check with no passwords
  (`--no-aggressive` turns both off).
- Kerberoast/AS-REP hash requests (only writes local files).
- The mod_copy `SITE CPFR` probe (never does `CPTO`).
- `certipy find` and LDAP enumeration. With a credential of yours, that enumeration also reads secrets the
  account can already see (LAPS, gMSA, GPP `cpassword`): check it if your scope is stricter.

Before an exam, double-check these three flags, all opt-in and off by default:

- **`--nuclei`**
  - Some community templates run a full PoC: review which ones would run before using it in an exam, or don't
    use it.
  - palantir leaves out its DoS, fuzzing, brute-force and default-login templates, and runs `nikto` without
    its default-password and PUT/DELETE tests. Both are printed as commands for you to decide.
  - Its OAST templates contact ProjectDiscovery's `interactsh` servers: when you run it by hand, `-ni` leaves
    them out.
- **`--lfi`**
  - It is the only crawl probe that sends an exploitation payload to the target (`?param=/etc/passwd` and, if
    confirmed, reading `php.ini` via `php://filter`).
  - Without `--lfi` that payload is never sent: candidate parameters seen inside a `.js` are listed as
    "NOT checked", with the `curl` ready for you to decide.
- **`--odat-brute`**
  - Tries Oracle's full default-account list (~550 per SID) with `odat passwordguesser`.
  - These are factory credentials, like the rest of phase 5c, but it is much noisier, so it's kept separate.
  - SID discovery (`odat sidguesser`) always runs. Without `--odat-brute`, the `passwordguesser` is left as a
    suggested command, marked NOT tried.

Two phase 5d checks don't exploit anything either:

- **`certipy find`** (AD CS) only enumerates over LDAP with an already-validated credential; it writes
  nothing.
- **noPac** (SMB) only compares the size of two TGTs to confirm whether the DC is vulnerable
  (CVE-2021-42278/42287), without impersonating anyone. Exploiting it (`noPac.py --impersonate`) stays a
  manual suggestion.

palantir **never** runs these escalations on its own, not even with `--no-oscp-safe` (see
[CHANGELOG.md](../../CHANGELOG.md)):

- requesting (`certipy req`) or forging (`certipy shadow`) a certificate after an AD CS weakness (ESC1-16);
- impersonating with `noPac.py`;
- a full NTDS dump (`secretsdump.py -just-dc`) after a confirmed DCSync.

They are always left as suggestions with the command ready.

There are a few exceptions to "nothing runs without your say-so". All of them touch the configuration of
**your own attacking machine**, not the target:

- writing `/etc/krb5.conf`, in the automatic switch to Kerberos after `STATUS_NOT_SUPPORTED` (phase 5d);
- adding the DC's IP and name to `/etc/hosts`, for that same step;
- syncing the clock with `ntpdate` (Kerberos, phase 5).

They only run without asking when `sudo` is already cached (they never prompt for a password), and they are
there so that a credential you already provided can authenticate the way the domain requires (Kerberos instead
of NTLM). The previous contents of `/etc/krb5.conf` are always backed up first.

What you do once Kerberos authenticates stays manual: the rest of phase 5d's enumeration for that credential
switches to `-k` on its own, but requesting a certificate, forging a ticket or dumping NTDS stays as above.

The 💡 tips in the Quick Wins box (what approach to take for each category: AXFR, Zerologon, writable
shares...) are text that explains the reasoning: never a new command or a suggestion palantir wasn't already
making.
