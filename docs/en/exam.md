# Safe for exam use

[← Back to the README](../../README.md)

By default `palantir` is pure enumeration — nmap/ffuf/footprinting/default credentials — **nothing is auto-exploited**, so it doesn't conflict with exam policies that ban automated exploitation (the kind that rules out Nessus/OpenVAS/Metasploit `autopwn`/sqlmap, none of which this tool uses or wraps).

The flags worth double-checking before an exam are **`--nuclei`**, **`--lfi`** and **`--odat-brute`** — all three opt-in, off by default:

- **`--nuclei`**: some community templates don't just detect, they run a full PoC — review which templates would run before using it in an exam, or skip it altogether. palantir leaves out its DoS, fuzzing, brute-force and default-login templates, and runs `nikto` without its default-password and PUT/DELETE tests; both are printed as commands for you to decide. Its OAST templates contact ProjectDiscovery's `interactsh` servers: when you run it by hand, `-ni` leaves them out.
- **`--lfi`**: it's the ONLY crawl probe that sends an exploitation payload to the target (`?param=/etc/passwd` and, if confirmed, reading `php.ini` via `php://filter`). **By default, without `--lfi`, that payload is never sent**: candidate parameters seen inside a `.js` are listed as "NOT checked" with the ready `curl` for you to decide. With `--lfi`, confirmation becomes active.
- **`--odat-brute`**: tries Oracle's full default account/password list (~550 per SID) with `odat passwordguesser`. These are factory credentials — same criterion as the rest of phase 5c (see below) — but much noisier, so it's kept separate. **SID discovery** (`odat sidguesser`) still always runs; without `--odat-brute` the `passwordguesser` is left as a suggested command, marked NOT tried.

The automatic SAM/LSA dump after a confirmed `(Pwn3d!)` (phase 5d) isn't "automated exploitation" either: it doesn't exploit any vulnerability, it just uses an admin credential **you already provided** to read secrets that same account can already see — the same technique as running `secretsdump.py`/crackmapexec by hand, standard lateral-movement material.

**`certipy find`** (phase 5d, AD CS) is just as passive: it only enumerates over LDAP with an already-validated credential, writes nothing. **noPac** (phase 5d, SMB) doesn't exploit anything either: it only compares the size of two TGTs to CONFIRM whether the DC is vulnerable (CVE-2021-42278/42287), without ever impersonating anyone — actually exploiting it (`noPac.py --impersonate`) stays a manual suggestion.

**DCSync-rights** (`secretsdump.py -just-dc-user krbtgt`, phase 5d) is a deliberate edge case: unlike `certipy find`/noPac, it DOES extract a real secret (the krbtgt hash) — but only THAT one, never a full NTDS dump, which is exactly the line palantir already draws elsewhere (the SAM/LSA dump after a Pwn3d!, LAPS): using a credential **you already provided** to read ONE secret that same account can already see, not to empty the whole domain.

What IS an active escalation — requesting (`certipy req`) or forging (`certipy shadow`) a certificate after finding an ESC1-8 template, actually impersonating with `noPac.py`, or a full NTDS dump (`secretsdump.py -just-dc`) after a confirmed DCSync — palantir **never** runs on its own: it's always left as a manual suggestion with the ready command, so you decide when to take that step (same criterion as the NTDS dump, see [CHANGELOG.md](../../CHANGELOG.md)).

**Writing `/etc/krb5.conf`** (the automatic Kerberos fallback after `STATUS_NOT_SUPPORTED`, phase 5d) and **auto-syncing the clock** with `ntpdate` (Kerberos, phase 5) are the one pair of exceptions to "nothing runs without your say-so": both touch your **own attacking machine's** local config, not the target, only run non-interactively when `sudo` is already cached (never prompt for a password), and exist purely to let a credential **you already provided** authenticate the way it's actually configured to (Kerberos instead of NTLM) — no different in kind from palantir choosing which flag to pass `nxc`.

Existing content in `/etc/krb5.conf` is always backed up first, never silently discarded. What's still never automated is what you DO once Kerberos authenticates: the rest of phase 5d's enumeration for that credential switches to `-k` on its own, but requesting a certificate, forging a ticket, or dumping NTDS stays manual exactly as above.

The **💡 tips** in the Quick Wins box (what approach to follow for a finding category — AXFR, Zerologon, writable shares...) are just as passive as everything above: plain text explaining the reasoning, never a new command or a suggestion palantir wasn't already making manually — designed specifically so palantir stays usable in the OSCP exam without anything crossing into "automated exploitation".
