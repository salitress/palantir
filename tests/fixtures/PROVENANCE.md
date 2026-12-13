# Corpus de fixtures reales — procedencia

Salidas **crudas y reales** de herramientas, extraídas de writeups públicos de
máquinas de laboratorio (Hack The Box). Son objetivos de práctica autorizados y
contenido público; los valores (dominios `*.htb`, IPs `10.10.x.x`, credenciales de
lab) son de las máquinas de HTB, no de ningún entorno real.

Cada fixture contiene **solo la salida de la herramienta** (se han quitado el prompt
de la shell y las marcas de resaltado `←`/`❌` que añaden los autores). Se usan como
tests golden: se alimenta el output real al parser REAL de palantir y se comprueba el
resultado (ver `tests/test_golden.py`). Validan que las regex casan con lo que las
tools imprimen de verdad, no solo con fixtures sintéticos.

| Fixture | Herramienta | Máquina | Fuente |
|---|---|---|---|
| `nxc_smb_banner_authority.txt` | netexec smb (banner) | HTB Authority | https://0xdf.gitlab.io/2023/12/09/htb-authority.html |
| `nxc_smb_shares_authed_authority.txt` | netexec smb --shares (autenticado) | HTB Authority | https://0xdf.gitlab.io/2023/12/09/htb-authority.html |
| `nxc_smb_shares_denied_authority.txt` | netexec smb --shares (sesión denegada) | HTB Authority | https://0xdf.gitlab.io/2023/12/09/htb-authority.html |
| `nxc_ldap_maq_authority.txt` | netexec ldap -M MAQ | HTB Authority | https://0xdf.gitlab.io/2023/12/09/htb-authority.html |
| `certipy_find_esc1_authority.txt` | certipy find -vulnerable (ESC1) | HTB Authority | https://0xdf.gitlab.io/2023/12/09/htb-authority.html |
| `certipy_find_esc9_certified.txt` | certipy find (ESC9) | HTB Certified | https://github.com/Fra-kX0x5B/CTF-Writeups |
| `cme_smb_banner_escape.txt` | crackmapexec smb (banner, sesión nula) | HTB Escape | https://github.com/francescolonardo/pentesting-lab-writeups |
| `cme_smb_guest_shares_escape.txt` | crackmapexec smb --shares (guest) | HTB Escape | https://github.com/francescolonardo/pentesting-lab-writeups |
| `sudo_l_sau.txt` | sudo -l (NOPASSWD a binario) | HTB Sau | https://0xdf.gitlab.io/2024/01/06/htb-sau.html |
| `nxc_passpol_sendai.txt` | netexec smb --pass-pol | HTB Sendai | https://0xdf.gitlab.io/2025/08/28/htb-sendai.html |
| `rpcclient_enumdomgroups_forest.txt` | rpcclient enumdomgroups (sesión nula) | HTB Forest | https://0xdf.gitlab.io/2020/03/21/htb-forest.html |
| `kerbrute_userenum_sauna.txt` | kerbrute userenum | HTB Sauna | https://0xdf.gitlab.io/2020/07/18/htb-sauna.html |
| `snmpwalk_underpass.txt` | snmpwalk v2c public | HTB Underpass | https://0xdf.gitlab.io/2025/05/10/htb-underpass.html |
| `nxc_ldap_signing_haze.txt` | netexec ldap (banner signing/CBT) | HTB Haze | https://0xdf.gitlab.io/2025/06/28/htb-haze.html |
| `getnpusers_asrep_forest.txt` | impacket GetNPUsers (AS-REP `$krb5asrep$`) | HTB Forest | https://0xdf.gitlab.io/2020/03/21/htb-forest.html |
| `nmap_nfs_ls_canonical.txt` | nmap NSE `nfs-ls` (†) | — (muestra canónica de nmap) | https://raw.githubusercontent.com/nmap/nmap/master/scripts/nfs-ls.nse |
| `nxc_ldap_gmsa_rebound.txt` | netexec ldap --gmsa | HTB Rebound | https://0xdf.gitlab.io/2024/03/30/htb-rebound.html |

> `crackmapexec` (cme) es la herramienta predecesora de `netexec` (nxc); el formato de
> salida es idéntico, así que los mismos parsers sirven para ambos. Incluimos los dos a
> propósito para cubrir los dos nombres.
>
> **(†) `nmap_nfs_ls_canonical.txt`** — no es la captura de un escaneo de un writeup, sino el
> bloque `@output` **canónico que el propio nmap documenta** en `scripts/nfs-ls.nse` (la salida
> de referencia de la herramienta, escrita por los mantenedores de nmap). Se ha normalizado a la
> forma que palantir ingiere de verdad: sin el marcador de comentario Lua `-- ` ni los prefijos de
> línea `| `/`|_` de nmap (palantir lee la salida NSE del XML, que ya viene sin ellos). No se ha
> encontrado ninguna captura pública de `nfs-ls` con columna de fecha; se usa la fuente autoritativa.
>
> `getnpusers_asrep_forest.txt` es salida de **impacket GetNPUsers**, pero el hash `$krb5asrep$`
> tiene el mismo formato que vuelca `kerbrute userenum`, así que valida el extractor agnóstico a la
> tool (`_parse_kerbrute_asrep_hashes`) y el contador `_count_roast`.

## Pendiente de corpus real (no se inventa)

Estos parsers tienen selftest sintético en `palantir.py --selftest` pero **aún no** fixture de
salida real, porque no existe salida pública verbatim de la herramienta cruda:

- `_parse_ldap_trusts` — no hay LDIF crudo de `ldapsearch (objectClass=trustedDomain)` en writeups
  públicos (usan PowerView/BloodHound/ldapdomaindump, o solo muestran el filtro, no la salida).
- `_parse_ldap_pre2k` / `_parse_unconstrained_delegation` — no se encontró LDIF crudo de cuentas de
  equipo con `sAMAccountName$` + `userAccountControl` a la vez. Un volcado de usuarios no sirve:
  el parser confía en que el filtro `ldapsearch` ya seleccionó solo lo pre2k/delegado, así que
  alimentarle un dump genérico daría un "pass" semánticamente falso. Mejor hueco honesto que FP.
- `_parse_laps_hits` — el formato exacto de `nxc ldap -M laps` ('Computer:X User:Y Password:Z') está
  **confirmado contra el código fuente** de nxc (`nxc/modules/laps.py`, ver comentario junto al
  parser), pero no se encontró ningún writeup público que capture esa salida verbatim: los que
  tocan LAPS (HTB Timelapse, StreamIO, PivotAPI, Napper, Mist…) la leen con PowerView
  (`Get-ADComputer -property ms-Mcs-AdmPwd`) o `ldapsearch` directo, no con el módulo de nxc.
- `_parse_pwd_not_required` — mismo caso: formato confirmado contra fuente
  (`nxc/protocols/ldap.py::password_not_required`, 'User: X Status: Y'), pero ningún writeup público
  encontrado que ejecute `--password-not-required` y muestre la salida cruda.
- `_parse_gpos` / `_parse_stale_computers` — estos SÍ son consultas propias de palantir (`ldapsearch
  (objectClass=groupPolicyContainer)` / `(objectClass=computer)` con `pwdLastSet`), no un módulo de
  nxc, así que no hay "fuente canónica" de una tool a la que recurrir. No se encontró ningún writeup
  con el LDIF crudo de ninguna de las dos consultas (los que tocan GPOs lo hacen vía
  PowerView/SharpGPOAbuse/pyGPOAbuse sin mostrar la enumeración LDAP previa; los que tocan
  `pwdLastSet` lo hacen vía `Get-ADComputer`/`nxc --query` sobre un USUARIO, no un equipo abandonado).

Investigado a fondo (índice de búsqueda completo de 0xdf.gitlab.io, ~1250 posts, más búsquedas
generales) antes de dejarlos como hueco — ver commit que añade esta nota para el detalle. Mejor
hueco honesto que un fixture inventado etiquetado como "real".
