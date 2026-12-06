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

> `crackmapexec` (cme) es la herramienta predecesora de `netexec` (nxc); el formato de
> salida es idéntico, así que los mismos parsers sirven para ambos. Incluimos los dos a
> propósito para cubrir los dos nombres.
