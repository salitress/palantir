# Fixtures de `--diff` — procedencia

**Importante:** a diferencia del resto del corpus (`../PROVENANCE.md`), estos **NO** son salida
cruda de una herramienta de tercero. Son dos `findings.json` en el **formato de salida propio de
palantir** (el que escribe `write_reports`), construidos a mano para ejercitar el modo `--diff`
de punta a punta (carga de disco → `_diff_scans` → `_run_diff`).

No se pueden "capturar" de un writeup porque son la salida de palantir, no de nmap/nxc/etc. Para
mantener la honestidad del corpus, los **datos** que contienen sí son hechos **verificados** de
HTB Authority (los mismos que validan los fixtures reales `nxc_*_authority.txt` /
`certipy_find_esc1_authority.txt`):

- ESC1 en la plantilla **CorpVPN** emitida por **AUTHORITY-CA** (ver `certipy_find_esc1_authority.txt`).
- **MachineAccountQuota = 10** (ver `nxc_ldap_maq_authority.txt`).
- Share SMB legible **Development** (ver `nxc_smb_shares_authed_authority.txt`).
- SMB signing requerido (ver `nxc_smb_banner_authority.txt`).

| Fixture | Qué representa |
|---|---|
| `authority_anon.json` | Escaneo ANÓNIMO (antes de tener credenciales): puertos base + 2 hallazgos info. |
| `authority_authed.json` | Re-escaneo AUTENTICADO: +puerto 636/ldaps, 8443 ahora identificado como PWM, +ESC1 (alta), +share Development (media), MAQ re-severizado info→media, exposición 68→39. |

El test (`diff_checks` en `../../test_golden.py`) comprueba que el diff detecta cada cambio y que
`_run_diff` termina sin reventar — el camino fichero→dict→diff que los selftests en memoria de
`palantir.py --selftest` no tocan.
