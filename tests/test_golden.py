#!/usr/bin/env python3
"""Tests golden del corpus de salidas REALES (ROADMAP_10 · 3.1).

Alimenta output crudo y real de herramientas (nxc/crackmapexec/certipy, extraído de
writeups públicos de labs de HTB — ver fixtures/PROVENANCE.md) a los parsers REALES de
palantir y comprueba el resultado estructurado. A diferencia de `--selftest` (fixtures
sintéticos que yo mismo invento), esto valida que las regex casan con lo que las tools
imprimen DE VERDAD.

Uso:  python3 tests/test_golden.py        # corre todo; sale 1 si algo falla
Solo stdlib; importa palantir como módulo (no lanza nada de red)."""
import contextlib
import io
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import palantir as P  # noqa: E402

FIX = Path(__file__).resolve().parent / "fixtures"


def _load(name):
    return (FIX / name).read_text(encoding="utf-8")


# Parsers que DEBEN tener cobertura de salida real (núcleo AD/recon). Si uno deja de estar
# referenciado por algún caso golden, el meta-test de cobertura FALLA (guard de regresión).
MUST_COVER = {
    "_parse_nxc_signing", "_parse_nxc_smbv1", "_parse_nxc_ldap_signing", "_parse_nxc_ldap_cbt",
    "_parse_maq", "_parse_pass_pol", "_parse_rpcclient_groups", "_parse_certipy_find",
    "_parse_sudo_l", "_parse_snmp_loot", "_parse_nfs_ls",
    "_parse_kerbrute_users", "_parse_kerbrute_coverage", "_parse_kerbrute_asrep_hashes",
}


def parser_coverage():
    """'ausente ≠ limpio' aplicado a los propios tests: introspecciona TODOS los `_parse_*`
    de palantir y los cruza con los que algún caso golden referencia de verdad. Devuelve
    (cubiertos, sin_cubrir, total). Hace VISIBLE el hueco de validación real en vez de dejar
    que "tengo tests" se lea como "está todo validado"."""
    src = Path(__file__).resolve().read_text(encoding="utf-8")
    referenced = set(re.findall(r"P\.(\w+)\s*\(", src))
    parsers = {n for n in dir(P) if n.startswith("_parse_") and callable(getattr(P, n, None))}
    return sorted(parsers & referenced), sorted(parsers - referenced), parsers


def _is_empty(v):
    """¿Es un resultado 'vacío' (ningún hallazgo)? Los contadores enteros (p.ej. snmp raw_lines)
    son neutros: contar líneas no es un hallazgo. `True` sí cuenta como no-vacío."""
    if v is None or v is False:
        return True
    if isinstance(v, bool):          # True
        return False
    if isinstance(v, (int, float)):  # contador neutro
        return True
    if isinstance(v, str):
        return v.strip() == ""
    if isinstance(v, tuple):
        return all(_is_empty(x) for x in v)
    if isinstance(v, (list, set)):
        return len(v) == 0
    if isinstance(v, dict):
        return all(_is_empty(x) for x in v.values())
    return False


# Entradas basura: vacío, solo espacios, mensajes de error/denegación, y texto sin datos. Ningún
# parser debería INVENTAR un hallazgo a partir de esto (ni petar). Robustez = no-crash + no-FP.
ROBUST_INPUTS = [
    "",
    "   \n\t\n",
    "STATUS_ACCESS_DENIED\nNT_STATUS_LOGON_FAILURE\nconnection refused\n",
    "lorem ipsum sin datos reales aqui\nninguna linea util\n",
]
ROBUST_PARSERS = sorted(MUST_COVER | {
    "_parse_certipy_find", "_parse_nfs_ls", "_parse_ldap_trusts",
    "_parse_ldap_pre2k", "_parse_unconstrained_delegation",
})


def robustness_checks():
    """Pasa entradas degeneradas (vacías/denegadas/basura) por cada parser del núcleo y exige
    que devuelva vacío SIN lanzar excepción. Complementa a los fixtures positivos: valida el
    camino degradado real (sesión denegada, tool que no devolvió nada, salida cortada)."""
    passed = failed = 0
    fails = []
    for name in ROBUST_PARSERS:
        fn = getattr(P, name, None)
        if fn is None:
            failed += 1
            fails.append(("<robust>", name, "parser inexistente"))
            continue
        for inp in ROBUST_INPUTS:
            try:
                r = fn(inp)
            except Exception as e:  # noqa: BLE001 — cualquier excepción con basura es un fallo
                failed += 1
                fails.append(("<robust>", name, f"EXC {type(e).__name__} con entrada basura {inp!r}"))
                continue
            if _is_empty(r):
                passed += 1
            else:
                failed += 1
                fails.append(("<robust>", name, f"inventó {r!r} con entrada basura {inp!r}"))
    return passed, failed, fails


DIFF_DIR = FIX / "diff"


def diff_checks():
    """`--diff` de punta a punta sobre dos findings.json reales (formato de salida de PALANTIR,
    no de una tool de tercero — ver `diff/PROVENANCE.md`): carga de disco (`_diff_load`) →
    núcleo puro (`_diff_scans`) → impresión + exit code (`_run_diff`). Los datos salen de hechos
    verificados de HTB Authority (ESC1 CorpVPN/AUTHORITY-CA, MAQ=10, share Development). Cubre el
    camino de fichero→dict→diff que los selftests en memoria no tocan."""
    prev, wp = P._diff_load(str(DIFF_DIR / "authority_anon.json"))
    cur, wc = P._diff_load(str(DIFF_DIR / "authority_authed.json"))
    if prev is None or cur is None:
        print("[-] --diff end-to-end (no se cargaron los findings.json)")
        return 0, 1, [("<diff>", "load", f"{wp} / {wc}")]
    d = P._diff_scans(prev, cur)
    with contextlib.redirect_stdout(io.StringIO()):
        rc = P._run_diff(str(DIFF_DIR / "authority_anon.json"),
                         str(DIFF_DIR / "authority_authed.json"))
    checks = [
        ("puerto 636/ldaps añadido", any(str(p.get("port")) == "636" for p in d["ports_added"])),
        ("8443 cambió de servicio (→PWM)", any(str(b.get("port")) == "8443" for _, b in d["ports_changed"])),
        ("ESC1 como hallazgo nuevo 'alta'", any(s == "alta" and "ESC1" in t for s, t in d["findings_added"])),
        ("share Development como hallazgo nuevo", any("Development" in t for _, t in d["findings_added"])),
        ("MAQ re-severizado info→media", any("MachineAccountQuota" in t and o == "info" and n == "media"
                                             for t, o, n in d["findings_resev"])),
        ("exposición anterior 68", d["posture_prev"] == 68),
        ("exposición nueva 39 (más expuesto)", d["posture_cur"] == 39),
        ("_diff_is_empty detecta que SÍ hubo cambios", not P._diff_is_empty(d)),
        ("_run_diff termina OK (rc=0)", rc == 0),
    ]
    passed = sum(1 for _, ok in checks if ok)
    failed = len(checks) - passed
    fails = [("<diff>", label, "falló") for label, ok in checks if not ok]
    print(f"[{'+' if failed == 0 else '-'}] --diff end-to-end (HTB Authority: anónimo → autenticado)")
    return passed, failed, fails


def _maq_alta_10(v):
    return isinstance(v, tuple) and v[0] == "alta" and "MachineAccountQuota = 10" in v[1]


# Cada caso: (fichero, descripción, [(etiqueta, fn(P, out) -> actual, esperado), ...]).
# `esperado` puede ser un valor (compara ==) o un predicado (callable -> bool).
CASES = [
    ("nxc_smb_banner_authority.txt", "netexec smb banner → signing/SMBv1 (HTB Authority)", [
        ("signing", lambda P, o: P._parse_nxc_signing(o), True),
        ("smbv1", lambda P, o: P._parse_nxc_smbv1(o), False),
    ]),
    ("nxc_smb_shares_authed_authority.txt", "netexec smb --shares autenticado (HTB Authority)", [
        ("readable_shares", lambda P, o: P._smb_readable_shares(o), ["Development"]),
        ("nxc_ok", lambda P, o: P._nxc_ok(o), True),
        ("nxc_login_ok", lambda P, o: P._nxc_login_ok(o), True),
        ("nxc_has_data", lambda P, o: P._nxc_has_data(o), True),
        ("signing", lambda P, o: P._parse_nxc_signing(o), True),
    ]),
    ("nxc_smb_shares_denied_authority.txt", "netexec smb --shares sesión denegada (HTB Authority)", [
        ("readable_shares", lambda P, o: P._smb_readable_shares(o), []),
        ("nxc_ok", lambda P, o: P._nxc_ok(o), False),
        ("nxc_has_data", lambda P, o: P._nxc_has_data(o), False),
        ("signing", lambda P, o: P._parse_nxc_signing(o), True),
    ]),
    ("nxc_ldap_maq_authority.txt", "netexec ldap -M MAQ → MachineAccountQuota (HTB Authority)", [
        ("parse_maq", lambda P, o: P._parse_maq(o), 10),
        ("maq_finding", lambda P, o: P._maq_finding(P._parse_maq(o)), _maq_alta_10),
    ]),
    ("certipy_find_esc1_authority.txt", "certipy find -vulnerable ESC1 (HTB Authority)", [
        ("templates", lambda P, o: P._parse_certipy_find(o)["templates"], ["CorpVPN"]),
        ("cas", lambda P, o: P._parse_certipy_find(o)["cas"], ["AUTHORITY-CA"]),
        ("escs", lambda P, o: P._parse_certipy_find(o)["escs"], ["ESC1"]),
    ]),
    ("certipy_find_esc9_certified.txt", "certipy find ESC9 (HTB Certified)", [
        ("templates", lambda P, o: P._parse_certipy_find(o)["templates"], ["CertifiedAuthentication"]),
        ("cas", lambda P, o: P._parse_certipy_find(o)["cas"], []),
        ("escs", lambda P, o: P._parse_certipy_find(o)["escs"], ["ESC9"]),
    ]),
    ("cme_smb_banner_escape.txt", "crackmapexec smb banner sesión nula (HTB Escape)", [
        ("signing", lambda P, o: P._parse_nxc_signing(o), True),
        ("smbv1", lambda P, o: P._parse_nxc_smbv1(o), False),
        ("nxc_ok", lambda P, o: P._nxc_ok(o), True),
    ]),
    ("cme_smb_guest_shares_escape.txt", "crackmapexec smb --shares guest (HTB Escape)", [
        ("readable_shares", lambda P, o: P._smb_readable_shares(o), ["Public"]),
        ("nxc_ok", lambda P, o: P._nxc_ok(o), True),
        ("signing", lambda P, o: P._parse_nxc_signing(o), True),
    ]),
    # ── 2ª tanda ──────────────────────────────────────────────────────────────────
    ("sudo_l_sau.txt", "sudo -l → NOPASSWD a un binario concreto (HTB Sau)", [
        # (ALL : ALL) NOPASSWD: /usr/bin/systemctl status trail.service → no es 'ALL', es un binario
        ("parse", lambda P, o: P._parse_sudo_l(o), (False, False, ["systemctl"])),
    ]),
    ("nxc_passpol_sendai.txt", "netexec smb --pass-pol (HTB Sendai)", [
        ("min_len", lambda P, o: P._parse_pass_pol(o)["min_len"], "7"),
        ("history", lambda P, o: P._parse_pass_pol(o)["history"], "24"),
        ("complex", lambda P, o: P._parse_pass_pol(o)["complex"], "1"),
        ("lockout_none", lambda P, o: P._parse_pass_pol(o)["lockout_threshold"], "None"),
    ]),
    ("rpcclient_enumdomgroups_forest.txt", "rpcclient enumdomgroups sesión nula (HTB Forest)", [
        ("has_da", lambda P, o: ("Domain Admins", "0x200") in P._parse_rpcclient_groups(o), True),
        ("has_ea", lambda P, o: ("Enterprise Admins", "0x207") in P._parse_rpcclient_groups(o), True),
        ("has_schema", lambda P, o: ("Schema Admins", "0x206") in P._parse_rpcclient_groups(o), True),
        ("count", lambda P, o: len(P._parse_rpcclient_groups(o)) >= 30, True),
    ]),
    ("kerbrute_userenum_sauna.txt", "kerbrute userenum → usuarios válidos + cobertura (HTB Sauna)", [
        ("coverage", lambda P, o: P._parse_kerbrute_coverage(o), (8295455, 8)),
        ("has_fsmith", lambda P, o: "fsmith" in P._parse_kerbrute_users(o)[0], True),
        ("n_users", lambda P, o: len(P._parse_kerbrute_users(o)[0]), 8),
        ("no_asrep", lambda P, o: P._parse_kerbrute_asrep_hashes(o), []),
    ]),
    ("snmpwalk_underpass.txt", "snmpwalk v2c public → email de sysContact (HTB Underpass)", [
        ("emails", lambda P, o: P._parse_snmp_loot(o)["emails"], ["steve@underpass.htb"]),
    ]),
    ("nxc_ldap_signing_haze.txt", "netexec ldap banner → signing/CBT/MAQ (HTB Haze)", [
        ("signing_none", lambda P, o: P._parse_nxc_ldap_signing(o), False),   # (signing:None) → no forzado
        ("cbt", lambda P, o: P._parse_nxc_ldap_cbt(o), "Never"),
        ("maq", lambda P, o: P._parse_maq(o), 10),
    ]),
    # ── 3ª tanda (cierre de pendientes: AS-REP con hash + nfs-ls) ───────────────────
    ("getnpusers_asrep_forest.txt", "impacket GetNPUsers → hash AS-REP $krb5asrep$ (HTB Forest)", [
        # El extractor de hashes es agnóstico a la tool (mismo formato que vuelca kerbrute).
        ("n_hashes", lambda P, o: len(P._parse_kerbrute_asrep_hashes(o)), 1),
        ("svc-alfresco", lambda P, o: P._parse_kerbrute_asrep_hashes(o)[0].startswith(
            "$krb5asrep$23$svc-alfresco@HTB:"), True),
        ("count_roast", lambda P, o: P._count_roast(o), 1),
    ]),
    ("nmap_nfs_ls_canonical.txt", "nmap NSE nfs-ls → entradas + ficheros sensibles/UID0", [
        ("n_entries", lambda P, o: len(P._parse_nfs_ls(o)), 8),
        ("rootfile_uid0", lambda P, o: any(e["name"] == "rootfile" and e["uid"] == 0
                                           for e in P._parse_nfs_ls(o)), True),
        ("notes_1000_1002", lambda P, o: any(e["name"] == "notes" and e["uid"] == 1000 and e["gid"] == 1002
                                             for e in P._parse_nfs_ls(o)), True),
        ("sensitive_rootfile_uid0", lambda P, o: any(
            s["name"] == "rootfile" and any("UID=0" in r for r in s["reasons"])
            for s in P._nfs_sensitive_files_from_ls(o)), True),
    ]),
    # ── 4ª tanda (vectores de AD pendientes · v2.28.0) ──────────────────────────────
    ("nxc_ldap_gmsa_rebound.txt", "netexec ldap --gmsa → hash NT de gMSA (HTB Rebound)", [
        ("parse", lambda P, o: P._parse_gmsa_hits(o), [("delegator$", "e1630b0e18242439a50e9d8b5f5b7524")]),
    ]),
]


def main():
    passed = failed = 0
    fails = []
    for fname, desc, checks in CASES:
        try:
            out = _load(fname)
        except OSError as e:
            print(f"[-] {fname}: no se pudo leer ({e})")
            failed += len(checks)
            fails.append((fname, "load", str(e)))
            continue
        case_ok = True
        for label, fn, expected in checks:
            actual = fn(P, out)
            ok = expected(actual) if callable(expected) else (actual == expected)
            if ok:
                passed += 1
            else:
                failed += 1
                case_ok = False
                exp_txt = "<predicado>" if callable(expected) else repr(expected)
                fails.append((fname, label, f"esperado {exp_txt}, obtenido {actual!r}"))
        print(f"[{'+' if case_ok else '-'}] {desc}")

    print()
    print(f"golden: {passed} comprobaciones OK, {failed} fallidas, "
          f"{len(CASES)} fixtures reales")

    # Meta-test de cobertura de parsers ("ausente ≠ limpio" sobre los propios tests).
    covered, uncovered, parsers = parser_coverage()
    referenced = set(covered)
    missing_must = sorted(MUST_COVER - referenced)
    print(f"cobertura de parsers: {len(covered)}/{len(parsers)} `_parse_*` con fixture real")
    if uncovered:
        print("  sin fixture golden (aún, no implica 'limpio'): " + ", ".join(uncovered))
    if missing_must:
        failed += len(missing_must)
        for name in missing_must:
            fails.append(("<coverage>", name, "parser en MUST_COVER sin fixture golden"))

    # Robustez: entradas basura por cada parser del núcleo → vacío sin petar.
    rpassed, rfailed, rfails = robustness_checks()
    passed += rpassed
    failed += rfailed
    fails.extend(rfails)
    print(f"robustez: {rpassed} OK sobre entradas degeneradas "
          f"({len(ROBUST_PARSERS)} parsers × {len(ROBUST_INPUTS)} entradas basura)")

    # --diff de punta a punta sobre dos findings.json reales.
    dpassed, dfailed, dfails = diff_checks()
    passed += dpassed
    failed += dfailed
    fails.extend(dfails)

    if fails:
        print("\nFALLOS:")
        for fname, label, detail in fails:
            print(f"  - {fname} :: {label}: {detail}")
        return 1
    print("golden OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
