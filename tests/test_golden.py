#!/usr/bin/env python3
"""Tests golden del corpus de salidas REALES (ROADMAP_10 · 3.1).

Alimenta output crudo y real de herramientas (nxc/crackmapexec/certipy, extraído de
writeups públicos de labs de HTB — ver fixtures/PROVENANCE.md) a los parsers REALES de
palantir y comprueba el resultado estructurado. A diferencia de `--selftest` (fixtures
sintéticos que yo mismo invento), esto valida que las regex casan con lo que las tools
imprimen DE VERDAD.

Uso:  python3 tests/test_golden.py        # corre todo; sale 1 si algo falla
Solo stdlib; importa palantir como módulo (no lanza nada de red)."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import palantir as P  # noqa: E402

FIX = Path(__file__).resolve().parent / "fixtures"


def _load(name):
    return (FIX / name).read_text(encoding="utf-8")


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
    if fails:
        print("\nFALLOS:")
        for fname, label, detail in fails:
            print(f"  - {fname} :: {label}: {detail}")
        return 1
    print("golden OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
