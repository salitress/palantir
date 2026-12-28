# Requisitos

[← Volver al README](../../README.es.md)

- **Núcleo:** `python3` y **nmap** (obligatorio). Todo lo demás es opcional y se detecta en tiempo de
  ejecución.
- Ejecuta como **root** para SYN scan (`-sS`) y UDP; sin root cae a connect scan (`-sT`).

## Recomendado en Kali

En Kali casi todo viene de serie.

- `ffuf` + `seclists` (web/vhost).
- `exploitdb` (`searchsploit`).
- `netexec` (`nxc`: SMB/LDAP/WinRM/RDP/VNC/WMI/MSSQL/NFS/SSH/FTP), la pieza clave para Windows y AD.
- `smbclient`/`rpcclient`/`smbmap`/`enum4linux-ng` (SMB).
- `impacket-scripts` (`impacket-rpcdump`, `GetNPUsers`/`GetUserSPNs`, `impacket-secretsdump`).
- `nfs-common` (`showmount`), `dnsutils` (`dig`), `whois`, `ldap-utils` (`ldapsearch`).
- `whatweb`, `wafw00f` (detección de WAF).
- `snmp`/`onesixtyone` (SNMP), `tnscmd10g`, `redis-tools` (`redis-cli`).

Para las **credenciales por defecto** (fase 5c), además:

- `default-mysql-client`/`mariadb-client` (`mysql`), `postgresql-client` (`psql`), `odat` (Oracle) e
  `ipmitool` (IPMI).
- `mongosh` para MongoDB: **no está en apt** (viene del repo oficial de MongoDB) y `--install-missing` no lo
  cubre.

Opcionales para protocolos menos comunes: `rusers`/`rstat-client` (R-Services) y `rsync`.

## Herramientas web opt-in

Solo corren si pasas su flag; si faltan, se saltan.

| Herramienta | Flag | Instalación |
|---|---|---|
| `nikto` | `--nikto` | apt: `nikto` |
| `wpscan` | `--cms-scan` (WordPress) | apt: `wpscan` |
| `joomscan` | `--cms-scan` (Joomla) | apt: `joomscan` |
| `droopescan` | `--cms-scan` (Drupal) | **no está en apt**: `pip/pipx install droopescan` |
| `katana` | `--crawl` | apt: `katana` |
| `nuclei` | `--nuclei` | apt: `nuclei` |

`nuclei` descarga sus plantillas la primera vez (necesita internet esa vez, o a mano con
`nuclei -update-templates`). Cuando ya están en disco, palantir añade `-duc` para no revalidarlas en cada run.
No necesita clave de API.

## Lo que no está en apt

Con `sudo`, palantir busca estas herramientas también fuera del `PATH` restringido de root.

### crt.sh

Certificate Transparency (fase 5): la herramienta de [az7rb/crt.sh](https://github.com/az7rb/crt.sh).

- `--install-missing` baja el binario precompilado de una versión fijada y comprobada con SHA-256, sin
  necesidad de Go.
- A mano: `go install github.com/az7rb/crt.sh@latest` (queda en `$HOME/go/bin` o donde apunte `$GOPATH`).
- Con `sudo` mira en el `$HOME/go/bin` del usuario real y en `/opt/go/bin`.

### certipy

AD CS (fase 5d). `pipx install certipy-ad`, queda en `$HOME/.local/bin`. `--install-missing` lo instala solo
(con pipx si está; si no, `pip install --user`).

### adidnsdump

DNS interno por LDAP (fase 5d). `pip install adidnsdump`. `--install-missing` lo instala igual que `certipy`.

### kerbrute

Enumeración de usuarios Kerberos (fase 5): [ropnop/kerbrute](https://github.com/ropnop/kerbrute), un binario
de Go que suele quedar en `$HOME/go/bin`, `/usr/local/bin` o `~/.local/bin`. `--install-missing` lo descarga
(versión fijada, precompilado y comprobado con SHA-256; sin Go).

Para el userenum automático conviene tener **seclists** (usa su `top-usernames-shortlist.txt` si no hay nada
mejor; es un paquete apt y `--install-missing` también lo instala) y, sobre todo, **`jsmith.txt`**
([insidetrust/statistically-likely-usernames](https://github.com/insidetrust/statistically-likely-usernames),
no viene en seclists).

`--install-missing` la descarga en `/usr/share/wordlists/statistically-likely-usernames/jsmith.txt`. A mano:

```bash
mkdir -p /usr/share/wordlists/statistically-likely-usernames
curl -o /usr/share/wordlists/statistically-likely-usernames/jsmith.txt \
  https://raw.githubusercontent.com/insidetrust/statistically-likely-usernames/master/jsmith.txt
```

Con `jsmith.txt` en esa ruta, palantir la usa sin `--userenum-wordlist` (ver Kerberos en
[Qué hace](fases.md)).

### brutespray

Fase 5d. Prueba contra telnet/POP3/IMAP/Redis/SNMP/SMTP/MongoDB (los únicos protocolos de la 5d sin módulo `nxc` ni
cliente de base de datos propio):

- las credenciales que tú aportas (`-u`/`-p` y `--creds-file` como pares exactos; `-U`×`-P` como
  cruce/spraying);
- los pares ya descubiertos por el camino.

No trae diccionario propio.

- Es [x90skysn3k/brutespray](https://github.com/x90skysn3k/brutespray), la reescritura actual en Go, no el
  antiguo wrapper de Hydra en Python del mismo nombre.
- `--install-missing` baja el binario precompilado de una versión fijada y comprobada con SHA-256, sin Go.
- A mano: `go install github.com/x90skysn3k/brutespray/v2@latest` o los binarios de sus releases.
- Con `sudo` mira también en el `$HOME/go/bin` del usuario real.

palantir también lo sugiere como alternativa con mejor ritmo a un `-U`/`-P` grande, y como pasada única contra
todos los servicios crackeables de un objetivo en vez de ir uno a uno con `hydra` (ver [Qué hace](fases.md)).
