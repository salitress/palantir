# Requisitos

[← Volver al README](../../README.es.md)

- **Núcleo:** `python3` y **nmap** (obligatorio). Todo lo demás es opcional y se detecta en tiempo de ejecución.

- **Recomendado en Kali:** `ffuf` + `seclists` (web/vhost), `exploitdb` (`searchsploit`), `netexec` (`nxc`: SMB/LDAP/WinRM/RDP/VNC/WMI/MSSQL/NFS/SSH/FTP), `smbclient`/`rpcclient`/`smbmap`/`enum4linux-ng` (SMB), `impacket-scripts` (`impacket-rpcdump`, `GetNPUsers`/`GetUserSPNs`), `nfs-common` (`showmount`), `dnsutils` (`dig`), `whois`, `ldap-utils` (`ldapsearch`), `whatweb`, `wafw00f`, `snmp`/`onesixtyone` (SNMP), `tnscmd10g`, `redis-tools` (`redis-cli`).

  Para las **credenciales por defecto** (Fase 5c) además: `default-mysql-client`/`mariadb-client`, `postgresql-client`, `odat` (Oracle), `ipmitool` y, para MongoDB, `mongosh` (**no está en apt** — instalación manual). Opcionales para protocolos menos comunes: `rusers`/`rstat-client` (R-Services) y `rsync`.

- **Herramientas web opt-in**: `nikto`, `wpscan`, `joomscan` (apt: `joomscan`), `droopescan` (**no está en apt**: `pip/pipx install droopescan`), `katana`, `nuclei` (autodescarga sus plantillas la 1ª vez).

- **`crt.sh`** (Certificate Transparency): **NO es paquete apt** — [az7rb/crt.sh](https://github.com/az7rb/crt.sh). `--install-missing` lo instala solo (binario precompilado).

- **`certipy`** (AD CS): **NO es paquete apt** — `pipx install certipy-ad`. `--install-missing` lo instala solo.

- **`adidnsdump`**: tampoco es paquete apt — `pip install adidnsdump`. `impacket-secretsdump`/`GetNPUsers`/`GetUserSPNs` **sí** vienen en apt, en `impacket-scripts`.

- **`kerbrute`**: **NO es paquete apt** — [ropnop/kerbrute](https://github.com/ropnop/kerbrute). `--install-missing` lo descarga solo. Para el userenum automático conviene **seclists** y, sobre todo, **`jsmith.txt`** ([insidetrust/statistically-likely-usernames](https://github.com/insidetrust/statistically-likely-usernames)):

  ```bash
  mkdir -p /usr/share/wordlists/statistically-likely-usernames
  curl -o /usr/share/wordlists/statistically-likely-usernames/jsmith.txt \
    https://raw.githubusercontent.com/insidetrust/statistically-likely-usernames/master/jsmith.txt
  ```

- **`brutespray`** (Fase 5d: prueba las credenciales que **tú aportas** —`-u`/`-p` y `--creds-file` como pares exactos; `-U`×`-P` como cruce/spraying— más los pares ya descubiertos por el camino, contra telnet/POP3/IMAP/Redis/SNMP/SMTP — los únicos protocolos de la 5d sin módulo `nxc` ni cliente de BD propio; **no trae diccionario propio**): **NO es paquete apt** — [x90skysn3k/brutespray](https://github.com/x90skysn3k/brutespray) (la reescritura en Go actual, no el viejo wrapper de Hydra en Python del mismo nombre). `--install-missing` lo instala solo (binario precompilado de una versión fijada y comprobada con SHA-256, igual que `crt.sh`/`kerbrute`); si no, `go install github.com/x90skysn3k/brutespray/v2@latest`.

  También es lo que palantir sugiere como alternativa con mejor pacing a un `-U`/`-P` grande, y como pasada única contra todo un objetivo con varios servicios crackeables en vez de ir uno a uno con `hydra` — ver "Qué hace".

- Ejecuta como **root** para SYN scan (`-sS`) y UDP; sin root cae a connect scan (`-sT`).
