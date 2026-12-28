# Uso seguro en examen

[← Volver al README](../../README.es.md)

`palantir` es **OSCP-safe por defecto**: enumera y prueba credenciales (de fábrica o las que aportes), pero no
auto-explota ni cosecha credenciales tras comprometer una máquina.

El criterio es el de OffSec, que dice literalmente:

- *"penetration testing tools that perform automatic enumeration are allowed during the exam. However, tools that perform automatic exploitation are not allowed during the exam"*
- *"Automated exploitation tools are not allowed, and you will not be provided points for the flags obtained through the use of these tools."*

La herramienta tampoco usa ni envuelve Nessus/OpenVAS/`autopwn` de Metasploit/sqlmap.

## Qué se omite por defecto

En cada caso palantir reporta el hallazgo e imprime el comando exacto para que lo lances a mano:

- **Volcado de credenciales tras un `(Pwn3d!)` por SMB** (fase 5d): no lanza `--sam`, `--lsa`, `-M lsassy`,
  `-M iis` ni los dos lotes de módulos de botín y postura (gpp_autologin, eventlog_creds, veeam,
  keepass_discover, winscp/putty, rclone, printnightmare, msol, bitlocker, etc.).
- **DCSync de la cuenta `krbtgt`** (`impacket-secretsdump -just-dc-user krbtgt`): el derecho se
  comprueba en solo lectura (`nxc ldap ... -M daclread ... RIGHTS=DCSync`) y el `secretsdump` queda como paso
  manual.
- **Scripts NSE que explotan:** `http-shellshock`, `http-vuln-cve2017-5638` (Struts2), `http-put`,
  `ftp-vsftpd-backdoor`, `ftp-proftpd-backdoor` y `ssl-heartbleed`. Los de solo detección (ms17-010,
  double-pulsar, MS15-034, smtp-open-relay, ssl-poodle/ccs, ms12-020) siguen corriendo con `--aggressive`.
- **Zerologon** (`nxc -M zerologon`): para "detectar", el módulo ejecuta el bypass de autenticación de
  CVE-2020-1472 (hasta 2000 logins Netlogon falsificados).
- **Escritura de prueba en shares:** `nxc smb --shares` se lanza con `--no-write-check` en NetExec 1.5.x (sin
  él escribe un fichero de prueba); 1.6.0 ya es solo lectura, por ACL.

`--no-oscp-safe` recupera el comportamiento automático para todo lo anterior, para quien lo quiera
**fuera de un examen**.

## Suplantación y envenenamiento (spoofing)

La guía del examen prohíbe expresamente el *spoofing* ("IP, ARP, DNS, NBNS, etc."), también a mano. palantir
**nunca** envenena ni suplanta nada, tampoco con `--no-oscp-safe`. Los comandos sugeridos que rozan ese límite
lo avisan:

- **Responder** se sugiere siempre con `-A`, que escucha sin envenenar LLMNR/NBT-NS/mDNS. Sin `-A` está
  prohibido en el examen.
- **Correo sin cifrar:** solo sirve para capturar logins si ese tráfico ya pasa por tu máquina. Forzarlo con
  ARP spoofing está prohibido.
- **Zonas DNS que aceptan cambios sin firmar:** se reporta el fallo; crear o pisar registros es DNS spoofing.

## Qué sigue activo

- nmap `-sV` y NSE de detección.
- ffuf.
- Listado y botín de shares (la descarga es de solo lectura).
- Credenciales por defecto y anónimas.
- Fuerza bruta de community SNMP si `public` no responde, y prueba de nombres de usuario SNMPv3 sin
  contraseñas (`--no-aggressive` quita las dos).
- Petición de hashes Kerberoast/AS-REP (solo escribe ficheros locales).
- Sonda `SITE CPFR` de mod_copy (nunca hace `CPTO`).
- `certipy find` y enumeración LDAP. Con una credencial tuya, esa enumeración también lee secretos que la
  cuenta ya puede ver (LAPS, gMSA, GPP `cpassword`): revísalo si tu scope es más estricto.

Antes de un examen revisa dos veces estos tres flags, todos opt-in y apagados por defecto:

- **`--nuclei`**
  - Algunas plantillas de la comunidad llegan a ejecutar el PoC completo: revisa cuáles correrían antes de
    usarlo en examen, o no lo uses.
  - palantir deja fuera sus plantillas de DoS, fuzzing, fuerza bruta y contraseñas por defecto, y lanza
    `nikto` sin la prueba de contraseñas por defecto ni la de PUT/DELETE. Ambas quedan como comando para que
    decidas tú.
  - Sus plantillas OAST contactan con los servidores `interactsh` de ProjectDiscovery: a mano, `-ni` las
    quita.
- **`--lfi`**
  - Es el único sondeo del crawl que manda un payload de explotación al objetivo (`?param=/etc/passwd` y, si
    confirma, lectura de `php.ini` por `php://filter`).
  - Sin `--lfi` ese payload no se envía: los parámetros candidatos vistos en un `.js` salen como
    "NO comprobado", con el `curl` listo para que decidas tú.
- **`--odat-brute`**
  - Prueba con `odat passwordguesser` la lista entera de cuentas por defecto de Oracle (~550 por SID).
  - Son credenciales de fábrica, como el resto de la fase 5c, pero hace mucho más ruido y por eso va aparte.
  - El descubrimiento del SID (`odat sidguesser`) corre siempre. Sin `--odat-brute`, el `passwordguesser`
    queda como comando sugerido, marcado como NO probado.

Dos comprobaciones de la fase 5d tampoco explotan nada:

- **`certipy find`** (AD CS) solo enumera por LDAP con una credencial ya validada; no escribe nada.
- **noPac** (SMB) solo compara el tamaño de dos TGTs para confirmar si el DC es vulnerable
  (CVE-2021-42278/42287), sin suplantar a nadie. Explotarlo (`noPac.py --impersonate`) queda como sugerencia
  manual.

Estas escaladas palantir **nunca** las lanza solo, ni con `--no-oscp-safe` (ver
[CHANGELOG.md](../../CHANGELOG.md)):

- pedir (`certipy req`) o fabricar (`certipy shadow`) un certificado tras un fallo de AD CS (ESC1-16);
- suplantar con `noPac.py`;
- volcar NTDS entero (`secretsdump.py -just-dc`) tras un DCSync confirmado.

Siempre quedan como sugerencia con el comando listo.

Hay unas pocas excepciones a "nada corre sin que tú lo decidas". Todas tocan la configuración de **tu propia
máquina atacante**, no el objetivo:

- escribir `/etc/krb5.conf`, en el paso automático a Kerberos tras `STATUS_NOT_SUPPORTED` (fase 5d);
- añadir la IP y el nombre del DC a `/etc/hosts`, para ese mismo paso;
- sincronizar el reloj con `ntpdate` (Kerberos, fase 5).

Solo corren sin preguntar cuando `sudo` ya está en caché (nunca piden contraseña), y sirven para que una
credencial que ya aportaste autentique como el dominio exige (Kerberos en vez de NTLM). El contenido anterior
de `/etc/krb5.conf` siempre se respalda antes.

Lo que haces una vez Kerberos autentica sigue siendo manual: el resto del footprinting de la fase 5d para esa
credencial pasa solo a `-k`, pero pedir un certificado, fabricar un ticket o volcar NTDS queda como arriba.

Los 💡 consejos del cuadro Quick Wins (qué enfoque seguir según la categoría: AXFR, Zerologon, shares
escribibles…) son texto que explica el razonamiento: nunca un comando nuevo ni una sugerencia que palantir no
estuviera ya haciendo.
