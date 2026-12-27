# Uso seguro en examen

[← Volver al README](../../README.es.md)

`palantir` es **OSCP-safe por defecto**: enumera y prueba credenciales (de fábrica o las que aportes), pero **no auto-explota ni cosecha credenciales tras comprometer una máquina**. El criterio es el de OffSec, que dice literalmente: *"penetration testing tools that perform automatic enumeration are allowed during the exam. However, tools that perform automatic exploitation are not allowed during the exam"* y *"Automated exploitation tools are not allowed, and you will not be provided points for the flags obtained through the use of these tools."* La herramienta tampoco usa ni envuelve Nessus/OpenVAS/`autopwn` de Metasploit/sqlmap.

## Qué se omite por defecto

En cada caso palantir **reporta el hallazgo e imprime el comando exacto** para que lo lances a mano:

- **Volcado de credenciales tras un `(Pwn3d!)` por SMB** (fase 5d): no lanza `--sam`, `--lsa`, `-M lsassy`, `-M iis` ni los dos lotes de módulos de botín y postura (gpp_autologin, eventlog_creds, veeam, keepass_discover, winscp/putty, rclone, printnightmare, msol, bitlocker, etc.).
- **DCSync de la cuenta `krbtgt`** (`impacket-secretsdump -just-dc-user krbtgt`): en su lugar sugiere comprobar el derecho en solo lectura con `nxc ldap ... -M daclread ... RIGHTS=DCSync`; el `secretsdump` queda como paso manual.
- **Scripts NSE que explotan**: `http-shellshock`, `http-vuln-cve2017-5638` (Struts2), `http-put`, `ftp-vsftpd-backdoor`, `ftp-proftpd-backdoor` y `ssl-heartbleed`. Los de solo detección (ms17-010, double-pulsar, MS15-034, smtp-open-relay, ssl-poodle/ccs, ms12-020) siguen corriendo con `--aggressive`.
- **Zerologon** (`nxc -M zerologon`): el módulo ejecuta el bypass de autenticación de CVE-2020-1472 (hasta 2000 logins Netlogon falsificados) para "detectar".
- **Escritura de prueba en shares**: `nxc smb --shares` se lanza con `--no-write-check` en NetExec 1.5.x (sin él escribe un fichero de prueba); 1.6.0 ya es solo lectura, por ACL.

**`--no-oscp-safe`** recupera el comportamiento automático clásico para todo lo anterior, para quien lo quiera **fuera de un examen**.

## Suplantación y envenenamiento (spoofing)

La guía del examen prohíbe expresamente el *spoofing* ("IP, ARP, DNS, NBNS, etc."), también a mano. palantir **nunca** envenena ni suplanta nada, tampoco con `--no-oscp-safe`. Los comandos sugeridos que rozan ese límite lo avisan:

- **Responder** se sugiere siempre con `-A`, que escucha sin envenenar LLMNR/NBT-NS/mDNS. Sin `-A` está prohibido en el examen.
- **Correo sin cifrar**: solo sirve para capturar logins si ese tráfico ya pasa por tu máquina. Forzarlo con ARP spoofing está prohibido.
- **Zonas DNS que aceptan cambios sin firmar**: se reporta el fallo; crear o pisar registros es DNS spoofing.

## Qué sigue activo

nmap `-sV` y NSE de detección, ffuf, listado y botín de shares (la descarga es de solo lectura), credenciales por defecto/anónimas, fuerza bruta de community SNMP si `public` no responde y prueba de nombres de usuario SNMPv3, sin contraseñas (`--no-aggressive` quita las dos), petición de hashes Kerberoast/AS-REP (solo escribe ficheros locales), sonda `SITE CPFR` de mod_copy (nunca hace `CPTO`), `certipy find` y enumeración LDAP. Con una credencial tuya, esa enumeración también lee secretos que la cuenta ya puede ver (LAPS, gMSA, GPP `cpassword`): revísalo si tu scope es más estricto.

Los flags a revisar dos veces antes de un examen son **`--nuclei`**, **`--lfi`** y **`--odat-brute`** — los tres opt-in, apagados por defecto:

- **`--nuclei`**: algunas plantillas de la comunidad no solo detectan, llegan a ejecutar el PoC completo — revisa qué plantillas correrían antes de usarlo en examen, o sáltatelo del todo. palantir deja fuera sus plantillas de DoS, fuzzing, fuerza bruta y contraseñas por defecto, y lanza `nikto` sin la prueba de contraseñas por defecto ni la de PUT/DELETE; ambas quedan como comando para que decidas tú. Sus plantillas OAST contactan con los servidores `interactsh` de ProjectDiscovery: a mano, `-ni` las quita.
- **`--lfi`**: es el ÚNICO sondeo del crawl que manda un payload de explotación al objetivo (`?param=/etc/passwd` y, si confirma, lectura de `php.ini` por `php://filter`). **Por defecto, SIN `--lfi`, ese payload no se envía**: los parámetros candidatos vistos en un `.js` salen listados como "NO comprobado" con el `curl` listo para que decidas tú. Con `--lfi`, la confirmación pasa a ser activa.
- **`--odat-brute`**: prueba la lista entera de cuentas/contraseñas por defecto de Oracle (~550 por SID) con `odat passwordguesser`. Son credenciales de fábrica — mismo criterio que el resto de la Fase 5c (ver abajo) — pero mucho más ruidoso, así que va aparte. El **descubrimiento del SID** (`odat sidguesser`) sí corre siempre; sin `--odat-brute` el `passwordguesser` queda como comando sugerido, marcado como NO probado.

**`certipy find`** (fase 5d, AD CS) es igual de pasivo: solo enumera por LDAP con una credencial ya validada, no escribe nada. **noPac** (fase 5d, SMB) tampoco explota nada: solo compara el tamaño de dos TGTs para CONFIRMAR si el DC es vulnerable (CVE-2021-42278/42287), sin impersonar a nadie nunca — explotarlo de verdad (`noPac.py --impersonate`) se queda como sugerencia manual.

Lo que SÍ es una escalada activa — pedir (`certipy req`) o fabricar (`certipy shadow`) un certificado tras encontrar un fallo de AD CS (ESC1-16), impersonar de verdad con `noPac.py`, o un volcado completo de NTDS (`secretsdump.py -just-dc`) tras un DCSync confirmado — palantir **nunca** lo lanza solo: siempre queda como sugerencia manual con el comando listo, para que decidas tú cuándo dar ese paso (ni siquiera con `--no-oscp-safe`, ver [CHANGELOG.md](../../CHANGELOG.md)).

**Escribir `/etc/krb5.conf`** (el fallback automático a Kerberos tras `STATUS_NOT_SUPPORTED`, fase 5d) y **sincronizar el reloj** con `ntpdate` (Kerberos, fase 5) son el único par de excepciones a "nada corre sin que tú lo decidas": ambos tocan la configuración local de **tu propia máquina atacante**, no el objetivo, solo corren sin preguntar cuando `sudo` ya está en caché (nunca piden contraseña), y existen solo para dejar que una credencial **que tú ya aportaste** autentique como está configurada de verdad (Kerberos en vez de NTLM) — no es distinto en naturaleza de que palantir elija qué flag pasarle a `nxc`.

El contenido existente de `/etc/krb5.conf` siempre se respalda primero, nunca se descarta en silencio. Lo que sigue sin automatizarse nunca es lo que TÚ haces una vez Kerberos autentica: el resto del footprinting de la fase 5d para esa credencial cambia solo a `-k`, pero pedir un certificado, fabricar un ticket o volcar NTDS se queda manual exactamente como arriba.

Los **💡 consejos** del cuadro Quick Wins (qué enfoque seguir para una categoría de hallazgo — AXFR, Zerologon, shares escribibles…) son igual de pasivos que todo lo anterior: texto plano que explica el razonamiento, nunca un comando nuevo ni una sugerencia que palantir no estuviera ya haciendo a mano — pensado específicamente para que palantir siga siendo usable en el examen OSCP sin que nada cruce a "explotación automatizada".
