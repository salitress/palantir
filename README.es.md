<picture>
  <source media="(max-width: 600px)" srcset="img/cover-es-mobile.svg">
  <img src="img/cover-es.svg" width="100%" alt="palantir: mira el objetivo entero antes de tocarlo">
</picture>

[![selftest](https://github.com/salitress/palantir/actions/workflows/selftest.yml/badge.svg)](https://github.com/salitress/palantir/actions/workflows/selftest.yml)
[![Release](https://img.shields.io/github/v/release/salitress/palantir?label=release)](https://github.com/salitress/palantir/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![PRs welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)
[![Stars](https://img.shields.io/github/stars/salitress/palantir)](https://github.com/salitress/palantir/stargazers)
[![English](https://img.shields.io/badge/README-English-blue.svg)](README.md)

Scanner de reconocimiento guiado por Nmap para labs (HTB / CPTS). ve puertos, servicios, **footprinting por protocolo**, **exploits conocidos** y superficie web antes de tocar nada. **Educativo**: imprime cada comando que lanza con su *por qué*, en pantalla y en el informe HTML. Python 3, **solo stdlib** en el núcleo; herramientas externas **opcionales** (se saltan solas si no están): `nmap` (obligatorio), `ffuf` (fuzzing web), `searchsploit` (exploits conocidos), y para el footprinting: `nxc`/`netexec` (SMB, LDAP, WinRM, RDP, VNC, WMI, MSSQL, NFS), `smbclient`/`rpcclient`/`smbmap`/`enum4linux-ng`, `impacket-rpcdump`, `showmount`, `dig`, `whois`, `crt.sh` (Certificate Transparency), `ldapsearch`, `whatweb`, `wafw00f`, `snmpwalk`/`onesixtyone`, `tnscmd10g`, `redis-cli`, `certipy` (AD CS: plantillas de certificados vulnerables), `impacket-GetNPUsers`/`GetUserSPNs` (AS-REP roast / Kerberoasting), `adidnsdump` (DNS interno vía LDAP). Pensado para Kali.

## Índice

[Vista previa](#vista-previa) · [Por qué](#por-qué) · [Resumen rápido](#resumen-rápido) · [Qué hace (por fases)](#qué-hace-por-fases) · [Requisitos](#requisitos) · [Uso](#uso) · [Flags](#flags) · [Pivoteo / túneles](#pivoteo--túneles) · [Notas](#notas) · [Uso seguro en examen](#uso-seguro-en-examen)

## Vista previa

![Ejemplo del informe HTML: tarjetas de resumen, Quick wins, hallazgos por severidad e índice de navegación](img/report-example.png)

*Ejemplo ilustrativo (datos ficticios, generado para este README) — así se ve `report.html` tras un escaneo real: tarjetas de resumen arriba, **★ Quick wins** con botón de copiar en cada comando, hallazgos ordenados por severidad, e índice **"Ir a:"** para saltar a cada protocolo.*

## Por qué

La mayoría de flujos de recon para labs tipo OSCP/CPTS acaban siendo un
montón de comandos sueltos de `nmap`/`nxc`/`ffuf`, copiados de una chuleta y
retecleados para cada máquina. `palantir` automatiza la parte *segura y de
solo lectura* de ese flujo — descubrimiento, fingerprinting, credenciales
por defecto, exploits conocidos, fuzzing web — y se para justo donde empieza
la explotación, dejando cada "siguiente paso" como un comando explícito listo
para copiar en vez de lanzarlo por ti. Ver [Uso seguro en
examen](#uso-seguro-en-examen) para por qué esa línea está donde está.

## Resumen rápido

Si solo vas a leer una sección, esta.

```bash
sudo ./palantir.py 10.129.21.27          # recon completo por defecto (ver abajo qué incluye)
```

Las flags que más se usan en el día a día (la tabla completa está en [Flags](#flags)):

| Flag | Para qué |
|---|---|
| `target` | IP, CIDR, rango o hostname — el único argumento obligatorio. |
| `sudo` | SYN scan (`-sS`) + UDP. Sin root, cae solo a connect scan (`-sT`), más lento. |
| `--top` | Solo top-1000 puertos en vez de los 65535 — mucho más rápido para un primer vistazo. |
| `--no-aggressive` | Sin scripts `vuln` ni footprint profundo — más rápido y silencioso. |
| `--stealth` | Modo sigiloso (más lento, menos ruidoso) — para labs de evasión. |
| `--tunnel` (`--pivoting`) | Escaneo a través de un pivot/túnel (ligolo-ng, chisel, SOCKS…): `-sT` + timing que no inunda el túnel (sin `--min-rate`, más reintentos) para no perder puertos. Mucho más rápido que `--stealth`. |
| `--resume` | Reutiliza el escaneo nmap ya hecho y, si los puertos no cambiaron, el footprint/searchsploit/creds por defecto del run anterior (no los repite) — solo relanza fuzzing/informes y las credenciales aportadas nuevas. Para iterar rápido. |
| `--vhost DOMINIO` / `--vhost-names LISTA` | Fuzzing de subdominios, o directo a confirmar si ya los conoces. |
| `--port PUERTOS` | Cuando ya sabes el puerto (p. ej. un lab de HTB Academy) — evita barrer todo. |
| `--default-creds` | SOLO credenciales por defecto verificadas, nada más — rápido y dirigido. |
| `--jobs N` | Varios objetivos en paralelo (un `/24`, una lista grande). |
| `-o DIR` | Carpeta de resultados (def. `~/htb`). |
| `--selftest` | Prueba el propio script sin tocar la red — útil para comprobar que todo sigue intacto. |
| `--diff ANTERIOR NUEVO` | Compara dos escaneos (cada uno un `findings.json` o la carpeta de un objetivo) y muestra qué cambió — puertos/servicios y hallazgos añadidos, quitados o con otra severidad, y el delta de exposición. Sin escanear. |

Más ejemplos copia-pega en [Uso](#uso).

## Qué hace (por fases)

0. **Ping-sweep** (CIDR/rangos, `nmap -sn`, un solo proceso) — barre primero quién está vivo y descarta del resto del run las IPs que no respondieron (una `/24` con 50 vivas ahorra 200 escaneos `-p-` completos sobre hosts muertos). Solo poda IPs que SALEN de un CIDR/rango; una IP suelta o un hostname escritos a mano se escanean siempre (una box de HTB no responde a ping, por eso el resto va con `-Pn`). `--no-sweep` lo desactiva (hosts que bloquean ICMP). **Se desactiva sola con `--tunnel`** (ver más abajo): ICMP no atraviesa un pivot/SOCKS, así que intentarlo ahí daría "todos muertos" en vez de podar de verdad.
1. **Descubrimiento de puertos** — barrido rápido de todos los puertos (`-p- --min-rate --max-retries 2 --open`). Con `--top`, solo top-1000.
2. **Enumeración** — `-sV` + una lista curada de scripts NSE **seguros** sobre los puertos abiertos (Nmap enruta cada script a su servicio por su portrule), con `--script-timeout`. Con `--aggressive` se lanza un **segundo nmap aparte** con los scripts `vuln`/backdoor (heartbleed, ms17-010, shellshock…), de modo que si uno se cuelga y salta su timeout **no se pierden los resultados seguros**. Sin `dos`/`unsafe`, sin `vulners` (no manda datos fuera).
3. **UDP** (opcional, `--udp`, requiere root) — barrido de los puertos UDP que importan (SNMP 161, TFTP 69, NTP 123, IPMI 623, DNS 53…) con `-sV --version-intensity 0`. Va aquí, justo tras la Fase 2 y antes del banner grabbing/footprinting, para que si aparece SNMP o IPMI por UDP, la Fase 5 ya los tenga disponibles.
4. **Banner grabbing manual** — socket propio a cada puerto abierto; caza servicios que Nmap deja como `unknown` (p. ej. un FTP en 31337 que responde `220 ...`). El sondeo HTTP `HEAD` solo se manda a puertos web.
5. **Footprinting por protocolo** — para cada servicio reconocido lanza la enumeración manual que enseña el path de Footprinting del CPTS, **solo lectura y credenciales por defecto** (anónimo / null / guest / `Administrator` sin contraseña / `sa` sin contraseña / `public`): **un solo intento por cuenta**, nada de fuerza bruta de contraseñas ni escritura en el objetivo. Cada comando se imprime con su **por qué**. Los protocolos de `nxc` comparten un **fallback de credenciales por defecto** (`null → guest → Administrator`) y `(Pwn3d!)` se marca como hallazgo crítico. En una línea, por protocolo:

   | Protocolo / puerto | Qué hace |
   |---|---|
   | FTP | Login anónimo + listado (`ftplib`); **mod_copy** (ProFTPD, CVE-2015-3306: `SITE CPFR` sin auth → RCE, solo lectura) y **FTP bounce** (NSE `ftp-bounce`). |
   | SMB / RPC | `smbclient`/`rpcclient` null-session (incl. **`enumdomgroups` + membresía** de Domain Admins/grupos custom por SAMR, sin credenciales), `nxc` con fallback, **botín de contenido de shares legibles (activo por defecto; `--loot`/`--no-loot`)**; **Zerologon** (CVE-2020-1472, sin credenciales), **SMB signing no requerido** (superficie de NTLM relay, combinado con MSRPC) y enum AD si es DC **y** entra sesión. Con `-u/-p/-H` (Fase 5d) enumera CON la credencial + **`--loggedon-users`** + **GPP cpassword** en SYSVOL + **noPac** (CVE-2021-42278/42287, cuenta de dominio estándar → Domain Admin). |
   | LDAP | `nxc` con fallback (si entra el bind) + `ldapsearch` naming contexts/**trusts de dominio-bosque**/**MachineAccountQuota** (`-M maq`). Con credencial (Fase 5d): usuarios/grupos/roasting + **LAPS** (admin local) + `certipy find` (AD CS, plantillas vulnerables) + **DCSync-rights** (hash de krbtgt si hay derechos de réplica) + **adidnsdump** (DNS interno vía LDAP) + MAQ/trusts también con credencial. |
   | WinRM / RDP / VNC / WMI | `nxc` con fallback de credenciales por defecto. |
   | MSSQL | `nxc` con `sa` sin contraseña → `xp_cmdshell`. |
   | NFS | `showmount` + `nxc nfs --shares`; ruta pseudo-root NFSv4 + exposición NIS/`ypserv` (detectada en `rpcinfo`, receta de volcado con `ypcat`). |
   | DNS | AXFR + `dig any`; WHOIS, Certificate Transparency (`crt.sh`), DNS pasivo (hackertarget.com) y **spoofability DMARC** si hay dominio. |
   | Kerberos / Docker API | Corrobora DC + **enum de usuarios por Kerberos** (`kerbrute userenum`, no bloquea cuentas) si hay dominio y, con **`--spray PASS`**, **password spraying automático** (`kerbrute passwordspray --safe`) contra los usuarios descubiertos / API sin auth → RCE trivial si responde. |
   | SMTP | `EHLO`+`VRFY`, enum de usuarios/open relay. |
   | IMAP / POP3 / SSH | Banner/algoritmos + siguientes pasos; SSH también marca Terrapin (CVE-2023-48795) y algoritmos CBC/MAC/host-key/KEX débiles, más recomendaciones post-foothold (linpeas/pspy) tras una credencial confirmada. |
   | SNMP | `snmpwalk` + walk a OIDs jugosos; brute de community con `--aggressive`. |
   | Web / IIS | `whatweb`+`wafw00f`+chequeos de ficheros sensibles + cabeceras de seguridad ausentes (HSTS/CSP/X-Frame-Options/X-Content-Type-Options); `--nikto`/`--cms-scan`/`--crawl`/`--nuclei` opt-in. |
   | MySQL / PostgreSQL / Oracle / IPMI / Redis / rsync | NSE + siguientes pasos. |
   | Elasticsearch / CouchDB / Memcached | Acceso sin autenticación. |
   | AJP / RMI / MongoDB / Telnet / TFTP / NTP | Siguientes pasos de explotación / NSE. |
   | Cassandra / distccd / SIP-VoIP | Cassandra (9042/9160, credenciales por defecto `cassandra`/`cassandra`); distccd (3632, CVE-2004-2687 RCE sin auth, PoC); SIP/VoIP (5060/5061, enum de extensiones con `svwar`/`svmap`, credenciales PBX por defecto). |
   | Finger / IPP-CUPS / X11 / git daemon | Usuarios sin auth (`finger`) / versión CUPS (cadena CVE-2024-47176) / display abierto `xhost +` (screenshot-keylogging) / repos exportados clonables sin auth. |

   <details>
   <summary><b>Detalle completo por protocolo</b> (clic para expandir)</summary>

   - **FTP** → login anónimo + `LIST` (vía `ftplib`, sin binario externo; funciona donde `ftp-anon` de nmap falla con FTP no estándar).
   - **SMB / RPC** → `smbclient -N -L`, `rpcclient` null-session, `nxc smb --shares` con fallback null/guest/Administrator; **spidering de shares legibles** (`smbclient recurse ON; ls`, solo lectura) que marca ficheros jugosos (claves, configs, GPP `Groups.xml`, backups, flags…); si es **Domain Controller** (Kerberos/LDAP), **Zerologon** (`nxc smb -M zerologon`, CVE-2020-1472, **sin credenciales**, contra cualquier DC — comprueba, no explota; si sale VULNERABLE suele ser el camino más corto a Domain Admin del run) y, **si entró alguna sesión anónima** (null/guest), **enum AD de solo lectura**: `--rid-brute` (usuarios por IPC$) y, **solo si esa sesión devuelve datos de verdad** (el RID cycling saca usuarios, o el `--shares` ya mostró un share legible), `--users`, `--computers`, `--pass-pol` (longitud mínima, complejidad, historial y bloqueo quedan **siempre** como hallazgo `info` — antes solo generaba hallazgo si el lockout era débil — y avisa aparte si no hay bloqueo de cuentas). Sin `nxc`/`netexec` instalado, `rpcclient getdompwinfo` (añadido a la cadena de `rpcclient` de más arriba, sin coste extra) saca al menos longitud mínima + complejidad por sesión nula. Esa misma cadena de `rpcclient` por sesión nula también lanza **`enumdomgroups`** y, si es DC, para los grupos de **alto valor** (Domain/Enterprise/Schema Admins, GPO Creators) y los **personalizados** del dominio (RID≥1000, p. ej. `Interns`), consulta su **membresía** con `querygroupmem` y resuelve los RIDs de los miembros a nombres con los que ya dio `enumdomusers`/`enumdomgroups` (sin más llamadas): saber **quién es Domain Admin** sin credenciales — ni el RID cycling de `nxc` ni el `enumdomusers` suelto lo sacaban. Un DC moderno **acepta** la sesión nula/anónima (`[+]`) pero luego **deniega cada lectura** (RestrictAnonymous): en ese caso `[+]` solo significa "sesión aceptada", no "autorizado", así que palantir no insiste con `--users/--computers/--pass-pol` (devolverían lo mismo: nada) y deja indicado que hacen falta credenciales. Si null/guest **no** entran, igual. **SMB signing**: se lee del banner de `nxc` (que SIEMPRE lo imprime, incluso si el login falla) — si NO es requerido, hallazgo `media`; si además MSRPC (ver más abajo) confirma un primitivo de coacción (MS-RPRN/PrinterBug o MS-EFSR/PetitPotam) en el MISMO host, palantir escala a hallazgo CRÍTICO de **relay reflexivo**: coaccionar al equipo a autenticarse contra un listener propio y reenviar esa misma autenticación de vuelta a SU PROPIO SMB con `ntlmrelayx` da una sesión como la cuenta de MÁQUINA del equipo, sin crackear ni robar ninguna contraseña (la combinación se hace tras el footprint completo, en `run_one`, para que funcione igual en fresco que tras `--resume`). **El botín de shares va ACTIVO por defecto**: palantir **descarga** (solo lectura) cada fichero bajo un cap de tamaño de los shares legibles a `<salida>/loot/` y hace grep LOCAL de su *contenido* buscando secretos con valor (claves privadas, `$ANSIBLE_VAULT`, GPP `cpassword`, claves AWS, hashes, URLs `user:pass@`…), y marca por nombre los binarios de alto valor (`.kdbx`, `.pfx`, `id_rsa`, `.keytab`…) con su receta de cracking. Lo encontrado va a su propia sección del informe, **"🗂️ Botín de shares SMB"**, el valor que casó va en el texto del hallazgo (no como un comando falso) y solo las recetas reales de cracking se convierten en comandos. `--loot N` solo fija el cap por fichero (por defecto 2 MB; `--loot 10` = 10 MB); `--no-loot` lo apaga. El antiguo spider de contenido de nxc (`--spider`, `nxc --spider SHARE --content`) sigue existiendo pero solo corre con `--no-loot`, porque el botín por defecto ya lee dentro de los ficheros y con más detalle. Con `--aggressive`, `enum4linux-ng -A`. Con una credencial de dominio (Fase 5d, ver más abajo) también busca **GPP cpassword** en SYSVOL (`-M gpp_password`/`gpp_autologin`, MS14-025: contraseñas de GPO antiguas cifradas con una clave AES que Microsoft publicó) y comprueba **noPac** (`-M nopac`, CVE-2021-42278/42287: con CUALQUIER cuenta de dominio, sin necesitar admin, confirma si el DC deja suplantar a un Domain Admin).
   - **LDAP** → `nxc ldap` con fallback: `--users` es la **sonda**, y `--groups`/`--pass-pol`/`-M get-desc-users`/**`-M maq`** solo se lanzan **si ese `--users` devuelve usuarios** (un bind anónimo que el DC acepta pero no autoriza a leer no devuelve nada — entonces se indica que hacen falta credenciales, sin insistir con flags que darían lo mismo) + `ldapsearch` naming contexts/**trusts**. **MachineAccountQuota** (`-M maq`): si MAQ>0 (el valor por defecto de Microsoft es 10), CUALQUIER cuenta de dominio puede crear cuentas de máquina — precondición de noPac/RBCD/Shadow Credentials (hallazgo alta); MAQ=0 es el endurecimiento recomendado (info). **Trusts de dominio/bosque**: `nxc` NO tiene un flag `--trusts` para ldap (confirmado leyendo su código fuente — el método existe pero ningún argumento de CLI lo invoca), así que palantir usa `ldapsearch` (mismo base DN que `namingContexts`, SOLO LECTURA): dirección, tipo y si el trust cruza TODO el bosque del partner (clave para el alcance de un ataque extra-SID/cross-forest Kerberoasting). Con credencial (Fase 5d) se repiten los dos, MAQ igual por `nxc` y los trusts con un bind simple de `ldapsearch` (`-D usuario@dominio -y FICHERO` — SOLO con secreto en claro, nunca con `-H`/hash, y la contraseña nunca en el argv). **`-M get-desc-users`** busca contraseñas olvidadas en el campo `description` de las cuentas (fallo de higiene clásico en AD — módulo real de `nxc`, ejecutado de verdad, no solo sugerido; **la Fase 5d lo repite también con la credencial aportada**, para cuando el bind anónimo está deshabilitado). Con una credencial válida (`-u/-p/-H`), la Fase 5d ejecuta además **AS-REP roasting** (`impacket-GetNPUsers ... -request`) y **Kerberoasting** (`impacket-GetUserSPNs ... -request`): cada uno consulta el DC directamente por TODAS las cuentas vulnerables (sin preauth / con SPN) y vuelca los hashes, sin depender de una wordlist de nombres. También comprueba **LAPS** (`-M laps`: ¿puede esa credencial leer la contraseña de administrador local que LAPS rota automáticamente? Si cualquier cuenta de dominio puede, está mal delegado — hallazgo crítico, a menudo reutilizado entre máquinas), **DCSync-rights** (`secretsdump.py -just-dc-user krbtgt`: confirma derechos de réplica volcando SOLO ese hash, no el NTDS completo — ver Notas) y **adidnsdump** (DNS interno del dominio vía LDAP, sin depender de que la zona permita AXFR). Esa misma Fase 5d, con `certipy` instalado y el dominio AD ya resuelto, lanza además `certipy find -vulnerable` (AD CS: SOLO LECTURA, enumera CAs/plantillas por LDAP) — si marca una plantilla **ESC1-8**, es hallazgo CRÍTICO con el siguiente paso (`certipy req`, pedir el certificado) como **sugerencia manual**, nunca encadenado solo (pedir/fabricar un certificado es una escalada activa, igual de cualitativa que el volcado de NTDS — ver Notas).
   - **WinRM / RDP / VNC / WMI (MSRPC)** → `nxc` con fallback de credenciales por defecto; VNC comprueba acceso sin autenticación; MSRPC añade `impacket-rpcdump` (endpoints RPC) — si expone **MS-RPRN/MS-PAR** (servicio de impresión por red) o **MS-EFSR** (interfaz EFSRPC, expuesta en casi cualquier DC por defecto, a diferencia del spooler), hallazgo ALTA con el comando de `petitpotam.py`/`coercer` listo (superficie PrinterBug/PrintNightmare CVE-2021-34527 / PetitPotam CVE-2021-36942) — y, si además SMB no requiere signing (ver arriba), palantir escala a CRÍTICA con el comando exacto de **relay reflexivo** (`ntlmrelayx.py` contra el propio SMB del equipo).
   - **MSSQL** → `nxc mssql` con `sa` sin contraseña (→ `xp_cmdshell` → RCE) y sesión nula.
   - **NFS** → `showmount -e` + `nxc nfs --shares` (exports y permisos); si no hay ningún export NFSv3 visible pero el 2049 escucha, sugiere la ruta de montaje pseudo-root de NFSv4 (con nota de idmap). También lee la salida de `rpcinfo` buscando exposición **NIS/`ypserv`** y, si la encuentra, da la receta de volcado `ypcat` (los mapas NIS pueden filtrar credenciales en hash/claro).
   - **DNS** → `version.bind`, y `dig axfr` (transferencia de zona) + `dig any` por cada dominio descubierto o pasado con `--vhost`. Si hay un dominio (descubierto o `--vhost`/hostname): **WHOIS** (registrador/fechas de creación-expiración/name servers), **Certificate Transparency** vía `crt.sh` (subdominios reales confirmados por certificado, no adivinados) y **DNS pasivo** vía hackertarget.com (API pública sin auth: subdominios con registro DNS visto, aunque nunca hayan tenido HTTPS — complementa a `crt.sh`) — ambas fuentes alimentan la Fase 7 de vhost ANTES del diccionario grande. También lee el TXT `_dmarc.<dominio>`: un registro ausente o `p=none` marca el dominio como **spoofable** (con PoC autorizada de `swaks`), `p=quarantine` es informativo, `p=reject` está limpio.
   - **Kerberos (88)** → corrobora Domain Controller y, antes que nada en este bloque, **sincroniza el reloj local** contra él (`sudo -n ntpdate <objetivo>`, no interactivo: sin `sudo` cacheado falla al instante en vez de quedarse pidiendo contraseña): Kerberos rechaza tickets con más de ~5 minutos de desfase y un reloj atrasado es la causa nº 1 de `KRB_AP_ERR_SKEW` con credenciales correctas; si funciona queda como hallazgo `info`, si no, se sugiere el `ntpdate`/`rdate` manual. Después, si se conoce el dominio AD (descubierto o `--vhost`/`-D`) y `kerbrute` está instalado, **enumera usuarios de verdad por Kerberos pre-auth** (`kerbrute userenum`): es el fallback que saca usuarios en un **DC endurecido** donde SMB null / LDAP anónimo no dan nada — y de verdad es el último recurso, no lo primero que se prueba: Kerberos (88) ahora se procesa *después* de SMB/LDAP en esta misma fase, así que si la sesión anónima ya enumeró usuarios, kerbrute ni se lanza; y si aportaste credenciales (`-u`/`-p`/`-H`/`--creds-file`), espera primero a que la Fase 5d (SMB `--rid-brute`/LDAP `--users`, autoritativo) las pruebe, y solo cae a kerbrute después si esa credencial no encontró a nadie. Es **solo lectura y sin riesgo de bloqueo**: manda un AS-REQ por nombre y mira si el KDC responde "principal desconocido" o "requiere pre-auth" — **no prueba contraseñas, no incrementa `badPwdCount`, no bloquea cuentas** (a diferencia de `passwordspray`). En automático prueba primero **`jsmith.txt`** ([insidetrust/statistically-likely-usernames](https://github.com/insidetrust/statistically-likely-usernames): patrones `first.last`/`flast`/`lastf`… de los nombres/apellidos más comunes — adivina cuentas de **empleados reales**, no solo las obvias tipo `administrator` que ya suele dar el RID cycling/enum anónima) si está en `/usr/share/wordlists/statistically-likely-usernames/jsmith.txt` (no viene en seclists; `--install-missing` la descarga sola — ver más abajo — o se instala a mano); si no, cae a una wordlist **pequeña** de seclists (segundos; jsmith.txt tarda minutos, no segundos, pero lejísimos de las horas de una xato-10M — el cap de tiempo se ajusta solo según cuál de las dos se use). Con **`--userenum-wordlist`** le pasas una grande (p. ej. xato-10M) si quieres barrer a fondo, y **`--no-userenum`** lo desactiva. Los usuarios hallados se vuelcan a `ad_users.txt` (listos para AS-REP roast / spray) y las cuentas **sin pre-auth** se marcan como **AS-REP roastables** (hash crackeable sin credenciales). Con **`--spray PASS`** (ver tabla de opciones) palantir rocía automáticamente esa contraseña contra esos mismos `ad_users.txt` con `kerbrute passwordspray --safe` tras el footprint — sin que tengas que dar `-u`. **Docker API (2375/2376)** → GET de solo lectura a `/version`; si responde sin autenticar, hallazgo CRÍTICO con el comando de montaje del host (RCE trivial).
   - **SMTP** → `EHLO` + `VRFY` (vía `smtplib`); detecta enumeración de usuarios y open relay.
   - **IMAP/POP3** → banner + aviso de correo en claro (sin TLS). **SSH** → algoritmos/métodos/hostkeys (NSE) + siguientes pasos; de esa misma salida de `ssh2-enum-algos` también marca **Terrapin** (CVE-2023-48795) y algoritmos CBC/MAC/host-key/KEX débiles, con un seguimiento de `ssh-audit`. Tras una credencial SSH confirmada, añade recomendaciones de **post-foothold** (`linpeas`/`pspy`/`lse.sh`).
   - **SNMP** → `snmpwalk -c public` y, si responde, **walk dirigido a OIDs jugosos**: procesos y **sus parámetros** (credenciales en la línea de comando), software instalado, usuarios Windows y puertos locales; con `--aggressive`, `onesixtyone` (brute de community).
   - **Web / IIS** → mini-recon: `whatweb` (fingerprint) + cabeceras NSE + **`wafw00f`** (detecta WAF ANTES de que la Fase 6/7 fuzzeen; si lo hay, sugiere `--stealth`); si es **IIS/ASP.NET**, enumeración de **nombres cortos 8.3** (tilde) y chequeo de **WebDAV**. Además, **comprobación automática de solo lectura**: `OPTIONS` (métodos realmente permitidos + WebDAV) y GET **verificado por contenido** de ficheros sensibles típicos (`trace.axd`, `elmah.axd`, `web.config`, `.git/HEAD`, `server-status`, `.env`, `phpinfo`) **y de `.well-known/security.txt` + `.well-known/openid-configuration`**. También de solo lectura, un puñado de GETs extra: descubrimiento de spec **OpenAPI/Swagger**; exposición de **`.svn`/`.hg`/`.DS_Store`** con confirmación por contenido; chequeo de **CORS** por reflejo de `Origin` (manda un `Origin` atacante, marca si lo refleja); **hash de favicon** (MurmurHash3 propio, sin dependencia de `mmh3` — estilo Shodan, para pivotar infraestructura); detección de **GraphQL** con pista de introspección; y detección pasiva de **JWT** (marca tokens `alg:none`/`HS*` en el cuerpo o `Set-Cookie`, cada uno con su comando `jwt_tool`). **Cabeceras de seguridad ausentes**: HSTS (solo si es https), X-Content-Type-Options, Content-Security-Policy, y X-Frame-Options **o** CSP con `frame-ancestors`. Acciones que **escriben** en el objetivo (`davtest`) quedan como sugerencia. `nikto` también queda como sugerencia **salvo que pases `--nikto`** (opt-in). Si `whatweb` detectó **WordPress**, **Joomla** o **Drupal**, `--cms-scan` (opt-in) lanza `wpscan`/`joomscan`/`droopescan`. Para **cualquier otro producto que `whatweb` reconozca con firma propia** (Jenkins, Grafana, Tomcat, phpMyAdmin, Webmin…), queda como **sugerencia manual** mirar si tiene una credencial de fábrica conocida en [DefaultCreds-cheat-sheet](https://github.com/ihebski/DefaultCreds-cheat-sheet). **`--crawl`** (opt-in) lanza `katana` y, sobre las páginas/forms que encuentra, marca **candidatos SSTI/SSRF** por nombre de parámetro (con receta de detección/polyglot u OOB+metadata), JWTs dentro de JS crawleado, parámetros ocultos vía `arjun`/`paramspider`, y pistas de cache poisoning/request smuggling/WebSocket (CSWSH) según cabeceras/stack. **`--nuclei`** (opt-in) lanza `nuclei`, filtrado a severidad `low+`.
   - **MySQL / PostgreSQL / Oracle / IPMI / Redis / rsync** → consolida NSE + siguientes pasos (`LOAD_FILE`/`INTO OUTFILE`, `COPY … FROM PROGRAM`, `oracle-sid-brute`, `ipmi_dumphashes`, Redis sin auth, módulos rsync).
   - **Elasticsearch (9200) / CouchDB (5984) / Memcached (11211)** → comprobación de acceso **sin autenticación** (lectura directa: banner/índices, `_all_dbs`, `stats`) + volcado como siguiente paso.
   - **AJP (8009) / Java RMI (1099)** → siguientes pasos de explotación (Ghostcat CVE-2020-1938; `rmi-dumpregistry`/deserialización). **MongoDB / Telnet** → acceso anónimo / banner + credenciales por defecto. **TFTP (69) / NTP (123)** → consolida NSE + siguientes pasos de solo lectura.
   - **Finger (79)** → enumeración de usuarios **sin autenticar** (lista corta de cuentas típicas, 1 consulta por nombre) + script NSE `finger`. **IPP / CUPS (631)** → `cups-info`/`cups-queue-info` + versión de CUPS (pista de la cadena CVE-2024-4717x). **X11 (6000-6009)** → `x11-access`: si el display acepta clientes sin control de acceso (`xhost +`), hallazgo ALTA con los comandos de captura de pantalla/teclado. **git daemon (9418)** → un repo exportado (`--export-all`/`git-daemon-export-ok`) se **clona sin autenticar con el historial completo**.
   - **Todos los protocolos imprimen siguientes pasos concretos** (comando listo para copiar; p. ej. el `mount` real de un export NFS, o la escalada por `no_root_squash`).

   </details>

5b. **Exploits conocidos (`searchsploit`, OFFLINE)** — por cada `product`+`version` que detectó nmap, consulta la base local de exploit-db (no descarga ni ejecuta nada). Busca del término más específico al más laxo (`OpenSSH 8.2p1` → `OpenSSH 8.2`; `Apache httpd 2.4.29` → `Apache 2.4.29`). A cada exploit le asigna una **criticidad estimada** (CRÍTICA/ALTA/MEDIA/BAJA) por heurística del **tipo** (`remote`→crítica si hay ejecución de código, `local`/privesc→alta, `dos`→baja) y palabras clave del título — **no es un CVSS oficial**, solo sirve para priorizar. Exploits y servicios se ordenan por criticidad, el hallazgo global del servicio hereda la peor, y el match por versión es ruidoso → **verifica cada `EDB-ID` a mano** con `searchsploit -x EDB-ID`.
5b-bis. **CVEs conocidos vía NVD (`--cve`, opt-in)** — el mismo conjunto de
    producto+versión que 5b, pero consulta la API pública de NVD en vez de la
    copia local de exploit-db: también trae CVEs **sin exploit público**, y
    **severidad CVSS oficial** en vez de una estimación. Los datos de CPE del
    propio CVE dicen si la versión detectada cae **dentro** del rango
    vulnerable (`en rango`) o fuera (`fuera de rango`, se descarta del
    listado — confirmado que no aplica); sin versión acotada en esos datos es
    `sin verificar`. OFF por defecto: red real contra un tercero, con
    rate-limit (5 peticiones/30s, 50 con `--nvd-key`).
5c. **Credenciales por defecto (VERIFICADAS)** — por cada servicio prueba **solo** las credenciales de fábrica/instalación conocidas y **confirma el acceso** con una operación mínima de solo lectura para **descartar falsos positivos**: no se queda en "conectó", ejecuta `SELECT 1` (MySQL/PostgreSQL), `PING` (Redis), `chassis status` (IPMI), la carga real del *Manager* (Tomcat), un *varbind* real (SNMP) o la marca `[+]`/`(Pwn3d!)` de `nxc`. **Lista corta y curada por servicio, un intento por par, un solo objetivo → NO es fuerza bruta** (hydra/medusa con diccionarios se deja como sugerencia manual). Cubre **FTP, SSH, SMB, WinRM, RDP, LDAP, WMI, VNC** (`nxc`), **MySQL** (`mysql`), **PostgreSQL** (`psql`), **MSSQL** (`nxc`), **Redis** (`redis-cli`), **SNMP** (community strings, `snmpwalk`), **Oracle** (`odat`), **IPMI** (`ipmitool`) y **Tomcat Manager** (stdlib, HTTP Basic); **MongoDB** y **Telnet** como sugerencia. Las contraseñas se pasan por entorno (`MYSQL_PWD`/`PGPASSWORD`/`REDISCLI_AUTH`/`IPMI_PASSWORD`), no en la línea de comandos. Con **`--default-creds`** (alias `--creds`) es la **única** fase que corre; **`--no-creds`** la desactiva (incompatible con `--default-creds`).
5d. **Credenciales aportadas (reutilización)** — con `--user`/`--pass`, `--user-list`/`-U` + `--pass-list`/`-P`, o `--creds-file` (fichero `usuario:contraseña`, una por línea), reutiliza el/los par(es) contra **TODOS** los servicios detectados con `nxc`. **Una credencial válida por SMB/LDAP no se queda en "login OK": a continuación palantir enumera el dominio CON esa credencial** — SMB: `--shares` (+ botín de contenido por defecto; `--spider` es el fallback heredado), `--users`/`--pass-pol`/`--rid-brute` y **`--loggedon-users`** y, si es DC, **GPP cpassword en SYSVOL** y **noPac**; LDAP: `--users`/`--groups`/`--pass-pol`/`--admin-count`/delegación (y, si es DC, la **membresía de `Domain Admins`/`Enterprise Admins`**), **MachineAccountQuota**, **trusts de dominio/bosque**, **`-M get-desc-users`**, **LAPS**, **DCSync-rights**, **adidnsdump** y, el premio gordo, **AS-REP roasting** (`impacket-GetNPUsers ... -request`) y **Kerberoasting** (`impacket-GetUserSPNs ... -request`) — ambos consultan el DC directamente por TODAS las cuentas vulnerables, sin depender de una wordlist, y vuelcan a fichero los hashes crackeables con hashcat — y, si hay `certipy` instalado y el dominio ya resuelto, `certipy find -vulnerable` (AD CS), y la consulta de **objetos eliminados de AD** (`-M tombstone`, solo lectura; restaurarlos escribe en AD y queda como paso manual). Con **`--hash`/`-H`** es **pass-the-hash** (hash NTLM en vez de contraseña), aplicable al login, a la enumeración y al volcado. **`-U`/`-P` cruzan las dos listas** (todas las combinaciones usuario×contraseña) — a partir de cierto tamaño eso ya es password spraying de verdad, así que con un único objetivo palantir intenta primero ver si HAY política de bloqueo de verdad y luego pide confirmar antes de arrancar. Confirmado un combo grande, el **brute de listas lo hace `hydra`** en **SSH/FTP/SMB** (bastante más rápido que `nxc` y sin el bug de `paramiko` que `nxc` arrastra por SSH); para el resto, o si `hydra` no está instalado, cae a `nxc` en bloque. **`--no-bruteforce`** reduce el cruce de N×M a N pares emparejando línea a línea. La contraseña se enmascara en el informe **y** se pasa a `nxc`/impacket por fichero o argv real (nunca en lo que queda guardado). **Si alguna de estas credenciales da `(Pwn3d!)` por SMB** (admin confirmado), palantir encadena automáticamente `nxc smb --sam` y `--lsa` con esa misma credencial: hashes NTLM de cuentas locales, claves DPAPI y credenciales de servicio en texto claro guardadas en LSA. **AD CS (`certipy`):** con una credencial de dominio válida por LDAP **y** el dominio AD ya resuelto, palantir lanza `certipy find -vulnerable` — de SOLO LECTURA. Si marca alguna plantilla **ESC1-8**, hallazgo CRÍTICO con `certipy req` como siguiente paso **manual** — nunca encadenado solo. **Bases de datos (MSSQL/MySQL/PostgreSQL):** con una credencial aportada válida, lista las bases de datos y sus tablas (solo lectura); en MSSQL además impersonación/linked servers/sysadmin. **Telnet/POP3/IMAP/Redis/SNMP/SMTP (vía `brutespray`):** los únicos protocolos de la Fase 5d sin módulo `nxc` propio ni cliente CLI de base de datos — antes `--user`/`--pass`/`--creds-file` y `--user-list`/`--pass-list` los ignoraban en silencio si `brutespray` no estaba instalado; si lo está, los prueba (usuario/contraseña siempre por fichero `0600`, nunca en el argv). Dos comportamientos reales de `brutespray` confirmados corriéndolo de verdad contra un servidor real, no asumidos de su documentación: en **SNMP** el community string solo se prueba bien en el campo *usuario* del par (el campo *contraseña* lo pasa por MD5 antes), así que cada candidato que llega a palantir (venga de `--user`/`--user-list` o de `--pass`/`--pass-list`) se prueba como usuario; en **Redis** solo autentica bien en modo **cruzado** (`-u`/`-p`) — el modo de pares explícitos (`-C`) manda un `AUTH usuario contraseña` de dos argumentos (estilo ACL de Redis 6+) que falla contra un `requirepass` normal aunque la contraseña sea correcta, así que Redis siempre va por cruce, venga la credencial de donde venga. Por separado, si hay 2 o más servicios de los que `brutespray` sabe atacar abiertos en el mismo objetivo, palantir sugiere una sola pasada de `brutespray` contra el `.gnmap` que nmap ya guardó en vez de ir servicio a servicio con `hydra`, y también lo sugiere como alternativa con mejor pacing (`-spray`) cuando un `-U`/`-P` ya es spraying real. Nada de esto toca el camino de `nxc`/`hydra` que ya funcionaba — es cobertura añadida, y que `brutespray` no esté instalado nunca bloquea el resto. **RETROALIMENTACIÓN (sin cabos sueltos):** al terminar la Fase 5d, cada credencial que palantir ha descubierto se **reprueba contra el resto de servicios** detectados y, si abre uno nuevo por SMB/LDAP, se enumera con ella. Acotado: 3 rondas, 20 credenciales, **1 intento por par y protocolo** (nunca un spray), deduplicado.
6. **Fuzzing web (ffuf)** — directorios/ficheros con **extensiones deducidas del servidor** (IIS→`asp,aspx,…`; PHP→`php`; Tomcat→`jsp`; Apache→`cgi,php`). `-ac -ic -maxtime`. Wordlists por `--profile` o `-w`. Si el objetivo tiene **varios puertos web**, se fuzzean **en paralelo** (hasta 4 a la vez); en `--stealth` o con un solo puerto, de uno en uno. **Retroalimentación en vivo:** ffuf corre con `-json` y palantir lee su salida sobre la marcha, así que cada ruta que aparece entra en `report.html`/`report.md`/`findings.json` en segundos (refresco limitado a ~1 cada 5 s) y una línea de progreso muestra las rutas más nuevas; un `Ctrl-C` en pleno fuzzing **conserva todo lo hallado** (solo corta el fuzzing de directorios; un 2º `Ctrl-C` aborta el run entero). **Seguimiento CGI (HTB Shocker):** la recursión de ffuf solo desciende ante un redirect, así que un `403 /cgi-bin/` se encuentra pero no se entra, y la lista de extensiones de Apache no trae `.sh`. Si el barrido raíz descubre un directorio CGI (`cgi-bin`, `cgi`…), palantir fuzzea **dentro** (lista CGI corta ∪ `dirb/common.txt`, extensiones `.sh,.pl,.cgi,.py`) y convierte cada script en hallazgo — `.sh` → **[alta] candidato a Shellshock (CVE-2014-6271)** — con comandos para hacer a mano (`curl`, la sonda `User-Agent: () { :; }; …` vía `/bin/bash -c "id"` y `nmap --script http-shellshock --script-args uri=…`); palantir nunca lanza el exploit. **Orden:** el descubrimiento corre *antes* de los escáneres opt-in (Fase 5e), que se **siembran** con lo que ffuf encontró: `nuclei` y `katana` reciben además los directorios/rutas interesantes como objetivos extra (`nikto` se queda en la raíz).
7. **Vhost / subdominios** — `ffuf -H "Host: FUZZ.dominio" -ac`. El **dominio se autodescubre** de los certificados / redirecciones / SMB enumerados; se puede forzar con `--vhost`. Si la Fase 5 sacó subdominios de `crt.sh` para ese dominio, se confirman **primero** antes del diccionario grande. Con **`--vhost-names LISTA`** se salta el fuzzing por diccionario entero y va derecho a confirmarse. **Cualquier vhost confirmado** se **fingerprinta automáticamente** aparte con `whatweb --header "Host: <vhost>"`. Contra un **catch-all puro**, se mide el tamaño del comodín y se reintenta con `-fs <len>`.
7b. **Fuzzing de directorios por vhost** — por cada vhost confirmado se fuzzea además su **árbol de directorios** mandando `Host: <vhost>` por cabecera contra la IP. Acotado a un **máximo de 6 vhosts**.
8. **Informes** — además de la salida ANSI en pantalla (enmarcada en cajas por contexto, todas al mismo ancho), la caja **★ Quick wins** (doble, roja) al final reúne lo más accionable con el comando exacto y, para las categorías más comunes, un **💡 tip** debajo; y el **resumen final por objetivo** va en una caja con borde en degradado:
   - **Informe PRELIMINAR (antes del fuzzing)** — en cuanto terminan escaneo, footprint y searchsploit, y **antes** de arrancar el fuzzing web/vhost, se vuelcan ya `report.html`/`report.md`/`findings.json`. El HTML preliminar lleva un banner y se **auto-recarga cada 60 s**, y **va creciendo** con cada ruta/puerto/vhost que el fuzzing encuentra (en vivo, con ffuf aún corriendo); el informe final lo sustituye al terminar. Ese informe final se escribe **siempre**, aunque interrumpas con `Ctrl-C` o falle un comando del fuzzing — nunca te quedas sin informe.
   - **`report.html`** — informe autocontenido (sin CDNs), tema ámbar oscuro, con **Quick wins** arriba, una **barra lateral** con índice y severidad (menú en el móvil), **desplegables** (`<details>` nativos) **agrupados por protocolo real**, tarjetas de resumen, **hallazgos ordenados por severidad** con una **tira de recuento por severidad**, **botón de copiar** en cada comando (los comandos van aparte de las notas, y «Copiar comandos» solo copia los ejecutables), filtro de texto y botones expandir/colapsar.
   - **`report.md`** — el mismo informe en **Markdown**, para pegar directamente en las notas/writeups CPTS.
   - **`findings.json`** — todo el resultado en JSON máquina-legible (puertos, scripts NSE, footprints, hallazgos —cada uno con `sev` y un nivel de `confidence`—, el desglose de exposición `posture`, el mapa `mitre` de ATT&CK, dominios, web) para reproceso o para volcarlo al informe de pentest.
   - **Scoring y transparencia** — cada hallazgo lleva una **severidad** y, de forma ortogonal, un nivel de **confianza** (`confirmado` / `inferido` / `heurístico`: no cuánto daño, sino cuánta certeza hay — observado de primera mano, deducido, o un match por patrón que aún hay que validar a mano), mostrado como chip en el HTML, columna `Conf.` en el Markdown y campo `confidence` en el JSON. El informe calcula además una **puntuación de exposición (0–100)** a partir de señales detectadas (heurística de triaje transparente, NO compromiso confirmado), imprime el **CVSS v3.1** base junto a cada CVE con vector oficial del NVD conocido (el único número verificable — nada se inventa), un apéndice **MITRE ATT&CK** (mapeo por patrón) y un apéndice de **metodología de severidad** que publica cómo se deriva todo lo anterior.
   - **Ledger de cobertura («ausente ≠ limpio»)** — una sección final que lista, explícitamente, **qué NO se comprobó y por qué** (fase opt-in desactivada, barrido omitido, sin credencial): crawling con katana, fuzzing con ffuf, nikto, escáner CMS dedicado, nuclei, el barrido UDP y el camino autenticado — para que un informe con pocos hallazgos deje de leerse como «el objetivo está limpio».
   - **Reasoner de caminos de ataque AD.** Cuando los abusos de AD que palantir ya detecta se alinean (DCSync, Zerologon, noPac, AD CS ESC1-16, ACLs abusables sobre grupos/cuentas privilegiadas, membresía de grupos privilegiados, delegación, relay reflexivo, credenciales MSOL/AADConnect, AS-REP roasting), construye un grafo dirigido en memoria `(foothold) -[abuso]-> (objetivo)` y corre un Dijkstra a mano (sin neo4j, sin BloodHound) hasta la cadena más corta y fiable a Domain Admin/krbtgt desde tu foothold actual (anónimo, o autenticado en cuanto aportas una credencial de dominio). El camino se muestra tanto como cadena numerada de recomendaciones (paso 1→2→3, cada uno con su comando exacto) como diagrama **Mermaid** en `report.md` (se renderiza nativamente en GitHub/VS Code; en otros visores queda como bloque de código inerte). Recommend-only como todo lo demás — propone la cadena y el comando, nunca lo ejecuta — y si solo hay abusos AD sueltos sin cadena completa desde el foothold actual, lo dice honestamente en vez de quedarse callado.
   - **Matching de versión → CVE** (`_banner_cves`). Las versiones/banners que palantir ya captura (`-sV`, banners de bienvenida FTP/SMTP/SSH, whatweb, OIDs de software instalado por SNMP) se cruzan contra una tabla curada producto+versión → CVE: ProFTPD mod_copy, CoreFTP <727, OpenSMTPD ≤6.6.2, RDP BlueKeep, SMBGhost, PRTG <18.2.39, ColdFusion 8, OpenSSH <7.8 userenum, vsftpd 2.3.4 backdoor, Apache CGI Shellshock — cada uno con su paso siguiente listo para copiar-pegar. Un CVE con vector NVD conocido lleva además el CVSS v3.1 verificable descrito arriba.

> Historial de cambios en [`CHANGELOG.md`](CHANGELOG.md).

**Modo sigiloso** (`--stealth`, para labs de sigilo/evasión) — nmap sube la cautela (`-T2` en vez de `-T4 --min-rate`, más fragmentación): el barrido de puertos (Fase 1) va con `-T2 -f --data-length 24`, la enumeración `-sV`+NSE (Fase 2) con `-T2` y `-f` **solo si hay root**, y el UDP (Fase 3) con `-T2`. ffuf baja a 5 hilos, añade un delay de 0.5-1.5s entre peticiones y cambia su User-Agent por defecto por uno de navegador normal. Todo mucho más lento a propósito. `--proxy http://host:puerto` enruta ffuf por un proxy (Burp, SOCKS…), con o sin `--stealth`.

**Modo pivoting / túnel** (`--tunnel`, alias `--pivoting`/`--pivot`) — para escanear a través de un pivot (ligolo-ng, chisel, SOCKS, Meterpreter, WSL2+VPN…). Por un túnel la pila TCP es userland y se satura: el `-T4 --min-rate 5000` por defecto **inunda el relay** y nmap marca como `filtered` puertos que están **abiertos** pero cuyas respuestas se perdieron en el túnel (caso real visto: `nmap -sT` directo encontraba 3389 **y** 5985/WinRM, pero palantir solo veía 3389 — el 5985 se perdía). `--tunnel` fuerza connect scan (`-sT`) y cambia el timing: **quita `--min-rate`** y usa **`--max-retries 10`** (el default de nmap). **Mantiene el `-p-` completo**: por un túnel tarda varios minutos, pero no pierde puertos — confirmado en vivo que `nmap -sT -p-` por ligolo-ng encuentra 3389 **y** 5985, e incluye los RPC dinámicos altos de un DC (49xxx) que un top-1000 se dejaría. Si solo quieres los puertos habituales rápido, añade **`--top`**. Mucho más rápido que `--stealth`. El UDP por túnel es poco fiable en general. **No lo combines con `--jobs >1`**: el túnel es un cuello de botella compartido.

**`--tunnel` SOLO ajusta el escaneo, NO enruta nada.** El cómo llega tu tráfico al objetivo depende del **tipo** de túnel:

- **Por RUTA** (ligolo-ng, sshuttle, WSL2+VPN): el pivot mete la red objetivo en tu **tabla de rutas**. Corres `palantir … --tunnel` **normal** y el SO enruta TODO por el pivot. No hace falta `proxychains`.
- **Por SOCKS** (chisel `socks`, `ssh -D`, Meterpreter `socks`): el pivot solo abre un **puerto SOCKS** local. Para que palantir lo use tienes que **envolverlo entero**: `proxychains palantir … --tunnel`. `proxychains` intercepta el `connect()` de libc, **pero solo TCP** — los escaneos de socket crudo de nmap (SYN, UDP, ICMP) lo **esquivan**, por eso `--tunnel` fuerza `-sT`.

Qué sobrevive a cada tipo de túnel:

| | ligolo-ng (TUN L3) | sshuttle (NAT) | chisel/ssh -D/proxychains (SOCKS) |
|---|---|---|---|
| **Cómo corres palantir** | normal (hay ruta) | normal (hay ruta) | `proxychains palantir …` |
| **`-sT` connect scan** | ✅ (el único que tiene sentido) | ✅ | ✅ |
| **SYN `-sS` / stealth** | ❌ | ❌ | ❌ |
| **Ping-sweep `-sn` (Fase 0)** | ⚠️ falsos positivos (bug del ACK inválido) | ❌ sin ICMP | ❌ ICMP no cruza SOCKS |
| **UDP (`--udp`)** | ⚠️ a veces | ❌ solo DNS | ❌ SOCKS casi nunca hace UDP-ASSOCIATE |
| **`--source-port`** | ✅ | ❌ el NAT reescribe el origen | ❌ lo decide el proxy, no nmap |

Por eso `--tunnel` **desactiva sola la Fase 0** y **avisa** si combinas `--source-port`. Un `ssh -L` (forward de **un** puerto) no es un camino de escaneo general: apunta palantir a ese puerto con `--port`.

**Cuánto tarda.** Por un túnel el `-sT -p- --max-retries 10` sin `--min-rate` es **lento a propósito**. Medido en vivo: **~6-7 min la Fase 1** contra UN host por ligolo-ng; por un SOCKS/proxychains más lento aún. Si no necesitas los 65535 puertos: **`--top`** o **`--port N`**. `--tunnel` baja además el banner grabbing a 4 hilos.

**Puerto de origen** (`--source-port PUERTO`) — para firewalls que confían en un puerto concreto (el clásico es 53/DNS). Se aplica a los escaneos nmap **y** al banner grabbing propio. Puertos <1024 requieren root.

**Varios objetivos en paralelo** (`--jobs N`) — por defecto los objetivos se escanean de uno en uno; con `--jobs N` se escanean hasta N a la vez. Cada objetivo corre en su propio hilo, con su `report.html`/`commands.log` propios, y sus líneas de salida van etiquetadas `[ip]`; con `--jobs>1` no se hacen preguntas interactivas. Con más de un objetivo en el run se escribe además un **`<outdir>/index.html`**.

Además: tabla ANSI ordenada, bloque de **★ hallazgos destacados**, resumen del footprinting por protocolo con ✓/· por comando, sugerencia de línea para `/etc/hosts`, y todo guardado en `~/htb/<ip>/` (`nmap/` con `-oA`, `web/` con los JSON de ffuf, `report.html`, `report.md`, `findings.json`, `commands.log` y, si un objetivo falla, `error.log` con el traceback).

## Requisitos

- **Núcleo:** `python3` y **nmap** (obligatorio). Todo lo demás es opcional y se detecta en tiempo de ejecución.
- **Recomendado en Kali:** `ffuf` + `seclists` (web/vhost), `exploitdb` (`searchsploit`), `netexec` (`nxc`: SMB/LDAP/WinRM/RDP/VNC/WMI/MSSQL/NFS/SSH/FTP), `smbclient`/`rpcclient`/`smbmap`/`enum4linux-ng` (SMB), `impacket-scripts` (`impacket-rpcdump`, `GetNPUsers`/`GetUserSPNs`), `nfs-common` (`showmount`), `dnsutils` (`dig`), `whois`, `ldap-utils` (`ldapsearch`), `whatweb`, `wafw00f`, `snmp`/`onesixtyone` (SNMP), `tnscmd10g`, `redis-tools` (`redis-cli`). Para las **credenciales por defecto** (Fase 5c) además: `default-mysql-client`/`mariadb-client`, `postgresql-client`, `odat` (Oracle), `ipmitool` y, para MongoDB, `mongosh` (**no está en apt** — instalación manual).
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
- **`brutespray`** (fuerza bruta de diccionario en telnet/POP3/IMAP/Redis/SNMP/SMTP, Fase 5d): **NO es paquete apt** — [x90skysn3k/brutespray](https://github.com/x90skysn3k/brutespray) (la reescritura en Go actual, no el viejo wrapper de Hydra en Python del mismo nombre). `--install-missing` lo instala solo (binario precompilado de la última release, igual que `crt.sh`/`kerbrute`); si no, `go install github.com/x90skysn3k/brutespray/v2@latest`. También es lo que palantir sugiere como alternativa con mejor pacing a un `-U`/`-P` grande, y como pasada única contra todo un objetivo con varios servicios crackeables en vez de ir uno a uno con `hydra` — ver "Qué hace".
- Ejecuta como **root** para SYN scan (`-sS`) y UDP; sin root cae a connect scan (`-sT`).

## Uso

Ejecuta el fichero directamente, o instálalo como comando `palantir` (el repo trae `pyproject.toml` → console script `palantir`, Python ≥3.10):

```bash
# instalar como comando `palantir` en el PATH
pipx install git+https://github.com/salitress/palantir   # aislado (recomendado)
pip install .                                            # o desde un clon local
```

```bash
chmod +x palantir.py

# Recon COMPLETO por defecto (recomendado con sudo): escaneo + scripts vuln +
# footprint profundo + credenciales por defecto + searchsploit + fuzzing + UDP (si root) + HTML
sudo ./palantir.py 10.129.21.27

# Más rápido/silencioso: sin scripts vuln, sin footprint profundo y sin UDP
sudo ./palantir.py 10.129.21.27 --no-aggressive --no-udp

# Perfil de wordlists grande + vhost/AXFR de un dominio conocido
sudo ./palantir.py 10.129.21.27 --profile big --vhost inlanefreight.htb

# Solo escaneo + footprinting, sin fuzzing web ni informes
./palantir.py 10.129.21.27 --no-fuzz --no-html

# SOLO credenciales por defecto (verificadas) de todos los servicios
sudo ./palantir.py 10.129.21.27 --default-creds

# Multi-objetivo: CIDR, rango, lista o fichero (+ añadir dominios a /etc/hosts sin preguntar)
sudo ./palantir.py 10.129.21.0/24 --add-hosts
sudo ./palantir.py "10.129.21.27, 10.129.21.40, target.htb" --top
sudo ./palantir.py --targets objetivos.txt

# Varios objetivos EN PARALELO (p. ej. un /24 de 4 en 4; salida etiquetada [ip])
sudo ./palantir.py 10.129.21.0/24 --jobs 4

# Lab de sigilo: nmap lento/fragmentado + ffuf con delay, por Burp
sudo ./palantir.py 10.129.21.27 --stealth --proxy http://127.0.0.1:8080

# Firewall que confía en un puerto concreto (p. ej. 53/DNS)
sudo ./palantir.py 172.16.119.7 --tunnel   # a través de un pivot (ligolo-ng/chisel/SOCKS): no pierde puertos
sudo ./palantir.py 10.129.21.27 --source-port 53

# Puerto ya conocido (lab de HTB Academy "Virtual Hosts": evita barrer 65535 puertos)
sudo ./palantir.py 10.129.21.27 --port 38490 --vhost inlanefreight.htb

# Vhosts ya conocidos (el enunciado del lab te los da): directo a fingerprintear
sudo ./palantir.py 10.129.21.27 --vhost-names app.inlanefreight.local,dev.inlanefreight.local

# Reutiliza credenciales ya obtenidas contra TODOS los servicios (Fase 5d), sin re-escanear
sudo ./palantir.py 10.129.21.27 --resume --user svc_admin --pass Passw0rd!
sudo ./palantir.py 10.129.21.27 --resume -U usuarios.txt -P contraseñas.txt   # cruza las dos listas (spraying de verdad)

# Credencial de dominio válida: enumera CON ella (shares/usuarios/grupos/kerberoasting) + botín de shares (por defecto)
sudo ./palantir.py 10.129.234.121 --resume -u mendres -p 'Inlanefreight2025!'
# Pass-the-hash con el hash NTLM (sin contraseña)
sudo ./palantir.py 10.129.21.27 --resume -u Administrator -H 31d6cfe0d16ae931b73c59d7e0c089c0 --local-auth

# Prueba interna de los parsers y del generador de HTML (no toca la red)
./palantir.py --selftest

# Corpus golden: re-reproduce salida REAL de herramientas (nxc/certipy/kerbrute/snmpwalk/... de
# writeups públicos de HTB, ver tests/fixtures/PROVENANCE.md) contra los parsers reales — más un
# informe de cobertura de parsers, una pasada de robustez (basura dentro → nada fuera, sin petar)
# y una comprobación de --diff de punta a punta.
python3 tests/test_golden.py
```

## Flags

| Flag | Qué hace |
|---|---|
| `target` | IP, CIDR (`10.10.10.0/24`), rango (`10.10.10.1-20`), hostname, o varios separados por coma (por espacio solo entre comillas: `'10.10.10.5 10.10.10.6'`). |
| `--targets FICHERO` | Fichero con objetivos (uno por línea; `#` comenta). |
| `--add-hosts` / `--no-add-hosts` | Añadir (sin preguntar / nunca) los dominios descubiertos a `/etc/hosts`. Por defecto, pregunta. |
| `--top` | Solo top-1000 puertos en la fase 1 (más rápido). |
| `--no-sweep` | Desactiva la **Fase 0** (ping-sweep previo en CIDR/rangos). **ON por defecto salvo con `--tunnel`**. |
| `--aggressive` / `--no-aggressive` | 2º nmap con scripts `vuln`/backdoor **y** footprint profundo. **ON por defecto**. |
| `--udp` / `--no-udp` | Barrido UDP de los puertos clave. **ON por defecto si root**. |
| `--stealth` | nmap `-T2 -f`; ffuf con menos hilos, delay y UA normal. Mucho más lento. |
| `--proxy URL` | Proxy para ffuf (`http://host:puerto` o `socks5://host:puerto`). |
| `--source-port PUERTO` | Puerto de origen para nmap y el banner grabbing. |
| `--tcp-connect` (`--connect`) | Fuerza connect scan (`-sT`) aunque haya root. |
| `--tunnel` (`--pivoting`, `--pivot`) | Escaneo apto para **pivoting/túnel**. Ver [Pivoting / túnel](#modo-pivoting--túnel) arriba. |
| `--resume` | Reutiliza los XML de nmap ya existentes Y, si los puertos/servicios no cambiaron, el footprint/searchsploit/credenciales por defecto del `findings.json` anterior: solo relanza fuzzing/informes y las credenciales aportadas nuevas (nunca se saltan). Dos cosas que **no** reutiliza: el vhost fuzzing (la Fase 7 se repite salvo `--no-fuzz`/`--no-vhost-fuzz`) y el footprint cuando añades `--nikto`/`--nuclei`/`--cms-scan`/`--crawl` (necesitan un `whatweb` recién hecho, así que se repite todo el footprint de la Fase 5). |
| `--profile quick\|medium\|big` | Set de wordlists (def. `big`, usa varias; `medium` es una sola lista, más rápida). |
| `-w L [L …]` | Wordlists explícitas (gana al `--profile`). |
| `--no-big-wordlist` | No añadas `dirb/big.txt` a la(s) wordlist(s) elegida(s). |
| `--fuzz-budget MIN` | Presupuesto TOTAL de ffuf por puerto web, en minutos (mín. 1). Por defecto 3 listas al tope de su `-maxtime`: 30 min normal · 60 min con `--tunnel` · 90 min con `--stealth`. Las wordlists por defecto van de PEQUEÑA a grande; cuando el presupuesto se agota las que quedan se omiten y el informe lo avisa (cobertura **PARCIAL**). Una lista cortada por `-maxtime` se marca como parcial: `--resume` ya no la da por completa. |
| `--ext .php,.txt` | Fuerza extensiones (si no, se deducen del servidor). |
| `--vhost DOMINIO` | Fuerza vhost fuzzing **y** AXFR DNS/WHOIS/crt.sh. |
| `-D DOMINIO` / `--domain` | Alias de `--vhost` pensado para boxes de solo-DNS/AD: fija el dominio para el AXFR del apex + brute de subzonas, WHOIS y crt.sh (y el vhost fuzzing si hay web). Úsalo cuando el enunciado te da el dominio y no hay web/certificado que lo filtre. Con `--vhost` y `-D` a la vez deben coincidir (son el mismo campo). Dado con `-D`, se usa además como dominio AD en las fases con credencial/Kerberos, por delante del que se descubra en el objetivo (un `--vhost` a secas ahí solo es el último recurso). |
| `--vhost-names LISTA` | Vhosts YA CONOCIDOS, separados por coma. |
| `--vhost-wordlist FICHERO` | Wordlist de subdominios para el vhost fuzzing. |
| `--no-vhost-fuzz` | Salta SOLO la Fase 7 (adivinar subdominios); mantiene la Fase 6. |
| `--port PUERTOS` | Restringe TODO el escaneo a estos puertos en vez de `-p-`/`--top-ports`. |
| `--snmp-wordlist FICHERO` | Wordlist de community strings para el brute SNMP. |
| `--userenum-wordlist FICHERO` | Wordlist de usuarios para el `kerbrute userenum` de la Fase 5. |
| `--no-userenum` | No ejecutar el `kerbrute userenum` automático. |
| `--spray PASS` | **Password spraying AUTOMÁTICO** contra los usuarios AD descubiertos en vivo. Solo contra un **DC con dominio resuelto**. Paso **activo**: puede bloquear cuentas — `--safe` aborta en cuanto detecta un bloqueo. Lo rociado queda en `spray_history.json` y `--resume` no lo repite; los aciertos se reutilizan en los demás protocolos. |
| `--min-rate N` | Paquetes/segundo mínimos de nmap (def. `5000`). **Se ignora con `--tunnel`**. |
| `--jobs N` / `-j` | Objetivos a escanear **en paralelo** (def. `1`). |
| `--user USER` / `-u` | Fase 5d: usuario a reutilizar contra todos los servicios. |
| `--pass PASS` / `-p` | Fase 5d: contraseña para `--user`. |
| `--hash NTLM` / `-H` | Fase 5d: **pass-the-hash**. Incompatible con `--pass`/`--pass-list`/`--creds-file`. |
| `--user-list FICHERO` / `-U` | Fase 5d: fichero con un usuario por línea. Con `-P` a la vez, **cruza** las dos listas. |
| `--pass-list FICHERO` / `-P` | Fase 5d: fichero con una contraseña por línea. |
| `--no-bruteforce` | Con `-U` **y** `-P`: empareja línea a línea en vez de cruzar. |
| `--creds-file FICHERO` | Fase 5d: fichero `usuario:contraseña` — pares explícitos, sin cruzar. |
| `--loot [MB]` | **Botín de shares SMB — ACTIVO por defecto**: descarga (solo lectura) cada fichero bajo un cap de tamaño de los shares legibles a `<salida>/loot/<share>/` y hace grep LOCAL **dentro** de ellos, y lo encontrado va a una sección propia del informe, **"🗂️ Botín de shares SMB"** (HTML, Markdown y findings.json). Caza asignaciones con valor, claves privadas, `$ANSIBLE_VAULT`, GPP `cpassword`, URLs `esquema://user:pass@`, claves AWS, hashes NTLM/Kerberos, cabeceras `Authorization:` y JWTs — el valor que casó va en el **texto del hallazgo** y solo las recetas reales de cracking se convierten en **comandos** (`ansible2john`+`hashcat -m 16900` para un vault, `ssh -i`/`ssh2john` para una clave, `gpp-decrypt` para un GPP `cpassword`); un hallazgo en claro lleva su valor y no engancha comando. Marca por nombre los binarios de alto valor (`.kdbx`, `.pfx`, `id_rsa`, `.keytab`, `web.config`…) con su receta. Filtra los logs de instalador/Windows Update. **Este flag solo cambia el cap de tamaño por fichero** (el botín ya va activo): `--loot 10` = 10 MB/fichero, `--loot 0.5` = 512 KB (por defecto 2 MB). Funciona en anónimo y con credencial (`-u/-p/-H`). |
| `--no-loot` | Desactiva el botín de shares (no descarga ni greppea el *contenido*). Para recon rápido o si no quieres el tráfico/disco de las descargas. Con `--no-loot` puedes activar el antiguo spider de contenido de nxc con `--spider`. |
| `--spider` | *(Heredado — requiere `--no-loot`.)* SMB: spidering de **contenido** de los shares legibles vía nxc (`--spider SHARE --content`). El botín por defecto ya lee dentro de los ficheros y con más detalle; este es el método antiguo de nxc, por si quieres su salida. Se ignora (con un aviso) si el botín está activo. |
| `--pattern PATRON` | Patrón(es) para `--spider` (`nxc --pattern`), separados por coma. Si no lo das, `--spider` busca un regex de secretos por defecto. Dar `--pattern` implica `--spider` (y, como `--spider`, requiere `--no-loot`). |
| `--local-auth` | Fase 5d: añade `--local-auth` a `nxc` (cuenta local en un objetivo unido a dominio). |
| `--hide-secrets` / `--hide-passwords` | Enmascara con `***` la contraseña/hash que **aportaste tú** en las vistas previas de comando del informe (terminal + HTML/MD/JSON). Por defecto se muestra en claro, para copiar y pegar; úsalo si el informe se va a compartir. Las credenciales válidas que palantir **descubre** siguen saliendo en claro: son botín, no tu entrada. |
| `--default-creds` (`--creds`) | **Solo** credenciales por defecto. Incompatible con `--no-creds`. Lo que pidas de forma explícita se sigue ejecutando además: las credenciales de `-u/-p/-H/-U/-P` (Fase 5d), `--cve` y `--spray`. |
| `--no-creds` | No probar credenciales por defecto. |
| `--install-missing` | Instala lo que falte sin preguntar. **Sin objetivo**, actúa de instalador. |
| `--check-tools` | Solo lista qué falta y cómo instalarlo — no instala, no escanea. |
| `--no-preflight` | No comprobar al arrancar las herramientas que falten. |
| `--nikto` / `--cms-scan` / `--crawl` / `--nuclei` | Escáneres web lentos, opt-in. Corren **después** del fuzzing (Fase 5e); `--nuclei` y `--crawl` se siembran con los directorios que ffuf descubrió. |
| `--cve` | Fase 5b-bis: por cada producto+versión que nmap detectó, consulta la API pública de NVD por CVEs conocidos — complementa `searchsploit` (offline, solo exploits con PoC público) con CVEs sin exploit público y **severidad CVSS oficial** (no una estimación por título), y dice si la versión detectada cae **dentro** del rango vulnerable según los datos de CPE del propio CVE (`en rango` / `fuera de rango` / `sin verificar` si NVD no acotó versión). OFF por defecto: red real contra un tercero y su rate-limit (5 peticiones/30s sin `--nvd-key`). |
| `--nvd-key APIKEY` | Clave de API de NVD gratuita (nvd.nist.gov/developers/request-an-api-key) — con `--cve`, sube el rate-limit de 5 a 50 peticiones/30s. Sin ella `--cve` funciona igual, solo más despacio en un objetivo con muchos servicios distintos. |
| `--no-scripts` / `--no-banner` / `--no-footprint` / `--no-searchsploit` / `--no-fuzz` / `--no-html` | Salta esa fase. `--no-html` quita todos los informes, no solo el HTML: `report.html`, `report.md`, `findings.json` y el índice de objetivos — así que un `--resume` posterior no tiene `findings.json` del que reutilizar fases. |
| `-o DIR` / `--outdir DIR` | Carpeta base de resultados (def. `~/htb`). |
| `--winpeas FICHERO` | Offline, post-foothold: distila un volcado guardado de winPEAS (o pegas directos de `whoami /priv`, `whoami /groups`, `reg query`, `sc qc`) en los vectores de privesc Windows y sale. Entiende el formato propio de winPEASexe, antiguo y actual: privilegios del token (también los presentes pero deshabilitados), servicios modificables, binarios de servicio y carpetas del PATH escribibles, rutas sin comillas según las marca winPEAS, AlwaysInstallElevated, AutoLogon en claro, grupos privilegiados por SID y secretos en claro en cualquier parte del volcado. Lee ficheros UTF-16 (los que escribe el `>` de PowerShell). No escanea nada. |
| `--linpeas FICHERO` | Hermano Linux: distila un volcado de linPEAS (o pegas de `sudo -l`, `id`, `getcap -r /`, el `ls -l` de SUID) y sale. Además de sudo/grupos/capabilities/SUID: lo que el propio linPEAS resalta como «95% vector de escalada», sudo que conserva `LD_PRELOAD`, versión de sudo dentro de un rango con CVE (heurístico), `/etc/passwd`/`docker.sock` escribibles, `/etc/shadow` legible, NFS con `no_root_squash`, cron de root en rutas con pinta de escribibles, CVEs de exposición alta del linux-exploit-suggester interno y secretos en claro. No escanea nada. |
| `-v` / `--verbose` | Eco en vivo de cada comando crudo y su salida cruda según se ejecuta, saltándose el resumen bonito (y el silencio de `--jobs`/listas grandes). Para diagnosticar un run que parece colgado o vacío. |
| `--selftest` | Ejecuta las pruebas internas y sale. |
| `--diff ANTERIOR NUEVO` | Compara dos escaneos y muestra QUÉ CAMBIÓ — puertos/servicios que aparecieron, se cerraron o cambiaron de versión; hallazgos nuevos, resueltos o con severidad distinta; y el delta de exposición — y sale, sin escanear nada. Cada argumento es una ruta a un `findings.json` o a la carpeta `<outdir>/<objetivo>/` de un run. Para re-tests y campañas: ver qué apareció o se cerró desde el run anterior. |

## Pivoteo / túneles

**Modo sigilo** (`--stealth`, para labs centrados en evasión) — nmap se
vuelve más cauto (`-T2 -f` en vez de `-T4 --min-rate`): el ping-sweep (fase
0) corre `-T2 -f --data-length 24`, la enumeración (fase 2) usa `-T2` y `-f`
**solo si eres root** (con `-sT` y sin root, `-f` haría abortar a nmap), y
el UDP (fase 3) va a `-T2`. ffuf baja a 5 hilos, añade un delay de 0.5-1.5s
entre peticiones y cambia su User-Agent por defecto (firma reconocible en
logs/WAFs) por uno de navegador normal. Todo deliberadamente mucho más
lento. `--proxy http://host:puerto` enruta ffuf por un proxy (Burp,
SOCKS…), con o sin `--stealth`.

**Modo pivoting/túnel** (`--tunnel`, alias `--pivoting`/`--pivot`) — para
escanear a través de un pivot (ligolo-ng, chisel, SOCKS, Meterpreter,
WSL2+VPN…). A través de un túnel la pila TCP corre en userland y se satura
fácil: el `-T4 --min-rate 5000` por defecto **inunda el relay**, y nmap
marca como `filtered` puertos que en realidad están **abiertos** pero cuya
respuesta se perdió en el túnel (caso real: un `nmap -sT` directo encontró
3389 **y** 5985/WinRM, pero palantir solo vio 3389 — 5985 se perdió).
`--tunnel` fuerza connect scan (`-sT`) y cambia el timing: **quita
`--min-rate`** (sin ese suelo fijo, el propio control de congestión de nmap
se frena solo en cuanto detecta pérdida — justo lo que el `--min-rate` fijo
impedía) y usa **`--max-retries 10`** (el valor por defecto de nmap, el que
de verdad recupera esas sondas — el `nmap -sT` plano que SÍ encontró 5985 lo
usaba; bajarlo a 3, como hacía la primera versión del flag, era justo el
movimiento equivocado). **Mantiene el barrido `-p-` completo**: confirmado
en vivo que `nmap -sT -p-` sobre ligolo-ng encuentra 3389 **y** 5985,
incluyendo los puertos RPC dinámicos altos (49xxx) de un DC que un escaneo
top-1000 se perdería. Si solo quieres los puertos habituales más rápido,
añade **`--top`** (top-1000, incluye 5985). Mucho más rápido que
`--stealth`. El UDP por túnel suele ser poco fiable (muchos relays ni
siquiera lo dejan pasar). Mételo en `~/.palantirrc` si siempre pivoteas.
**No lo combines con `--jobs >1`**: el túnel es un cuello de botella
compartido, y escanear varios objetivos a la vez por él lo satura (el
control de congestión de nmap es por proceso, no coordina entre hilos) →
vuelves a perder puertos, justo lo que `--tunnel` existe para evitar. A
través de un pivot usa `--jobs 1` (en serie); palantir avisa si combinas
ambos.

**`--tunnel` SOLO ajusta el escaneo, NO enruta nada.** Cómo llega tu
tráfico de verdad al objetivo depende del **tipo** de túnel, y eso cambia
qué funciona y qué no:

- **Basado en rutas** (ligolo-ng, sshuttle, WSL2+VPN): el pivot mete la red
  del objetivo en tu **tabla de rutas** (ligolo-ng crea una interfaz **TUN
  L3**; sshuttle hace **NAT transparente** vía iptables). Corres `palantir
  ... --tunnel` **normal** y el sistema operativo enruta TODO por el pivot:
  nmap, el banner grabbing, `nxc`, `ffuf`, todo. No hace falta
  `proxychains`.
- **Basado en SOCKS** (chisel `socks`, `ssh -D`, Meterpreter `socks`): el
  pivot solo abre un **puerto SOCKS local** (p.ej. `127.0.0.1:1080`). Para
  que palantir lo use hay que **envolverlo entero**: `proxychains palantir
  ... --tunnel`. `proxychains` intercepta el `connect()` de libc (su
  `LD_PRELOAD` lo heredan todos los procesos hijos: nmap, Python, nxc…),
  **pero solo TCP vía `connect()`** — los escaneos de socket crudo de nmap
  (SYN, UDP, ICMP) **lo esquivan** y fallan o quedan filtrados, por eso
  `--tunnel` fuerza `-sT`. Si NO lo envuelves con `proxychains`, solo `ffuf`
  (con `--proxy socks5://127.0.0.1:1080`) pasaría por el pivot; todo lo
  demás saldría por tu interfaz directa y nunca llegaría al objetivo.

Qué sobrevive según el tipo de túnel:

| | ligolo-ng (TUN L3) | sshuttle (NAT) | chisel/ssh -D/proxychains (SOCKS) |
|---|---|---|---|
| **Cómo corres palantir** | normal (hay ruta) | normal (hay ruta) | `proxychains palantir ...` |
| **Connect scan `-sT`** | ✅ (el único con sentido) | ✅ | ✅ |
| **SYN `-sS` / sigilo** | ❌ (el agente corre sin privilegios → acaba siendo un `connect()` igual, sin sigilo) | ❌ | ❌ |
| **Ping sweep `-sn` (fase 0)** | ⚠️ puede correr pero da **falsos positivos** (bug conocido de ACK inválido) | ❌ sin ICMP | ❌ ICMP no cruza SOCKS |
| **UDP (`--udp`)** | ⚠️ a veces (el agente relaya el datagrama) | ❌ solo DNS | ❌ SOCKS casi nunca hace UDP-ASSOCIATE |
| **`--source-port`** | ✅ (sale un paquete real desde tu host) | ❌ NAT reescribe el origen | ❌ lo decide el proxy, no nmap |

Por eso `--tunnel` **desactiva la fase 0 por su cuenta** (en un CIDR, un
`-sn` que diga "todos muertos" abortaría el run entero antes de escanear
nada de verdad) y **avisa** si combinas `--source-port` (no sobrevive un
salto SOCKS). Un `ssh -L` (reenvía **un** puerto) no es una vía de escaneo
general: apunta palantir a ese puerto con `--port` en su lugar.

**Cuánto tarda.** Por túnel, `-sT -p- --max-retries 10` sin `--min-rate` es
**deliberadamente lento** (no inundar el relay = no perder puertos). Medido
en vivo: **~6-7 min la fase 1** (`-p-`, 65535 puertos) contra UN host por
ligolo-ng; por SOCKS/proxychains es aún más lento (cada `connect()` paga el
RTT del pivot). El resto de fases corren sobre los pocos puertos ya
encontrados, así que son rápidas. Si no necesitas los 65535: **`--top`**
(top-1000, ~1 min, incluye 5985) o **`--port N`** si ya sabes cuál.
`--tunnel` también baja el banner grabbing a 4 hilos (de 16) para no
inundar el relay.

**Puerto de origen** (`--source-port PUERTO`) — para firewalls que confían
en un puerto concreto (el clásico es 53/DNS). Se aplica tanto a los
escaneos de nmap **como** al banner grabbing manual: el truco no solo
necesita que el escaneo use ese puerto, la conexión real que coge el banner
tiene que salir también desde él, igual que `nc -p 53`/`ncat
--source-port 53`. Puertos <1024 necesitan root.

**Varios objetivos en paralelo** (`--jobs N`) — por defecto los objetivos
se escanean de uno en uno; con `--jobs N` corren hasta N a la vez (útil
para un `/24` o una lista grande). Cada objetivo corre en su propio hilo,
con su propio `report.html`/`commands.log`, y sus líneas de salida llevan
el tag `[ip]`; con `--jobs>1` no hay prompts interactivos (la sugerencia de
`/etc/hosts` se deja para que la añadas tú a mano). La salida en vivo de
nmap/ffuf de varios objetivos se entrelaza — para una revisión tranquila de
cada uno, usa su informe. Con más de un objetivo en el run (ya sea por
`--jobs N` o un fichero `--targets` con varias líneas), se escribe además
un **`<outdir>/index.html`** extra: una tabla con enlace al `report.html`
de cada objetivo, sus puertos/hallazgos por severidad, y si alguno falló
(con su `error.log` a mano) — así no tienes que abrir carpeta por carpeta
para varias máquinas. Cada fila muestra la IP y, entre paréntesis, el
**hostname** si se dio vía `--targets`/CLI o si el propio escaneo lo
descubrió (SMB/LDAP/DNS/certificado) — no hace falta haberlo pasado a mano.

Además: una tabla ANSI ordenada, un bloque de **★ hallazgos destacados**,
un resumen de footprinting por protocolo con ✓/· por comando, una línea
sugerida para `/etc/hosts`, y todo guardado bajo `~/htb/<ip>/` (`nmap/` con
`-oA`, `web/` con el JSON de ffuf, `report.html`, `report.md`,
`findings.json`, `commands.log` y, si un objetivo falla, `error.log` con el
traceback).

## Notas

- Cada objetivo se resuelve/valida antes de pasarlo a nmap (evita traversal / inyección de opciones). La lista se **deduplica por `(ip, nombre)`**, no por ip a secas. **Multi-objetivo**: por defecto **en serie**; con **`--jobs N`**, hasta N **en paralelo**. Los resultados van a `<outdir>/<ip>/`; si varios objetivos comparten IP, se namespacean a `<outdir>/<ip>_<hostname>/`.
- **Chequeo de herramientas (pre-flight):** antes de tocar el objetivo, si faltan herramientas que hacen falta según los flags, avisa una vez y deja elegir: **[i]nstalar**, **[c]ontinuar** sin ellas o **[a]bortar**. `--install-missing` instala sin preguntar; `--no-preflight` se salta el chequeo entero.
- **Por defecto hace TODO lo recomendado:** con solo `sudo ./palantir.py <ip>` ya corren escaneo + scripts vuln + footprint profundo + credenciales por defecto + searchsploit + fuzzing + UDP (si root). `--default-creds` hace lo contrario: SOLO credenciales por defecto.
- El footprinting es **solo de lectura y con credenciales por defecto**: **un solo intento por cuenta**, nunca fuerza bruta ni escritura. Las **dos excepciones deliberadas**: `-U`/`-P` juntas (spraying real, lo pides tú explícitamente, con aviso de bloqueo) y el volcado automático de SAM/LSA tras un `(Pwn3d!)` por SMB (usa el acceso de admin ya demostrado, no es un intento nuevo).
- **Modo educativo:** cada comando se imprime con su *por qué*.
- **Config `~/.palantirrc`:** si existe, sus líneas se tratan como flags por defecto y se anteponen a los de la CLI.
- **`--resume`:** reutiliza los `*.xml` de nmap existentes y, si los puertos/servicios son EXACTAMENTE los mismos que en el `findings.json` anterior, no repite footprint/searchsploit/credenciales por defecto. Las **credenciales aportadas** (Fase 5d) nunca se saltan.
- `searchsploit` es una **consulta offline**: no descarga ni lanza nada. Verifica cada `EDB-ID` a mano.
- Si se ejecuta con `sudo`, la propiedad de `~/htb/<ip>/` se devuelve al usuario real.
- **Cabecera `Host:` correcta detrás de WAF/CDN con SNI**: todo el pipeline web usa el hostname real, no la IP desnuda.
- Si sospechas que el vhost fuzzing oculta algún hit (bug conocido de `-ac` en ffuf, issue #387), reejecuta a mano con `-fs <tamaño>`.
- **Uso en OSCP**: por defecto palantir es pura enumeración — nada se auto-explota, así que no choca con la política de OffSec de "nada de explotación automatizada". El único flag a vigilar es **`--nuclei`** (opt-in): algunas plantillas de la comunidad llegan a ejecutar el PoC completo. El volcado automático de SAM/LSA tras un `(Pwn3d!)`, `certipy find` y el chequeo de `noPac`/DCSync-rights no son "explotación automatizada": leen lo que una credencial que **tú ya aportaste** ya puede ver, o solo confirman la vulnerabilidad sin llegar a usarla. Lo que SÍ es una escalada activa (pedir/fabricar un certificado, impersonar con `noPac.py`, el volcado completo de NTDS) queda siempre como sugerencia manual, nunca se lanza solo — ver [CHANGELOG.md](CHANGELOG.md) y la sección siguiente.

## Uso seguro en examen

Por defecto `palantir` es pura enumeración — nmap/ffuf/footprinting/credenciales
por defecto — **nada se auto-explota**, así que no choca con políticas de examen
que prohíben la explotación automatizada (la que descarta
Nessus/OpenVAS/`autopwn` de Metasploit/sqlmap, ninguno de los cuales usa o
envuelve esta herramienta). El único flag a revisar dos veces antes de un
examen es **`--nuclei`** (opt-in, apagado por defecto): algunas plantillas
de la comunidad no solo detectan, llegan a ejecutar el PoC completo —
revisa qué plantillas correrían antes de usarlo en examen, o sáltatelo del
todo.

El volcado automático de SAM/LSA tras un `(Pwn3d!)` confirmado (fase 5d)
tampoco es "explotación automatizada": no explota ninguna vulnerabilidad,
solo usa una credencial de admin **que tú ya aportaste** para leer secretos
que esa misma cuenta ya puede ver — la misma técnica que lanzar
`secretsdump.py`/crackmapexec a mano, material estándar de movimiento
lateral. **`certipy find`** (fase 5d, AD CS) es igual de pasivo: solo
enumera por LDAP con una credencial ya validada, no escribe nada. **noPac**
(fase 5d, SMB) tampoco explota nada: solo compara el tamaño de dos TGTs
para CONFIRMAR si el DC es vulnerable (CVE-2021-42278/42287), sin
impersonar a nadie nunca — explotarlo de verdad (`noPac.py --impersonate`)
se queda como sugerencia manual. **Derechos DCSync**
(`secretsdump.py -just-dc-user krbtgt`, fase 5d) es un caso límite
deliberado: a diferencia de `certipy find`/noPac, SÍ extrae un secreto real
(el hash de krbtgt) — pero solo ESE, nunca un volcado completo de NTDS, que
es exactamente la línea que palantir ya traza en otros sitios (el volcado
SAM/LSA tras un Pwn3d!, LAPS): usar una credencial **que tú ya aportaste**
para leer UN secreto que esa misma cuenta ya puede ver, no para vaciar todo
el dominio. Lo que SÍ es una escalada activa — pedir (`certipy req`) o
fabricar (`certipy shadow`) un certificado tras encontrar una plantilla
ESC1-8, impersonar de verdad con `noPac.py`, o un volcado completo de NTDS
(`secretsdump.py -just-dc`) tras un DCSync confirmado — palantir **nunca**
lo lanza solo: siempre queda como sugerencia manual con el comando listo,
para que decidas tú cuándo dar ese paso (mismo criterio que el volcado de
NTDS, ver [CHANGELOG.md](CHANGELOG.md)). **Escribir `/etc/krb5.conf`** (el
fallback automático a Kerberos tras `STATUS_NOT_SUPPORTED`, fase 5d) y
**sincronizar el reloj** con `ntpdate` (Kerberos, fase 5) son el único par
de excepciones a "nada corre sin que tú lo decidas": ambos tocan la
configuración local de **tu propia máquina atacante**, no el objetivo,
solo corren sin preguntar cuando `sudo` ya está en caché (nunca piden
contraseña), y existen solo para dejar que una credencial **que tú ya
aportaste** autentique como está configurada de verdad (Kerberos en vez de
NTLM) — no es distinto en naturaleza de que palantir elija qué flag
pasarle a `nxc`. El contenido existente de `/etc/krb5.conf` siempre se
respalda primero, nunca se descarta en silencio. Lo que sigue sin
automatizarse nunca es lo que TÚ haces una vez Kerberos autentica: el resto
del footprinting de la fase 5d para esa credencial cambia solo a `-k`, pero
pedir un certificado, fabricar un ticket o volcar NTDS se queda manual
exactamente como arriba. Los **💡 consejos** del cuadro Quick Wins (qué
enfoque seguir para una categoría de hallazgo — AXFR, Zerologon, shares
escribibles…) son igual de pasivos que todo lo anterior: texto plano que
explica el razonamiento, nunca un comando nuevo ni una sugerencia que
palantir no estuviera ya haciendo a mano — pensado específicamente para que
palantir siga siendo usable en el examen OSCP sin que nada cruce a
"explotación automatizada".

## Contribuir

Ver [CONTRIBUTING.md](CONTRIBUTING.md) (en inglés) para la estructura del código y cómo añadir un protocolo nuevo.

## Licencia

[MIT](LICENSE).

**Úsalo solo en objetivos para los que tengas autorización explícita** (labs HTB/CPTS, engagements con permiso).
