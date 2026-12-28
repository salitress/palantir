# Qué hace en cada protocolo

[← Volver al README](../../README.es.md)

## FTP

Login anónimo + `LIST` (vía `ftplib`, sin binario externo; funciona donde `ftp-anon` de nmap falla con FTP no estándar).

## SMB / RPC

`smbclient -N -L`, `rpcclient` null-session, `nxc smb --shares` con fallback null/guest/Administrator (sin escribir fichero de prueba: `--no-write-check` en NetExec 1.5.x, salvo con `--no-oscp-safe`); **spidering de shares legibles** (`smbclient recurse ON; ls`, solo lectura) que marca ficheros jugosos (claves, configs, GPP `Groups.xml`, backups, flags…); si es **Domain Controller** (Kerberos/LDAP), **Zerologon** (`nxc smb -M zerologon`, CVE-2020-1472, **sin credenciales**, contra cualquier DC — **por defecto solo se sugiere el comando**, porque el módulo ejecuta el bypass de autenticación del CVE; con `--no-oscp-safe` se lanza, y si sale VULNERABLE suele ser el camino más corto a Domain Admin del run) y, **si entró alguna sesión anónima** (null/guest), **enum AD de solo lectura**: `--rid-brute` (usuarios por IPC$) y, **solo si esa sesión devuelve datos de verdad** (el RID cycling saca usuarios, o el `--shares` ya mostró un share legible), `--users` y `--pass-pol` (longitud mínima, complejidad, historial y bloqueo quedan **siempre** como hallazgo `info` — antes solo generaba hallazgo si el lockout era débil — y avisa aparte si no hay bloqueo de cuentas).

Sin `nxc`/`netexec` instalado, `rpcclient getdompwinfo` (añadido a la cadena de `rpcclient` de más arriba, sin coste extra) saca al menos longitud mínima + complejidad por sesión nula. Esa misma cadena de `rpcclient` por sesión nula también lanza **`enumdomgroups`** y, si es DC, para los grupos de **alto valor** (Domain/Enterprise/Schema Admins, GPO Creators) y los **personalizados** del dominio (RID≥1000, p. ej. `Interns`), consulta su **membresía** con `querygroupmem` y resuelve los RIDs de los miembros a nombres con los que ya dio `enumdomusers`/`enumdomgroups` (sin más llamadas): saber **quién es Domain Admin** sin credenciales — ni el RID cycling de `nxc` ni el `enumdomusers` suelto lo sacaban.

Un DC moderno **acepta** la sesión nula/anónima (`[+]`) pero luego **deniega cada lectura** (RestrictAnonymous): en ese caso `[+]` solo significa "sesión aceptada", no "autorizado", así que palantir no insiste con `--users/--pass-pol` (devolverían lo mismo: nada) y deja indicado que hacen falta credenciales.

Si null/guest **no** entran, igual. **SMB signing**: se lee del banner de `nxc` (que SIEMPRE lo imprime, incluso si el login falla) — si NO es requerido, hallazgo `media`; si además MSRPC (ver más abajo) confirma un primitivo de coacción (MS-RPRN/PrinterBug o MS-EFSR/PetitPotam) en el MISMO host, palantir escala a hallazgo CRÍTICO de **relay reflexivo**: coaccionar al equipo a autenticarse contra un listener propio y reenviar esa misma autenticación de vuelta a SU PROPIO SMB con `ntlmrelayx` da una sesión como la cuenta de MÁQUINA del equipo, sin crackear ni robar ninguna contraseña (la combinación se hace tras el footprint completo, en `run_one`, para que funcione igual en fresco que tras `--resume`).

**El botín de shares va ACTIVO por defecto**: palantir **descarga** (solo lectura) cada fichero bajo un cap de tamaño de los shares legibles a `<salida>/loot/` y hace grep LOCAL de su *contenido* buscando secretos con valor (claves privadas, `$ANSIBLE_VAULT`, GPP `cpassword`, claves AWS, hashes, URLs `user:pass@`…), y marca por nombre los binarios de alto valor (`.kdbx`, `.pfx`, `id_rsa`, `.keytab`…) con su receta de cracking.

Lo encontrado va a su propia sección del informe, **"🗂️ Botín de shares SMB"**, el valor que casó va en el texto del hallazgo (no como un comando falso) y solo las recetas reales de cracking se convierten en comandos. `--loot N` solo fija el cap por fichero (por defecto 2 MB; `--loot 10` = 10 MB); `--no-loot` lo apaga.

El antiguo spider de contenido de nxc (`--spider`, `nxc --spider SHARE --content`) sigue existiendo pero solo corre con `--no-loot`, porque el botín por defecto ya lee dentro de los ficheros y con más detalle. Con `--aggressive`, `enum4linux-ng -A`. Con una credencial de dominio (Fase 5d, ver más abajo) también busca **GPP cpassword** en SYSVOL (`-M gpp_password`/`gpp_autologin`, MS14-025: contraseñas de GPO antiguas cifradas con una clave AES que Microsoft publicó) y comprueba **noPac** (`-M nopac`, CVE-2021-42278/42287: con CUALQUIER cuenta de dominio, sin necesitar admin, confirma si el DC deja suplantar a un Domain Admin).

Una vez abre sesión (sin admin), palantir añade dos chequeos de postura de solo lectura de **NetExec 1.6.0**: **onelogon** (`-M onelogon`, lee las GPO de SYSVOL buscando una `VulnerableChannelAllowList` de Netlogon que deje un canal seguro inseguro → toma de control de cuentas de equipo) y **ntlmsign** (`-M ntlmsign`, ¿el objetivo EXIGE la firma NTLM, KB5005413? — hace dos autenticaciones NTLM de prueba, por eso **NO se lanza con Kerberos ni con sesión guest**; si NO se exige, las autenticaciones son relayables). Y si un **share de despliegue** (REMINST/`DeploymentShare$`) es legible con la credencial, **wds_mdt** (`-M wds_mdt`) saca las credenciales de los ficheros de despliegue (Bootstrap.ini/CustomSettings.ini/unattend.xml, **incluso dentro de las imágenes `.wim`**, sin descargarlas): la cuenta de unión al dominio, el administrador local, el DSRM… Es leer ficheros que la cuenta ya puede ver, como el botín de shares.

## LDAP

`nxc ldap` con fallback: `--users` es la **sonda**, y `--groups`/`--pass-pol`/`-M get-desc-users`/**`-M maq`** solo se lanzan **si ese `--users` devuelve usuarios** (un bind anónimo que el DC acepta pero no autoriza a leer no devuelve nada — entonces se indica que hacen falta credenciales, sin insistir con flags que darían lo mismo) + `ldapsearch` naming contexts/**trusts**.

**MachineAccountQuota** (`-M maq`): si MAQ>0 (el valor por defecto de Microsoft es 10), CUALQUIER cuenta de dominio puede crear cuentas de máquina — precondición de noPac/RBCD/Shadow Credentials (hallazgo alta); MAQ=0 es el endurecimiento recomendado (info). **Trusts de dominio/bosque**: `nxc` NO tiene un flag `--trusts` para ldap (confirmado leyendo su código fuente — el método existe pero ningún argumento de CLI lo invoca), así que palantir usa `ldapsearch` (mismo base DN que `namingContexts`, SOLO LECTURA): dirección, tipo y si el trust cruza TODO el bosque del partner (clave para el alcance de un ataque extra-SID/cross-forest Kerberoasting).

Con credencial (Fase 5d) se repiten los dos, MAQ igual por `nxc` y los trusts con un bind simple de `ldapsearch` (`-D usuario@dominio -y FICHERO` — SOLO con secreto en claro, nunca con `-H`/hash, y la contraseña nunca en el argv). **`-M get-desc-users`** busca contraseñas olvidadas en el campo `description` de las cuentas (fallo de higiene clásico en AD — módulo real de `nxc`, ejecutado de verdad, no solo sugerido; **la Fase 5d lo repite también con la credencial aportada**, para cuando el bind anónimo está deshabilitado).

Con una credencial válida (`-u/-p/-H`), la Fase 5d ejecuta además **AS-REP roasting** (`impacket-GetNPUsers ... -request`) y **Kerberoasting** (`impacket-GetUserSPNs ... -request`): cada uno consulta el DC directamente por TODAS las cuentas vulnerables (sin preauth / con SPN) y vuelca los hashes, sin depender de una wordlist de nombres.

También comprueba **LAPS** (`-M laps`: ¿puede esa credencial leer la contraseña de administrador local que LAPS rota automáticamente? Si cualquier cuenta de dominio puede, está mal delegado — hallazgo crítico, a menudo reutilizado entre máquinas), **DCSync-rights** (por defecto sugiere la comprobación en solo lectura `nxc ldap ... -M daclread ... RIGHTS=DCSync`; con `--no-oscp-safe` lanza `secretsdump.py -just-dc-user krbtgt`, que vuelca SOLO ese hash, no el NTDS completo — ver [examen](examen.md)) y **adidnsdump** (DNS interno del dominio vía LDAP, sin depender de que la zona permita AXFR).

Si es DC, el lote LDAP añade dos lecturas baratas de **NetExec 1.6.0**: **get-scriptpath** (`-M get-scriptpath`, el `scriptPath` de cada cuenta — el logon script en SYSVOL/NETLOGON suele traer un `net use … /user:cuenta contraseña` en claro) y **wds_mdt** por LDAP (`-M wds_mdt`, servidores WDS publicados en AD como objeto `connectionPoint`; sus shares de despliegue se saquean luego por SMB, ver arriba). LAPS, gMSA y GPP cpassword leen atributos/ficheros que la credencial ya está autorizada a ver: es **enumeración** (permitida en OSCP), no explotación, así que corren por defecto; revísalo si tu alcance es más estricto.

**SCCM/MECM**: con contraseña en claro, una consulta `ldapsearch` acotada al contenedor `CN=System Management,CN=System` dice si hay SCCM en el dominio, con el código de sitio y sus *management points* (hallazgo `media`). Los pasos siguientes salen como comando (`nxc -M sccm`, `sccmhunter find`/`smb`). Si el contenedor no existe no se menciona; si no se pudo mirar (hash, sin `ldapsearch`), queda la comprobación manual marcada como NO hecha.

Esa misma Fase 5d, con `certipy` instalado y el dominio AD ya resuelto, lanza además `certipy find -vulnerable` (AD CS: SOLO LECTURA, enumera CAs/plantillas por LDAP) — si marca algún **ESC1-16**, es hallazgo CRÍTICO con el siguiente paso (`certipy req`, pedir el certificado) como **sugerencia manual**, nunca encadenado solo (pedir/fabricar un certificado es una escalada activa, igual de cualitativa que el volcado de NTDS — ver Notas).

## WinRM / RDP / VNC / WMI (MSRPC)

`nxc` con fallback de credenciales por defecto; VNC comprueba acceso sin autenticación; MSRPC añade `impacket-rpcdump` (endpoints RPC) — si expone **MS-RPRN/MS-PAR** (servicio de impresión por red) o **MS-EFSR** (interfaz EFSRPC, expuesta en casi cualquier DC por defecto, a diferencia del spooler), hallazgo ALTA con el comando de `petitpotam.py`/`coercer` listo (superficie PrinterBug/PrintNightmare CVE-2021-34527 / PetitPotam CVE-2021-36942) — y, si además SMB no requiere signing (ver arriba), palantir escala a CRÍTICA con el comando exacto de **relay reflexivo** (`ntlmrelayx.py` contra el propio SMB del equipo).

## MSSQL

`nxc mssql` con `sa` sin contraseña (→ `xp_cmdshell` → RCE) y sesión nula.

## NFS

`showmount -e` + `nxc nfs --shares` (exports y permisos); si no hay ningún export NFSv3 visible pero el 2049 escucha, sugiere la ruta de montaje pseudo-root de NFSv4 (con nota de idmap). También lee la salida de `rpcinfo` buscando exposición **NIS/`ypserv`** y, si la encuentra, da la receta de volcado `ypcat` (los mapas NIS pueden filtrar credenciales en hash/claro).

## DNS

`version.bind`, y `dig axfr` (transferencia de zona) + `dig any` por cada dominio descubierto o pasado con `--vhost`. Si hay un dominio (descubierto o `--vhost`/hostname): **WHOIS** (registrador/fechas de creación-expiración/name servers), **Certificate Transparency** vía `crt.sh` (subdominios reales confirmados por certificado, no adivinados) y **DNS pasivo** vía hackertarget.com (API pública sin auth: subdominios con registro DNS visto, aunque nunca hayan tenido HTTPS — complementa a `crt.sh`) — ambas fuentes alimentan la Fase 7 de vhost ANTES del diccionario grande.

Si uno de esos subdominios apunta (CNAME) a un servicio externo —S3, GitHub Pages, Heroku, Azure…— y el nombre ya no es de nadie, avisa de un posible *subdomain takeover*: **crítica** si basta con registrar el nombre, **alta** si el proveedor pone alguna condición (la dice), **baja** si no deja reclamarlo y solo sobra el registro DNS. Si la web contesta con normalidad no hay aviso. No reclama nada.

Un subdominio no es necesariamente de **esta** máquina: a `/etc/hosts` solo van, con la IP del objetivo, los que apuntan a él. Los que resuelven a otra IP se listan con la suya, y los vistos solo en fuentes públicas esperan a que la Fase 7 los confirme.

También lee el TXT `_dmarc.<dominio>`: un registro ausente o `p=none` marca el dominio como **spoofable** (con PoC autorizada de `swaks`), `p=quarantine` es informativo, `p=reject` está limpio.

## Kerberos (88)

Corrobora Domain Controller y, antes que nada en este bloque, **sincroniza el reloj local** contra él (`sudo -n ntpdate <objetivo>`, no interactivo: sin `sudo` cacheado falla al instante en vez de quedarse pidiendo contraseña): Kerberos rechaza tickets con más de ~5 minutos de desfase y un reloj atrasado es la causa nº 1 de `KRB_AP_ERR_SKEW` con credenciales correctas; si funciona queda como hallazgo `info`, si no, se sugiere el `ntpdate`/`rdate` manual.

Después, si se conoce el dominio AD (descubierto o `--vhost`/`-D`) y `kerbrute` está instalado, **enumera usuarios de verdad por Kerberos pre-auth** (`kerbrute userenum`): es el fallback que saca usuarios en un **DC endurecido** donde SMB null / LDAP anónimo no dan nada — y de verdad es el último recurso, no lo primero que se prueba: Kerberos (88) ahora se procesa *después* de SMB/LDAP en esta misma fase, así que si la sesión anónima ya enumeró usuarios, kerbrute ni se lanza; y si aportaste credenciales (`-u`/`-p`/`-H`/`--creds-file`), espera primero a que la Fase 5d (SMB `--rid-brute`/LDAP `--users`, autoritativo) las pruebe, y solo cae a kerbrute después si esa credencial no encontró a nadie.

Es **solo lectura y sin riesgo de bloqueo**: manda un AS-REQ por nombre y mira si el KDC responde "principal desconocido" o "requiere pre-auth" — **no prueba contraseñas, no incrementa `badPwdCount`, no bloquea cuentas** (a diferencia de `passwordspray`). En automático prueba primero **`jsmith.txt`** ([insidetrust/statistically-likely-usernames](https://github.com/insidetrust/statistically-likely-usernames): patrones `first.last`/`flast`/`lastf`… de los nombres/apellidos más comunes — adivina cuentas de **empleados reales**, no solo las obvias tipo `administrator` que ya suele dar el RID cycling/enum anónima) si está en `/usr/share/wordlists/statistically-likely-usernames/jsmith.txt` (no viene en seclists; `--install-missing` la descarga sola — ver más abajo — o se instala a mano); si no, cae a una wordlist **pequeña** de seclists (segundos; jsmith.txt tarda minutos, no segundos, pero lejísimos de las horas de una xato-10M — el cap de tiempo se ajusta solo según cuál de las dos se use).

Con **`--userenum-wordlist`** le pasas una grande (p. ej. xato-10M) si quieres barrer a fondo, y **`--no-userenum`** lo desactiva. Los usuarios hallados se vuelcan a `ad_users.txt` (listos para AS-REP roast / spray) y las cuentas **sin pre-auth** se marcan como **AS-REP roastables** (hash crackeable sin credenciales).

Sin credenciales, palantir deja además dos comandos listos para lanzar **a mano**:

- **Usuario = contraseña** (`kerbrute passwordspray --user-as-pass`): un intento por cuenta. Cada fallo cuenta para el bloqueo de cuentas, así que mira antes la política. La lista va filtrada: `krbtgt` y `Guest` nacen deshabilitadas y harían abortar a `--safe` antes de probar el resto.
- **Blind Kerberoasting** (`GetUserSPNs -no-preauth CUENTA -usersfile ad_users.txt`): si alguna cuenta no exige preautenticación, sirve para pedir sin contraseña los tickets de servicio de las demás. Las que tengan SPN devuelven un hash crackeable (hashcat 13100/19700). Lleva `-dc-host` y no `-dc-ip`, porque impacket 0.13.1 ignora `-dc-ip` en ese modo.

Con **`--spray PASS`** (ver tabla de opciones) palantir rocía automáticamente esa contraseña contra esos mismos `ad_users.txt` con `kerbrute passwordspray --safe` tras el footprint — sin que tengas que dar `-u`. **Docker API (2375/2376)** → GET de solo lectura a `/version`; si responde sin autenticar, hallazgo CRÍTICO con el comando de montaje del host (RCE trivial).

## SMTP

`EHLO` + `VRFY` (vía `smtplib`); detecta enumeración de usuarios y open relay.

## IMAP/POP3

Banner + aviso de correo en claro (sin TLS). **SSH** → algoritmos/métodos/hostkeys (NSE) + siguientes pasos; de esa misma salida de `ssh2-enum-algos` también marca **Terrapin** (CVE-2023-48795) y algoritmos CBC/MAC/host-key/KEX débiles, con un seguimiento de `ssh-audit`. Tras una credencial SSH confirmada, añade recomendaciones de **post-foothold** (`linpeas`/`pspy`/`lse.sh`).

## SNMP

`snmpwalk -c public` y, si responde, **walk dirigido a OIDs jugosos**: procesos y **sus parámetros** (credenciales en la línea de comando), software instalado, usuarios Windows y puertos locales; con `--aggressive`, `onesixtyone` (brute de community).

**Redes y discos:** de las tablas del agente saca las **otras IP del equipo** (segunda red a la que pivotar), su **IPv6** (a veces el cortafuegos solo filtra IPv4), las **rutas**, los **vecinos** de la tabla ARP y los **discos y carpetas montadas** desde otro servidor. Se descarta lo que no aporta: loopback, la ruta por defecto, la red del propio objetivo y los montajes de fábrica.

**SNMPv3:** si ninguna community lo enseña todo, comprueba si el agente habla v3 y, sin contraseña, **qué usuarios existen** (una treintena de nombres habituales, más los que salgan en el correo de contacto) y si alguno **lee sin autenticarse**; en ese caso recorre el árbol con él. Antes prueba un nombre inventado: si el agente no lo rechaza, no distingue y no se da ninguno por bueno. Las contraseñas no se prueban: se deja el comando. No uses `hydra` para eso, porque en SNMPv3 da por buena la primera que prueba. `--no-aggressive` quita la prueba de nombres.

## Web / IIS

Mini-recon: `whatweb` (fingerprint) + cabeceras NSE + **`wafw00f`** (detecta WAF ANTES de que la Fase 6/7 fuzzeen; si lo hay, sugiere `--stealth`); si es **IIS/ASP.NET**, enumeración de **nombres cortos 8.3** (tilde) y chequeo de **WebDAV**. Además, **comprobación automática de solo lectura**: `OPTIONS` (métodos realmente permitidos + WebDAV) y GET **verificado por contenido** de ficheros sensibles típicos (`trace.axd`, `elmah.axd`, `web.config`, `.git/HEAD`, `server-status`, `.env`, `phpinfo`) **y de `.well-known/security.txt` + `.well-known/openid-configuration`**.

También de solo lectura, un puñado de GETs extra: descubrimiento de spec **OpenAPI/Swagger**; exposición de **`.svn`/`.hg`/`.DS_Store`** con confirmación por contenido; chequeo de **CORS** por reflejo de `Origin` (manda un `Origin` atacante, marca si lo refleja); **hash de favicon** (MurmurHash3 propio, sin dependencia de `mmh3` — estilo Shodan, para pivotar infraestructura); detección de **GraphQL** con pista de introspección; y detección pasiva de **JWT** (marca tokens `alg:none`/`HS*` en el cuerpo o `Set-Cookie`, cada uno con su comando `jwt_tool`).

De **`robots.txt`** pide cada ruta (en la raíz y en cada vhost) y enseña las que responden. Si es el de fábrica de WordPress, Joomla o Drupal, solo las que alguien ha añadido.

**Cabeceras de seguridad ausentes**: HSTS (solo si es https), X-Content-Type-Options, Content-Security-Policy, y X-Frame-Options **o** CSP con `frame-ancestors`. Acciones que **escriben** en el objetivo (`davtest`) quedan como sugerencia. `nikto` también queda como sugerencia **salvo que pases `--nikto`** (opt-in; sin su prueba de contraseñas por defecto ni la de PUT/DELETE, que se sugieren a mano).

Si `whatweb` detectó **WordPress**, **Joomla** o **Drupal**, `--cms-scan` (opt-in) lanza `wpscan`/`joomscan`/`droopescan` (en WordPress, también los backups de `wp-config.php` y los volcados de la base de datos accesibles). Si el CMS cuelga de un directorio que ha encontrado `ffuf` (`/blog/`, `/wordpress/`…), también se detecta: queda como hallazgo con su comando y, con `--cms-scan`, se escanea. Para **cualquier otro producto que `whatweb` reconozca con firma propia** (Jenkins, Grafana, Tomcat, phpMyAdmin, Webmin…), queda como **sugerencia manual** mirar si tiene una credencial de fábrica conocida en [DefaultCreds-cheat-sheet](https://github.com/ihebski/DefaultCreds-cheat-sheet).

**`--crawl`** (opt-in) lanza `katana` y, sobre las páginas/forms que encuentra, marca **candidatos SSTI/SSRF** por nombre de parámetro (con receta de detección/polyglot u OOB+metadata), JWTs dentro de JS crawleado, parámetros ocultos vía `arjun`/`paramspider`, y pistas de cache poisoning/request smuggling/WebSocket (CSWSH) según cabeceras/stack. **`--nuclei`** (opt-in) lanza `nuclei`, filtrado a severidad `low+`.

## MySQL / PostgreSQL / Oracle / IPMI / Redis / rsync

Consolida NSE + siguientes pasos (`LOAD_FILE`/`INTO OUTFILE`, `COPY … FROM PROGRAM`, `oracle-sid-brute`, `ipmi_dumphashes`, Redis sin auth, módulos rsync). PostgreSQL usa el cliente `psql`; si no está instalado y NetExec trae el protocolo `psql` (1.6.0+), se usa `nxc psql` como alternativa (login, superusuario por `(Pwn3d!)` y listado de bases/tablas).

## Elasticsearch (9200) / CouchDB (5984) / Memcached (11211)

Comprobación de acceso **sin autenticación** (lectura directa: banner/índices, `_all_dbs`, `stats`) + volcado como siguiente paso.

## AJP (8009) / Java RMI (1099)

Siguientes pasos de explotación (Ghostcat CVE-2020-1938; `rmi-dumpregistry`/deserialización). **MongoDB / Telnet** → acceso anónimo / banner + credenciales por defecto. **TFTP (69) / NTP (123)** → consolida NSE + siguientes pasos de solo lectura.

## Finger (79)

Enumeración de usuarios **sin autenticar** (lista corta de cuentas típicas, 1 consulta por nombre) + script NSE `finger`. **IPP / CUPS (631)** → `cups-info`/`cups-queue-info` + versión de CUPS (pista de la cadena CVE-2024-4717x). **X11 (6000-6009)** → `x11-access`: si el display acepta clientes sin control de acceso (`xhost +`), hallazgo ALTA con los comandos de captura de pantalla/teclado.

**git daemon (9418)** → un repo exportado (`--export-all`/`git-daemon-export-ok`) se **clona sin autenticar con el historial completo**.

## Todos los protocolos imprimen siguientes pasos concretos

(comando listo para copiar; p. ej. el `mount` real de un export NFS, o la escalada por `no_root_squash`).
