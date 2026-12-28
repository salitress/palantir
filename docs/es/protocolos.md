# Qué hace en cada protocolo

[← Volver al README](../../README.es.md)

## FTP

Login anónimo + `LIST` (vía `ftplib`, sin binario externo; funciona donde `ftp-anon` de nmap falla con FTP no
estándar).

## SMB / RPC

### Sin credenciales

- `smbclient -N -L` y sesión null con `rpcclient`.
- `nxc smb --shares` con fallback null/guest/Administrator. No escribe fichero de prueba (`--no-write-check`
  en NetExec 1.5.x), salvo con `--no-oscp-safe`.
- Spidering de shares legibles (`smbclient recurse ON; ls`, solo lectura), que marca ficheros jugosos (claves,
  configs, GPP `Groups.xml`, backups, flags…).
- Si es Domain Controller (Kerberos/LDAP), **Zerologon** (`nxc smb -M zerologon`, CVE-2020-1472, sin
  credenciales, contra cualquier DC). **Por defecto solo se sugiere el comando**, porque el módulo ejecuta el
  bypass de autenticación del CVE; con `--no-oscp-safe` se lanza. Si sale VULNERABLE suele ser el camino más
  corto a Domain Admin del run.
- Si entró alguna sesión anónima (null/guest), enum AD de solo lectura: `--rid-brute` (usuarios por IPC$) y,
  solo si la sesión devuelve datos de verdad (el RID cycling saca usuarios, o el `--shares` ya mostró un share
  legible), `--users` y `--pass-pol`.
- La longitud mínima, la complejidad, el historial y el bloqueo quedan siempre como hallazgo `info`, con un
  aviso aparte si no hay bloqueo de cuentas.

La cadena de `rpcclient` por sesión nula, además:

- Lanza `rpcclient getdompwinfo`, sin coste extra: sin `nxc`/`netexec` instalado saca al menos longitud mínima
  y complejidad.
- Lanza `enumdomgroups` y, si es DC, consulta con `querygroupmem` la membresía de los grupos de alto valor
  (Domain/Enterprise/Schema Admins, GPO Creators) y de los personalizados del dominio (RID≥1000, p. ej.
  `Interns`).
- Resuelve los RIDs de los miembros a nombres con los que ya dio `enumdomusers`/`enumdomgroups`, sin más
  llamadas. Así se sabe quién es Domain Admin sin credenciales, algo que no dan ni el RID cycling de `nxc` ni
  `enumdomusers`.

Un DC moderno acepta la sesión nula/anónima (`[+]`) pero luego deniega cada lectura (RestrictAnonymous). Ahí
`[+]` solo significa "sesión aceptada", no "autorizado", así que palantir no insiste con `--users/--pass-pol`
(devolverían nada) y deja indicado que hacen falta credenciales. Lo mismo si null/guest no entran.

### SMB signing

Se lee del banner de `nxc`, que se imprime siempre, incluso si el login falla.

- Si el signing no es requerido, hallazgo `media`.
- Si además MSRPC (ver más abajo) confirma un primitivo de coacción (MS-RPRN/PrinterBug o MS-EFSR/PetitPotam)
  en el mismo host, escala a hallazgo crítico de **relay reflexivo**: se coacciona al equipo a autenticarse
  contra un listener propio y se reenvía esa autenticación a su propio SMB con `ntlmrelayx`. Eso da una sesión
  como la cuenta de máquina, sin crackear ni robar ninguna contraseña.

La combinación se hace tras el footprint completo (`run_one`), así que funciona igual tras `--resume`.

### Botín de shares (activo por defecto)

palantir descarga (solo lectura) a `<salida>/loot/` cada fichero de los shares legibles que no pase del cap de
tamaño, y hace grep local de su contenido:

- secretos: claves privadas, `$ANSIBLE_VAULT`, GPP `cpassword`, claves AWS, hashes, URLs `user:pass@`…;
- binarios de alto valor, marcados por nombre (`.kdbx`, `.pfx`, `id_rsa`, `.keytab`…) con su receta de
  cracking.

Lo encontrado va a la sección "🗂️ Botín de shares SMB" del informe. El valor que casó va en el texto del
hallazgo (no como un comando falso) y solo las recetas reales de cracking se convierten en comandos.

- `--loot N` fija el cap por fichero (por defecto 2 MB; `--loot 10` = 10 MB).
- Como mucho 800 ficheros por share; `ADMIN$`, `C$`, `IPC$` y `print$` no se descargan.
- `--no-loot` lo apaga.
- El antiguo spider de contenido de nxc (`--spider`, `nxc --spider SHARE --content`) sigue existiendo pero
  solo corre con `--no-loot`: el botín ya lee dentro de los ficheros y con más detalle.

Con `--aggressive` (activo por defecto), además `enum4linux-ng -A`.

### Con credencial de dominio

En la Fase 5d (ver más abajo):

- GPP cpassword en SYSVOL (`-M gpp_password`/`gpp_autologin`, MS14-025: contraseñas de GPO antiguas cifradas
  con una clave AES que Microsoft publicó).
- noPac (`-M nopac`, CVE-2021-42278/42287): con cualquier cuenta de dominio, sin ser admin, confirma si el DC
  deja suplantar a un Domain Admin.

Una vez abre sesión (sin admin), añade dos chequeos de postura de solo lectura de **NetExec 1.6.0**:

- onelogon (`-M onelogon`): lee las GPO de SYSVOL buscando una `VulnerableChannelAllowList` de Netlogon que
  deje un canal seguro inseguro (toma de control de cuentas de equipo).
- ntlmsign (`-M ntlmsign`): ¿el objetivo exige la firma NTLM (KB5005413)? Hace dos autenticaciones NTLM de
  prueba, por eso **no se lanza con Kerberos ni con sesión guest**. Si no se exige, las autenticaciones son
  relayables.

Si un share de despliegue (REMINST/`DeploymentShare$`) es legible con la credencial, wds_mdt (`-M wds_mdt`)
saca las credenciales de los ficheros de despliegue (Bootstrap.ini/CustomSettings.ini/unattend.xml, incluso
dentro de las imágenes `.wim`, sin descargarlas): la cuenta de unión al dominio, el administrador local, el
DSRM… Solo lee ficheros que la cuenta ya puede ver, como el botín de shares.

## LDAP

`nxc ldap` con fallback. `--users` es la sonda: `--groups`, `--pass-pol`, `-M get-desc-users` y `-M maq` solo
se lanzan si devuelve usuarios. Si el DC acepta un bind anónimo pero no autoriza a leer, se indica que hacen
falta credenciales, sin insistir. Además, `ldapsearch` para naming contexts y trusts.

- **MachineAccountQuota** (`-M maq`): con MAQ>0 (el valor por defecto de Microsoft es 10), cualquier cuenta de
  dominio puede crear cuentas de máquina, precondición de noPac/RBCD/Shadow Credentials (hallazgo alta). MAQ=0
  es el endurecimiento recomendado (info).
- **Trusts de dominio/bosque**: `nxc` no tiene flag `--trusts` para ldap (el método existe en su código, pero
  ningún argumento lo invoca), así que palantir usa `ldapsearch` con el mismo base DN que `namingContexts`,
  solo lectura. Da dirección, tipo y si el trust cruza todo el bosque del partner (clave para el alcance de un
  ataque extra-SID o Kerberoasting cross-forest).
- `-M get-desc-users`: busca contraseñas olvidadas en el campo `description` de las cuentas (fallo de higiene
  clásico en AD). Es un módulo real de `nxc` que se ejecuta, no solo se sugiere.

### Con credencial (Fase 5d)

Con una credencial válida (`-u/-p/-H`):

- Se repiten MAQ (por `nxc`) y los trusts, con un bind simple de `ldapsearch`
  (`-D usuario@dominio -y FICHERO`): solo con secreto en claro, nunca con `-H`/hash, y la contraseña nunca en
  el argv.
- `-M get-desc-users` se repite con la credencial, para cuando el bind anónimo está deshabilitado.
- AS-REP roasting (`impacket-GetNPUsers ... -request`) y Kerberoasting (`impacket-GetUserSPNs ... -request`):
  cada uno consulta el DC por todas las cuentas vulnerables (sin preauth / con SPN) y vuelca los hashes, sin
  depender de una wordlist de nombres.
- LAPS (`-M laps`): ¿puede la credencial leer la contraseña de administrador local que LAPS rota? Si cualquier
  cuenta de dominio puede, está mal delegado (hallazgo crítico, a menudo reutilizada entre máquinas).
- DCSync-rights: por defecto sugiere la comprobación en solo lectura
  `nxc ldap ... -M daclread ... RIGHTS=DCSync`; con `--no-oscp-safe` lanza
  `secretsdump.py -just-dc-user krbtgt`, que vuelca solo ese hash, no el NTDS completo (ver
  [examen](examen.md)).
- adidnsdump: DNS interno del dominio vía LDAP, sin depender de que la zona permita AXFR.

Si es DC, el lote LDAP añade dos lecturas baratas de **NetExec 1.6.0**:

- get-scriptpath (`-M get-scriptpath`): el `scriptPath` de cada cuenta. El logon script en SYSVOL/NETLOGON
  suele traer un `net use … /user:cuenta contraseña` en claro.
- wds_mdt por LDAP (`-M wds_mdt`): servidores WDS publicados en AD como objeto `connectionPoint`. Sus shares
  de despliegue se saquean luego por SMB (ver arriba).

LAPS, gMSA y GPP cpassword leen atributos o ficheros que la credencial ya está autorizada a ver: es
**enumeración** (permitida en OSCP), no explotación, así que corren por defecto. Revísalo si tu alcance es más
estricto.

### SCCM/MECM

Con contraseña en claro, una consulta `ldapsearch` acotada al contenedor `CN=System Management,CN=System` dice
si hay SCCM en el dominio, con el código de sitio y sus *management points* (hallazgo `media`). Los pasos
siguientes salen como comando (`nxc -M sccm`, `sccmhunter find`/`smb`). Si el contenedor no existe no se
menciona; si no se pudo mirar (hash, sin `ldapsearch`), queda la comprobación manual marcada como NO hecha.

### AD CS

Con `certipy` instalado y el dominio AD ya resuelto, la misma Fase 5d lanza `certipy find -vulnerable` (solo
lectura, enumera CAs y plantillas por LDAP). Si marca algún **ESC1-16**, es hallazgo crítico y el siguiente
paso (`certipy req`, pedir el certificado) queda como sugerencia manual.

Nunca se encadena solo: pedir o fabricar un certificado es una escalada activa, igual de cualitativa que el
volcado de NTDS (ver Notas).

## WinRM / RDP / VNC / WMI (MSRPC)

`nxc` con fallback de credenciales por defecto. VNC comprueba acceso sin autenticación. MSRPC añade
`impacket-rpcdump` (endpoints RPC):

- Si expone MS-RPRN/MS-PAR (servicio de impresión por red) o MS-EFSR (interfaz EFSRPC, expuesta en casi
  cualquier DC por defecto, a diferencia del spooler), hallazgo alta con el comando de
  `petitpotam.py`/`coercer` listo (superficie PrinterBug/PrintNightmare CVE-2021-34527 / PetitPotam
  CVE-2021-36942).
- Si además SMB no requiere signing (ver arriba), escala a crítica con el comando exacto de **relay
  reflexivo** (`ntlmrelayx.py` contra el SMB del propio equipo).

## MSSQL

`nxc mssql` con `sa` sin contraseña (→ `xp_cmdshell` → RCE) y sesión nula.

## NFS

`showmount -e` + `nxc nfs --shares` (exports y permisos).

- Si no hay ningún export NFSv3 visible pero el 2049 escucha, sugiere la ruta de montaje pseudo-root de NFSv4
  (con nota de idmap).
- Lee la salida de `rpcinfo` buscando exposición NIS/`ypserv` y, si la encuentra, da la receta de volcado
  `ypcat` (los mapas NIS pueden filtrar credenciales en hash o en claro).

## DNS

`version.bind`, `dig axfr` (transferencia de zona) y `dig any` por cada dominio descubierto o pasado con
`--vhost`. Si hay un dominio (descubierto o `--vhost`/hostname):

- **WHOIS**: registrador, fechas de creación y expiración, name servers.
- **Certificate Transparency** vía `crt.sh`: subdominios reales confirmados por certificado, no adivinados.
- **DNS pasivo** vía hackertarget.com (API pública sin auth): subdominios con registro DNS visto, aunque nunca
  hayan tenido HTTPS; complementa a `crt.sh`.
- TXT `_dmarc.<dominio>`: un registro ausente o `p=none` marca el dominio como **spoofable** (con PoC
  autorizada de `swaks`); `p=quarantine` es informativo; `p=reject` está limpio.

Las dos fuentes de subdominios alimentan la Fase 7 de vhost antes del diccionario grande.

Si uno de esos subdominios apunta (CNAME) a un servicio externo (S3, GitHub Pages, Heroku, Azure…) y el nombre
ya no es de nadie, avisa de un posible *subdomain takeover*:

- **crítica**: basta con registrar el nombre;
- **alta**: el proveedor pone alguna condición (la dice);
- **baja**: no deja reclamarlo y solo sobra el registro DNS.

Si la web contesta con normalidad no hay aviso. No reclama nada.

Un subdominio no es necesariamente de **esta** máquina. A `/etc/hosts` solo van, con la IP del objetivo, los
que apuntan a él. Los que resuelven a otra IP se listan con la suya, y los vistos solo en fuentes públicas
esperan a que la Fase 7 los confirme.

## Kerberos (88)

Corrobora que es Domain Controller y, antes que nada en este bloque, **sincroniza el reloj local** contra él
(`sudo -n ntpdate <objetivo>`, no interactivo: sin `sudo` en caché falla al instante en vez de quedarse
pidiendo contraseña).

Kerberos rechaza tickets con más de ~5 minutos de desfase (`MaxClockSkew`), y un reloj atrasado es la causa nº
1 de `KRB_AP_ERR_SKEW` con credenciales correctas (`kerbrute`, `GetNPUsers`, `GetUserSPNs`, `secretsdump -k`).
Si funciona queda como hallazgo `info`; si no, se sugiere el `ntpdate`/`rdate` manual.

### Enumeración de usuarios

Si se conoce el dominio AD (descubierto o `--vhost`/`-D`) y `kerbrute` está instalado, enumera usuarios por
Kerberos pre-auth (`kerbrute userenum`). Es el último recurso, para un **DC endurecido** donde SMB null y LDAP
anónimo no dan nada:

- Kerberos se procesa después de SMB/LDAP en esta fase: si la sesión anónima ya enumeró usuarios, `kerbrute`
  ni se lanza.
- Si aportaste credenciales (`-u`/`-p`/`-H`/`--creds-file`), espera primero a que la Fase 5d las pruebe (SMB
  `--rid-brute`/LDAP `--users`, autoritativo), y solo cae a `kerbrute` si esa credencial no encontró a nadie.

Es **solo lectura y sin riesgo de bloqueo**: manda un AS-REQ por nombre y mira si el KDC responde "principal
desconocido" o "requiere pre-auth". No prueba contraseñas, no incrementa `badPwdCount` ni bloquea cuentas (a
diferencia de `passwordspray`).

Wordlists:

- En automático prueba primero `jsmith.txt`
  ([insidetrust/statistically-likely-usernames](https://github.com/insidetrust/statistically-likely-usernames)):
  patrones `first.last`/`flast`/`lastf`… de los nombres y apellidos más comunes. Adivina cuentas de empleados
  reales, no solo las obvias tipo `administrator` que ya suele dar el RID cycling o la enum anónima.
- Tiene que estar en `/usr/share/wordlists/statistically-likely-usernames/jsmith.txt`: no viene en seclists
  (`--install-missing` la descarga sola, o se instala a mano).
- Si no está, cae a una wordlist pequeña de seclists (segundos). `jsmith.txt` tarda minutos, lejos de las
  horas de una xato-10M, y el cap de tiempo se ajusta según cuál se use.
- Con `--userenum-wordlist` le pasas una grande (p. ej. xato-10M) para barrer a fondo; `--no-userenum` lo
  desactiva.

Los usuarios hallados van a `ad_users.txt` (listos para AS-REP roast o spray) y las cuentas sin pre-auth se
marcan como **AS-REP roastables** (hash crackeable sin credenciales).

### Spraying y blind Kerberoasting

Sin credenciales, palantir deja además dos comandos listos para lanzar **a mano**:

- Usuario = contraseña (`kerbrute passwordspray --user-as-pass`): un intento por cuenta. **Cada fallo cuenta
  para el bloqueo de cuentas**, así que mira antes la política. La lista va filtrada: `krbtgt` y `Guest` nacen
  deshabilitadas y harían abortar a `--safe` antes de probar el resto.
- Blind Kerberoasting (`GetUserSPNs -no-preauth CUENTA -usersfile ad_users.txt`): si alguna cuenta no exige
  preautenticación, sirve para pedir sin contraseña los tickets de servicio de las demás. Las que tengan SPN
  devuelven un hash crackeable (hashcat 13100/19700). Lleva `-dc-host` y no `-dc-ip`, porque impacket 0.13.1
  ignora `-dc-ip` en ese modo.

Con **`--spray PASS`** (ver tabla de opciones), tras el footprint palantir rocía esa contraseña contra esos
mismos `ad_users.txt` con `kerbrute passwordspray --safe`, sin que tengas que dar `-u`.

**Docker API (2375/2376)**: GET de solo lectura a `/version`. Si responde sin autenticar, hallazgo crítico con
el comando de montaje del host (RCE trivial).

## SMTP

`EHLO` + `VRFY` (vía `smtplib`); detecta enumeración de usuarios y open relay.

## IMAP/POP3

Banner + aviso de correo en claro (sin TLS).

**SSH**: algoritmos, métodos y hostkeys (NSE) + siguientes pasos.

- De esa misma salida de `ssh2-enum-algos` marca **Terrapin** (CVE-2023-48795) y algoritmos
  CBC/MAC/host-key/KEX débiles, con un seguimiento de `ssh-audit`.
- Tras una credencial SSH confirmada, añade recomendaciones de post-foothold (`linpeas`/`pspy`/`lse.sh`).

## SNMP

`snmpwalk -c public` y, si responde, walk dirigido a OIDs jugosos: procesos y sus parámetros (credenciales en
la línea de comando), software instalado, usuarios Windows y puertos locales. Con `--aggressive`
(activo por defecto), `onesixtyone` (brute de community).

**Redes y discos.** De las tablas del agente saca:

- las otras IP del equipo (segunda red a la que pivotar) y su IPv6 (a veces el cortafuegos solo filtra IPv4);
- las rutas y los vecinos de la tabla ARP;
- los discos y carpetas montadas desde otro servidor.

Descarta lo que no aporta: loopback, la ruta por defecto, la red del propio objetivo y los montajes de
fábrica.

**SNMPv3.** Si ninguna community lo enseña todo, comprueba si el agente habla v3 y, sin contraseña, qué
usuarios existen (una treintena de nombres habituales, más los que salgan en el correo de contacto) y si
alguno lee sin autenticarse. En ese caso recorre el árbol con él.

- Antes prueba un nombre inventado: si el agente no lo rechaza, no distingue y no se da ninguno por bueno.
- Las contraseñas no se prueban: se deja el comando. No uses `hydra` para eso, porque en SNMPv3 da por buena
  la primera que prueba.
- `--no-aggressive` quita la prueba de nombres.

## Web / IIS

Mini-recon:

- `whatweb` (fingerprint) + cabeceras NSE.
- `wafw00f`: detecta el WAF antes de que la Fase 6/7 fuzzeen; si lo hay, sugiere `--stealth`.
- En IIS/ASP.NET: enumeración de nombres cortos 8.3 (tilde) y chequeo de WebDAV.

### Comprobaciones de solo lectura

- `OPTIONS` (métodos realmente permitidos + WebDAV).
- GET verificado por contenido de ficheros sensibles típicos: `trace.axd`, `elmah.axd`, `web.config`,
  `.git/HEAD`, `server-status`, `.env`, `phpinfo`, `.well-known/security.txt` y
  `.well-known/openid-configuration`. Verificar el contenido evita falsos positivos con servidores que
  responden 200 a todo.
- Descubrimiento de spec OpenAPI/Swagger.
- Exposición de `.svn`/`.hg`/`.DS_Store`, con confirmación por contenido.
- CORS por reflejo de `Origin`: manda un `Origin` atacante y marca si lo refleja.
- Hash de favicon (MurmurHash3 propio, sin `mmh3`; estilo Shodan, para pivotar infraestructura).
- GraphQL, con pista de introspección.
- JWT pasivo: marca tokens `alg:none`/`HS*` en el cuerpo o `Set-Cookie`, cada uno con su comando `jwt_tool`.
- `robots.txt`: pide cada ruta (en la raíz y en cada vhost) y enseña las que responden. Si es el de fábrica de
  WordPress, Joomla o Drupal, solo las que alguien ha añadido.
- Cabeceras de seguridad ausentes: HSTS (solo si es https), X-Content-Type-Options, Content-Security-Policy, y
  X-Frame-Options o CSP con `frame-ancestors` (vale cualquiera de las dos: solo es hallazgo si faltan ambas,
  es decir, si hay clickjacking posible).

Lo que **escribe** en el objetivo (`davtest`) queda como sugerencia.

### Escáneres opt-in

- `nikto` queda como sugerencia salvo que pases `--nikto` (análisis completo de vulnerabilidades y
  configuración, varios minutos por servicio). Con el flag se ejecuta, sin su prueba de contraseñas por
  defecto ni la de PUT/DELETE, que se sugieren a mano; el número de ítems y los más interesantes pasan a ser
  hallazgos.
- `--cms-scan`: si `whatweb` detectó WordPress, Joomla o Drupal, lanza `wpscan`/`joomscan`/`droopescan`, con
  el mismo coste de tiempo. Saca versión, plugins/temas/módulos vulnerables y usuarios; en WordPress, también
  los backups de `wp-config.php` y los volcados de la base de datos accesibles.
- Un CMS que cuelga de un directorio que ha encontrado `ffuf` (`/blog/`, `/wordpress/`…) también se detecta:
  queda como hallazgo con su comando y, con `--cms-scan`, se escanea.
- `--crawl` lanza `katana`, que sigue enlaces, JS y formularios (no adivina rutas como ffuf), con tope de
  profundidad 3 / 60 páginas. Sobre lo que encuentra marca candidatos SSTI/SSRF por nombre de parámetro (con
  receta de detección polyglot u OOB+metadata), JWTs dentro del JS crawleado, parámetros ocultos vía
  `arjun`/`paramspider`, y pistas de cache poisoning, request smuggling y WebSocket (CSWSH) según cabeceras y
  stack.
- `--nuclei` lanza `nuclei` (ProjectDiscovery): plantillas comunitarias de CVEs, exposiciones y
  misconfiguraciones, filtrado a severidad `low+` (descarta el ruido `info` de detección de tecnología).

Para cualquier otro producto que `whatweb` reconozca con firma propia (Jenkins, Grafana, Tomcat, phpMyAdmin,
Webmin…), queda como sugerencia manual mirar si tiene una credencial de fábrica conocida en
[DefaultCreds-cheat-sheet](https://github.com/ihebski/DefaultCreds-cheat-sheet). palantir solo te apunta a la
herramienta, no hace la búsqueda.

## MySQL / PostgreSQL / Oracle / IPMI / Redis / rsync

NSE + siguientes pasos (`LOAD_FILE`/`INTO OUTFILE`, `COPY … FROM PROGRAM`, `oracle-sid-brute`,
`ipmi_dumphashes`, Redis sin auth, módulos rsync).

PostgreSQL usa el cliente `psql`; si no está instalado y NetExec trae el protocolo `psql` (1.6.0+), se usa
`nxc psql` como alternativa (login, superusuario por `(Pwn3d!)` y listado de bases/tablas).

## Elasticsearch (9200) / CouchDB (5984) / Memcached (11211)

Comprobación de acceso **sin autenticación** (lectura directa: banner/índices, `_all_dbs`, `stats`) + volcado
como siguiente paso.

## AJP (8009) / Java RMI (1099)

Siguientes pasos de explotación (Ghostcat CVE-2020-1938; `rmi-dumpregistry`/deserialización).

**MongoDB / Telnet**: acceso anónimo / banner + credenciales por defecto.

**TFTP (69) / NTP (123)**: NSE + siguientes pasos de solo lectura.

## Finger (79)

Enumeración de usuarios **sin autenticar** (lista corta de cuentas típicas, 1 consulta por nombre, no es
fuerza bruta) + script NSE `finger`. Los usuarios que encuentre sirven para spraying, AS-REP o SSH (hallazgo
`alta`).

**IPP / CUPS (631)**: `cups-info`/`cups-queue-info` + versión de CUPS (pista de la cadena CVE-2024-4717x de
`cups-browsed`: RCE vía impresora maliciosa, verificación manual).

**X11 (6000-6009)**: `x11-access`. Si el display acepta clientes sin control de acceso (`xhost +`), hallazgo
alta con los comandos de captura de pantalla y teclado.

**git daemon (9418)**: un repo exportado (`--export-all`/`git-daemon-export-ok`) se **clona sin autenticar con
el historial completo** (secretos en commits viejos). Deja comandos para probar nombres de repo típicos.

## Todos los protocolos imprimen siguientes pasos concretos

(comando listo para copiar; p. ej. el `mount` real de un export NFS, o la escalada por `no_root_squash`).
