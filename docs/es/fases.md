# Qué hace (por fases)

[← Volver al README](../../README.es.md)

## Fase 0 · Ping-sweep

Con un CIDR o un rango, un solo proceso `nmap -sn` mira primero quién está vivo y descarta del resto del run
las IPs que no responden. En una `/24` con 50 hosts vivos ahorra 200 escaneos `-p-` contra hosts muertos.

- Solo descarta IPs que salen de un CIDR o rango. Una IP suelta o un hostname escritos a mano se escanean
  siempre: una box de HTB no responde a ping, por eso el resto va con `-Pn`.
- `--no-sweep` lo desactiva (hosts que bloquean ICMP).
- Con `--tunnel` se desactiva solo (ver [Pivoteo / túneles](pivoting.md)): ICMP no atraviesa un pivot/SOCKS y
  daría "todos muertos".

## Fase 1 · Descubrimiento de puertos

Barrido rápido de todos los puertos (`-p- --min-rate --max-retries 2 --open`). Con `--top`, solo top-1000.

## Fase 2 · Enumeración

`-sV` y una lista corta de scripts NSE seguros sobre los puertos abiertos (Nmap asigna cada script a su
servicio por su portrule), con `--script-timeout`.

Por defecto (se quita con `--no-aggressive`) va un segundo nmap aparte con los scripts `vuln`/backdoor de detección (ms17-010,
double-pulsar, MS15-034…). Al ir aparte, si uno se cuelga y salta su timeout no se pierden los resultados
seguros. Los que explotan (heartbleed, shellshock, Struts2, `http-put`, backdoors FTP) solo van con
`--no-oscp-safe`.

No se usan `dos`/`unsafe` ni `vulners` (no manda datos fuera).

## Fase 3 · UDP

Activo por defecto como root; `--no-udp` lo quita. Barre los puertos UDP que importan (SNMP 161, TFTP 69, NTP
123, IPMI 623, DNS 53…) con `-sV --version-intensity 0`.

Va justo tras la Fase 2, antes del banner grabbing y el footprinting, para que la Fase 5 ya tenga SNMP o IPMI
si aparecen por UDP.

## Fase 4 · Banner grabbing manual

Abre un socket propio contra cada puerto abierto y caza servicios que Nmap deja como `unknown` (p. ej. un FTP
en 31337 que responde `220 ...`). El sondeo HTTP `HEAD` solo se manda a puertos web,
`http-proxy` y puertos TCP que nmap no identificó.

## Fase 5 · Footprinting por protocolo

Para cada servicio reconocido lanza la enumeración manual del path de Footprinting del CPTS, **solo lectura y
credenciales por defecto** (anónimo / null / guest / `Administrator` sin contraseña / `sa` sin contraseña /
`public`). **Un intento por pareja usuario:contraseña**: nada de fuerza bruta de contraseñas ni escritura en el objetivo.

Cada comando se imprime con su porqué. Los protocolos de `nxc` comparten un fallback de credenciales por
defecto (`null → guest → Administrator`), y `(Pwn3d!)` se marca como hallazgo crítico.

Por protocolo:

| Protocolo / puerto | Qué hace |
|---|---|
| FTP | Login anónimo + listado (`ftplib`); mod_copy (ProFTPD, CVE-2015-3306: `SITE CPFR` sin auth → RCE, solo lectura) y FTP bounce (NSE `ftp-bounce`). |
| SMB / RPC | Sesión null con `smbclient`/`rpcclient` (con `enumdomgroups` y membresía de Domain Admins y grupos custom por SAMR, sin credenciales) y `nxc` con fallback. Botín de shares legibles activo por defecto (`--loot`/`--no-loot`). Zerologon (CVE-2020-1472, sin credenciales): solo se comprueba con `--no-oscp-safe`, si no queda el comando. SMB signing no requerido (NTLM relay, combinado con MSRPC). Enum AD si es DC y entra sesión. Con `-u/-p/-H`, ver Fase 5d. |
| LDAP | `nxc` con fallback (si entra el bind), `ldapsearch` para naming contexts y trusts de dominio/bosque, y MachineAccountQuota (`-M maq`). Con credencial, ver Fase 5d. |
| WinRM / RDP / VNC / WMI | `nxc` con fallback de credenciales por defecto. |
| MSSQL | `nxc` con `sa` sin contraseña → `xp_cmdshell`. |
| NFS | `showmount` + `nxc nfs --shares`; ruta pseudo-root NFSv4 + exposición NIS/`ypserv` (detectada en `rpcinfo`, receta de volcado con `ypcat`). |
| DNS | AXFR + `dig any`; WHOIS, Certificate Transparency (`crt.sh`), DNS pasivo (hackertarget.com) y spoofability DMARC si hay dominio. |
| Kerberos / Docker API | Confirma DC; con dominio, enum de usuarios (`kerbrute userenum`, no bloquea cuentas) y, con `--spray PASS`, spraying automático (`kerbrute passwordspray --safe`) contra ellos. Docker API sin auth → RCE trivial si responde. |
| SMTP | `EHLO`+`VRFY`, enum de usuarios/open relay. |
| IMAP / POP3 / SSH | Banner/algoritmos + siguientes pasos; SSH marca además Terrapin (CVE-2023-48795) y algoritmos CBC/MAC/host-key/KEX débiles, y da recomendaciones post-foothold (linpeas/pspy) tras una credencial confirmada. |
| SNMP | `snmpwalk` + walk a OIDs jugosos (procesos, software, usuarios, otras redes, discos) y usuarios de SNMPv3. Si `public` no responde, fuerza bruta de community con `onesixtyone` (activa por defecto; `--no-aggressive` la quita). |
| Web / IIS | `whatweb` + `wafw00f` + ficheros sensibles + cabeceras de seguridad ausentes (HSTS/CSP/X-Frame-Options/X-Content-Type-Options); `--nikto`/`--cms-scan`/`--crawl`/`--nuclei` opt-in. |
| MySQL / PostgreSQL / Oracle / IPMI / Redis / rsync | NSE + siguientes pasos. |
| Elasticsearch / CouchDB / Memcached | Acceso sin autenticación. |
| AJP / RMI / MongoDB / Telnet / TFTP / NTP | Siguientes pasos de explotación / NSE. |
| Cassandra / distccd / SIP-VoIP | Cassandra (9042/9160, `cassandra`/`cassandra` por defecto); distccd (3632, CVE-2004-2687 RCE sin auth, PoC); SIP/VoIP (5060/5061, enum de extensiones con `svwar`/`svmap`, credenciales PBX por defecto). |
| Finger / IPP-CUPS / X11 / git daemon | Usuarios sin auth (`finger`) / versión CUPS (cadena CVE-2024-47176) / display abierto `xhost +` (screenshot-keylogging) / repos exportados clonables sin auth. |

Detalle: [Qué hace en cada protocolo](protocolos.md).

## Fase 5b · Exploits conocidos (`searchsploit`, OFFLINE)

Para cada `product`+`version` que detectó nmap consulta la base local de exploit-db (no descarga ni ejecuta
nada). Busca del término más específico al más laxo: `OpenSSH 8.2p1` → `OpenSSH 8.2`; `Apache httpd 2.4.29` →
`Apache 2.4.29`.

Cada exploit recibe una criticidad estimada (CRÍTICA/ALTA/MEDIA/BAJA) según su tipo (`remote` → crítica si hay
ejecución de código, `local`/privesc → alta, `dos` → baja) y palabras clave del título. **No es un CVSS
oficial**, solo sirve para priorizar.

Exploits y servicios se ordenan por criticidad, y el hallazgo global del servicio hereda la peor. El match por
versión es ruidoso: **verifica cada `EDB-ID` a mano** con `searchsploit -x EDB-ID`.

## Fase 5b-bis · CVEs conocidos vía NVD (`--cve`, opt-in)

El mismo conjunto de producto+versión que 5b, pero contra la API pública de NVD en vez de la copia local de
exploit-db. Trae también CVEs sin exploit público y la severidad CVSS oficial en vez de una estimación.

Los datos de CPE del propio CVE dicen dónde cae la versión detectada:

- `en rango`: dentro del rango vulnerable.
- `fuera de rango`: confirmado que no aplica; se descarta del listado.
- `sin verificar`: esos datos no acotan la versión.

Los que CISA tiene en su catálogo de vulnerabilidades usadas en ataques reales (KEV):

- salen marcados **`YA EXPLOTADO`** y los primeros, con una línea «Empieza por…»;
- pasan a Quick wins, a los hallazgos (`alta`) y al resumen final.

No cuentan para eso los que solo tumban el servicio (`(DoS)`) ni los que piden estar ya dentro de la máquina
(`(local)`).

Si el propio servicio dice que es el paquete de una distro (`Apache/2.4.41 (Ubuntu)`), queda en `info`: suelen
llevar el parche con el mismo número. Que tu versión esté en el rango no prueba que sea vulnerable: Debian,
Ubuntu o Red Hat aplican parches sin cambiar el número.

Se busca por el identificador del producto (CPE) que da nmap. Si no lo da o NVD no lo conoce, por el nombre, y
ahí se escapan CVEs.

OFF por defecto: es tráfico real contra un tercero, con rate-limit (5 peticiones/30s, 50 con `--nvd-key`).

## Fase 5c · Credenciales por defecto (VERIFICADAS)

Por cada servicio prueba solo las credenciales de fábrica o instalación conocidas y confirma el acceso con una
operación mínima de solo lectura, para descartar falsos positivos. No basta con que conecte:

- MySQL/PostgreSQL: `SELECT 1`.
- Redis: `PING`.
- IPMI: `chassis status`.
- Tomcat: la carga real del *Manager*.
- SNMP: un *varbind* real.
- `nxc`: la marca `[+]`/`(Pwn3d!)`.

La lista es corta y curada por servicio, **un intento por par y un solo objetivo: no es fuerza bruta**
(hydra/medusa con diccionarios quedan como sugerencia manual).

Cubre:

- FTP, SSH, SMB, WinRM, RDP, LDAP, WMI, VNC (`nxc`).
- MySQL (`mysql`), PostgreSQL (`psql`), MSSQL (`nxc`), Redis (`redis-cli`).
- SNMP (community strings, `snmpwalk`), Oracle (`odat`), IPMI (`ipmitool`), Tomcat Manager (stdlib, HTTP
  Basic).
- MongoDB, si tienes `mongosh` o `mongo` (`listDatabases` sin autenticación); sin cliente queda como
  sugerencia.
- Telnet, como sugerencia.

Con `mysql`, `psql`, `redis-cli` e `ipmitool` la contraseña va por entorno (`MYSQL_PWD`/`PGPASSWORD`/
`REDISCLI_AUTH`/`IPMI_PASSWORD`). A `nxc` le llega con `-p`, en la línea de comandos.

- `--default-creds` (alias `--creds`): es la única fase que corre. Se omiten footprint, searchsploit, fuzzing
  y los scripts vuln de `--aggressive`; como root hace el barrido UDP habitual para no perder SNMP/IPMI.
- `--no-creds`: desactiva esta fase (incompatible con `--default-creds`).

En Oracle el descubrimiento del SID (`odat sidguesser`) corre siempre. Probar las cuentas por defecto con
`odat passwordguesser` (la lista entera de odat, ~550 por SID, hasta 3 SIDs) es opt-in con **`--odat-brute`**,
por ruido y tiempo (hasta 500 s/SID), no por ser menos "de fábrica". Sin `--odat-brute` queda el comando
sugerido, marcado como NO probado.

## Fase 5d · Credenciales aportadas (reutilización)

Con `--user`/`--pass`, `--user-list`/`-U` + `--pass-list`/`-P`, o `--creds-file` (fichero
`usuario:contraseña`, una por línea), reutiliza el par o los pares contra todos los servicios detectados con
`nxc`.

### Enumeración con la credencial

Una credencial válida por SMB o LDAP no se queda en "login OK": palantir enumera el dominio con ella.

- SMB:
  - `--shares`, con botín de contenido por defecto (`--spider` es el fallback heredado).
  - `--users`, `--pass-pol`, `--rid-brute`: cuentas de dominio en un DC, locales en un equipo standalone (en
    los dos casos es SAMR/LSA sobre la SAM).
  - `--loggedon-users`: quién tiene sesión abierta ahora en el objetivo. Necesita admin local y dice dónde
    está conectado un usuario privilegiado (objetivo de movimiento lateral).
  - Si es DC: GPP cpassword en SYSVOL y noPac (CVE-2021-42278/42287, cuenta de dominio estándar → Domain
    Admin: confirma, con esta misma cuenta y sin ser admin, si el DC deja suplantar a un Domain Admin).
- LDAP:
  - `--users`, `--groups`, `--pass-pol`, `--admin-count` y delegación.
  - Si es DC, la membresía de `Domain Admins`/`Enterprise Admins` (vía `--groups "Domain Admins"`): saber
    quién controla el dominio enfoca el resto del ataque.
  - MachineAccountQuota y trusts de dominio/bosque. Los trusts van por `ldapsearch` con bind simple (`nxc` no
    tiene flag `--trusts`), solo con contraseña en claro, nunca con hash.
  - `-M get-desc-users`, LAPS (admin local), SCCM/MECM y adidnsdump (DNS interno vía LDAP, más los nombres DNS
    ocultos).
  - DCSync-rights: se sugiere comprobarlo con `-M daclread`; el hash de krbtgt solo con `--no-oscp-safe`.
  - Zonas DNS con dynamic update sin firmar (`-M dns-nonsecure`) y servidor de sincronización con Entra ID /
    Azure AD Connect (`-M entra-id`).
  - Objetos eliminados de AD (`-M tombstone`, solo lectura; restaurarlos escribe en AD y queda como paso
    manual).
- AS-REP roasting (`impacket-GetNPUsers ... -request`) y Kerberoasting (`impacket-GetUserSPNs ... -request`):
  consultan el DC por todas las cuentas vulnerables, sin depender de una wordlist, y vuelcan a fichero los
  hashes para hashcat.
- AD CS: si hay `certipy` instalado y el dominio ya resuelto, `certipy find -vulnerable` (plantillas
  vulnerables, ver más abajo).

Con `--hash`/`-H` es pass-the-hash (hash NTLM en vez de contraseña), para el login, la enumeración y el
volcado. El hash va tal cual en el argv de `nxc` (su `-H` no admite fichero) y sale en claro en el informe y
en `commands.log` salvo con `--hide-secrets`. Trátalo como una contraseña: sirve igual y no hace falta
crackearlo.

### NTLM restringido en el DC

Si el DC tiene NTLM restringido (GPO `Network security: Restrict NTLM`), `nxc` rechaza una credencial correcta
con `STATUS_NOT_SUPPORTED`, no con `STATUS_LOGON_FAILURE`. palantir reconoce ese fallo y lo arregla en el
mismo run, sin preguntar:

1. Escribe `/etc/krb5.conf` en **tu** máquina. Si ya tenía contenido, antes deja copia en
   `/etc/krb5.conf.palantir-bak.<fecha>-<hora>`: sus secciones no se pueden fusionar como se añade una línea a
   `/etc/hosts`.
2. Reintenta la **misma** credencial con `-k`.
3. Si autentica, el hallazgo lo dice y el resto de la enumeración de esa credencial (shares, grupos, pass-pol,
   rid-brute, LAPS, gMSA, PSO, objetos eliminados de AD, `certipy find`…) va también por Kerberos.

Necesita `sudo` en caché (`sudo -n`, como la sincronización de reloj de [Kerberos (88)](protocolos.md)): sin
él falla al instante en vez de quedarse pidiendo contraseña. Si no se puede arreglar (sin dominio conocido,
sin `sudo`, el reintento también falla…), deja como paso manual el contenido completo de `/etc/krb5.conf` y el
comando `-k` exacto.

### Listas (`-U`/`-P`)

`-U`/`-P` cruzan las dos listas (todas las combinaciones usuario×contraseña). A partir de cierto tamaño eso ya
es password spraying: con un único objetivo, palantir mira primero si hay política de bloqueo
(`nxc smb --pass-pol` con sesión null/guest/Administrator) y pide confirmación antes de arrancar (una vez, no
por objetivo).

Confirmado un combo grande, el brute de listas lo hace `hydra` en SSH/FTP/SMB. Es bastante más rápido que
`nxc` y evita el bug de `paramiko` que `nxc` arrastra por SSH, que puede colgar el spray hasta el timeout.
palantir escribe las listas a ficheros y llama a `hydra` una vez por protocolo (SSH con `-t 4` para evitar
cortes de conexión).

El resto de protocolos, el pass-the-hash (`-H`, que `hydra` no hace) y el caso sin `hydra` instalado van con
`nxc` en bloque (`-u fichero -p fichero --continue-on-success`, más `--no-bruteforce` si lo pediste). Dos
casos que palantir ya trata:

- SMB: si `hydra` avisa de que el servidor acepta cualquier credencial ("might accept any credential": un
  Samba que manda a todos a guest, así que todo sale "válido"), se repite con `nxc`, que sí distingue un login
  real. Cada acierto SMB de `hydra` se confirma con `nxc` (para saber si es admin y, con `--no-oscp-safe`,
  encadenar el volcado).
- SSH: si solo admite clave pública, palantir lo dice en vez de insistir.

No se imprime cada intento en pantalla, solo un resumen por protocolo; el detalle queda en `commands.log`.

`--no-bruteforce` reduce el cruce de N×M a N pares emparejando línea a línea (`user[i]` con `password[i]`).
Con el mismo fichero en `-U` y `-P`, prueba cada usuario con su propio nombre como contraseña.

### `--creds-file` y secretos en pantalla

`--creds-file` son pares explícitos, nunca cruzados, con un proceso `nxc` por par. Avisa del riesgo de bloqueo
por RDP. Con `--resume` se reutiliza un escaneo existente sin volver a escanear.

La contraseña sale en claro en el informe y en `commands.log`, para copiar y pegar; `--hide-secrets` la tapa.
A `nxc` se le pasa por fichero, no por el argv, así que `ps aux`/`/proc` no la ven mientras corre.

Si la cuenta es local en un equipo unido a dominio, añade `--local-auth` (en un Windows standalone no hace
falta, ya valida en local). Se aplica a la comprobación y al volcado.

### Si sale `(Pwn3d!)` por SMB

Con admin confirmado, palantir por defecto **no vuelca nada**: deja el hallazgo y los comandos
(`nxc smb --sam`, `--lsa`, `-M lsassy`). Con **`--no-oscp-safe`** los encadena automáticamente con esa misma
credencial, más `-M iis` y los lotes de botín/postura:

- hashes NTLM de cuentas locales (las de contraseña en blanco, marcadas aparte);
- claves DPAPI;
- credenciales de servicio en texto claro guardadas en LSA, lo más valioso.

Sobre ese volcado automático:

- Reutiliza la autenticación que acaba de dar el `(Pwn3d!)`, sin añadir `--local-auth` por su cuenta.
- No va por WinRM/WMI aunque den el mismo nivel de acceso: esos módulos de `nxc` son solo SMB.
- Los secretos descubiertos salen enteros (enmascarados no servirían para pass-the-hash ni crackeo).
  `--hide-secrets` solo tapa la credencial que aportaste tú (contraseña o hash `-H`).

### AD CS (`certipy`)

Con una credencial de dominio válida por LDAP y el dominio AD ya resuelto, palantir lanza
`certipy find -u user@domain -p/-hashes ... -vulnerable -stdout`: solo lectura, no escribe nada en el AD.

- Si marca algún **ESC1-16**, sale un hallazgo crítico con los pasos manuales de ese ESC (un `certipy req`
  directo solo en ESC1/ESC6/ESC13).
- Pedir o fabricar un certificado (`certipy req`/`certipy shadow`) es una escalada activa: **nunca se encadena
  solo**, ni siquiera con `--no-oscp-safe` (a diferencia del volcado SAM/LSA).
- Si en ese punto aún no se conoce el dominio (lo normal: se resuelve después, tras el footprint),
  `certipy find` queda como sugerencia, con el dominio rellenado cuando se descubra, en vez de correr contra
  uno adivinado.

### Bases de datos (MSSQL/MySQL/PostgreSQL)

Con una credencial aportada válida, lista las bases de datos y, en las que no son de sistema, sus tablas (solo
lectura). En MSSQL, además, impersonación, linked servers y sysadmin.

- MSSQL va por `nxc` como el resto.
- MySQL no es protocolo de `nxc`. PostgreSQL usa el cliente `psql` como vía principal, y `nxc psql` (protocolo
  nuevo de NetExec 1.6.0) solo si falta el cliente, para credenciales por defecto, aportadas y el listado de
  bases/tablas.
- MySQL y PostgreSQL solo aceptan pares explícitos `--user`/`--pass`/`--creds-file`, no el spray `-U`/`-P`.

### `brutespray` (Telnet/POP3/IMAP/Redis/SNMP/SMTP/MongoDB)

Estos protocolos no tienen módulo `nxc` ni cliente de base de datos, así que `--user`/`--pass`/`--creds-file`
y `--user-list`/`--pass-list` solo los prueban si `brutespray` está instalado. Va una invocación por servicio,
con usuario y contraseña siempre por fichero `0600`, nunca en el argv.

Dos particularidades de `brutespray`:

- SNMP: la community solo se prueba bien en el campo *usuario* del par (el de contraseña lo pasa antes por
  MD5). Cada candidato, venga de `--user`/`--user-list` o de `--pass`/`--pass-list`, se prueba como usuario.
- Redis: solo autentica bien en modo cruzado (`-u`/`-p`). El modo de pares explícitos (`-C`) manda un
  `AUTH usuario contraseña` (estilo ACL de Redis 6+) que falla contra un `requirepass` normal aunque la
  contraseña sea correcta. Redis va siempre por cruce, venga la credencial de donde venga.

Aparte, si hay 2 o más servicios de los que `brutespray` sabe atacar abiertos en el mismo objetivo, palantir
sugiere una sola pasada de `brutespray` contra el `.gnmap` que nmap ya guardó, en vez de ir servicio a
servicio con `hydra`. Cuando un `-U`/`-P` ya es spraying real, sugiere además su modo `-spray`, con mejor
pacing.

Es cobertura añadida: no sustituye a `nxc`/`hydra`, y que `brutespray` no esté instalado no bloquea el resto.

### Retroalimentación

Al terminar la Fase 5d, cada credencial descubierta (un login válido en cualquier servicio o, con
`--no-oscp-safe`, una contraseña en claro o un hash NTLM volcados de SAM/LSA) se reprueba contra el resto de
servicios detectados. Si abre uno nuevo por SMB/LDAP, se enumera con ella, lo que puede dar más credenciales.

Está acotado: 3 rondas, 20 credenciales, **1 intento por par y protocolo** (nunca un spray), deduplicado. Así,
una contraseña encontrada por SSH también se prueba por SMB/LDAP sin que la reutilices a mano.

## Fase 6 · Fuzzing web (ffuf)

Directorios y ficheros con extensiones deducidas del servidor (IIS→`asp,aspx,…`; PHP→`php`; Tomcat→`jsp`;
Apache→`cgi,php`), con `-ac -ic -maxtime`. Wordlists por `--profile` o `-w`.

Si el objetivo tiene varios puertos web, se fuzzean en paralelo (hasta 4 a la vez). Con `--stealth`, con
`--tunnel` o con un solo puerto, de uno en uno.

En vivo: ffuf corre con `-json` y palantir lee su salida sobre la marcha, así que cada ruta entra en
`report.html`/`report.md`/`findings.json` en segundos (como mucho un refresco cada ~5 s) y una línea de
progreso muestra las más nuevas. Un `Ctrl-C` en pleno fuzzing conserva todo lo hallado (solo corta el fuzzing
de directorios; un 2º `Ctrl-C` aborta el run entero).

Seguimiento CGI: la recursión de ffuf solo desciende ante un redirect, así que un `403 /cgi-bin/` se encuentra
pero no se entra, y la lista de extensiones de Apache no trae `.sh`. Si el barrido raíz descubre un directorio
CGI (`cgi-bin`, `cgi`…):

- palantir fuzzea dentro (lista CGI corta ∪ `dirb/common.txt`, extensiones `.sh,.pl,.cgi,.py`);
- convierte cada script en hallazgo; `.sh` → **[alta] candidato a Shellshock (CVE-2014-6271)**;
- deja comandos para hacer a mano (`curl`, la sonda `User-Agent: () { :; }; …` vía `/bin/bash -c "id"` y
  `nmap --script http-shellshock --script-args uri=…`). **Nunca lanza el exploit.**

Escáneres opt-in en segundo plano (Fase 5e):

- `nikto` y el escáner de CMS arrancan sobre la raíz de cada web en cuanto se conoce su fingerprint, lo
  primero de la Fase 5, y corren mientras siguen los demás protocolos, las credenciales, `ffuf` y los vhosts.
- `nuclei` y `katana` arrancan cuando `ffuf` termina **ese** puerto, de una sola pasada sobre la raíz y los
  directorios/rutas interesantes que haya encontrado. No corren encima de `ffuf`: con un límite de conexiones
  en el servidor perderían hallazgos.
- Van hasta 3 a la vez por objetivo, más los `nikto`, que solo usan una conexión. Antes del informe final se
  espera por ellos.
- Síguelos en vivo desde otra terminal: `tail -F <outdir>/<ip>/web/*.log` (`nikto_80.log`, `nuclei_80.log`,
  `katana_80.log`…). Lo que encuentran entra también en el informe en vivo, y una línea por minuto dice qué
  sigue en marcha.
- Si el crawl con navegador falla, el estático de respaldo va aparte, en `katana_80_estatico.log`, y palantir
  lo anuncia al lanzarlo.
- `Ctrl-C`: durante `ffuf` corta solo `ffuf`. Cuando palantir ya solo espera a los escáneres, los corta,
  conserva lo que llevaran y sigue con el informe; otro `Ctrl-C` aborta el run. En cualquier otra fase,
  aborta. `Ctrl-Z` los pausa junto con palantir y `fg` los reanuda.
- **A medias no es limpio:** un escáner cortado por tiempo o con `Ctrl-C` sale como **PARCIAL** en su hallazgo
  y en la sección de cobertura, y uno que falló, o que salió sin dar señales de haber hecho su trabajo, dice
  que no se pudo comprobar.
- palantir mira si la web contesta antes y después de cada escáner (y cada 30 s mientras corren varios): si
  deja de hacerlo, o empieza a dar 429/502/503/504, lo de ese escáner es **PARCIAL** y `--resume` lo repite.
- Van de uno en uno, tras `ffuf`, con `--web-sequential`, `--stealth` o `--tunnel`.

LFI en el crawl: si `--crawl` ve un parámetro tipo `index.php?referer=` dentro de un `.js` (que katana no
visita como URL por sí solo), se lista como candidato.

- **`--lfi`** (opt-in) lo prueba: envía `?param=/etc/passwd` y, si lo confirma con la firma de `/etc/passwd`,
  lee `php.ini` por `php://filter` y clasifica la rama de RCE. **Es el único sondeo del crawl que manda un
  payload de explotación.**
- Sin `--lfi` queda como candidato **NO comprobado** con el `curl` listo (ver [examen](examen.md)).

## Fase 7 · Vhost / subdominios

`ffuf -H "Host: FUZZ.dominio" -ac`. El dominio se autodescubre de los certificados, redirecciones y SMB
enumerados; se puede forzar con `--vhost`.

- Si la Fase 5 sacó subdominios de `crt.sh` para ese dominio, se confirman primero (una wordlist mínima, de
  nombres ya vistos en certificados), antes del diccionario grande.
- Con `--vhost-names LISTA` (vhosts que ya conoces, p. ej. los que da el enunciado del lab) se salta todo el
  fuzzing por diccionario y va derecho a confirmarlos.
- Cualquier vhost confirmado (por diccionario, `crt.sh` o `--vhost-names`) se fingerprinta aparte con
  `whatweb --header "Host: <vhost>"`. Sin eso, el `whatweb` de la Fase 5 solo ve el vhost por defecto, y los
  demás pueden llevar un Apache/CMS/SO distinto.
- Contra un catch-all puro (responde igual a cualquier `Host` y `-ac` lo filtra todo), se mide el tamaño del
  comodín y se reintenta con `-fs <len>`.

## Fase 7b · Fuzzing de directorios por vhost

Por cada vhost confirmado se fuzzea además su árbol de directorios, mandando `Host: <vhost>` por cabecera
contra la IP (no depende de DNS): cada vhost puede servir contenido que el fuzzing del vhost por defecto no
ve.

Con un tope para no disparar el tiempo: si el fuzzing descubre **más de 6 vhosts**, no se fuzzean los
directorios de ninguno de ellos. Los que ya diste con `--vhost-names` van siempre, hasta 6.

## Fase 8 · Informes

La salida ANSI en pantalla va enmarcada en cajas por contexto, todas al mismo ancho:

- Cada cabecera de fase tiene su caja de línea simple (cian) con el porqué dentro.
- La caja **★ Quick wins** (doble, roja) al final reúne lo más accionable (credenciales válidas, RCE, shares
  legibles, AXFR…) con el comando exacto; los comandos largos se parten dentro del marco.
- En las categorías más comunes añade un 💡 tip debajo: el enfoque a seguir a mano, nunca un comando nuevo (ver
  [Uso seguro en examen](examen.md)).
- El resumen final por objetivo va en una caja con borde en degradado (`RESUMEN · <ip>`): tiempo total, número
  de puertos y protocolos, hallazgos por severidad, el «empieza por aquí» más crítico con su comando y tip si
  los hay, y la ruta de `report.html`.

### Informe PRELIMINAR (antes del fuzzing)

En cuanto terminan escaneo, footprint y searchsploit, y **antes** de arrancar el fuzzing web/vhost (la fase
más larga), se escriben ya `report.html`/`report.md`/`findings.json`.

El HTML preliminar lleva un banner, se **auto-recarga cada 60 s** y va creciendo en vivo con cada ruta, puerto
o vhost que encuentra el fuzzing, con ffuf aún corriendo. El informe final (sin banner) lo sustituye al
terminar.

Ese informe final se escribe **siempre**, aunque interrumpas con `Ctrl-C` o falle un comando del fuzzing.

### `report.html`

Informe autocontenido (sin CDNs), tema ámbar oscuro, con:

- Quick wins arriba.
- Barra lateral con índice y recuento por severidad (menú en el móvil); abre el `<details>` elegido y se
  desplaza hasta él.
- Desplegables (`<details>` nativos) agrupados por protocolo real: el footprint anónimo, las credenciales por
  defecto (5c) y las aportadas (5d) del mismo protocolo van en uno solo, con subsecciones.
- Tarjetas de resumen.
- Hallazgos ordenados por severidad (con color para crítica/alta/media/info) y una tira de recuento por
  severidad bajo el título.
- Botón de copiar en cada comando. Los comandos van aparte de las notas, y «Copiar comandos» solo copia los
  ejecutables.
- Filtro de texto y botones expandir/colapsar.

Los intentos sin ningún éxito (una sesión null o credencial por defecto que no abrió nada) se pliegan bajo «N
intentos probados, ninguno con éxito». No se borra nada; lo que sí encontró algo se muestra entero y
desplegado.

El dominio AD conocido sale en la cabecera y rellena los comandos que lo necesitan (AS-REP
roast/Kerberoasting/`impacket-wmiexec`), igual que el nombre NetBIOS del DC en el exploit de Zerologon: no
quedan placeholders `DOMAIN`/`DC-NETBIOS` que rellenar a mano.

Los scripts de impacket sugeridos (`GetNPUsers`/`GetUserSPNs`) usan el nombre que tengas instalado:
`impacket-GetNPUsers` (paquete apt `impacket-scripts`, el de Kali) o `GetNPUsers` a secas
(`pip install impacket`), y `GetNPUsers.py` solo si no se detecta ninguno.

### `report.md`

El mismo informe en **Markdown** (Quick wins, hallazgos, puertos, footprint, exploits y web), agrupado por
protocolo como el HTML, para pegar en las notas o writeups CPTS.

### `findings.json`

Todo el resultado en JSON, para reprocesarlo o volcarlo al informe de pentest:

- puertos, scripts NSE, footprints, dominios y web;
- hallazgos, cada uno con `sev` y un nivel de `confidence`;
- el desglose de exposición `posture` y el mapa `mitre` de ATT&CK;
- `"preliminary": true/false`.

### Scoring y transparencia

Cada hallazgo lleva una severidad y, aparte, un nivel de confianza: no cuánto daño, sino cuánta certeza hay.

- `confirmado`: observado de primera mano.
- `inferido`: deducido.
- `heurístico`: match por patrón que aún hay que validar a mano.

Se muestra como chip en el HTML, columna `Conf.` en el Markdown y campo `confidence` en el JSON.

El informe calcula además:

- una **puntuación de exposición (0–100)** a partir de las señales detectadas (heurística de triaje, no
  un compromiso confirmado);
- el **CVSS v3.1** base junto a cada CVE con vector oficial del NVD conocido (el único número verificable:
  nada se inventa);
- un apéndice **MITRE ATT&CK** (mapeo por patrón) y otro de metodología de severidad, que publica cómo se
  deriva todo lo anterior.

### Ledger de cobertura («ausente ≠ limpio»)

Una sección final lista **qué no se comprobó y por qué** (fase opt-in desactivada, barrido omitido, sin
credencial): crawling con katana, fuzzing con ffuf, nikto, escáner CMS dedicado, nuclei, el barrido UDP y el
camino autenticado. Así, un informe con pocos hallazgos no se lee como «el objetivo está limpio».

### Reasoner de caminos de ataque AD

Cuando los abusos de AD que palantir ya detecta se alinean, construye un grafo dirigido en memoria
`(foothold) -[abuso]-> (objetivo)` y corre un Dijkstra propio (sin neo4j ni BloodHound) hasta la cadena más
corta y fiable a Domain Admin/krbtgt desde tu foothold actual (anónimo, o autenticado en cuanto aportas una
credencial de dominio).

Abusos que entran: DCSync, Zerologon (solo comprobado con `--no-oscp-safe`), noPac, AD CS ESC1-16, ACLs
abusables sobre grupos o cuentas privilegiadas, membresía de grupos privilegiados, delegación, relay
reflexivo, credenciales MSOL/AADConnect y AS-REP roasting.

El camino sale como cadena numerada de recomendaciones (paso 1→2→3, cada uno con su comando exacto) y como
diagrama **Mermaid** en `report.md` (GitHub y VS Code lo dibujan; en otros visores queda como bloque de
código).

**Solo recomienda**: propone la cadena y el comando, nunca lo ejecuta. Si hay abusos AD sueltos sin cadena
completa desde el foothold actual, lo dice.

### Matching de versión → CVE

(`_banner_cves`). Las versiones y banners que palantir ya captura (`-sV`, banners de bienvenida FTP/SMTP/SSH,
whatweb, OIDs de software instalado por SNMP) se cruzan contra una tabla curada producto+versión → CVE, cada
uno con su paso siguiente listo para copiar y pegar:

- ProFTPD mod_copy, CoreFTP <727, OpenSMTPD ≤6.6.2, vsftpd 2.3.4 backdoor.
- RDP BlueKeep, SMBGhost.
- PRTG <18.2.39, ColdFusion 8, Apache CGI Shellshock.
- OpenSSH <7.8 userenum.

Un CVE con vector NVD conocido lleva además el CVSS v3.1 verificable descrito arriba.

> Historial de cambios en [`CHANGELOG.md`](../../CHANGELOG.md).
