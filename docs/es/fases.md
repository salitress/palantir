# Qué hace (por fases)

[← Volver al README](../../README.es.md)

## Fase 0 · Ping-sweep

(CIDR/rangos, `nmap -sn`, un solo proceso) — barre primero quién está vivo y descarta del resto del run las IPs que no respondieron (una `/24` con 50 vivas ahorra 200 escaneos `-p-` completos sobre hosts muertos). Solo poda IPs que SALEN de un CIDR/rango; una IP suelta o un hostname escritos a mano se escanean siempre (una box de HTB no responde a ping, por eso el resto va con `-Pn`).

`--no-sweep` lo desactiva (hosts que bloquean ICMP). **Se desactiva sola con `--tunnel`** (ver [Pivoteo / túneles](pivoting.md)): ICMP no atraviesa un pivot/SOCKS, así que intentarlo ahí daría "todos muertos" en vez de podar de verdad.

## Fase 1 · Descubrimiento de puertos

Barrido rápido de todos los puertos (`-p- --min-rate --max-retries 2 --open`). Con `--top`, solo top-1000.

## Fase 2 · Enumeración

`-sV` + una lista curada de scripts NSE **seguros** sobre los puertos abiertos (Nmap enruta cada script a su servicio por su portrule), con `--script-timeout`. Con `--aggressive` se lanza un **segundo nmap aparte** con los scripts `vuln`/backdoor de **detección** (ms17-010, double-pulsar, MS15-034…; los que explotan —heartbleed, shellshock, Struts2, `http-put`, backdoors FTP— solo con `--no-oscp-safe`), de modo que si uno se cuelga y salta su timeout **no se pierden los resultados seguros**. Sin `dos`/`unsafe`, sin `vulners` (no manda datos fuera).

## Fase 3 · UDP

(activo por defecto como root; `--no-udp` lo quita) — barrido de los puertos UDP que importan (SNMP 161, TFTP 69, NTP 123, IPMI 623, DNS 53…) con `-sV --version-intensity 0`. Va aquí, justo tras la Fase 2 y antes del banner grabbing/footprinting, para que si aparece SNMP o IPMI por UDP, la Fase 5 ya los tenga disponibles.

## Fase 4 · Banner grabbing manual

Socket propio a cada puerto abierto; caza servicios que Nmap deja como `unknown` (p. ej. un FTP en 31337 que responde `220 ...`). El sondeo HTTP `HEAD` solo se manda a puertos web.

## Fase 5 · Footprinting por protocolo

Para cada servicio reconocido lanza la enumeración manual que enseña el path de Footprinting del CPTS, **solo lectura y credenciales por defecto** (anónimo / null / guest / `Administrator` sin contraseña / `sa` sin contraseña / `public`): **un solo intento por cuenta**, nada de fuerza bruta de contraseñas ni escritura en el objetivo.

Cada comando se imprime con su **por qué**. Los protocolos de `nxc` comparten un **fallback de credenciales por defecto** (`null → guest → Administrator`) y `(Pwn3d!)` se marca como hallazgo crítico. En una línea, por protocolo:

| Protocolo / puerto | Qué hace |
|---|---|
| FTP | Login anónimo + listado (`ftplib`); **mod_copy** (ProFTPD, CVE-2015-3306: `SITE CPFR` sin auth → RCE, solo lectura) y **FTP bounce** (NSE `ftp-bounce`). |
| SMB / RPC | `smbclient`/`rpcclient` null-session (incl. **`enumdomgroups` + membresía** de Domain Admins/grupos custom por SAMR, sin credenciales), `nxc` con fallback, **botín de contenido de shares legibles (activo por defecto; `--loot`/`--no-loot`)**; **Zerologon** (CVE-2020-1472, sin credenciales; solo se comprueba con `--no-oscp-safe`, si no queda el comando), **SMB signing no requerido** (superficie de NTLM relay, combinado con MSRPC) y enum AD si es DC **y** entra sesión. Con `-u/-p/-H` (Fase 5d) enumera CON la credencial + **`--loggedon-users`** + **GPP cpassword** en SYSVOL + **noPac** (CVE-2021-42278/42287, cuenta de dominio estándar → Domain Admin). |
| LDAP | `nxc` con fallback (si entra el bind) + `ldapsearch` naming contexts/**trusts de dominio-bosque**/**MachineAccountQuota** (`-M maq`). Con credencial (Fase 5d): usuarios/grupos/roasting + **LAPS** (admin local) + `certipy find` (AD CS, plantillas vulnerables) + **DCSync-rights** (se sugiere comprobarlo con `-M daclread`; el hash de krbtgt solo con `--no-oscp-safe`) + **SCCM/MECM** + **adidnsdump** (DNS interno vía LDAP) + MAQ/trusts también con credencial. |
| WinRM / RDP / VNC / WMI | `nxc` con fallback de credenciales por defecto. |
| MSSQL | `nxc` con `sa` sin contraseña → `xp_cmdshell`. |
| NFS | `showmount` + `nxc nfs --shares`; ruta pseudo-root NFSv4 + exposición NIS/`ypserv` (detectada en `rpcinfo`, receta de volcado con `ypcat`). |
| DNS | AXFR + `dig any`; WHOIS, Certificate Transparency (`crt.sh`), DNS pasivo (hackertarget.com) y **spoofability DMARC** si hay dominio. |
| Kerberos / Docker API | Corrobora DC + **enum de usuarios por Kerberos** (`kerbrute userenum`, no bloquea cuentas) si hay dominio y, con **`--spray PASS`**, **password spraying automático** (`kerbrute passwordspray --safe`) contra los usuarios descubiertos / API sin auth → RCE trivial si responde. |
| SMTP | `EHLO`+`VRFY`, enum de usuarios/open relay. |
| IMAP / POP3 / SSH | Banner/algoritmos + siguientes pasos; SSH también marca Terrapin (CVE-2023-48795) y algoritmos CBC/MAC/host-key/KEX débiles, más recomendaciones post-foothold (linpeas/pspy) tras una credencial confirmada. |
| SNMP | `snmpwalk` + walk a OIDs jugosos (procesos, software, usuarios, otras redes, discos) y usuarios de SNMPv3. Si `public` no responde, fuerza bruta de community con `onesixtyone` (activa por defecto; `--no-aggressive` la quita). |
| Web / IIS | `whatweb`+`wafw00f`+chequeos de ficheros sensibles + cabeceras de seguridad ausentes (HSTS/CSP/X-Frame-Options/X-Content-Type-Options); `--nikto`/`--cms-scan`/`--crawl`/`--nuclei` opt-in. |
| MySQL / PostgreSQL / Oracle / IPMI / Redis / rsync | NSE + siguientes pasos. |
| Elasticsearch / CouchDB / Memcached | Acceso sin autenticación. |
| AJP / RMI / MongoDB / Telnet / TFTP / NTP | Siguientes pasos de explotación / NSE. |
| Cassandra / distccd / SIP-VoIP | Cassandra (9042/9160, credenciales por defecto `cassandra`/`cassandra`); distccd (3632, CVE-2004-2687 RCE sin auth, PoC); SIP/VoIP (5060/5061, enum de extensiones con `svwar`/`svmap`, credenciales PBX por defecto). |
| Finger / IPP-CUPS / X11 / git daemon | Usuarios sin auth (`finger`) / versión CUPS (cadena CVE-2024-47176) / display abierto `xhost +` (screenshot-keylogging) / repos exportados clonables sin auth. |

Detalle: [Qué hace en cada protocolo](protocolos.md).

## Fase 5b · Exploits conocidos (`searchsploit`, OFFLINE)

Por cada `product`+`version` que detectó nmap, consulta la base local de exploit-db (no descarga ni ejecuta nada). Busca del término más específico al más laxo (`OpenSSH 8.2p1` → `OpenSSH 8.2`; `Apache httpd 2.4.29` → `Apache 2.4.29`). A cada exploit le asigna una **criticidad estimada** (CRÍTICA/ALTA/MEDIA/BAJA) por heurística del **tipo** (`remote`→crítica si hay ejecución de código, `local`/privesc→alta, `dos`→baja) y palabras clave del título — **no es un CVSS oficial**, solo sirve para priorizar.

Exploits y servicios se ordenan por criticidad, el hallazgo global del servicio hereda la peor, y el match por versión es ruidoso → **verifica cada `EDB-ID` a mano** con `searchsploit -x EDB-ID`.

## Fase 5b-bis · CVEs conocidos vía NVD (`--cve`, opt-in)

El mismo conjunto de producto+versión que 5b, pero consulta la API pública de NVD en vez de la copia local de exploit-db: también trae CVEs **sin exploit público**, y **severidad CVSS oficial** en vez de una estimación. Los datos de CPE del propio CVE dicen si la versión detectada cae **dentro** del rango vulnerable (`en rango`) o fuera (`fuera de rango`, se descarta del listado — confirmado que no aplica); sin versión acotada en esos datos es `sin verificar`. Los que CISA tiene en su catálogo de vulnerabilidades usadas en ataques reales (KEV) salen marcados **`YA EXPLOTADO`** y los primeros, con una línea «Empieza por…», y pasan a **Quick wins**, a los hallazgos (`alta`) y al resumen final. No cuentan para eso los que solo tumban el servicio (`(DoS)`) ni los que piden estar ya dentro de la máquina (`(local)`). Si el propio servicio dice que es el paquete de una distro (`Apache/2.4.41 (Ubuntu)`), queda en `info`: suelen llevar el parche con el mismo número. Que tu versión esté en el rango no prueba que sea vulnerable: Debian, Ubuntu o Red Hat aplican parches sin cambiar el número.

Se busca por el identificador del producto (CPE) que da nmap; si no lo da o NVD no lo conoce, por el nombre, y ahí se escapan CVEs. OFF por defecto: red real contra un tercero, con rate-limit (5 peticiones/30s, 50 con `--nvd-key`).

## Fase 5c · Credenciales por defecto (VERIFICADAS)

Por cada servicio prueba **solo** las credenciales de fábrica/instalación conocidas y **confirma el acceso** con una operación mínima de solo lectura para **descartar falsos positivos**: no se queda en "conectó", ejecuta `SELECT 1` (MySQL/PostgreSQL), `PING` (Redis), `chassis status` (IPMI), la carga real del *Manager* (Tomcat), un *varbind* real (SNMP) o la marca `[+]`/`(Pwn3d!)` de `nxc`.

**Lista corta y curada por servicio, un intento por par, un solo objetivo → NO es fuerza bruta** (hydra/medusa con diccionarios se deja como sugerencia manual). Cubre **FTP, SSH, SMB, WinRM, RDP, LDAP, WMI, VNC** (`nxc`), **MySQL** (`mysql`), **PostgreSQL** (`psql`), **MSSQL** (`nxc`), **Redis** (`redis-cli`), **SNMP** (community strings, `snmpwalk`), **Oracle** (`odat`), **IPMI** (`ipmitool`) y **Tomcat Manager** (stdlib, HTTP Basic); **MongoDB** y **Telnet** como sugerencia.

Las contraseñas se pasan por entorno (`MYSQL_PWD`/`PGPASSWORD`/`REDISCLI_AUTH`/`IPMI_PASSWORD`), no en la línea de comandos. Con **`--default-creds`** (alias `--creds`) es la **única** fase que corre; **`--no-creds`** la desactiva (incompatible con `--default-creds`).

En **Oracle** el descubrimiento del SID (`odat sidguesser`) corre siempre, pero probar las cuentas/contraseñas por defecto con `odat passwordguesser` (la lista ENTERA de odat, ~550 por SID, hasta 3 SIDs) es **opt-in** con **`--odat-brute`** — por ruido y tiempo (hasta 500 s/SID), no por ser menos "de fábrica". Sin `--odat-brute` queda el comando sugerido, marcado como NO probado.

## Fase 5d · Credenciales aportadas (reutilización)

Con `--user`/`--pass`, `--user-list`/`-U` + `--pass-list`/`-P`, o `--creds-file` (fichero `usuario:contraseña`, una por línea), reutiliza el/los par(es) contra **TODOS** los servicios detectados con `nxc`. **Una credencial válida por SMB/LDAP no se queda en "login OK": a continuación palantir enumera el dominio CON esa credencial** — SMB: `--shares` (+ botín de contenido por defecto; `--spider` es el fallback heredado), `--users`/`--pass-pol`/`--rid-brute` y **`--loggedon-users`** y, si es DC, **GPP cpassword en SYSVOL** y **noPac**; LDAP: `--users`/`--groups`/`--pass-pol`/`--admin-count`/delegación (y, si es DC, la **membresía de `Domain Admins`/`Enterprise Admins`**), **MachineAccountQuota**, **trusts de dominio/bosque**, **`-M get-desc-users`**, **LAPS**, **DCSync-rights** (krbtgt solo con `--no-oscp-safe`), **adidnsdump** (+ nombres DNS ocultos), **zonas DNS con dynamic update sin firmar** (`-M dns-nonsecure`) y **servidor de sincronización con Entra ID / Azure AD Connect** (`-M entra-id`) y, el premio gordo, **AS-REP roasting** (`impacket-GetNPUsers ... -request`) y **Kerberoasting** (`impacket-GetUserSPNs ... -request`) — ambos consultan el DC directamente por TODAS las cuentas vulnerables, sin depender de una wordlist, y vuelcan a fichero los hashes crackeables con hashcat — y, si hay `certipy` instalado y el dominio ya resuelto, `certipy find -vulnerable` (AD CS), y la consulta de **objetos eliminados de AD** (`-M tombstone`, solo lectura; restaurarlos escribe en AD y queda como paso manual).

Con **`--hash`/`-H`** es **pass-the-hash** (hash NTLM en vez de contraseña), aplicable al login, a la enumeración y al volcado. **`-U`/`-P` cruzan las dos listas** (todas las combinaciones usuario×contraseña) — a partir de cierto tamaño eso ya es password spraying de verdad, así que con un único objetivo palantir intenta primero ver si HAY política de bloqueo de verdad y luego pide confirmar antes de arrancar.

**Si el DC tiene NTLM restringido**, `nxc` rechaza una credencial CORRECTA con `STATUS_NOT_SUPPORTED`. palantir reconoce ese fallo y lo arregla en el mismo run, sin preguntar: escribe `/etc/krb5.conf` en **tu** máquina (si ya tenía contenido, deja copia en `/etc/krb5.conf.palantir-bak.<fecha>-<hora>`; necesita `sudo` en caché) y reintenta la **misma** credencial con `-k`. Si autentica, el resto de la enumeración de esa credencial sigue por Kerberos. Si no puede, deja como paso manual el contenido del fichero y el comando exacto.

Confirmado un combo grande, el **brute de listas lo hace `hydra`** en **SSH/FTP/SMB** (bastante más rápido que `nxc` y sin el bug de `paramiko` que `nxc` arrastra por SSH); para el resto, para pass-the-hash o si `hydra` no está instalado, cae a `nxc` en bloque (`--continue-on-success`). Los aciertos SMB de `hydra` se confirman con `nxc`, y si `hydra` avisa de que el servidor acepta cualquier credencial (un Samba que manda a todos a guest), se repite con `nxc`. Si SSH solo admite clave pública, palantir lo dice en vez de insistir. **`--no-bruteforce`** reduce el cruce de N×M a N pares emparejando línea a línea.

La contraseña (o el hash) sale **en claro** en el informe y en `commands.log`, para copiar y pegar; `--hide-secrets` la tapa. A `nxc` la contraseña se le pasa por fichero, no por el argv (el hash de `-H` sí va en el argv: `nxc` no admite otra cosa). Si la cuenta es **local** en un equipo unido a dominio, añade `--local-auth`. **Si alguna de estas credenciales da `(Pwn3d!)` por SMB** (admin confirmado), palantir por defecto **no vuelca nada**: deja el hallazgo y los comandos (`nxc smb --sam`, `--lsa`, `-M lsassy`). Con `--no-oscp-safe` los encadena automáticamente con esa misma credencial (más `-M iis` y los lotes de botín/postura): hashes NTLM de cuentas locales, claves DPAPI y credenciales de servicio en texto claro guardadas en LSA.

**AD CS (`certipy`):** con una credencial de dominio válida por LDAP **y** el dominio AD ya resuelto, palantir lanza `certipy find -vulnerable` — de SOLO LECTURA. Si marca algún **ESC1-16**, hallazgo CRÍTICO con los pasos **manuales** de ese ESC (un `certipy req` directo solo en ESC1/ESC6/ESC13) — nunca encadenados solos. **Bases de datos (MSSQL/MySQL/PostgreSQL):** con una credencial aportada válida, lista las bases de datos y sus tablas (solo lectura); en MSSQL además impersonación/linked servers/sysadmin. MySQL/PostgreSQL no van por `nxc` (MySQL no es protocolo suyo; PostgreSQL usa el cliente `psql` como vía principal y `nxc psql` —protocolo nuevo de NetExec 1.6.0— solo como alternativa si falta el cliente, tanto para credenciales por defecto/aportadas como para listar bases/tablas); solo aceptan pares explícitos `--user`/`--pass`/`--creds-file`. MSSQL sí va por `nxc`.

**Telnet/POP3/IMAP/Redis/SNMP/SMTP (vía `brutespray`):** los únicos protocolos de la Fase 5d sin módulo `nxc` propio ni cliente CLI de base de datos — antes `--user`/`--pass`/`--creds-file` y `--user-list`/`--pass-list` los ignoraban en silencio si `brutespray` no estaba instalado; si lo está, los prueba (usuario/contraseña siempre por fichero `0600`, nunca en el argv).

Dos comportamientos reales de `brutespray` confirmados corriéndolo de verdad contra un servidor real, no asumidos de su documentación: en **SNMP** el community string solo se prueba bien en el campo *usuario* del par (el campo *contraseña* lo pasa por MD5 antes), así que cada candidato que llega a palantir (venga de `--user`/`--user-list` o de `--pass`/`--pass-list`) se prueba como usuario; en **Redis** solo autentica bien en modo **cruzado** (`-u`/`-p`) — el modo de pares explícitos (`-C`) manda un `AUTH usuario contraseña` de dos argumentos (estilo ACL de Redis 6+) que falla contra un `requirepass` normal aunque la contraseña sea correcta, así que Redis siempre va por cruce, venga la credencial de donde venga.

Por separado, si hay 2 o más servicios de los que `brutespray` sabe atacar abiertos en el mismo objetivo, palantir sugiere una sola pasada de `brutespray` contra el `.gnmap` que nmap ya guardó en vez de ir servicio a servicio con `hydra`, y también lo sugiere como alternativa con mejor pacing (`-spray`) cuando un `-U`/`-P` ya es spraying real.

Nada de esto toca el camino de `nxc`/`hydra` que ya funcionaba — es cobertura añadida, y que `brutespray` no esté instalado nunca bloquea el resto. **RETROALIMENTACIÓN (sin cabos sueltos):** al terminar la Fase 5d, cada credencial que palantir ha descubierto se **reprueba contra el resto de servicios** detectados y, si abre uno nuevo por SMB/LDAP, se enumera con ella. Acotado: 3 rondas, 20 credenciales, **1 intento por par y protocolo** (nunca un spray), deduplicado.

## Fase 6 · Fuzzing web (ffuf)

Directorios/ficheros con **extensiones deducidas del servidor** (IIS→`asp,aspx,…`; PHP→`php`; Tomcat→`jsp`; Apache→`cgi,php`). `-ac -ic -maxtime`. Wordlists por `--profile` o `-w`. Si el objetivo tiene **varios puertos web**, se fuzzean **en paralelo** (hasta 4 a la vez); con `--stealth`, con `--tunnel` o con un solo puerto, de uno en uno.

**Retroalimentación en vivo:** ffuf corre con `-json` y palantir lee su salida sobre la marcha, así que cada ruta que aparece entra en `report.html`/`report.md`/`findings.json` en segundos (refresco limitado a ~1 cada 5 s) y una línea de progreso muestra las rutas más nuevas; un `Ctrl-C` en pleno fuzzing **conserva todo lo hallado** (solo corta el fuzzing de directorios; un 2º `Ctrl-C` aborta el run entero).

**Seguimiento CGI (HTB Shocker):** la recursión de ffuf solo desciende ante un redirect, así que un `403 /cgi-bin/` se encuentra pero no se entra, y la lista de extensiones de Apache no trae `.sh`. Si el barrido raíz descubre un directorio CGI (`cgi-bin`, `cgi`…), palantir fuzzea **dentro** (lista CGI corta ∪ `dirb/common.txt`, extensiones `.sh,.pl,.cgi,.py`) y convierte cada script en hallazgo — `.sh` → **[alta] candidato a Shellshock (CVE-2014-6271)** — con comandos para hacer a mano (`curl`, la sonda `User-Agent: () { :; }; …` vía `/bin/bash -c "id"` y `nmap --script http-shellshock --script-args uri=…`); palantir nunca lanza el exploit.

**Escáneres opt-in en segundo plano (Fase 5e):** `nikto` y el escáner de CMS arrancan sobre la raíz de cada web en cuanto se conoce su fingerprint, lo primero de la Fase 5, y corren mientras siguen los demás protocolos, las credenciales, `ffuf` y los vhosts. `nuclei` y `katana` arrancan cuando `ffuf` termina **ese** puerto, de una sola pasada sobre la raíz y los directorios/rutas interesantes que haya encontrado (antes no: encima de `ffuf`, un servidor con límite de conexiones les hacía perder hallazgos). Van hasta 3 a la vez por objetivo, más los `nikto`, que solo usan una conexión. Antes del informe final se espera por ellos.

- **Síguelos en vivo** desde otra terminal: `tail -F <outdir>/<ip>/web/*.log` (`nikto_80.log`, `nuclei_80.log`, `katana_80.log`…). Lo que encuentran entra también en el informe en vivo, y una línea por minuto dice qué sigue en marcha. Si el crawl con navegador falla, el estático de respaldo va aparte, en `katana_80_estatico.log`, y palantir lo anuncia al lanzarlo.
- **`Ctrl-C`:** durante `ffuf` corta solo `ffuf`. Cuando palantir ya solo espera a los escáneres, los corta, conserva lo que llevaran y sigue con el informe; otro `Ctrl-C` aborta el run. En cualquier otra fase, aborta. `Ctrl-Z` los pausa junto con palantir y `fg` los reanuda.
- **A medias no es limpio:** un escáner cortado por tiempo o con `Ctrl-C` sale como **PARCIAL** en su hallazgo y en la sección de cobertura, y uno que falló, o que salió sin dar señales de haber hecho su trabajo, dice que no se pudo comprobar. palantir mira si la web contesta antes y después de cada escáner (y cada 30 s mientras corren varios): si deja de hacerlo, o empieza a dar 429/502/503/504, lo de ese escáner es **PARCIAL**, y `--resume` lo repite.
- **De uno en uno, tras `ffuf`,** con `--web-sequential`, `--stealth` o `--tunnel`.
- **LFI en el crawl:** si `--crawl` ve un parámetro tipo `index.php?referer=` dentro de un `.js` (que katana no visita como URL por sí solo), se lista como **candidato**. **`--lfi`** (opt-in) lo PRUEBA de verdad — envía `?param=/etc/passwd` y, si lo confirma con la firma REAL de `/etc/passwd`, lee `php.ini` por `php://filter` y clasifica la rama de RCE. Es el único sondeo del crawl que manda un payload de explotación; sin `--lfi` queda como candidato **NO comprobado** con el `curl` listo — ver [examen](examen.md).

## Fase 7 · Vhost / subdominios

`ffuf -H "Host: FUZZ.dominio" -ac`. El **dominio se autodescubre** de los certificados / redirecciones / SMB enumerados; se puede forzar con `--vhost`. Si la Fase 5 sacó subdominios de `crt.sh` para ese dominio, se confirman **primero** antes del diccionario grande. Con **`--vhost-names LISTA`** se salta el fuzzing por diccionario entero y va derecho a confirmarse.

**Cualquier vhost confirmado** se **fingerprinta automáticamente** aparte con `whatweb --header "Host: <vhost>"`. Contra un **catch-all puro**, se mide el tamaño del comodín y se reintenta con `-fs <len>`.

## Fase 7b · Fuzzing de directorios por vhost

Por cada vhost confirmado se fuzzea además su **árbol de directorios** mandando `Host: <vhost>` por cabecera contra la IP. Con un tope: si el fuzzing descubre **más de 6 vhosts**, no se fuzzean los directorios de ninguno de ellos. Los que ya diste con `--vhost-names` van siempre, hasta 6.

## Fase 8 · Informes

Además de la salida ANSI en pantalla (enmarcada en cajas por contexto, todas al mismo ancho), la caja **★ Quick wins** (doble, roja) al final reúne lo más accionable con el comando exacto y, para las categorías más comunes, un **💡 tip** debajo; y el **resumen final por objetivo** va en una caja con borde en degradado:

### Informe PRELIMINAR (antes del fuzzing)

En cuanto terminan escaneo, footprint y searchsploit, y **antes** de arrancar el fuzzing web/vhost, se vuelcan ya `report.html`/`report.md`/`findings.json`. El HTML preliminar lleva un banner y se **auto-recarga cada 60 s**, y **va creciendo** con cada ruta/puerto/vhost que el fuzzing encuentra (en vivo, con ffuf aún corriendo); el informe final lo sustituye al terminar.

Ese informe final se escribe **siempre**, aunque interrumpas con `Ctrl-C` o falle un comando del fuzzing — nunca te quedas sin informe.

### `report.html`

Informe autocontenido (sin CDNs), tema ámbar oscuro, con **Quick wins** arriba, una **barra lateral** con índice y severidad (menú en el móvil), **desplegables** (`<details>` nativos) **agrupados por protocolo real**, tarjetas de resumen, **hallazgos ordenados por severidad** con una **tira de recuento por severidad**, **botón de copiar** en cada comando (los comandos van aparte de las notas, y «Copiar comandos» solo copia los ejecutables), filtro de texto y botones expandir/colapsar.

### `report.md`

El mismo informe en **Markdown**, para pegar directamente en las notas/writeups CPTS.

### `findings.json`

Todo el resultado en JSON máquina-legible (puertos, scripts NSE, footprints, hallazgos —cada uno con `sev` y un nivel de `confidence`—, el desglose de exposición `posture`, el mapa `mitre` de ATT&CK, dominios, web) para reproceso o para volcarlo al informe de pentest.

### Scoring y transparencia

Cada hallazgo lleva una **severidad** y, de forma ortogonal, un nivel de **confianza** (`confirmado` / `inferido` / `heurístico`: no cuánto daño, sino cuánta certeza hay — observado de primera mano, deducido, o un match por patrón que aún hay que validar a mano), mostrado como chip en el HTML, columna `Conf.` en el Markdown y campo `confidence` en el JSON.

El informe calcula además una **puntuación de exposición (0–100)** a partir de señales detectadas (heurística de triaje transparente, NO compromiso confirmado), imprime el **CVSS v3.1** base junto a cada CVE con vector oficial del NVD conocido (el único número verificable — nada se inventa), un apéndice **MITRE ATT&CK** (mapeo por patrón) y un apéndice de **metodología de severidad** que publica cómo se deriva todo lo anterior.

### Ledger de cobertura («ausente ≠ limpio»)

Una sección final que lista, explícitamente, **qué NO se comprobó y por qué** (fase opt-in desactivada, barrido omitido, sin credencial): crawling con katana, fuzzing con ffuf, nikto, escáner CMS dedicado, nuclei, el barrido UDP y el camino autenticado — para que un informe con pocos hallazgos deje de leerse como «el objetivo está limpio».

### Reasoner de caminos de ataque AD

Cuando los abusos de AD que palantir ya detecta se alinean (DCSync, Zerologon —solo comprobado con `--no-oscp-safe`—, noPac, AD CS ESC1-16, ACLs abusables sobre grupos/cuentas privilegiadas, membresía de grupos privilegiados, delegación, relay reflexivo, credenciales MSOL/AADConnect, AS-REP roasting), construye un grafo dirigido en memoria `(foothold) -[abuso]-> (objetivo)` y corre un Dijkstra a mano (sin neo4j, sin BloodHound) hasta la cadena más corta y fiable a Domain Admin/krbtgt desde tu foothold actual (anónimo, o autenticado en cuanto aportas una credencial de dominio).

El camino se muestra tanto como cadena numerada de recomendaciones (paso 1→2→3, cada uno con su comando exacto) como diagrama **Mermaid** en `report.md` (se renderiza nativamente en GitHub/VS Code; en otros visores queda como bloque de código inerte). Recommend-only como todo lo demás — propone la cadena y el comando, nunca lo ejecuta — y si solo hay abusos AD sueltos sin cadena completa desde el foothold actual, lo dice honestamente en vez de quedarse callado.

### Matching de versión → CVE

(`_banner_cves`). Las versiones/banners que palantir ya captura (`-sV`, banners de bienvenida FTP/SMTP/SSH, whatweb, OIDs de software instalado por SNMP) se cruzan contra una tabla curada producto+versión → CVE: ProFTPD mod_copy, CoreFTP <727, OpenSMTPD ≤6.6.2, RDP BlueKeep, SMBGhost, PRTG <18.2.39, ColdFusion 8, OpenSSH <7.8 userenum, vsftpd 2.3.4 backdoor, Apache CGI Shellshock — cada uno con su paso siguiente listo para copiar-pegar. Un CVE con vector NVD conocido lleva además el CVSS v3.1 verificable descrito arriba.

> Historial de cambios en [`CHANGELOG.md`](../../CHANGELOG.md).
