# Flags

[← Volver al README](../../README.es.md)

## Objetivos

| Flag | Qué hace |
|---|---|
| `target` | IP, CIDR (`10.10.10.0/24`), rango (`10.10.10.1-20`), hostname, o varios separados por coma (por espacio solo entre comillas: `'10.10.10.5 10.10.10.6'`). |
| `--targets FICHERO` | Fichero con objetivos (uno por línea; `#` comenta). |
| `--add-hosts` / `--no-add-hosts` | Añadir (sin preguntar / nunca) los dominios descubiertos a `/etc/hosts`. Por defecto, pregunta. Los que apuntan a otra máquina no se añaden. |
| `--no-sweep` | Desactiva la **Fase 0** (ping-sweep previo en CIDR/rangos). **ON por defecto salvo con `--tunnel`**. |
| `--jobs N` / `-j` | Objetivos a escanear **en paralelo** (def. `1`). [más](#--jobs) |

## Escaneo

| Flag | Qué hace |
|---|---|
| `--top` | Solo top-1000 puertos en la fase 1 (más rápido). |
| `--aggressive` / `--no-aggressive` | 2º nmap con scripts `vuln`/backdoor (solo de detección; ver `--no-oscp-safe`) **y** footprint profundo. **ON por defecto**. |
| `--no-oscp-safe` | Desactiva el modo **OSCP-safe** (activo por defecto) y vuelve a hacer automáticamente: el volcado de credenciales tras un `(Pwn3d!)` por SMB (`--sam`, `--lsa`, `-M lsassy`, `-M iis` y los lotes de botín/postura); el DCSync de `krbtgt`; los NSE que explotan (`http-shellshock`, `http-vuln-cve2017-5638`, `http-put`, `ftp-vsftpd-backdoor`, `ftp-proftpd-backdoor`, `ssl-heartbleed`); la comprobación de Zerologon; y la escritura de prueba de `nxc smb --shares` (NetExec 1.5.x). Ver [examen](examen.md). |
| `--udp` / `--no-udp` | Barrido UDP de los puertos clave. **ON por defecto si root**. |
| `--stealth` | nmap `-T2 -f`; ffuf con menos hilos, delay y UA normal. Mucho más lento. |
| `--source-port PUERTO` | Puerto de origen para nmap y el banner grabbing. |
| `--tcp-connect` (`--connect`) | Fuerza connect scan (`-sT`) aunque haya root. |
| `--tunnel` (`--pivoting`, `--pivot`) | Escaneo apto para **pivoting/túnel**. Ver [Pivoteo / túneles](pivoting.md). |
| `--resume` | Reutiliza los XML de nmap, el fuzzing de directorios que ya terminó y, si los puertos/servicios no cambiaron, el footprint/searchsploit/credenciales por defecto del `findings.json` anterior. Las credenciales aportadas se prueban siempre. [más](#--resume) |
| `--port PUERTOS` | Restringe TODO el escaneo a estos puertos en vez de `-p-`/`--top-ports`. |
| `--min-rate N` | Paquetes/segundo mínimos de nmap (def. `5000`). **Se ignora con `--stealth` y con `--tunnel`**. |
| `--no-scripts` / `--no-banner` / `--no-footprint` / `--no-searchsploit` / `--no-fuzz` / `--no-html` | Salta esa fase. `--no-html` quita todos los informes, no solo el HTML: `report.html`, `report.md`, `findings.json` y el índice de objetivos — así que un `--resume` posterior no tiene `findings.json` del que reutilizar fases. |

## Web

| Flag | Qué hace |
|---|---|
| `--proxy URL` | Proxy para ffuf (`http://host:puerto` o `socks5://host:puerto`). |
| `--profile quick\|medium\|big` | Set de wordlists (def. `big`, usa varias; `medium` pone una sola, más rápida). Los tres suman además `dirb/big.txt`, salvo con `--no-big-wordlist`. |
| `-w L [L …]` / `--wordlist` | Wordlists explícitas (gana al `--profile`). |
| `--no-big-wordlist` | No añadas `dirb/big.txt` a la(s) wordlist(s) elegida(s). |
| `--fuzz-budget MIN` | Presupuesto TOTAL de ffuf por puerto web, en minutos (mín. 1). Por defecto 3 listas al tope de su `-maxtime`: 30 min normal · 60 min con `--tunnel` · 90 min con `--stealth`. [más](#--fuzz-budget) |
| `--ext .php,.txt` | Fuerza extensiones (si no, se deducen del servidor). |
| `--vhost DOMINIO` | Fuerza vhost fuzzing **y** AXFR DNS/WHOIS/crt.sh (si no, el dominio se autodescubre). Con `--vhost-names` queda solo para AXFR/WHOIS. |
| `--vhost-names LISTA` | Vhosts YA CONOCIDOS, separados por coma (p. ej. `app.x.local,dev.x.local`). Se salta el fuzzing por diccionario de la Fase 7 y va directo a confirmarlos. |
| `--vhost-wordlist FICHERO` | Wordlist de subdominios para el vhost fuzzing (Fase 7) y para el fuzzing de subdominios por DNS (Fase 5). Def.: la de seclists. |
| `--no-vhost-fuzz` | Salta el fuzzing de **nombres**: los vhosts (Fase 7) y los subdominios por DNS (Fase 5). Mantiene la Fase 6 (directorios). Para scopes de bug bounty donde los hostnames están tasados. |
| `--nikto` / `--cms-scan` / `--crawl` / `--nuclei` | Escáneres web lentos, opt-in. Corren **en segundo plano** mientras sigue el resto (Fase 5e); `--nuclei` y `--crawl`, cuando ffuf acaba en ese puerto, también sobre los directorios que descubrió. Ninguno prueba contraseñas por defecto: eso queda sugerido. Las plantillas OAST de `nuclei` contactan con los servidores `interactsh` de ProjectDiscovery. [más sobre nuclei](#--nuclei) |
| `--web-sequential` | Los cuatro de uno en uno y **después** del fuzzing, en vez de hasta 3 a la vez en segundo plano. Para un objetivo frágil. Con `--stealth` y `--tunnel` ya es así. [más](#--web-sequential) |
| `--lfi` | **Opt-in.** Prueba de verdad los candidatos a **LFI/path-traversal** que `--crawl` ve dentro de un `.js` (p. ej. `index.php?referer=`): envía `?param=/etc/passwd` y, si lo confirma con la firma REAL de `/etc/passwd`, lee `php.ini` por `php://filter` y clasifica la rama de RCE. Es el **único** sondeo del crawl que manda un payload de explotación (el resto es solo lectura) — OFF por defecto para que palantir siga siendo OSCP-safe. Sin `--lfi` los parámetros salen como **candidato NO comprobado** con el `curl` listo. Necesita `--crawl`. |

## Credenciales

| Flag | Qué hace |
|---|---|
| `--user USER` / `-u` | Fase 5d: usuario a reutilizar contra todos los servicios. |
| `--pass PASS` / `-p` | Fase 5d: contraseña para `--user`. |
| `--hash NTLM` / `-H` | Fase 5d: **pass-the-hash**. Incompatible con `--pass`/`--pass-list`/`--creds-file`. [más](#--hash) |
| `--user-list FICHERO` / `-U` | Fase 5d: fichero con un usuario por línea. Con `-P` a la vez, **cruza** las dos listas. |
| `--pass-list FICHERO` / `-P` | Fase 5d: fichero con una contraseña por línea. |
| `--no-bruteforce` | Con `-U` **y** `-P`: empareja línea a línea en vez de cruzar. |
| `--creds-file FICHERO` | Fase 5d: fichero `usuario:contraseña` — pares explícitos, sin cruzar. |
| `--local-auth` | Fase 5d: añade `--local-auth` a `nxc` (cuenta local en un objetivo unido a dominio). [más](#--local-auth) |
| `--hide-secrets` / `--hide-passwords` | Enmascara con `***` la contraseña/hash que **aportaste tú** en las vistas previas de comando del informe (terminal + HTML/MD/JSON). Por defecto se muestra en claro, para copiar y pegar; úsalo si el informe se va a compartir. Las credenciales válidas que palantir **descubre** siguen saliendo en claro: son botín, no tu entrada. |
| `--default-creds` (`--creds`) | **Solo** credenciales por defecto. Incompatible con `--no-creds`. Lo que pidas de forma explícita se sigue ejecutando además: las credenciales de `-u/-p/-H/-U/-P` (Fase 5d), `--cve` y `--spray`. |
| `--no-creds` | No probar credenciales por defecto. |
| `--odat-brute` | **Opt-in.** Oracle (Fase 5c): prueba las cuentas/contraseñas por defecto con `odat passwordguesser` contra cada SID descubierto (la lista entera de odat, ~550 cuentas por SID, hasta 3 SIDs). OFF por defecto: aunque son credenciales de fábrica, es mucho más ruidoso/lento (hasta 500 s/SID) que el resto de la Fase 5c. El **descubrimiento del SID** (`odat sidguesser`) sí corre siempre; sin `--odat-brute` queda el comando sugerido, marcado como NO probado. Con `--resume` fuerza rehacer la Fase 5c. |

## SMB y Active Directory

| Flag | Qué hace |
|---|---|
| `-D DOMINIO` / `--domain` | Alias de `--vhost` pensado para boxes de solo-DNS/AD: fija el dominio para el AXFR del apex + brute de subzonas, WHOIS y crt.sh (y el vhost fuzzing si hay web). [más](#-d) |
| `--snmp-wordlist FICHERO` | Wordlist de community strings para el brute SNMP con `onesixtyone` (activo por defecto; no corre con `--no-aggressive`). Def.: la de seclists. |
| `--userenum-wordlist FICHERO` | Wordlist de usuarios para el `kerbrute userenum` de la Fase 5 (**no bloquea cuentas**). [más](#--userenum-wordlist) |
| `--no-userenum` | No ejecutar el `kerbrute userenum` automático. |
| `--spray PASS` | **Password spraying AUTOMÁTICO** contra los usuarios AD descubiertos en vivo; no hace falta `-u`. Admite varias contraseñas separadas por coma. Solo contra un **DC con dominio resuelto**. Paso **activo**: puede bloquear cuentas — `--safe` aborta en cuanto detecta un bloqueo. Lo rociado queda en `spray_history.json` y `--resume` no lo repite; los aciertos se reutilizan en los demás protocolos. [más](#--spray) |
| `--loot [MB]` | **Botín de shares SMB — ACTIVO por defecto**: descarga (solo lectura) cada fichero bajo un cap de tamaño de los shares legibles a `<salida>/loot/<share>/` y hace grep LOCAL **dentro** de ellos, y lo encontrado va a una sección propia del informe, **"🗂️ Botín de shares SMB"** (HTML, Markdown y findings.json). [más](#--loot) |
| `--no-loot` | Desactiva el botín de shares (no descarga ni greppea el *contenido*). Para recon rápido o si no quieres el tráfico/disco de las descargas. Con `--no-loot` puedes activar el antiguo spider de contenido de nxc con `--spider`. |
| `--spider` | *(Heredado — requiere `--no-loot`.)* SMB: spidering de **contenido** de los shares legibles vía nxc (`--spider SHARE --content`). El botín por defecto ya lee dentro de los ficheros y con más detalle; este es el método antiguo de nxc, por si quieres su salida. Se ignora (con un aviso) si el botín está activo. |
| `--pattern PATRON` | Patrón(es) para `--spider` (`nxc --pattern`), separados por coma. Si no lo das, `--spider` busca un regex de secretos por defecto. Dar `--pattern` implica `--spider` (y, como `--spider`, requiere `--no-loot`). |

## Exploits y CVE

| Flag | Qué hace |
|---|---|
| `--cve` | Fase 5b-bis: por cada producto+versión que nmap detectó, consulta la API pública de NVD por CVEs conocidos — complementa `searchsploit` (offline, solo exploits con PoC público) con CVEs sin exploit público y **severidad CVSS oficial** (no una estimación por título), y dice si la versión detectada cae **dentro** del rango vulnerable según los datos de CPE del propio CVE (`en rango` / `fuera de rango` / `sin verificar` si NVD no acotó versión). Los que ya se usan en ataques reales (catálogo KEV de CISA) salen marcados, los primeros y en Quick wins. OFF por defecto: red real contra un tercero y su rate-limit (5 peticiones/30s sin `--nvd-key`). [más](#--cve) |
| `--nvd-key APIKEY` | Clave de API de NVD gratuita (nvd.nist.gov/developers/request-an-api-key) — con `--cve`, sube el rate-limit de 5 a 50 peticiones/30s. Sin ella `--cve` funciona igual, solo más despacio en un objetivo con muchos servicios distintos. |

## Herramientas e informes

| Flag | Qué hace |
|---|---|
| `--install-missing` | Instala lo que falte sin preguntar. **Sin objetivo**, actúa de instalador. [más](#--install-missing) |
| `--check-tools` | Solo lista qué falta y cómo instalarlo — no instala, no escanea. |
| `--no-preflight` | No preguntar ni instalar al arrancar: lista las herramientas que faltan y sigue. |
| `-o DIR` / `--outdir DIR` | Carpeta base de resultados (def. `~/htb`). |
| `-v` / `--verbose` | Eco en vivo de cada comando crudo y su salida cruda según se ejecuta, saltándose el resumen bonito (y el silencio de `--jobs`/listas grandes). Para diagnosticar un run que parece colgado o vacío. |
| `--selftest` | Ejecuta las pruebas internas y sale. |
| `-h` / `--help` | `-h`: resumen, una línea por opción. `--help`: cada opción con todo su detalle, más ejemplos. |
| `-V` / `--version` | Muestra la versión y sale. |

## Sin escanear

| Flag | Qué hace |
|---|---|
| `--winpeas FICHERO` | Offline, post-foothold: distila un volcado guardado de winPEAS (o pegas directos de `whoami /priv`, `whoami /groups`, `reg query`, `sc qc`) en los vectores de privesc Windows y sale. [más](#--winpeas) |
| `--linpeas FICHERO` | Hermano Linux: distila un volcado de linPEAS (o pegas de `sudo -l`, `id`, `getcap -r /`, el `ls -l` de SUID) y sale. [más](#--linpeas) |
| `--diff ANTERIOR NUEVO` | Compara dos escaneos y muestra QUÉ CAMBIÓ — puertos/servicios que aparecieron, se cerraron o cambiaron de versión; hallazgos nuevos, resueltos o con severidad distinta; y el delta de exposición — y sale, sin escanear nada. [más](#--diff) |

## Opciones con más detalle

### --jobs

Objetivos a escanear **en paralelo** (def. `1` = secuencial), para un `/24` o una lista larga. Cada objetivo va en su hilo, con su `report.html` y su `commands.log`, las líneas etiquetadas con `[ip]` y sin preguntas interactivas. La salida en vivo de nmap/ffuf de varios objetivos se entremezcla. **No lo combines con `--tunnel`**: satura el túnel compartido y se pierden puertos (palantir avisa).

### --resume

Reutiliza los XML de nmap ya existentes, el fuzzing de **directorios** que terminó (mismo puerto y wordlist; una lista a medias se relanza) y, si los puertos/servicios no cambiaron, el footprint/searchsploit/credenciales por defecto del `findings.json` anterior. Las credenciales aportadas (`-u/-p/-H/-U/-P`) se prueban siempre. Dos cosas que **no** reutiliza: el vhost fuzzing (la Fase 7 se repite salvo `--no-fuzz`/`--no-vhost-fuzz`) y el footprint cuando añades `--nikto`/`--nuclei`/`--cms-scan`/`--crawl` (necesitan un `whatweb` recién hecho, así que se repite todo el footprint de la Fase 5). De esos escáneres, el que terminó con el mismo comando **sí** se reutiliza; el que quedó a medias, o cambió de comando, se repite, y lo de los que no pidas esta vez se conserva. Un run sin `--resume`, o con otros puertos, no aprovecha nada de lo anterior.

### --web-sequential

`nikto`, `nuclei`, el escáner de CMS y `katana` son lo que más tarda, y casi todo ese tiempo es esperar al objetivo. Por defecto corren en segundo plano mientras sigue el resto, hasta **3 a la vez por objetivo** (6 en total con `--jobs`) sin contar `nikto`, que solo usa una conexión. Con este flag van de uno en uno y después del fuzzing.

Si la web deja de contestar o se satura (429/502/503/504), palantir marca esos escáneres como PARCIAL y no los da por terminados: repite con `--resume --web-sequential`.

### --fuzz-budget

Presupuesto TOTAL de ffuf por puerto web, en minutos (mín. 1). Por defecto 3 listas al tope de su `-maxtime`: 30 min normal · 60 min con `--tunnel` · 90 min con `--stealth`. Las wordlists por defecto van de PEQUEÑA a grande; cuando el presupuesto se agota las que quedan se omiten y el informe lo avisa (cobertura **PARCIAL**). Una lista cortada por `-maxtime` se marca como parcial: `--resume` ya no la da por completa.

### -D

Alias de `--vhost` pensado para boxes de solo-DNS/AD: fija el dominio para el AXFR del apex + brute de subzonas, WHOIS y crt.sh (y el vhost fuzzing si hay web). Úsalo cuando el enunciado te da el dominio y no hay web/certificado que lo filtre. Con `--vhost` y `-D` a la vez deben coincidir (son el mismo campo).

Dado con `-D`, se usa además como dominio AD en las fases con credencial/Kerberos, por delante del que se descubra en el objetivo (un `--vhost` a secas ahí solo es el último recurso).

### --userenum-wordlist

Wordlist de usuarios para el `kerbrute userenum` de la Fase 5 (enumera usuarios de AD por la pre-autenticación de Kerberos; **nunca bloquea cuentas**). Sin ella, en un DC con dominio conocido usa `jsmith.txt` si está instalada (nombres de empleado realistas, minutos; ver [Requisitos](requisitos.md)) y, si no, una lista **pequeña** de seclists (segundos). Pásale una grande (p. ej. xato-10M) para barrer a fondo: puede tardar hasta 2 h.

### --spray

**Password spraying automático** contra los usuarios de AD que palantir descubre **en vivo** (`kerbrute userenum` + enumeración SMB/LDAP → `ad_users.txt`): prueba **esta** contraseña contra todos con `kerbrute passwordspray --safe`. **No hace falta `-u`**. Para varias contraseñas, sepáralas por coma; si la propia contraseña lleva una, escríbela `\,` (`--spray 'Hola\,2025!'`).

Solo contra un **DC con dominio resuelto**. Es un paso **activo**: una pre-autenticación fallida cuenta como login fallido y **puede bloquear cuentas**. `--safe` aborta en cuanto detecta un bloqueo y palantir avisa antes. La contraseña y los aciertos salen **en claro** en el informe y en `commands.log`, como con `--pass`; `--hide-secrets` tapa la contraseña.

Un acierto es un hallazgo **crítico** y se reutiliza en los demás protocolos. Lo probado queda en `spray_history.json`, así que `--resume` no lo repite.

### --hash

Fase 5d: **pass-the-hash**, un hash NTLM (`NTHASH` o `LMHASH:NTHASH`) en vez de la contraseña (`nxc -H`). Va con `--user`/`-u` (o `--user-list`/`-U`) contra cada servicio NTLM (SMB/WinRM/RDP/WMI/MSSQL/LDAP), y con `--local-auth` si la cuenta es local. Una credencial válida enumera el dominio igual que con `--pass`. Incompatible con `--pass`/`--pass-list`/`--creds-file`.

### --local-auth

Fase 5d: añade `--local-auth` a `nxc` (SMB/WinRM/RDP/WMI/MSSQL/LDAP; **no** SSH/FTP/VNC, que no hacen esa distinción). Hace falta cuando el objetivo **está** en un dominio pero la credencial es de una cuenta **local** de esa máquina: sin él, `nxc` la valida contra el dominio y falla aunque sea buena.

En un Windows **suelto** (sin dominio) no hace falta: ya valida contra la SAM local. También se aplica a los comandos de volcado (SAM/LSA/lsass) que palantir sugiere tras un `(Pwn3d!)`, y al volcado automático si pasas `--no-oscp-safe`.

### --loot

**Botín de shares SMB — ACTIVO por defecto**: descarga (solo lectura) cada fichero bajo un cap de tamaño de los shares legibles a `<salida>/loot/<share>/` y hace grep LOCAL **dentro** de ellos, y lo encontrado va a una sección propia del informe, **"🗂️ Botín de shares SMB"** (HTML, Markdown y findings.json). Baja como mucho 800 ficheros por share; si hay más, el informe dice cuántos se quedaron sin descargar.

Caza asignaciones con valor, claves privadas, `$ANSIBLE_VAULT`, GPP `cpassword`, URLs `esquema://user:pass@`, claves AWS, hashes NTLM/Kerberos, cabeceras `Authorization:` y JWTs — el valor que casó va en el **texto del hallazgo** y solo las recetas reales de cracking se convierten en **comandos** (`ansible2john`+`hashcat -m 16900` para un vault, `ssh -i`/`ssh2john` para una clave, `gpp-decrypt` para un GPP `cpassword`); un hallazgo en claro lleva su valor y no engancha comando.

Marca por nombre los binarios de alto valor (`.kdbx`, `.pfx`, `id_rsa`, `.keytab`, `web.config`…) con su receta. Filtra los logs de instalador/Windows Update. **Este flag solo cambia el cap de tamaño por fichero** (el botín ya va activo): `--loot 10` = 10 MB/fichero, `--loot 0.5` = 512 KB (por defecto 2 MB). Funciona en anónimo y con credencial (`-u/-p/-H`).

### --install-missing

Instala sin preguntar lo que falte: con `apt` lo que está en los repos y, lo que no, con pip/pipx (`certipy`, `creds`, `adidnsdump`, `bloodyAD`) o descargándolo de GitHub (`kerbrute`, `brutespray`, `crt.sh`, `linux-exploit-suggester`, `jsmith.txt`, `awesome-mix-vol1.txt`). Antes de bajar nada dice qué es y de dónde sale.

`mongosh` y `droopescan` se quedan como instalación manual. **Sin objetivo** actúa de instalador: comprueba todo, instala y sale.

### --nuclei

Lanza `nuclei` (ProjectDiscovery) contra cada servicio web: plantillas de CVEs, exposiciones y malas configuraciones, de severidad `low` en adelante. Corre en segundo plano cuando ffuf acaba con ese puerto, sobre la raíz y los directorios que descubrió. Las plantillas de DoS, fuzzing, fuerza bruta y contraseñas por defecto quedan fuera; `-tags default-login` sale como sugerencia. Las plantillas OAST contactan con los servidores `interactsh` de ProjectDiscovery. OFF por defecto: es lento y ruidoso.

**Plantillas:** se descargan solas la primera vez (necesita internet; o a mano con `nuclei -update-templates`). Cuando ya están en disco, palantir añade `-duc` para no comprobar actualizaciones en cada run. Si corre sin plantillas, avisa y dice cómo arreglarlo. No necesita clave de API.

### --cve

Fase 5b-bis: por cada producto+versión que nmap detectó, consulta la API pública de NVD por CVEs conocidos — complementa `searchsploit` (offline, solo exploits con PoC público) con CVEs sin exploit público y **severidad CVSS oficial** (no una estimación por título), y dice si la versión detectada cae **dentro** del rango vulnerable según los datos de CPE del propio CVE (`en rango` / `fuera de rango` / `sin verificar` si NVD no acotó versión). Los que CISA tiene en su catálogo de vulnerabilidades usadas en ataques reales (KEV) salen marcados **`YA EXPLOTADO`** y los primeros, con una línea «Empieza por…», y pasan a **Quick wins**, a los hallazgos (`alta`) y al resumen final. No cuentan para eso los que solo tumban el servicio (`(DoS)`) ni los que piden estar ya dentro de la máquina (`(local)`). Si el propio servicio dice que es el paquete de una distro (`Apache/2.4.41 (Ubuntu)`), queda en `info`: suelen llevar el parche con el mismo número. OFF por defecto: red real contra un tercero y su rate-limit (5 peticiones/30s sin `--nvd-key`).

### --winpeas

Offline, post-foothold: distila un volcado guardado de winPEAS (o pegas directos de `whoami /priv`, `whoami /groups`, `reg query`, `sc qc`) en los vectores de privesc Windows y sale. Entiende el formato propio de winPEASexe, antiguo y actual: privilegios del token (también los presentes pero deshabilitados), servicios modificables, binarios de servicio y carpetas del PATH escribibles, rutas sin comillas según las marca winPEAS, AlwaysInstallElevated, AutoLogon en claro, grupos privilegiados por SID y secretos en claro en cualquier parte del volcado. Lee ficheros UTF-16 (los que escribe el `>` de PowerShell). No escanea nada.

### --linpeas

Hermano Linux: distila un volcado de linPEAS (o pegas de `sudo -l`, `id`, `getcap -r /`, el `ls -l` de SUID) y sale. Además de sudo/grupos/capabilities/SUID: lo que el propio linPEAS resalta como «95% vector de escalada», sudo que conserva `LD_PRELOAD`, versión de sudo dentro de un rango con CVE (heurístico), `/etc/passwd`/`docker.sock` escribibles, `/etc/shadow` legible, NFS con `no_root_squash`, cron de root en rutas con pinta de escribibles, CVEs de exposición alta del linux-exploit-suggester interno y secretos en claro. No escanea nada.

### --diff

Compara dos escaneos y muestra QUÉ CAMBIÓ — puertos/servicios que aparecieron, se cerraron o cambiaron de versión; hallazgos nuevos, resueltos o con severidad distinta; y el delta de exposición — y sale, sin escanear nada. Cada argumento es una ruta a un `findings.json` o a la carpeta `<outdir>/<objetivo>/` de un run. Para re-tests y campañas: ver qué apareció o se cerró desde el run anterior.

Si el escaneo NUEVO quedó incompleto (Ctrl-C, una fase que falló, un servicio que no contestó…), avisa con el motivo y lo que falta sale como «no comprobado o ya no detectado», no como «resuelto»: que no aparezca no demuestra que se haya arreglado. Complétalo con `--resume` y vuelve a comparar.

## Ejemplos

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

# A través de un pivot (ligolo-ng/chisel/SOCKS): no pierde puertos
sudo ./palantir.py 172.16.119.7 --tunnel

# Firewall que confía en un puerto concreto (p. ej. 53/DNS)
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
