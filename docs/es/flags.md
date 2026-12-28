# Flags

[← Volver al README](../../README.es.md)

## Objetivos

| Flag | Qué hace |
|---|---|
| `target` | IP, CIDR (`10.10.10.0/24`), rango (`10.10.10.1-20`), hostname, o varios separados por coma (por espacio solo entre comillas: `'10.10.10.5 10.10.10.6'`). |
| `--targets FICHERO` | Fichero con objetivos (uno por línea; `#` comenta). |
| `--add-hosts` / `--no-add-hosts` | Añade a `/etc/hosts` los dominios descubiertos sin preguntar, o nunca. Por defecto, pregunta. Los que apuntan a otra máquina no se añaden. |
| `--no-sweep` | Quita la fase 0, el ping-sweep (`nmap -sn`) que descarta las IPs muertas de un CIDR o rango. Úsalo si los objetivos bloquean ICMP. La fase 0 está activa por defecto, salvo con `--tunnel`. |
| `--jobs N` / `-j` | Objetivos a escanear en paralelo (def. `1`). [más](#--jobs) |

## Escaneo

| Flag | Qué hace |
|---|---|
| `--top` | Solo los 1000 puertos más comunes en la fase 1 (más rápido). |
| `--aggressive` / `--no-aggressive` | Segundo nmap con scripts `vuln`/backdoor (solo de detección; ver `--no-oscp-safe`) y footprint profundo (`enum4linux-ng`, `onesixtyone`). Activo por defecto; `--no-aggressive` lo quita (más rápido y silencioso). |
| `--no-oscp-safe` | Desactiva el modo OSCP-safe (activo por defecto) y recupera la post-explotación automática. [más](#--no-oscp-safe) |
| `--udp` / `--no-udp` | Barrido UDP de los puertos clave (SNMP, IPMI…). Activo por defecto si eres root. |
| `--stealth` | nmap `-T2 -f`; ffuf con menos hilos, delay y un User-Agent normal. Mucho más lento. |
| `--source-port PUERTO` | Puerto de origen para nmap y el banner grabbing (evasión con puertos como el 53/DNS). |
| `--tcp-connect` (`--connect`) | Fuerza connect scan (`-sT`) aunque haya root, en vez de SYN (`-sS`). Para WSL2 mirrored + VPN, donde los SYN raw se pierden y nmap ve el host encendido con 0 puertos. Sin este flag, palantir ya reintenta con `-sT` si el SYN no encuentra nada. |
| `--tunnel` (`--pivoting`, `--pivot`) | Escaneo apto para pivoting/túnel (ligolo-ng, chisel, sshuttle, `ssh -D`, SOCKS/proxychains, Meterpreter, WSL2+VPN…). [más](#--tunnel) |
| `--resume` | Reutiliza lo ya hecho en un escaneo anterior. Las credenciales que aportes se prueban siempre. [más](#--resume) |
| `--port PUERTOS` | Restringe todo el escaneo a estos puertos (`80,443,38490`) en vez de `-p-`/`--top-ports`, e ignora `--top`. Para cuando ya sabes el puerto (p. ej. labs de HTB Academy). No tiene alias corto porque `-p` es `--pass`. |
| `--min-rate N` | Paquetes/segundo mínimos de nmap (def. `5000`). Más alto, más rápido y ruidoso. Se ignora con `--stealth` y con `--tunnel`. |
| `--no-scripts` / `--no-banner` / `--no-footprint` / `--no-searchsploit` / `--no-fuzz` / `--no-html` | Salta esa fase. `--no-html` quita todos los informes, no solo el HTML (`report.html`, `report.md`, `findings.json` y el índice de objetivos): un `--resume` posterior no tendrá de dónde reutilizar fases. |

## Web

| Flag | Qué hace |
|---|---|
| `--proxy URL` | Proxy para ffuf (`http://host:puerto` o `socks5://host:puerto`). |
| `--profile quick\|medium\|big` | Set de wordlists (def. `big`, usa varias; `medium` pone una sola, más rápida). Los tres suman `dirb/big.txt`, salvo con `--no-big-wordlist`. |
| `-w L [L …]` / `--wordlist` | Wordlists explícitas (ganan a `--profile`). |
| `--no-big-wordlist` | No añade `dirb/big.txt` (~20k líneas), que si no se suma siempre. Para objetivos reales (no labs), donde cada puerto extra multiplica el tiempo. |
| `--fuzz-budget MIN` | Tiempo total de ffuf por puerto web, en minutos (mín. 1). [más](#--fuzz-budget) |
| `--ext .php,.txt` | Fuerza extensiones (si no, se deducen del servidor). |
| `--vhost DOMINIO` | Fuerza el vhost fuzzing y el AXFR DNS/WHOIS/crt.sh (si no, el dominio se autodescubre). Con `--vhost-names` solo sirve para AXFR/WHOIS. |
| `--vhost-names LISTA` | Vhosts que ya conoces, separados por coma (p. ej. `app.x.local,dev.x.local`). Se salta el fuzzing por diccionario de la fase 7 y va directo a confirmarlos. |
| `--vhost-wordlist FICHERO` | Wordlist de subdominios para el vhost fuzzing (fase 7) y los subdominios por DNS (fase 5). Def.: la de seclists. |
| `--no-vhost-fuzz` | No adivina nombres: ni vhosts (fase 7) ni subdominios por DNS (fase 5). La fase 6 (directorios) sigue. Para scopes de bug bounty con los hostnames tasados y el resto de subdominios (`*.dominio.com`) fuera. |
| `--nikto` | Lanza `nikto` contra cada servicio web (fase 5e, en segundo plano), no solo lo sugiere. Sin su prueba de contraseñas por defecto ni la de PUT/DELETE, que quedan sugeridas. Apagado por defecto: lento (varios minutos por servicio) y ruidoso. |
| `--cms-scan` | Si `whatweb` detecta WordPress/Joomla/Drupal (o `ffuf` encuentra uno en un directorio), lanza `wpscan`/`joomscan`/`droopescan`: plugins, temas, usuarios, vulnerabilidades y, en WordPress, copias de configuración y volcados de BD. Apagado por defecto: tan lento y ruidoso como `--nikto`. |
| `--crawl` | Crawling con `katana`: enlaces, JS y formularios reales, no adivinados. Acotado (`-d 3`, máx. 60 páginas). Corre en segundo plano cuando ffuf acaba en ese puerto, sobre la raíz y los directorios que descubrió. Apagado por defecto. |
| `--nuclei` | Lanza `nuclei` (ProjectDiscovery) contra cada servicio web, con plantillas de severidad `low` o más. [más](#--nuclei) |
| `--web-sequential` | Esos cuatro de uno en uno y después del fuzzing. Para un objetivo frágil. Con `--stealth` y `--tunnel` ya es así. [más](#--web-sequential) |
| `--lfi` | **Opt-in.** Prueba los candidatos a LFI que `--crawl` ve dentro de un `.js`. Es el único sondeo del crawl que manda un payload de explotación. Necesita `--crawl`. [más](#--lfi) |

## Credenciales

| Flag | Qué hace |
|---|---|
| `--user USER` / `-u` | Fase 5d: usuario a reutilizar contra todos los servicios detectados con `nxc`. Va con `--pass` o `--pass-list`. |
| `--pass PASS` / `-p` | Fase 5d: contraseña para `--user` (si la omites, se prueba vacía). |
| `--hash NTLM` / `-H` | Fase 5d: **pass-the-hash**. [más](#--hash) |
| `--user-list FICHERO` / `-U` | Fase 5d: un usuario por línea (`#` comenta). Con `-P` a la vez, **cruza** las dos listas, y eso ya es spraying. Con listas grandes comprueba la política de bloqueo si puede y pide confirmar. |
| `--pass-list FICHERO` / `-P` | Fase 5d: una contraseña por línea (`#` comenta). Ver `--user-list`. |
| `--no-bruteforce` | Con `-U` y `-P`: empareja línea a línea en vez de cruzar (N pares en vez de N×M). `-U lista.txt -P lista.txt --no-bruteforce` prueba cada usuario con su nombre como contraseña. |
| `--creds-file FICHERO` | Fase 5d: fichero `usuario:contraseña` (uno por línea, `#` comenta). Pares explícitos, sin cruzar. Combínalo con `--resume`. |
| `--local-auth` | Fase 5d: cuenta local en un objetivo unido a dominio. [más](#--local-auth) |
| `--hide-secrets` / `--hide-passwords` | Tapa con `***` la contraseña/hash que aportaste en las vistas previas de comando (terminal y HTML/MD/JSON). Por defecto sale en claro, para copiar y pegar. Las credenciales que palantir descubre salen siempre en claro. |
| `--default-creds` (`--creds`) | **Solo** credenciales por defecto: sin footprint, searchsploit, fuzzing ni scripts `vuln`. Incompatible con `--no-creds`. Lo que pidas expresamente (`-u/-p/-H/-U/-P`, `--cve`, `--spray`) se ejecuta igual. |
| `--no-creds` | No probar credenciales por defecto (salta la fase 5c). |
| `--odat-brute` | **Opt-in.** Oracle: prueba las cuentas por defecto con `odat passwordguesser`. [más](#--odat-brute) |

## SMB y Active Directory

| Flag | Qué hace |
|---|---|
| `-D DOMINIO` / `--domain` | Alias de `--vhost` para boxes de solo DNS/AD. [más](#-d) |
| `--snmp-wordlist FICHERO` | Wordlist de community strings para el brute SNMP con `onesixtyone` (activo por defecto; no corre con `--no-aggressive`). Def.: la de seclists. |
| `--userenum-wordlist FICHERO` | Wordlist de usuarios para el `kerbrute userenum` de la fase 5 (no bloquea cuentas). [más](#--userenum-wordlist) |
| `--no-userenum` | No ejecuta el `kerbrute userenum` automático; lo deja como sugerencia. |
| `--spray PASS` | Password spraying automático contra los usuarios de AD descubiertos. **Puede bloquear cuentas.** [más](#--spray) |
| `--loot [MB]` | Botín de shares SMB, **activo por defecto**; el valor cambia el tamaño máximo por fichero (def. 2 MB). [más](#--loot) |
| `--no-loot` | No descarga ni greppea el contenido de los shares (recon rápido, menos tráfico y disco). Con él puedes usar `--spider`. |
| `--spider` | Heredado, requiere `--no-loot`: spidering de contenido con `nxc` (`--spider SHARE --content`). El botín por defecto ya lee dentro de los ficheros, con más detalle. Con el botín activo se ignora, con un aviso. |
| `--pattern PATRON` | Patrones para `--spider` (`nxc --pattern`), separados por coma. Sin ellos busca un regex de secretos (`passw`/`secret`/`cred`/claves). Dar `--pattern` implica `--spider` (y requiere `--no-loot`). |

## Exploits y CVE

| Flag | Qué hace |
|---|---|
| `--cve` | Consulta además la API de NVD por CVEs de cada producto y versión. Apagado por defecto. [más](#--cve) |
| `--nvd-key APIKEY` | Clave gratuita de NVD (nvd.nist.gov/developers/request-an-api-key). Con `--cve`, sube el límite de 5 a 50 peticiones/30s. Sin ella funciona igual, más despacio si hay muchos servicios distintos. |

## Herramientas e informes

| Flag | Qué hace |
|---|---|
| `--install-missing` | Instala lo que falte sin preguntar. Sin objetivo, actúa de instalador. [más](#--install-missing) |
| `--check-tools` | Solo lista lo que falta y cómo instalarlo (apt, descarga automática o a mano); no instala ni escanea. Tiene prioridad sobre `--install-missing`. |
| `--no-preflight` | No preguntar ni instalar al arrancar: lista las herramientas que faltan y sigue. |
| `-o DIR` / `--outdir DIR` | Carpeta base de resultados (def. `~/htb`). |
| `-v` / `--verbose` | Muestra en vivo cada comando y su salida sin resumir, también con `--jobs` o listas grandes. Para un run que parece colgado o vacío. |
| `--selftest` | Ejecuta las pruebas internas (parsers y generador de HTML/Markdown, sin red) y sale. |
| `-h` / `--help` | `-h`: resumen, una línea por opción. `--help`: cada opción con todo su detalle, más ejemplos. |
| `-V` / `--version` | Muestra la versión y sale. |

## Sin escanear

| Flag | Qué hace |
|---|---|
| `--winpeas FICHERO` | Resume un volcado de winPEAS en los vectores de escalada de Windows y sale. [más](#--winpeas) |
| `--linpeas FICHERO` | Lo mismo con un volcado de linPEAS (Linux). [más](#--linpeas) |
| `--diff ANTERIOR NUEVO` | Compara dos escaneos y muestra qué cambió, sin escanear nada. [más](#--diff) |

## Opciones con más detalle

### --jobs

Para un `/24` o una lista larga.

- Cada objetivo va en su hilo, con su `report.html` y su `commands.log`.
- Las líneas llevan el tag `[ip]` y no hay preguntas interactivas.
- La salida en vivo de nmap/ffuf de varios objetivos se entremezcla.
- **No lo combines con `--tunnel`:** satura el túnel compartido y se pierden puertos (palantir avisa).

### --no-oscp-safe

Desactiva el modo OSCP-safe y vuelve a hacer automáticamente:

- el volcado de credenciales tras un `(Pwn3d!)` por SMB (`--sam`, `--lsa`, `-M lsassy`, `-M iis` y los lotes
  de botín y postura);
- el DCSync de `krbtgt`;
- los NSE que explotan (`http-shellshock`, `http-vuln-cve2017-5638`, `http-put`, `ftp-vsftpd-backdoor`,
  `ftp-proftpd-backdoor`, `ssl-heartbleed`);
- la comprobación de Zerologon;
- la escritura de prueba de `nxc smb --shares` (NetExec 1.5.x).

Ver [examen](examen.md).

### --tunnel

Para escanear a través de un pivot. El detalle por tipo de túnel y los tiempos están en
[Pivoteo / túneles](pivoting.md).

- Fuerza connect scan (`-sT`).
- Quita `--min-rate`: su ritmo fijo satura el relay y nmap marca como `filtered` puertos abiertos.
- Usa `--max-retries 10` (el valor por defecto de nmap) y `-T3` en las fases 1 y 2.
- Baja el banner grabbing a 4 hilos (de 16).
- Mantiene el barrido `-p-` completo: tarda varios minutos, pero no pierde puertos, tampoco los RPC dinámicos
  altos de un DC (49xxx). Con `--top` mira solo los 1000 más comunes.
- **No enruta nada.** Con ligolo-ng o sshuttle ejecuta palantir normal; con SOCKS (chisel, `ssh -D`), dentro
  de `proxychains`.
- Desactiva la fase 0 y avisa si usas `--source-port`, que no sobrevive a un salto SOCKS.

### --resume

Sirve para iterar sobre la misma box. Reutiliza:

- los XML de nmap ya existentes (no reescanea);
- el fuzzing de **directorios** que terminó (mismo puerto y wordlist; una lista a medias se relanza);
- si los puertos/servicios no cambiaron, el footprint, searchsploit y credenciales por defecto del
  `findings.json` anterior.

Las credenciales aportadas (`-u/-p/-H/-U/-P`) se prueban siempre.

Lo que **no** reutiliza:

- el vhost fuzzing (la fase 7 se repite salvo `--no-fuzz`/`--no-vhost-fuzz`);
- el footprint cuando añades `--nikto`/`--nuclei`/`--cms-scan`/`--crawl`: necesitan un `whatweb` recién hecho,
  así que se repite todo el footprint de la fase 5.

De esos escáneres, el que terminó con el mismo comando sí se reutiliza. El que quedó a medias o cambió de
comando se repite, y se conserva lo de los que no pidas esta vez.

Un run sin `--resume`, o con otros puertos, no aprovecha nada de lo anterior.

### --fuzz-budget

- Tiempo total de ffuf por puerto web, en minutos (mín. 1).
- Por defecto son 3 listas al tope de su `-maxtime`: 30 min normal, 60 con `--tunnel` y 90 con `--stealth`.
- Las wordlists por defecto van de pequeña a grande. Cuando se agota el tiempo, las que quedan se omiten y el
  informe avisa de cobertura **PARCIAL**.
- Una lista cortada por `-maxtime` también es parcial: `--resume` no la da por completa.

### --nuclei

- Plantillas de CVEs, exposiciones y malas configuraciones, de severidad `low` en adelante.
- Corre en segundo plano cuando ffuf acaba con ese puerto, sobre la raíz y los directorios que descubrió.
- Quedan fuera las plantillas de DoS, fuzzing, fuerza bruta y contraseñas por defecto; `-tags default-login`
  sale como sugerencia.
- Las plantillas OAST contactan con los servidores `interactsh` de ProjectDiscovery.
- Apagado por defecto: es lento y ruidoso.

Las plantillas se descargan solas la primera vez (necesita internet), o a mano con `nuclei -update-templates`.
Cuando ya están en disco, palantir añade `-duc` para no comprobar actualizaciones en cada run. Si corre sin
plantillas, avisa y dice cómo arreglarlo. No necesita clave de API.

### --web-sequential

`nikto`, `nuclei`, el escáner de CMS y `katana` son lo que más tarda, y casi todo ese tiempo es esperar al
objetivo.

- Por defecto corren en segundo plano mientras sigue el resto, hasta 3 a la vez por objetivo (6 en total con
  `--jobs`), sin contar `nikto`, que solo usa una conexión.
- Con este flag van de uno en uno y después del fuzzing.
- Si la web deja de contestar o se satura (429/502/503/504), palantir marca esos escáneres como PARCIAL y no
  los da por terminados: repite con `--resume --web-sequential`.

### --lfi

- Envía `?param=/etc/passwd` a parámetros vistos en un `.js` (p. ej. `index.php?referer=`).
- Si lo confirma con la firma de `/etc/passwd`, lee `php.ini` por `php://filter` y clasifica la rama de RCE.
- Apagado por defecto para que palantir siga siendo OSCP-safe: el resto del crawl solo lee.
- Sin `--lfi`, esos parámetros salen como **candidato NO comprobado**, con el `curl` listo.

### --hash

- Fase 5d: un hash NTLM (`NTHASH` o `LMHASH:NTHASH`) en vez de la contraseña (`nxc -H`).
- Va con `--user`/`-u` (o `--user-list`/`-U`) contra cada servicio NTLM (SMB/WinRM/RDP/WMI/MSSQL/LDAP), y con
  `--local-auth` si la cuenta es local.
- Una credencial válida enumera el dominio igual que con `--pass`.
- Incompatible con `--pass`/`--pass-list`/`--creds-file`.

### --local-auth

Fase 5d: añade `--local-auth` a `nxc` (SMB/WinRM/RDP/WMI/MSSQL/LDAP; no a SSH/FTP/VNC, que no hacen esa
distinción).

- Hace falta cuando el objetivo está en un dominio pero la credencial es de una cuenta **local** de esa
  máquina: sin él, `nxc` la valida contra el dominio y falla aunque sea buena.
- En un Windows sin dominio no hace falta: ya valida contra la SAM local.
- También se aplica a los comandos de volcado (SAM/LSA/lsass) que palantir sugiere tras un `(Pwn3d!)`, y al
  volcado automático si pasas `--no-oscp-safe`.

### --odat-brute

- Fase 5c: prueba con `odat passwordguesser` las cuentas y contraseñas por defecto contra cada SID descubierto
  (la lista entera de odat, ~550 cuentas por SID, hasta 3 SIDs).
- Apagado por defecto: son credenciales de fábrica, pero es mucho más ruidoso y lento (hasta 500 s por SID)
  que el resto de la fase 5c.
- El descubrimiento del SID (`odat sidguesser`) corre siempre. Sin `--odat-brute`, el comando queda sugerido y
  marcado como NO probado.
- Con `--resume`, fuerza rehacer la fase 5c.

### -D

Alias de `--vhost` para boxes de solo DNS/AD: fija el dominio para el AXFR del apex, el brute de subzonas,
WHOIS y crt.sh (y el vhost fuzzing si hay web).

- Úsalo cuando el enunciado te da el dominio y no hay web ni certificado que lo filtre.
- Si pasas `--vhost` y `-D`, deben coincidir: son el mismo campo.
- Dado con `-D`, se usa además como dominio AD en las fases con credencial y Kerberos, por delante del que se
  descubra en el objetivo (un `--vhost` a secas ahí solo es el último recurso).

### --userenum-wordlist

Wordlist para el `kerbrute userenum` de la fase 5, que enumera usuarios de AD por la pre-autenticación de
Kerberos y **nunca bloquea cuentas**.

- Sin este flag, en un DC con dominio conocido usa `jsmith.txt` si está instalada (nombres de empleado
  realistas, minutos; ver [Requisitos](requisitos.md)).
- Después, si está instalada `awesome-mix-vol1.txt`, hace una segunda pasada con ella.
- Si falta `jsmith.txt`, usa una lista pequeña de seclists (segundos).
- Pásale una grande (p. ej. xato-10M) para barrer a fondo: puede tardar hasta 2 h.

### --spray

Prueba la contraseña contra todos los usuarios de AD que palantir descubre durante el escaneo
(`kerbrute userenum` y enumeración SMB/LDAP → `ad_users.txt`), con `kerbrute passwordspray --safe`. No hace
falta `-u`.

- Para varias contraseñas, sepáralas por coma. Si la contraseña lleva una coma, escríbela `\,`
  (`--spray 'Hola\,2025!'`).
- Solo contra un DC con dominio resuelto.
- **Puede bloquear cuentas:** una pre-autenticación fallida cuenta como login fallido. `--safe` aborta en
  cuanto detecta un bloqueo, y palantir avisa antes.
- La contraseña y los aciertos salen en claro en el informe y en `commands.log`, como con `--pass`;
  `--hide-secrets` tapa la contraseña.
- Un acierto es un hallazgo crítico y se reutiliza en los demás protocolos.
- Lo probado queda en `spray_history.json`, así que `--resume` no lo repite.

### --loot

De cada share legible descarga (solo lectura) los ficheros por debajo del tamaño máximo a
`<salida>/loot/<share>/` y busca secretos **dentro** de ellos, en local.

- Lo encontrado va a una sección propia del informe, **"🗂️ Botín de shares SMB"** (HTML, Markdown y
  findings.json).
- Baja como mucho 800 ficheros por share; si hay más, el informe dice cuántos se quedaron sin descargar.
- Busca asignaciones con valor, claves privadas, `$ANSIBLE_VAULT`, GPP `cpassword`, URLs
  `esquema://user:pass@`, claves AWS, hashes NTLM/Kerberos, cabeceras `Authorization:` y JWTs.
- El valor encontrado va en el texto del hallazgo. Solo las recetas de cracking se convierten en comandos:
  `ansible2john` + `hashcat -m 16900` para un vault, `ssh -i`/`ssh2john` para una clave, `gpp-decrypt` para un
  GPP `cpassword`. Un hallazgo en claro lleva su valor y no engancha comando.
- Marca por nombre los binarios de alto valor (`.kdbx`, `.pfx`, `id_rsa`, `.keytab`, `web.config`…) con su
  receta.
- Filtra los logs de instalador y de Windows Update.
- El flag solo cambia el tamaño máximo por fichero (el botín ya va activo): `--loot 10` = 10 MB,
  `--loot 0.5` = 512 KB (por defecto 2 MB).
- Funciona en anónimo y con credencial (`-u/-p/-H`).

### --cve

Fase 5b-bis: por cada producto y versión que nmap detectó, consulta la API pública de NVD. Complementa a
`searchsploit`, que es offline y solo tiene exploits con PoC público:

- añade CVEs sin exploit público;
- trae la severidad CVSS oficial, no una estimación por el título;
- dice si la versión detectada cae dentro del rango vulnerable según los datos CPE del propio CVE: `en rango`,
  `fuera de rango` o `sin verificar` (NVD no acotó versión).

Los CVE ya usados en ataques reales (catálogo KEV de CISA):

- salen marcados **`YA EXPLOTADO`** y los primeros, con una línea «Empieza por…»;
- pasan a **Quick wins**, a los hallazgos (`alta`) y al resumen final.

No cuentan para eso los que solo tumban el servicio (`(DoS)`) ni los que piden estar ya dentro de la máquina
(`(local)`). Si el propio servicio dice que es el paquete de una distro (`Apache/2.4.41 (Ubuntu)`), queda en
`info`: suelen llevar el parche con el mismo número.

Apagado por defecto: es red real contra un tercero, con rate limit (5 peticiones/30s sin `--nvd-key`).

### --install-missing

- Con `apt`, lo que está en los repos.
- Con pip/pipx: `certipy`, `creds`, `adidnsdump`, `bloodyAD`.
- Descargado de GitHub: `kerbrute`, `brutespray`, `crt.sh`, `linux-exploit-suggester`, `jsmith.txt`,
  `awesome-mix-vol1.txt`.
- Antes de bajar nada dice qué es y de dónde sale.
- `mongosh` y `droopescan` se instalan a mano.
- **Sin objetivo** actúa de instalador: comprueba todo, instala y sale.

### --winpeas

Offline, para después de entrar: resume un volcado guardado de winPEAS (o pegas directas de `whoami /priv`,
`whoami /groups`, `reg query`, `sc qc`) en los vectores de escalada de Windows y sale. No escanea nada.

Entiende el formato propio de winPEASexe, antiguo y actual:

- privilegios del token, también los presentes pero deshabilitados;
- servicios modificables, binarios de servicio y carpetas del PATH escribibles;
- rutas sin comillas según las marca winPEAS;
- AlwaysInstallElevated y AutoLogon en claro;
- grupos privilegiados por SID;
- secretos en claro en cualquier parte del volcado.

Lee ficheros UTF-16 (los que escribe el `>` de PowerShell).

### --linpeas

El equivalente para Linux: resume un volcado de linPEAS (o pegas de `sudo -l`, `id`, `getcap -r /`, el `ls -l`
de SUID) y sale. No escanea nada.

Además de sudo, grupos, capabilities y SUID, saca:

- lo que el propio linPEAS resalta como «95% vector de escalada»;
- sudo que conserva `LD_PRELOAD`;
- versión de sudo dentro de un rango con CVE (heurístico);
- `/etc/passwd` o `docker.sock` escribibles y `/etc/shadow` legible;
- NFS con `no_root_squash`;
- cron de root en rutas con pinta de escribibles;
- CVEs de exposición alta del linux-exploit-suggester interno;
- secretos en claro.

### --diff

Compara dos escaneos y muestra qué cambió, sin escanear nada:

- puertos y servicios que aparecieron, se cerraron o cambiaron de versión;
- hallazgos nuevos, resueltos o con severidad distinta;
- el delta de exposición.

Cada argumento es la ruta a un `findings.json` o a la carpeta `<outdir>/<objetivo>/` de un run. Sirve para
re-tests y campañas: ver qué apareció o se cerró desde el run anterior.

Si el escaneo nuevo quedó incompleto (Ctrl-C, una fase que falló, un servicio que no contestó…), avisa con el
motivo. Lo que falta sale como «no comprobado o ya no detectado», no como «resuelto»: que no aparezca no
demuestra que se haya arreglado. Complétalo con `--resume` y vuelve a comparar.

## Ejemplos

Ejecuta el fichero directamente, o instálalo como comando `palantir` (el repo trae `pyproject.toml` → console
script `palantir`, Python ≥3.10):

```bash
# instalar como comando `palantir` en el PATH
pipx install git+https://github.com/salitress/palantir   # aislado (recomendado)
pip install .                                            # o desde un clon local
```

```bash
chmod +x palantir.py

# Recon completo por defecto (recomendado con sudo): escaneo + scripts vuln +
# footprint profundo + credenciales por defecto + searchsploit + fuzzing + UDP (si root) + HTML
sudo ./palantir.py 10.129.21.27

# Más rápido/silencioso: sin scripts vuln, sin footprint profundo y sin UDP
sudo ./palantir.py 10.129.21.27 --no-aggressive --no-udp

# Perfil de wordlists grande + vhost/AXFR de un dominio conocido
sudo ./palantir.py 10.129.21.27 --profile big --vhost inlanefreight.htb

# Solo escaneo + footprinting, sin fuzzing web ni informes
./palantir.py 10.129.21.27 --no-fuzz --no-html

# Solo credenciales por defecto (verificadas) de todos los servicios
sudo ./palantir.py 10.129.21.27 --default-creds

# Multi-objetivo: CIDR, rango, lista o fichero (+ añadir dominios a /etc/hosts sin preguntar)
sudo ./palantir.py 10.129.21.0/24 --add-hosts
sudo ./palantir.py "10.129.21.27, 10.129.21.40, target.htb" --top
sudo ./palantir.py --targets objetivos.txt

# Varios objetivos en paralelo (p. ej. un /24 de 4 en 4; salida etiquetada [ip])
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

# Reutiliza credenciales ya obtenidas contra todos los servicios (fase 5d), sin re-escanear
sudo ./palantir.py 10.129.21.27 --resume --user svc_admin --pass Passw0rd!
sudo ./palantir.py 10.129.21.27 --resume -U usuarios.txt -P contraseñas.txt  # cruza las dos listas (spraying)

# Credencial de dominio válida: enumera con ella (shares/usuarios/grupos/kerberoasting) + botín de shares
sudo ./palantir.py 10.129.234.121 --resume -u mendres -p 'Inlanefreight2025!'
# Pass-the-hash con el hash NTLM (sin contraseña)
sudo ./palantir.py 10.129.21.27 --resume -u Administrator -H 31d6cfe0d16ae931b73c59d7e0c089c0 --local-auth

# Prueba interna de los parsers y del generador de HTML (no toca la red)
./palantir.py --selftest

# Corpus golden: pasa salida real de herramientas (nxc/certipy/kerbrute/snmpwalk/... de writeups
# públicos de HTB, ver tests/fixtures/PROVENANCE.md) por los parsers, con informe de cobertura,
# prueba de robustez (basura dentro → nada fuera, sin petar) y prueba de --diff de punta a punta.
python3 tests/test_golden.py
```
