# Changelog

High-level history of `palantir.py`. This is a summary, not a line-by-line
commit log — see `git log` for that.

Format based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
this project follows [Semantic Versioning](https://semver.org/).

## [2.49.1] - 2026-12-28

### Changed
- **Limpieza de texto.** Comentarios y docstrings de `palantir.py` y del selftest reescritos sin relato histórico ni
  muletillas, y corregidos los que contradecían al código. Guías y README con menos bloques de texto y menos negrita.
  Sin cambios de comportamiento.

### Fixed
- **Textos que decían algo falso.** El hallazgo de firma SMB no requerida hablaba de reenviar la autenticación al
  propio equipo; la nota de Zerologon decía que la comprobación no intentaba nada, cuando prueba el bypass de
  autenticación (hasta 2000 logins Netlogon); `brutespray` no listaba MongoDB.
- **Documentación que no coincidía con la herramienta:** un intento por pareja usuario:contraseña (no por cuenta),
  `--aggressive` activo por defecto, la línea que se añade a `/etc/hosts` en el paso a Kerberos, cuándo se ejecuta
  `daclread`, a qué clientes llega la contraseña por entorno, qué compara `--resume` y cuándo se escribe
  `index.html`.

## [2.49.0] - 2026-12-28

### Added
- **Los CVE ya explotados (`--cve`) llegan a Quick wins, a los hallazgos y al resumen final**, con su comando para
  buscar el PoC. Con un Apache 2.4.49 el resumen decía «exposición media» y no nombraba CVE-2021-41773. Son «alta»,
  no «crítica»: solo coincide la versión.
- Los CVE ya explotados que piden estar dentro de la máquina llevan `(local)` y no son «Empieza por…».

### Fixed
- **`--cve` decía «Empieza por…» en casi cualquier Linux.** Un Apache u OpenSSH empaquetado por Ubuntu, Debian o Red Hat
  cae en el rango aunque lleve el parche: ahora queda en `info` y dice de qué distro es.
- **`--cve` daba SambaCry por «en rango» en todo Samba moderno**: el «4» (o «4.6.2») de nmap es un texto fijo, no la
  versión. Se usa la real, si el listado de shares la enseña; si no, sale «sin verificar».
- Con `--resume`, los CVE que guardó una versión anterior se vuelven a consultar: arrastraban esos dos fallos.

## [2.48.0] - 2026-12-28

### Added
- **`--cve` marca los CVE que ya se están explotando** (catálogo KEV de CISA; viene en la misma respuesta de NVD).
  Salen los primeros, con `YA EXPLOTADO` y una línea «Empieza por…» en consola, HTML y Markdown. Los que solo
  tumban el servicio se marcan `(DoS)` y no cuentan para esa línea.

### Changed
- **Subdomain takeover según el proveedor**: crítica si basta con registrar el nombre, alta si hay alguna condición
  (y la dice), baja si el proveedor no deja reclamarlo. Un subdominio que contesta con normalidad ya no da aviso.
- **CI**: las acciones van fijadas por commit, en su versión actual, y el workflow solo tiene permiso de lectura.

### Fixed
- **`--cve` no encontraba los CVE de Apache**, ni CVE-2021-41773 con un 2.4.49: buscaba «Apache httpd» como texto y
  NVD escribe «Apache HTTP Server». Ahora pregunta por el CPE que da nmap, y por texto solo si no lo hay.
- `--cve` daba por «en rango» CVE de otros productos (Shellshock en OpenSSH): ahora solo mira el rango del suyo.
- `--cve` descartaba CVE por no entender las letras de la versión: `7.2p2` contra «hasta 7.2», `1.0.1f` contra `1.0.1g`.
- Takeover en Azure: se buscaba un texto que Azure no muestra. Ahora se mira si el nombre sigue existiendo en DNS.

## [2.47.0] - 2026-12-27

Repaso de la primera auditoría (la de la 2.35.2): casi todo estaba ya arreglado y aquí va lo que seguía en pie.

### Added
- **CMS en un subdirectorio**: un WordPress, Joomla o Drupal en `/blog/`, `/wordpress/`… se detecta tras
  `ffuf` y se confirma en su página de login. Sale con su comando y `--cms-scan` lo escanea (antes, solo la raíz).
- **`robots.txt` del sitio principal**: se piden sus rutas, como ya se hacía con los vhosts. Del que traen de
  fábrica WordPress, Joomla y Drupal, solo lo que alguien ha añadido.
- **Botín**: las contraseñas de un JSON o XML escrito en una sola línea larga ya se ven.
- **nuclei**: cada hallazgo dice qué detectó la plantilla y el dato que extrajo.

### Fixed
- **`/etc/hosts` con nombres de otras máquinas**: todo subdominio encontrado se apuntaba al objetivo, aunque el
  DNS lo situara en otro equipo, y ese nombre dejaba de funcionar. Ahora solo van los del objetivo.
- `crt.sh` y hackertarget: los mensajes de error, correos y dominios ajenos ya no cuentan como subdominios.
- `--spray` con una contraseña que lleva coma la partía en dos, y cada mitad gastaba un intento por cuenta.
  Ahora se escribe `\,`.
- El dominio detectado se colaba donde no tocaba al rellenar comandos (`ypcat -d DOMINIO_NIS`).
- Un objetivo que no responde ya no pasa a los demás a `-sT`; con `--jobs` tampoco a los que van a medias.
- La búsqueda en Shodan por el favicon solo se sugiere si el objetivo tiene IP pública.

## [2.46.0] - 2026-12-27

SNMP cuenta mucho más: qué otras redes ve el equipo y qué usuarios de SNMPv3 existen.
Probado contra un `snmpd` real de laboratorio, no contra una máquina de Hack The Box.

### Added
- **Redes del equipo por SNMP**: otras IP (con su interfaz), IPv6, rutas y vecinos de la tabla ARP, sin
  repetir la red del objetivo ni lo que tiene cualquier equipo. Las redes de contenedores salen como `info`.
- **Discos y montajes**: los poco habituales, y las carpetas montadas desde otro servidor (NFS/SMB) con el
  comando para mirarlo.
- **SNMPv3 sin credenciales**: detecta si el agente lo habla, qué usuarios existen y si alguno lee sin
  contraseña (y entonces recorre el árbol con él). Prueba también los nombres del correo de contacto. Las
  contraseñas no se prueban: deja el comando. `hydra` no se sugiere porque en SNMPv3 da por buena la primera.

### Changed
- Si el agente SNMP calla en tres tablas seguidas, se deja de insistir (eran 6 s perdidos por tabla).

### Fixed
- Una tabla SNMP que se corta a mitad ya se declara incompleta en la cobertura.
- En SNMPv1, una tabla vacía ya no se toma por «el agente dejó de responder».
- **CI intermitente en rojo: causa real del test del proceso huérfano.** No era falta de espera, como
  se supuso en 2.44.1. Un proceso que muere pasa por `Z` (zombi) y un instante por `X` antes de
  desaparecer; el test solo contaba `Z` como muerto y volvía a mirar después de verlo muerto, así que
  si pillaba la `X` lo daba por vivo.
- El `--selftest` ya no intenta conectarse a la IP inventada `10.9.9.9`: en la CI eso costaba unos
  46 s por pasada en timeouts.

## [2.45.0] - 2026-12-27

Cuatro huecos encontrados al comparar palantir con el mapa de pentest de AD de Orange Cyberdefense.

### Added
- **SCCM/MECM por LDAP.** Con contraseña en claro, una consulta acotada al contenedor
  `System Management` dice si hay SCCM, su código de sitio y sus management points
  (hallazgo `media`), con los comandos para seguir (`nxc -M sccm`, `sccmhunter find`/`smb`).
  Si el contenedor no existe ya no se sugiere nada; si no se pudo mirar, queda el paso manual.
- **Blind Kerberoasting** (sugerencia, sin credenciales): con una cuenta sin preautenticación
  se piden los tickets de servicio de las demás. Usa `-dc-host`: en ese modo impacket 0.13.1
  ignora `-dc-ip` y el comando «típico» falla si el DNS no apunta al DC.
- **Usuario = contraseña** (sugerencia): `kerbrute passwordspray --user-as-pass`, con el aviso
  de bloqueo de cuentas.
- **Sección de spoofing en la guía de examen** (es/en).

### Changed
- **Todo comando que roza el spoofing avisa de que está prohibido en el examen OSCP**
  (Responder, captura de correo sin cifrar, registros DNS falsos). Responder se sugiere en modo
  escucha (`-A`), que no envenena la red.

### Fixed
- **NTLMv1**: se sugería `responder --lm`, que levanta un SMB que solo habla SMB1 y no captura a un
  Windows moderno. Ahora `--disable-ess`, con el `Challenge` fijo que necesita crack.sh.
- **Spray manual**: el comando sugerido pasaba `ad_users.txt` tal cual y kerbrute abortaba al
  llegar a `Guest`/`krbtgt` (deshabilitadas, las toma por bloqueadas). Ahora filtra la lista.
- **sccmhunter con hash**: se sugería `-H`, que no existe; es `-hashes`.
- El consejo de «sin bloqueo de cuentas» decía que kerbrute no sube `badPwdCount`: sí lo sube.

## [2.44.1] - 2026-12-27

Solo toca el `--selftest`: no cambia nada de lo que hace palantir.

### Fixed
- **CI intermitente en rojo (no era un fallo de palantir).** Tres asserts del
  `--selftest` dependían del ancho del terminal: bajo `script`/PTY la CI informa a
  veces un terminal estrecho y `box()` recortaba con «…» el título «RESUMEN · …», el
  «por qué» de `phase()`, etc., de modo que la subcadena esperada dejaba de estar.
  Ahora el `--selftest` fija `$COLUMNS` al arrancar (los tests que ejercitan a
  propósito un terminal estrecho reemplazan `get_terminal_size`, así que no les afecta).
- La espera a que muera el proceso huérfano tras un timeout de grupo sube de 5 s a 20 s:
  bajo carga, el `SIGKILL` del grupo y su cosecha por init pueden tardar más.

## [2.44.0] - 2026-12-27

Módulos de solo lectura de NetExec 1.6.0 y tres cabos sueltos de la auditoría 2.41.0.

### Added
- **Módulos nuevos de NetExec 1.6.0 (solo lectura, OSCP-safe).** Con una credencial
  de dominio y el equipo en el run:
  - **get-scriptpath** (LDAP, si es DC): el `scriptPath` de cada cuenta → logon
    scripts en SYSVOL/NETLOGON que suelen traer un `net use … /user:cuenta contraseña`
    en claro (hallazgo `media` + comando para bajarlos y grepearlos).
  - **wds_mdt** (LDAP + SMB): por LDAP, los servidores WDS publicados en AD
    (`connectionPoint`); por SMB, si un share de despliegue (REMINST/`DeploymentShare$`)
    es legible, saca las credenciales de Bootstrap.ini/CustomSettings.ini/unattend.xml,
    **también dentro de los `.wim`** (cuenta de unión al dominio, admin local, DSRM…).
  - **onelogon** (SMB, con sesión): GPO de SYSVOL con una `VulnerableChannelAllowList`
    de Netlogon que deje un canal seguro inseguro → toma de control de cuentas de equipo.
  - **ntlmsign** (SMB): ¿el objetivo EXIGE la firma NTLM (KB5005413)? Hace dos
    autenticaciones NTLM de prueba, así que **no se lanza por Kerberos ni con guest**;
    si no se exige, las autenticaciones son relayables (hallazgo `media`).
  - **rclone** (SMB, solo con `--no-oscp-safe`, en el cofre de credenciales tras
    `(Pwn3d!)`): lee `rclone.conf` y descifra `pass`/`password`/`password2`.

### Changed
- `_run_nxc_mods` quita **de una vez** todos los módulos que la versión de NetExec
  instalada no trae (según la lista «choose from» con la que argparse rechaza el `-M`),
  en vez de relanzar `nxc` uno a uno.
- **brutespray**: la nota del informe ya no dice «fuerza bruta de diccionario» — deja
  claro que solo prueba las credenciales que aportas (o los pares ya descubiertos),
  sin diccionario propio.

### Fixed
- `--resume --odat-brute` ya **no rehace toda la Fase 5c** de credenciales por defecto
  (eso re-lanzaba SSH/SMB/MySQL/… y podía perder lo ya confirmado): reutiliza lo
  cacheado y re-lanza **solo** Oracle, lo único que `--odat-brute` cambia.
- El ledger de cobertura ahora nombra explícitamente lo que los opt-in de explotación
  activa (apagados por OSCP-safe) dejaron sin comprobar: candidatos a LFI vistos en un
  `.js` (`--lfi`) y el passwordguesser de Oracle (`--odat-brute`).

## [2.43.3] - 2026-12-27

Solo cambia cómo se ve la ayuda.

### Corregido
- **`-h` con las columnas separadas**: las opciones largas (`--profile`,
  `--userenum-wordlist`, `--tunnel`, `--hide-secrets`) bajaban de línea y otras quedaban
  pegadas a su texto. La columna mide ahora lo que la opción más larga, con 4 espacios de
  separación, y los resúmenes son algo más cortos: a partir de 120 columnas, cada opción
  ocupa una sola línea. En terminales de menos de 98 columnas las largas siguen bajando,
  para dejar sitio al texto.
- `--help` usa la misma columna ancha.

## [2.43.2] - 2026-12-27

Arregla la ayuda, que había perdido el color y parte del texto, y repasa toda la
documentación contra el código. Lo que palantir lanza contra un objetivo **no cambia**.

### Corregido
- **Color de `-h` y `--help`**: vuelve el de antes (títulos en azul, opciones en verde
  y cian, valores en amarillo). Desde Python 3.14 lo pone `argparse` solo; la 2.41.0
  lo perdió en `-h` al rehacer el resumen, y la 2.43.1 pisó además el azul de los
  títulos de `--help` con amarillo. `-h` usa ahora esa misma paleta con cualquier
  versión de Python.
- **`-h` cortaba con «…» 38 de las 77 descripciones** y escondía valores por defecto.
  Ahora cada opción tiene su frase completa, con el valor por defecto o el «OFF por
  defecto» a la vista, y `--profile` vuelve a enseñar `{quick,medium,big}`. En
  terminales anchos la ayuda usa hasta 130 columnas (antes 100).
- **Comandos sugeridos con `***` literal**: el `secretsdump` de `krbtgt` (el que se deja
  escrito en modo OSCP-safe) y el de `noPac.py` salían con `***` en lugar de la
  contraseña, y sin `-hashes` al usar `-H`. Ahora se copian y pegan tal cual, también
  con Kerberos (`-k` y el FQDN del DC). Con `--hide-secrets` siguen tapados.
- **`palantir --selftest` en un terminal se quedaba colgado**: una prueba esperaba una
  tecla sin enseñar la pregunta. Las pruebas corren ahora sin teclado.
- **Terminal que no sabe su tamaño** (0 columnas: CI, consola serie, algún `docker -t`)
  con Python 3.10: las cajas salían de 10 caracteres de ancho. Ahora usan el ancho por
  defecto, como ya pasaba con Python 3.11 o posterior.
- Textos de `--help` que no coincidían con el código: `--install-missing` (no instala
  `mongosh`), `--no-preflight` (sí lista lo que falta), `--userenum-wordlist`,
  `--min-rate`, `--local-auth` y `--no-oscp-safe`.

### Documentación
- La contraseña que aportas sale **en claro** en el informe salvo con `--hide-secrets`:
  `fases`/`phases`, `flags` (en) y `CONTRIBUTING` decían lo contrario.
- `--resume` reutiliza el fuzzing de directorios ya terminado; `--no-vhost-fuzz` quita
  también los subdominios por DNS; UDP y el brute de community SNMP van activos por
  defecto; ffuf es recursivo por defecto; AD CS cubre ESC1-16; el tope de 6 vhosts.
- `docs/es` recupera lo que solo estaba en inglés: `--jobs`, `--hash`, `--local-auth`,
  `--userenum-wordlist`, `--spray`, `--install-missing`, `--nuclei`, el paso automático
  a Kerberos y tres notas. `-h`, `--help` y `--version` quedan documentados.

### Pruebas
- `--selftest`: color y texto de la ayuda, resúmenes sin cortar y con el valor por
  defecto real, y el camino por defecto del DCSync (no lanza nada; comando copiable).
- CI: se añade **Python 3.14** y una pasada del `--selftest` dentro de un terminal, los
  dos huecos por los que se colaron estos fallos.

## [2.43.1] - 2026-12-27

Color en la ayuda. **La herramienta no cambia**: solo el aspecto de `-h` y `--help`.

### Cambiado
- **`-h`** (resumen): cabecera en cian, títulos de grupo en amarillo negrita, la
  invocación de cada opción (columna izquierda) en verde y el pie en gris. El
  relleno de alineación se calcula con la longitud del texto SIN códigos ANSI, así
  que las columnas cuadran igual con o sin color.
- **`--help`** (detalle): títulos de grupo en amarillo negrita, a juego con `-h`.
- Sin color cuando la salida no es un terminal o con `NO_COLOR` (los `C_*` ya van
  vacíos): el texto queda idéntico al de antes, sin secuencias de escape.

## [2.43.0] - 2026-12-26

**OSCP-safe por defecto.** palantir deja de auto-explotar y de cosechar credenciales
tras comprometer una máquina: por defecto solo **enumera** y prueba credenciales. El
criterio es el de OffSec (*"automatic enumeration is allowed; automatic exploitation
is not"*), no el de "solo lectura". El comportamiento automático clásico sigue a un
flag de distancia: **`--no-oscp-safe`**.

### Cambiado (comportamiento por defecto)
- Nuevo flag maestro **`--no-oscp-safe`** (y el oculto `--oscp-safe`, no-op). Por
  defecto `OSCP_SAFE` está ON. En cada caso de abajo palantir ahora **reporta el
  hallazgo e imprime el comando exacto** para hacerlo a mano; con `--no-oscp-safe`
  se vuelve a ejecutar automáticamente como antes.
- **Volcado de credenciales tras un `(Pwn3d!)` por SMB** (`_dump_sam_lsa`): ya no
  encadena `--sam`, `--lsa`, `-M lsassy`, `-M iis` ni los dos lotes de botín/postura
  (gpp_autologin, eventlog_creds, veeam, keepass_discover, winscp/putty, printnightmare,
  msol, bitlocker…).
- **DCSync de la cuenta `krbtgt`**: no se ejecuta `secretsdump -just-dc-user krbtgt`;
  en su lugar se sugiere el chequeo de solo lectura `nxc ldap -M daclread RIGHTS=DCSync`
  y el `secretsdump` queda como paso manual.
- **Scripts NSE que explotan** (lista nueva `SCRIPTS_EXPLOIT`, separada de
  `SCRIPTS_AGGRESSIVE`): `http-shellshock`, `http-vuln-cve2017-5638` (Struts2),
  `http-put`, `ftp-vsftpd-backdoor`, `ftp-proftpd-backdoor`, `ssl-heartbleed` ya no
  corren por defecto. Los de solo detección (ms17-010, double-pulsar, MS15-034,
  smtp-open-relay, ssl-poodle/ccs, ms12-020) siguen con `--aggressive`.
- **Zerologon** (`nxc -M zerologon`): no se lanza por defecto (el módulo ejecuta el
  bypass de autenticación de CVE-2020-1472); queda como comando sugerido.
- **`nxc smb --shares`**: se pasa `--no-write-check` por defecto en NetExec 1.5.x
  (sin él escribe un fichero de prueba en cada share); 1.6.0 ya es lectura por ACL.
- Documentación es/en reescrita (`examen`/`exam`, `flags`, `notas`/`notes`,
  `fases`/`phases`, `protocolos`/`protocols`, README): se retira el argumento viejo
  de que el volcado SAM/LSA "no era explotación automatizada".

### Pruebas
- `--selftest`: nuevo bloque `_selftest_oscp_safe` (salto del volcado, `_shares_no_write`,
  listas NSE separadas) + aserción de Zerologon omitido por defecto; los lotes de
  regresión que comprueban el comportamiento clásico fijan `OSCP_SAFE=False`.

## [2.42.1] - 2026-12-26

Arreglo de una prueba frágil del `--selftest`. **La herramienta no cambia**: nada
de lo que palantir hace contra un objetivo se toca.

### Corregido
- **`--selftest`**: la prueba del corte por timeout de los escáneres web
  comprobaba al instante que el proceso hijo huérfano (un `sleep` que el script de
  escáner deja colgando) ya estaba muerto. El hijo recibe la señal del grupo pero
  tarda un instante en morir, así que bajo carga la comprobación fallaba a veces y
  ponía la CI en rojo en el job de empaquetado (no en el resto). Ahora se espera a
  que muera con un tope de 5 s (el mismo patrón `_espera` que ya usaban las otras
  pruebas de señales). Sin cambios en `palantir.py` salvo el número de versión.

## [2.42.0] - 2026-12-25

Compatibilidad con **NetExec 1.6.0** sin dejar de funcionar con 1.5.1 (la que
trae Kali hoy). 1.6.0 reescribió varios protocolos y cambió qué imprime en
casos límite; palantir ya no se cree esos cambios como accesos reales, y
aprovecha lo nuevo de solo lectura. Todo sigue siendo OSCP-safe (ni explota ni
escribe en el objetivo). Nada de flags nuevos.

### Añadido
- **`nxc psql` como alternativa a PostgreSQL**: NetExec 1.6.0 añadió el
  protocolo `psql`. Si no está el cliente `psql` (postgresql-client), palantir
  usa `nxc psql` para las credenciales por defecto (5c), las aportadas (5d) y el
  listado de bases/tablas; el superusuario se detecta por `(Pwn3d!)`. El cliente
  `psql` sigue siendo la vía principal cuando está. 1.5.1 no lo trae y se ignora.
- **RDP `nla:False`**: cuando NLA está desactivada, hallazgo informativo y
  sugerencia `nxc rdp --nla-screenshot` (el flag existe en 1.5.1 y 1.6.0).

### Corregido (menos falsos positivos con 1.6.0)
- **RDP**: en 1.6.0 un `[+]` ya **no** implica sesión. Una contraseña vacía
  (sesión nula / `Administrator` sin clave) contra un servidor sin NLA salía
  como `[+]` sin `(Pwn3d!)` y palantir la daba por "sesión válida" — ya no. Una
  credencial válida sin `(Pwn3d!)` se reporta como "válida pero SIN sesión RDP"
  (sin derecho de acceso remoto o *restricted admin*) y no adjunta `xfreerdp`
  como acceso confirmado. Un `-H` (hash) contra un servidor sin CredSSP queda
  como "no probado", no como rechazo.
- **VNC**: 1.6.0 no imprime nada (ni con `--verbose`) si no conecta o salta el
  timeout; `rc=0` con salida vacía se leía como "comprobado, sin acceso". Ahora
  se exige el banner `RFB`: si no llega, el VNC queda como **no comprobado**
  (hueco de cobertura), no como limpio.
- **Base de datos de `~/.nxc` incompatible**: si la creó la otra versión de nxc,
  `nxc` sale con `Schema mismatch` sin probar nada (SMB/WinRM/MSSQL/WMI/NFS; LDAP
  sí funciona). Antes se leía como "credencial inválida"; ahora se detecta, se
  marca el protocolo como **no ejecutado** y se muestran una vez las líneas
  `cp`/`rm` que sugiere nxc (palantir nunca borra la BD).
- **`--shares`**: 1.6.0 calcula `WRITE` por ACL (sin escribir en disco) y añade
  la columna `Type`; los escribibles se reportan como "WRITE según la ACL, no
  probado" (severidad media), y se reconocen `WRITE (ACL)` y `WRITE (SUBDIR)`.
- **`printnightmare`**: si la salida trae `Unexpected error`, ya no se da por
  vulnerable (ambas versiones imprimían `Vulnerable` tras el error contra Samba).
- **`enum_cve` reemplaza a `ntlm_reflection`** en la postura sin admin (1.6.0 lo
  retiró); se informan los CVE que liste y `DCERPC error`/sin salida = no
  comprobado. `_parse_enum_cve` acepta identificadores `KB`.
- **`tombstone`** (ya en 1.6.0): un objeto con todos los campos vacíos = "oculto"
  (sin permiso de lectura), no "desconocido"; textos "solo en la rama de
  desarrollo" → "disponible desde NetExec 1.6.0"; se mantiene el fallback con
  `ldapsearch`.
- **LDAP**: `signing`/`channel binding` `Unknown` (1.6.0) = no comprobado;
  `--ldap-timeout 10` se añade a `nxc ldap` solo si el `--help` lo anuncia.
- **`maq`**: se leen los titulares de `SeMachineAccountPrivilege` y los
  contenedores donde la cuenta puede crear equipos (incluido `MAQ=0` con
  `CreateChild`); errores de SYSVOL = no comprobado.
- **Otros**: DPAPI de `--lsa` con y sin prefijo `0x`; nombre de host del banner
  que es una IP/`None` se salta; `Target X refused the connection` se reconoce;
  `nxc smb --computers/--groups` (retirados en ambas) ya no se lanzan; share
  `RemoteInstall` (WDS); la cola `Linux - Shell access!` ya no se cuela en la
  contraseña del spray SSH; export NFS `-wx` escribible; `gpp_privileges`
  reintenta con `NO_LDAP=true`; `gMSA` añade la clave AES256.

## [2.41.0] - 2026-12-24

Pasada OSCP-safe + ayuda en dos niveles. Nada que de verdad sea solo lectura
cambia; lo que se mueve es que los dos únicos sondeos que mandaban un payload o
barrían la lista entera de cuentas por su cuenta ahora son opt-in explícitos.

### Añadido
- **`--lfi`**: sonda de LFI/path-traversal de los parámetros que `--crawl` ve
  dentro de un `.js` (`index.php?referer=`…). Es el ÚNICO sondeo del crawl que
  enviaba un payload de explotación al objetivo (`?param=/etc/passwd` y, si
  confirma, lectura de `php.ini` por `php://filter`). Ahora va **apagado por
  defecto**: sin `--lfi` esos parámetros salen como **candidato NO comprobado**
  con el `curl` listo para copiar. Necesita `--crawl`.
- **`--odat-brute`**: prueba las cuentas/contraseñas por defecto de Oracle con
  `odat passwordguesser` (la lista entera de odat, ~550 por SID, hasta 3 SIDs).
  **Apagado por defecto**: el descubrimiento del SID (`odat sidguesser`) sigue
  corriendo siempre; sin `--odat-brute` queda el comando sugerido marcado como
  NO probado. Con `--resume` fuerza rehacer la Fase 5c (si no, se reutilizaría
  de caché y el brute no llegaría a correr).

### Cambiado
- **`palantir -h` ahora es un RESUMEN** (una línea por opción, por grupos,
  alineado y con aire) y **`--help` da el DETALLE completo** de cada opción con
  ejemplos. Antes los dos volcaban los 400+ renglones de golpe. No se pierde
  ninguna opción ni dato: un test interno verifica que todo flag visible aparece
  en los dos niveles. La línea de `uso:` deja de listar los 20 renglones de flags.
- Avisos nuevos (`_arg_problems`): `--lfi` sin `--crawl`, y `--odat-brute` con
  `--no-creds`, no hacen nada y lo dicen.
- Docs es/en al día: `--lfi`/`--odat-brute`, sección de examen y descripción
  precisa de `brutespray` (prueba las credenciales que TÚ aportas y los pares ya
  descubiertos — no tiene diccionario propio).

## [2.40.0] - 2026-12-24

Tanda grande de correcciones de la auditoría interna 2.39.2 (10 lotes, todo
SOLO LECTURA): menos falsos positivos (nada se da por "válido"/"Pwn3d!"/"looteado"
sin confirmarlo), más superficie de enumeración y comandos sugeridos que de verdad
funcionan con hash/Kerberos/contraseña vacía. Sin flags nuevos.

### Corregido
- **LDAP/AD**: `adidnsdump` con Kerberos usa el FQDN pelado del DC (no `ldap://FQDN`,
  que pedía un SPN inexistente y reventaba el bind); comandos de impacket
  (GetUserSPNs/GetNPUsers/secretsdump/dacledit/addcomputer/lookupsid) muestran el
  hash real en vez de un `-hashes ***` literal que impacket no acepta; con
  contraseña vacía se pasa el hash NT de la cadena vacía para que impacket no se
  quede pidiendo `Password:` por teclado; `-k` añade `-dc-host` donde la herramienta
  lo exige. Un timeout o login sin respuesta en LAPS/gMSA/MAQ/grupos/PSO/SO-obsoleto
  ya no se lee como "limpio": se avisa de lo que NO se pudo comprobar.
- **gMSA**: `principal_with_read` con espacios (p. ej. `Domain Computers`) ya no se
  parte en nombres falsos (se lee el repr de lista con `ast.literal_eval`).
- **RODC**: la propia cuenta de equipo del RODC y su `krbtgt_NNNNN` dejan de contar
  como "credenciales cacheadas" → un RODC sano ya no sale como crítico falso.
- **SMB**: loot con hash (`-H`) y con `--local-auth`; los fallos de loot ahora se ven
  en el informe en vez de desaparecer; parser de NFS y de GPP (gpp_password/autologin);
  Zerologon sin veredicto claro ya no se afirma.
- **Kerberos**: no se hereda un `KRB5CCNAME` de la terminal (usaría un ticket ajeno);
  dominios hijo, spray y sincronización de reloj más fiables.
- **NetExec**: salida por módulo con nombres que llevan espacios; timeouts tolerados;
  GPO (gpp_privileges) agrupa por privilegio y solo sube a 'alta' con un titular que
  NO es de fábrica.
- **Servicios**: MSSQL en puerto no estándar y con Windows auth / `sa`; `sudo -l`,
  SNMP, DNS, FTP, SMTP; impacket-mssqlclient con el puerto correcto.
- **Núcleo/informe**: parser de linPEAS, CVE y quick wins más robustos; objetivos
  IPv6 (no se arman URLs web con IPv6 literal, aviso de hueco `-6`); terminal no
  UTF-8 no tumba el run (salida con reemplazo); el reasoner de caminos AD ignora los
  footprints NSE (su "VULNERABLE" ya no forja un camino a Domain Admin falso); JSON
  de puertos con `state`.
- **--resume / fusión**: no se pierden hallazgos ni credenciales entre runs.

### Añadido (enumeración, solo lectura)
- `nxc ldap -M dns-nonsecure`: zonas DNS con dynamic update sin firmar (spoofing de
  registros sin credenciales).
- `nxc ldap -M entra-id`: servidor de sincronización con Entra ID (Azure AD Connect),
  objetivo de alto valor (su cuenta de servicio suele tener DCSync).
- `nxc ldap -M tombstone`: objetos eliminados de AD (papelera de reciclaje) legibles.
- LDAP: Pwn3d! por SID/RID aprovechado de la salida ya capturada (válido aunque el DC
  esté en otro idioma o el grupo sea anidado); nombres DNS "ocultos" de adidnsdump
  surfaceados para resolver a mano.

## [2.39.2] - 2026-12-24

Enumeración AD por Kerberos más fiable contra DCs con NTLM restringido, y menos ruido de impacket/nxc en el informe. Sin flags nuevos.

### Fixed

- **adidnsdump por Kerberos**: con NTLM restringido en el DC (`use_krb`) el volcado de DNS interno
  hacía un bind NTLM y fallaba con `invalidCredentials (49)` aunque la credencial fuese válida.
  Ahora usa `-k -dc-ip <IP>` contra `ldap://<FQDN>` (Kerberos exige el FQDN en el SPN `ldap/<host>`,
  no la IP). Si no se conoce el FQDN del DC en ese punto, queda como next-step manual en vez de
  ejecutar un comando roto. Flags confirmados contra la fuente de adidnsdump 1.5.0 (`dnsdump.py`).
- **secretsdump (DCSync-check) por Kerberos**: con `-k` el SPN es `cifs/<nombre tras @>`; al ir la IP
  ahí (`cifs/10.x.x.x`) el KDC no lo conoce y la conexión fallaba ANTES de replicar → se reportaba
  un falso «NO se pudo comprobar si esta credencial tiene DCSync». Ahora, con `use_krb` y FQDN del DC
  conocido, apunta a `@<FQDN>` con `-target-ip <IP>` y `-dc-ip <IP>`. Confirmado contra impacket 0.13.1.

### Changed

- **Menos ruido de impacket/nxc en el informe**:
  - El sanitizador de salida de nxc quita las líneas sueltas `unpack requires a buffer of N bytes`
    (fallo interno de impacket al negociar DCOM en `nxc wmi` contra un DC que no completa; hermano del
    `de 1 bytes` de SMBv1). La salida cruda sigue íntegra en `commands.log`.
  - El aviso benigno `CCache file is not found. Skipping...` de GetUserSPNs/GetNPUsers/secretsdump con
    `-k` (impacket pide acto seguido su propio TGT con la contraseña y continúa) se oculta de lo que se
    muestra. Ya se ignoraba para clasificar el resultado; ahora tampoco ensucia el informe.
- **Objetos eliminados (Deleted Objects)**: el next-step `Restore-ADObject` nombra ahora la credencial
  que leyó el contenedor (la que tiene el permiso delegado para restaurar) — útil con un `--creds-file`
  de varios usuarios.

### Tests

- Regresión para `_strip_nxc_noise` (caso WMI `unpack requires a buffer` suelto) y para el nuevo
  `_strip_ccache_noise`.

## [2.39.1] - 2026-12-23

Arreglo de `--loot`: con credencial por Kerberos no descargaba nada en Kali al día. Sin flags nuevos.

### Fixed

- **`--loot` por Kerberos no bajaba ficheros** (operator-reported, HTB Voleur). En `smbclient` 4.22+ (el de un
  Kali actualizado), `-U 'dominio\usuario%pass' -k` **sin** `--realm` aborta la sesión con
  `NT_STATUS_INVALID_PARAMETER` / `Could not find a suitable mechtype in NEG_TOKEN_INIT`, así que el loteo salía con
  "0 ficheros" aunque el share fuese legible. Ahora `_smbclient_auth` añade `--realm=<DOMINIO>` antes de `-k`.
  Reproducido y verificado contra un DC de laboratorio (Samba AD, NTLM deshabilitado, `smbclient` 4.23): sin el
  arreglo falla, con él lista y descarga. Samba 4.19 no lo exigía, de ahí que no hubiera salido antes.

### Security

- **El secreto ya no viaja en el argv de `smbclient`** durante el loteo. La contraseña en claro iba en
  `-U usuario%pass`, visible en `/proc/<pid>/cmdline` (legible por cualquier usuario local). El nuevo helper
  `_loot_authfile_argv` la mueve a un fichero temporal 0600 (`-A authfile`), igual que la fase de enumeración ya
  hacía con `nxc` (`-p fichero`). Pass-the-hash (`--pw-nt-hash`) y el acceso anónimo (`-N`) se dejan igual: el
  authfile de `smbclient` solo admite usuario/contraseña/dominio en claro, no un hash NT. La línea mostrada en el
  informe conserva la forma `-U usuario%***` (enmascarada), copiable a mano.

## [2.39.0] - 2026-12-23

Los escáneres web lentos corren en segundo plano mientras sigue el resto, y una tanda larga de arreglos para que
lo que no se pudo comprobar no se lea como limpio. Flag nuevo: `--web-sequential`.

### Added

- **Escáneres web en segundo plano**: `nikto` y el de CMS arrancan al empezar la Fase 5; `nuclei` y `katana`, cuando
  `ffuf` acaba en ese puerto. En un laboratorio local con listas reducidas: de 92 a 41 s con 2 puertos web; con uno
  solo se gana poco, porque el total lo marca `nikto`.
- Se siguen en vivo desde otra terminal con `tail -F <outdir>/<ip>/web/*.log`; lo que encuentran entra en el informe.
- `--web-sequential`: de uno en uno y después de `ffuf`, para objetivos frágiles. Con `--stealth` y `--tunnel` ya es así.
- `--resume` reutiliza cada escáner que terminó y repite el que quedó a medias.
- WPScan: los backups de `wp-config.php` y los volcados de base de datos accesibles salen como hallazgo. Nikto: los
  ítems más interesantes, no solo cuántos hay.

### Cambios de comportamiento

- `nikto` ya no prueba contraseñas por defecto ni hace PUT/DELETE, y `nuclei` deja fuera las plantillas de DoS, fuzzing,
  fuerza bruta y contraseñas por defecto. Las pruebas de contraseñas y la de PUT/DELETE quedan como comandos manuales.
- Un escáner web cortado, fallido o con la web saturada sale como **PARCIAL** o «no se pudo comprobar».
- Ctrl-C durante `ffuf` corta solo `ffuf`; mientras se espera a los escáneres, los corta y conserva lo que llevaban.
- `--diff` con un escaneo nuevo incompleto avisa del motivo y dice «no comprobado o ya no detectado», no «resuelto».
- `~/.palantirrc` mal escrito: palantir se para e indica la línea (antes ignoraba el resto en silencio). Un `#`
  entre comillas o pegado a una palabra ya no es un comentario.
- Las peticiones web propias no siguen redirecciones a otra máquina; se avisa de qué nombre añadir a `/etc/hosts`.
- `--outdir` con sudo: una carpeta que ya existía fuera de tu home no cambia de dueño.
- El índice de objetivos ordena por gravedad y marca los informes preliminares.

### Fixed

- **No comprobado ≠ limpio**: `searchsploit` o NVD que fallan, objetivo caído durante `ffuf`, web que no contesta,
  enumeración de usuarios cortada, `daclread`/Kerberoast/`ldapsearch` fallidos y herramientas ausentes salen como
  no comprobados; `--resume` repite lo que faltó.
- **Ctrl-C**: con `--jobs` se guardan los informes a medias y no se lanza nada nuevo; `index.html` se escribe siempre.
- **Cuelgues y caídas**: JavaScript con base64 largo en `--crawl`, `robots.txt` hostil, respuestas HTTP cortadas, mal
  formadas o sin fin, y ficheros que no son UTF-8 en `--targets` y `--diff`.
- **Comandos sugeridos**: nombres de ficheros FTP, shares, cuentas, URLs y contraseñas van entrecomillados: un nombre
  preparado por el objetivo ya no puede ejecutar nada al pegar el comando. Los puertos no estándar se respetan.
- **Caracteres de control** del objetivo: visibles y sin efecto en la consola, el HTML y el Markdown.
- **Usuarios** con acentos, apóstrofos o espacios (`nxc --users`, LDIF, LAPS, PASSWD_NOTREQD) ya no se pierden ni se cortan.
- **linPEAS/winPEAS**: los binarios `NOPASSWD` salen aunque haya `(ALL : ALL) ALL`; `whoami` de un Windows en español.
- **Web**: vhosts que reflejan el nombre pedido, respuestas gzip, favicon de una página de error, varias `Set-Cookie`.
- **Servicios**: SMTP con AUTH sin STARTTLS, falsos positivos de SNMP, DNS TXT y Finger, X11 e IPP con el ping
  bloqueado, y listados FTP con espacios, enlaces o latin-1.
- **`--cve`**: las respuestas grandes de NVD se cortaban y daban 0 CVEs; dos versiones de un producto compartían resultado.
- **Tomcat**: la prueba de credenciales ya no las reenvía a otra máquina tras una redirección.
- **Informe**: MITRE y confianza no se asignan a lo no comprobado; se imprime legible; los filtros van con teclado.

## [2.38.0] - 2026-12-22

Informe HTML reorganizado, un informe que ya no presenta como completo lo que quedó a medias, más
retroalimentación entre fases y correcciones de NetExec y Kerberos. Sin flags nuevos.

### Added

- **Retroalimentación**: las credenciales por defecto, los aciertos de `--spray` y la contraseña LAPS
  del propio objetivo se reutilizan en los demás protocolos (1 intento por par).
- Los nombres que revela una redirección HTTP alimentan el fuzzing de vhosts.
- `spray_history.json`: registro de lo ya rociado (usuarios y digest, nunca la contraseña).

### Changed

- **Informe HTML**: barra lateral con índice y severidad (menú en el móvil); quick wins y hallazgos en
  un solo bloque; protocolos sin hallazgos agrupados; hallazgos largos plegados.
- **Comandos**: van separados de las notas; «Copiar comandos» solo copia los ejecutables; los que hay
  que completar llevan etiqueta «manual» o «plantilla»; con una credencial solo Kerberos se adaptan a `-k`.
- La exposición se escribe como nivel más nota de postura (100 = menos expuesto), también en consola,
  Markdown y `--diff`.
- **SMBGhost** con build desconocido pasa a «media» (crítica solo en 18362/18363).
- **PrintNightmare**: dos pasos copiables y en un venv propio, para no pisar el impacket del sistema.

### Cambios de comportamiento

- `-p`/`-H`/`-P` sin usuario, o `--spray` vacío, ahora son un error (también si vienen del fichero rc).
- `--resume` sobre un CIDR o rango hace ping sweep y conserva los hosts con carpeta de resultados.
- `error.log` rota a `error.log.anterior`.
- `findings.json` guarda el historial del spray; los hallazgos repetidos entre credenciales se funden.

### Fixed

- Un nmap cortado, un ffuf que falla o un Ctrl-C salen como parciales, no como «sin resultados»; se
  guarda tras cada fase, `findings.json` se escribe de forma atómica y `--resume` no pierde datos.
- Un spray cortado a mitad ya no se repite con `--resume` (riesgo de bloqueo de cuentas).
- Un `nxc` con el login fallido ya no sale como paso correcto.
- `--port` con rangos amplios; regreSSHion y enumeración de usuarios SSH en distros ya parcheadas;
  hashcat 32200 para AS-REP AES256; volcado LSA; copias de respaldo; 403 genéricos; ZooKeeper;
  `-U <(...)`.
- **NetExec**: `daclread` reconoce `AllExtendedRights`/`ControlAccess`; `printnightmare` con admin es
  no concluyente; `--local-auth` para `sa`; puerto real en evil-winrm; NTLM restringido en el lote de
  módulos; IPMI cipher-0, `nfs-ls` y X11.
- **Kerberos**: nota de resync del reloj, ruta y modo real del hash AS-REP, `/etc/hosts` y `krb5.conf`
  con `--jobs`, y aviso de que el resync puede romper HTTPS posteriores.

## [2.37.0] - 2026-12-22

Ronda amplia de mejoras sobre toda la superficie (correcciones, fuga de secretos, protocolos
Unix/red, Active Directory, web, parsers, rendimiento, informe y cobertura de tests). Sin flags
nuevos: todo lo nuevo se detecta y se sugiere solo. Lo más visible: exportación de capa ATT&CK
Navigator y desglose auditable del score de exposición.

### Added

- **ATT&CK Navigator**: además del apéndice, se escribe `<base>/attack_navigator.json` (capa
  oficial 4.5, cargable directa en el Navigator; heatmap por nº de hallazgos que tocan cada técnica).
- **Exposición**: desglose auditable (conteos por severidad + presión) visible como tooltip en el
  informe HTML y como línea en el Markdown — se ve POR QUÉ el score es el que es, sin abrir el JSON.
- **SNMP**: fallback a v1 cuando v2c no contesta; lectura de `NET-SNMP-EXTEND` (comandos extend que
  revelan ejecución en el host).
- **ZooKeeper (2181)**: protocolo nuevo — enumeración por *four-letter words* (envi/srvr/conf/dump).
- **CUPS/IPP**: detección de `cups-browsed` por UDP/631 (CVE-2024-47076/47176) con next-steps.
- **Banners con CVE y CVSS**: regreSSHion (OpenSSH 8.5p1–9.7p1, CVE-2024-6387), Exim 4.87–4.91
  (CVE-2019-10149), Redis Lua (CVE-2022-0543); se muestra el vector CVSS oficial junto a cada CVE conocido.
- **AD CS — Certifried (CVE-2022-26923)**: next-step MANUAL condicional cuando hay MachineAccountQuota>0
  y una CA presente (etiquetado OPCIONAL: solo escala en un DC sin el parche de mayo de 2022).
- **AD — coacción y roasting**: timeroasting como vía autónoma (`timeroast.py`); servicio WebClient
  (WebDAV) → relay a LDAPS (RBCD / Shadow Credentials); DFSCoerce/ShadowCoerce en el abanico de
  coacción MSRPC; arista "delegación restringida + transición de protocolo → DA" en el grafo de
  ataque cuando el SPN apunta a un servicio del propio DC.
- **Kerberoast / AS-REP**: el modo de hashcat se ajusta al etype REAL del hash volcado (RC4
  13100/18200, AES 19700/19600/32100) en vez de asumir RC4 — una cuenta AES-only ya no sale como
  "incrackeable" por error.
- **Web**: detección de `__VIEWSTATE` (badsecrets/ysoserial); introspección GraphQL más profunda +
  `graphql-cop`; barrido de extensiones de backup; tips de bypass de 401/403 (normalización de ruta,
  cabeceras `X-Original-URL`/`X-Forwarded-For`, `nomore403`); `nuclei -dast` para fuzzing de parámetros.
- **RMI**: enumeración/serialización con remote-method-guesser (`rmg`).
- **Validación de argumentos**: se comprueba que existan los ficheros de `-U/--user-list`,
  `-P/--pass-list` y `--creds-file` antes de arrancar.
- **CLI/ayuda**: `-h` incluye un epílogo con ejemplos; `--port` admite rangos (`A-B`).

### Changed

- **SSTI**: se sugiere `sstimap` en lugar de `tplmap` (descontinuado).
- **wpscan**: enumera también `cb` (config backups) y `dbe` (db exports).
- **RDP**: usa `xfreerdp3` si está instalado, con fallback a `xfreerdp`.
- **CMS / preflight**: se añade `droopescan` (Drupal); `joomscan` pasa a instalarse por apt; READMEs
  actualizados en consecuencia.
- **Informe HTML**: "copiar todo" excluye las plantillas de referencia (con placeholders `<DC>`/`<DOM>`/
  `VICTIMA`) para no mezclarlas con los next-steps reales listos para pegar.
- **OSINT pasivo**: whois / Certificate Transparency / subdominios / wayback se consultan en paralelo.
- **`_parse_enum_impersonate`**: se adapta al formato actual de nxc (`X can impersonate: Y`); antes el
  hallazgo salía corrupto.
- **SPF**: el modificador `redirect=` se trata como un `include:` más (antes se ignoraba por completo).

### Fixed

- Corrección P0 en el ping-sweep (ya no descarta hosts si el barrido quedó incompleto por timeout).
- Canonicalización de hashes NTLM para impacket (`-hashes :NT`), autenticación Kerberos en
  evil-winrm/MSSQL, detección de ESC9/ESC11/ESC16, y separación BlueKeep (módulo msf) / MS12-020 (NSE):
  pasar un NSE inexistente ya no aborta el escaneo.
- **Fuga de secretos**: enmascarado central (`_register_secret`/`_effective_mask`) en `run_capture` y
  wrappers — contraseñas/hashes no se filtran al informe ni a `commands.log`.
- **Metodología de Exposición** publicada: el apéndice describía el algoritmo antiguo; ahora coincide
  con `_posture_score` (ventana por peor severidad + presión con rendimientos decrecientes).
- `have()` memoizado con invalidación tras instalar herramientas; el XML de nmap se parsea una sola vez
  (antes dos); dedup de la política de contraseñas en el spraying.

### Internal / tests

- Cobertura golden de parsers 15→22 y matriz de robustez 17→24: 7 fixtures nuevos de volcado de
  credenciales (nxc `--sam`/`--lsa`/`-M lsassy`/`-M gpp_autologin`/`-M daclread`, hydra, kerbrute
  passwordspray) con FORMATO confirmado contra el código fuente de cada tool (valores sintéticos,
  documentado en `PROVENANCE.md`), y los 7 parsers que alimentan hallazgos CRITICA añadidos a
  `ROBUST_PARSERS` (guard de "no fabricar una credencial con una sesión denegada / salida basura").

## [2.36.0] - 2026-12-17

Ronda de correcciones de la auditoría por áreas (SMB, LDAP, Kerberos, web, resto de servicios,
módulos de NetExec, núcleo y retroalimentación entre fases). Sin flags nuevos.

### Added

- NFS: hallazgo cuando NetExec indica que el export permite salir de su raíz, y lectura de los
  permisos `r/w/x` del export.
- GPO: los privilegios asignados por GPO (`gpp_privileges`) se consultan por SMB y los que
  importan salen como hallazgo.
- Reutilización de credenciales: las cuentas gMSA legibles y el autologon de GPP alimentan el
  pool de reutilización.
- LDAP: aviso cuando el channel binding de LDAPS está en "Never" aunque el signing esté forzado.
- Confianzas de dominio: se describen los bits de cuarentena y de "tratar como externa".
- Validación de argumentos: `--min-rate` y `--source-port` fuera de rango dan un error claro.

### Changed

- Dominio AD: un único criterio para todas las fases — `-D/--domain` explícito, después el
  dominio descubierto en el objetivo y, como último recurso, `--vhost` o el FQDN del objetivo.
- Detección de dominios: el nombre ya no se trunca por el TLD (`dc1.corp.com` no da `dc1.corp`)
  y los dominios de cualquier TLD se recogen de los campos estructurados de AD. En texto libre
  solo se aceptan TLD de laboratorio, para no tomar nombres ajenos al objetivo.
- Las identidades de orígenes que no son AD (SMTP, finger, SNMP, emails de la web) se anotan
  aparte y ya no hacen que se omita `kerbrute userenum`.
- Botín de shares SMB: los ficheros grandes de interés se agrupan en un hallazgo por share.

### Fixed

- "No comprobado" en vez de un resultado negativo cuando la comprobación no llegó a hacerse:
  DCSync, signing/channel binding de LDAP (incluido el caso de NTLM desactivado en el DC, donde
  el banner de NetExec enseña valores por defecto), `ms17-010`, `smbghost`, `webdav`, listados
  de shares y enumeración de AD por SMB.
- Módulos de NetExec: parsers ajustados al formato real de la v1.5.1 (`ntlmv1`, `veeam`,
  `mremoteng`, `rdcman`, `putty`, `eventlog_creds`, `powershell_history`, `reg-winlogon`,
  `ioxidresolver`, `dump-computers`, `enum_logins`, `enum_impersonate`, `enum_links`,
  `get-desc-users`); comparación del nombre de módulo sin distinguir mayúsculas y
  reconocimiento de los rechazos de módulo.
- Kerberos: el recuento de Kerberoast/AS-REP sale del fichero de salida de esta ejecución (no de
  uno anterior), `-dc-host` acompaña a `-k`, el comando sugerido de reintento por Kerberos es
  shell válido y una herramienta ausente ya no se informa como "timeout".
- Comandos sugeridos con una credencial confirmada: `xfreerdp` con hash usa `/pth:`, MSSQL por
  Kerberos lleva dominio y host, y se añade `-k` cuando la sesión es por Kerberos.
- LDAP con credencial: un bind fallido de `ldapsearch` no encadena más consultas, gMSA no
  legible se distingue de "no hay", la PSO aplicada se lee de su línea y se elimina un CSV
  obsoleto de `adidnsdump`.
- SMB: atributos de `ls` de smbclient, shares con espacios, identidades anónimas, ficheros
  UTF-16 en el botín, rutas del spider y `--hide-secrets` en la descarga. El grep del botín
  descarta valores triviales (números cortos, booleanos, nulos).
- Web: campo `host` en el fuzzing de vhosts, cuerpo de las respuestas 4xx, clave de caché de
  `--resume`, colapso de catch-all de tamaño variable o masivo, resúmenes de `wpscan`,
  `droopescan` y `joomscan`, banner en puertos `http-proxy`, filtro de emails y evidencia de CMS.
- Resto de servicios: `--local-auth` para `sa` en MSSQL, credenciales de `odat`, errores de FTP,
  `snmpwalk -On`, usuarios de `finger`, puertos TLS de IMAP/POP3, módulos de `rsync`, saludo y
  puerto 465 de SMTP, versión de SSH y `tnscmd10g -p`.
- Núcleo: el marcador de ffuf no se escribe tras Ctrl-C, `-f` de nmap solo con SYN scan,
  `commands.log` coherente entre hilos, `--resume` reutiliza fases con menos flags, el ledger
  de UDP refleja lo hecho y el cruce `-U/-P` no deja un traceback al cancelar.
- Selftest: ya no deja ficheros en el directorio desde el que se lanza.

## [2.35.3] - 2026-12-17

### Fixed

- Botín de shares SMB: los ficheros cuyo nombre no es seguro para el script de `smbclient` se
  omiten y se cuentan aparte en el paso (antes solo se omitían los que llevaban comilla doble).
- Botín de shares SMB: la descarga se hace por lotes. Un share con cientos de ficheros de ruta
  larga ya no hace fallar el footprint SMB entero.
- `run_capture`: un comando que el sistema no puede lanzar se trata como "no se pudo ejecutar"
  en vez de interrumpir la fase.
- Enumeración LDAP con credencial: las consultas con `ldapsearch` usan un fichero de contraseña
  propio, sin salto de línea final (`ldapsearch -y` toma el contenido íntegro del fichero).
- Enumeración LDAP con credencial: con pass-the-hash, contraseña vacía o sin `ldapsearch`
  instalado ya no salta un `UnboundLocalError` que dejaba sin resultados la fase de
  credenciales aportadas.

### Docs

- README (EN/ES): añadidas a la tabla de flags `-D/--domain`, `-v/--verbose` y
  `--hide-secrets`; corregido que varios objetivos por espacio solo valen entre comillas;
  aclarado qué no reutiliza `--resume`, qué sigue ejecutándose con `--default-creds` y que
  `--no-html` quita todos los informes. README.es: añadida la sincronización automática del
  reloj en Kerberos, que solo estaba en el inglés.
- `--help`: mismas correcciones en `target` y `--no-html`.
- CONTRIBUTING: el selftest vive en `palantir_selftest.py`; documentado el corpus golden y
  los checks de CI (ruff, mypy).

## [2.35.2] - 2026-12-16

### Fixed

- Lotes de módulos de NetExec: nxc valida `-M` con argparse, así que **un solo módulo que la
  versión instalada no traiga aborta el comando entero**. Con la release v1.5.1 (la de Kali)
  `enum_cve` se llevaba por delante los 11 chequeos de postura tras un Pwn3d! (RunAsPPL,
  BitLocker, UAC, AlwaysInstallElevated, NTLMv1, Spooler, PrintNightmare, remove-mic, AV, MSOL)
  y `mssql_cbt` los 4 de MSSQL (logins, linked servers, impersonación): ambos módulos solo
  existen en la rama de desarrollo de NetExec. Ahora el módulo rechazado se quita del lote, se
  repite el comando y queda un paso en el informe diciendo qué chequeo no se pudo hacer.

## [2.35.1] - 2026-12-16

### Fixed

- Objetos eliminados de AD: el módulo `tombstone` de NetExec **no está en ninguna release**
  (comprobado hasta v1.5.1; solo en su rama de desarrollo), así que con el nxc de Kali la
  comprobación de la 2.35.0 no hacía nada. Además, esas releases responden con el error de
  argparse `invalid choice: 'tombstone'`, que no se reconocía como "falta el módulo". Ahora,
  si el módulo no está, palantir hace la **misma consulta de solo lectura con `ldapsearch`**
  (control Show Deleted) y parsea el LDIF; la restauración se sugiere con `Restore-ADObject`
  en vez de con un comando de nxc que esa versión no tiene. Hace falta contraseña en claro
  (ldapsearch no admite pass-the-hash); sin ella queda el comando manual.

## [2.35.0] - 2026-12-16

Objetos eliminados de AD por LDAP y repaso a fondo de `--winpeas` / `--linpeas`, contrastado
contra el código real de NetExec y de PEASS-ng (versiones de 2021 a hoy).

### Added

- **Objetos ELIMINADOS de AD** en la enumeración LDAP con credencial (Fase 5d): se consulta el
  contenedor `Deleted Objects` con `nxc ldap -M tombstone` (solo lectura). Si la credencial puede
  leerlo y hay objetos, sale un hallazgo (`alta` si alguno es una cuenta, `media` si no) con el
  nombre, su ubicación anterior y su descripción. La restauración ESCRIBE en AD, así que queda
  como paso MANUAL (`-M tombstone -o ACTION=restore ID=<guid>` / `Restore-ADObject`), nunca se
  ejecuta. Tres desenlaces distintos y sin mezclar: contenedor legible con objetos, legible y
  vacío, y **no legible** — lo normal sin privilegios, que se anota como "no comprobable" y
  jamás como "no hay objetos eliminados". Si el NetExec instalado no trae el módulo, se sugiere
  el `ldapsearch` equivalente con el control Show Deleted (`-E '!1.2.840.113556.1.4.417'`).
- `--winpeas`: debilidades de servicio que el propio winPEAS marca sobre permisos reales
  (`YOU CAN MODIFY THIS SERVICE`, `File Permissions`, `Possible DLL Hijacking in binary folder`,
  la lista de "Modifiable Services"), carpetas del PATH escribibles, AutoLogon con contraseña en
  claro, grupos privilegiados de un `whoami /groups` por su SID fijo (incluido el administrador
  con token filtrado por UAC) y secretos en claro en cualquier parte del volcado (mismo motor
  que `--loot`).
- `--linpeas`: lo que linPEAS marca como «95% vector de escalada» (rojo sobre amarillo), `sudo`
  que conserva `LD_PRELOAD`/`LD_LIBRARY_PATH`, versión de sudo dentro de un rango con CVE
  (heurístico, avisando de los parches retroportados), `/etc/passwd`, `/etc/shadow` y
  `docker.sock` con permisos abiertos, exports NFS con `no_root_squash`, cron de root que
  ejecuta algo en una ruta típicamente escribible, las CVE de exposición alta del
  linux-exploit-suggester que linPEAS lleva dentro, y secretos en claro.

### Fixed

- `--winpeas` no reconocía el formato propio de winPEASexe en casi nada: los privilegios
  (`SeXxxPrivilege: SE_PRIVILEGE_ENABLED`) no casaban con ningún patrón y AlwaysInstallElevated
  solo se entendía como volcado de registro, no con la frase de winPEAS (ni la antigua
  `AlwaysInstallElevated set to 1 in HKLM!` ni la actual `HKLM policy value: 1`). Un volcado
  real salía prácticamente vacío.
- Un volcado guardado desde PowerShell con `>` es UTF-16: se leía como UTF-8 y no casaba
  ningún patrón. Ahora se detecta la codificación (BOM o NULs alternos).
- Los privilegios presentes pero `Disabled` se descartaban en silencio. El token los posee y el
  proceso puede activarlos; ahora salen, indicando que hay que activarlos antes.
- Sobre un volcado entero de winPEAS, cualquier proceso, autorun o tarea bajo `C:\Program
  Files\…` se reportaba como "ruta de servicio sin comillas". En un volcado de winPEAS se usa
  ahora su veredicto por servicio (`No quotes and Space detected`); el barrido genérico queda
  solo para pegados sueltos de `sc qc` / `wmic service`.

### Notes

- Sin test dedicado: la detección de winPEAS por cabecera `[+]` de `winPEAS.bat` (solo se ha
  verificado el formato del ejecutable C#).

## [2.34.2] - 2026-12-16

Revisión a fondo de la integración con certipy (AD CS), contrastada contra el código real de
certipy 5.1.0 y 4.8.2, más el arreglo de la "Duración:" del resumen final.

### Fixed
- **`certipy find` moría en DCs con LDAPS roto y no se reintentaba** (operator-reported en vivo,
  HTB Voleur: 636 abierto pero sin TLS —nmap lo daba 'tcpwrapped'—; certipy 5.1.0 salía con
  `socket ssl wrapping error: [Errno 104] Connection reset by peer` pese a llevar `-k -target` y
  la credencial ya validada). certipy habla LDAPS **por defecto**; ahora, si el find falla por
  algo que no sea credencial/KDC, se repite UNA vez por LDAP plano. El nombre del flag se lee de
  la ayuda del certipy instalado (`-ldap-scheme` en v5, `-scheme` en v4: pasar el de la otra
  versión tumba el comando). Si el reloj se ha vuelto a desviar (KRB_AP_ERR_SKEW), se
  re-sincroniza y se repite, igual que en `_kerberos_fallback`.
- **Falsos positivos de ESC por leer los "Remarks"**: los códigos ESC se sacaban con un
  `findall` sobre TODA la salida, y certipy escribe en `[*] Remarks` notas que no son hallazgos
  (`ESC2/ESC3 Target Template: ... This is not a vulnerability by itself`, `ESC8: Channel Binding
  couldn't be verified`). Una plantilla ESC1 con esquema v1 salía además como ESC2+ESC3 (con sus
  cadenas de pasos), y una CA con Web Enrollment HTTPS sin verificar salía como ESC8 **crítica**.
  Ahora solo cuentan los de `[!] Vulnerabilities`.
- **"AD CS presente (hay CA)" en dominios SIN AD CS**: se miraba la cabecera `Certificate
  Authorities`, que certipy imprime siempre (`: [!] Could not find any CAs`). Ahora hace falta un
  `CA Name` real; desaparece también el recordatorio de ESC5/10/12/14 en dominios sin CA.
- **Plantilla equivocada con varias vulnerables**: todos los comandos usaban la primera plantilla
  del listado. Ahora cada ESC lleva la plantilla a la que certipy se lo atribuye.
- **Timeout o cuelgue de certipy pasaba por "sin hallazgos"**: solo se detectaba el `[-] Got
  error:`. Un timeout (120 s) o un traceback no dejaban ningún aviso. Ahora salen como "no llegó
  a enumerar" con la causa (y el propio texto del error de certipy cuando lo hay).
- **Contraseña vacía**: con `-p ""` certipy la pide por `/dev/tty` y el run se quedaba parado
  hasta el timeout. Ahora se pasa `-no-pass`.
- **Comandos certipy sugeridos que no funcionaban en el DC donde se sugerían**: con NTLM
  restringido les faltaba `-k -target`, y con LDAPS roto el esquema LDAP. Ahora heredan lo que
  ese DC ha demostrado necesitar (también los de Shadow Credentials); `req`/`ca` apuntan al host
  real de la CA (`DNS Name`), que no siempre es el DC.
- `certipy shadow list` sugerido: con hash mostraba `-p <hash>` (certipy quiere `-hashes`) y
  entrecomillaba dos veces la contraseña.
- El `certipy req` del razonador de rutas de ataque omitía `-ca`, que certipy exige.
- **"Duración:" inflada por el propio `ntpdate` de palantir**: el tiempo total se medía con el
  reloj de pared, y la sincronización de reloj para Kerberos lo adelanta a mitad de run (visto en
  vivo: un `--resume` de minutos reportó "8h 1m 57s", exactamente el salto de `ntpdate`). Ahora
  se mide con `time.monotonic()`. Sin test propio: vive dentro de `run_one`.

## [2.34.1] - 2026-12-16

### Fixed
- **`_kerberos_fallback` confundía clock skew con credencial inválida** (operator-reported en
  vivo, HTB Voleur: «ryan.naylor» con password CORRECTA). Tras un STATUS_NOT_SUPPORTED, el
  reintento automático por Kerberos ('-k') puede chocar con KRB_AP_ERR_SKEW/'Clock skew too
  great' (reloj local desincronizado con el DC) — el KDC rechaza el ticket ANTES de comprobar
  la credencial, pero el código trataba CUALQUIER fallo del reintento igual: "NTLM y Kerberos
  coinciden en rechazarla, probablemente inválida". `_try_clock_sync` (el mismo auto-ntpdate
  que ya usa el footprint de Kerberos/puerto 88) existía en el fichero pero nunca se llamaba
  desde aquí — si el reloj se había vuelto a desviar para cuando corre la Fase 5d (bastante más
  tarde en el run), la sincronización de un solo tiro del principio ya no bastaba. Ahora, al
  detectar KRB_AP_ERR_SKEW en el '-k', se re-sincroniza y se reintenta UNA vez más; si YA
  autentica, se trata como el camino normal de "arreglado solo". Si sigue desviado incluso tras
  eso (ntpdate no instalado, sin sudo cacheado, sin red NTP…), sale un hallazgo 'media'
  diferenciado ("NO CONCLUYENTE" por clock skew, con next-step manual de `ntpdate`) en vez del
  mensaje de "probablemente incorrectos" — mismo criterio que ya usaba el bloque de
  GetUserSPNs/GetNPUsers (Kerberoast/AS-REP) para el mismo error.

## [2.34.0] - 2026-12-16

Continuación del troceo de funciones gigantes que v2.32.0 dejó documentado como pendiente
("Queda para otra sesión, con tests dedicados de esa refactor concreta"). Sin cambios de
comportamiento: cada split se verificó con el selftest/golden como red y, para `build_html`,
con un diff byte a byte de su salida sobre 7 escenarios sintéticos antes/después.

### Internal
- **`build_html` troceado en 11 helpers puros** (`_html_actionable_block`, `_html_cards`,
  `_html_ports_table`, `_html_footprint_sections`, `_html_host_scripts`, `_html_web_fuzzing`,
  `_html_vuln_block`, `_html_cve_block`, `_html_header_meta`, `_html_prelim_banner`,
  `_html_quick_wins`, `_html_toc`, `_html_appendices`) más la constante `HTML_LEGEND`; `build_html`
  queda como orquestador. De paso, el conteo de EDB-IDs distintos (antes recalculado dos veces —
  una para la píldora del bloque de exploits, otra para el TOC, sobre el mismo `rows_v`) se
  computa una sola vez en `_html_vuln_block` y se reutiliza en el TOC.
- **`fp_web_slow` troceado en 4 helpers** (`_fp_web_nikto`, `_fp_web_nuclei`, `_fp_web_cms`,
  `_fp_web_crawl`), cada uno con su propio guard (`if NIKTO`/`if CMS_SCAN and ...`/`if CRAWL`)
  movido dentro para que el orquestador los llame sin condición. Nuevo test de integración que
  ejercita los 4 flags (`NIKTO`+`NUCLEI`+`CMS_SCAN`+`CRAWL`) a la vez a través de `fp_web_slow` —
  antes solo existía cobertura directa de la vía Nikto en solitario.
- **`_dump_sam_lsa` troceado en 6 helpers** (`_dump_sam`, `_dump_lsa`, `_dump_lsassy`,
  `_dump_iis`, `_dump_creds_batch1`, `_dump_posture_batch2`); `_dump_sam_lsa` queda como
  orquestador (construye `auth`/`base_cmd` una vez, llama a los 6 en secuencia, limpia el
  temporal de credenciales en el `finally`).
- **`_creds_enum` troceado por protocolo** en `_creds_enum_smb` y `_creds_enum_ldap` (esta
  última, con diferencia el bloque más grande del fichero: delegación, AS-REP/Kerberoasting,
  AD CS, grupos privilegiados, BloodHound/ldeep...) más `_creds_enum_fix_certipy_bin` (la
  reescritura del binario `certipy`/`certipy-ad` mostrado, que corre para ambos protocolos);
  `_creds_enum` queda como orquestador (prólogo con `sec_file`/closures `A()`/`mask()`, despacho
  por `np` y limpieza en el `finally`).
- **`run_one`, `provided_creds_check` y `fp_smb` siguen SIN trocear** — a diferencia de los
  cuatro anteriores (edición mecánica directa), estos necesitan trazar con cuidado entre 7 y
  25-30 variables compartidas entre ramas (y `run_one` tiene closures anidados que mutan
  `web_hits` bajo un `threading.Lock()` desde hilos de fuzzing reales: un split mecánico ahí
  arriesga romper en silencio la exclusión mutua). Queda para una sesión dedicada, con un
  rediseño del flujo de datos (objeto de contexto) y tests de concurrencia nuevos en vez de un
  cut-paste.

## [2.33.0] - 2026-12-16

### Added
- **`--cve`: CVEs conocidos vía NVD (Fase 5b-bis, opt-in).** Complementa `searchsploit`
  (Fase 5b, offline, solo exploits con PoC público y una severidad ESTIMADA por título):
  por cada producto+versión que nmap detectó, consulta la API 2.0 pública de NVD
  (`services.nvd.nist.gov`) y trae **severidad CVSS oficial** (v3.1/v3.0/v2) y CVEs sin
  exploit público. Usa los datos de CPE de cada CVE para decir si la versión detectada
  cae `en rango` / `fuera de rango` / `sin verificar` (NVD no acotó versión) respecto al
  rango vulnerable documentado, en vez de solo "el nombre del producto coincide". Los
  `fuera de rango` se cuentan pero no se listan uno a uno (ruido ya descartado). Nueva
  sección propia en consola, `report.html` y `report.md` (independiente de la tabla de
  exploits de searchsploit). `--nvd-key APIKEY` (clave gratuita de NVD) sube el
  rate-limit de 5 a 50 peticiones/30s — sin ella `--cve` funciona igual, solo más
  despacio en un objetivo con muchos servicios distintos. OFF por defecto: hace
  peticiones de red reales contra un tercero. Respeta `--resume` (un `--resume` sin
  `--cve` no reutiliza ni muestra datos de NVD de un run anterior que sí los pidió).

### Internal
- Nuevos helpers puros testeados sin red: `_nvd_cvss` (CVSS v3.1>v3.0>v2), `_nvd_cpe_version_status`
  / `_nvd_cve_status` (rango de versión vía CPE, reusando `_ver_tuple`/`_ver_lt`/`_ver_le`
  ya existentes) y `_nvd_parse`. Rate-limit con `_NvdThrottle` (ventana deslizante,
  reloj/sleep inyectables — mismo patrón que `_FuzzLive`). `nvd_cve_search` reutiliza el
  agrupado producto+versión y `_ss_terms` de `vuln_search`.

## [2.32.0] - 2026-12-16

Repaso general pedido por el operador ("dale un buen repaso a palantir de cosas que mejorar"),
no motivado por un fallo concreto en campo. Se auditó el fichero completo (tamaño de funciones,
`except`/`pass` silenciosos, cobertura de `--selftest`, CI, empaquetado, paridad README) y se
implementaron todos los puntos salvo uno, que se deja documentado como limitación deliberada.

### Security
- **Descargas de herramientas externas ahora verifican SHA-256.** `--install-missing` descargaba
  binarios/scripts de GitHub (kerbrute, brutespray, Linux Exploit Suggester, el script de crt.sh)
  solo por HTTPS, sin comprobar integridad: un release comprometido o un MITM en la cadena de CDN
  pasaba sin aviso. Ahora cada descarga se compara contra un hash SHA-256 fijado en el código; si
  no coincide, se descarta el fichero y se avisa — nunca se ejecuta algo que no coincide.
- **Carpeta de resultados creada en 0700.** `~/htb/<ip>/` (credenciales en claro, hashes NTLM,
  volcados SAM/LSA) se creaba con el umask del proceso — bajo `sudo` eso podía dejarla legible
  por otros usuarios locales. Ahora se fuerza `0700` tras crearla (y tras devolver la propiedad
  al usuario real).

### Changed
- **`--resume` ya no da por completa una lista de ffuf cortada a medias.** Cada lista de ffuf que
  termina (por agotar el diccionario, no por `-maxtime`/Ctrl-C/presupuesto) deja un marcador
  `.done` junto a su JSON; `--resume` solo salta una lista si encuentra ese marcador — una
  cortada se relanza. Un JSON de una versión anterior a 2.32.0, sin marcador, se relanza una vez
  (y a partir de ahí ya queda marcado).
- **Las wordlists por defecto van de pequeña a grande** (antes el orden era el de llegada de
  `--profile`/`-w`), y hay un **presupuesto global de ffuf por puerto** (`--fuzz-budget MIN`,
  nuevo flag): 30 min por defecto, 60 con `--tunnel`, 90 con `--stealth`. Al agotarse, las listas
  que quedan se saltan y el informe lo marca como cobertura **PARCIAL** — antes una lista grande
  al final del presupuesto de tiempo total se comía el margen de las demás sin avisar.
- **CI (`selftest.yml`):** el job de lint corre `ruff check` y `mypy` también sobre `tests/`
  (antes solo cubría `palantir.py`); la matriz de test pasó a Python 3.10–3.13 (3.8/3.9 están
  EOL); `requires-python` subió a `>=3.10` en `pyproject.toml`.
- **`--selftest` sin esperas de reloj real.** Los ~33 `time.sleep` y las esperas de subproceso
  usados para probar temporizadores/timeouts (`_FuzzLive` con throttle, el kill de
  `_run_ffuf_stream`...) usan ahora un reloj inyectable en vez de dormir de verdad — misma
  cobertura, un `--selftest` bastante más rápido de pared (la CPU ya era baja).

### Internal
- **`selftest()` se movió a `palantir_selftest.py`** (archivo nuevo, hermano de `palantir.py`).
  Eran ~9.3k líneas — el 29% del fichero instalado — para una función que solo corre con
  `--selftest`. Se carga de forma perezosa: `python3 palantir.py` sin `--selftest` nunca lee ni
  compila ese fichero (verificado con `strace`). Se exec'a con el mismo `__globals__` de
  `palantir.py` (no es un `import` normal) para que los `globals()["x"] = fake` que mockean
  funciones durante los tests sigan parcheando el namespace real. `pyproject.toml` lo añade a
  `py-modules` para que `pip`/`pipx` lo instalen como módulo hermano; verificado con un build +
  instalación en venv limpio.
- **`main()` troceado parcialmente.** El bloque de 78 `add_argument(...)` (código puramente
  declarativo, sin ninguna rama) se extrajo a `_build_argparser()`; verificado byte a byte que el
  `--help` no cambia. El resto de funciones grandes (`_creds_enum`, `run_one`, `_dump_sam_lsa`,
  `provided_creds_check`, `fp_smb`, `fp_web_slow`, `build_html`) se revisaron pero **no** se
  trocearon esta vez: encadenan 15-20 variables locales compartidas entre ramas (y `run_one`
  además tiene un closure anidado que captura decenas de ellas por referencia) — un split mecánico
  ahí no es un cut-paste, necesitaría rediseñar el flujo de datos (p. ej. un objeto de contexto), y
  el riesgo de regresión silenciosa es real incluso con el selftest/golden como red. Queda para
  otra sesión, con tests dedicados de esa refactor concreta.
- **`except ...: pass` reemplazados por `_dbg(...)`** en los bloques donde el fallo silencioso
  podía ocultar un bug real (no los que son recuperación esperada de una herramienta opcional
  ausente) — visibles con `--verbose`, sin cambiar el comportamiento por defecto.
- **Tests nuevos para 12 funciones sin cobertura directa**: `fp_ftp`, `fp_smtp`,
  `fp_subdomains`, `_dns_axfr_against`, `_kerbrute_run_pass`, `cc_oracle`, `_acl_chain_cmds`,
  `fp_finger`, `fp_snmp`, `_db_enum_mssql`, `_run_diff`, `_run_ffuf_stream`.
- Dos caracteres de ancho cero (U+200B) invisibles en un comentario quedaron eliminados.

### Docs
- **README.es.md llevaba sin las secciones "Why"/"Pivoting / tunneling"/"Safe for exam use"**
  desde que se añadieron en inglés — nunca se tradujeron, ni el propio Índice de README.es.md las
  enlazaba. Añadidas como "Por qué" / "Pivoteo / túneles" / "Uso seguro en examen".
- **`--fuzz-budget` no estaba documentado en ninguna de las dos tablas de Flags** (existía en
  `--help` desde antes de esta versión). Añadido a ambos README.

## [2.31.0] - 2026-12-15

Reportado en vivo contra HTB Shocker (`--crawl --nuclei --nikto --cms-scan`, Ctrl-C durante ffuf):
el informe final salió SIN ningún resultado de ffuf — los escáneres lentos corrían antes, ffuf solo
volcaba su JSON al terminar cada lista (3 listas × hasta 600 s) y un Ctrl-C lo tiraba todo. Y aun
dejando acabar, `/cgi-bin/user.sh` (el foothold de Shocker) era **imposible de encontrar**: ffuf solo
recursa ante un redirect (un `403 /cgi-bin/` no se entra) y la lista de extensiones de Apache no
tenía `.sh`. Verificado con ffuf 2.1.0 real contra un servidor estilo Shocker.

### Added
- **ffuf en vivo → informe.** ffuf corre con `-json` y palantir lee su stdout según llega: cada ruta
  nueva entra en `report.html`/`report.md`/`findings.json` en segundos (refresco limitado a 1 cada
  ~5 s) y una línea de progreso en terminal resume lo más nuevo. Si esa ffuf no soporta `-json`
  (exit 2) cae al modo clásico. El `-o` JSON sigue siendo la lista autoritativa (merge sin duplicar).
- **Seguimiento CGI.** Si el fuzzing raíz descubre un directorio CGI (`cgi-bin`, `cgi`, `cgi-sys`,
  `cgi-local`), palantir fuzzea DENTRO con extensiones de script (`.sh,.pl,.cgi,.py`; en Windows
  `.pl,.cgi,.py,.bat,.cmd,.exe`) y una lista CGI corta ∪ `dirb/common.txt`. Cada script hallado es un
  hallazgo (`.sh` → **alta**, candidato directo a Shellshock CVE-2014-6271; resto → media) con comandos
  para probar A MANO (`curl`, sonda `User-Agent: () { :; }; …` vía `/bin/bash -c "id"` —`/bin/id` no
  existe en Ubuntu 16.04—, y `nmap --script http-shellshock --script-args uri=…`). palantir no lanza
  el exploit.
- **Sembrado de nuclei y katana** con los directorios/rutas interesantes que ffuf descubrió (hasta 12
  `-u` extra por puerto). nikto sigue sobre la raíz.

### Changed
- **Orden de fases: descubrimiento antes de escaneo.** La Fase 6 (ffuf) corre ahora ANTES de la 5e
  (nikto/nuclei/cms-scan/crawl) para poder sembrarlos; la 7/7b (vhosts) sigue después.
- **Ctrl-C durante el fuzzing de directorios** corta SOLO esa fase y conserva lo hallado (antes
  abortaba y se perdía); el run sigue con el resto de fases. Un 2º Ctrl-C aborta el run entero.

### Tests
- `--selftest`: `_ffuf_parse_stream_line` (ANSI, avisos, basura), `_ffuf_rec_to_hit`, `_FuzzLive`
  (dedup, throttle con reloj inyectado, merge sin catch-all), `_live_sample`, `_cgi_dirs_from_hits`,
  `_cgi_scripts_from_hits`, `_cgi_findings`, `_cgi_wordlist`, `_seed_urls`.

## [2.30.5] - 2026-12-14

Reportado en vivo contra HTB Voleur (2ª confirmación, writeup propio): el auto-fix de Kerberos
de 2.29.0 ("que palantir haga todo solo") escribía un `/etc/krb5.conf` que, en la práctica,
seguía fallando con `NT_STATUS_NOT_SUPPORTED` — y lo peor, cuando fallaba lo reportaba como
"la credencial probablemente está mal" en vez de "mi propio krb5.conf está mal hecho".

### Fixed

- **`kdc`/`admin_server` con la IP del DC, en vez de su FQDN, no basta.** `_krb5_conf_content`
  usaba la IP a propósito (MIT krb5 la acepta como literal) para no depender de que el FQDN ya
  estuviera en `/etc/hosts` — pero nxc/impacket traen su PROPIA implementación de Kerberos en
  Python (no llaman a las librerías del sistema), más estricta con esto que un `kinit` real:
  con la IP ahí, seguía fallando; solo se arregló con el FQDN. Ahora `_krb5_conf_content` usa el
  FQDN del DC (`dc_host`, ya capturado antes en el run — ver 2.30.4) cuando se conoce, con la IP
  como último recurso si no. `_maybe_add_krb5_hosts_entry` (nueva) añade la entrada
  IP+FQDN+dominio a `/etc/hosts` ella sola si hace falta, sin esperar a `maybe_add_hosts` (que
  corre más tarde en el run) — mismo patrón no interactivo (`sudo -n`) que el resto del
  auto-fix. `maybe_setup_krb5`/`_kerberos_fallback` ahora reciben y propagan `dc_host`.

## [2.30.4] - 2026-12-14

Reportado en vivo contra HTB Cicada (continuación de 2.30.3, mismo objetivo): el fix de
`-target {dc_host}` en `certipy find` quedaba sin efecto porque `dc_host` nunca se rellenaba
contra este DC concreto, y por separado `certipy find` puede fallar en silencio sin que
palantir se diera cuenta — entre los dos, la ESC8 real del objetivo (Web Enrollment por HTTP)
nunca llegó a reportarse y el operador tuvo que descubrirla a mano.

### Fixed

- **`dc_host` se quedaba en `None` contra un DC endurecido, dejando sin efecto el fix de
  `-target` de 2.30.3.** `netbios_computer_name()` depende de que `rdp-ntlm-info`/
  `smb-os-discovery`/`nbstat` hayan devuelto el nombre NetBIOS — y un DC con SMB firmado sin
  sesión anónima y NTLM restringido (el caso real) deja los tres sin ese dato. Como
  `_dc_host_guess` solo miraba esa fuente, `certipy find -k` seguía sin `-target` pese a que el
  fix ya estaba en el código, y fallaba con `KDC_ERR_S_PRINCIPAL_UNKNOWN` — exactamente lo que
  pasó en vivo. El FQDN real (`dc-jpq225.cicada.vl`) SÍ estaba disponible: `discover_domains()`
  ya lo había capturado del `dnsHostName`/`serverName` de LDAP rootdse unas fases antes. Ahora
  `_guess_dc_host()` (nueva, pura, testeable) recurre a esa lista cuando los 3 scripts de NetBIOS
  no dieron nada, con el mismo criterio ya usado para `hostname_disp` en `write_reports`
  (descarta el dominio base y artefactos de zona DNS tipo `DomainDnsZones`).
- **`certipy find` fallaba en silencio (rc==0) sin que palantir lo notara.** Cuando certipy no
  llega a enumerar nada por un error de Kerberos/LDAP/RPC a medio camino, captura su propia
  excepción e imprime `[-] Got error: ...` — pero NO relanza ni sale con código != 0, así que el
  paso se marcaba como OK ("✓") con 0 plantillas y 0 CAs, y el operador no tenía forma de
  distinguir "sin plantillas vulnerables" de "no se llegó a mirar". Ahora `_certipy_find_failed()`
  detecta ese marcador: el paso se marca como fallido aunque `rc==0`, y se añade un hallazgo
  "media" explícito avisando que el enum de AD CS no se completó.
- **ESC8 (Web Enrollment por HTTP, propiedad de la CA) se trataba como si fuera una plantilla
  vulnerable más.** `certipy find -vulnerable` marca ESC8 en la CA incluso con CERO plantillas
  vulnerables (el caso real: 33 plantillas, ninguna ESC1-7/9/11/13/15/16, pero la CA sí tenía
  web enrollment por HTTP) — y el código generaba un hallazgo "plantilla(s) vulnerable(s) ESC8"
  con un `certipy req -template TEMPLATE` sin plantilla real que pedir (el placeholder ni
  siquiera era sustituible). Ahora ESC8 se separa del resto de ESCs: genera su propio hallazgo
  crítico con el camino real (relay NTLM contra `/certsrv`, mismo texto que el hallazgo gemelo
  de `enum_ca` anónimo para no duplicarse), y el par `certipy req`/`certipy auth` solo se
  construye cuando hay de verdad un ESC de plantilla.

## [2.30.3] - 2026-12-14

Reportado en vivo contra HTB Cicada, misma credencial «Rosie.Powell» confirmada válida SOLO
por Kerberos (NTLM restringido en el DC, ver 2.30.2): dos problemas más en la misma cadena.

### Fixed

- **`certipy find` con Kerberos fallaba con `KDC_ERR_S_PRINCIPAL_UNKNOWN`.** Sin `-target`
  (el FQDN del DC), certipy no puede armar el SPN del TGS y lo intenta a partir de `-dc-ip`
  (una IP, no un principal válido) — el propio certipy avisa ("Target name (-target) not
  specified and Kerberos authentication is used. This might fail") y acto seguido falla
  ("Server not found in Kerberos database"), aunque la MISMA credencial ya estuviera
  confirmada válida por Kerberos en LDAP/SMB. Ahora `_creds_enum` añade `-target {dc_host}`
  (el FQDN ya capturado antes en el run) a `certipy find` cuando la credencial requiere `-k`.
- **El next-step de AS-REP roast/Kerberoast mostrado junto al hallazgo de Kerberos venía SIN
  `-k` y era redundante.** `fp_ldap` deja, en el footprint anónimo, dos next-steps genéricos
  de roasting con el placeholder `DOMINIO/USER:PASS` — que `_fill_cred_placeholder` rellena a
  ciegas con la credencial real en cuanto se confirma. Pero `_creds_enum` YA ejecuta ese mismo
  roasting automáticamente (con `-k` si hace falta) nada más validar la credencial por
  SMB/LDAP, así que el placeholder relleno quedaba doblemente mal: redundante (el trabajo ya
  se hizo solo) y, con NTLM restringido, roto (sin `-k`, falla siempre con "NTLM negotiation
  failed"). Ahora `_fill_cred_placeholder` quita esos dos next-steps en cuanto hay una
  credencial real que rellenar — el roasting automático de `_creds_enum` ya cubre ese terreno.

## [2.30.2] - 2026-12-14

Dos bugs/gaps más, reportados en vivo contra HTB Voleur en el mismo run que destapó el de
2.30.1 (`--resume` justo tras actualizar la versión, más una captura del informe mostrando el
fallo WinRM de las tres credenciales `svc_winrm`/`svc_ldap`/`svc_iis`).

### Fixed

- **`--resume` dejaba hallazgos duplicados/obsoletos para la misma credencial tras un cambio de
  versión.** `_merge_creds_provided_footprint` deduplicaba por texto exacto (`_norm_finding_key`),
  así que el hallazgo VIEJO (con la redacción de antes de 2.30.1) y el NUEVO (con la redacción de
  2.30.1) convivían para la misma credencial `svc_winrm`, porque el texto había cambiado entre
  versiones. Ahora `_finding_cred_users` extrae el usuario citado entre `«…»` en cada hallazgo
  per-credencial y el merge descarta cualquier hallazgo VIEJO cuya credencial también aparezca en
  algún hallazgo NUEVO — sin importar si la redacción coincide o no.
- **Fallos de WinRM pasaban en silencio cuando nxc no puede hablar Kerberos.** El módulo WinRM de
  nxc/netexec no sabe hablar Kerberos (limitación propia, no del DC) y falla con "This may indicate
  NTLM is not supported and nxc / winrm only support NTLM currently" — un texto que
  `_ntlm_restricted_indeterminate` no reconoce (no es `STATUS_NOT_SUPPORTED`). Resultado: ni
  reintento por Kerberos ni hallazgo alguno, aunque la MISMA credencial ya estuviera confirmada
  válida por Kerberos vía LDAP/SMB en el mismo run. Nuevo `_winrm_ntlm_only_indeterminate` detecta
  este texto y añade un aviso (una vez por protocolo) explicando que el fallo es una limitación de
  la herramienta, no prueba de que la credencial esté mal.
- **El next-step de WinRM por Kerberos sugería un comando que SIEMPRE falla.** Cuando una
  credencial solo autenticaba por Kerberos (NTLM restringido), `_cred_use_cmd` sugería `nxc winrm
  … -k` como "confirmación" — pero el punto anterior ya deja claro que esto nunca funciona contra
  WinRM. Ahora sugiere la cadena que SÍ funciona (confirmada en vivo): `impacket-getTGT` para sacar
  el TGT, `export KRB5CCNAME=…`, y `evil-winrm -i DC -u USER -r REALM -K user.ccache` (ticket, no
  contraseña — evil-winrm no tiene flujo Kerberos propio con contraseña).

## [2.30.1] - 2026-12-13

Reportado en vivo contra HTB Voleur: la credencial aportada `svc_winrm` fue rechazada por NTLM
con `STATUS_NOT_SUPPORTED`, palantir reintentó solo por Kerberos (`-k`, krb5.conf propio) — y el
KDC la rechazó TAMBIÉN. Pese a eso, el hallazgo/next-step seguían siendo el genérico "puede ser
NTLM restringido, reintenta por Kerberos", como si `-k` no se hubiera probado todavía: engañoso,
porque ya se había probado y había fallado igual.

### Fixed

- **`STATUS_NOT_SUPPORTED` tras un reintento Kerberos YA fallido ya no repite el consejo
  genérico.** `_kerberos_fallback` ahora distingue (vía un 4º valor de retorno, `attempted`) entre
  "nunca se llegó a intentar `-k`" (sin dominio, krb5.conf no se pudo dejar listo) y "se intentó
  `-k` de verdad y el KDC también la rechazó". En `_reuse_chain` y `provided_creds_check`, cuando
  SÍ se intentó y falló por ambos (NTLM y Kerberos), el hallazgo pasa a decir que la credencial
  probablemente está mal (usuario/contraseña incorrectos, cuenta deshabilitada/bloqueada) en vez
  de reiterar "prueba `-k`" — y ya no se añade `_nxc_kerberos_retry_cmd` como next-step, que
  repetiría exactamente el `/etc/krb5.conf` + `-k` que ya se acaba de ejecutar y fallar.

## [2.30.0] - 2026-12-13

Pedido en vivo, directo: "que avise si ya hay un escaneo en la carpeta" — reportado dos veces
seguidas ("se me olvida poner --resume y me borra todo"). El problema real: nmap sobrescribe
sus propios XML (`<outdir>/<ip>/nmap/`) MUCHO antes de que se guarde ningún informe nuevo, así
que un `Ctrl-C` en cuanto el operador se da cuenta ya no salva el escaneo anterior — los
ficheros ya estaban reescritos.

### Added

- **Aviso (y confirmación, si hay terminal) antes de sobrescribir un escaneo anterior.** Si
  `<outdir>/<ip>/findings.json` ya existe (de un run previo) y el run actual NO lleva
  `--resume`, palantir avisa bien visible ANTES de tocar nada (ni siquiera crea `nmap/`/`web/`
  todavía) y, con terminal, pregunta explícitamente si sobrescribir de todos modos (por
  defecto: abortar ESE objetivo, el resto de la lista sigue si se dieron varios). Sin terminal
  (scripts) o con `--jobs` (sin prompts, ya avisado aparte), solo avisa y continúa — mismo
  criterio que el resto de confirmaciones de palantir (`preflight`, `maybe_add_hosts`): nunca
  bloquear un uso no interactivo con un prompt que nadie va a responder.

## [2.29.2] - 2026-12-13

Seguimiento directo de v2.29.1: el looteo de shares (`--loot`) seguía sin funcionar con una
credencial Kerberos-only pese a que `_smbclient_auth` ya llevaba `-k`. El operador diagnosticó
el porqué probando `smbclient` real a mano contra el mismo HTB Voleur: con la IP como UNC
(`//10.129.232.130/IT --use-kerberos`) da `NT_STATUS_NOT_SUPPORTED` aunque `/etc/krb5.conf` y
el reloj ya estén correctos; con el **hostname** (`//dc.voleur.htb/IT`) autentica bien.
Confirmado con `kinit`/`klist` aislado (TGT obtenido sin problema) que el fallo no era de
Kerberos en sí, sino de cómo smbclient construye el SPN `cifs/host` — necesita el hostname del
DC, no su IP (a diferencia de nxc/impacket, que no tienen este requisito).

### Fixed

- **`_loot_share`/`_smbclient_auth`: el looteo real de shares por Kerberos usaba la IP como
  UNC.** Ahora `_creds_enum` calcula el FQDN del objetivo (`netbios_computer_name` + dominio,
  ya recogidos en la Fase 2 — sin red extra) y, cuando la credencial autenticó por Kerberos
  (`use_krb`), se lo pasa a `_loot_share` como `smb_target`: el UNC pasa a ser
  `//dc.voleur.htb/share` en vez de `//10.129.232.130/share`, con `-I 10.129.232.130` añadido
  para que la conexión TCP siga yendo por la IP (no depende de que el hostname resuelva por
  DNS/hosts, solo hace falta como string para el SPN). Sin Kerberos o sin hostname conocido,
  se sigue exactamente igual que antes (target = IP).

## [2.29.1] - 2026-12-13

Seguimiento directo de v2.29.0: probado en vivo contra el MISMO HTB Voleur, el arreglo
automático de Kerberos funcionó (LDAP y SMB arreglados solos, backup de `/etc/krb5.conf`
incluido), pero el operador reportó tres fallos al repetir a mano los comandos que palantir
sugería o ejecutaba con esa misma credencial: `GetNPUsers`/`GetUserSPNs` daban
`NTLM negotiation failed`, `dacledit` daba `invalidCredentials`, y el looteo de shares
("no ha hecho looteo") no sacó nada de IT/NETLOGON/SYSVOL pese a ser legibles. Causa: el
`use_krb` de v2.29.0 solo llegaba al `A()` de nxc y a `certipy find` — varios sitios de
`_creds_enum` que construían su propia identidad NTLM `domain/user:pass` se quedaron sin `-k`.

### Fixed

- **`GetUserSPNs`/`GetNPUsers` (EJECUTADOS por palantir, no solo next-step): falso negativo
  real en DC con NTLM restringido.** Sin `-k`, estas dos llamadas fallaban en silencio
  (`NTLM negotiation failed`) y, como el código solo distingue "hashes encontrados" de
  "coincide el regex de reloj desincronizado", el fallo no entraba en ninguna de las dos ramas
  y se reportaba como "sin SPNs roasteables" / "sin cuentas AS-REP" — cuando en realidad el
  check nunca llegó a autenticar. Ahora llevan `-k` (vía `use_krb`) igual que el resto de la
  credencial.
- **`secretsdump -just-dc-user krbtgt` (chequeo de DCSync, EJECUTADO) y sus dos next-steps
  derivados** (`-just-dc` completo, `impacket-lookupsid`): mismo arreglo.
- **`impacket-dacledit` (next-step manual de "ACL de 'Domain Admins'")**: el operador lo
  copió tal cual y le dio `[-] automatic bind not successful - invalidCredentials`; ahora el
  next-step incluye `-k` cuando aplica.
- **`secretsdump -just-dc` del atajo "DCSync viable por membresía de grupo"**: mismo arreglo.
- **Next-step final `nxc ldap --bloodhound`** (al final del bloque LDAP): mismo arreglo.
- **Looteo de shares ("no ha hecho looteo"): `_smbclient_auth` no tenía ninguna opción de
  Kerberos.** Con el DC restringiendo NTLM, `smbclient -U user%pass` fallaba en silencio y
  `recurse ON; ls` no devolvía nada — se reportaba como "0 ficheros" en vez de como un fallo
  de autenticación. `_smbclient_auth` acepta ahora `use_krb` y añade `-k` (Samba smbclient
  pide su propio TGT con la misma contraseña, igual que nxc/impacket con `-k`, usando el
  `/etc/krb5.conf` que ya escribió `maybe_setup_krb5`).

## [2.29.0] - 2026-12-13

Seguimiento directo de v2.28.2 (STATUS_NOT_SUPPORTED en HTB Voleur): el next-step de Kerberos
quedaba manual, y el operador señaló que si palantir no lo arregla solo, hay que relanzar el
análisis entero a mano para que el resto de la Fase 5d (shares/grupos/LAPS/gMSA/ACLs/AD
CS/DCSync…) use Kerberos también. Pedido en vivo, tres puntos: que si `/etc/krb5.conf` ya tiene
contenido se haga una copia de seguridad antes de sobrescribirlo, que palantir haga todo solo
(sin tocar nada a mano ni confirmar nada), y actualizar el README.

### Added

- **Arreglo automático de `STATUS_NOT_SUPPORTED` (NTLM restringido en el DC).** Cuando nxc
  rechaza una credencial aportada o reutilizada con este status (SMB/LDAP/WinRM/MSSQL), palantir
  ya no se limita a dejar el next-step manual: escribe `/etc/krb5.conf` él solo (mismo patrón NO
  interactivo que el `ntpdate` de `_try_clock_sync`: `sudo -n`, nunca espera una contraseña que
  nadie va a teclear) y reintenta la MISMA credencial con `-k`. Si autentica, el hallazgo lo deja
  explícito ("arreglado solo") y el resto de la enumeración de esa credencial (shares, grupos,
  pass-pol, rid-brute, LAPS, gMSA, PSO, obsolete, maq, daclread, `certipy find`…) sigue entera
  por Kerberos, no solo el login. Si no se pudo arreglar (sin dominio, sin sudo cacheado, el
  reintento con `-k` también falla…) cae al next-step manual de siempre, igual que antes de
  existir este arreglo.
- **Copia de seguridad de `/etc/krb5.conf` si ya tenía contenido.** A diferencia de `/etc/hosts`
  (que solo AÑADE una línea y convive con cualquier otro contenido), un `krb5.conf` con
  `[realms]`/`[libdefaults]` duplicados da comportamiento ambiguo — no se puede fusionar. Si el
  fichero ya tiene contenido (de otro engagement/realm), palantir hace `cp -p` a una copia con
  timestamp (`/etc/krb5.conf.palantir-bak.<fecha-hora>`) ANTES de sobrescribirlo, y lo deja dicho
  como hallazgo `info`. El `kdc`/`admin_server` que escribe es la IP del DC directamente (MIT
  krb5 acepta un literal de IP ahí), no un FQDN — evita depender de que `/etc/hosts` ya esté
  poblado en este punto del run (`maybe_add_hosts` corre más tarde).

## [2.28.2] - 2026-12-13

Visto en vivo contra **HTB Voleur**: `nxc smb IP -u ryan.naylor -p HollowOct31Nyt` rechazaba una
credencial CORRECTA con `STATUS_NOT_SUPPORTED` — el DC tenía NTLM restringido/deshabilitado
(GPO `Network security: Restrict NTLM`) y solo aceptaba Kerberos. palantir lo daba por un
simple rechazo de credencial más, sin ninguna señal distinta (igual que ya hacía con el fallo
CredSSP/aardwolf de RDP). Confirmado en vivo el arreglo real: `/etc/krb5.conf` con el REALM +
reloj sincronizado + `-k` — la IP SOLA como target ya vale, sin `--kdcHost` ni FQDN.

### Added

- **`STATUS_NOT_SUPPORTED` (SMB/LDAP/WinRM/MSSQL) ya no se trata como rechazo normal.** Nuevo
  hallazgo `media` + next-step de reintento por Kerberos cuando nxc devuelve este status con una
  credencial aportada o reutilizada: entrega el `/etc/krb5.conf` completo (realm en mayúsculas,
  `kdc`/`admin_server` al FQDN del DC), el `sudo ntpdate`, y el `nxc … -k` final — exactamente la
  cadena que funcionó en vivo contra Voleur. Mismo patrón que `_rdp_credssp_indeterminate`
  (CredSSP/aardwolf en RDP, v2.1x): un fallo "indeterminado" no es un `STATUS_LOGON_FAILURE`, y
  descartar la credencial sin decir por qué puede tirar una credencial VÁLIDA a la basura.

## [2.28.1] - 2026-12-13

Revisado el writeup público de **HTB Garfield** (la misma MV que motivó la detección de RODC en
v2.26.0) buscando huecos. Encontrado uno: el hallazgo `rodc-krbtgt` (cuenta `krbtgt_NNNNN` propia
de un RODC) no llevaba ningún next-step — se quedaba en "esto forja tickets RODC-scoped" sin decir
CÓMO. Añadida la cadena de forja completa, con la sintaxis real confirmada en el writeup.

### Added

- **Cadena de forja del Golden Ticket RODC-scoped.** El hallazgo `rodc-krbtgt` ahora adjunta:
  `impacket-lookupsid` (SID del dominio) → `impacket-ticketer -aesKey … -domain-sid … -rodcNo
  <N> -user-id 500 Administrator` (el número de RODC se extrae SOLO del propio nombre de cuenta
  `krbtgt_<N>`, sin adivinar) → `impacket-wmiexec -k` con el ticket forjado. La clave AES/NT
  sale de comprometer ESE RODC (`mimikatz lsadump::lsa /inject /name:krbtgt_<N>` o secretsdump
  contra él). `-rodcNo` es justo lo que limita el ticket al alcance de ese RODC — sin él,
  `ticketer.py` forjaría un Golden Ticket de DOMINIO con una clave que no es la del dominio y
  fallaría en el KDC. Todo next-step manual (forjar/usar tickets no es OSCP-safe).

## [2.28.0] - 2026-12-13

Lote nacido de revisar un run real contra **HTB Fluffy** (AD CS ESC16): arregla varios fallos
que el operador vio en vivo y **completa los 7 vectores de AD** que quedaban pendientes. Todo
sigue READ-ONLY / recommend-only — lo que no es OSCP-safe (escrituras, explotación) sale como
next-step manual, nunca se ejecuta.

### Fixed

- **Fuga de `repr` de objetos en el informe (scrubber).** `nxc --verbose` envuelto por el
  `RichHandler` partía las líneas de `<impacket…SHARE_INFO_1 object at 0x…>` en dos, y la mitad
  sin la dirección hex (`… object at`) se colaba en `report.html` (42 fugas en el run de Fluffy).
  `_NXC_OBJREPR_RE` ahora casa también el arranque de `repr` envuelto y la cola `0x…>` suelta.
- **`-hashes` sin `:` en comandos ejecutados en vivo (certipy / secretsdump).** La sonda de
  `certipy find` y la de DCSync (`secretsdump`) pasaban el hash NT pelado. `secretsdump` hace
  `hashes.split(':')` → **crash** (`ValueError`) con un hash sin `:`. Ahora se padean igual que
  GetUserSPNs/GetNPUsers: certipy `:<NT>`, secretsdump `<LM_vacío>:<NT>`.
- **LAPSv1 con usuario vacío se perdía (`_LAPS_HIT_RE`).** El regex exigía `User:\S+` (≥1
  no-espacio), pero LAPSv1 (`ms-Mcs-AdmPwd`) deja el usuario VACÍO (15 espacios de relleno) → no
  casaba y la contraseña LAPS legible no salía. Cambiado a `.*?` perezoso (v1 y v2, mismo módulo).
- **ESC16: `-upn` con UPN completo.** El `account update` de ESC16 ponía `-upn administrator`
  pelado; contra Fluffy en vivo eso daba *constraint-violation*. Ahora usa el UPN completo
  (`administrator@<dominio>`), como en el resto de la cadena.

### Changed

- **Guía ante `certipy req` que falla sobre túnel (RPC / "No route to host").** Tras investigar
  el método de `certipy req` v5 (RPC por named-pipe 445 → endpoint-mapper 135+dinámico; `-web`,
  `-dcom`, `-dynamic-endpoint` solo reordenan, no saltan el 135): el fallo de Fluffy era de RED
  (túnel/VPN/`/etc/hosts`), NO de flags. Nuevo next-step que lo explica y lista el diagnóstico.
- **`certipy-ad` NO está obsoleto ni tiene un "fork mantenido".** Aclarado en la guía: `certipy-ad`
  (apt/PyPI) ES la herramienta de **ly4k/Certipy**, el mismo código canónico y mantenido; no hay
  fork que lo supere. Se mantiene el binario `certipy-ad` y se añade el hint de versión
  (`certipy -v >= 5.0.0` para ESC16).
- **Retirado el `--trusted-for-delegation` muerto de nxc.** nxc lo dejó como stub `[REMOVED]`;
  palantir corría una orden que ya no hace nada. La delegación la cubren las queries ldapsearch
  unconstrained/constrained de `_creds_enum`.

### Added — los 7 vectores de AD que faltaban (todos read-only)

- **AD#1 — Enumeración de GPOs (`_parse_gpos`).** `ldapsearch (objectClass=groupPolicyContainer)`
  lista cada GPO con su GUID (el que pide `pygpoabuse -gpo-id`). Saber QUIÉN puede escribir exige
  parsear el SD binario → se resuelve con `nxc -M daclread -o TARGET_DN=<DN del GPO>` + BloodHound
  (next-steps). Hallazgo `info` (filtra los dos GPO por defecto).
- **AD#2 — Lista consolidada de `adminCount=1`.** El módulo `--admin-count` ya corría pero su
  salida solo quedaba en crudo; ahora es un hallazgo `info` con los objetivos de mayor valor
  (protegidos por AdminSDHolder) para dirigir kerberoast/AS-REP/ACL a ESAS cuentas primero.
- **AD#3 — Usuarios (no equipos) con `PASSWD_NOTREQD` (`_parse_pwd_not_required`).** Admiten
  contraseña VACÍA → candidatas a login sin contraseña. Separa los `$` (equipos, ya cubiertos por
  pre2k). `alta` si hay alguno habilitado, con el next-step del test de pw vacía (paso MANUAL).
- **AD#4 — Quién puede hacer DCSync.** Cuando no se consigue el hash de `krbtgt`, emite un
  hallazgo `info` + `nxc -M daclread -o TARGET_DN=<raíz> RIGHTS=DCSync` y la query de BloodHound
  "Find Principals with DCSync Rights" para enumerar los principales con derecho de replicación.
- **AD#5 — Despliegue de LAPS en el dominio.** `ldapsearch` por `ms-Mcs-AdmPwdExpirationTime` /
  `msLAPS-PasswordExpirationTime`: confirma que LAPS está puesto (aunque esta credencial no pueda
  leer las contraseñas) y recomienda resolver QUIÉN sí puede (extended rights). `info`.
- **AD#6 — Kerberoast DIRIGIDO como alternativa SIGILOSA.** En la auditoría dinámica de ACL, con
  `GenericWrite/GenericAll` sobre una cuenta de alto valor, además del `set password` (RUIDOSO)
  ahora emite la cadena stealth: plantar un SPN → `GetUserSPNs -request-user` → `hashcat -m 13100`
  → **LIMPIEZA** (quitar el SPN). No le toca la contraseña, el dueño no se entera.
- **AD#7 — `pwdLastSet` muy antiguo en cuentas de equipo (`_parse_stale_computers`).** Una cuenta
  de equipo sana rota su contraseña cada ~30 días; una de hace años está ABANDONADA y su credencial
  NO cambia (sigue válida si sale en un volcado viejo / es pre2k / se adivina). FILETIME →
  edad determinista (parser puro). `media`.
- Parsers puros nuevos con selftest: `_filetime_to_unix`, `_parse_stale_computers`, `_parse_gpos`,
  `_parse_pwd_not_required`; y tests de los findings AD#2/AD#3 y de la cadena AD#6.

## [2.27.0] - 2026-12-13

Lote de **detección de delegaciones y backdoors de AD**, todo READ-ONLY / recommend-only. Cubre
el hueco de detectar lo que YA está configurado (palantir cubría bien estos vectores como
*ataques que ejecutas*, no como *cosas que ya existen en el dominio*), más el deepening de RODC.
Todas las consultas van por el mismo bind cleartext que trusts/pre2k, cada una con su entrada en
el ledger de cobertura ("ausente ≠ limpio").

### Added

- **RODC — cuentas cacheadas al pool de identidades (R1).** Las cuentas de `msDS-RevealedUsers`
  (credenciales reales cacheadas en el RODC) con forma de `sAMAccountName` se añaden a
  `ad_users.txt` para spray/relay y se marca que, si alguna es privilegiada, es ruta DIRECTA a DA.
- **RODC — detección de su `krbtgt_NNNNN` propio (R2).** `ldapsearch (sAMAccountName=krbtgt_*)`:
  cada RODC tiene su krbtgt propia (distinta de la del dominio). Confirma el RODC aunque la
  consulta principal falle por permisos y marca que su hash forja tickets *RODC-scoped* (Golden
  Ticket limitado al alcance de replicación del RODC, no al dominio).
- **Delegación RESTRINGIDA (constrained, `msDS-AllowedToDelegateTo`) (D1).** Hermana de la
  UNconstrained que palantir ya detectaba: la cuenta puede suplantar a cualquiera (incl. un DA)
  contra los SPN que lista. `alta`, o `critica` si lleva `TRUSTED_TO_AUTH_FOR_DELEGATION`
  (transición de protocolo, S4U2Self). Next-step `getST -impersonate` contra el SPN real. Parser
  puro `_parse_constrained_deleg` con selftest.
- **RBCD YA configurado (`msDS-AllowedToActOnBehalfOfOtherIdentity` poblado) (D2).** Detecta un RBCD
  existente (ruta de ataque viva o backdoor de persistencia) y recomienda resolver QUIÉN tiene el
  permiso con bloodyAD (el atributo es un SD binario). `alta`.
- **Shadow Credentials YA puestas (`msDS-KeyCredentialLink` poblado) (D3).** Acotado a cuentas de
  persona para bajar el ruido: puede ser Windows Hello for Business legítimo o un backdoor de
  Shadow Credentials. `media`, con el caveat de WHfB y el next-step `certipy shadow list`.
- Helpers puros `_ldif_samaccountnames` / `_parse_constrained_deleg` con selftest de parser +
  end-to-end sobre `provided_creds_check`.

## [2.26.0] - 2026-12-13

Detección de **RODC** (Read-Only Domain Controllers) y su superficie de *Password Replication
Policy*, más el arreglo de una fuga de ruido de `nxc --verbose` en el informe. La detección de
RODC nace de la MV **Garfield** de HTB (abuso de ACL + manipulación de atributos del RODC para
volcar credenciales privilegiadas).

### Added

- **Detección de RODC (Read-Only Domain Controller), solo lectura.** Con una credencial de dominio
  en claro, un `ldapsearch` por el bit `userAccountControl:...:=67108864` (PARTIAL_SECRETS_ACCOUNT,
  el flag que SOLO llevan los RODC) encuentra los RODC del dominio y lee su *Password Replication
  Policy* (PRP): quién SÍ se puede cachear (`msDS-RevealOnDemandGroup`), quién NUNCA
  (`msDS-NeverRevealGroup`), quién YA está cacheado (`msDS-RevealedUsers`) y quién lo administra
  (`managedBy`). Emite un hallazgo `media` que **corrige la expectativa del DCSync** (un
  secretsdump contra un RODC NO devuelve el krbtgt del dominio, solo su `krbtgt_NNNNN` propio) y,
  si ya hay cuentas cacheadas, un hallazgo `critica` (sus hashes NT son extraíbles volcando el
  RODC). Los next-steps enseñan a enumerar la PRP (`nxc ldap --query`) y la cadena de manipulación
  de la MV Garfield (meter un objetivo privilegiado en la lista cacheable → forzar el cacheo →
  volcar), SIEMPRE como pasos MANUALES. Parsers puros `_parse_rodc_ldap` / `_ldif_all` /
  `_ldif_first` / `_rdn_cn` con selftest de parser + end-to-end sobre `provided_creds_check`.

### Fixed

- **Fuga de reprs de objetos de `nxc --verbose` en el informe (visto en vivo: administrator.htb).**
  El `--verbose` que palantir fuerza para fiabilidad del parser vuelca a veces un log de depuración
  tipo `Shares returned: [<impacket.dcerpc.v5.srvs.SHARE_INFO_1 object at 0x…>, …] smb.py:1390`. El
  RichHandler PARTE ese mensaje largo en varias líneas y SOLO la primera lleva el sufijo
  `fichero.py:NNN` que ya se filtraba; las de continuación (llenas de `<… object at 0x…>` y la cola
  `0x…>]`) se colaban al `report.html`/`report.md`. `_strip_nxc_noise` ahora quita también cualquier
  línea con un repr por defecto de Python, conservando intacta la tabla de shares real. Selftest
  ampliado con el bloque envuelto real.

## [2.25.0] - 2026-12-12

Lote salido de dos runs reales en HTB (tombwatcher, administrator): 6 bugs de campo
reportados por el operador (F1–F7), una mejora de recomendaciones de BloodHound, lectura
automática de gMSA, el arreglo de `ntpdate`, y 7 bugs/mejoras más (H1–H5, M1, M2) de una
auditoría a fondo de las carpetas de salida.

### Added

- **Lectura automática de gMSA (`nxc ldap --gmsa`), solo lectura.** Si la credencial de dominio
  puede leer el *managed password* de alguna gMSA (Group Managed Service Account), nxc devuelve su
  **hash NT directo** — no hay nada que crackear: la contraseña la gestiona el KDS (120–240 chars).
  Se emite un hallazgo `critica` con el paso concreto de *pass-the-hash* (`nxc smb -u 'CUENTA$' -H …`
  para ver dónde es admin; evil-winrm casi siempre falla en cuentas `$`). Espeja el bloque de LAPS,
  mismo patrón de delegación mal hecha. Parser puro `_parse_gmsa_hits` con selftest.

### Fixed

- **`ntpdate` fallaba en Kali actual: fuera el flag `-u` (reportado en vivo).** En el `ntpdate` de
  ntpsec (un wrapper de `ntpdig`) el flag `-u` da `no eligible servers` y la sincronización del reloj
  falla; sin él funciona. En el `ntpdate` clásico `-u` solo forzaba un puerto de origen no privilegiado,
  irrelevante aquí (palantir corre como root y abre el 123 sin problema). Se quita `-u` tanto del comando
  que ejecuta palantir como de todas las sugerencias (`sudo ntpdate IP`).

- **AS-REP roast salía como quick-win en vez de ejecutarse (F1).** El hallazgo de kerbrute userenum baja
  a `media` y deja de inyectarse en los quick-wins; el roast real ya corre en la Fase 5d.

- **`evil-winrm` mostraba el usuario equivocado tras `--resume` (F3) + causa raíz (F7).** Las ramas Pwn3d!
  ahora adjuntan su PROPIA credencial, y `_cmd_for` (el vínculo hallazgo→comando) se **persiste a través
  de `--resume`** (se serializa como `cmd_for` y se rehidrata) — era el origen real del injerto de comandos.

- **`certipy find` ejecutaba un `-silent` inexistente en 5.x (F4).** Eliminado del comando que se ejecuta.

- **nxc pedía `Password:` interactivo a mitad del run (F5).** `stdin=/dev/null` en los 3 lanzadores de
  subprocess: ningún hijo vuelve a bloquear el escaneo esperando una contraseña por teclado.

- **DomainDnsZones/ForestDnsZones tratados como targets/vhosts (F6 + H2).** Las particiones DNS que AD
  autogenera (apuntan al propio DC) ya no generan symlinks, ni salen como "subdominio que resuelve de
  verdad", ni se mandan a `/etc/hosts`, ni entran en el fuzzing de vhosts. Se filtran con el mismo
  `_is_ad_dns_artifact` en todos los puntos (hallazgo, lista única de hostnames, symlinks).

- **Base DN LDAP mal formado en el Kerberoast manual (H1).** El next-step de `ldapsearch` emitía
  `-b 'DC=DOMINIO,DC=LOCAL'`, que el relleno dejaba en `DC=tombwatcher.htb,DC=LOCAL` → `No such object`.
  Ahora usa un placeholder `<BASEDN>` que se parte en componentes (`DC=tombwatcher,DC=htb`).

- **Hallazgo de ffuf duplicado 2–3× tras `--resume` (H3).** El footprint web se recargaba con sus hallazgos
  ffuf previos y se re-extendía en cada pasada. Ahora es idempotente: se quitan los ffuf previos de ese
  puerto antes de reponer los frescos.

- **Contradicción "Nikto 80: 19 ítems" + "No se lanzó nikto" en el mismo informe (H4).** El ledger de
  cobertura miraba el flag del run ACTUAL, que tras un `--resume` puede estar en False aunque el escaneo sí
  se hiciera. Ahora, si un escáner (nikto/nuclei/ffuf/WPScan) dejó hallazgos, no se marca como "no lanzado".

- **Credencial a medias `-u <user> -p PASS` en varios next-steps LDAP (H5).** BloodHound, ldeep, `-M sccm`,
  `-M adcs` y el msf `ldap_esc` mostraban el usuario real pero un `PASS` literal que no autentica. Ahora se
  rellena la credencial de verdad (respeta `--hide-secrets`); con hash, el `-M adcs`/nxc usan `-H`.

- **Nombres de scripts impacket no pasteables en Kali (M1).** `addcomputer.py`/`rbcd.py`/`dacledit.py` pasan
  por `_impacket_suggest_bin` → `impacket-addcomputer`/… en Kali (y caen a `.py` con el repo clonado), igual
  que GetNPUsers/GetUserSPNs.

- **Ruido de searchsploit en el banner ADWS (M2).** `.NET Message Framing` (ADWS 9389/mc-nmf de un DC)
  reducido a `.NET` colaba 269 exploits sin relación como hallazgo `alta`. `.net` se añade a los vendors
  genéricos: solo se busca el producto completo (0 hits reales).

### Changed

- **Recomendaciones de BloodHound: alternativas a `net rpc` desde Linux.** Donde BloodHound sugiere
  `net rpc group addmem`/`net rpc password` (que suele dar `NT_STATUS_ACCESS_DENIED` desde Linux) se añaden
  las alternativas con impacket/ldapmodify/bloodyAD (dacledit, owneredit, changepasswd) y el aviso del
  `ACCESS_DENIED`, para las aristas AddSelf/WriteDacl/WriteOwner/ForceChangePassword.

## [2.24.0] - 2026-12-12

Lote de 8 puntos (N1–N8) salidos de probar en HTB (Trick, Fluffy, Jeeves).

### Added

- **Enumeración DNS reforzada: PTR reverso + hostnames del volcado AXFR (N2).** Antes el footprint
  DNS dependía de que el AXFR transfiriera para sacar nombres. Ahora `fp_dns` hace también un PTR
  reverso (`dig -x IP @IP +short`) que, en un DNS interno, revela el dominio real (visto en Trick:
  `trick.htb`) y alimenta el AXFR que ya existía; y del propio volcado AXFR se extraen los
  hostnames en-zona (`_dns_zone_hostnames`, p. ej. `preprod-payroll.trick.htb`, saltándose el
  apex y los artefactos AD). Todo lo descubierto se propaga por `active_subdomains` → candidatos a
  `/etc/hosts` + vhost fuzzing. Parsers puros con selftests (PTR, zone-hostnames, e2e).

- **Dalfox: recomendación recommend-only de XSS tras el crawl (N7).** Cuando `--crawl` (katana)
  destapa parámetros GET o formularios, se emite una cadena de pasos con **Dalfox** (hahwul/dalfox,
  hoy el estándar en bug bounty para XSS): barrido `katana … | dalfox scan`, puntos GET concretos
  y blind/stored XSS (`-b`). Sintaxis **Dalfox v3** (`dalfox scan`, que autodetecta URL/fichero/
  stdin; sin el ya extinto `--deep-domxss`, con `--analyze-external-js` para DOM-XSS por AST).
  palantir NUNCA lo ejecuta — solo lo sugiere. Registrado en el preflight (apt `dalfox` en Kali).

- **PKINITtools como fallback manual de `certipy auth` (N8).** Tras explotar una plantilla AD CS
  (par `certipy req`/`auth`), se añade en los pasos la cadena MANUAL de PKINITtools (dirkjanm):
  `gettgtpkinit.py` (.pfx → TGT) → `getnthash.py` (TGT → hash NT, UnPAC a mano) para cuando el
  UnPAC interno de `certipy auth` falla — lo más típico, desfase de reloj `KRB_AP_ERR_SKEW` (con
  recordatorio de `ntpdate`) o un DC parcheado. Va en `next[]`, no en los quick-wins: el camino
  primario sigue siendo el par certipy req/auth. Recommend-only.

### Fixed

- **Comandos `certipy` no pasteables en Kali + flag de hash incorrecto (N1).** (a) Las sugerencias
  de certipy interpolaban el secreto en forma nxc (`-H …`) en vez de la forma certipy (`-hashes
  …`). (b) Kali instala el binario como **`certipy-ad`** (pip lo instala como `certipy`), pero los
  comandos mostrados lo escribían siempre `certipy` → en Kali `command not found` (visto en
  Fluffy). `_creds_enum` reescribe ahora el binario MOSTRADO al realmente detectado por
  `certipy_bin()`, solo en los comandos pasteables (nunca en las claves de los hallazgos).

- **Web en varios puertos: el informe solo mostraba el último (N3).** `_group_footprints_by_
  protocol` usaba `"web"` como clave de grupo, así que un 2º puerto web pisaba al 1º y el informe
  perdía todos los puertos web menos el último (visto en Jeeves: 80 + 50000 → solo salía 50000).
  La clave pasa a ser `web:{puerto}`. De paso, el título vuelve a llevar el host
  (`Web http://host:puerto`, antes `http://:puerto`).

- **Fugas de etiquetas HTML en el texto de los pasos/hallazgos (N4).** Varios textos llevaban
  etiquetas HTML REALES (`<iframe>`, `<p>`, `<u>`, `<sub>`, `<col>`, `<script>`) que los visores
  de markdown / la terminal web / el render del chat interpretaban o se tragaban (el `<iframe>`
  desaparecía: "embebible en un  ajeno"). Sustituidas por texto plano ("iframe", "contraseña",
  "usuario", "SUBZONA", "COLECCION", "SCRIPT.cgi"). El `report.html` en sí ya escapaba bien
  (`&lt;iframe&gt;`): el síntoma era el render en terminal/markdown. Guard de regresión en selftest.

### Changed

- **sqlmap: auto-descubrimiento de parámetros SIEMPRE primero (N6).** `_sqli_recos` emite ahora,
  antes de los sqlmap dirigidos, una línea de descubrimiento `sqlmap -u BASE --crawl=2 --forms
  --batch --random-agent` para que sqlmap recorra el sitio y encuentre él los puntos inyectables
  (endpoints JS/SPA, params ocultos, formularios tras login) que katana pueda haber perdido.

- **Ayuda (`-h`) más limpia: flags default-on ocultos (N5).** `--aggressive` y `--udp` van ON por
  defecto, así que su variante de ACTIVAR es un no-op que solo confundía en la ayuda → ahora con
  `argparse.SUPPRESS` (siguen parseando, útil para forzarlas en `~/.palantirrc` por encima de un
  `--no-*`). La nota "ON por defecto" se trasladó a `--no-aggressive`/`--no-udp`, que son los que
  de verdad cambian el comportamiento.

## [2.23.5] - 2026-12-12

### Fixed

- **SMB share READ/WRITE findings showed an unrelated credentialed roast command.** Seen live on
  a real HTB box: the "SMB: al menos un share legible/escribible (READ/WRITE)" finding had no
  command attached in origin, so quick-wins fell back to "the first N of the combined SMB+LDAP
  next-step pool" — and on a DC with supplied credentials that pool is headed by the credentialed
  `impacket-GetNPUsers`/`GetUserSPNs` (AS-REP/Kerberoast) of a totally different finding, which
  then showed up under the guest-readable share ("eso no debería estar ahí"). Both findings now
  attach their own real next step (browse the share by hand with `smbclient`) via `_attach_cmd`,
  so quick-wins stops grafting the roast command onto them.

- **Kerberos clock skew (`KRB_AP_ERR_SKEW`) silently killed credentialed AS-REP/Kerberoast.**
  Seen live on a real HTB box (Fluffy): `impacket-GetUserSPNs`/`GetNPUsers` with a *valid* domain
  credential returned "No entries found!" / `KRB_AP_ERR_SKEW (Clock skew too great)` purely
  because the local clock was out of sync with the DC — indistinguishable from "no roastable
  accounts" without detection. `fp_kerberos` now actually runs `ntpdate` (best-effort,
  non-interactive `sudo -n`, with the manual suggestion kept as fallback) as a prerequisite
  instead of only *suggesting* it, so the credentialed roast later in the SAME run doesn't fail
  on skew. Both credentialed roast blocks now also detect `KRB_AP_ERR_SKEW`/`clock skew` in the
  output and emit a "media" finding ("NO CONCLUYENTE — no lo des por limpio") plus a
  resync-and-retry next step instead of reporting "0 hashes".

## [2.23.4] - 2026-12-10

### Fixed

- **Redundant next-step on the SMB guest-login finding.** Seen live on a real HTB box: the
  "SMB: login válido vía invitado 'guest'" finding suggested `nxc smb ... --shares --users
  --rid-brute` as a manual next step, but `--shares` had just been run automatically with that
  exact identity two lines above, and on a domain controller `--users`/`--rid-brute` get run
  automatically too (`_smb_ad_enum`, same identity, later in the same scan) — the suggestion was
  asking the operator to redo by hand what palantir had already done on its own. The next-step
  now drops `--shares` unconditionally and only suggests `--users --rid-brute` on a non-DC SMB
  host, where nothing else runs them automatically.

## [2.23.3] - 2026-12-10

### Fixed

- **`web_scheme()` hardcoded `https` for ports 443/8443 regardless of what `-sV` actually
  detected.** Seen live on the same real HTB box as the fix above: port 8443 ran plain HTTP
  (nmap `-sV` reported `name="http"`), confirmed independently by `ssl-ccs-injection: No reply
  from server (TIMEOUT)` in the vuln-script scan — proof the port doesn't speak TLS at all. The
  old port-based fallback (443/8443 → `https`) ran unconditionally, so the entire web pipeline
  (whatweb/katana/nuclei/nikto/ffuf) sent a TLS `ClientHello` to a plaintext server and got
  nothing back. `web_scheme()` now lets an explicit plain-HTTP confirmation from `-sV`
  (`name` in `("http", "http-alt")`) override the port-based guess; the 443/8443 fallback only
  applies when `-sV` gave no clear signal (empty/`unknown`/`tcpwrapped`).

- **RDP credential false-negative: nxc/aardwolf fails with `SSL_NOT_ALLOWED_BY_SERVER` on a
  valid credential.** Seen live on another real HTB box: `KioskUser`'s password was rejected by
  `nxc rdp` with `Server refused our connection request! Reason: SSL_NOT_ALLOWED_BY_SERVER`
  (preceded by `Probably old, doesn't not support HYBRID or HYBRID_EX (nla:False)`), yet the
  same credential opened a real session via `xfreerdp /sec:rdp /cert:ignore` — proof it was
  valid, not a server-side RDP-security negotiation nxc's pure-Python `aardwolf` backend can't
  complete. `_rdp_credssp_indeterminate()` already converts one such aardwolf limitation
  (`CredSSP - Server verification failed`) into a "media" finding plus an `xfreerdp`
  manual-verification next-step instead of a silent false rejection; it now also recognizes
  `SSL_NOT_ALLOWED_BY_SERVER`. Both `xfreerdp` next-steps generated from this path now add
  `/sec:rdp` (forces legacy RDP security, bypassing NLA/CredSSP) alongside `/cert:ignore`,
  matching the flags confirmed to work against this class of server.

## [2.23.2] - 2026-12-10

### Fixed

- **`is_web()` dropped a real web app sharing WinRM's HTTP.sys banner.** Seen live on a real
  HTB box: a custom login app ("Nexion DocReader") on port 8443 was never touched by the web
  pipeline (`fp_web_fast`/`fp_web_slow`, `--crawl`/`--nuclei`/`--nikto`/`--cms-scan`, ffuf vhost/
  dir fuzzing) — the operator saw "nothing launched on port 8443". WinRM/WSMan (5985/5986/47001)
  are already excluded by port number, but `is_web()` also excluded *any* port whose banner
  contained "httpapi" (`Microsoft-HTTPAPI/2.0`), on the assumption that it's always a bare
  management listener that 404s everything. That's wrong for a genuine .NET/`HttpListener` app
  sitting on the same shared HTTP.sys stack — common on HTB boxes — which reports the identical
  banner but has its own routes. `is_web()` now only applies the httpapi exclusion when there's
  also no sign of an app of its own (generic/empty title and no `Location:` redirect, no CORS
  headers); the real box's redirect to `/login` and `Access-Control-Allow-*` headers now
  correctly mark it as web.

## [2.23.1] - 2026-12-09

### Fixed

- **Scope bug: sqlmap recommended against third-party infrastructure.** Seen live on a real
  scan (165.227.165.171:32593): the SQLi-candidate report recommended `sqlmap` commands against
  `player.vimeo.com`, `view.vzaar.com`, `fonts.googleapis.com` and `maps.googleapis.com` —
  third-party widgets/APIs embedded in the page (a Vimeo player, Google Maps, Google Fonts),
  never the actual target. One of those URLs wasn't even valid: `'+f.id+'` is an unevaluated JS
  string-concatenation fragment that `katana -headless -xhr-extraction` captured verbatim as an
  "endpoint". `_parse_katana_jsonl` accepted every endpoint/XHR/form-action regardless of host;
  it now takes an optional `base_host` (the real host/IP being scanned) and drops anything whose
  host doesn't match exactly — including URLs with no parseable host at all. `fp_web_slow` now
  passes its own `target` through. For an authorized-pentest recon tool, recommending an attack
  against infrastructure outside the engagement's scope is the one class of bug that cannot ship.

- **`--loot`: a `"` in a remote filename could corrupt the smbclient batch command.** `_loot_share`
  builds its download batch as `get "rel" "local"` lines joined into a single smbclient `-c`
  script; a share file whose name contains a double quote (set by the remote share, not the
  operator) would break that script's own command parser. `_loot_eligible` now skips any such
  filename (new `skipped_quote` counter, surfaced in the `--loot` step note like the existing
  `skipped_big`/`skipped_fp`).

- **Stale comment on the `LOOT` global.** Still said "(opt-in)" after 2.23.0 made it on by
  default; corrected to describe the actual default-on behavior.

## [2.23.0] - 2026-12-09

### Changed

- **Share content-looting is now ON by default, and its results get their own report section.**
  In 2.22.0 `--loot` was opt-in and its findings landed mixed into the SMB section, where two
  problems showed up on a real HTB Authority run: (1) the *values* that matched (`$ANSIBLE_VAULT`,
  `ansible_password: Welcome1`, the Tomcat `admin:T0mc@tAdm1n` line) were rendered as if they were
  shell *commands*, and (2) running `--loot` together with `--spider` produced ~18 duplicate
  "secret match" findings plus near-identical `--get-file` commands. This release reworks all of
  that:
  - **Looting runs by default** (anonymous/guest *and* credentialed paths). `--loot N` now only
    sets the per-file size cap in MB (default 2; `--loot 10` = 10 MB, `--loot 0.5` = 512 KB). Add
    **`--no-loot`** to turn it off.
  - **Dedicated report section.** Loot from the anonymous/guest path renders under its own
    heading, **"🗂️ Botín de shares SMB"**, separate from the SMB service noise, so the useful
    finds from the shares are grouped in one place (HTML, Markdown and findings.json).
  - **Values are text, commands are commands.** The secret that matched now goes into the
    *finding text* (and the per-file evidence step), and the command block gets **only real
    crack/reuse recipes** — `ansible2john` + `hashcat -m 16900` for a vault, `ssh -i` / `ssh2john`
    for a private key, `gpp-decrypt` for a GPP `cpassword`. A plain-cleartext hit (e.g. the decoy
    inventory credential) carries its value in the text and attaches *no* command, instead of the
    old pseudo-command lines.
  - **`--spider` is now the legacy fallback.** The nxc content-spider only runs with `--no-loot`
    (default looting already reads inside files, and more precisely); passing `--spider`/`--pattern`
    while looting is active is ignored with a one-line notice. This removes the duplicate findings.

## [2.22.0] - 2026-12-08

### Added

- **`--loot`: download (read-only) and locally grep the *contents* of readable SMB shares for
  secrets.** The existing `--spider` matches file *names*; `--loot` goes one level deeper — it
  pulls every file under a per-file size cap from each readable share to `<output>/loot/<share>/`
  and greps *inside* them, catching secrets a name-only pass misses (the classic case: HTB
  Authority's `Development` share, where the Ansible tree hides a `$ANSIBLE_VAULT` blob and a
  decoy inventory credential). Opt-in (extra traffic/disk). The size cap is the optional argument:
  `--loot` alone = 2 MB per file, `--loot 10` = 10 MB, `--loot 20` = 20 MB (fractional values work
  too). Runs on both the anonymous/guest path and the credentialed path (same identity NetExec
  validated; NTLM hashes via smbclient `--pw-nt-hash`). Built for high recall with few false
  positives:
  - **Content detection is value-bearing, not prose.** Labeled high-confidence patterns only fire
    on an actual secret — a `key: value` assignment with a non-empty value (not the bare word
    "password" in a sentence), private keys, `$ANSIBLE_VAULT`, GPP `cpassword`, `scheme://user:pass@`
    URLs, AWS keys, NTLM/Kerberos/`shadow` hashes, `Authorization:` headers and JWTs. Each hit is
    tagged by type and the matching lines are distilled into the finding (the file isn't dumped).
  - **High-value files are flagged by name even when grep can't read them.** Binaries that hold
    credentials — `.kdbx`, `.pfx`/`.p12`, `id_rsa`, `.ppk`, `.keytab`, `.jks`, `web.config`,
    `.git-credentials`, FileZilla/`.netrc`/`.pgpass` and friends — are surfaced on sight with a
    per-type next step (keepass2john, certipy/openssl, puttygen, `ssh -i`, klist/kinit, gpp-decrypt…).
  - **Installer/Windows-Update log noise is suppressed** (`CBS.log`, `dd_vcredist*`, `DISM.log`,
    `setupact.log`, …) and path traversal (`..`) is refused, so the cap isn't wasted on junk.

## [2.21.5] - 2026-12-08

### Fixed

- **Provided credentials kept their surrounding quotes, producing a quote-mangled command and a
  silently wrong password.** A value pasted with surrounding quotes — `--pass "'T0mc@tAdm1n'"`,
  `--user`, `--hash`, or a `--creds-file` line like `admin:'T0mc@tAdm1n'` (exactly how creds are
  copied out of a `.yml`/`.properties`/writeup) — was stored with the quotes, so the Phase-5d
  reuse command rendered as `-p '''"'"'T0mc@tAdm1n'"'"'''` and, worse, NetExec received the
  password *including* the quotes, making the login fail for a reason that wasn't visible. Manually
  provided credentials (`--user`/`--pass`/`--hash`/`--creds-file`) now have one layer of matching
  surrounding quotes stripped. Spray wordlists (`-U`/`-P`) are untouched, and an unmatched or
  interior quote (e.g. `O'Brien`) is preserved.

## [2.21.4] - 2026-12-08

### Fixed

- **Exposure score was pinned at 30/100 ("critica") on virtually every real AD target.** The
  heuristic used `min(70, Σ weight·count)` with `score = 100 - weighted`: a flat ceiling of 70
  that just 7 `alta` findings (7·10) already saturated, so any substantial scan collapsed to
  exactly 30/100 — and into the "critica" *band* even with zero actually-critical findings. The
  score now uses diminishing returns per severity (`w·(1+ln n)`: the first finding of a tier
  weighs full, each extra one adds progressively less) and the band is set by the worst severity
  actually present (findings place the score *within* that band's window). A target with high but
  no critical findings now lands in the "alta" band and the number discriminates by volume
  (seen on HTB Authority: 34 info + 23 media + 26 alta → 40/100 "alta", not 30/100 "critica").
- **Redundant manual RID-cycling next-step when NetExec is available.** `fp_smb` emitted
  `rpcclient: 'queryuser <RID>' / brute de RIDs con seq+queryuser` whenever null-session
  `enumdomusers` returned nothing — but when `nxc` is present, palantir already drives RID
  enumeration via `--rid-brute` (the command surfaced on the guest/empty-login finding). The
  manual rpcclient cycling is now emitted only as a fallback when `nxc` is unavailable.
- **`nxc --get-file` suggestion used the full UNC path instead of a share-relative one.** The SMB
  content-spider findings built `nxc ... --share <share> --get-file //<share>/dir/file …`, but
  nxc/impacket resolve `--get-file` *inside* the share given by `--share`, so the full UNC path
  fails with `STATUS_OBJECT_PATH_NOT_FOUND` (seen on HTB Authority). The path is now stripped to
  share-relative and normalised to `\` separators.

## [2.21.3] - 2026-12-08

### Fixed

- **BloodHound collection (Step 0) missing `--dns-server` in 5 real codepaths.** The main ACL
  collection suggestion already passed `--dns-server <ip>`, but `_cred_use_cmd` — used by
  reuse-cred, brute-success, spray-hit, db-cred and provided-cred — built the same
  `nxc ldap ... --bloodhound -c All` command without it, reproducing the "Could not find a
  domain controller" failure the earlier P6/BloodHound-step-0 work was meant to eliminate. It now
  always includes `--dns-server <ip>`, matching the other collection codepath.

### Added

- **WriteDacl-inheritance → DCSync chain (2-hop ACL abuse).** `_surface_acl_abuse` only checked
  direct control over high-value groups (Domain Admins/Enterprise Admins/Administrators) or the
  domain itself. It missed the real-world pattern (seen in HTB Forest) where a credential
  controls a non-high-value intermediate group (e.g. `Exchange Windows Permissions`) that itself
  holds WriteDacl over the domain root. palantir now detects this 2-hop chain and emits the full
  command sequence with real values filled in: join the group (bloodyAD, with `net rpc group
  addmem` offered as a SAMR alternative — and an explicit caveat that an LDAP group-write can
  report success without persisting), verify real membership via the group's `member` attribute
  (not the user's `memberOf`), write the DCSync ACE with `impacket-dacledit` once the inherited
  WriteDacl is usable, and run `secretsdump -just-dc`. Includes the field-tested sanitation notes
  (re-authenticate if `dacledit` hits `INSUFF_ACCESS` right after joining the group; sync the
  clock and resolve the DC by FQDN before `secretsdump`) and a fallback note to try Zerologon if
  `ERROR_DS_DRA_BAD_DN` persists across multiple clients despite a correctly-written ACE. Also
  documented as a new entry in the static DACL/ACE step-by-step playbook. Skipped when DCSync is
  already viable through a more direct path, to avoid a redundant finding.

## [2.21.2] - 2026-12-08

### Fixed

- **`fp_kerberos` still defaulted to the giant xato-10M breach-corpus wordlist
  when the AD domain wasn't resolved yet.** P6 (released in an earlier
  version) demoted `xato-net-10-million-usernames-dup.txt` (~624k entries,
  20-30 min) from the kerbrute userenum default to an explicit, labeled
  opt-in — but only inside `_kerbrute_userenum`, the path taken once a domain
  is known. The `domain`-not-yet-resolved branch of `fp_kerberos` still built
  its `kerbrute userenum` suggestion straight from the xato list. It now
  defaults to the same curated `jsmith.txt` shortlist, with the xato list kept
  as a separate, clearly-labeled opt-in suggestion — consistent with
  `_kerbrute_userenum`.

## [2.21.1] - 2026-12-08

### Fixed

- **Unquoted-service-path privesc: the `icacls` check for a drive-root
  interception point targeted the wrong path.** For a hijack point at the root
  of a drive (e.g. `C:\Program.exe`, from an unquoted service path like
  `C:\Program Files\…`), `_winpeas_findings` emitted `icacls "C:"` — but on
  Windows `icacls C:` resolves to the *current directory* on C:, not the root,
  so the operator would be shown the ACL of the wrong location. It now emits
  `icacls "C:\"` for drive roots (non-root parents such as
  `C:\Program Files` are unchanged). Found during a wide bug review and covered
  by a regression assertion.

## [2.21.0] - 2026-12-08

### Added

- **Complete AD CS ESC coverage — tailored handling for the remaining 7 ESC
  types (ESC2, ESC5, ESC9, ESC10, ESC14, ESC15, ESC16).** Together with the
  earlier ESC1/3/4/6/7/8/11/13 support, palantir now gives per-technique
  guidance for the full ESC1–ESC16 taxonomy. Split by what `certipy find`
  actually detects (verified against Certipy's own wiki):
  - **Detected → live command chains** (emitted when the ESC code appears in
    `certipy find` output): **ESC2** (Any-Purpose EKU → enrollment-agent
    `-on-behalf-of` chain, like ESC3); **ESC9** (NO_SECURITY_EXTENSION → the
    full `certipy account` UPN-swap flow: set victim UPN to the target's
    `sAMAccountName`, request as the victim, restore the UPN, then
    `certipy auth -username administrator -domain …`); **ESC15 / EKUwu**
    (CVE-2024-49019 → `certipy req … -application-policies 'Client
    Authentication'` scenario A and `'Certificate Request Agent'` scenario B —
    single-hyphen flag, name values, both verbatim from the Certipy wiki);
    **ESC16** (SID extension disabled CA-wide → ESC9-style UPN swap against any
    client-auth template).
  - **Not detected by Certipy → a single manual-check reminder** whenever a CA
    is present, plus honesty notes in the ESC reference appendix: **ESC5** (weak
    ACLs on PKI objects → BloodHound/dacledit), **ESC10** (weak registry cert
    mapping on the DC → ESC9-style swap with Schannel `-ldap-shell`), **ESC12**
    (CA host shell / YubiHSM PIN), **ESC14** (writable `altSecurityIdentities`
    → certipy neither detects nor exploits it).
  All new steps are manual `next` suggestions (nothing is executed); the UPN-
  and template-modifying ones (ESC9/ESC16) carry explicit restore guidance.
  Covered by an extended multi-ESC selftest, including a guard that the flag is
  never emitted with a double hyphen.

## [2.20.0] - 2026-12-08

### Added

- **Tailored AD CS abuse chains for ESC3 and ESC4.** The LDAP-credential
  footprint already emitted per-ESC commands for ESC1, ESC7, ESC11 and ESC13,
  but ESC3 and ESC4 fell through to the generic `certipy req`, which does not
  actually exploit them. palantir now emits:
  - **ESC3 (Enrollment Agent):** the full two-step chain — request the
    enrollment-agent certificate from the ESC3 template, then use that `.pfx`
    with `-on-behalf-of 'NETBIOS\administrator'` against a template that accepts
    an agent (e.g. `User`) to obtain `administrator.pfx`. The NetBIOS domain is
    approximated from the first DNS label (with a note to adjust it) and
    enrollment rights on *both* templates are called out.
  - **ESC4 (writable template ACL):** the `certipy template
    -write-default-configuration` rewrite that turns the template into ESC1,
    followed by the explicit `-upn administrator@<domain>` request — clearly
    marked as an **active/write** step that modifies the object in AD (never
    auto-run), with a reminder to back up the config first (the backup flag name
    varies by Certipy version — `certipy template -h`) and restore it afterwards.
  Both are manual `next` suggestions, consistent with the existing ESC7/11/13
  handling; nothing is executed. Covered by an extended multi-ESC selftest.

## [2.19.2] - 2026-12-08

### Fixed

- **AD CS ESC1 exploitation command was missing `-upn` (the flag that makes it
  an escalation).** When `certipy find` flagged a vulnerable template, the
  live-parsed `certipy req` command palantir emitted (with the real CA/template
  names) requested the certificate *as the authenticating user* — it omitted
  `-upn administrator@<domain>`, so `certipy auth` would just return the
  operator's own hash instead of Administrator's. The static ESC reference
  catalog already carried `-upn administrator`, so the two disagreed. The req/
  auth pair is now built by a new pure helper `_certipy_req_auth_cmds` that is
  ESC-aware: for **ESC1** and **ESC6** (impersonation via a SAN) it emits
  `-upn administrator@<domain>`, names the output `administrator.pfx`, and notes
  that patched DCs (StrongCertificateBindingEnforcement / CVE-2022-26931) also
  need `-sid`; for the other ESC types (ESC2/ESC9/ESC16, where impersonation
  works differently) it requests the certificate as-is. Covered by a new unit
  test plus a strengthened end-to-end ESC1 assertion.

## [2.19.1] - 2026-12-08

### Fixed

- **`getcap` modern-format parsing (real false-negative bug).** `_parse_caps`
  split each line on the first `=`, which only handles the *legacy* libcap
  (`<2.25`) output `path = cap_x+ep`. On every current distro — Ubuntu 20.04+,
  Debian 11+, Kali, and anything else shipping libcap `>=2.25` — `getcap`
  prints `path cap_x=ep`, so the capability name landed on the path side of the
  split and dangerous capabilities (`cap_setuid`, `cap_dac_read_search`, …)
  were silently dropped. The parser now splits on the first whitespace and
  checks the capability token, handling both formats. This fixes a privilege-
  escalation blind spot in both the SSH post-exploitation enumeration and the
  new `--linpeas` distiller. Comma-separated capability lists
  (`cap_net_admin,cap_sys_admin=ep`) are parsed correctly, and a path whose
  *name* merely contains `cap_setuid` no longer produces a false positive.

## [2.19.0] - 2026-12-08

### Added

- **WDS/MDT/SCCM deployment-share detection in the SMB footprint.** When share
  enumeration finds a readable deployment share (`REMINST`, `DeploymentShare$`,
  `MDTBuildLab$`, `MDTProduction$`, `SCCMContentLib$`, …), palantir now flags it
  "alta" and emits the credential-extraction playbook — download the share and
  grep `Bootstrap.ini` / `CustomSettings.ini` / `unattend.xml` (and `.wim`
  images) for `UserID` / `UserPassword` / domain-join credentials, which are
  routinely stored in cleartext or Base64. A deployment share almost always
  holds a domain-join account — a classic Active Directory foothold that the
  share listing alone never spelled out.

### Changed

- **PostgreSQL next-steps now carry the exact superuser → RCE command**
  (`COPY … FROM PROGRAM 'id'`), in both the generic footprint and the
  confirmed-default-credential path, and note that NetExec has **no** postgres
  protocol, so `psql` is the tool (palantir already tested postgres default
  creds via `psql`, confirming with `SELECT 1`). The RCE step is now
  copy-pasteable instead of a prose hint.

## [2.18.0] - 2026-12-08

### Added

- **`--linpeas <file>`: offline Linux privilege-escalation distiller** (the
  Linux sibling of `--winpeas`). Point it at a saved linPEAS dump — or a raw
  paste of `sudo -l`, `id`, `getcap -r /`, or an `ls -l` SUID listing — and it
  distils the privesc vectors with the exact GTFOBins/command, then exits (it
  scans nothing). It reuses the SAME parsers as palantir's SSH post-auth enum
  (`_parse_sudo_l`, `_parse_caps`, `_suid_interesting`) and the shared
  group→escalation map, keying off STABLE formats (the sudoers line, the `id`
  output, the getcap line, the `ls -l` SUID bit) rather than linPEAS's
  version-variable coloring. Covers sudo NOPASSWD (ALL → root; specific
  binaries → GTFOBins), root-equivalent groups (docker/lxd/lxc/disk), dangerous
  file capabilities, and non-factory SUID binaries. Detect-and-point only —
  palantir never runs anything, consistent with its read-only design.

### Changed

- Factored the root-equivalent group → escalation mapping shared by the SSH
  post-auth enum and the new linPEAS distiller into a single `_LINUX_GROUP_PRIV`
  constant (no behavior change to the SSH enum path).

## [2.17.0] - 2026-12-08

### Added

- **`--winpeas <file>`: offline Windows privilege-escalation distiller.** Point
  it at a saved winPEAS dump — or a raw paste of `whoami /priv`,
  `reg query ...\Installer`, or `sc qc` — and it distils the exploitable
  vectors with the exact next command, then exits (it scans nothing). It
  deliberately keys off STABLE Windows formats (the `whoami /priv` table, the
  `AlwaysInstallElevated` registry value, the service image path) and never
  winPEAS's version-variable coloring/prose, so it stays low-false-positive —
  the same anti-noise principle as the rest of the tool. Covers dangerous
  *enabled* token privileges (`SeImpersonate`/`SeAssignPrimaryToken` →
  PrintSpoofer/GodPotato/JuicyPotatoNG, `SeDebug` → lsass dump, `SeBackup` →
  SAM/SYSTEM or NTDS, `SeRestore`/`SeTakeOwnership` → binary hijack,
  `SeLoadDriver`, `SeManageVolume`, `SeTcb`/`SeCreateToken`),
  `AlwaysInstallElevated` set in both HKLM and HKCU (→ MSI as SYSTEM), and
  unquoted service paths with spaces (with the exact interception points to
  plant a binary). palantir only detects and points to the technique — it never
  runs or uploads anything, consistent with its read-only design.

## [2.16.0] - 2026-12-08

### Changed

- **The ACL/DACL abuse appendix is now a complete step-by-step playbook, not a
  one-line-per-edge table.** Every right that BloodHound / `nxc -M daclread`
  can flag on a high-value object now has its own block with the full command
  chain — abuse → use → cleanup — and a copy button on each concrete command
  (the inline `# comment` explaining the step is shown but kept out of the
  copied text). Fifteen techniques are covered end to end: GenericAll /
  GenericWrite / Self on a group, WriteDacl, WriteOwner, Owns,
  ForceChangePassword, targeted Kerberoast (plant SPN → `GetUserSPNs` →
  `hashcat -m 13100` → clear SPN), targeted AS-REP roast (`DONT_REQ_PREAUTH` →
  `GetNPUsers` → `hashcat -m 18200` → restore), Shadow Credentials
  (`certipy shadow auto` → PtH), RBCD (`addcomputer` → `rbcd` → `getST
  -impersonate` → `psexec -k`), GPO abuse (`pygpoabuse`), DCSync, domain-object
  control → self-granted DCSync, ReadGMSAPassword, ReadLAPSPassword, and
  AllExtendedRights. Each noisy step (e.g. a password reset) now says so and
  points to the stealthy alternative, and every edge that leaves an artifact
  (group membership, planted SPN, disabled pre-auth) carries an explicit
  rollback step. The appendix stays gated: it only renders when the run
  actually touched AD/LDAP, in both the HTML and Markdown reports.

## [2.15.1] - 2026-12-08

### Fixed

- **SMB content-spider no longer floods the report with installer-log false
  positives.** The default secret regex (`passw|pwd|secret|cred|…`) matches the
  *prose* inside Windows installer/system logs, so a box could emit a dozen
  separate "alta" findings for files like `ASPNETSetup_*.log` and
  `dd_vcredist*.txt` in a user's `AppData\Local\Temp` (real case: HTB Active,
  which inflated the "altas" count and buried real signal). Spider hits on
  known installer/system-log artifacts (vcredist, ASPNETSetup,
  CBS/DISM/WindowsUpdate.log, `Temp\MSI*.log`, …) are now collapsed into a
  single downgraded "media" finding that lists them, instead of one "alta"
  each. Nothing is dropped — the files are named and the raw spider output
  stays in the step — and a genuine secret file (`web.config`, `unattend.xml`,
  `.kdbx`, …) still surfaces as its own "alta". (#31)

## [2.15.0] - 2026-12-08

### Added

- **ACL/DACL abuse reference appendix in the report (P2).** A new "Abuso de
  ACL/DACL — referencia" appendix (HTML + Markdown) maps every Active
  Directory ACL edge to its exact abuse command: GenericAll, GenericWrite
  (incl. targeted Kerberoast via a planted SPN, and Shadow Credentials via
  `msDS-KeyCredentialLink`), WriteDacl, WriteOwner, Self/AddSelf,
  ForceChangePassword, AllExtendedRights, AddKeyCredentialLink,
  ReadGMSAPassword, ReadLAPSPassword, DS-Replication-Get-Changes[-All]
  (DCSync) and Owns. It complements the existing *dynamic* ACL auditor
  (`_surface_acl_abuse`, which emits a command only when it detects the edge
  on a live object with the run's credential) by giving the operator a static
  reference for *any* edge BloodHound reports — including ones the dynamic
  auditor doesn't yet surface on its own (targeted Kerberoast via WriteSPN,
  gMSA/LAPS reads, Shadow Credentials). Gated on AD/LDAP signal, like the
  AD CS ESC1-ESC16 appendix: it does not appear on non-AD targets.

## [2.14.1] - 2026-12-08

### Fixed

- **Credentialed enumeration no longer renders as a wall of raw output.** The
  "credentials provided" footprints (the authenticated LDAP/SMB re-sweep) are
  shown in full by design, but on a real DC that meant ~90 KB of verbatim
  `nxc` dumps (74 LDAP + 29 SMB steps) stacked inline. Any single step whose
  output runs past ~12 lines is now folded under a one-line
  `salida: N líneas · <preview>` expander — the distilled findings stay above
  it, the raw evidence is one click away, and nothing is removed (the full
  output stays in the report and in `findings.json`). On the example DC this
  hides ~75 KB / ~9,600 px of default scrolling. (#24 / P1)

## [2.14.0] - 2026-12-08

Redesigned HTML report and a batch of correctness fixes to the actionable
next-steps engine, all found by deep review of real HTB runs (Active, Sauna,
and a small IIS box). Every behavioural fix ships with a regression test in
`--selftest`.

### Added

- **Severity filter in the HTML report.** A row of severity chips
  (crit/high/med/info/low) toggles which findings are shown; clicking a chip
  hides the rest and auto-expands any collapsed section that still has a
  match, so "show me only the criticals" is one click.
- **Copy-all-commands button.** Copies every suggested command in the report
  (de-duplicated, newline-joined) to the clipboard, so the whole plan pastes
  straight into a terminal or notes. Falls back to a manual-select textarea
  when the clipboard API is unavailable (e.g. opening the report over
  `file://`).
- **Back-to-top button** that appears once you scroll past the header, plus a
  text filter box that narrows findings as you type.
- **Print stylesheet**: the report now prints cleanly (collapsed sections
  expand, the dark theme flattens to ink-on-paper) so it can drop straight
  into an engagement appendix.

### Changed

- **HTML report visual system rewritten.** New self-contained dark theme (no
  CDN, system fonts only): a semantic severity colour ramp used consistently
  across cards, chips and finding borders; a summary card row with
  per-severity meters; a static glossary/legend; and a mobile-responsive
  layout (tables scroll independently, long commands wrap, no horizontal
  page scroll at phone width).
- **`kerbrute` user-enumeration no longer auto-runs the 10M-line xato "dup"
  wordlist.** It stays a quick pass over curated lists (jsmith, awesome-mix)
  and now *suggests* the exhaustive xato run as an opt-in next-step (pass it
  explicitly with `--userenum-wordlist`) instead of spending the time
  unprompted. (P6)

### Fixed

- **Fuzzing catch-all noise bloated the report and `findings.json`.** A
  server that answers the same HTTP status (typically `500`) to almost every
  path made ffuf emit tens of thousands of identical "hits" — one real box
  produced 163,897 `500` rows and a 15 MB `findings.json`. A dominant status
  (≥90% of hits and ≥40 absolute) is now collapsed to a single summary row,
  keeping all hits of other statuses and a sample of the ones whose response
  length is atypical (a `500` of a different size can be a real error or an
  injection point, not the wildcard). The example box drops to ~300 KB with
  every genuine path preserved. (#23)
- **Post-foothold findings no longer suggest pre-foothold steps.** A card for
  a result obtained *with* a working credential (e.g. "Pwn3d", "(cred …)")
  used to still list null-session / RID-brute / anonymous enumeration as
  next-steps. Those are filtered out once the finding is clearly
  post-foothold. (P7-B)
- **No pass-the-hash command is emitted without a real hash.** When only a
  hash (and no plaintext) is known, password-placeholder command variants are
  pruned; when only a password is known, hash-placeholder variants are
  pruned — so the report never shows `-H HASH` with a literal `HASH`
  placeholder. (P3)
- **Golden Ticket / krbtgt finding now emits the real forge-and-use chain.**
  When a credential grants DCSync and the krbtgt hash is recovered, the
  finding spells out `lookupsid` → `ticketer` → `psexec -k` with the real
  hash substituted and the DC's NetBIOS name auto-filled, instead of a lone
  generic `ticketer` hint. (P7-A)
- **AD DNS partition names are no longer mistaken for the host's hostname.**
  LDAP naming contexts such as `DomainDnsZones`, `ForestDnsZones`, `_msdcs`
  (auto-generated DNS zones) were sometimes chosen as the display hostname;
  they are now recognised as artifacts and skipped. (#22)

## [2.13.4] - 2026-12-07

Five real bugs found and fixed against a live HTB Forest run (first machine
tested under the "operator reports, I verify against source" workflow) —
each traced to its exact line before being touched, each with a regression
test. Plus one new recommendation mined from the same session.

### Fixed

- **Quick Wins could show the same educational tip twice.** `_tip_for`
  matches a tip paragraph against each finding's text independently, with
  no cross-finding dedup — two findings describing the same underlying fact
  (the raw Zerologon finding and the reasoner's "path to Domain Admin via
  Zerologon") both matched the same Zerologon tip. `quick_wins()` now keeps
  a tip only on the first (highest-severity) finding that earns it and
  clears it from the rest.
- **`<DOMINIO>` (bracketed) placeholders were never filled in.** Two
  conventions exist for "fill this in" placeholders in generated commands:
  bare `DOMINIO`/`NETBIOS-DEL-DC` (auto-filled by
  `_fill_domain_placeholder`/`_fill_netbios_placeholder`) and bracketed
  `<DOMINIO>`/`<DC-NETBIOS>` ("fill by hand" style). A blind
  `str.replace("DOMINIO", domain)` doesn't know to strip the brackets,
  leaving an invalid `<htb.local>` in the Zerologon follow-up command; a
  stray `<DC-NETBIOS>` spelling (vs. the real `NETBIOS-DEL-DC` placeholder)
  meant that command's NetBIOS name never got filled at all. Both
  placeholders are now spelled/filled consistently; regression tests added
  for both.
- **`_rpc_enum_groups` emitted one near-duplicate "alta" finding per
  admin group.** Domain Admins, Enterprise Admins, Schema Admins and Group
  Policy Creator Owners commonly share identical (often default/trivial)
  membership on a freshly-installed AD — this showed up as 4 almost
  identical "alta" findings instead of 1. Groups whose membership is
  byte-for-byte identical are now consolidated into a single finding naming
  all of them; groups with differing membership are unaffected.
- **`_cmds_for` could attach another finding's command when none of its
  own matched.** When a finding's text matched a strong keyword (a CVE
  name, "Domain Admins", …) but no next-step in the pool mentioned that
  same keyword, it fell through to "first N of the pool" — attaching an
  unrelated command (e.g. the AS-REP roast meant for a different finding in
  the same footprint) to a finding with no dedicated action of its own
  (e.g. `AD grupo 'Domain Admins': 1 miembro(s) — Administrator`). It now
  shows no command rather than a misleading one.
- **`fuzz_subdomains` and `_dns_axfr_against` flooded the live terminal.**
  Their internal `dig` calls (one per wordlist candidate, run in parallel)
  were missing `quiet=True` — exactly the "called very many times" case
  `run_capture`'s own docstring describes as needing it. Both now pass it.

### Added

- **`fp_kerberos` now suggests syncing the clock with the DC first.**
  `sudo ntpdate -u <DC_IP>` is now the first Kerberos next-step, ahead of
  kerbrute/GetNPUsers/GetUserSPNs — clock skew past Kerberos's default
  5-minute tolerance (`KRB_AP_ERR_SKEW`) makes every one of those commands
  fail even when the attack itself is correct, and it's cheap to rule out
  first.

## [2.13.3] - 2026-12-07

Closes out the full `_parse_*` audit: every parser without a real-output
("golden") fixture — 74 of 88 — has now been individually checked against
its real tool's output format, across this release and the prior one.
Three more real, verified bugs found this round (one CIDR safety guard,
two parsers that silently returned nothing/wrong data on real input).

### Fixed

- **`expand_targets` had no upper bound on a CIDR's size.** A mistyped mask
  (e.g. `/8` where `/28` was meant, or `/0`) made `list(net.hosts())`
  materialize the whole host list in memory before any scanning started —
  for `/0` that's ~4 billion IPv4 addresses (OOM/hang with no feedback), and
  even a `/16` (65 534 hosts) is already far past what this tool was ever
  meant to sweep in one run. `net.num_addresses` is checked (O(1), no
  materialization) before touching `.hosts()`; a spec expanding past 65 536
  hosts is now rejected with a warning, the same way any other malformed
  target is.
- **`_parse_rdcman` always returned `[]`, silently losing saved RDP
  credentials (a critical finding).** It assumed `profileName=P server=S
  username=U password=P` all on one line, unlike its three dploot siblings
  (`_parse_mremoteng`/`_parse_winscp`/`_parse_putty_sessions`), which all
  print one `log.highlight()` line per field — and all three have a real
  test to prove it. `_parse_rdcman` had none. Rewritten to the same
  per-line state machine as its siblings (`Server:`/`Username:`/
  `Password:`, one per line), with a regression test.
- **`_parse_mail_ssl_cert` never matched a certificate's CN.** It looked
  for the short form `CN=`, but nmap's real `ssl-cert` NSE script prints
  the long X.509 attribute name (`commonName=`) — the same long-name
  convention this same function already handled correctly for
  `emailAddress=`, just not for the CN. The existing test fixture used
  `CN=` and passed anyway, because the same hostname also showed up via
  the certificate's SAN; a cert with only a `commonName` and no SAN
  (common for self-signed mail-server certs in labs) lost that hostname
  silently. Now matches both `commonName=` (the real one) and `CN=`; the
  fixture and a CN-only (no SAN) regression test were added/fixed.

## [2.13.2] - 2026-12-06

Audit pass over the v2.9.0–v2.10.0 batch: two real, verified false-negative
bugs in production code (not in the fixes already shipped in 2.10.0/2.12.1/
2.13.0), plus closing a large documentation gap — most of v2.9.0/v2.10.0's
breadth and all of v2.12.0's AD attack-path reasoner had shipped with zero
README coverage.

### Fixed

- **`_jwt_findings` silently dropped distinct JWTs sharing the same header.**
  It deduplicated by the JWT's decoded header (`{"alg":...}`), not by the full
  token — but nearly all tokens issued by the same backend share an identical
  header (the common case, not the rare one), so a second, possibly more
  sensitive token (e.g. an admin token found after a regular user token) was
  lost without warning. Now deduplicates by the full token.
- **MITRE ATT&CK rule T1557 never matched the standalone "SMB signing not
  required" finding** (`fp_smb`'s real text is `"SMB: signing NO
  requerido..."` — colon right after `SMB`), only the rarer combined-critical
  reflexive-relay finding (different wording). The ATT&CK appendix was
  silently missing T1557 on the single most common SMB-without-signing case.
  Regex widened to match the real wording; both cases now tag correctly.
- **`_attach_cmd` could lose a JWT finding's command.** Two distinct JWTs
  sharing the same `alg` (the common case — most backends sign every token
  the same way) produced identical finding text, because the shown preview
  was only the token's first 20 characters — always inside the base64
  header, which is identical for same-`alg` tokens. `_attach_cmd` keys its
  command map by finding text, so the second token's command silently
  overwrote the first's. The preview now mixes the start AND the end of the
  token, so distinct tokens produce distinct finding text.
- **`_parse_badpwd_from_users`' SMB regex never matched real `nxc smb
  --users` output**, only its own hand-written (and wrong) test fixture. The
  real column order is username → **date** → badPwdCount (confirmed against
  the same real fixture `_parse_nxc_userlist` already uses); the old regex
  expected badPwdCount right after the username, so it matched nothing —
  the Safe-Spray Planner silently treated every account as "0 bad
  passwords, full budget" over SMB, exactly the lockout risk the feature
  exists to prevent. Regex now anchors on the real date field (and no
  longer risks matching a digit from an unrelated banner line, e.g. "Windows
  10", the way a naive "any digit after the username" fix would).

### Docs

- `--cms-scan`'s help text and the `CMS_SCAN` comment still said
  "WordPress/Joomla" — Drupal/`droopescan` support shipped in 2.10.0 under
  the same flag.
- README.md/README.es.md now document: the v2.12.0 AD attack-path reasoner
  (graph/Dijkstra/Mermaid diagram) — previously undocumented entirely; the
  version→CVE banner matcher (`_banner_cves`); niche services (Cassandra,
  distccd, SIP/VoIP); Drupal/droopescan under `--cms-scan`; the `fp_web_fast`
  extras (OpenAPI/Swagger, VCS exposure, CORS, favicon hash, GraphQL, passive
  JWT); the `--crawl` extras (SSTI/SSRF candidates, arjun/paramspider, cache
  poisoning/smuggling/CSWSH hints); DMARC spoofability; and SSH
  Terrapin/weak-algos + NIS/NFSv4 + SSH post-foothold recs.

## [2.13.1] - 2026-12-06

Validation-only release (no change to scanning behaviour or flags). Continues
Phase 3.1 by widening the real-output golden corpus and adding test-harness
checks that make coverage and robustness honest and visible.

### Added

- **Golden corpus widened to 16 real-output fixtures** (from 8). New verbatim
  captures from public HTB write-ups, replayed through the real parsers:
  `sudo -l` (Sau), `netexec --pass-pol` (Sendai), `rpcclient enumdomgroups`
  (Forest), `kerbrute userenum` (Sauna), `snmpwalk` (Underpass), `netexec ldap`
  banner (Haze), impacket `GetNPUsers` AS-REP `$krb5asrep$` hash (Forest), and
  nmap NSE `nfs-ls` (the tool's own canonical `@output`). All credited in
  `tests/fixtures/PROVENANCE.md`; `tests/test_golden.py` now runs 49 checks.
- **Parser-coverage meta-test.** `tests/test_golden.py` introspects every
  `_parse_*` and reports which have a real-output fixture and which do not —
  applying "absent ≠ clean" to the test suite itself, so validation gaps are
  visible instead of implied. A curated must-cover set guards against regression.
- **Robustness pass.** Each core parser is fed degenerate input (empty,
  whitespace, access-denied noise, unrelated text) and must return empty without
  raising — proving "garbage in → nothing out", no crashes and no fabricated
  findings on the degraded real-world path.
- **End-to-end `--diff` golden check.** Two `findings.json` exemplars (in
  palantir's own output format, built from verified HTB Authority facts — see
  `tests/fixtures/diff/PROVENANCE.md`) exercise the full file→load→diff→exit-code
  path that in-memory self-tests don't reach.

### Notes

- Honest gaps (documented in `PROVENANCE.md`, not faked): `_parse_ldap_trusts`,
  `_parse_ldap_pre2k` and `_parse_unconstrained_delegation` keep only their
  synthetic self-tests — no genuine raw-`ldapsearch` output for them exists in
  public write-ups, and a mismatched dump would pass falsely.

## [2.13.0] - 2026-12-06

Phase 3 of ROADMAP_10 — verifiable reliability: palantir stops relying only on
synthetic self-tests, proves its parsers against **real tool output**, hardens
against false positives, and can compare scans over time.

### Added

- **`--diff OLD NEW` — compare two scans** (Phase 3.3). Standalone, read-only
  mode: give it two `findings.json` files (or two run folders
  `<outdir>/<target>/`) and it prints what changed — ports/services that
  appeared, closed or changed version; findings added, resolved or re-rated to a
  different severity; and the exposure-score delta — without scanning anything.
  For re-tests ("did I actually close what I reported?") and campaigns. The core
  (`_diff_scans`) is pure and deterministic and tolerates malformed, partial or
  cross-version `findings.json` without crashing. Documented in both READMEs.
- **Real-output golden corpus** (`tests/`, Phase 3.1). Verbatim output from
  `netexec` / `crackmapexec` / `certipy` (captured from public HTB write-ups,
  credited in `tests/fixtures/PROVENANCE.md`) is replayed through palantir's real
  parsers by `tests/test_golden.py` — proving the regexes match what the tools
  actually print, not just synthetic fixtures. The runner is external on purpose,
  so the corpus can grow without bloating the single-file tool.

### Fixed — false-positive reduction pass (Phase 3.2)

- **CoreFTP (CVE-2022-22836) flagged every build as vulnerable.** The check
  compared the version tuple, so `v2.0 build 800` became `(2, 0, 800)` and the
  major `2 < 727` was always true — even the fixed build 727, and a banner with
  no build number at all, were reported as `alta`. The build number is now parsed
  and compared as an integer (`_coreftp_build_lt`); without an explicit `build N`
  nothing is claimed (absent ≠ vulnerable).
- **Shellshock over-fired.** The rule matched any `CGI/1.x` banner — including
  Python/Perl CGI, which is not bash — and rated it `alta`. It now requires a
  `cgi-bin` signal and is a `media` candidate-to-test, not a confirmed high.
- **AD attack-path reasoner: Zerologon edge hardened.** The edge rule matched the
  bare token `Zerologon`, so an enumerated AD principal literally named
  "Zerologon" could fabricate a CRITICAL anon→Domain-Admin path. It now requires
  the real finding text (`Zerologon…VULNERABLE`); the genuine detection still
  fires.

### Internal

- Green gate extended with the golden runner:
  `py_compile + --selftest + tests/test_golden.py + ruff + mypy + --version`.
- New self-tests lock every fix above (CoreFTP build logic, Shellshock cgi-bin
  gating, the Zerologon anchor) and the `--diff` core (malformed-input
  robustness, int/str port identity, multi-element ordering, non-numeric posture
  scores).

## [2.12.1] - 2026-12-06

Patch release: two correctness fixes in the v2.12.0 AD attack-path reasoner,
each locked with a regression selftest. No behavioural change outside the
reasoner.

### Fixed

- **Non-deterministic shortest path.** `_ad_shortest_path` iterated the
  frontier as a `set` and broke ties by dict insertion order, so when two
  footholds reached Domain Admin at equal cost (e.g. anonymous vs.
  authenticated) the chosen path — and the rendered Mermaid diagram — could
  differ between runs. It now iterates `sorted(starts)` and breaks ties by
  `(distance, node)`, making the path reproducible across processes.
- **False-positive "path to Domain Admin" from non-AD findings.** The reasoner
  consumed the full finding set (including searchsploit summaries and NSE
  `highlight()` output); the MSOL edge rule matched the over-broad `Sync
  Server`, so a line like `GoodSync Server 2.1: 3 exploits...` fabricated a
  CRITICAL path to DA. The reasoner now consumes footprint-only findings, and
  the edge rule is tightened to `MSOL/Entra`.

### Internal

- `--selftest` gains a cross-process determinism lock and a false-positive
  regression check covering the two fixes above.

## [2.12.0] - 2026-12-06

Attack-path reasoning milestone (ROADMAP_10 · phase 2): palantir stops at "I
detected the pieces" and starts answering "here is the shortest path to Domain
Admin from what you already have". Pure reasoning over findings already collected —
no new traffic, no new dependencies — still single-file, stdlib-only, read-only /
recommend-only. New pure helpers are covered in `--selftest` with report-level
drift-lock assertions.

### Added

- **AD attack-path reasoner** (`_ad_attack_graph` / `_ad_shortest_path` /
  `_ad_path_footprint`): builds an in-memory directed graph `(foothold) -[abuse]->
  (target)` from the AD findings palantir already produces — DCSync, Zerologon, noPac,
  AD CS ESC8/ESCx, abusable ACLs over privileged groups/accounts, privileged-group
  membership, unconstrained delegation, reflexive relay, MSOL/AADConnect creds, AS-REP
  roasting — and runs a hand-rolled Dijkstra (no neo4j, no BloodHound) to the shortest,
  most reliable chain to Domain Admin / krbtgt. Emitted as a synthetic `adpath`
  footprint, like the coverage ledger: derived from end-of-run findings, adds no
  traffic. Edge rules are deliberately anti-false-positive (the MAQ note mentions
  "noPac" but only "¡noPac!" fires; a lowercase "(relay reflexivo)" in the signing note
  does not trigger the combined critical). Deterministic ordering so the report
  drift-lock doesn't flicker. Foothold is `anon`, plus `authed` when a domain
  credential was supplied.
- **Path as an ordered chain of recommendations** (step 1 → 2 → 3): each edge of the
  chosen path becomes a numbered step with its own tailored command attached via
  `_attach_cmd`. Recommend-only — palantir proposes the chain and the exact command per
  step, it never executes it. When there are loose AD abuses but no complete chain to DA
  from the current foothold, it says so honestly (partial progress + the hint to supply
  a credential to open the authenticated path).
- **Mermaid diagram of the path in `report.md`** (`_ad_path_mermaid`): the chosen path
  is also drawn as a `flowchart LR` Mermaid block in the Markdown report — GitHub and
  VS Code render it natively; plain viewers just see an inert code block. No dependency;
  node ids and edge labels are sanitized so they can't break the syntax. The structured
  path lives on a private `_adpath` key, so it never leaks into `findings.json`.

## [2.11.0] - 2026-12-05

Honest-coverage milestone (ROADMAP_10 · phase 1): two transparency features that
raise how the output is *read* and *trusted*, not what is scanned. No new attack
surface is touched. Everything stays single-file, stdlib-only, read-only /
recommend-only; new pure helpers are covered in `--selftest` with report-level
drift-lock assertions.

### Added

- **Coverage ledger — "ausente ≠ limpio"** (`_coverage_ledger`): a synthetic
  `coverage` footprint appended at the end of a run that lists, explicitly, what was
  **not** checked and why (opt-in phase off, sweep skipped, no credential) — katana
  crawl, ffuf fuzzing, nikto, dedicated CMS scan, nuclei, UDP sweep and the
  authenticated path. A thin report no longer reads as "the target is clean". Derived
  from end-of-run state (services + flags); adds no traffic. Renders and aggregates
  through the normal footprint path, like `_scan_meta_footprint`.
- **Per-finding confidence** (`_confidence_for`, `confirmado` / `inferido` /
  `heurístico`): an axis **orthogonal to severity** — not how much damage, but how
  certain the finding is. `confirmado` = observed first-hand (anonymous login that got
  in, `(Pwn3d!)`, file read/listed, a permission/transfer that worked); `inferido` =
  derived from observed facts (SPN ⇒ kerberoastable, version ⇒ probable CVE);
  `heurístico` = candidate by pattern (searchsploit version-match, "posible LFI") and
  is what must always be hand-validated first. An explicit author hedge
  ("posible"/"candidato"/"por versión") deliberately wins over an observation word.
  Reflected in HTML (colored chip + CSS), Markdown (a `Conf.` column in the aggregate
  table and a `_(nivel)_` tag on each per-protocol bullet), `findings.json` (a
  `confidence` field per finding) and the terminal summary, plus a methodology-appendix
  line explaining the axis.

## [2.10.0] - 2026-12-05

The large batch after 2.9.0: verifiable, transparent scoring; broader service and
enumeration coverage; deeper AD CS / web / Linux tradecraft; and targeted
post-enumeration advice on every high-severity finding. Mined from the
`ADScanPro/adscan` codebase, a deep read of comparable recon tools (AutoRecon,
nmapAutomator, Reconnoitre, linWinPwn), and certipy 5.x / SpecterOps AD CS
tradecraft, then folded into palantir's existing "detect-and-RECOMMEND, never
execute" model. Nothing is executed against a target: every escalation step
(certipy req/auth/relay/ca, sqlmap, arjun, linpeas, mount, ypcat, swaks…) is emitted
as a manual next-step string. New pure helpers are covered in `--selftest`, plus
integration tests that mock the network layer for `fp_web_fast`, the katana crawl
block, `fp_ssh`, `fp_nfs` and the DMARC path. Default output for a run is unchanged
except for the new report sections and recommendations.

### Added — Scoring & transparency

- **CVSS v3.1 base score** (`_cvss_base` + `_CVE_CVSS` table). Computes the exact
  FIRST §7.1 base score from the official NVD v3.1 vector and shows it (` · CVSS
  x.x`) next to each CVE that `_banner_cves` already detects. Only CVEs with a
  vector we are sure of carry a score (BlueKeep, SMBGhost, OpenSMTPD, vsftpd
  backdoor, Shellshock, OpenSSH userenum, PRTG, ColdFusion); a CVE without a known
  vector shows no CVSS (honest absence — never an invented number). The score is
  computed from the vector, not hard-coded, so `--selftest` validates the
  arithmetic. This is the only *verifiable* number in the report; qualitative
  severity and the exposure score stay clearly labelled as estimates.
- **MITRE ATT&CK appendix** (`_mitre_tags` + `_MITRE_RULES`). Maps each finding to
  its ATT&CK technique by conservative pattern-match over the finding text palantir
  already emits (AS-REP roasting → T1558.004, Kerberoasting → T1558.003, LLMNR/
  NBT-NS → T1557.001, LDAP anonymous → T1087.002, spraying → T1110.003, web shell
  upload → T1505.003, SQLi/RCE/IDOR → T1190, …). A finding with no clear signature
  is left untagged (no invented techniques). Rendered as a table in report.html and
  report.md and as a `mitre` array in findings.json. Does not change severity.
- **Exposure score 0-100** (`_posture_score`). A transparent triage heuristic over
  detected findings (weights crítica=25, alta=10, media=4, info=1; cap 70; critical
  floor so ≥1 crítica can never land in the "buena" band). 100 = least exposed.
  Explicitly labelled as a heuristic over *detected signals*, NOT a measure of
  confirmed compromise — palantir detects and recommends, it never exploits. Shown
  as a KPI card (HTML), a headline line (Markdown), a line in the terminal run
  summary, and a `posture` object (with auditable component breakdown) in
  findings.json.
- **Severity-methodology appendix** (`_SEVERITY_METHOD_LINES`). Publishes *how*
  severity, CVSS and the exposure score are derived, as data, so the reader does not
  have to take the grading on trust. Rendered in report.html and report.md.
- **Precise Kerberoast LDAP filter** (`_KERBEROAST_LDAP_FILTER`). Adds a manual
  `ldapsearch` enumeration next-step whose filter excludes machine accounts and
  gMSA/sMSA (their 120-240 char managed passwords are not crackable, so listing them
  as roastable is noise). Read-only recommendation; `GetUserSPNs` already filters
  server-side — this is for manual understanding/validation.

### Added — Service & enumeration breadth

- **Niche service footprints** (`classify` + `footprint_services`). Three services
  that the classic recon loop ignored now get their own footprint and default-cred
  recommendations: **Apache Cassandra** (9042 CQL / 9160 Thrift — default
  `cassandra`/`cassandra`, `AllowAllAuthenticator`), **distccd** (3632 — CVE-2004-2687
  unauthenticated RCE if it accepts arbitrary jobs; the classic Metasploitable
  vector; PoC command only, never run), and **SIP/VoIP** (5060/5061 — extension
  enumeration via `svwar`/`svmap`, default PBX creds / toll fraud). Port- and
  name-based detection; does not shadow existing protocols (9200 stays Elastic).
- **droopescan for Drupal** (`_CMS_RE` + `_CMS_TOOL`). The CMS recommender now
  recognises Drupal and recommends `droopescan`, alongside the existing WordPress
  (`wpscan`) and Joomla (`joomscan`) paths. Under `--cms-scan` it runs droopescan
  (read-only) and counts vuln/CVE references in the output.
- **AD CS ESC1-ESC16 reference appendix** (`_ADCS_ESC_REF` + `_adcs_esc_ref_lines`).
  `certipy find` reports ESC codes up to ESC16 but only emits the code; the report
  now carries a compact catalogue explaining what each one is (ESC1-8 SpecterOps
  "Certified Pre-Owned" plus ESC9-16: weak SID binding / mappings, ICPR relay,
  YubiHSM, OID group links, altSecurityIdentities, EKUwu/CVE-2024-49019, CA-wide
  SID extension). Gated: it renders in report.html and report.md **only** when the
  run actually detected AD CS — a box without a CA never sees it.
- **Credentialed-LDAP next steps: ldeep + SCCM** (`provided_creds_check`). With one
  valid domain credential, alongside the existing BloodHound recommendation palantir
  now also suggests **ldeep** (offline one-shot LDAP dump — ~40 JSON files, no neo4j,
  for labs without a GUI or for quick grep) and **passive SCCM/MECM enumeration**
  (`nxc ldap -M sccm`, with `sccmhunter find` as the follow-up) — a lateral/escalation
  surface the classic AD recon loop skips. Both use a `PASS` placeholder, never the
  operator's real secret.
- **Manual-review + vulners note** (`_SEVERITY_METHOD_LINES`). The methodology
  appendix now closes with Reconnoitre's philosophy stated plainly: this is a
  *starting point*, not a verdict — re-read every service and the raw `commands.log`
  by hand, and enrich detected versions with `nmap -sV --script vulners <ip>`
  (CVEs from the whole NVD, not just the curated set) before trusting anything.

### Added — AD CS / web / Linux depth

- **AD CS — real CA/template names + the full ESC chain** (`_creds_enum`,
  `_parse_certipy_find`, `_adcs_ldap_recon_cmds`). `certipy find` now runs with
  `-ns <dc>` (resolves the CA host via the DC's DNS) and its output is parsed so the
  suggested `certipy req` carries the **real** CA and template names instead of
  `CA_NAME`/`TEMPLATE` placeholders (G1). On a vulnerable template palantir now also
  suggests `certipy auth -pfx` (UnPAC-the-hash / TGT, G2), an `-enabled -hide-admins
  -json` refinement scan (G5), and per-ESC follow-ups: ESC11 ICPR RPC relay (G6),
  ESC13 issuance-policy→group note (G7, no invented flags), and the ESC7 CA-officer
  chain + `certipy ca -backup`→`certsync` golden-cert NTDS dump (G8). When certipy is
  absent but `ldapsearch` + a domain are available, it falls back to pure-LDAP AD CS
  enumeration (`ldapsearch` on `pKICertificateTemplate` + `nxc -M adcs` + the msf
  `ldap_esc_vulnerable_cert_finder`), with a `PASS` placeholder (G3).
- **Web — API/GraphQL/CORS/favicon/JWT surface in `fp_web_fast`** (read-only, a
  handful of extra GETs). OpenAPI/Swagger spec discovery (W1, `WEB_API_DOCS` +
  `_openapi_body_hit`); `.svn`/`.hg`/`.DS_Store` VCS exposure with content
  confirmation (W2, folded into `WEB_SENSITIVE`); reflected-Origin CORS check with an
  attacker `Origin` header (W3, `_cors_finding`); Shodan-style favicon hash for
  infrastructure pivoting (W4, pure MurmurHash3 — no `mmh3` dependency); GraphQL
  endpoint detection + introspection hint (W6, `_graphql_body_hit`); and passive JWT
  detection flagging `alg:none`/`HS*` in the root body and `Set-Cookie` (W7,
  `_jwt_findings`).
- **Web — injection candidates + param discovery in the `--crawl` block**
  (`fp_web_slow`). SSTI and SSRF candidate parameters flagged by name with a
  detection polyglot / OOB+metadata recipe (W8, `_ssti_candidates`/`_ssrf_candidates`,
  same passive model as the existing cmd-injection detector); JWTs found in crawled JS
  bundles (W7); hidden-parameter discovery via `arjun`/`paramspider` (W5); and
  header/stack-gated hints for cache poisoning, request smuggling and WebSocket
  (CSWSH) testing (W9).
- **Mail — DMARC spoofability** (`fp_dns_nameservers`, W10, `_dmarc_verdict`). Reads
  `_dmarc.<domain>` TXT; an absent record or `p=none` flags the domain as spoofable
  (with an authorized `swaks` PoC), `p=quarantine` is info, `p=reject` is clean.
- **Linux — SSH algorithms, NIS, NFSv4, post-foothold** (`fp_ssh`, `fp_nfs`,
  `_ssh_post_enum`). Terrapin (CVE-2023-48795) + weak CBC/MAC/host-key/KEX detection
  from the `ssh2-enum-algos` output palantir already collects, with an `ssh-audit`
  follow-up (L1, `_ssh_algo_findings`); NIS/`ypserv` exposure spotted in `rpcinfo`
  output with a `ypcat` map-dump recipe (L2, `_nis_from_rpcinfo`/`_nis_recon_cmds`);
  `showmount -d/-a` plus an NFSv4 pseudo-root mount path with an idmap note when no
  NFSv3 exports are visible but 2049 is listening (L4); and post-foothold enumeration
  recommendations (`linpeas`/`pspy`/`lse.sh`) after a confirmed SSH credential (L3).

### Changed

- **Targeted post-enumeration advice on every `critica`/`alta` finding.** `quick_wins`
  used to fall back to the first-N steps of the merged protocol pool when a finding had
  no command wired to it — so a looted SAM hash or a confirmed credential would show
  generic "RID cycling / BloodHound" steps that had nothing to do with it. Each
  high-severity finding is now linked (via `_attach_cmd`) to the exact next step it
  warrants, so the "what to do after" is specific to the case found, not a generic
  pool spill. Two new pure helpers drive this: `_loot_reuse_cmd` (reuse a looted
  password/hash with `nxc` + pass-the-hash / spray guidance) and `_cred_use_cmd`
  (protocol-aware "use this valid credential" — `evil-winrm`, `impacket-psexec`,
  `xfreerdp`, `impacket-mssqlclient`, `ssh`, …). Applied across the credential-loot
  cluster (`_dump_sam_lsa`: SAM/LSA/LSASS/DCC2/DPAPI/app secrets), the credential-valid
  paths (provided-creds, reuse-chain, spray), DB enumeration, and the service and
  protocol footprints. Both helpers respect `--hide-secrets` and are covered in
  `--selftest`; a static audit confirms **zero** high-severity findings now fall through
  to generic advice.

### Fixed

Three pre-existing bugs surfaced by an extensive review pass. Both crashes were
masked by broad `except Exception` wrappers, so they degraded silently (a warning,
then the affected footprint's output was lost) rather than aborting the run — and
the selftest missed them because it exercised the pure helper but not the production
call site. Each fix adds a regression test that drives the real call site.

- **IDOR builder hint crashed `fp_web_slow` (TypeError).** `_JS_IDOR_BUILDERS` had two
  capturing groups, so `re.findall()` returned tuples; `", ".join(builders)` then
  raised `TypeError: sequence item 0: expected str instance, tuple found` whenever a
  crawled page had an opaque IDOR param *and* a crawled `.js` matched a builder
  (CryptoJS/btoa/Base64…), silently dropping the IDOR hint, the cmdi candidates and
  everything after it for that port. Groups made non-capturing so `findall` yields
  flat strings; this also fixes the builder name being lost for the un-grouped
  alternations (`btoa(`/`md5(`/…).
- **IPMI footprint always crashed (AttributeError).** The vendor-fingerprint step
  treated `services` (a list of port dicts) as a dict — `(services or {}).get(...)`
  on a truthy list raises `AttributeError`, discarding the entire IPMI footprint
  including the critical "cipher 0" finding, every time an IPMI service was detected.
  Extracted a pure `_ipmi_vendor_src(ipmi_text, services)` that iterates the port
  dicts correctly (and still harvests sibling services' banners/products to spot the
  BMC vendor, e.g. an iDRAC/iLO/Supermicro admin web).
- **report.md did not escape untrusted scan data (hardening).** `_md_esc` escaped only
  the table pipe and newlines; a service banner like `<img src=x onerror=…>` or one
  with backticks landed verbatim in report.md, and many renderers (GitHub, pandoc,
  VS Code) execute inline HTML in Markdown. `_md_esc` now also escapes `` ` ``, `<`
  and `>`, and finding text is routed through it — matching the HTML report, which was
  already escaped via `_h()`. (report.md is a local operator artifact, so this was the
  low-severity item of the three.)

### Notes

- `_http_get` gained an optional `extra_headers` argument (used only for the CORS
  `Origin` probe) — still read-only, never sends a body or changes target state.
- No change to what runs by default beyond the new read-only checks and
  recommendations; all additions follow the existing "detect-and-RECOMMEND, never
  execute" contract.
- Still a single file, stdlib-only, read-only / recommend-only. No attack is ever
  executed; every addition is a command string for the operator to run manually.
- The two crashes were pre-existing (introduced with the bucket-A batch, released at
  2.9.0); they are folded into this 2.10.0 rather than a separate patch release.
- The three internal milestones that produced this work (scoring, breadth+fixes, depth) were
  developed locally and never released separately; they ship together as 2.10.0, the
  single release that follows 2.9.0.

Deliberately deferred for discussion (see `ADSCAN_IDEAS.md`): shareable-report loot
redaction (conflicts with the current "discovered loot is the deliverable, shown
even under --hide-secrets" contract), BloodHound/ACL/ADCS attack-graph ingestion,
coverage "absent ≠ clean" ledger, username-scheme generator, full compliance-
framework mapping, and other structural items.

## [2.9.0] - 2026-12-04

### Added

Big bucket-A batch mined from the CPTS vault and folded into palantir's existing
"detect-and-RECOMMEND, never execute" plumbing. Every helper is pure (no network,
no subprocess) and testable in `--selftest`; all new hooks only add findings and
next-steps, nothing is executed that was not already.

- **A#4 Version→CVE banner matcher** (`_banner_cves` + `_VERSION_CVES` table).
  Curated producto+version → CVE + severity + copy-paste next-step. palantir
  already captured versions with `-sV`/banners but never crossed them against a
  table. Entries: ProFTPD mod_copy (CVE-2015-3306), CoreFTP <727 (CVE-2022-22836),
  OpenSMTPD ≤6.6.2 (CVE-2020-7247), RDP BlueKeep (CVE-2019-0708), SMBGhost
  (CVE-2020-0796), PRTG <18.2.39 (CVE-2018-9276), ColdFusion 8 (CVE-2010-2861),
  OpenSSH <7.8 userenum (CVE-2018-15473), vsftpd 2.3.4 backdoor (CVE-2011-2523),
  Apache CGI Shellshock (CVE-2014-6271). Hooked in `fp_ftp` (welcome banner),
  `fp_smtp` (EHLO), `fp_ssh` (SSH banner), `fp_web_slow` (whatweb_out) and
  `fp_snmp` (installed-software OIDs).
- **A#5a Policy-aware wordlist filter** in `_wordlist_recos`
  (`_policy_filter_pipeline`). The `grep -E` filter chain that recorts a CeWL/CUPP
  wordlist now adapts to the real pass-policy that `_parse_pass_pol` already
  extracted (min-length + complexity): `complex=0` drops the upper/digit/special
  requirements; `complex=1` emits the full `[A-Z]`/`[0-9]`/`[^A-Za-z0-9]` chain
  with the exact `min_len` the domain requires. The HTB "Custom Wordlists" filter
  was hardcoded 8-chars-plus-mayús until now.
- **A#5b Precise hydra http-post-form builder** in `_wordlist_recos`
  (`_best_login_form` + `_hydra_form_string`). Builds the hydra `http-post-form`
  string from the REAL form fields katana already parsed, not the placeholder
  `username=^USER^&password=^PASS^`: the `username`/`password` fields are detected
  by regex, a CSRF token (reusing `_CSRF_NAME_RX` from the sqli_recos work) is
  marked `<CSRF-del-GET-previo>` with a note that hydra needs the dynamic value,
  and the `F=<error>` substring is pre-filled from the detected failure probe
  (when supplied) instead of a hardcoded message.
- **A#6 Unified identity pool** (`_normalize_identities` +
  `_merge_extra_identities`). palantir already merged kerbrute/SMB-RID/LDAP users
  into `ad_users.txt`; now finger, SMTP-VRFY/RCPT, SNMP sysContact/LanMgr and
  web-crawled emails are funneled through the same merge (email local-part,
  `DOM\user` → `user`, dedup case-insensitive, SIDs/GUIDs dropped). Hooks in
  `fp_finger`, `fp_smtp`, `fp_snmp`, `fp_imap_pop3` and the katana crawl block.
- **A#10 SPF / TXT → internal IPs + 3rd-party provider map**
  (`_parse_spf_record` + `_spf_internal_ips` + `_TXT_PROVIDER_HINTS` +
  `_txt_providers`). palantir already ran `dig TXT` in `fp_dns_nameservers` but
  only printed the raw strings. Now `ip4:`/`ip6:` IPs are parsed and the ones
  that fall in RFC1918/CGNAT are promoted to a `critica/alta` finding
  ("SPF LEAKA IPs internas"), with a one-liner `nmap` on the leaked IP; and
  `include:` directives are mapped to providers (Microsoft 365, Google Workspace,
  Mailgun, SendGrid, Zoho, Atlassian, Salesforce…) so the stack is visible at a
  glance.
- **A#11 Cloud-storage detector** (passive) (`_CLOUD_STORAGE_RX` +
  `_cloud_storage_hits`). Scans the HTML of each crawled URL for references to
  AWS S3 (`*.s3*.amazonaws.com`), Azure Blob (`*.blob.core.windows.net`) and GCS
  (`*.storage.googleapis.com` / `storage.googleapis.com/<bucket>`). Flags the
  bucket and recommends a read-only `curl -sI`/`?comp=list`/`?prefix=` to check
  if it is public — never downloads.
- **A#12 Subdomain-takeover detector** (`_TAKEOVER_FP` + `_takeover_from_cname`).
  For every passively-enumerated subdomain (capped at 30) resolves the CNAME +
  cross-references against the can-i-take-over-xyz fingerprint table (AWS S3,
  GitHub Pages, Heroku, Azure CloudApp/Blob, Fastly, Shopify, Pantheon, Tumblr,
  Bitbucket, Readme), optionally issues ONE GET to confirm the "unclaimed" body
  substring (`NoSuchBucket`, "There isn't a GitHub Pages site here", "No such
  app", "Fastly error: unknown domain", "The gods are wise…"). `confirmado` →
  `critica`; `candidato` → `alta`.
- **A#13 IDOR candidate detector + JS function-disclosure**
  (`_IDOR_PARAM_NAMES` + `_classify_idor_value` + `_JS_IDOR_BUILDERS` +
  `_idor_candidates`). Classifies values by shape (`seq` for small integers,
  `md5`/`sha1`/`uuid`/`b64`/`hex` for opaque refs). If a ref is opaque, greps
  the crawled `.js` bodies for the builder (`CryptoJS.MD5`, `btoa(`, `crypto.subtle`,
  `HmacSHA*`, `Base64.encode`) — once the builder is known, the ref is
  derivable and mass-enum becomes trivial. Mass-enum loops are RECOMMENDED only
  (consistent with palantir's read-only stance, exfil = active).
- **A#14 Upload-form bypass recommender** (`_is_upload_form` +
  `_upload_bypass_tips`). Any crawled form with `enctype=multipart/form-data` and
  a file-ish field → one `alta` finding + the 8-step bypass matrix as
  next-steps: double-extension, alt-PHP (`.phtml`/`.phar`), Content-Type swap,
  magic-byte `GIF89a`, null-byte, polyglot zip/phar, SVG+script, LFI-chain hint.
  Pasive — nothing is uploaded.
- **A#15 HTTP verb-tampering (OPTIONS enum)** (`_verb_tamper_tips`). ONE OPTIONS
  to the web root + one GET; if GET returns 401/403, recommend testing alternate
  verbs (HEAD/POST/PUT/PATCH) and `$_REQUEST` GET↔POST filter-inconsistency. If
  the Allow header lists `PUT`/`PROPFIND`/`TRACE`, emits the matching bypass
  tip (webshell upload / WebDAV / Cross-Site Tracing).
- **A#17 Command-injection candidate recommender** (`_CMDI_PARAM_NAMES` +
  `_CMDI_CONTEXT_WORDS` + `_cmdi_candidates` + `_cmdi_tips`). Pattern-match
  passive over param/form-field names that sound like shell sinks
  (`ip`/`host`/`ping`/`nslookup`/`cmd`/`exec`/`file`/…). If the root HTML
  mentions "Ping Tool"/"traceroute"/"network diagnostic" the context is marked
  `strong`. Emits the full operator table + blacklist-evasion table
  (`$IFS`/`%09`, `WhOaMi`/`$(rev<<<)`, b64, wildcards, Windows caret/env
  variants) once per page. **No active probe**.
- **A#20 MX-based mail-stack classifier** (`_MX_CLOUD_HINTS` + `_classify_mx` +
  `_mail_stack_tips`). `dig MX dom +short` already runs — now its hosts are
  classified `cloud` (`protection.outlook.com`, `aspmx.l.google.com`, Mimecast,
  Proofpoint, Mailgun, SendGrid, Zoho, Fastmail) vs `self-hosted` vs `mixto`;
  the recommendation chain routes accordingly: cloud → `o365spray` / `MailSniper`
  instead of pointless `hydra smtp` against a tenant that caps auth attempts.
- **A#24 NFS nfs-ls sensitive files + UID/GID parser** (`_NFS_LS_LINE_RX` +
  `_parse_nfs_ls` + `_nfs_sensitive_files_from_ls`). Parses the nmap NSE
  `nfs-ls` output (which lists export CONTENTS without mounting) and cross-refs
  the names against `_SMB_LOOT_RE` (`id_rsa`/`.kdbx`/`web.config`/…) + flags
  any entry owned by UID=0. Also recommends `useradd -u <uid> nfsreader` when a
  non-trivial UID would be needed to read the file (classic "match the UID" NFS
  trick).
- **A#25 Mail ssl-cert + capability harvester** (`_parse_mail_ssl_cert` +
  `_parse_mail_capabilities`). palantir already called the `ssl-cert`,
  `imap-capabilities` and `pop3-capabilities` NSEs in `fp_imap_pop3` but only
  showed the raw output. Now: CN/SAN → hostnames worth adding to `/etc/hosts` as
  vhost; `emailAddress=` → identities funneled through `_merge_extra_identities`;
  `AUTH=PLAIN` without `STARTTLS/STLS` → one `alta` finding "credentials travel
  in cleartext".
- **A#26 IPMI vendor-aware default creds** (`_IPMI_VENDOR_MAP` +
  `_ipmi_vendor_from_text` + `_ipmi_vendor_tips`). Identifies the BMC vendor
  (Dell/HP/HPE/IBM/Lenovo/Supermicro/Intel/Fujitsu/Oracle) from the
  `ipmi-version` NSE and Windows service banners, then emits the correct
  vendor-specific creds (`root:calvin` / `Administrator:random8` /
  `USERID:PASSW0RD` / `ADMIN:ADMIN` / `root:changeme`) and a hashcat `-m 7300`
  RAKP recipe with the vendor-appropriate mask.
- **A#1 Safe-Spray Planner (badpwdcount-aware)** (`_parse_badpwd_from_users` +
  `_safe_spray_plan` + `_format_spray_plan`). palantir already parsed the
  domain's lockout-policy and already ran `--spray --safe`; the missing piece
  was combining it with the per-user `badpwdcount` that `nxc --users` exposes.
  `confirm_creds_spray` now, when a lockout policy is detected on a single
  target, pulls `--pass-pol` + `--users`, computes the per-account safe budget
  (`budget[u] = max(0, threshold - safety_margin - badpwd[u])`), emits a
  one-line plan ("spray plan: threshold=5, 10 users, safe budget this window =
  30 attempts, 2 account(s) already near the limit → skip"), and adds a
  warning that names the at-risk accounts.
- **A#2 LFI→RCE decision chain** (`_lfi_php_rce_probe` + `_PHP_INI_PATHS` +
  `_parse_php_ini_flags` + `_lfi_rce_plan`). After `_lfi_probe` confirms an LFI,
  one extra read via `php://filter/convert.base64-encode/resource=<path>` over
  the typical `php.ini` locations (PHP 7.0-8.3 / Apache / FPM / CLI); the body
  is base64-decoded locally and classified: `allow_url_include=On` →
  `data://` RCE with a ready payload; `extension=expect` loaded → `expect://`
  shell; otherwise → log-poisoning (User-Agent / PHPSESSID / `/proc/self/environ`).
  `disable_functions` is surfaced as a warning so the operator doesn't try
  `system()` when it's blocked.
- **A#3 SNMP loot → identities + version→CVE** (`_parse_snmp_loot` +
  `_SNMP_SYSCONTACT_RX` / `_SNMP_LANMGR_*_RX` / `_SNMP_SW_RX`).
  `_snmp_walk_juicy` already captured `sysContact` (email), LanMgr users
  (`1.3.6.1.4.1.77.1.2.25.*`) and installed-software (`1.3.6.1.2.1.25.6.3.1.2.*`);
  they were being printed and thrown away. Now the emails and users go through
  `_merge_extra_identities` → `ad_users.txt`, and every installed-software
  string with a version is crossed against `_VERSION_CVES` → CVE findings + the
  matching `searchsploit` command. Zero extra network cost: all data was
  already captured.
- Version bump `2.8.1` → `2.9.0`; selftests added for every new helper
  (`--selftest` prints `selftest OK`); existing `--version`/`py_compile`/`ruff`/
  `mypy` gates pass; the SQLi broad-fuzz simulation
  (`scratchpad/sqli_sim.py`) still prints "TODO OK".

## [2.8.1] - 2026-12-02

### Changed

- **`--crawl` now crawls headless automatically when a real browser is available** — no extra flags
  needed. When a Chrome/Chromium binary is on the `PATH` (`_chrome_bin`), katana runs with
  `-headless -no-sandbox -system-chrome -xhr-extraction -d 3`: it executes JS and captures the
  XHR/fetch endpoints of APIs/SPAs that the static crawl never sees, so more params and forms reach
  the sqlmap workflow. `-system-chrome` is forced so katana never downloads its own (~150 MB)
  Chromium over the network behind the operator's back. When no browser is present (e.g. a default
  Kali box, which ships Firefox, not Chromium), the crawl falls back to the previous static mode and
  recommends installing one as a next-step (`sudo apt install -y chromium`) — it recommends, it never
  downloads. A safety net re-runs the static crawl if the headless attempt fails (broken browser,
  unsupported flag, timeout, empty output), so a crawl never silently produces nothing.
- Sharpened the SQLi enumeration next-step (`_sqli_recos`): it now makes explicit that `--dump`
  **auto-cracks** hash-looking columns of an application table (distinct from `--passwords`, which
  cracks the DBMS users' own hashes), and that `--search -C/-T` is the way to locate a table/column
  when its exact name is unknown.

## [2.8.0] - 2026-12-02

### Added

- **SQL-injection / sqlmap next-steps after a real web crawl** (`_sqli_recos`, surfaced from the
  `--crawl`/katana block in `fp_web_slow`). Once katana has crawled a site, palantir now turns the
  injection points it found into a ready `sqlmap` workflow — recommendations only, it never runs
  sqlmap or any SQL query — mirroring the HTB "SQL Injection Fundamentals" + "SQLMap Essentials"
  modules. It covers the full spectrum: detection on **GET** params and on **POST** forms (built from
  the form's real fields, with the anti-CSRF token marked via `--csrf-token`/`--csrf-url` and logins
  flagged for `--risk=3` OR-payloads); the authenticated/complex path (`-r request.txt` from Burp,
  cookie injection `--cookie="id=1*"`, JSON-body APIs `--data '{"id":1}'`, multipart → `-r`); the
  "not detected" tuning branch (`--level=5 --risk=3`, `--parse-errors`, `--technique`, `--tamper`,
  `--dbms`, `--flush-session`, `--ignore-code`) and the manual branch (non-standard boundary →
  `--prefix/--suffix`; `AND`/`OR` filtered → UNION `--technique=U`; small-table enumeration →
  `--sql-query`); enumeration **only once injection is confirmed** (`--banner/--current-*/--is-dba/
  --users/--passwords/--privileges/--schema/--search/--columns/--dump`); and OS exploitation **only
  if the DB user is DBA** (`--file-read/--file-write/--os-shell/--os-cmd`). Each escalation line is
  clearly gated ("only if it confirms" / "only if DBA"), emitted once, and the per-endpoint lines are
  capped so the next-steps don't flood.
- **Deeper parsing of the katana crawl to feed the SQLi workflow** (`_parse_katana_jsonl`, now also
  returning `params` and `form_details`). It surfaces URLs that carry a GET query string over a
  **non-static** resource as injection candidates (static assets like `app.js?v=9`/`style.css` are
  filtered out), extracts each form's `method`/`action`/`enctype`/`parameters` (confirmed against
  katana's own Go structs) to build the `--data`, and parses `response.xhr_requests` — the XHR/fetch
  endpoints a headless crawl captures (API/SPA endpoints the static crawl never visits), adding their
  GET params and form-encoded POST bodies as further candidates. Parameters hidden **inside JS**
  (`script.php?param=`, already used for the LFI probe) are folded in as GET candidates too. When the
  app looks JS-heavy (forms present or no GET params found), palantir also recommends a deeper
  **headless** re-crawl (`katana -headless -d 3`) to reveal more attack surface.

## [2.7.0] - 2026-11-28

### Added

- **Custom-wordlist next-steps after a real web crawl** (`_wordlist_recos`, surfaced from the
  `--crawl`/katana block in `fp_web_slow`). Once katana has crawled a site and surfaced its real
  attack surface (forms, emails, on-page words), palantir now recommends the natural follow-up —
  building a target-specific wordlist instead of reaching for generic `rockyou`/SecLists — mirroring
  the HTB "Custom Wordlists" workflow: **CeWL** to scrape the site's own words into a dictionary,
  **Username Anarchy** to turn a real name (e.g. from a crawled email) into username candidates, and
  **CUPP** to turn an OSINT profile into a password list (with the password-policy `grep` filter).
  When katana saw a login form, it closes the loop with a ready `hydra http-post-form` against that
  exact login — host, port, path and `-S` (SSL) all derived from the form's own URL — using the
  tailored list rather than `rockyou`. Suggestions only, nothing is executed; they only appear when a
  crawl actually ran, and the HTML report's existing next-step dedup collapses the generic ones across
  ports. Parsing of the form URL tolerates a malformed port without raising.

## [2.6.0] - 2026-11-26

### Added

- **Active subdomain fuzzing by real DNS resolution** (`fuzz_subdomains`/`fp_subdomains_active`,
  Fase 5) — complements the existing vhost fuzzing (Fase 7, Host-header based) with a
  genuinely different confirmation method: whether `<candidate>.<domain>` actually resolves in
  DNS, not just whether the same web server answers any Host header the same way. Finds
  subdomains that aren't even web servers (mail/vpn/ns/dc2…), and its results feed straight
  into Fase 7's existing "confirmed-first" vhost wordlist, same as crt.sh subdomains already
  did. Queries the system resolver when it knows the domain, falling back to the scanned
  target directly otherwise (same criterion `fp_dns_nameservers` already used) — filters DNS
  wildcard catch-alls the same way `fuzz_vhost` filters an HTTP catch-all. Shares
  `--vhost-wordlist` with the vhost fuzzing and is skipped by the same `--no-vhost-fuzz` (both
  are "fuzz a dictionary of domain names" — a bug-bounty scope with a tasated hostname list
  wants to skip both together).

### Fixed

- **`--no-fuzz`'s help text said "Salta las Fases 5 y 6"**, but the code it gates (a single
  `if not args.no_fuzz` block) wraps Fase 6 (directory fuzzing) *and* Fase 7 (vhost fuzzing) —
  Fase 5 (credentials) was never part of it. Now correctly says "Fases 6 y 7".

## [2.5.1] - 2026-11-26

### Fixed

- **CI's Python 3.8/3.9 selftest jobs failed outright on `setup-python@v5` ("version not found
  for Ubuntu 26.04")** — not a code bug: `ubuntu-latest` now resolves to Ubuntu 26.04, and
  `setup-python` no longer ships prebuilt binaries for 3.8/3.9 (both EOL upstream) on that image.
  Those two matrix entries now pin `runs-on: ubuntu-22.04` (which still has them); 3.10–3.13
  keep `ubuntu-latest`. `requires-python = ">=3.8"` stays accurate — the code itself needs
  nothing newer, confirmed by reading every use of `|=`/walrus in it.

## [2.5.0] - 2026-11-26

### Added

- **`--version` / `-V` flag and a single-source `__version__`.** The binary can now report its
  own version (`palantir --version` prints the running version). The same `__version__` is
  reused by the banner footer and the HTML report footer, so what you run, what you see on
  screen and what the report says always agree. Source of truth kept in sync with this
  changelog and the git tag.
- **Packaging (`pyproject.toml`).** palantir is now pip/pipx-installable from a clone
  (`pip install .`, `pipx install git+https://github.com/salitress/palantir`), leaving a
  `palantir` command on the PATH (console-script → `palantir:_cli`, same Ctrl-C handling as
  `python3 palantir.py`). Single-module layout, no runtime pip dependencies (core is stdlib-only;
  external tools stay optional), version read dynamically from `palantir.__version__`.

### Changed

- **CI now runs lint + type-check + a Python matrix + a packaging build** (was syntax +
  `--selftest` only). Adds `ruff` (curated, high-signal rules — real bugs and import order,
  while respecting the project's deliberate long lines and compact style) and `mypy` (no
  annotations required; a second net for inferable errors), runs the selftest across Python
  3.8–3.13, and builds + installs the wheel to verify the packaging. Lint/type-check config
  lives in `pyproject.toml`.

## [2.4.0] - 2026-11-25

### Added

- **Quick Wins now falls back to a brute-force suggestion when there's no clear critica/alta
  vector** (operator-asked: "que si no hay vector claro de entrada que recomiende fuerza
  bruta"). Before, an empty Quick Wins box simply didn't print at all (`render_quick_wins`
  returns on `not wins`), leaving the operator with no "where do I start" even when a
  reasonable brutespray suggestion already existed further down in the full report. Now, only
  when Quick Wins would otherwise be completely empty, the existing brutespray suggestion (built
  the same step, whenever 2+ crackeable services were detected) is promoted into the box as an
  explicit `info`-severity, clearly-labeled "sin vector claro" entry — never silently mixed in
  with a real critica/alta finding.

### Changed

- **`--profile` now defaults to `big`** (was `medium`) (operator-asked: "pon profile big por
  defecto").

### Fixed

- **ffuf never fuzzed INSIDE a subdirectory it discovered** (operator-asked, from a real
  diff against wfuzz: "comprueba que hace ffuf también a los subdirectorios que encuentra" — a
  redirect like `/aspnet_client` → `/aspnet_client/` was recorded but never fuzzed further).
  ffuf already supports this natively (`-recursion`/`-recursion-depth`/`-recursion-strategy
  default`, confirmed in its own `-h`): a new pass only fires on a real redirect to a
  subdirectory (not on every match, which would be `-greedy` and open-ended), bounded to 3
  levels deep, disabled under `--stealth`. Fixing this surfaced a second bug: a recursed hit's
  JSON `input.FUZZ` field only carries the bare matched word (`flag.txt`), losing the
  subdirectory prefix — confirmed by standing up a real test server with `-recursion` — so the
  displayed path is now derived from the `url` field (always the full real path) instead.

- **The WSL2-mirrored-networking SYN-ACK-loss timing fix only applied with an explicit
  `--tunnel`, not to the automatic retry it exists to treat.** When a root SYN scan (`-sS`)
  comes back with 0 ports and palantir already auto-retries with `-sT`, that retry still used
  the default aggressive timing (`-T4 --min-rate`) unless the operator also happened to pass
  `--tunnel` — which nobody does when scanning a local VM with no VPN/pivot in the way.
  Confirmed live, twice, against the same WSL2 setup: `-sS` reported a port `filtered` that
  `-sT` showed open, and the auto-retry still came back empty. Reaching that retry already means
  "raw SYN isn't coming back" — the exact symptom `--tunnel`'s timing profile (`-T3`, no
  `--min-rate`, 10 retries) exists for — so this retry now always forces it, regardless of
  whether `--tunnel` was passed.

- **nxc's internal RichHandler debug log (the `Creating SMBv1/SMBv3 connection...` /
  `Error creating SMBv1 connection...` block) cluttered the HTML/Markdown report on every SMB
  call** (operator-reported, from a real run: "sobre todo te he pasado el error de nxc" — the
  same block repeated across ~10 `nxc smb` calls). Confirmed in nxc's own source
  (`nxc/protocols/smb.py`/`nxc/logger.py`): nxc always tries SMBv1 first and falls back to
  SMBv3, and that internal log always ends in `file.py:NNN` — a suffix real protocol output
  (`display()`/`success()`/`fail()`) never has, even when it contains the word "Error". New
  `_strip_nxc_noise()`, wired into the shared `_step()` used by every nxc call, drops only
  lines matching that suffix from what's saved for the report. `commands.log` is untouched —
  it deliberately keeps the full raw output.

- **A valid LOCAL/workgroup credential against a non-domain SMB target could be rejected by
  nxc with `STATUS_LOGON_FAILURE`** (operator-reported, confirmed live against 3 separate real
  targets: "el problema de nxc es que contra ese samba parece que no funcionaba, solo iba
  smbmap con sudo" → "cierto, funciona" once `-d WORKGROUP` was added by hand). Confirmed
  reading nxc's own source (`nxc/protocols/smb.py`): without an explicit `-d`, nxc's domain
  falls back to the target's own hostname whenever there's no AD DNS domain to resolve — not
  the NetBIOS workgroup the credential actually belongs to — so a perfectly valid local account
  gets validated against the wrong "domain" and fails. Fixed everywhere nxc is given a
  default or provided credential for a protocol that does real NTLM auth (`_PWN_IS_ADMIN`):
  Fase 5c's `_cc_nxc` (default-creds check) and, mirroring it, every Fase 5d/"provided
  credentials" path — `provided_creds_check`'s single-pair loop, its bulk/spray path
  (`_nxc_bulk`), the cross-protocol reuse chain (`_nxc_try_cred`), the post-Pwn3d! SAM/LSA dump
  (`_dump_sam_lsa`), and the post-auth domain enumeration (`_creds_enum`) — now all pass
  `-d <domain>`, using the already-resolved AD domain when there is one, falling back to the
  NetBIOS workgroup (`netbios_workgroup`) when there isn't. Ignored wherever `--local-auth` is
  already set, since nxc forces `domain=hostname` in that mode regardless of `-d` anyway.

## [2.3.0] - 2026-11-25

### Added

- **RID-cycling-discovered users (null-session `enumdomusers`) are now persisted to
  `ad_users.txt`** (operator-reported: "los users que ha sacado no los ha guardado en ningún
  .txt"). Unlike kerbrute and the credentialed SMB/LDAP AD enum, this path only ever recorded
  the usernames in the finding text, never on disk — nothing to hand to a later
  bruteforce/spray without copying them out by hand. Now merged into `<base>/ad_users.txt`
  (machine accounts filtered, same as every other writer of that file).

### Fixed

- **`-o`/`--outdir` is now always resolved to an absolute path at startup** (operator-reported:
  "que cualquier ruta que use sea de manera absoluta"). Every path that hangs off `base`
  (report.html, commands.log, ad_users.txt, findings.json, …) inherits this automatically.
  Confirmed live: `-o relative_out` now resolves to `/tmp/.../relative_out/<ip>`, not the
  relative string the operator typed.

- **Several suggested commands still hardcoded the bare `ad_users.txt` filename** (AS-REP
  roast, password spraying) even though the file itself was already written correctly to
  `<base>/ad_users.txt` — the suggested command was only valid copy-pasted from the same
  directory palantir ran in. New `_ad_users_path(base)` centralizes this; fixed in the 4 spots
  that got it wrong.

- **brutespray never actually tested SMB against a real Samba target, and tested an unasked-for
  HTTP service instead** (operator-reported, from a live run: port 445 never showed up in
  brutespray's own UI). Read brutespray's real source (`modules/parse.go`): its `.gnmap` parser
  only recognizes the literal service-name string nmap writes (`microsoft-ds`/`cifs` for SMB) —
  but nmap always renames the service to `netbios-ssn` the moment its `-sV` signature matches
  Samba (confirmed against nmap's own `nmap-service-probes`: every "Samba smbd" signature
  registers as `netbios-ssn`, regardless of port), a name brutespray doesn't recognize at all.
  Meanwhile "http" *is* in brutespray's recognized list, so the same `-f deep.gnmap` quietly
  pulled in an HTTP bruteforce attempt palantir's own finding never claimed. Rewritten to use
  repeatable `-H service://ip:port` arguments (confirmed in brutespray's `config.go`) built
  directly from palantir's own already-computed service names — no longer depends on any nmap
  file on disk, or on what nmap happened to name the port.

## [2.2.4] - 2026-11-25

### Fixed

- **`searchsploit`'s substring matching for "Samba" also pulled in "Sambar Server"** — a
  completely unrelated, discontinued web server (Cogent/Watcher, ~2000-2004), confirmed from a
  real run against a Debian box with Samba 4.13.13: EDB-19761/20223/20570/21026/21027/21390/
  22185/22434/24076/25694, all titled "Sambar Server ...", showed up as "alta" right alongside
  the real Samba exploits — and the version-based downgrade added in 2.2.3 didn't catch them,
  since "Sambar Server 4.1 Beta" shares the same major version number (4) as the real install.
  New `_downgrade_wrong_product_exploits()`: an exploit whose title doesn't mention the searched
  product as a whole word (`\bSamba\b` never matches "Sambar" — the trailing "r" breaks the word
  boundary) gets downgraded to `baja` with a note. Needs no known version, so it runs
  unconditionally, not just when `_detect_samba_version()` succeeds.

## [2.2.3] - 2026-11-25

### Fixed

- **The RID-cycling next-step was always suggested, even when it was already redundant**
  (operator-reported, from real scan output: "porque me da esto si ya lo ha hecho el" —
  `fp_smb` reported "Usuarios por RPC null-session: ken, takeshi", found via `enumdomusers` in
  that same null-session `rpcclient` call, and in the same breath suggested manually redoing
  exactly that via RID cycling). The suggestion only earns its place when `enumdomusers` itself
  comes back empty (a scenario where that one subcommand is blocked but the rest of the null
  session still responds, so RID cycling genuinely finds something `enumdomusers` couldn't) —
  moved it to that branch instead of firing unconditionally whenever usernames were found.

- **Samba exploit-db matches were almost all noise from 20-year-old versions** (same operator
  upload: 62 "critica" hits against a Debian box, nearly all for Samba 1.x-3.x, 2003-2012).
  nmap's `-sV` only gives the major version ("Samba smbd" version "4"), but the PRECISE version
  (`4.13.13-Debian`) was already sitting unused in the IPC$ share comment that `nxc`/`smbclient`
  print when listing shares during Fase 5 — confirmed in the operator's own `commands.log`. New
  `_detect_samba_version()` + `_downgrade_old_samba_exploits()`, called right after Fase 5b's
  `vuln_search()`: once the real version is known, any exploit whose title mentions version
  numbers *only* from an earlier major gets downgraded to `baja` with a note explaining why —
  same pattern already used to downgrade pre-Windows-10 CVEs against a confirmed modern host.
  Deliberately conservative: a title with no recognizable version number, or one from the same
  or a later major, is left untouched.

## [2.2.2] - 2026-11-25

### Fixed

- **`ms17-010`/`smbghost`/`webdav` ran against a confirmed Samba target** (operator-reported,
  live scan against a Debian box: "ha tirado webdav y cosas de windows... sabiendo al 100 por
  100 que es un debian?"). nmap's own service detection had already confirmed `Samba smbd 4` in
  Fase 2, before Fase 5 even started, but `fp_smb` never used that signal to decide whether these
  three checks were worth running — all three are bugs/services exclusive to the real Windows
  codebase (`srv.sys`/`srv2.sys` for MS17-010/SMBGhost, the WebClient service for `webdav`), none
  of which Samba shares or implements, so they can never produce a true finding against it. New
  `_is_samba(ports)` gates the three checks and replaces them with a single `info` finding
  explaining the skip. Deliberately narrower than the existing `_target_is_windows()` heuristic
  (used elsewhere for a wordlist-casing decision, where a wrong guess only costs some noise):
  here a wrong skip would hide a real vulnerability, so it only triggers on an explicit `Samba`
  product string rather than reasoning from the absence of Windows signals (a real Windows host
  with SMB1 disabled and an ambiguous banner would show neither).

## [2.2.1] - 2026-11-25

### Added

- **linux-exploit-suggester.sh is now auto-installable** (operator-asked, after seeing it listed
  as "instalación MANUAL" on a real scan) — confirmed against the real file on the repo's
  `master` branch: it's a single self-contained bash script (no release artifacts, no
  compilation, the curated CVE database is embedded in the file itself), so the same direct-
  download pattern already used for kerbrute applies here too. New `_install_les()` downloads
  it straight to `.local/bin` and marks it executable; registered in `_FETCHABLE_RESOURCES` so
  `--install-missing` now offers it like any other fetchable tool.

### Fixed

- **`_tool_present("linux-exploit-suggester")` never actually matched how the tool is detected
  elsewhere** — `_les_bin()` has always correctly looked for `les.sh`/`linux-exploit-suggester.sh`
  in `.local/bin` (see `_bin_with_sudo_fallback`), but preflight's own presence check fell
  through to a bare `have("linux-exploit-suggester")`, a literal binary name the real tool is
  never installed under. Same class of bug already found and fixed for `crt.sh` (see the
  `_crtsh_bin`/`_kerbrute_bin` test above) — it meant the tool was reported "falta" and offered
  no install option even when already present under one of its real names. Fixed by routing
  `_tool_present` through `_les_bin()` like the other home-dir-fallback tools.

- **`joomscan` was wrongly marked as "no apt package" and stuck on purely manual install**
  (follow-up to the `linux-exploit-suggester` fix above — operator asked to audit the rest of
  `TOOL_PKGS` for the same class of gap). It isn't: Kali packages it directly (`sudo apt install
  joomscan`, confirmed against the official Kali Tools page), so apt already resolves its
  Perl/cpan dependencies on its own — the old assumption that this needed a distro-aware custom
  installer no longer holds. `TOOL_PKGS["joomscan"]` now carries the real apt package name, same
  as `wpscan`/`nikto`, instead of `None`. `mongosh` stays manual: its real package is
  `mongodb-mongosh`, which lives in MongoDB's own apt repo (not the repos palantir can assume are
  already configured), and its use site (`fp_mongo`) would need a dedicated resolver too — a
  genuinely different, bigger problem than a missing `TOOL_PKGS` entry.

## [2.2.0] - 2026-11-24

### Added

- **SSH now gets the same post-auth enumeration SMB/LDAP already had — Linux was the weakest
  covered area** (operator-prompted: audit real CTF/OSCP Linux privesc writeups and close the
  gap). Confirmed by reading `creds_check`/`_reuse_chain`: a valid SSH credential (default
  creds, a spray hit, or `-u`/`-p`) only ever produced a "credential válida" finding and
  stopped — no `sudo -l`, no SUID/SGID, no capabilities, no cron — while the exact same moment
  for SMB/LDAP already chains `--shares`/`--users`/`--pass-pol`/AS-REP/Kerberoast. New
  `_ssh_post_enum`: ONE extra read-only SSH connection (via `sshpass`+`ssh`, never nxc's own ssh
  module — it's paramiko-based and has a known, unfixed banner/reset bug, see
  `_parse_nxc_bulk_successes`) that runs `id`/`groups`/`uname`/`sudo -l`/SUID+SGID find/
  `getcap -r /`/crontab in one batched call. The password never touches the target's argv or
  disk (SSH login via a 0600 temp file through `sshpass -f`; `sudo -l`'s own password goes over
  the already-authenticated SSH stdin via `sudo -S`, never `echo`'d into the remote command).
  Same stop-at-detection philosophy as the existing `backup_operator` check: a finding is only
  ever a detected state + a manual GTFOBins/docker/lxd next-step — nothing here is executed on
  the target. Flags: `docker`/`lxd`/`lxc` group membership (root-equivalent), `sudo -l` showing
  `NOPASSWD: ALL` or `ALL` (password required, but it's the one we already have), specific
  NOPASSWD binaries (common ones get an inline GTFOBins one-liner; the rest get the exact
  GTFOBins page link), SUID/SGID binaries outside a stock-distro baseline, dangerous
  capabilities (`cap_setuid`, `cap_sys_admin`, …), and non-empty root cron entries. Wired into
  both the default-creds phase (`cc_ssh`) and the reuse/spray/explicit-creds phase (5d) — pass-
  the-hash is skipped (SSH has no NTLM to replay).

- **Kernel/sudo/polkit version checks over the same SSH connection, now that it's open anyway**
  — `uname -r`/`sudo -V`/`pkexec --version` are read-only data nmap could never see (it's not
  on the wire). Kernel version goes to `linux-exploit-suggester.sh -k <version>` run ENTIRELY
  LOCALLY (never on the target — confirmed against its real source: `-k` skips package-list
  collection and just matches a version string against its curated kernel-CVE database); sudo
  and polkit versions go through the exact same offline `searchsploit` already used for
  nmap-detected service versions (Fase 5b) — this is literally how Baron Samedit
  (CVE-2021-3156) and PwnKit (CVE-2021-4034) surface in practice. Same rule as everywhere else:
  a CVE match is a finding + a manual next-step (download/compile/verify by hand), nothing is
  ever auto-exploited.

- **Unconstrained delegation detection (AD)** — found this was referenced-but-unchecked while
  auditing the existing ACL/pre2k/trusts LDAP queries: a non-DC computer with
  `TRUSTED_FOR_DELEGATION` set lets anyone who authenticates against it (coerced via
  PrinterBug/PetitPotam, which palantir already flags separately via the Spooler check) have
  their TGT captured there — a well-known precondition chain across AD writeups of any
  difficulty. New `_parse_unconstrained_delegation` + one more `ldapsearch` call alongside the
  existing pre2k one (same authenticated bind, `(userAccountControl:1.2.840.113556.1.4.803:=
  524288)`, DCs excluded via `primaryGroupID=516` since unconstrained delegation on a DC itself
  is normal, not a finding) — read-only, flags the computer name(s), suggests `Rubeus.exe
  monitor` as the manual follow-up.

- **Shadow Credentials suggested alongside a plain password reset for ACL abuse on an account**
  — research across several recent AD writeups (Certified/Logging/TombWatcher-style ACL-abuse
  chains) confirms Shadow Credentials (`certipy shadow auto`, via `msDS-KeyCredentialLink`) is
  now the more commonly used path, not just a plain `set password`: it's the ONLY option when
  the high-value account is a gMSA/computer (its password is KDS-managed, can't be set via
  LDAP) or has `Smart card is required` (breaks password auth, not PKINIT). Palantir already
  detects GenericAll/GenericWrite/etc. on high-value accounts (`_surface_acl_abuse`) — this adds
  the certipy alternative next to the existing bloodyAD one, same detected ACL, no new query.

## [2.1.2] - 2026-11-25

### Fixed

- **nikto ran clean (55s, exit 0, 17 real items including an HTTP TRACE/XST) and produced zero
  findings in the report** (operator-reported, live run against a real DC: "porque no ha tirado
  nikto???"). The item-count regex lived inline in `fp_web_slow` and required the EXACT phrase
  `N item(s) reported on remote host` — the literal `(s)` parens and no `the` before `remote
  host`, matching an older nikto release's wording. Real nikto v2.6.1 (confirmed against the
  operator's actual captured output) says `N items reported on THE remote host` — plain plural,
  no parens, with `the` — none of which matched, so the whole finding silently vanished even
  though nikto found real things. Extracted to `_parse_nikto_items`, now tolerant of both the
  old and new phrasing (with a regression test using the operator's exact real output). Also
  added `_nikto_trace_xst`: the HTTP TRACE/XST line is promoted to its own `alta` finding with a
  manual next-step — unlike `/server-status`/`/icons/`/missing-headers (already covered by
  palantir's own direct checks, so nikto was only repeating them), TRACE/XST is signal nothing
  else in palantir catches.

### Changed

- **Kerberos userenum now always runs all 3 wordlists, instead of stopping at the first one
  with a hit** (operator-reported, live run: jsmith.txt found 0, awesome-mix-vol1.txt found 1
  ["administrator"], and xato-net-10-million-usernames-dup.txt — run by hand afterwards — found
  *additional* real users ["wreed11", "printserver", "kleo2"] that neither of the first two
  would ever find, since they generate firstname/lastname-style patterns while xato-dup is a
  corpus of real breached usernames: "haz que palantir ejecute las 3 wordlists de usernames con
  kerbrute, es lo mejor creo yo"). The escalation chain used to stop as soon as any tier found
  ≥1 user (optimizing for runtime); now all 3 automatic tiers always run when the first one was
  jsmith.txt (an explicit `--userenum-wordlist` still never auto-escalates — that's the
  operator's own decision), and a partial (timed-out) tier no longer blocks the next one
  either. Every user found across all 3 passes is merged (deduped) into `ad_users.txt`.

### Added

- **nxc is now always invoked with `--verbose` internally, and its raw output is always logged**
  (parser-reliability fix, not a user-facing option): confirmed against nxc's real source
  (`nxc/logger.py`, `setup_debug_logging`) that without `--verbose`/`--debug` its logger sits at
  `ERROR` level, so some internal `.info()`-level diagnostic lines a module/protocol emits get
  silently dropped — found while manually debugging a run that printed nothing, not even a
  `[-]`. `--verbose` only adds signal (the `[+]`/`[-]`/highlighted lines palantir's parsers
  already look for print at any level), so it's forced on every nxc call, never shown on
  screen by itself. Its raw captured output (now richer) is also appended to `commands.log`
  for every nxc invocation, so a stuck/empty-looking run can be diagnosed from the log without
  re-running anything by hand.
- **New `-v`/`--verbose` flag** (a different, user-facing thing: operator-asked, after manually
  debugging a run that looked stuck or empty, "que eche en vivo el comando crudo + su salida tal
  cual se ejecuta, bypaseando el resumen bonito"): echoes every raw command and its raw output
  live as it runs, bypassing the normal `quiet=True` silence used for large loops (Fase 5d
  spraying, bulk enumeration). Diagnostic only — doesn't change what's parsed or reported.

## [2.1.1] - 2026-11-24

### Fixed

- **`fp_dns` was brute-forcing fictional subdomains of a discovered hostname instead of the real
  domain** (operator-reported, live run against a lab DC: "no deberia de hacer el dns a
  `*.soupedecode.local` y no a `*.dc01.soupedecode.local`"). `discover_domains()` finds whatever
  FQDN-looking string shows up in a banner/script output — usually a *hostname* like
  `dc01.soupedecode.local` (from an SMB/Kerberos banner or cert CN), not the bare apex domain.
  `fp_dns_nameservers` already collapsed that to the real zone with `base_domain()`, but `fp_dns`
  didn't — it ran the full AXFR-and-subzone-brute-force check (`_dns_axfr_against`) treating the
  *hostname* itself as if it were a DNS zone apex, generating 20+ nonsense `dig soa
  <guess>.dc01.soupedecode.local` lookups (several timing out, adding real wall-clock delay) and
  never actually testing AXFR against the real apex `soupedecode.local` through this code path.
  `fp_dns` now collapses to `base_domain()` the same way, so the apex is the one actually tested
  and the wasted/wrong subzone brute-force is gone.

## [2.1.0] - 2026-11-24

### Added

- **OSCP-safe nxc modules now wired in across every protocol** (operator-asked: "audita todos los
  módulos de nxc con todos sus protocolos; implementa los OSCP-safe, los no OSCP-safe implementalos
  como manuales, y si puedes como el de backup_operator — comprobación no autoexplotable; si
  cumple el estado, lo recomiendas en paso manual"). Every module added here is READ-ONLY per its
  real source — no state mutation, no code execution, no coercion. Batched into one nxc call per
  phase (`nxc ... -M a -M b -M c ...`) to share the SMB/LDAP/MSSQL connection and keep the
  per-host cost sane. A small `_nxc_split_by_module` helper carves the batched output into per-
  module sub-outputs using the module-name column (truncated to 11 chars + `...` for longer
  names, exactly like `nxc/logger.py` does), so each module keeps its own parser.
  - **SMB post-admin (two batches after the existing --sam/--lsa/-M lsassy/-M iis chain)**:
    - Credential looters: `gpp_autologin`, `reg-winlogon`, `eventlog_creds`, `powershell_history`,
      `veeam`, `mremoteng`, `rdcman`, `winscp`, `putty`, `keepass_discover` — every new credential
      found goes into the reuse pool (same chain as --sam/--lsa/lsassy/iis).
    - Postura detection: `runasppl`, `bitlocker`, `uac`, `install_elevated`, `ntlmv1`, `spooler`,
      `printnightmare`, `remove-mic`, `enum_cve`, `enum_av`, `msol`.
  - **LDAP creds-branch (batched `_creds_enum` add after get-desc-users, only on DC)**:
    `dump-computers`, `get-info-users`, `get-userPassword`, `get-unixUserPassword`, `subnets`,
    `gpp_privileges`.
  - **SMB anon (batched, no creds)**: `enum_ca` (RPC anónimo → CAs ADCS, incl. ESC8 web
    enrollment), `ioxidresolver` (interfaces adicionales del host multi-homed).
  - **MSSQL post-auth (batched after sa/null login succeeds)**: `enum_logins`, `enum_links`,
    `enum_impersonate`, `mssql_cbt`.

- **Detections now propose non-OSCP-safe modules only when a precondition is actually met**
  (same pattern as `backup_operator`: palantir detects via read-only means, then — only on a
  confirmed state — proposes the active module as a MANUAL step bound to the finding with
  `_attach_cmd`, never auto-run):
  - `runasppl` = enabled → `-M nanodump` / `-M handlekatz` / `-M procdump` suggested as lsassy
    fallbacks (they drop a binary; palantir won't).
  - `keepass_discover` reports KeePass running → `-M keepass_trigger` suggested (writes a
    malicious trigger into KeePass's config — active state change, never auto-run).
  - `install_elevated` = Enabled (both HKLM+HKCU) → `msfvenom … .msi + msiexec /quiet /i` steps
    suggested for the local privesc.
  - `spooler` = enabled → `coercer` / `-M coerce_plus LISTENER=…` suggested as NTLM coercion
    vectors; severity is `media` when SMB signing is also disabled (ready-to-use relay), else
    `info`.
  - `printnightmare` vulnerable → `ly4k/PrintNightmare` suggested.
  - MSSQL `enum_impersonate` hits → `-M mssql_priv -o IMPERSONATE=…` suggested (the module
    activates xp_cmdshell and runs commands — never auto-run); `enum_links` hits → manual
    `EXECUTE AT [link]` recipe.
  - MSSQL `mssql_cbt` reports CBT not active → NTLM-relay-to-MSSQL surface flagged.

### OSCP-safe audit (already correct)

- Verified every previously integrated nxc module is detection/read-only per its real source
  (nxc/modules/*): `ms17-010`, `smbghost`, `webdav`, `zerologon` (2000 Netlogon auth attempts
  with zero challenge, no password reset — the actual exploit lives in dirkjanm/CVE-2020-1472,
  already surfaced as MANUAL), `nopac` (TGT-size comparison, no DA impersonation — the actual
  exploit is Ridter/noPac, surfaced as MANUAL), `lsassy` (post-admin LSASS dump within OSCP
  methodology), `iis`, `gpp_password`, `daclread`, `laps`, `maq`, `obsolete`, `get-desc-users`.
  No existing integration needed to be moved to a manual-only path.

## [2.0.7] - 2026-11-24

### Added

- **IIS Application Pool credentials dumped after a Pwn3d! login, same chain as --sam/--lsa/
  lsassy** (operator-asked: "he visto uno de iis también" — a broader request to audit and wire
  in useful nxc modules across every protocol): `nxc smb ... -M iis` (checks
  `appcmd.exe list apppool /@t:*` for cleartext app pool credentials, a classic IIS hygiene
  failure) now runs right alongside the existing post-admin SMB chain. Fails clean when IIS isn't
  installed, same cost profile as the other three. Parser built against the module's real source
  (`nxc/modules/iis.py`) with the same discipline the lsassy fix below required: nxc's own
  connection banner is skipped before matching a credential line.

- **Three more privileged-group memberships now flag a critical finding, each tied to the right
  evidence** (operator-asked: "toda detección posible que la haga palantir", same pattern as
  Backup Operators): `_creds_enum`'s LDAP group check now also covers `Server Operators` (default
  ACLs on `HKLM\SYSTEM\CurrentControlSet\Services\*` let it reconfigure an existing service's
  binary and start it as SYSTEM — a manual `impacket-services` config/change/start/restore
  sequence is suggested, bound to the finding with `_attach_cmd` so Quick Wins can't attach an
  unrelated command), `Print Operators` (`SeLoadDriverPrivilege` — loading a vulnerable signed
  kernel driver; no reliable single Linux command exists for this, so the finding names the real
  technique instead of inventing one) and `DnsAdmins` (`ServerLevelPluginDll` against the DC's DNS
  service — needs `dnscmd.exe`/RSAT, same story: no Linux one-liner, named honestly as such).

### Fixed

- **Confirmed Domain Admins never got an `impacket-secretsdump` suggestion** (operator-reported,
  live run: Administrator confirmed Domain Admin — `Pwn3d!` by LDAP/SMB/WinRM/WMI — but the report
  never suggested a DCSync: "no da impacket secretsdump etc, faltan cosas"). The only existing path
  to a DCSync finding checked a *direct* ACE on the credential's own SID
  (`daclread RIGHTS=DCSync` — confirmed against nxc's real source, it compares the principal's own
  SID against the ACE's trustee, without expanding group membership), but the replication right is
  almost always granted to the `Domain Admins`/`Enterprise Admins` *group* SID, not to each member —
  so it missed exactly the most common case, a real Domain Admin. Membership in either group now
  implies DCSync on its own and suggests `impacket-secretsdump -just-dc`, sharing the same finding
  marker as the ACE-based path so only one `DCSync viable` finding ever appears.

- **SMBGhost finding treated "dialect 3.1.1 + compression" as proof of RCE, not just the
  precondition for it** (operator-reported, live run: `nxc`/the ly4k scanner both flagged a real
  Server 2022 (build 20348) target as "Potentially vulnerable", but the actual RCE PoC
  (`chompie1337/SMBGhost_RCE_Poc`) failed clean with "physical read primitive failed" — the
  target genuinely isn't vulnerable). Both checks only confirm the negotiated dialect and
  compression capability — the scanner's own README says exactly that — never whether the
  unpatched `srv2.sys` code is actually present. CVE-2020-0796 only ever affected build
  18362/18363 (Windows 10 and Server, both 1903/1909); any other build, older or newer, still
  advertises compression over the wire without the vulnerable code. The finding now cross-checks
  the detected build (`_detect_win_build`, already used elsewhere to downgrade stale-OS exploit
  matches) and drops from `critica` to `media` with an explicit caveat when the build falls
  outside that range — an unknown build still defaults to `critica`, unchanged from before.

## [2.0.6] - 2026-11-24

### Added

- **Backup Operators membership now flags a critical privesc path, with a manual-only
  next-step** (operator-reported live: `nxc smb ... -M backup_operator` dumped SAM/SECURITY/
  SYSTEM for a credential that wasn't a Domain Admin, which palantir never flagged or even
  checked for): `backup_operator` (NetExec, mpgn_x64) abuses `SeBackupPrivilege` to dump local
  secrets via RemoteRegistry without needing admin rights — nxc doesn't mark this `(Pwn3d!)`
  since that only fires for actual local-admin-equivalent group membership, so the path was
  invisible. The LDAP credentialed enum (`_creds_enum`) now also queries `--groups "Backup
  Operators"` (same read-only mechanism already used for Domain/Enterprise Admins) and, when the
  credential in hand is among the members, raises a `critica` finding. The module itself is
  *never* run automatically: reading its real source shows it also attempts automatic
  pass-the-hash against the DC and a full NTDS dump — genuine active exploitation, not a
  read-only check like `smbghost`/`zerologon`, so (per the operator's own question — "¿esto
  cuenta como auto-explotación? para ver si es OSCP-safe") it's left as a manual next-step only,
  same treatment as Zerologon's real exploit.

- **Pass-the-hash now fills in a real shell command, not just the Pwn3d! finding**
  (operator-reported, live run: Administrator confirmed admin by LDAP/SMB/WinRM/WMI via `-H`
  after a backup_operator→DCSync chain, but the report gave zero connect commands — no
  evil-winrm, no wmiexec, no xfreerdp): `_stash_valid_cred` discarded *any* hash credential
  outright, because the existing `USER`/`PASS` next-step templates don't support `-H`. Added a
  parallel hash-only stash and matching templates (`-u USER -H HASH` for evil-winrm/`nxc smb -x`,
  `/u:USER /pth:HASH` for xfreerdp, `-hashes :HASH DOMINIO/USER@` for impacket-wmiexec — the only
  one with the hash and the identity in separate parts of the command) so a pass-the-hash
  credential gets the same auto-filled, copy-pasteable shell command a password one already did.

### Fixed

- **A corrupted credential could snowball into dozens of duplicate Quick Wins** (operator-reported,
  live run: Quick Wins filled with near-identical entries like `Administrator:HASH:(Pwn3d!)`,
  `...:(Pwn3d!):STATUS_LOGON_FAILURE`, `...:STATUS_LOGON_FAILURE:STATUS_LOGON_FAILURE`, growing
  one token longer each time): `_parse_lsassy`'s credential regex didn't distinguish nxc's own
  connection banner line (always printed first, `[+] domain\user:hash (Pwn3d!)` or, on failure,
  `[-] domain\user:secret STATUS_LOGON_FAILURE`) from a genuine lsassy-module credential line
  (which never carries a `[...]` marker — confirmed against nxc's real source,
  `print_credentials()` uses `context.log.highlight()`, no status prefix). Against the banner
  line, the regex read `Administrator:HASH` as "user" and `(Pwn3d!)` as "secret" — that garbage
  went into the credential-reuse pool, `_reuse_chain` retried it (failing, correctly), nxc printed
  *another* banner carrying that same corrupted identity, and the next parse pass read it as yet
  another "new" credential, appending one more status token each round. Fixed by skipping any
  `[...]`-prefixed line before attempting the credential match; hardened `_parse_nxc_lsa`'s
  equivalent (but narrower) guard the same way.

- **Quick Wins header count never matched what was actually shown, with no explanation** (same
  report: "pone que había 32 quick wins pero salen menos" — mostly an artifact of the bug above
  inflating the real count, but the underlying mismatch is real on its own): all three renderers
  cap the Quick Wins list (12 in terminal/HTML, 15 in Markdown) but the header always showed the
  *untruncated* total, and only the terminal view said anything about the difference. HTML and
  Markdown now add the same "… y N más" notice the terminal already had.

## [2.0.5] - 2026-11-24

### Added

- **Kerberos userenum escalates through a 3-tier wordlist chain when earlier ones find nobody**
  (operator-asked, live run against a real DC: "si con jsmith.txt no encuentra users, probar con
  otra wordlist del mismo repo", then "pon otro salto si con esos dos wordlist no pilla nada a la
  de xato-net-10 million"): the automatic `kerbrute userenum` pass only ever tried jsmith.txt, and
  on a 0-user result just stopped — no fallback. The real case that motivated this: a DC
  (`soupedecode.local`) using bare first names (`charlie`, `admin`) as usernames, a convention
  neither jsmith.txt nor any `first.last`-style list covers, that only a real name wordlist
  (`xato-net-10-million-usernames-dup.txt`) found. Now, when the automatic
  (non-`--userenum-wordlist`) pass finds zero users and isn't a timeout/partial run, it escalates:
  jsmith.txt → `awesome-mix-vol1.txt` (same repo, insidetrust/statistically-likely-usernames — its
  own README recommends this list first when the real username format is unknown, since it
  interleaves several formats instead of betting on one) → `xato-net-10-million-usernames-dup.txt`
  (real first names, not format patterns — ships with the `seclists` apt package already, ~624k
  lines despite the "10 million" name; the actual 8.3M-line file without `-dup` stays reserved for
  manual `--userenum-wordlist`, it's too large to run automatically). Any tier that isn't installed
  is left as a manual next-step suggestion instead of stopping the chain — jsmith.txt/
  awesome-mix-vol1.txt get `--install-missing`/`_FETCHABLE_RESOURCES` entries (same system-path/
  sudo-install pattern, shared via `_install_system_wordlist`); xato-dup needs nothing extra, it's
  already covered by the existing `seclists` package. A timeout/partial pass at any tier stops the
  chain right there — an incomplete result isn't grounds to escalate further. An operator who
  brought their own `--userenum-wordlist` is never escalated — that's already their call.

- **RDP CredSSP false-negative from nxc's aardwolf flagged, not silently dropped**
  (operator-reported, confirmed against a real Windows Server 2016 lab with `xfreerdp`): nxc
  doesn't use FreeRDP for RDP — it uses aardwolf, its own pure-Python RDP/CredSSP
  reimplementation, considerably less mature than FreeRDP against "legacy" CredSSP/TLS
  negotiation (Windows Server 2016 and older, or NLA disabled). The failure happens during the
  CredSSP public-key verification step of the handshake, *before* the server ever checks the
  password — so a correct credential (`wade:parzival`, confirmed valid by the lab itself and by a
  real `xfreerdp` login) came back as `CredSSP - Server verification failed!`, while the same
  credential with a wrong case (`Parzival`) correctly reached `STATUS_LOGON_FAILURE`. Both the
  main one-shot `-u`/`-p`/`-H` credential path and the cross-protocol reuse loop
  (`_reuse_chain`/retroalimentación) now recognize this specific error and add a `media` finding +
  an `xfreerdp ... /cert-ignore` next-step to verify by hand, instead of treating it as a plain
  invalid-credential result (which would silently drop a *valid* RDP credential from the
  reuse pool).

- **ffuf hits now generate a real finding**, not just a passive table row (operator-reported): a
  discovered route (e.g. a single non-trivial `/retro` on an otherwise bare site) used to only
  fill the "Fuzzing web/vhosts" table — invisible to Quick Wins / Hallazgos accionables. Each
  fuzzed port now gets an `info` summary (count + top-5 by response size) plus a `media` finding
  for any hit that looks sensitive (`.git`, `.env`, `backup`, `/api/`, `admin`, `config`, `.sql`,
  `.bak` — same regex katana's crawling already used for its own URLs, now shared as
  `_SENSITIVE_PATH_RX`).

- **TFTP: actually runs `nmap --script tftp-enum`** (operator-reported): TFTP has no directory
  listing, so without a known filename there was nothing to read blind — the footprint used to
  just shrug with a manual placeholder suggestion. `tftp-enum` solves exactly that (tries a list of
  common router/PXE/VoIP filenames + Cisco's `A.B.C.X-confg` variants) and was never wired in
  anywhere: the generic UDP sweep is deliberately script-less for speed, and the TCP-focused
  NSE deep/vuln scans don't cover UDP 69. Now run as its own bounded, read-only step (like
  `fp_oracle`'s `tnscmd10g` call); any files found become an `alta` finding with a `tftp -c get
  <file>` next-step per file.

- **ADWS (9389) finding now reflects whether LDAP is actually usable on the same host**
  (operator-asked "¿se le podría mejorar?"): `fp_adws` never ran any active enumeration (nmap has
  no NSE script for 9389, and NetExec has no `adws` protocol at all — checked against its real
  `nxc/protocols/` source: only `ftp/ldap/mssql/nfs/rdp/smb/ssh/vnc/winrm/wmi`), so the only honest
  improvement left is making the finding/next-steps context-aware instead of always identical. When
  LDAP (389/636/3268/3269) is also open on the host, ADWS is redundant with the automated LDAP
  enumeration `fp_ldap` already does — stays an `info` finding, RSAT suggested first. When LDAP is
  NOT open, ADWS is the *only* AD-enumeration path left without an RSAT foothold — now a `media`
  finding, with SOAPy (the ADWS-based collector) put first instead of as an afterthought next to the
  RSAT note.

### Fixed

- **`--resume` silently dropped the ENTIRE Fase 5 footprint (SMBGhost, ADWS, anonymous Kerberos,
  LDAP signing, everything) on every single run that also reused credentials-related phases**
  (operator-reported, confirmed from a real results folder: a `critica` SMBGhost finding present
  in the first scan's `report.html` was completely gone from the `--resume` run's `findings.json`
  — `0 críticas` where there used to be `1`). Root cause: the per-footprint `"_phase"` key that
  `--resume` uses to know which stored footprint belongs to "footprint"/"creds_default"/
  "creds_provided" was itself stripped by `write_reports`'s own "don't serialize internal `_`-keys"
  filter before ever reaching disk — so every reload of a previous `findings.json` found zero
  footprints tagged with any phase, `--resume` believed it had "reused" the data (no error, no
  warning, `footprint_ok = True`), and silently kept an empty list instead. This wasn't an edge
  case: it happened on *every* `--resume` run that had ports/services unchanged, which is the
  entire point of `--resume`. Renamed the key to `"phase"` (no underscore) specifically so it
  survives serialization — it's structural metadata `--resume` depends on, not transient
  bookkeeping like `_cmd_for`/`_pending_kerbrute`, which still get stripped as before. Added a
  round-trip regression test (`write_reports` → `_load_prev_findings` → the exact reuse filter)
  reproducing the SMBGhost-vanishing case directly.

- **A valid SMB credential (`charlie:charlie`, confirmed by hand with `nxc smb ... --shares`) came
  back invalid in Fase 5d when the host had both 139 and 445 open** (operator-reported, same real
  DC): the port picked for the `nxc smb` call was simply `ports[0]["port"]` — whichever port
  classified as "smb" sorted first, which for a normal nmap scan is 139 (netbios-ssn) before 445
  (microsoft-ds). That forced `--port 139`, SMB-over-NetBIOS, a different wire framing from
  445 that returned completely empty output here (neither success nor `STATUS_LOGON_FAILURE`) —
  so a genuinely valid credential looked untested. The `--port` override itself is legitimate and
  still needed for a *139-only* host (no 445 at all — nxc would otherwise default to 445 and fail
  against a closed port, a real case this mechanism was built for); the fix is to prefer nxc's own
  default port (445 for smb) whenever it's actually among the detected ports, and only fall back to
  the first one found when it isn't.

- **SMBGhost quick win showed an unrelated command, and never said what to do once confirmed
  vulnerable** (operator-reported, live run with a real confirmed-vulnerable DC): the finding's
  own CVE (CVE-2020-0796) never appeared in its one next-step's text (the repo is just named
  "SMBGhost"), so Quick Wins' CVE-matching (`_cmds_for`) failed to recognize it as the targeted
  command and fell back to "first N of the footprint" — which happened to include an unrelated
  `nxc smb ... --rid-brute` suggestion from a completely different finding in the same
  footprint-dict. Now uses `_attach_cmd` (the same explicit-binding mechanism Zerologon/ACL
  findings already use) so Quick Wins can never attach the wrong command here. Separately, the
  next-step's own text was wrong: it claimed `ly4k/SMBGhost` also ships an LPE PoC (`checker.py`)
  and "RCE notes" — checked the real repo, it's *only* the scanner, nothing else, which is exactly
  why the report never said what to do after confirming "vulnerable". Added the two real PoCs
  (verified by reading each repo, not guessed): `chompie1337/SMBGhost_RCE_Poc` for unauthenticated
  RCE (the author's own README warns it's a demo PoC that "sometimes BSODs", not reliable) and
  `danigargu/CVE-2020-0796` for local LPE to SYSTEM (a Visual Studio project — needs code
  execution on the Windows host already, it's not a remote script).

- **`--resume` always re-ran ffuf in full** (operator-reported): directory/vhost fuzzing (up to
  600s per wordlist) was the one thing in the entire `--resume` path that never reused anything —
  every nmap scan, the footprint, searchsploit and default-creds were all skipped on an unchanged
  target, but ffuf always ran from scratch. Directory fuzzing (`fuzz_dirs`, used by both Fase 6 and
  the per-vhost Fase 7b) now reuses the `.json` from a previous run for the same port+wordlist, same
  criterion as nmap's XML reuse (a corrupt/truncated file still re-runs). Deliberately *not* applied
  to `fuzz_vhost`: it retries with `-fs` when the first attempt (`-ac`) returns `[]` (a catch-all
  that filtered everything), and caching that `[]` would have eaten the retry.

- **A CSS-hiding HTML comment was flagged as a suspicious comment** (operator-reported): the
  classic `<style><!-- selector { prop: value; } --></style>` trick (hiding CSS from ancient
  browsers) produces a real HTML comment whose content is just CSS — zero security value, pure
  noise, and in one real case it was ranked as Quick Win #1 ahead of actual findings. A comment
  containing at least one complete CSS rule (`{ prop: value; }`) is now excluded from the
  email/comment extraction used by katana's crawling.

## [2.0.3] - 2026-11-23

### Added

- **LFI confirmed from parameters referenced INSIDE a `.js`** (`--crawl`, operator-reported
  against a real THM box): katana (`-jc`) doesn't execute JavaScript, so a string literal like
  `n.p="http://host/index.php?referer="` (the base of a URL built at runtime, e.g. for a tracking
  pixel) never gets visited by itself as a crawled URL — before, it was only visible by reading the
  `.js` by hand. Now, for every `.js` already downloaded (reusing the same `_http_get` call that
  pulls emails/HTML comments), the `(script, parameter)` pairs it references are extracted and each
  is tried with a read-only GET (absolute `/etc/passwd` first, then a classic relative traversal),
  requiring the REAL `/etc/passwd` signature in the response before confirming anything (never just
  a 200). If the `.js` cites a THIRD-PARTY host (a CDN, a tracker...), the host is discarded and
  only the path is tried against the target actually being scanned — never someone else's domain.
  Capped at 20 candidates.

## [2.0.2] - 2026-11-23

### Changed

- **Inverts `--show-password`/`--show-secrets`** (added yesterday in 2.0.1): the credential/hash
  you supply now shows **in clear by default** in the report's command previews (ready to
  copy-paste — it's your own pentest credential, not someone else's secret). The new flag is
  **`--hide-secrets`** (alias `--hide-passwords`): masks with `***` when the report (terminal +
  HTML/MD/JSON) is going to be shared. Valid-credential **findings** and **Quick Wins** always show
  the discovered credential in clear regardless (it's loot, not your input) — `--hide-secrets`
  never touches those.

### Improved

- **`--help` now groups its ~60 flags into labelled sections** (target/output, web fuzzing,
  domain/AD/DNS, user enumeration & spraying, scanning, credentials, SMB spidering, tools/preflight,
  slow opt-in phases, report/tests) via `argparse` argument groups, instead of one long
  undifferentiated wall of text.

## [2.0.1] - 2026-11-22

### Added

- `--show-password` (`--show-secrets`): shows the **real** provided credential/hash in the report's
  command previews (so they're copy-pasteable) instead of masking it with `***`. Default stays masked
  — the report (terminal + HTML/MD/JSON) is shareable and shouldn't carry your credentials in clear by
  default. Valid-credential **findings** and **Quick Wins** already show the discovered credential in
  clear regardless (it's loot, not your input); this flag only controls the command previews that echo
  the secret **you** supplied. Routed through four helpers (`_sec_disp`, `_cred_note`, `_url_sec`,
  `_env_pw_note`) so every site — `nxc -p/-H`, `bloodyAD`, `secretsdump`, `impacket-mssqlclient`,
  Kerberoast/AS-REP (`GetUserSPNs`/`GetNPUsers`), `dacledit`, `kerbrute passwordspray`, and the
  `MYSQL_PWD`/`PGPASSWORD`/`REDISCLI_AUTH`/`IPMI_PASSWORD` env-var notes — behaves consistently.

### Fixed

- **MSSQL quick-win showed the wrong credential** (operator-reported): the "valid provided credential"
  finding for MSSQL surfaced a generic `impacket-mssqlclient sa:'PASS'@...` command instead of the
  credential that actually worked (e.g. `CT059:charlie1`). `fp_mssql`'s next-steps now use the
  `USER:'PASS'` placeholder convention (like WinRM/RDP/WMI already did), so `_fill_cred_placeholder`
  substitutes the discovered credential — same finding→command association class fixed elsewhere.

- **Double execution of per-credential `nxc` probes over a tunnel** (operator-reported against a DC):
  `_run_capture_retry` retried on *any* empty output, including when the command had already
  **consumed its full timeout**. Over a tunnel, anonymous `nxc ldap -u '' -p ''` ran the full 40s,
  came back empty, and was relaunched for another 40s (×3 users ≈ 240s) producing nothing. A timeout
  is not a transient glitch, so it is no longer retried — only an *immediate* empty response is (the
  real transient case the retry was added for, preserved). The retry attempt now also prints a short
  note explaining why the same command appears twice, so the cheap tunnel-drop recovery is no longer
  mistaken for a bug. On a DC several protocols live on two ports (SMB 139/445, LDAP 389/3268, RPC
  135/593); the Fase 5c default-cred checks already de-dup by protocol, so the doubling was purely the
  retry, not per-port re-testing.

## [2.0.0] - 2026-11-22

Milestone release. No breaking CLI or output changes (everything below is additive and
backward-compatible); 2.0.0 marks the completion of the comprehensive super-audit: a full pass of
real-bug fixes (each cited + verified against the external tool's own source + guarded by a
`--selftest` test that fails without the fix), a code-quality pass, an HTML-report overhaul, and the
implementation of the audit's read-only/detection-only feature ideas (previously tracked proposals,
now shipped).

### Added

- **Read-only detection surface (audit follow-ups).** A batch of detection-only improvements, each
  reusing output palantir already captures (nxc banners, nmap XML, `whatweb`, `searchsploit -j`), so
  almost none add new traffic against the target. All are detect-and-suggest; none add active/write
  or post-exploitation steps.
  - *Scan engine:* a new **"Escaneo / cobertura"** report section records the effective scan type
    (`-sS` raw vs `-sT` connect, and why), persists **"flapping" ports** (seen open in Fase 1 but
    not re-confirmed in Fase 2 — they no longer vanish with only a transient on-screen warning), and
    marks the report **PARCIAL** when nmap's Fase 2 was cut short (`<runstats><finished exit="error">`);
    Windows build/OS line surfaced from `smb-os-discovery`/`rdp-ntlm-info` when known.
  - *SMB/nxc:* SMBv1-enabled flagged from the `(SMBv1:...)` banner; "Maximum password age" /
    never-expiring passwords from `--pass-pol`; computer (`$`) accounts and groups listed separately
    from RID cycling; guest-mapping reported as its own finding.
  - *LDAP:* anonymous Domain/Enterprise Admins membership enumerated when the null bind reads;
    pre-Windows-2000 computer accounts (`userAccountControl=4128`) on the anonymous path; LDAPS
    channel binding reported independently of signing.
  - *Kerberos:* `$krb5asrep$` hashes captured from `kerbrute userenum` output; kerbrute coverage
    (`Done! Tested N`) reported.
  - *Web:* `Sitemap:` entries parsed from `robots.txt`; interesting ffuf redirects
    (`redirectlocation`) surfaced as hits; `whatweb` fingerprints feed product/extension guessing.
  - *Other protocols:* SMTP AUTH offered without STARTTLS; Redis `redis_version` from INFO; DNS
    NS/AXFR retried against the scanned DC when the system resolver gives no nameservers.
  - *Credentials / DB:* post-login privilege probe for MySQL/PostgreSQL (`SHOW GRANTS`,
    `@@secure_file_priv`, `pg_roles.rolsuper`); high-value table names highlighted in DB enum; NT-hash
    reuse detected across local accounts of a dumped SAM.
  - *Tooling:* brutespray major-version detection (v1 THC wrapper vs v2 Go) before invoking it;
    `udp.gnmap` folded into the single-pass command when a crackable UDP service (SNMP) is present;
    crackable footprinted services with no automated credential path (e.g. `oracle`) called out.
  - *searchsploit:* CVE/MSB codes shown next to each EDB-ID (from the `Codes` field); exploit-db
    `Verified` status marked to prioritize confirmed exploits.
  - *Report/logic:* quick-win commands labeled **targeted** vs **generic**; near-duplicate next-steps
    collapsed across the whole report body (not just Quick Wins); a development `--selftest` invariant
    asserts each high-value critical/high finding type keeps its paired command (regression guard for
    the finding→command association bug class).
- `_dump_sam_lsa` now chains a third step after `--sam`/`--lsa` on every confirmed SMB
  `(Pwn3d!)`: `nxc smb ... -M lsassy`, a remote memory dump of `lsass.exe` (comsvcs.dll
  MiniDump, module source confirmed against nxc's own `nxc/modules/lsassy.py`). Unlike
  `--sam` (local accounts only) and `--lsa` (secrets at rest: DPAPI/NL$KM/service creds),
  lsassy surfaces the credential (plaintext or NTLM hash) of **any account with a live logon
  session on the box right now** — local or domain — which is how a stray Domain Admin RDP
  session on a compromised host turns into a direct DA hash. Findings are explicit that this
  is noisier than `--sam`/`--lsa` (one of the most heavily monitored EDR/Defender IOCs) and
  that it can fail cleanly against Credential Guard or LSA running as a Protected Process
  (RunAsPPL) even with real admin. Found credentials feed the cross-protocol reuse pool like
  SAM/LSA already did; a failed on-target cleanup (`[OPSEC] Failed to delete...`) is promoted
  to its own finding (an artifact left on disk); any Kerberos tickets lsassy saved locally are
  pointed to in a next-step. No new dependency: `lsassy` is a hard pip dependency of nxc itself.
- The abusable-ACL audit (added in 1.2.0) now also checks individual high-value **accounts**,
  not just groups: control over the built-in `Administrator` account (`nxc -M daclread -o
  TARGET=Administrator` — `TARGET` resolves by `sAMAccountName`, confirmed generic for users
  too against nxc's own help text/source) means you can reset its password directly and log
  in as it, without ever joining a group. Real gap found live: the audit already flagged
  `FullControl`/`WriteDACL`/.../`Self` over `Enterprise Admins`/`Administrators`, but the
  actual path the operator took was resetting `Administrator`'s password, which the
  group-only check never saw. `_acl_abuse_cmds` gained a `kind` parameter (`"group"`,
  unchanged default, vs `"account"`) so the same right→command-chain logic now ends in
  `bloodyAD ... set password` instead of `add groupMember` when the target is an account.
  MVP: only the well-known `Administrator` account, not a dynamic sweep of every current
  member of Domain Admins/Enterprise Admins/Administrators (documented as a follow-up).

### Changed

- `kerbrute userenum` is now always the **last resort** for AD user enumeration, never the
  first thing tried. It's a wordlist guess against Kerberos pre-auth (minutes, depends on
  the list), while two faster/more authoritative paths can already give the full user list in
  the same run:
  - **Anonymous SMB/LDAP enum (same Fase 5)**: `footprint_services` now processes `smb`/`ldap`
    buckets *before* `kerberos` (previously it followed port number, so 88/tcp always went
    first even though 139/389/445 usually follow right after). `_smb_ad_enum`'s RID cycling and
    `fp_ldap`'s anonymous `--users` now also write any users they find to `ad_users.txt` (same
    merge-not-overwrite helper kerbrute already used). If that anonymous session already found
    users, `fp_kerberos` skips kerbrute entirely.
  - **Credentials provided on the CLI** (`-u`/`-p`/`-H`/`--creds-file`/`-U`/`-P`): `fp_kerberos`
    now receives `has_creds` and, when set, does *not* run kerbrute in Fase 5 — it leaves a
    `_pending_kerbrute` marker instead. Fase 5d (right after, in the same run) tries that
    credential against SMB `--rid-brute` / LDAP `--users`, which is authoritative (the real
    domain list), not a guess. A new `_run_deferred_kerbrute_fallback`, called once Fase 5d
    finishes, checks `ad_users.txt`: if the credential actually found users, kerbrute never
    runs; if it didn't (bad credential, restrictive ACL…), kerbrute runs then as the fallback it
    always was before credentials were in the picture — same de-dup as before for the AS-REP
    roast next-step so it doesn't show up twice.
  - Real-world case that prompted this: `-u CT059 -p charlie1` against a DC still ran the full
    `kerbrute userenum` wordlist (jsmith.txt) in Fase 5, even though Fase 5d, seconds later,
    was going to enumerate the complete domain user list with that exact credential anyway.

### Fixed

Comprehensive audit of `palantir.py` (external-tool output formats verified against upstream
source: NetExec, ropnop/kerbrute, logangoins/SOAPy, brutespray). Each fix has a `--selftest`
test that fails without it. Highlights, by class:

- **Finding→command association in Quick Wins** (operator-reported): a critical ACL finding
  (`FullControl/WriteDACL` over `Domain Admins`) showed unrelated AS-REP/Kerberoast commands
  instead of the correct `bloodyAD add groupMember`; same class on SMB relay, SMTP open-relay,
  FTP bounce and exposed `.git`/`.env`/WebDAV. Findings now carry their exploit command from the
  point they're raised (`_attach_cmd`), `_STRONG_KW_RE` gained ACL/relay tokens, and the Quick
  Wins command de-dup compares the command without its inline comment (no more duplicates).
- **Partial results presented as complete** (operator-reported, over the tunnel): DB enum,
  `kerbrute userenum`, bulk spray, `fp_smb` Zerologon/MS17-010, and credentialed Kerberoast/AS-REP
  now check `rc`/retry on empty and mark results `(PARCIAL/POSIBLEMENTE INCOMPLETO)` instead of
  reporting a truncated result as final; `ffuf` throttles under `--tunnel`.
- **Crashes that aborted the whole target** (no report at all): synthetic MSSQL port from the SQL
  Browser lacked `state`/`tunnel` (KeyError); credential-feedback KeyError on MySQL/PostgreSQL;
  unguarded deferred-kerbrute call; per-target `-sT` fallback latching under `--jobs`.
- **Guest-mapping as a false valid login**: `(Guest)` is no longer counted as a real login for a
  provided/default credential (SMB `map to guest = Bad User`).
- **Wrong port / missing `--port`**: SMB/LDAP spray-confirm now emit `--port` for non-default
  ports; `fp_vnc`/`fp_redis` loop per port; VNC uses the real `No Auth:True` banner token.
- **Kerberos/NXC/brutespray parsers**: kerbrute no-preauth (separate line), `VALID LOGIN WITH
  ERROR`, lockout vs network abort, `-M timeroast` option that crashed the module, `SOAPy` binary
  case; brutespray scheme by service, `-r` default, no retry-wrapper on an active brute.
- **Severity / correctness**: `_exploit_severity` matches short acronyms (rce/sqli/…) by whole
  word (no more `source`→CRITICA); modern-OS exploit downgrade reads `smb-os-discovery` from the
  host-script where it actually lives; exploit summary sorts before listing sample EDB-IDs.
- **Privacy**: the 1-by-1 provided-credential path no longer leaks the plaintext password into the
  stored step command/output/note (it did, even for failed attempts) — only the finding shows it.
- **Report leakage**: internal `_`-prefixed footprint keys (e.g. `_ldap_signing_disabled`) are no
  longer serialized into `findings.json`.
- **HTML report**: per-target port table gains a **state** column (UDP `open|filtered` vs confirmed
  `open`); vhosts of the same domain are merged into one table; `--vhost-names` size shows `n/d`
  instead of `- b`; the exploits pill/TOC count distinct EDB-IDs.

The read-only/detection-only feature ideas from the same audit are now implemented (see **Added**
above). The design decisions on what palantir deliberately does **not** do — no active/write steps,
no post-exploitation; high-impact actions (NTDS dump, Zerologon, DCSync, `certipy req`/`shadow`) are
detected and suggested as manual next-steps but never chained automatically — are documented inline
in the code at each relevant site (`certipy_bin`, `_surface_acl_abuse`, the Zerologon block of
`fp_smb`, `_creds_enum`).

## [1.2.0] - 2026-11-21

### Added

- `bloodyAD` is now a known tool: it shows up in `--check-tools` and `--install-missing` installs
  it (`pipx install bloodyAD`), like certipy/adidnsdump. palantir never runs it — it's only
  suggested by the ACL audit's abuse next-steps — but now the operator can have it ready in one
  step instead of hitting a "command not found" when they go to use the suggestion.
- **Abusable-ACL audit with a provided credential — a "one-question BloodHound"** for the single
  highest-value question: does *this* credential already have a direct path to Domain Admin
  through a misconfigured ACL, without standing up BloodHound/Neo4j? Using `nxc -M daclread`
  (filtered to the credential as the trustee, format confirmed against nxc's own source), on a DC
  it now checks:
  - **DCSync viability** — `DS-Replication-Get-Changes[-All]` over the domain head (`RIGHTS=DCSync`)
    → critical: dump every hash (krbtgt included) without being an admin, with the exact
    `impacket-secretsdump -just-dc` command.
  - **Control over high-value groups** — `GenericAll` / `WriteDACL` / `WriteOwner` / `GenericWrite`
    / `WriteProperties` / `Self` over Domain Admins, Enterprise Admins or Administrators → critical,
    with the concrete abuse chain. The abuse commands use **bloodyAD** (`add groupMember`, and for
    `WriteDACL`/`WriteOwner` the `add genericAll` / `set owner` chain), not `net rpc group addmem`:
    bloodyAD goes over LDAP/NTLM and works against an IP, whereas `net rpc` tries Kerberos first and
    fails with `Failed to connect to IPC$` against an IP target with no FQDN (confirmed live).
    Pass-the-hash uses bloodyAD's `-p :<hash>`.

  This is the gap a real assessment hit: `CT059` had `GenericAll` over Domain Admins and that was
  the actual path to DA, but palantir had no way to see it on its own — it had to be found by hand
  with BloodHound. Detection is read-only (daclread only *reads* the DACL); the abuse stays a
  manual next-step, exactly like the Zerologon/noPac exploit suggestions.

### Changed

- The WMI/SMB **RCE next-steps** (`impacket-wmiexec`, `nxc … -x`) now spell out that they need
  **local admin** on the target, not just valid domain credentials — a standard domain account
  gets `rpc_s_access_denied` / `STATUS_ACCESS_DENIED` (confirmed live: `CT059` authenticated fine
  but `impacket-wmiexec` came back `rpc_s_access_denied` because it isn't admin on the DC). The
  comment said "con credenciales válidas", which over-promised RCE.
- A valid **anonymous (null/guest) session over WMI or LDAP** is now reported as `media`, not
  `alta`. On those two protocols an anonymous bind is common and low-value by itself (WMI can't
  query anything without privileges; an anonymous LDAP bind that can't read is already reported
  separately), so flagging it `alta` overstated it (flagged live). SMB/WinRM/RDP/MSSQL null
  sessions stay `alta` (shares/shell/direct access), and `Administrator` with a blank password
  stays `alta` on every protocol — that's never low-value.

### Fixed

- Domain/DC-level findings no longer appear once **per credential**. noPac, "no account lockout",
  Domain/Enterprise Admins membership, MachineAccountQuota and the domain user count are
  properties of the domain, not of the credential that confirmed them — but with 2+ provided
  credentials (common after a `--resume` that adds a new one) they showed up two or three times,
  once tagged `(cred mssqlsvc)`, once `(cred BR086)`, etc. (flagged live, "error users ad"). noPac
  was the worst case: unlike the others it wasn't deduplicated at all within a single run; it now
  goes through the same `_add_once` marker. And the `--resume` accumulation merge
  (`_merge_creds_provided_footprint`) now dedups findings by a key that collapses `(cred <X>)` →
  `(cred)`, so the same domain-level finding from an older run and this one counts as one.
  Genuinely per-credential findings (`credencial válida — «user:secret»`, `Pwn3d!`) don't carry a
  `(cred X)` tag, so they're untouched and still listed per credential.
- A **provided hash** is now shown in its finding, like a provided password. `nxc … -H <hash>`
  produced `credencial aportada válida — «mssqlsvc:***»`, masking the operator's own input and
  making it impossible to tell which pass-the-hash credential worked (flagged live, "se esconde el
  hash"). The finding now shows the hash; the step's raw output still masks it for dump hygiene,
  and the displayed command still uses `-H '***'` to keep it out of `commands.log`.
- `maybe_add_hosts` (`/etc/hosts` prompt) now matches an existing entry by **exact hostname
  token**, case-insensitively, instead of a `\b`-bounded substring regex that treated
  `inlanefreight.local` as already present whenever `dc01.inlanefreight.local` was in the file
  (the `.` counts as a word boundary). It also says so — "(/etc/hosts) ya está: … — no hace falta
  añadir nada" — instead of silently skipping, and when only some names are missing it names which.

### Changed

- `--resume` is much quieter on screen when it reuses a previous run as-is. It no longer re-dumps
  the full port table (every NSE script included) nor the whole searchsploit exploit table — both
  are byte-for-byte repeats of the previous run and only added noise before getting to the actual
  new work (Fase 5d). Each is replaced by a one-line summary, with the full detail still in
  `report.html`. A fresh scan, or a resume where anything changed (different ports, a re-scan),
  still prints both in full as before.

### Added

- MSSQL is now footprinted and credential-tested even when the TCP port scan didn't see 1433
  open, as long as the **SQL Server Browser** (1434/udp) advertised the instance's TCP port
  (`… TCPPort: 1433`). Over a tunnel 1433 often comes back filtered in the `-sT` while the
  instance still accepts connections — seen live on SQL01 (172.16.7.60): `impacket-mssqlclient`
  logged in with the `netdb` credential recovered from a share's `web.config`, but palantir never
  tried MSSQL because 1433 wasn't in the scan. `_mssql_from_sql_browser` reads the Browser's
  advertised port (format confirmed against real nmap output) and adds a synthetic MSSQL service
  on it, so fp_mssql and the provided-credential check run against it. Needs the UDP scan (root)
  for the Browser to be seen; with no UDP there's no signal and nothing is assumed.

## [1.1.0] - 2026-11-20

### Added

- Host identity (NetBIOS name + AD domain) is now also recovered from the **nxc banner** saved in
  the footprint steps (`(name:HOST) (domain:DOM)`), not just from nmap NSE / DNS. Found live with
  SQL01 (172.16.7.60): a host with only 139 open (no 445/LDAP/DNS) had its name "SQL01" and domain
  "inlanefreight.local" highlighted all over the report, yet the target was labelled only by IP
  because nbstat/smb-os-discovery (need 445/3389) and `discover_domains` (nmap scripts/banners)
  never saw them — but every nxc line did. `_nxc_identity_from_footprints` extracts them (domain
  only when it's a real FQDN, so a workgroup's `(domain:HOSTNAME)` is ignored), and run_one folds
  the domain and the derived `host.domain` FQDN into the target's domain list, so the report shows
  the hostname like every other target and the `DOMINIO` placeholder fills itself.

- Live progress heartbeat for the **silent** credentialed-enumeration queries in Fase 5d.
  `_run_capture_progressive` already heartbeat the long `--users`/`--rid-brute` calls, but the
  dozen-plus `_run_capture_retry` queries that follow (`--groups "Domain Admins"`, `-M
  gpp_password`, `-M nopac`, `maq`, `--pso`, `-M obsolete`, Kerberoast/AS-REP via impacket…)
  ran completely mute — each opens its own connection and, over a tunnel, can sit silent for up
  to its 90s timeout, so the screen froze for minutes and looked hung. Diagnosed live by
  snapshotting the running nxc process twice seconds apart: it had advanced from `nxc ldap …
  --groups "Domain Admins"` to `nxc smb … -M gpp_password`, proving it was progressing, not
  stuck — just invisibly. `_run_capture_retry` now prints a `… <query> en curso (Ns por el
  túnel)…` line every 20s for any call that outlasts the interval (fast calls stay silent). The
  label comes from a new `_cmd_label`, which shows the binary + protocol + action flags
  (`--groups`, `-M <mod>`) but **never** positional args or auth values — so an
  `impacket-GetUserSPNs dominio/user:pass …` (password in the positional argv) can't leak into
  the progress line. Regression-tested for exactly that no-leak property.

- `--resume` now **accumulates** Fase 5d (provided-credentials) findings across runs instead
  of silently losing them. Found via a direct question before it ever caused real damage:
  running `--resume -u user1 -p pass1`, then later `--resume -u user2 -p pass2` (or even
  `--resume` with no credentials at all) made every finding user1's credential had confirmed
  for that protocol vanish — not overwritten in some visible way, just gone, because
  `_phase == "creds_provided"` footprints were never reloaded from the previous
  `findings.json` (only `"footprint"`/`"creds_default"` were), and `write_reports` rewrites
  the whole file from whatever is in memory for that run. `_merge_creds_provided_footprint`
  now combines the old and new footprint-dict for the same protocol (newest findings/steps/
  next-steps first, owner's untouched protocols from before kept as-is, exact duplicates not
  repeated) before saving — the full report keeps everything every credential ever confirmed
  for a target, not just the most recent one tried.
- Five more nxc checks, all auto-run, all solo-lectura (ninguno escribe/explota nada) and all
  verified against nxc's own real source on GitHub before writing a parser — not guessed, same
  standard as the rest of this list:
  - `ms17-010` (EternalBlue, CVE-2017-0143 y relacionadas) y `smbghost` (CVE-2020-0796): igual
    que Zerologon ya hacía, pero para CUALQUIER host SMB (no solo un DC) y sin credenciales —
    dos comprobaciones de un solo paquete crudo por socket, nxc no explota nada. EternalBlue
    además detecta si el host ya está infectado con DoublePulsar.
  - `webdav`: ¿está el servicio WebClient activo en el equipo? (pipe `DAV RPC Service` en
    IPC$). Si lo está, es una superficie de coacción NTLM alternativa al spooler/MS-EFSR — la
    víctima se puede forzar a autenticarse por HTTP en vez de SMB.
  - `--pso` (LDAP, con credenciales): políticas de contraseña granulares (Fine-Grained
    Password Policy) — pueden ser más laxas que la política del dominio para ciertos
    usuarios/grupos. Ya no es un módulo (`-M pso` está retirado upstream, "moved to the core
    option --pso" en su propio código fuente); se usa el flag nativo.
  - `-M obsolete` (LDAP, con credenciales): equipos del dominio con un SO Windows sin soporte
    (XP/Vista/7/8/Server 2003-2012) — candidatos directos a movimiento lateral si alguno sigue
    vivo en la red.
- `_run_capture_progressive` (el timeout adaptativo de arriba) ahora imprime un latido cada ~20s
  mientras espera ("… sigue esperando (N línea(s) de salida hasta ahora, Xs desde la última
  nueva)"), SIEMPRE, incluso cuando se llama con `quiet=True` — reportado en vivo: contra un AD
  con más de 2000 usuarios, el operador llevaba 15 minutos sin NINGUNA señal en pantalla durante
  `--users`/`--rid-brute` y no tenía forma de distinguir "sigue avanzando, tardará lo que tarde"
  de "se quedó colgado". `ad_users.txt` tampoco ayuda ahí: solo se escribe UNA VEZ, cuando el
  comando termina del todo, no según va encontrando usuarios.
- LDAP signing / LDAPS channel binding: read from the banner nxc already prints on every
  `nxc ldap` connection (no extra module — the old dedicated `-M ldap-checker` module is
  retired upstream, confirmed reading nxc's own source). Not enforced → "media" finding
  (NTLM relay surface toward LDAP/LDAPS, e.g. AD CS ESC8).
- Pre-created ("pre2k", NT4-compatible) computer accounts: detected read-only over LDAP
  (same authenticated bind already used for domain-trust lookups). These accounts get a
  predictable default password (lowercase computer name, 14 chars) — palantir only reports
  that they exist; next-step suggests nxc's `-M pre2k` (which does try that password, one
  guess per account) to actually get a TGT.
- ESC1 + MachineAccountQuota>0 cross-reference: when both are confirmed on the same
  credential, a next-step explains the TEMPLATE_DENIED path (template enrollment likely
  restricted to Domain Computers) — create a own computer account, request the ESC1
  certificate as that account with `-upn administrator@domain -sid DOMAIN_SID-500`, then
  `certipy auth`. All manual, never chained automatically.
- Two new manual next-step suggestions, neither executed automatically: `-M timeroast`
  (MS-SNTP roasting of computer/trust account hashes, with a bounded RID range instead of
  the module's 1-2^31 default) in the Kerberos footprint, and `-M badsuccessor` (dMSA
  privilege-escalation check, only applicable with a Windows Server 2025 DC) alongside the
  existing `dacledit.py` ACL-review suggestion.
- When `--user-list`/`--pass-list` crosses into real password-spraying territory (same
  threshold as the existing lockout warning), points to brutespray's lockout-aware `-spray`
  mode as a better-paced alternative, reading the `.gnmap`/`.xml` nmap already saved for
  that target instead of re-scanning. Suggestion only, same as the rest of this list.
- New cross-protocol summary (`_suggest_brutespray`, run once per target alongside the
  existing SMB+MSRPC relay combiner): when 2+ dictionary-crackable services are found on
  the same host, suggests one brutespray pass against the `.gnmap` nmap already saved
  instead of running hydra once per protocol — each protocol's own hydra suggestion stays,
  this is additive. Suggestion only.
- Phase 5d (provided credentials) now actually runs brutespray against telnet/pop3/imap/
  redis/snmp/smtp — the only protocols that had no automated credential-testing path at all
  (no nxc module, not mysql/postgres either), so `--user/--pass/--creds-file` and
  `--user-list/--pass-list` used to silently skip them. New, separate function
  (`brutespray_extra_creds_check`/`_brutespray_bulk`) — doesn't touch the existing,
  already-tested `provided_creds_check` hydra/nxc path for the protocols that already had
  one. Verified against a real, locally-run brutespray build (not just documentation):
  tested against an actual HTTP Basic Auth server and a real SSH server, both confirming the
  same `brutespray-summary.json` schema and that the found credential is parsed correctly in
  both exact-pairs (`-C`) and crossed user×password (`-u`/`-p`) mode. User/password always
  via 0600 temp files, never in argv, same convention as the existing hydra path. That same
  real run caught brutespray writing `brutespray-checkpoint.json`/`.jsonl` into whatever
  directory it's invoked from by default (not into `-o`) — palantir now always passes
  `-checkpoint` pointing inside its own temp dir, so a brutespray run never leaves stray
  files in the directory palantir itself was launched from.

- Adaptive, progress-aware timeout (`_run_capture_progressive`) for the nxc enumeration
  commands whose runtime scales with the size of the AD domain (`--users` by SMB and LDAP,
  `--rid-brute` anonymous and credentialed) — reported live: an operator suspected a user got
  missed because the enumeration looked like it had been cut off mid-run against a large
  domain. These used to run under a plain fixed timeout (e.g. 120s for LDAP `--users`), which
  on a domain with hundreds/thousands of accounts can legitimately still be mid-enumeration
  when it fires, silently truncating the result with no indication anything was cut short.
  Instead of a fixed deadline, the new wrapper runs the command via `Popen` (with
  `PYTHONUNBUFFERED=1`, since nxc is Python and block-buffers its stdout once it isn't a
  TTY — without this nothing would appear to "grow" until the process exits) and tracks
  whether new output keeps arriving: as long as it does, it keeps waiting; once output stalls
  for 5 minutes straight, it's cut there (most likely finished responding or hung); if the
  process exits on its own, it returns immediately without waiting out any timer. A generous
  absolute ceiling (30 min) still protects against a truly runaway process. Verified with real
  (non-mocked) subprocesses exercising growth-then-stall, early natural exit, and the safety
  ceiling under continuous growth.

### Changed

- Per-protocol findings are now grouped **general-first, then credential by credential** (each
  group in severity order) instead of pure severity order. With two provided credentials (e.g.
  BR086 and AB920) their findings used to interleave — you'd read one user's results, then the
  other's, then the first user's again further down. `_findings_grouped` keeps each credential's
  findings together; applied to the terminal, HTML and Markdown per-protocol blocks (Quick Wins
  and the global summary stay severity-only). Credential detection is tolerant: `«Department
  Shares»` without a `user:pass` colon is not mistaken for a credential.
- The content spider (`nxc --spider … --content`) now uses the progressive capture (adaptive,
  with heartbeat) instead of a fixed 180s timeout. Over a tunnel a deep share could take longer
  and was cut mid-traversal (seen live stuck at `[*] Spidering .`), missing loot in deep
  subdirectories; it now follows real progress and only stops after 5 min with no new output.
- Fase 4 (manual banner grabbing) no longer re-opens live sockets under `--resume`. It was the
  only phase still doing real network work on a resume — Fases 1-3 already reuse the cached nmap
  XML, but banner grabbing fired fresh socket connects to every port (4-parallel, 8s timeout
  each over a tunnel, some ports burning the full timeout) right before Fase 5d, just to
  re-learn banners already saved in the previous run's `findings.json`. When the ports/services
  match the previous run (same `_resume_reuse_ok` criterion as the rest of resume), it now
  reuses the stored `banner` field per `(port, proto)` and prints a `[--resume] reutilizo los
  banners…` line instead of re-probing. A port not present in the previous run keeps whatever it
  already had.
- Fase 5d's LDAP preview line now reads `AS-REP/Kerberoast (impacket GetNPUsers/GetUserSPNs)`
  instead of `--asreproast/--kerberoasting`. The actual execution already uses impacket (per the
  operator's explicit request), but the on-screen preview still named nxc's flags, which was
  misleading — it looked like palantir ran roasting through nxc when it doesn't.
- Fase 5d (provided credentials) now tries **LDAP before SMB** (`_CREDS_PROTO_PRIORITY`
  reordered). Prompted by a live comparison: `nxc ldap IP --users` against a DC with ~2900
  domain accounts finished in under 30s, while the equivalent `nxc smb IP --users`/
  `--rid-brute` (SAMR, RID-cycling over IPC$) was still running 15+ minutes later on the same
  domain. Both ultimately enumerate the same domain user list, so once LDAP has it (tracked via
  the existing `ad_seen`/`seen` marker `"usuarios del dominio"`, already shared between
  protocols to dedupe findings), `_creds_enum`'s SMB branch now skips its own `--users`/
  `--rid-brute` entirely and says so as an `info` finding — `--pass-pol` still runs (it's
  SMB-specific info LDAP doesn't have). If LDAP comes back with 0 users (e.g. LDAP access is
  restricted while SMB/SAMR isn't), SMB still runs its own enumeration as a fallback, same as
  before — the skip only fires when LDAP already produced a non-empty list.
- That same skip now also works **across `--resume` runs**, not just within one. Prompted by a
  direct question: if a previous run already got the complete domain user list with credential
  A, does testing a brand-new credential B later need to re-run `--users`/`--rid-brute` all over
  again? With AD's default ACLs, no — any authenticated domain bind sees the identical set of
  user objects (there's no per-querying-account "row-level" scoping unless the domain has
  non-standard deny ACEs or List Object Mode, which a normal lab doesn't), so re-enumerating for
  every new credential tested is wasted time, not new information. `provided_creds_check` takes
  a new `known_ad_users` flag that pre-seeds `ad_seen` with the `"usuarios del dominio"` marker;
  `run_one` sets it from `prev_creds_provided` (the --resume history already loaded for Fase 5d)
  whenever ANY earlier credential/run already produced that finding. Both skip messages (LDAP's
  own `--users`, SMB's `--users`/`--rid-brute`) now also spell out the assumption and give the
  manual command to force a recheck, in case a specific credential genuinely does see more.
- "No account lockout" (`AD: sin bloqueo de cuentas`, lockout None/0) is now an `alta`
  finding instead of `media`, so it surfaces in Quick Wins — flagged by the operator as more
  important than its old severity implied. On a DC, no lockout policy combined with the user
  list palantir has already enumerated is a direct, low-risk password-spraying path (spray one
  likely password across every account at once without locking anyone out), which is exactly
  the kind of "where do I start" entry Quick Wins exists for. A dedicated tip now explains the
  spray approach (and warns that "no lockout" still isn't "no logging" — each failure bumps
  `badPwdCount`). Bumped in all three places the finding is emitted (null-session SMB,
  null-session LDAP, and the credentialed `_surface_ad_enum` path).

### Fixed

- **SMB share names with spaces were truncated**, so the content spider targeted a share that
  doesn't exist and missed its loot. `_smb_readable_shares` split each `nxc --shares` line on
  whitespace and took the token before `READ`, so `Department Shares READ` became `Shares`. nxc's
  real format is `{name:<15} {perms:<22} {remark}` (confirmed in nxc/protocols/smb.py), i.e. the
  name can contain spaces and isn't truncated — so the parser now captures the whole name between
  the `SMB ip port host` prefix and the permissions column. Found live against INLANEFREIGHT: a
  `web.config` with a cleartext DB connection string lived in `Department Shares\IT\Private\…` and
  the spider never reached it because it was pointed at the non-existent `Shares`. The displayed
  spider command now also `shlex.quote`s the share name so a name with spaces is copy-pasteable.
- `--users`/`--rid-brute` results on a **member server (non-DC)** were mislabelled "N usuarios del
  dominio". On a non-DC those flags hit the local SAM and return LOCAL accounts (Administrator,
  Guest, DefaultAccount, WDAGUtilityAccount), not domain users — seen live on MS01/SQL01 as
  "4 usuarios del dominio" for what are 4 local accounts. `_surface_ad_enum` now takes `is_dc` and
  labels them "N cuentas locales (SAM)" with a `SAM` prefix on a non-DC (and the distinct marker
  keeps the DC-only SMB user-enum skip from firing on a local list). The DC path is unchanged.
- A finding's Quick Win padded its matched command with **unrelated** next-steps from the same
  footprint. `_cmds_for`, after matching a next-step by the finding's CVE/attack keyword, appended
  the rest of the protocol's next-steps up to n — so the Zerologon Quick Win showed its exploit
  and then, beneath it, an unrelated AS-REP roast command just because it sat in the same footprint
  (flagged live as confusing). It now returns only the keyword-matched commands; generic findings
  with no strong-keyword match still fall back to the first-N as before.
- The AS-REP/Kerberoast suggestions in the **anonymous** footprint next-steps still used nxc's
  `--asreproast`/`--kerberoasting` flags, while the authenticated path already uses impacket
  (`GetNPUsers`/`GetUserSPNs`) per the operator's explicit choice. Both anonymous sites now emit
  the impacket form with `DOMINIO/USER:PASS` placeholders (filled later once domain/credential are
  known), so roasting is consistently impacket everywhere, not nxc in one place and impacket in another.
- The explicit `-u/-p`/`--creds-file` loop's retry for **completely empty** nxc output (added
  in the entry below) reused the same short `timeout=40` as the first attempt (so ~80s total
  margin), while its sibling retry — for a timeout that cut `nxc` off mid-run but left *partial*
  output — already used a more generous `timeout=120`. Found live against a loaded pivot/target
  (`BR086` on a lab DC over a tunnel): the credential authenticated fine run by hand seconds
  later, but 40+40s wasn't always enough margin for nxc to even print its banner through the
  tunnel, so a genuinely valid credential could still be discarded as "no responde" before
  Fase 5d ever got to `--users`/`--shares` with it. Both retries now use the same `timeout=120`.
- Quick Wins only ever looked for next-step commands inside the exact same footprint-dict as
  the finding — but Fase 5d (credentialed) findings live in a *separate* dict from the
  anonymous-footprint dict of the same protocol (`reuse-winrm` vs `winrm`, etc. — see
  `_group_footprints_by_protocol`, already used by the HTML/Markdown renderer for exactly this
  split). Found live: the single most actionable finding in a whole report — admin access
  confirmed via WinRM (`Pwn3d!`) — showed up in Quick Wins with **no command at all**, because
  the matching `evil-winrm -i ip -u USER -p PASS` suggestion (already filled with the real
  credential, see the `_fill_cred_placeholder` entry above) lived in the sibling anonymous
  `winrm` dict, not in `reuse-winrm`. `quick_wins()` now pools next-steps across the whole
  protocol (anonymous + default-creds + provided-creds) before picking commands for a finding.
- The initial, credential-less kerbrute user count (`Kerberos: N usuario(s) AD válidos por
  kerbrute`) stayed in Quick Wins even after a later, credentialed domain enumeration produced
  the complete list from the same `ad_users.txt` (`AD (cred X): N usuarios del dominio`) —
  found live, side by side: 57 users (partial, wordlist-guessed, pre-credential) and 2901
  (complete, queried directly with a validated credential), as two separate "where to start"
  entries pointing at the same file, confusing rather than helpful. Quick Wins now drops the
  partial kerbrute entry once a complete, credentialed domain-user finding exists anywhere in
  the report — the full report itself keeps both (they're genuine, distinct findings from
  different phases), only the condensed Quick Wins view is deduplicated.
- A credential that nxc returned **completely empty output** for (a transient SMB/LDAP
  connection hiccup, common after several back-to-back calls to the same host) was silently
  recorded as "checked, invalid" — a false negative that skipped the entire credentialed
  enumeration for that protocol. Confirmed live: `nxc smb IP -u AB920 -p weasal` came back
  empty during palantir's credential-reuse step and was marked failed, yet the operator re-ran
  the exact same command moments later and it authenticated with `(Pwn3d!)`. A real auth
  failure returns text (`STATUS_LOGON_FAILURE`), so empty output specifically means nxc never
  answered. `_run_capture_retry` already existed for exactly this symptom (its own docstring
  describes it) but wasn't wired into the credential checks: `_cc_nxc` (default creds),
  `_nxc_try_cred` (the reuse chain), and the explicit `-u/-p`/`--creds-file` loop now retry on
  empty output before giving up, and say so in the step text instead of leaving a blank that
  reads like "nothing found". Seen across the same run on multiple hosts (4/4 default-cred SMB
  checks empty on one, 3/4 on another).
- Generic "USER"/"PASS" placeholders in next-step suggestions (`evil-winrm -i ip -u USER -p
  PASS`, `impacket-wmiexec DOMINIO/USER:PASS@ip`, `nxc smb ip -u USER -p PASS -x whoami`,
  `xfreerdp … /u:USER /p:PASS`, `soapy DOMINIO/USER:'PASS'@ip`) stayed unfilled even when a
  real credential had already been confirmed in the very same report — found live: WinRM
  showed a `(Pwn3d!)` admin credential in its "credenciales aportadas" findings, while the
  "Siguientes pasos" card right above it still read `-u USER -p PASS`. These placeholders are
  generated by the anonymous-footprint functions (`fp_winrm`, `fp_msrpc`, …), which run well
  before Fase 5d (`provided_creds_check`) confirms anything — and that phase writes into a
  *separate* footprint-dict per protocol, so nothing ever went back to update the earlier
  one. Every place that confirms a credential with a real login (the explicit `-u/-p`/
  `--creds-file` loop, the `-U/-P` bulk-spray loop, and the reuse-chain that retries known
  credentials against other protocols) now records it; a new `_fill_cred_placeholder` pass —
  same pattern as the existing `DOMINIO`/`NETBIOS-DEL-DC` placeholder fills — then substitutes
  it into every next-step across the whole target's report, preferring an admin/`Pwn3d!`
  credential over a merely-valid one when more than one was found. Password-only: a
  pass-the-hash credential is excluded, since none of these templates accept `-H`.
- The Kerberos "Siguientes pasos" (next-steps) list suggested the exact same AS-REP roast
  command twice, with only the trailing comment differing — found live, against a real DC.
  Whenever the AD domain is already known and `kerbrute userenum` finds valid users,
  `_kerbrute_userenum` queues an `impacket-GetNPUsers … -usersfile ad_users.txt -no-pass`
  suggestion itself ("AS-REP roast de los usuarios hallados"); `fp_kerberos` then
  unconditionally appended its own generic version of the same command ("AS-REP roast: 1
  intento por usuario YA conocido") regardless of whether one had already been queued.
  `_kerbrute_userenum` now reports back whether it already suggested the AS-REP roast, and
  `fp_kerberos` skips its own copy when it did.
- A single corrupted credential harvested from an `--lsa` dump could silently wipe out the
  *entire* "credenciales aportadas" phase for a target — found live, against a real DC/box
  pair, mid-`--resume` run. After a valid credential gets admin on SMB, palantir auto-chains
  `nxc --sam`/`--lsa` and feeds anything that looks like `usuario:secreto` in the LSA output
  back into the credential-reuse pool to retry against the other protocols. One real LSA dump
  returned a line whose "usuario" field was `INLANEFREIGHT.LOCAL\x00/tpetty` — a raw/binary
  parsing artifact, not an actual credential — and that embedded NUL byte reached
  `subprocess.run()` unfiltered once the reuse chain tried it, crashing with `ValueError:
  embedded null byte`. Because that exception wasn't caught inside `provided_creds_check`,
  it propagated all the way up and got swallowed by the generic per-phase handler, which
  discarded every footprint dict that phase had already built for that target — the valid
  credential finding, the SAM hashes, the rest of the LSA secrets, all of it — not just the
  one bad retry; the report ended up with no "credenciales aportadas" section at all for
  that host. `_pool_add` (the single choke point every discovered credential goes through
  before being replayed automatically) now rejects any user/secret containing a NUL byte
  instead of pooling it, and `provided_creds_check` no longer lets a failure inside the
  reuse-chain step discard results gathered earlier in the same phase.
- `--lsa` dump parsing was mislabelling almost every secret, losing the one that mattered.
  A real LSA dump mixes several distinct secret types on lines that all share the shape
  `a:b` — MSCache/DCC2 cached hashes (`DOMAIN/user:$DCC2$…`, crackable offline, *not* a
  password), machine-account secrets (`DOMAIN\HOST$:` Kerberos keys / `plain_password_hex` /
  SAM-format NTLM), and the genuinely valuable one: a cleartext user credential
  (`DOMAIN\user:password`, e.g. an autologon DefaultPassword or a service account). The old
  parser ran a single generic `user:secret` regex and dumped all of them into "credencial en
  texto claro" findings *and* the reuse pool — so DCC2 hash strings got replayed as if they
  were passwords (which is also what dragged the NUL-poisoned username into `subprocess`),
  while the actual cleartext credential was buried in the same undifferentiated pile. The
  parser now returns each secret type separately: DCC2 → reported as crackable (`hashcat -m
  2100`), machine-account secrets → reported as such (silver-ticket / machine PtH material),
  and only a real cleartext credential is pooled for automatic reuse — with its `DOMAIN\`
  prefix stripped so nxc actually accepts it on replay (nxc infers the domain from the
  target; the literal prefix makes the login fail). Verified against the exact real dump that
  surfaced this.
- SAM dump auto-replay was spamming disabled built-in accounts and crying wolf over empty
  passwords. After a Pwn3d!, palantir auto-dumps SAM and fed every non-machine account's NT
  hash into the reuse pool — including `Guest`/`DefaultAccount` (whose hash is the empty-
  password constant) and `WDAGUtilityAccount`, all disabled by default — so a single box
  produced a burst of pointless pass-the-hash attempts across winrm/wmi/smb/rdp (seen live in
  `commands.log`). It also emitted a `critica` "login directo sin contraseña" for every
  built-in that dumped with a blank hash, i.e. two false criticals on essentially every
  modern Windows host. Now the empty-password hash and the well-known disabled built-in RIDs
  (501/503/504) are kept in the report (still visible for manual use) but excluded from the
  automatic reuse chain, and a blank hash on those built-ins is reported as `info`
  ("integrada, normalmente deshabilitada") rather than a false `critica`.
- The shared `index.html` (`<outdir>/index.html`, listing every target scanned into that
  output directory) could end up permanently un-writable after mixing a `sudo` run with a
  later non-`sudo` run — found live: `no pude escribir el índice: [Errno 13] Permission
  denied`. `chown_dirs`/`chown_results` hand the real user ownership of the per-target
  *folders* under `sudo`, but never of this one file, since it lives in the parent output
  directory rather than inside any single target's folder — so a first `sudo` run leaves it
  root-owned, and a later non-`sudo` run can't overwrite it even though the directory holding
  it was already fixed. `write_index` now chowns the file itself right after writing it, and
  a `PermissionError` specifically (as opposed to any other `OSError`) now prints the exact
  `sudo chown` command to unstick an index left over from before this fix.
- A comma-separated target list like `172.16.6.3,50` silently scanned a bogus second target
  instead of failing clearly — found live, mid-run, against a real target. `172.16.6.3,50`
  splits into two specs (`172.16.6.3` and `50`); the bare `50` isn't a valid IP/CIDR/range, so
  it fell through to the hostname-resolution fallback, and `socket.gethostbyname()` inherits
  the old BSD `inet_aton()` shorthand that treats a purely numeric token as a packed 32-bit
  integer — `50` resolved straight to `0.0.0.50` (same for `172.50` -> `172.0.0.50`, or a
  `0x`/octal-looking token) instead of failing to resolve. The result: a second, nonsense
  target scanned for the full run time, with its own junk output folder, and no indication of
  what went wrong beyond a "2 objetivos" count that didn't match what was actually typed.
  `expand_targets` now rejects anything shaped like this numeric-shorthand notation before
  trying to resolve it, with a clear warning instead of silently fabricating a target.
- A finding/next-step line containing a real embedded newline (or tab/carriage return) broke
  the terminal "Quick wins" box border — found from the same real target as the two
  redundant-suggestion bugs above: a katana-discovered HTML comment was multi-line in the raw
  markup (`Disable file uploads untill maintenance\n         <button ...>`), and that raw
  `\n` + indentation ended up inside the finding text itself. `box()`'s width math
  (`_vis_len`/`_vis_wrap`) counted the embedded `\n` as a normal, width-1 character, but the
  terminal actually breaks the line there when printing — so the rest of that row (padding +
  closing border) landed on an orphan line with no border of its own, exactly like the real
  screenshot. `box()` now neutralizes `\r`/`\n`/`\t` in every line before measuring or
  wrapping it, so this can't happen regardless of which finding/next-step text it came from.
- Two "quick win" next-steps could ask to manually redo, by hand, a check palantir had
  already run and already confirmed negative — found going command-by-command through a
  real "Quick wins" card against a live target: `impacket-rpcdump ip | grep -iE
  'MS-RPRN|MS-PAR|MS-EFSR|spool'` showed up in the MSRPC footprint's next-steps even when
  `rpcdump` had already run successfully and found neither (the suggestion was only meant
  for when the tool is missing or the run failed, not when it ran fine and the answer was
  just "no"); and the IIS footprint suggested `curl -s url/web.config ; curl -s
  url/trace.axd ; curl -s url/elmah.axd` unconditionally whenever a host was IIS, which is
  the exact same three files, behind the exact same `if _is_iis(...)` condition, that the
  content-verified `WEB_SENSITIVE["aspnet"]` check a few lines above already GETs and
  confirms (with actual body-content verification, unlike a bare `curl`). The second one is
  just removed — there's no scenario where that condition is true and the automatic check
  didn't already run. `davtest` stays as a manual-only suggestion in both cases it was
  already in (it's a write to the target, never auto-run, by design).
- A provided credential (`--user`/`--pass`/`--creds-file`) could get silently treated as
  invalid for SMB/LDAP if the one-shot confirmation check (`nxc <proto> ip -u user -p pass`,
  40s timeout) got cut off by a slow/loaded real target before `nxc` printed its `[+]` —
  found against a real, genuinely slow shared HTB lab target where the exact same command
  went from hanging to responding in 3s minutes apart. Partial output from a timed-out run
  almost never contains `[+]`, so the credential looked like it failed and the entire
  downstream enumeration with it (`--users`/`--groups`/MAQ/trusts/DCSync-rights/AS-REP/
  Kerberoast for LDAP, `--shares`/SAM-LSA for SMB) was skipped — with nothing beyond the
  generic timeout warning to say why nothing else showed up. Now retries once with 120s
  before giving up on the credential.
- Finding text with a long unbroken string (an NTLM/plaintext secret from an LSA dump, for
  example) could overflow past the edge of its card in the HTML report instead of wrapping —
  a classic flexbox gap: the text `<span>` had neither `min-width:0` nor `overflow-wrap`, so
  it refused to shrink below its unwrapped width. Confirmed with a real report where a
  credential line overflowed exactly like that; fixed with both properties on the finding
  text element.
- The target index (`index.html`) could list the same target multiple times with identical
  ports/findings/timestamp — found against a real scan with 2 discovered hostnames, which
  showed up as 3 rows. `_scan_outdir_targets` used `Path.is_dir()`, which follows symlinks,
  so each per-hostname convenience symlink `_make_hostname_symlinks` creates (so you can
  `cd dc01.corp.local` instead of the bare IP) was counted as a separate scanned target
  pointing at the same `findings.json`, instead of being recognized as an alias for the one
  real target folder. Symlinks are now skipped explicitly.
- brutespray credential testing for SNMP and Redis was silently broken for the most common
  case (`--user`/`--pass`/`--creds-file`, or a `--user-list`/`--pass-list` combo small enough
  to go through as explicit pairs) — found by actually running a real end-to-end CLI scan
  against a real redis-server and a real snmpd, not just unit-level calls:
  - **SNMP**: in brutespray's legacy community-string mode, only the `user` field of a pair
    is tried as-is — the `password` field gets MD5-hashed before being tried
    (`brute/snmp.go`), so a correct community string passed the normal way (as a password
    candidate) never matched. Every candidate palantir receives (from either `--user`/
    `--user-list` or `--pass`/`--pass-list`) is now tried in the `user` position instead.
  - **Redis**: passing any non-empty username in `-C user:pass` pairs mode makes brutespray's
    go-redis client attempt a Redis 6+ ACL-style 2-argument `AUTH user pass`, which fails
    against a plain `requirepass` server even with the correct password; brutespray's own
    `-u`/`-p` crossed mode silently drops the username for this service and succeeds.
    palantir now always uses crossed mode for Redis and never pairs mode, regardless of
    whether the credentials came in as explicit pairs or a list.
  Also: the Redis finding text used to hide the found password behind "usuario sin
  identificar" whenever there was no username (which, per the above, is always the case for
  Redis) — it was written to only show a credential when *both* a user and a password were
  present.
- `brutespray` was entirely missing from the central tool registry (`TOOL_PKGS`,
  `_FETCHABLE_RESOURCES`): `--check-tools`/`--install-missing` didn't know about it, and with
  credentials to test but the binary not installed, `brutespray_extra_creds_check` just
  returned `[]` — no indication in the report that telnet/pop3/imap/redis/snmp/smtp went
  untested for lack of a tool. Registered like `crt.sh`/`kerbrute` (precompiled release
  binary, no apt package, installable without Go via `--install-missing`), and the
  not-installed case now leaves one footprint with `missing: ["brutespray"]` instead of
  vanishing silently.
- Terminal banner (orbe + wordmark): the orb's equator row had an
  inconsistent shading ramp (a dip plus a skipped level) that its
  neighboring rows didn't have — now a smooth, still-symmetric gradient.
  The wordmark's vertical gradient (`_wm_color`) never actually reached its
  darkest color on any real face character, because the division included
  the wordmark's last row, which has no face glyphs at all (only the
  extruded-shadow edges) — fixed so the gradient reaches full color on the
  actual last face row. The wordmark's vertical centering against the orb
  was off by one row (it centered the whole 6-row block including that
  same no-face shadow row, instead of the 5 rows that actually have
  letters) — now the wordmark's letter body is centered on the orb's
  equator.

### Added

- With truecolor, the orb's shading scale now gets a 7-tone gradient
  (ember → red → orange → amber) instead of 3 flat colors — same approach
  the wordmark already used. No change without truecolor (flat colors as
  before).
- ADWS (9389/tcp, `mc-nmf`) now gets its own footprint: it's treated as an
  additional strong Domain Controller signal (alongside Kerberos), and
  suggests two alternatives to LDAP that talk over this same channel: the
  PowerShell `ActiveDirectory` module (needs RSAT + a shell on a domain
  host) and SoaPy (`logangoins/SOAPy` — the maintained upstream, verified
  against its own README; `xforcered/SoaPy` is just a 1-commit fork of it),
  a Linux tool that needs neither. SoaPy's own output still needs bofhound
  to become BloodHound-compatible JSON — that conversion step isn't
  automated here, just suggested.
- New manual next-step suggestions in the LDAP credential-enum path, all
  suggestion-only (never executed): `addcomputer.py` + `rbcd.py` when
  MachineAccountQuota > 0, `raiseChild.py` when a parent-child forest trust
  is found, `ticketer.py` (Golden Ticket) when DCSync recovers the krbtgt
  hash, and `dacledit.py -action read` against a handful of high-value
  objects (Domain Admins, domain root, krbtgt, AdminSDHolder) whenever the
  domain is known. Every command's exact flags were verified against
  Impacket's own source before being added (several prior suggestions in
  this project had invented flags that didn't match any real tool).

### Changed

- Terminal banner orb: redrawn as a dark crystal sphere with the Eye inside
  (zone-masked art — `_ORBE_ZONE` pairs 1:1 with `_ORBE_ART` so the same
  character can take a different color depending on which zone it's in:
  eye fire, glass near the rim, deeper/darker glass, the sphere's border),
  sitting on a black-iron pedestal whose claws climb the sides and merge
  into the glass. The eye keeps the same 7-tone fire gradient as before,
  plus a new near-white highlight (`@`) right at the pupil's edge. Verified
  before merging: every row of the art and the zone mask match exactly in
  count and length, every (zone, character) pair actually used in the art
  has a defined color in both the truecolor and plain-ANSI branches, and
  the sphere itself is vertically and horizontally symmetric.
- PetitPotam/PrinterBug/PrintNightmare next-step suggestions in the MSRPC
  footprint now use the current, correct CLI syntax (`coercer coerce` /
  `petitpotam.py`, each with their real flags instead of an invented hybrid)
  and add two suggestions that were missing entirely: the ESC8 relay target
  (`ntlmrelayx.py --adcs` / `certipy relay`) and a dedicated PrintNightmare
  (CVE-2021-34527) RCE suggestion — noting it needs cube0x0's impacket fork
  and is largely mitigated by default on patched builds. Still manual,
  suggestion-only steps, never executed by palantir itself.

## [1.0.0] - 2026-11-10

Initial public release.

### Active Directory / Kerberos

- SMB/LDAP anonymous-session enumeration: RID cycling, group membership for
  high-value groups (Domain/Enterprise Admins, custom RID≥1000 groups),
  password policy via `rpcclient`/`nxc`, domain/forest trusts via
  `ldapsearch`, MachineAccountQuota.
- Zerologon (CVE-2020-1472) detection, SMB-signing-not-required detection,
  and automatic escalation to a reflective-relay finding when both appear on
  the same host (coercion via PrinterBug/PetitPotam + unsigned SMB).
- noPac (CVE-2021-42278/42287) check with an authenticated domain account.
- GPP cpassword / autologon recovery from SYSVOL (MS14-025).
- LAPS readability check, AD CS (`certipy find -vulnerable`, ESC1-8),
  DCSync-rights confirmation (krbtgt hash only, never a full NTDS dump).
- Kerberos user enumeration via `kerbrute userenum` (pre-auth, no lockout
  risk), with automatic `jsmith.txt`/seclists wordlist selection; optional
  automatic password spraying against discovered accounts (`--spray`).
- AS-REP roasting and Kerberoasting via `impacket-GetNPUsers`/`GetUserSPNs`
  once a domain credential is validated — queries the DC directly for every
  roastable account instead of depending on a guessed username list.
- Credential reuse across all detected services (phase 5d): a valid
  credential from one protocol is retried against the rest; a confirmed SMB
  admin session automatically triggers a SAM/LSA dump with that same
  credential (never a fresh exploitation attempt — just reading what that
  admin access already allows).
- Bulk credential spraying (`-U`/`-P`) via `hydra` for SSH/FTP/SMB (faster
  and more reliable than looping one `nxc` process per pair), falling back to
  `nxc` for the rest and for pass-the-hash.

### Scanning engine

- Four-phase nmap pipeline: ping-sweep (CIDR/range pruning), full TCP port
  discovery, `-sV` + curated NSE scripts, optional UDP sweep of the ports
  that matter (SNMP/TFTP/NTP/IPMI/DNS).
- `--stealth` (slower, less noisy timing) and `--tunnel`/`--pivoting` (connect
  scan, retry-tuned for a pivot/SOCKS relay that would otherwise drop open
  ports) modes, each tuned against real pivoting setups (ligolo-ng, chisel,
  sshuttle, proxychains).
- `--resume`: reuses existing nmap XML and, when ports/services are
  unchanged, the previous footprint/searchsploit/default-credentials results
  too — only fuzzing, reports, and newly provided credentials rerun.
- Multi-target support (CIDR, range, list, file) with optional parallel
  scanning (`--jobs N`) and an aggregate `index.html` across targets.

### Web

- Extension-aware directory fuzzing (IIS/PHP/Tomcat/Apache), parallel
  fuzzing across multiple web ports, vhost fuzzing with automatic catch-all
  detection and a `crt.sh`/passive-DNS-seeded wordlist pass before the full
  dictionary.
- Passive checks for common sensitive paths/files, missing security headers,
  and WAF detection (`wafw00f`) before any fuzzing starts.
- Opt-in deeper scanners (`--nikto`, `--cms-scan`, `--crawl`, `--nuclei`) kept
  off by default — all of them are slower and noisier than the default
  recon pass.

### Known exploits & default credentials

- Offline `searchsploit` lookups per detected product/version, with a
  heuristic severity estimate (always verify the EDB-ID by hand).
- A curated, per-service list of default/installation credentials, each
  confirmed with a real read operation (not just "it connected") to avoid
  false positives — explicitly **not** brute force.

### Reporting

- Self-contained `report.html` (no CDNs), `report.md`, and `findings.json`,
  grouped by protocol, with a Quick Wins section (most actionable findings
  first, with the exact command and a short tip), a jump-to-section index,
  and copy buttons on every command.
- A preliminary report is written as soon as scanning/footprinting/default
  creds finish (before the slower fuzzing phases), auto-refreshing until the
  final report replaces it — so a run that's interrupted never leaves you
  without a report.

### Tooling / installation

- Pre-flight check for required/optional tools, with `--install-missing`
  installing what it can (`apt` where available, `pip`/`pipx` or a
  precompiled GitHub release binary otherwise — `jsmith.txt`, `kerbrute`,
  `certipy`, `adidnsdump`, `crt.sh`), always naming the exact source before
  asking.
- `--check-tools` to only report what's missing and how to install it,
  without touching the network.
