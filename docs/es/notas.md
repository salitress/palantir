# Notas

[← Volver al README](../../README.es.md)

## Objetivos y resultados

- Cada objetivo (IP, CIDR, rango o hostname) se resuelve y valida antes de pasarlo a nmap: así se evitan el
  path traversal y la inyección de opciones.
- La lista se deduplica por `(ip, nombre)`, no por ip a secas: dos hostnames que resuelven a la misma IP
  (p. ej. detrás de un CDN) se escanean los dos.
- Por defecto van en serie (salida limpia y preguntas). Con `--jobs N`, hasta N en paralelo: un hilo por
  objetivo, tag `[ip]` y sin preguntas.
- Los resultados van a `<outdir>/<ip>/`. Si varios objetivos del mismo run comparten IP, los que tienen nombre
  van a `<outdir>/<ip>_<hostname>/` para no pisarse.
- La carpeta real nunca se renombra (rompería `--resume`). Cuando descubre el hostname del objetivo (p. ej.
  `file01.nexura.htb`), palantir crea además el enlace `<outdir>/<hostname>` a esa carpeta, para entrar por
  nombre. Nunca para el dominio base (`nexura.htb`), que comparten todas las máquinas del dominio.
- Con `sudo`, `~/htb/<ip>/` se devuelve al usuario real (`SUDO_UID`): las carpetas al crearlas (puedes leerlas
  o borrarlas aunque cortes con Ctrl-C) y los ficheros al terminar (puedes editar los informes sin `sudo`).

## Chequeo de herramientas

Antes de tocar el objetivo, si faltan herramientas que tus flags necesitan, avisa una vez (qué se saltaría y
de dónde saldría cada una) y deja elegir:

- **[i]nstalar**
- **[c]ontinuar** sin ellas (esos servicios se saltan y el resto sigue igual)
- **[a]bortar**

Sin terminal continúa sin preguntar. `--install-missing` instala sin preguntar; `--no-preflight` solo lista lo
que falta y sigue.

Al instalar usa `apt` para lo que está en los repos. El resto lo baja con `pip`/`pipx` (certipy, creds,
adidnsdump, bloodyAD) o de GitHub: los binarios (kerbrute, crt.sh, brutespray) en una versión fijada y
comprobada con SHA-256, y las wordlists (jsmith.txt). La fuente (URL o paquete) se enseña antes de preguntar.

Si una descarga falla, avisa con el motivo y sigue: nunca tumba el escaneo. `droopescan` y `mongosh` se
instalan a mano, porque no están en apt y no hay una forma fiable de automatizarlos.

## Configuración (`~/.palantirrc`)

- Si existe, sus líneas son flags por defecto (uno o más por línea, comentarios con `#`) y se anteponen a los
  de la línea de comandos: un valor puesto en la línea de comandos gana (un interruptor
  del fichero sin flag contrario, como `--stealth`, no se puede desactivar desde la línea).
- Un `#` entre comillas o pegado a una palabra (`-p Pa#ss`) es literal, no un comentario.
- Si el fichero no se puede leer entero (comillas sin cerrar, no es UTF-8), palantir se para e indica la
  línea, en vez de escanear sin parte de tus flags.
- Con `sudo` lee el del usuario real.
- Ejemplo: con una línea `--profile big --no-udp` siempre escaneas con ese perfil.

## Qué hace por defecto

- Con solo `sudo ./palantir.py <ip>` ya corren escaneo, scripts vuln (solo de detección), footprint profundo,
  credenciales por defecto (fase 5c), searchsploit, fuzzing y UDP (si root). Al arrancar imprime las fases
  activas.
- Para ir más ligero: `--no-aggressive`, `--no-udp`, `--no-creds`, `--no-fuzz`, etc. `--default-creds` hace lo
  contrario: solo credenciales por defecto.
- El footprinting es **solo de lectura y con credenciales por defecto** (anónimo, null, guest,
  `Administrator`, `sa`…): **un intento por pareja usuario:contraseña** (en algunos servicios, varias contraseñas
  para el mismo usuario), sin fuerza bruta, sin password spraying y sin
  escribir en el objetivo. Validar listas de usuarios y contraseñas queda como sugerencia manual.
- Hay dos excepciones:
  - `--user-list`/`-U` y `--pass-list`/`-P` juntas: cruzan las dos listas (spraying). Lo pides tú con tus
    ficheros, y con listas grandes avisa del riesgo de bloqueo y pide confirmar.
  - Solo con `--no-oscp-safe`, el volcado automático de credenciales (SAM/LSA/lsass…) cuando una credencial
    que aportaste (`--user`/`-U`/`--creds-file`) da `(Pwn3d!)` por SMB.
- Úsalo solo contra objetivos autorizados (labs HTB/CPTS, encargos con permiso).

## Reanudar y no pisar escaneos

`--resume` reutiliza los `*.xml` de `<outdir>/<ip>/nmap/` en vez de reescanear (si falta el XML, escanea
normal).

- Si los puertos (número y protocolo) son exactamente los mismos que en el `findings.json` anterior (y ningún nmap tuvo
  que reescanear), no repite footprint (fase 5, incluidos `whois`/`crt.sh`), searchsploit (5b) ni credenciales
  por defecto (5c): los reutiliza y lo dice.
- Las credenciales aportadas (fase 5d, `-u/-p/-H/-U/-P`) nunca se saltan.
- Si añades `--nikto`/`--nuclei`/`--cms-scan`/`--crawl` (necesitan un `whatweb` recién hecho) o los puertos no
  coinciden, esas fases se repiten.
- Un escáner web que terminó con el mismo comando se reutiliza (`web/<herramienta>_<puerto>.log.done`); uno a
  medias se repite.

Si olvidas `--resume` en una carpeta que ya tiene un escaneo, palantir avisa **antes** de que nmap sobrescriba
nada. Lo primero que se pisa son los XML de nmap, así que un Ctrl-C cuando te das cuenta ya es tarde. En un
terminal pide confirmación (por defecto aborta ese objetivo); sin terminal o con `--jobs` solo avisa y sigue.

## Otros detalles

- **La fase 2 puede «perder» un puerto** que vio la fase 1. Son dos nmap distintos y manda el segundo: si el
  objetivo falla entre uno y otro (rate limit tras dos barridos completos seguidos, un firewall con estado),
  el puerto se cae del resto del recon. palantir avisa de cuáles, con el comando para comprobarlos a mano.
  `--resume` no sirve ahí: reutilizaría el mismo XML.
- **Modo educativo:** cada comando se imprime con su *por qué*, en pantalla y en el HTML.
- `searchsploit` es una consulta offline: no descarga ni lanza nada. Buscar por versión da falsos positivos:
  verifica cada `EDB-ID` a mano (`searchsploit -x EDB-ID` para leerlo, `-m EDB-ID` para copiarlo).
- **Cabecera `Host:` correcta detrás de un WAF/CDN con SNI** (Cloudflare, CloudFront…): todo lo web
  (`whatweb`, `wafw00f`, las comprobaciones de `.git`/`.env`, nikto, wpscan, joomscan, katana, ffuf y los NSE
  `http-*`) usa el hostname real, no la IP desnuda. Sin el `Host` correcto el WAF bloquea todo (403) y el
  recon sale "limpio" por error. Si diste solo la IP (sin hostname conocido), usa la IP.
- Si sospechas que el vhost fuzzing oculta algún resultado (bug conocido de `-ac` en ffuf), repite a mano con
  `-fs <tamaño de la respuesta por defecto>`.
- **Recursión:** ffuf entra solo en los directorios que encuentra, hasta 3 niveles
  (`-recursion -recursion-depth 3`), salvo con `--stealth`.

## Uso en OSCP

palantir es **OSCP-safe por defecto**: enumera, pero no auto-explota ni cosecha credenciales. Omite el volcado
tras un `(Pwn3d!)`, el DCSync de `krbtgt`, los NSE que explotan y la comprobación de Zerologon (deja el
hallazgo y el comando). `--no-oscp-safe` lo reactiva.

Los otros flags a vigilar, los tres opt-in y apagados por defecto:

- `--nuclei` puede ejecutar el PoC completo de algunas plantillas.
- `--lfi` es el único sondeo del crawl que manda un payload (`?param=/etc/passwd`). Sin él, los candidatos a
  LFI solo se listan como NO comprobados.
- `--odat-brute` prueba la lista entera de cuentas por defecto de Oracle con `odat passwordguesser`.

Ver [examen](examen.md).

Las escaladas activas (pedir o fabricar un certificado, suplantar con `noPac.py`, el volcado completo de NTDS)
quedan siempre como sugerencia manual: nunca se lanzan solas, ni con `--no-oscp-safe`. Ver
[CHANGELOG.md](../../CHANGELOG.md).
