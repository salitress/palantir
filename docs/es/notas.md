# Notas

[← Volver al README](../../README.es.md)

- Cada objetivo se resuelve/valida antes de pasarlo a nmap (evita traversal / inyección de opciones). La lista se **deduplica por `(ip, nombre)`**, no por ip a secas. **Multi-objetivo**: por defecto **en serie**; con **`--jobs N`**, hasta N **en paralelo**. Los resultados van a `<outdir>/<ip>/`; si varios objetivos comparten IP, se namespacean a `<outdir>/<ip>_<hostname>/`. Cuando descubre el hostname del objetivo crea además un enlace `<outdir>/<hostname>` a esa carpeta, para entrar por nombre (nunca para el dominio base, que comparten varias máquinas); la carpeta real no se renombra.

- **Chequeo de herramientas (pre-flight):** antes de tocar el objetivo, si faltan herramientas que hacen falta según los flags, avisa una vez y deja elegir: **[i]nstalar**, **[c]ontinuar** sin ellas o **[a]bortar**. `--install-missing` instala sin preguntar; `--no-preflight` solo lista lo que falta y sigue. Sin terminal continúa sin preguntar.

- **Por defecto hace TODO lo recomendado:** con solo `sudo ./palantir.py <ip>` ya corren escaneo + scripts vuln (solo de detección) + footprint profundo + credenciales por defecto + searchsploit + fuzzing + UDP (si root). `--default-creds` hace lo contrario: SOLO credenciales por defecto.

- **La fase 2 puede «perder» un puerto** que vio la fase 1: son dos nmap distintos y manda el segundo. palantir avisa de cuáles, con el comando para comprobarlos a mano. `--resume` no sirve ahí: reutilizaría el mismo XML.

- El footprinting es **solo de lectura y con credenciales por defecto**: **un solo intento por cuenta**, nunca fuerza bruta ni escritura. Las **dos excepciones deliberadas**: `-U`/`-P` juntas (spraying real, lo pides tú explícitamente, con aviso de bloqueo) y, **solo con `--no-oscp-safe`**, el volcado automático de credenciales (SAM/LSA/lsass…) tras un `(Pwn3d!)` por SMB.

- **Modo educativo:** cada comando se imprime con su *por qué*.

- **Config `~/.palantirrc`:** si existe, sus líneas se tratan como flags por defecto (uno o más por línea, comentarios con `#`) y se anteponen a los de la CLI → un valor puesto en la línea de comandos gana. Un `#` entre comillas o pegado a una palabra (`-p Pa#ss`) es literal, no un comentario. Si el fichero no se puede leer entero (comillas sin cerrar, no es UTF-8), palantir se para e indica la línea, en vez de escanear sin parte de tus flags. Con `sudo` lee el del usuario real. Ejemplo: una línea con `--profile big --no-udp` y siempre escaneas con ese perfil sin repetirlo.

- **`--resume`:** reutiliza los `*.xml` de nmap existentes y, si los puertos/servicios son EXACTAMENTE los mismos que en el `findings.json` anterior, no repite footprint/searchsploit/credenciales por defecto. Las **credenciales aportadas** (Fase 5d) nunca se saltan. Un escáner web que terminó con el mismo comando se reutiliza (`web/<herramienta>_<puerto>.log.done`); uno a medias se repite.

- **Si olvidas `--resume`** en una carpeta que ya tiene un escaneo, palantir avisa antes de que nmap sobrescriba nada. En un terminal pide confirmación (por defecto aborta ese objetivo); sin terminal o con `--jobs` solo avisa y sigue.

- `searchsploit` es una **consulta offline**: no descarga ni lanza nada. Verifica cada `EDB-ID` a mano.

- Si se ejecuta con `sudo`, la propiedad de `~/htb/<ip>/` se devuelve al usuario real.

- **Cabecera `Host:` correcta detrás de WAF/CDN con SNI**: todo el pipeline web usa el hostname real, no la IP desnuda.

- Si sospechas que el vhost fuzzing oculta algún hit (bug conocido de `-ac` en ffuf, issue #387), reejecuta a mano con `-fs <tamaño>`.

- **Recursión:** ffuf entra solo en los directorios que encuentra, hasta 3 niveles (`-recursion -recursion-depth 3`), salvo con `--stealth`.

- **Uso en OSCP**: palantir es **OSCP-safe por defecto** — enumera, pero no auto-explota ni cosecha credenciales: omite el volcado tras un `(Pwn3d!)`, el DCSync de `krbtgt`, los NSE que explotan y la comprobación de Zerologon (deja el hallazgo y el comando). **`--no-oscp-safe`** lo reactiva. Los otros flags a vigilar son **`--nuclei`**, **`--lfi`** y **`--odat-brute`** (los tres opt-in, apagados por defecto): `--nuclei` puede ejecutar el PoC completo de algunas plantillas; `--lfi` es el único sondeo del crawl que manda un payload (`?param=/etc/passwd`) — sin él, los candidatos a LFI solo se listan como NO comprobados; `--odat-brute` prueba la lista entera de cuentas por defecto de Oracle con `odat passwordguesser`. Ver [examen](examen.md).

  Lo que SÍ es una escalada activa (pedir/fabricar un certificado, impersonar con `noPac.py`, el volcado completo de NTDS) queda siempre como sugerencia manual, nunca se lanza solo, ni con `--no-oscp-safe` — ver [CHANGELOG.md](../../CHANGELOG.md).
