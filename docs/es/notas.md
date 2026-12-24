# Notas

[← Volver al README](../../README.es.md)

- Cada objetivo se resuelve/valida antes de pasarlo a nmap (evita traversal / inyección de opciones). La lista se **deduplica por `(ip, nombre)`**, no por ip a secas. **Multi-objetivo**: por defecto **en serie**; con **`--jobs N`**, hasta N **en paralelo**. Los resultados van a `<outdir>/<ip>/`; si varios objetivos comparten IP, se namespacean a `<outdir>/<ip>_<hostname>/`.

- **Chequeo de herramientas (pre-flight):** antes de tocar el objetivo, si faltan herramientas que hacen falta según los flags, avisa una vez y deja elegir: **[i]nstalar**, **[c]ontinuar** sin ellas o **[a]bortar**. `--install-missing` instala sin preguntar; `--no-preflight` se salta el chequeo entero.

- **Por defecto hace TODO lo recomendado:** con solo `sudo ./palantir.py <ip>` ya corren escaneo + scripts vuln + footprint profundo + credenciales por defecto + searchsploit + fuzzing + UDP (si root). `--default-creds` hace lo contrario: SOLO credenciales por defecto.

- El footprinting es **solo de lectura y con credenciales por defecto**: **un solo intento por cuenta**, nunca fuerza bruta ni escritura. Las **dos excepciones deliberadas**: `-U`/`-P` juntas (spraying real, lo pides tú explícitamente, con aviso de bloqueo) y el volcado automático de SAM/LSA tras un `(Pwn3d!)` por SMB (usa el acceso de admin ya demostrado, no es un intento nuevo).

- **Modo educativo:** cada comando se imprime con su *por qué*.

- **Config `~/.palantirrc`:** si existe, sus líneas se tratan como flags por defecto (uno o más por línea, comentarios con `#`) y se anteponen a los de la CLI → un valor puesto en la línea de comandos gana. Un `#` entre comillas o pegado a una palabra (`-p Pa#ss`) es literal, no un comentario. Si el fichero no se puede leer entero (comillas sin cerrar, no es UTF-8), palantir se para e indica la línea, en vez de escanear sin parte de tus flags. Con `sudo` lee el del usuario real. Ejemplo: una línea con `--profile big --no-udp` y siempre escaneas con ese perfil sin repetirlo.

- **`--resume`:** reutiliza los `*.xml` de nmap existentes y, si los puertos/servicios son EXACTAMENTE los mismos que en el `findings.json` anterior, no repite footprint/searchsploit/credenciales por defecto. Las **credenciales aportadas** (Fase 5d) nunca se saltan. Un escáner web que terminó con el mismo comando se reutiliza (`web/<herramienta>_<puerto>.log.done`); uno a medias se repite.

- `searchsploit` es una **consulta offline**: no descarga ni lanza nada. Verifica cada `EDB-ID` a mano.

- Si se ejecuta con `sudo`, la propiedad de `~/htb/<ip>/` se devuelve al usuario real.

- **Cabecera `Host:` correcta detrás de WAF/CDN con SNI**: todo el pipeline web usa el hostname real, no la IP desnuda.

- Si sospechas que el vhost fuzzing oculta algún hit (bug conocido de `-ac` en ffuf, issue #387), reejecuta a mano con `-fs <tamaño>`.

- **Uso en OSCP**: por defecto palantir es pura enumeración — nada se auto-explota, así que no choca con la política de OffSec de "nada de explotación automatizada". Los flags a vigilar son **`--nuclei`**, **`--lfi`** y **`--odat-brute`** (los tres opt-in, apagados por defecto): `--nuclei` puede ejecutar el PoC completo de algunas plantillas; `--lfi` es el único sondeo del crawl que manda un payload (`?param=/etc/passwd`) — sin él, los candidatos a LFI solo se listan como NO comprobados; `--odat-brute` prueba la lista entera de cuentas por defecto de Oracle con `odat passwordguesser`. El volcado automático de SAM/LSA tras un `(Pwn3d!)`, `certipy find` y el chequeo de `noPac`/DCSync-rights no son "explotación automatizada": leen lo que una credencial que **tú ya aportaste** ya puede ver, o solo confirman la vulnerabilidad sin llegar a usarla.

  Lo que SÍ es una escalada activa (pedir/fabricar un certificado, impersonar con `noPac.py`, el volcado completo de NTDS) queda siempre como sugerencia manual, nunca se lanza solo — ver [CHANGELOG.md](../../CHANGELOG.md) y la sección siguiente.
