# Pivoteo / túneles

[← Volver al README](../../README.es.md)

**Modo sigilo** (`--stealth`, para labs centrados en evasión) — nmap se vuelve más cauto (`-T2` en vez de `-T4 --min-rate`): el barrido de puertos (fase 1) corre `-T2 --data-length 24` y la enumeración (fase 2) usa `-T2`, las dos con `-f` **solo si eres root** (con `-sT` y sin root, `-f` haría abortar a nmap), y el UDP (fase 3) va a `-T2`. ffuf baja a 5 hilos, añade un delay de 0.5-1.5s entre peticiones y cambia su User-Agent por defecto (firma reconocible en logs/WAFs) por uno de navegador normal.

Todo deliberadamente mucho más lento. `--proxy http://host:puerto` enruta ffuf por un proxy (Burp, SOCKS…), con o sin `--stealth`.

**Modo pivoting/túnel** (`--tunnel`, alias `--pivoting`/`--pivot`) — para escanear a través de un pivot (ligolo-ng, chisel, SOCKS, Meterpreter, WSL2+VPN…). A través de un túnel la pila TCP corre en userland y se satura fácil: el `-T4 --min-rate 5000` por defecto **inunda el relay**, y nmap marca como `filtered` puertos que en realidad están **abiertos** pero cuya respuesta se perdió en el túnel (caso real: un `nmap -sT` directo encontró 3389 **y** 5985/WinRM, pero palantir solo vio 3389 — 5985 se perdió).

`--tunnel` fuerza connect scan (`-sT`) y cambia el timing: **quita `--min-rate`** (sin ese suelo fijo, el propio control de congestión de nmap se frena solo en cuanto detecta pérdida — justo lo que el `--min-rate` fijo impedía) y usa **`--max-retries 10`** (el valor por defecto de nmap, el que de verdad recupera esas sondas — el `nmap -sT` plano que SÍ encontró 5985 lo usaba; bajarlo a 3, como hacía la primera versión del flag, era justo el movimiento equivocado).

**Mantiene el barrido `-p-` completo**: confirmado en vivo que `nmap -sT -p-` sobre ligolo-ng encuentra 3389 **y** 5985, incluyendo los puertos RPC dinámicos altos (49xxx) de un DC que un escaneo top-1000 se perdería. Si solo quieres los puertos habituales más rápido, añade **`--top`** (top-1000, incluye 5985).

Mucho más rápido que `--stealth`. El UDP por túnel suele ser poco fiable (muchos relays ni siquiera lo dejan pasar). Mételo en `~/.palantirrc` si siempre pivoteas. **No lo combines con `--jobs >1`**: el túnel es un cuello de botella compartido, y escanear varios objetivos a la vez por él lo satura (el control de congestión de nmap es por proceso, no coordina entre hilos) → vuelves a perder puertos, justo lo que `--tunnel` existe para evitar. A través de un pivot usa `--jobs 1` (en serie); palantir avisa si combinas ambos.

**`--tunnel` SOLO ajusta el escaneo, NO enruta nada.** Cómo llega tu tráfico de verdad al objetivo depende del **tipo** de túnel, y eso cambia qué funciona y qué no:

- **Basado en rutas** (ligolo-ng, sshuttle, WSL2+VPN): el pivot mete la red del objetivo en tu **tabla de rutas** (ligolo-ng crea una interfaz **TUN L3**; sshuttle hace **NAT transparente** vía iptables). Corres `palantir ... --tunnel` **normal** y el sistema operativo enruta TODO por el pivot: nmap, el banner grabbing, `nxc`, `ffuf`, todo. No hace falta `proxychains`.

- **Basado en SOCKS** (chisel `socks`, `ssh -D`, Meterpreter `socks`): el pivot solo abre un **puerto SOCKS local** (p.ej. `127.0.0.1:1080`). Para que palantir lo use hay que **envolverlo entero**: `proxychains palantir ... --tunnel`. `proxychains` intercepta el `connect()` de libc (su `LD_PRELOAD` lo heredan todos los procesos hijos: nmap, Python, nxc…), **pero solo TCP vía `connect()`** — los escaneos de socket crudo de nmap (SYN, UDP, ICMP) **lo esquivan** y fallan o quedan filtrados, por eso `--tunnel` fuerza `-sT`.

  Si NO lo envuelves con `proxychains`, solo `ffuf` (con `--proxy socks5://127.0.0.1:1080`) pasaría por el pivot; todo lo demás saldría por tu interfaz directa y nunca llegaría al objetivo.

Qué sobrevive según el tipo de túnel:

| | ligolo-ng (TUN L3) | sshuttle (NAT) | chisel/ssh -D/proxychains (SOCKS) |
|---|---|---|---|
| **Cómo corres palantir** | normal (hay ruta) | normal (hay ruta) | `proxychains palantir ...` |
| **Connect scan `-sT`** | ✅ (el único con sentido) | ✅ | ✅ |
| **SYN `-sS` / sigilo** | ❌ (el agente corre sin privilegios → acaba siendo un `connect()` igual, sin sigilo) | ❌ | ❌ |
| **Ping sweep `-sn` (fase 0)** | ⚠️ puede correr pero da **falsos positivos** (bug conocido de ACK inválido) | ❌ sin ICMP | ❌ ICMP no cruza SOCKS |
| **UDP (`--udp`)** | ⚠️ a veces (el agente relaya el datagrama) | ❌ solo DNS | ❌ SOCKS casi nunca hace UDP-ASSOCIATE |
| **`--source-port`** | ✅ (sale un paquete real desde tu host) | ❌ NAT reescribe el origen | ❌ lo decide el proxy, no nmap |

Por eso `--tunnel` **desactiva la fase 0 por su cuenta** (en un CIDR, un `-sn` que diga "todos muertos" abortaría el run entero antes de escanear nada de verdad) y **avisa** si combinas `--source-port` (no sobrevive un salto SOCKS). Un `ssh -L` (reenvía **un** puerto) no es una vía de escaneo general: apunta palantir a ese puerto con `--port` en su lugar.

**Cuánto tarda.** Por túnel, `-sT -p- --max-retries 10` sin `--min-rate` es **deliberadamente lento** (no inundar el relay = no perder puertos). Medido en vivo: **~6-7 min la fase 1** (`-p-`, 65535 puertos) contra UN host por ligolo-ng; por SOCKS/proxychains es aún más lento (cada `connect()` paga el RTT del pivot).

El resto de fases corren sobre los pocos puertos ya encontrados, así que son rápidas. Si no necesitas los 65535: **`--top`** (top-1000, ~1 min, incluye 5985) o **`--port N`** si ya sabes cuál. `--tunnel` también baja el banner grabbing a 4 hilos (de 16) para no inundar el relay.

**Puerto de origen** (`--source-port PUERTO`) — para firewalls que confían en un puerto concreto (el clásico es 53/DNS). Se aplica tanto a los escaneos de nmap **como** al banner grabbing manual: el truco no solo necesita que el escaneo use ese puerto, la conexión real que coge el banner tiene que salir también desde él, igual que `nc -p 53`/`ncat --source-port 53`. Puertos <1024 necesitan root.

**Varios objetivos en paralelo** (`--jobs N`) — por defecto los objetivos se escanean de uno en uno; con `--jobs N` corren hasta N a la vez (útil para un `/24` o una lista grande). Cada objetivo corre en su propio hilo, con su propio `report.html`/`commands.log`, y sus líneas de salida llevan el tag `[ip]`; con `--jobs>1` no hay prompts interactivos (la sugerencia de `/etc/hosts` se deja para que la añadas tú a mano).

La salida en vivo de nmap/ffuf de varios objetivos se entrelaza — para una revisión tranquila de cada uno, usa su informe. Con más de un objetivo en el run (ya sea por `--jobs N` o un fichero `--targets` con varias líneas), se escribe además un **`<outdir>/index.html`** extra: una tabla con enlace al `report.html` de cada objetivo, sus puertos/hallazgos por severidad, y si alguno falló (con su `error.log` a mano) — así no tienes que abrir carpeta por carpeta para varias máquinas.

Cada fila muestra la IP y, entre paréntesis, el **hostname** si se dio vía `--targets`/CLI o si el propio escaneo lo descubrió (SMB/LDAP/DNS/certificado) — no hace falta haberlo pasado a mano.

Además: una tabla ANSI ordenada, un bloque de **★ hallazgos destacados**, un resumen de footprinting por protocolo con ✓/· por comando, una línea sugerida para `/etc/hosts`, y todo guardado bajo `~/htb/<ip>/` (`nmap/` con `-oA`, `web/` con el JSON de ffuf, `report.html`, `report.md`, `findings.json`, `commands.log` y, si un objetivo falla, `error.log` con el traceback).
