# Pivoteo / túneles

[← Volver al README](../../README.es.md)

## Modo sigilo (`--stealth`)

Para labs centrados en evasión. Todo va mucho más lento.

- **nmap:** el barrido de puertos (fase 1) usa `-T2 --data-length 24` en vez de `-T4 --min-rate`; la
  enumeración (fase 2) y el UDP (fase 3) van a `-T2`. Las fases 1 y 2 añaden `-f` **solo si eres root** (con
  `-sT` y sin root, `-f` haría abortar a nmap).
- **ffuf:** 5 hilos, un delay de 0.5-1.5s entre peticiones y un User-Agent de navegador en lugar del suyo, que
  es reconocible en logs y WAFs.

`--proxy http://host:puerto` enruta ffuf por un proxy (Burp, SOCKS…), con o sin `--stealth`.

## Modo pivoting/túnel (`--tunnel`)

Alias `--pivoting`/`--pivot`. Para escanear a través de un pivot (ligolo-ng, chisel, SOCKS, Meterpreter,
WSL2+VPN…).

En un túnel la pila TCP corre en userland y se satura fácil: el `-T4 --min-rate 5000` por defecto **inunda el
relay**, y nmap marca como `filtered` puertos que están abiertos (p. ej. el 5985 de WinRM) porque su respuesta
se perdió en el túnel.

Con `--tunnel`:

- Connect scan (`-sT`).
- Sin `--min-rate`: sin ese suelo fijo, el control de congestión de nmap frena solo en cuanto detecta pérdida.
- `--max-retries 10` (el valor por defecto de nmap), que recupera las sondas perdidas, y `-T3` en las fases 1
  y 2.
- Banner grabbing a 4 hilos (de 16), para no inundar el relay.
- Barrido `-p-` completo, incluidos los puertos RPC dinámicos altos de un DC (49xxx) que un top-1000 se
  perdería. Si solo quieres los habituales, más rápido, añade `--top` (incluye el 5985).

Es mucho más rápido que `--stealth`. El UDP por túnel suele ser poco fiable (muchos relays ni lo dejan pasar).
Mételo en `~/.palantirrc` si siempre pivoteas.

**No lo combines con `--jobs >1`:** el túnel es un cuello de botella compartido y el control de congestión de
nmap es por proceso, no coordina entre hilos. Varios escaneos a la vez lo saturan y vuelves a perder puertos.
Usa `--jobs 1`; palantir avisa si combinas ambos.

## `--tunnel` no enruta nada

Solo ajusta el escaneo. Cómo llega tu tráfico al objetivo depende del tipo de túnel, y eso cambia qué
funciona:

- **Por rutas** (ligolo-ng, sshuttle, WSL2+VPN): la red del objetivo entra en tu tabla de rutas (ligolo-ng
  crea una interfaz TUN L3; sshuttle hace NAT transparente con iptables). Ejecutas `palantir ... --tunnel`
  normal y todo va por el pivot (nmap, banners, `nxc`, `ffuf`). No hace falta `proxychains`.
- **Por SOCKS** (chisel `socks`, `ssh -D`, Meterpreter `socks`): el pivot solo abre un puerto SOCKS local
  (p. ej. `127.0.0.1:1080`). Hay que envolver palantir entero: `proxychains palantir ... --tunnel`.
  - `proxychains` intercepta el `connect()` de libc (todos los procesos hijos heredan su `LD_PRELOAD`: nmap,
    Python, nxc…), pero **solo TCP vía `connect()`**.
  - Los escaneos de socket crudo de nmap (SYN, UDP, ICMP) lo esquivan y fallan o salen filtrados. Por eso
    `--tunnel` fuerza `-sT`.
  - Sin `proxychains`, solo `ffuf` (con `--proxy socks5://127.0.0.1:1080`) pasaría por el pivot; lo demás
    saldría por tu interfaz directa y no llegaría al objetivo.

Un `ssh -L` (reenvía **un** puerto) no sirve para escanear en general: apunta palantir a ese puerto con
`--port`.

Qué sobrevive según el tipo de túnel:

| | ligolo-ng (TUN L3) | sshuttle (NAT) | chisel/ssh -D/proxychains (SOCKS) |
|---|---|---|---|
| **Cómo corres palantir** | normal (hay ruta) | normal (hay ruta) | `proxychains palantir ...` |
| **Connect scan `-sT`** | ✅ (el único con sentido) | ✅ | ✅ |
| **SYN `-sS` / sigilo** | ❌ (el agente corre sin privilegios → acaba siendo un `connect()` igual, sin sigilo) | ❌ | ❌ |
| **Ping sweep `-sn` (fase 0)** | ⚠️ puede correr pero da **falsos positivos** (bug conocido de ACK inválido) | ❌ sin ICMP | ❌ ICMP no cruza SOCKS |
| **UDP (`--udp`)** | ⚠️ a veces (el agente relaya el datagrama) | ❌ solo DNS | ❌ SOCKS casi nunca hace UDP-ASSOCIATE |
| **`--source-port`** | ✅ (sale un paquete real desde tu host) | ❌ NAT reescribe el origen | ❌ lo decide el proxy, no nmap |

Por eso `--tunnel`:

- **desactiva la fase 0**: en un CIDR, un `-sn` que dijera "todos muertos" abortaría el run antes de escanear
  nada;
- **avisa** si combinas `--source-port`, que no sobrevive a un salto SOCKS.

## Cuánto tarda

Por túnel, `-sT -p- --max-retries 10` sin `--min-rate` es **lento** (no inundar el relay es no perder
puertos).

- Fase 1 (`-p-`, 65535 puertos) contra un host por ligolo-ng: ~6-7 min.
- Por SOCKS/proxychains es aún más lento (cada `connect()` paga el RTT del pivot).
- El resto de fases van sobre los pocos puertos encontrados, así que son rápidas.
- Si no necesitas los 65535: `--top` (top-1000, ~1 min) o `--port N` si ya sabes cuál.

## Puerto de origen (`--source-port PUERTO`)

Para firewalls que confían en un puerto concreto (el clásico es el 53/DNS). Se aplica a los escaneos de nmap y
al banner grabbing: la conexión que coge el banner también tiene que salir desde ese puerto, igual que
`nc -p 53` o `ncat --source-port 53`. Los puertos <1024 necesitan root.

## Varios objetivos en paralelo (`--jobs N`)

Por defecto se escanean de uno en uno; con `--jobs N` corren hasta N a la vez (útil para un `/24` o una lista
grande).

- Cada objetivo va en su hilo, con su `report.html` y su `commands.log`, y sus líneas llevan el tag `[ip]`.
- Con `--jobs >1` no hay preguntas: la línea de `/etc/hosts` queda para que la añadas tú.
- La salida en vivo de nmap/ffuf se entrelaza: para revisar cada uno, usa su informe.

## Qué deja al terminar

Al terminar cualquier escaneo (salvo con `--no-html`) se actualiza además
`<outdir>/index.html`: una tabla con el enlace al `report.html` de cada uno, sus puertos y hallazgos por
severidad, y si alguno falló (con su `error.log`). Así no abres carpeta por carpeta.

Cada fila muestra la IP y, entre paréntesis, el hostname si lo diste (`--targets`/CLI) o si el escaneo lo
descubrió (SMB/LDAP/DNS/certificado).

Además:

- una tabla ANSI ordenada;
- un bloque de **★ hallazgos destacados**;
- un resumen de footprinting por protocolo con ✓/· por comando;
- una línea sugerida para `/etc/hosts`;
- todo guardado en `~/htb/<ip>/`: `nmap/` (con `-oA`), `web/` (JSON de ffuf), `report.html`, `report.md`,
  `findings.json`, `commands.log` y, si un objetivo falla, `error.log` con el traceback.
