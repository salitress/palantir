<picture>
  <source media="(max-width: 600px)" srcset="img/cover-es-mobile.svg">
  <img src="img/cover-es.svg" width="100%" alt="palantir: mira el objetivo entero antes de tocarlo">
</picture>

[![selftest](https://github.com/salitress/palantir/actions/workflows/selftest.yml/badge.svg)](https://github.com/salitress/palantir/actions/workflows/selftest.yml)
[![Release](https://img.shields.io/github/v/release/salitress/palantir?label=release)](https://github.com/salitress/palantir/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![PRs welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)
[![Stars](https://img.shields.io/github/stars/salitress/palantir)](https://github.com/salitress/palantir/stargazers)
[![English](https://img.shields.io/badge/README-English-blue.svg)](README.md)

**Reconocimiento automático para laboratorios autorizados (HTB, CPTS, OSCP).**

Le das una IP y te devuelve puertos, servicios, enumeración por protocolo, exploits conocidos y superficie web, con un informe que dice por dónde empezar.

- **Enseña lo que hace:** imprime cada comando con su porqué.
- **No explota nada por su cuenta:** el siguiente paso te lo deja escrito, listo para copiar. Es *OSCP-safe* por defecto; `--no-oscp-safe` recupera la post-explotación automática clásica (volcado de credenciales tras un `(Pwn3d!)`, DCSync de `krbtgt`, scripts NSE que explotan y comprobación de Zerologon).
- **Un solo fichero en Python**, sin dependencias. Solo necesita `nmap`; el resto de herramientas las usa si las tienes.

![Informe HTML de palantir: barra lateral, tarjetas de resumen y Quick wins con el comando listo para copiar](img/report-overview.png)

<sub>Todas las capturas usan datos inventados.</sub>

## Índice

[Por qué](#por-qué) · [Empezar](#empezar) · [El informe](#el-informe) · [Qué hace, paso a paso](#qué-hace-paso-a-paso) · [Qué mira en cada servicio](#qué-mira-en-cada-servicio) · [Con una credencial](#con-una-credencial) · [Flags](#flags) · [Recetas](#recetas) · [Túneles](#túneles) · [Uso seguro en examen](#uso-seguro-en-examen) · [Requisitos](#requisitos) · [Trucos](#trucos) · [Documentación](#documentación)

## Por qué

El recon de un laboratorio suele acabar igual: decenas de comandos de `nmap`, `nxc` y `ffuf` copiados de una chuleta y retecleados en cada máquina. Es fácil saltarse uno, y es difícil saber después qué se probó.

`palantir` hace esa parte repetitiva por ti y se para donde empieza la explotación. A cambio te da tres cosas:

- **Orden:** siempre las mismas comprobaciones, en el mismo orden.
- **Memoria:** todo lo que se lanzó, con su salida, queda en el informe.
- **Huecos a la vista:** si algo no se pudo comprobar, lo dice en vez de darlo por limpio.

## Empezar

Instálalo:

```bash
pipx install git+https://github.com/salitress/palantir
```

Lánzalo contra tu objetivo:

```bash
sudo palantir 10.129.21.27
```

Eso ya es el recon completo, sin más opciones. Los resultados quedan en `~/htb/<ip>/`.

- **El objetivo** puede ser una IP, un rango, un CIDR, un nombre o un fichero con varios (`--targets`).
- **¿Te faltan herramientas?** Te avisa antes de empezar y te deja instalarlas, seguir sin ellas o parar. Con `--install-missing` las instala sin preguntar.
- **¿Sin `sudo`?** También funciona, pero más lento y sin UDP.
- **¿Tienes prisa?** Con `--top` mira solo los 1000 puertos más comunes.

## El informe

### Resumen en la consola

Al terminar, te resume lo más útil y te dice por dónde empezar.

![Consola: cuadro Quick wins y resumen final del objetivo](img/console-summary.png)

### Cada protocolo, en su sitio

Hallazgos arriba, luego lo que se lanzó y su salida, y al final los siguientes pasos.

![Sección SMB del informe: hallazgos, comando lanzado, salida y siguientes pasos](img/report-protocol.png)

### Cómo leerlo

| Lo que ves | Qué significa |
|---|---|
| **Quick wins** | Lo más aprovechable de todo el escaneo. Empieza por aquí. |
| **Severidad** | Cuánto daño podría hacer: crítica, alta, media o info. |
| **Confirmado** | palantir lo ha visto de primera mano. |
| **Inferido** | Lo deduce de otra cosa que sí ha visto. |
| **Heurístico** | Coincide con un patrón. Compruébalo tú antes de fiarte. |
| **·dirigido** / **·genérico** | El comando va a por ese hallazgo, o es un paso habitual de ese protocolo. |
| **MANUAL** / **PLANTILLA** | Léelo antes de lanzarlo, o rellena primero los huecos. |
| **Postura 0–100** | Una orientación para priorizar. No significa que la máquina esté comprometida. |

Al final hay una lista de **lo que no se comprobó y por qué**. Pocos hallazgos no quiere decir que el objetivo esté limpio.

### Se llena mientras trabaja

El informe aparece antes de empezar el fuzzing web, que es lo más lento. Déjalo abierto: se recarga solo y va sumando cada ruta y subdominio nuevos. Si cortas con `Ctrl-C`, conservas lo encontrado.

### En el móvil

El índice se convierte en un menú y las tarjetas se recolocan.

<p align="center"><img src="img/report-mobile.png" width="560" alt="El informe en el móvil, con el menú cerrado y abierto"></p>

### Qué ficheros deja

| Fichero | Para qué |
|---|---|
| `report.html` | El informe de las capturas. Un solo fichero, funciona sin conexión. |
| `report.md` | Lo mismo en Markdown, para tus notas o el writeup. |
| `findings.json` | Todo en JSON, para procesarlo o comparar dos escaneos. |
| `nmap/` | Los resultados originales de `nmap`. |
| `loot/` | Lo descargado de las carpetas SMB que se podían leer. |

## Qué hace, paso a paso

### 1. Encuentra los puertos

- En un rango, primero mira qué máquinas están encendidas y descarta el resto.
- Barre los 65535 puertos TCP y, con `sudo`, los UDP importantes (SNMP, TFTP, NTP, IPMI, DNS).

### 2. Identifica los servicios

- Saca versiones y lanza una selección de scripts seguros de `nmap`.
- Después lanza aparte los scripts `vuln`, que buscan fallos conocidos. Nunca los de denegación de servicio y, salvo con `--no-oscp-safe`, tampoco los que explotan el fallo. Se quitan con `--no-aggressive`.
- Pregunta por su cuenta a cada puerto, por si `nmap` lo dejó como desconocido.

### 3. Enumera cada protocolo

- Hace lo que harías a mano en cada servicio: sesión anónima, listados, usuarios, configuración.
- Solo lee, y prueba cada pareja usuario:contraseña de fábrica una sola vez.
- El detalle está en [qué mira en cada servicio](#qué-mira-en-cada-servicio).

### 4. Busca exploits y CVE

- Cruza cada versión con tu copia local de exploit-db (`searchsploit`), sin conexión.
- Con `--cve` pregunta además a la base del NVD, que trae la puntuación oficial y dice si tu versión está dentro del rango afectado. Los que ya se han usado en ataques reales salen los primeros.
- Coincidir en versión no es ser vulnerable: verifica cada resultado a mano.

### 5. Prueba credenciales de fábrica

- Una lista corta por servicio, un intento por pareja. No es fuerza bruta.
- Un acceso solo cuenta si se confirma con una operación real, como un `SELECT 1`.

### 6. Explora la web

- Busca directorios y ficheros con `ffuf`, con las extensiones que encajan con ese servidor.
- Saca los dominios de certificados y redirecciones, y prueba subdominios.
- Vuelve a buscar dentro de cada subdominio confirmado.
- `--nikto`, `--cms-scan`, `--crawl` y `--nuclei` añaden escáneres más lentos. Vienen apagados y, si los pides, corren en segundo plano mientras sigue el resto. Puedes seguirlos con `tail -F <carpeta de resultados>/web/*.log`.

### 7. Reutiliza lo que descubre

- Un nombre que sale en un certificado sirve para el fuzzing web.
- Una contraseña encontrada en un servicio se prueba en los demás, con un solo intento por servicio.
- Cuando varios fallos de Active Directory encajan, dibuja el camino más corto como una lista de pasos para que los sigas tú.

Con todos los matices, en [fases](docs/es/fases.md).

## Qué mira en cada servicio

| Servicio | Qué comprueba |
|---|---|
| **SMB / RPC** | Sesión nula, carpetas legibles, usuarios y grupos, firma SMB. Busca secretos dentro de los ficheros que puede leer. |
| **LDAP** | Acceso anónimo, dominio, relaciones de confianza y cuota de equipos. |
| **Kerberos** | Confirma si es un controlador de dominio y qué usuarios existen, sin bloquear cuentas. |
| **Web / IIS** | Tecnologías, cortafuegos web, ficheros sensibles expuestos y cabeceras que faltan. |
| **FTP** | Acceso anónimo, listado y fallos conocidos de la versión. |
| **SSH** | Algoritmos débiles y fallos conocidos de la versión. |
| **WinRM, RDP, VNC, WMI** | Acceso con las cuentas por defecto. |
| **MSSQL, MySQL, PostgreSQL, Oracle** | Cuentas de fábrica y versión. |
| **Redis, Elasticsearch, CouchDB, Memcached** | Si dejan entrar sin contraseña. |
| **DNS** | Transferencia de zona y protección del correo. Con un dominio, también WHOIS, certificados públicos y DNS pasivo. |
| **SNMP** | Comunidades por defecto, información del sistema, otras redes del equipo y usuarios de SNMPv3. |
| **NFS / rsync** | Qué carpetas se comparten y con qué permisos. |
| **SMTP, IMAP, POP3** | Usuarios, reenvío abierto y correo sin cifrar. |
| **MongoDB, Cassandra, Docker, distccd, X11, git, CUPS, Finger, SIP, IPMI…** | Accesos sin autenticar y siguientes pasos. |

Qué lanza exactamente en cada uno, en [protocolos](docs/es/protocolos.md).

## Con una credencial

Si ya tienes un usuario, dáselo y lo prueba en todos los servicios. Con `--resume` no repite el escaneo:

```bash
sudo palantir 10.129.21.27 --resume -u usuario -p 'contraseña'
```

- **Donde entra, enumera más:** carpetas, usuarios, grupos, bases de datos y, en un dominio, permisos, delegaciones, certificados y objetos borrados.
- **Guarda los hashes** de las cuentas de dominio que se pueden crackear sin conexión, con el comando para hacerlo.
- **Lo nuevo se reaprovecha:** cada credencial que aparece se prueba en el resto, con límites para que no se convierta en un ataque de contraseñas.
- **¿Tienes un hash?** Usa `-H` en lugar de `-p`.
- **¿Varias parejas?** `--creds-file` lee un fichero con `usuario:contraseña` por línea.
- **¿Listas de usuarios y contraseñas?** `-U` y `-P` las cruzan. Eso puede bloquear cuentas; con listas grandes te avisa y pide confirmación.
- **¿Vas a compartir el informe?** `--hide-secrets` tapa la contraseña que diste. Las que encuentra palantir siguen a la vista.

## Flags

Las que más se usan. Todas, por temas, en [flags](docs/es/flags.md).

| Flag | Para qué |
|---|---|
| **Escaneo** | |
| `--top` | Solo los 1000 puertos más comunes. |
| `--port PUERTOS` | Cuando ya sabes qué puerto mirar. |
| `--no-aggressive` | Sin scripts `vuln` ni enumeración profunda. |
| `--stealth` | Más lento y menos ruidoso. |
| `--tunnel` | Escanea a través de un pivot sin perder puertos. |
| `--jobs N` | Varios objetivos a la vez. |
| **Web** | |
| `--vhost DOMINIO` | Busca subdominios de ese dominio. |
| `--vhost-names LISTA` | Comprueba directamente los que ya conoces. |
| `--profile quick\|medium\|big` | Tamaño de los diccionarios. Por defecto, `big`. |
| `--proxy URL` | Pasa el fuzzing por Burp u otro proxy. |
| **Credenciales** | |
| `-u` / `-p` / `-H` | Usuario, contraseña o hash. |
| `--default-creds` | Solo credenciales de fábrica, nada más. |
| `--spray CLAVE` | Prueba una contraseña en todos los usuarios descubiertos. Puede bloquear cuentas. |
| **SMB** | |
| `--loot MB` | Tamaño máximo de cada fichero que descarga. Por defecto, 2 MB. |
| `--no-loot` | No descarga nada de las carpetas SMB. |
| **Resultados** | |
| `--resume` | Retoma un escaneo anterior sin repetir lo que ya está hecho. |
| `-o CARPETA` | Dónde guardar los resultados. Por defecto, `~/htb`. |
| `--add-hosts` | Añade los dominios a `/etc/hosts` sin preguntar. |

## Recetas

| Quiero… | Comando |
|---|---|
| Un primer vistazo rápido | `sudo palantir 10.129.21.27 --top --no-udp` |
| Escanear sin tocar la web | `sudo palantir 10.129.21.27 --no-fuzz` |
| Una red entera, de 4 en 4 | `sudo palantir 10.129.21.0/24 --jobs 4` |
| Subdominios en un puerto concreto | `sudo palantir 10.129.21.27 --port 8080 --vhost ejemplo.htb` |
| Solo credenciales de fábrica | `sudo palantir 10.129.21.27 --default-creds` |
| Todos los escáneres web | `sudo palantir 10.129.21.27 --nikto --cms-scan --crawl --nuclei` |
| Lo mismo, de uno en uno, con un objetivo frágil | `sudo palantir 10.129.21.27 --nikto --nuclei --web-sequential` |
| Menos ruido y pasando por Burp | `sudo palantir 10.129.21.27 --stealth --proxy http://127.0.0.1:8080` |
| Comparar dos escaneos | `palantir --diff ANTERIOR NUEVO` |

## Túneles

`--tunnel` baja el ritmo para no saturar el pivot, que es lo que hace que se pierdan puertos. No crea el túnel: ese lo pones tú.

| Tu túnel | Cómo lanzarlo | UDP |
|---|---|---|
| **ligolo-ng** | `sudo palantir 172.16.119.7 --tunnel` | A veces |
| **sshuttle** | `sudo palantir 172.16.119.7 --tunnel` | Solo DNS |
| **chisel, `ssh -D`** (SOCKS) | `proxychains palantir 172.16.119.7 --tunnel` | Casi nunca |

- **Paciencia:** el barrido completo por ligolo-ng tarda unos 6 o 7 minutos por máquina. Con `--top` baja a uno.
- **De uno en uno:** no lo mezcles con `--jobs`, porque todos comparten el mismo túnel.

Más detalle, en [pivoting](docs/es/pivoting.md).

## Uso seguro en examen

| Cuándo | Qué |
|---|---|
| **Lo hace solo** | Escanear (también con los scripts `vuln` de `nmap` que solo detectan), enumerar en modo lectura, probar una lista corta de credenciales de fábrica, buscar exploits por versión y hacer fuzzing web. |
| **Solo si lo pides** | `--spray`, cruzar listas con `-U` y `-P`, `--nuclei`, `--lfi`, `--odat-brute`, `--nikto`, `--cms-scan`, `--crawl`, `--cve` y `--no-oscp-safe`. |
| **No lo hace por defecto** | Volcar credenciales tras un `(Pwn3d!)`, hacer DCSync de `krbtgt`, lanzar los NSE que explotan ni comprobar Zerologon: solo con `--no-oscp-safe`. |
| **Nunca lo hace** | Suplantar a un usuario, pedir certificados o volcar el dominio entero. Te deja el comando y decides tú. |

Cosas que conviene saber antes:

- **`--nuclei`:** algunas plantillas de la comunidad llegan a ejecutar la prueba de concepto. Revísalas o no lo uses.
- **`--lfi`:** es el único sondeo del crawl que manda un payload (`?param=/etc/passwd`). Sin él, los candidatos a LFI vistos en un `.js` solo se listan como NO comprobados, con el `curl` listo.
- **`--odat-brute`:** prueba la lista entera de cuentas por defecto de Oracle (`odat passwordguesser`). El descubrimiento del SID sí corre siempre; esto va aparte por ruido/tiempo.
- **Con una credencial de administrador** (`(Pwn3d!)` por SMB) no vuelca SAM, LSA ni la memoria de lsass, y tampoco replica `krbtgt`: deja el hallazgo y los comandos. Con `--no-oscp-safe` lo hace solo (nunca el dominio entero).
- **En tu propio equipo** puede ajustar `/etc/krb5.conf` (con copia de seguridad), añadir el DC a `/etc/hosts` y
  poner en hora el reloj, porque Kerberos lo necesita.

Los casos límite, uno a uno, están en [examen](docs/es/examen.md). Comprueba siempre las normas vigentes.

## Requisitos

Python 3.10 o superior y `nmap`. Lo demás es opcional: si falta, esa parte se salta y el informe lo dice.

| Para… | Herramientas |
|---|---|
| **Windows y Active Directory** | `netexec`, `smbclient`, `rpcclient`, `enum4linux-ng`, `impacket`, `ldapsearch`, `kerbrute`, `certipy`, `adidnsdump` |
| **Web** | `ffuf` con `seclists`, `whatweb`, `wafw00f` |
| **Escáneres web opcionales** | `nikto`, `wpscan`, `joomscan`, `droopescan`, `katana`, `nuclei` |
| **Exploits** | `searchsploit` (paquete `exploitdb`) |
| **Red y DNS** | `dig`, `whois`, `showmount`, `snmpwalk`, `onesixtyone`, `crt.sh` |
| **Bases de datos** | Los clientes `mysql`, `psql`, `redis-cli` y `odat` |

En Kali, casi todo viene de serie. Para ver qué te falta, sin escanear nada:

```bash
palantir --check-tools
```

Cómo instalar las que no están en `apt`, en [requisitos](docs/es/requisitos.md).

## Trucos

- **Tus opciones de siempre:** escríbelas en `~/.palantirrc` y se aplican solas. Un valor puesto en la línea de comandos manda sobre el del fichero.
- **No pises un escaneo:** si la carpeta ya tiene resultados y olvidas `--resume`, te pregunta antes de sobrescribirlo. Sin terminal o con `--jobs` solo avisa y sigue.
- **Después de entrar:** `--winpeas` y `--linpeas` leen un volcado que ya tengas guardado y se quedan con lo importante, sin conectarse a nada.
- **¿Parece colgado?** `-v` enseña cada comando y su salida en directo.
- **¿Funciona todo?** `--selftest` ejecuta sus propias pruebas sin tocar la red.

## Documentación

| Página | Qué encontrarás |
|---|---|
| [Fases](docs/es/fases.md) | Qué hace en cada paso y en qué orden. |
| [Protocolos](docs/es/protocolos.md) | Qué comprueba en cada servicio. |
| [Flags y ejemplos](docs/es/flags.md) | Todas las opciones, por temas. |
| [Pivoting](docs/es/pivoting.md) | Túneles, sigilo y varios objetivos. |
| [Requisitos](docs/es/requisitos.md) | Herramientas opcionales y cómo instalarlas. |
| [Examen](docs/es/examen.md) | Qué hace solo y qué no. |
| [Notas](docs/es/notas.md) | Configuración, `--resume` y detalles de funcionamiento. |

## Contribuir

En [CONTRIBUTING.md](CONTRIBUTING.md) tienes la estructura del código y cómo añadir un protocolo. Los cambios de cada versión, en [CHANGELOG.md](CHANGELOG.md).

## Licencia

[MIT](LICENSE).
