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
- **No explota nada por su cuenta:** el siguiente paso te lo deja escrito, listo para copiar.
- **Un solo fichero en Python**, sin dependencias. Solo necesita `nmap`; el resto de herramientas las usa si las tienes.

![Informe HTML de palantir: barra lateral, tarjetas de resumen y Quick wins con el comando listo para copiar](img/report-overview.png)

<sub>Todas las capturas usan datos inventados.</sub>

## Índice

[Empezar](#empezar) · [Cómo se ve](#cómo-se-ve) · [Qué hace](#qué-hace) · [Flags del día a día](#flags-del-día-a-día) · [Túneles](#túneles) · [Uso seguro en examen](#uso-seguro-en-examen) · [Documentación](#documentación)

## Empezar

Instálalo:

```bash
pipx install git+https://github.com/salitress/palantir
```

Lánzalo contra tu objetivo:

```bash
sudo palantir 10.129.21.27
```

Con eso ya hace el recon completo. Los resultados quedan en `~/htb/<ip>/`.

- **¿Te faltan herramientas?** Añade `--install-missing` y las instala.
- **¿Sin `sudo`?** También funciona, pero más lento y sin UDP.

## Cómo se ve

### En la consola

Al terminar, te resume lo más útil y te dice por dónde empezar.

![Consola: cuadro Quick wins y resumen final del objetivo](img/console-summary.png)

### Cada protocolo, en su sitio

Hallazgos arriba, luego lo que se lanzó y su salida, y al final los siguientes pasos.

![Sección SMB del informe: hallazgos, comando lanzado, salida y siguientes pasos](img/report-protocol.png)

### En el móvil

El índice se convierte en un menú y las tarjetas se recolocan.

<p align="center"><img src="img/report-mobile.png" width="560" alt="El informe en el móvil, con el menú cerrado y abierto"></p>

### Qué ficheros deja

| Fichero | Para qué |
|---|---|
| `report.html` | El informe de las capturas. Se va llenando mientras el fuzzing sigue en marcha. |
| `report.md` | Lo mismo en Markdown, para tus notas o el writeup. |
| `findings.json` | Todo en JSON, para procesarlo o comparar dos escaneos con `--diff`. |

## Qué hace

| Paso | Qué obtienes |
|---|---|
| **1. Puertos y servicios** | Barrido completo con `nmap`, versiones, scripts de comprobación (también los `vuln`) y UDP. |
| **2. Enumeración por protocolo** | SMB, LDAP, Kerberos, web, bases de datos, DNS, SNMP, NFS y más, solo con lectura y credenciales por defecto. |
| **3. Exploits y CVE** | `searchsploit` sin conexión y, si lo pides con `--cve`, la base del NVD. |
| **4. Credenciales** | Prueba las de fábrica y reutiliza las que tú aportes en todos los servicios. |
| **5. Web** | Directorios, ficheros y subdominios con `ffuf`. |
| **6. Informe** | Hallazgos por severidad, con su confianza y lo que **no** se pudo comprobar. |

El detalle está en [fases](docs/es/fases.md) y en [protocolos](docs/es/protocolos.md).

## Flags del día a día

| Flag | Para qué |
|---|---|
| `--top` | Solo los 1000 puertos más comunes. Un primer vistazo rápido. |
| `--port PUERTOS` | Cuando ya sabes qué puerto mirar. |
| `--resume` | Retoma un escaneo anterior sin repetir lo que ya está hecho. |
| `-u USUARIO -p CLAVE` | Reutiliza una credencial en todos los servicios (`-H` para un hash). |
| `--vhost DOMINIO` | Busca subdominios de ese dominio. |
| `--tunnel` | Escanea a través de un pivot sin perder puertos. |
| `--no-aggressive` | Sin los scripts `vuln` ni la enumeración profunda: más rápido y silencioso. |
| `--stealth` | Más lento y menos ruidoso. |
| `--jobs N` | Varios objetivos a la vez. |

La tabla completa y más ejemplos, en [flags](docs/es/flags.md).

## Túneles

Con ligolo-ng o sshuttle, lánzalo normal y añade `--tunnel`:

```bash
sudo palantir 172.16.119.7 --tunnel
```

Con un túnel SOCKS (chisel, `ssh -D`), ponle `proxychains` delante:

```bash
proxychains palantir 172.16.119.7 --tunnel
```

Qué funciona con cada tipo de túnel y cuánto tarda, en [pivoting](docs/es/pivoting.md).

## Uso seguro en examen

- **Enumera, no explota.** Por defecto no lanza ningún exploit.
- **Los pasos activos son tuyos.** Los deja como comandos para copiar y nunca los ejecuta solo.
- **Ojo con `--nuclei`.** Viene apagado: algunas plantillas de la comunidad llegan a ejecutar la prueba de concepto.
- **Con una credencial de administrador que tú aportes**, sí lee secretos que esa cuenta ya puede ver.

Antes de un examen, lee los [casos límite, uno a uno](docs/es/examen.md) y comprueba las normas vigentes.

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
