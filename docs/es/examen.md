# Uso seguro en examen

[← Volver al README](../../README.es.md)

Por defecto `palantir` es pura enumeración — nmap/ffuf/footprinting/credenciales por defecto — **nada se auto-explota**, así que no choca con políticas de examen que prohíben la explotación automatizada (la que descarta Nessus/OpenVAS/`autopwn` de Metasploit/sqlmap, ninguno de los cuales usa o envuelve esta herramienta).

Los flags a revisar dos veces antes de un examen son **`--nuclei`**, **`--lfi`** y **`--odat-brute`** — los tres opt-in, apagados por defecto:

- **`--nuclei`**: algunas plantillas de la comunidad no solo detectan, llegan a ejecutar el PoC completo — revisa qué plantillas correrían antes de usarlo en examen, o sáltatelo del todo. palantir deja fuera sus plantillas de DoS, fuzzing, fuerza bruta y contraseñas por defecto, y lanza `nikto` sin la prueba de contraseñas por defecto ni la de PUT/DELETE; ambas quedan como comando para que decidas tú. Sus plantillas OAST contactan con los servidores `interactsh` de ProjectDiscovery: a mano, `-ni` las quita.
- **`--lfi`**: es el ÚNICO sondeo del crawl que manda un payload de explotación al objetivo (`?param=/etc/passwd` y, si confirma, lectura de `php.ini` por `php://filter`). **Por defecto, SIN `--lfi`, ese payload no se envía**: los parámetros candidatos vistos en un `.js` salen listados como "NO comprobado" con el `curl` listo para que decidas tú. Con `--lfi`, la confirmación pasa a ser activa.
- **`--odat-brute`**: prueba la lista entera de cuentas/contraseñas por defecto de Oracle (~550 por SID) con `odat passwordguesser`. Son credenciales de fábrica — mismo criterio que el resto de la Fase 5c (ver abajo) — pero mucho más ruidoso, así que va aparte. El **descubrimiento del SID** (`odat sidguesser`) sí corre siempre; sin `--odat-brute` el `passwordguesser` queda como comando sugerido, marcado como NO probado.

El volcado automático de SAM/LSA tras un `(Pwn3d!)` confirmado (fase 5d) tampoco es "explotación automatizada": no explota ninguna vulnerabilidad, solo usa una credencial de admin **que tú ya aportaste** para leer secretos que esa misma cuenta ya puede ver — la misma técnica que lanzar `secretsdump.py`/crackmapexec a mano, material estándar de movimiento lateral.

**`certipy find`** (fase 5d, AD CS) es igual de pasivo: solo enumera por LDAP con una credencial ya validada, no escribe nada. **noPac** (fase 5d, SMB) tampoco explota nada: solo compara el tamaño de dos TGTs para CONFIRMAR si el DC es vulnerable (CVE-2021-42278/42287), sin impersonar a nadie nunca — explotarlo de verdad (`noPac.py --impersonate`) se queda como sugerencia manual.

**Derechos DCSync** (`secretsdump.py -just-dc-user krbtgt`, fase 5d) es un caso límite deliberado: a diferencia de `certipy find`/noPac, SÍ extrae un secreto real (el hash de krbtgt) — pero solo ESE, nunca un volcado completo de NTDS, que es exactamente la línea que palantir ya traza en otros sitios (el volcado SAM/LSA tras un Pwn3d!, LAPS): usar una credencial **que tú ya aportaste** para leer UN secreto que esa misma cuenta ya puede ver, no para vaciar todo el dominio.

Lo que SÍ es una escalada activa — pedir (`certipy req`) o fabricar (`certipy shadow`) un certificado tras encontrar una plantilla ESC1-8, impersonar de verdad con `noPac.py`, o un volcado completo de NTDS (`secretsdump.py -just-dc`) tras un DCSync confirmado — palantir **nunca** lo lanza solo: siempre queda como sugerencia manual con el comando listo, para que decidas tú cuándo dar ese paso (mismo criterio que el volcado de NTDS, ver [CHANGELOG.md](../../CHANGELOG.md)).

**Escribir `/etc/krb5.conf`** (el fallback automático a Kerberos tras `STATUS_NOT_SUPPORTED`, fase 5d) y **sincronizar el reloj** con `ntpdate` (Kerberos, fase 5) son el único par de excepciones a "nada corre sin que tú lo decidas": ambos tocan la configuración local de **tu propia máquina atacante**, no el objetivo, solo corren sin preguntar cuando `sudo` ya está en caché (nunca piden contraseña), y existen solo para dejar que una credencial **que tú ya aportaste** autentique como está configurada de verdad (Kerberos en vez de NTLM) — no es distinto en naturaleza de que palantir elija qué flag pasarle a `nxc`.

El contenido existente de `/etc/krb5.conf` siempre se respalda primero, nunca se descarta en silencio. Lo que sigue sin automatizarse nunca es lo que TÚ haces una vez Kerberos autentica: el resto del footprinting de la fase 5d para esa credencial cambia solo a `-k`, pero pedir un certificado, fabricar un ticket o volcar NTDS se queda manual exactamente como arriba.

Los **💡 consejos** del cuadro Quick Wins (qué enfoque seguir para una categoría de hallazgo — AXFR, Zerologon, shares escribibles…) son igual de pasivos que todo lo anterior: texto plano que explica el razonamiento, nunca un comando nuevo ni una sugerencia que palantir no estuviera ya haciendo a mano — pensado específicamente para que palantir siga siendo usable en el examen OSCP sin que nada cruce a "explotación automatizada".
