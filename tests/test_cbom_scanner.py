"""Suite de pruebas unitarias e integración para CBOM Scanner Prototipo."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from cbom_scanner.cbom_serializer import generar_cbom
from cbom_scanner.detectors import escanear
from cbom_scanner.detectors.certificates import detectar as detectar_certs
from cbom_scanner.detectors.configs import detectar as detectar_configs
from cbom_scanner.detectors.source_code import _analizar_go, _analizar_js_ts, _analizar_python, _mapear_java
from cbom_scanner.diff import comparar_con_anterior, evaluar_puerta_ci
from cbom_scanner.models import Fuente, Hallazgo, Proposito
from cbom_scanner.report import generar_informe
from cbom_scanner.risk_engine import clasificar, evaluar
from cbom_scanner.triage import aplicar_veredictos_llm, cargar_veredictos_jsonl, triar


class TestCbomScanner(unittest.TestCase):
    def test_triage_windows_paths_and_node_modules_drop(self):
        h_test = Hallazgo(
            fuente=Fuente.CODIGO, archivo=r"tests\test_crypto.py", linea=10,
            nombre="RSA-2048", familia="rsa", confianza=1.0,
        )
        h_nm = Hallazgo(
            fuente=Fuente.CODIGO, archivo=r"web\node_modules\pkg\index.js", linea=5,
            nombre="MD5", familia="md5", confianza=1.0,
        )
        res = triar([h_test, h_nm])
        self.assertEqual(len(res), 1)
        self.assertAlmostEqual(res[0].confianza, 0.4)

    def test_python_ast_no_false_positives_on_local_calls(self):
        codigo = (
            "def encrypt(x): return x\n"
            "def sign(x): return x\n"
            "def encode(x): return x\n"
            "def new(x): return x\n"
            "encrypt('a'); sign('b'); encode('c'); new('d')\n"
            "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
            "c = AESGCM(b'0'*32)\n"
        )
        hallazgos = _analizar_python(codigo, "app/mod.py")
        nombres = [h.nombre for h in hallazgos]
        self.assertEqual(nombres, ["AES-GCM"])

    def test_java_desede_detection(self):
        res = _mapear_java("DESede/CBC/PKCS5Padding")
        self.assertIsNotNone(res)
        self.assertEqual(res["familia"], "3des")

    def test_pkcs8_der_private_key(self):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        der = key.private_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "llave.p8"
            p.write_bytes(der)
            hallazgos = detectar_certs(Path(tmp))
            self.assertEqual(len(hallazgos), 1)
            self.assertEqual(hallazgos[0].familia, "rsa")
            self.assertEqual(hallazgos[0].detalles.get("bits"), 2048)
            self.assertIn("RSA-2048", hallazgos[0].nombre)

    def test_configs_ignore_comments_and_label_sslv2(self):
        with tempfile.TemporaryDirectory() as tmp:
            nginx = Path(tmp) / "nginx.conf"
            nginx.write_text(
                "# ssl_protocols TLSv1.0;\n"
                "ssl_protocols SSLv2 TLSv1.3;\n",
                encoding="utf-8",
            )
            hallazgos = detectar_configs(Path(tmp))
            nombres = [h.nombre for h in hallazgos]
            self.assertEqual(len(hallazgos), 2)
            self.assertIn("Protocolo SSL (SSLv2) — roto", nombres)
            self.assertIn("Protocolo TLS 1.3 (nginx)", nombres)

    def test_risk_engine_rsa1024_and_hndl(self):
        h_1024 = clasificar(Hallazgo(
            fuente=Fuente.CERTIFICADO, archivo="certs/old.key", linea=1,
            nombre="Llave privada RSA-1024", familia="rsa", detalles={"bits": 1024},
        ))
        self.assertEqual(h_1024.riesgo, "CRITICO")
        self.assertEqual(h_1024.plazo, "inmediato")
        self.assertIn("de inmediato", h_1024.recomendacion.lower())

        h_firma = clasificar(Hallazgo(
            fuente=Fuente.CODIGO, archivo="app/s.py", linea=1,
            nombre="RSA-2048", familia="rsa", detalles={"bits": 2048},
            proposito=Proposito.FIRMA,
        ))
        self.assertEqual(h_firma.riesgo, "ALTO")
        self.assertFalse(h_firma.hndl)

        h_kex = clasificar(Hallazgo(
            fuente=Fuente.CODIGO, archivo="app/k.py", linea=1,
            nombre="X25519", familia="ecc",
            proposito=Proposito.INTERCAMBIO_LLAVES,
        ))
        self.assertEqual(h_kex.riesgo, "ALTO")
        self.assertTrue(h_kex.hndl)

    def test_end_to_end_ejemplo_proyecto(self):
        ejemplo = ROOT / "ejemplo_proyecto"
        hallazgos = evaluar(triar(escanear(ejemplo)))
        self.assertGreater(len(hallazgos), 20)
        # Todas las rutas deben estar normalizadas con '/'
        for h in hallazgos:
            self.assertNotIn("\\", h.archivo)
        bom_str = generar_cbom(hallazgos, "Ejemplo Test", str(ejemplo))
        bom = json.loads(bom_str)
        self.assertEqual(bom["bomFormat"], "CycloneDX")
        self.assertEqual(bom["specVersion"], "1.6")
        html, md = generar_informe(hallazgos, "Ejemplo Test", str(ejemplo))
        self.assertIn("Informe CBOM", html)
        self.assertIn("# Informe CBOM", md)

    def test_terraform_deep_analysis(self):
        tf = (
            'resource "aws_acm_certificate" "c" {\n'
            '  key_algorithm = "EC_prime256v1"\n'
            '}\n'
            'resource "aws_lb_listener" "https" {\n'
            '  ssl_policy = "ELBSecurityPolicy-2016-08"\n'
            '}\n'
            'resource "aws_db_instance" "db" {\n'
            '  storage_encrypted = false\n'
            '}\n'
            'resource "google_kms_crypto_key" "k" {\n'
            '  algorithm = "RSA_SIGN_PKCS1_2048_SHA256"\n'
            '}\n'
        )
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "main.tf").write_text(tf, encoding="utf-8")
            hallazgos = evaluar(triar(detectar_configs(Path(tmp))))
            familias = {h.familia for h in hallazgos}
            self.assertTrue({"ecc", "protocolo_tls", "sin_cifrar", "rsa"}.issubset(familias))
            criticos = [h for h in hallazgos if h.riesgo == "CRITICO"]
            self.assertGreaterEqual(len(criticos), 2)  # TLS 1.0 policy + storage_encrypted=false

    def test_go_and_js_structural_detectors_ignore_comments(self):
        go_code = (
            "// rsa.GenerateKey(rand.Reader, 1024)\n"
            '/* "crypto/md5" */\n'
            'import "crypto/mlkem"\n'
            "key, _ := rsa.GenerateKey(rand.Reader, 2048)\n"
            "cfg := &tls.Config{MinVersion: tls.VersionTLS10, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}\n"
        )
        go_h = _analizar_go(go_code, "pkg/net.go")
        go_fams = {h.familia for h in go_h}
        self.assertNotIn("md5", go_fams)
        self.assertIn("rsa", go_fams)
        self.assertIn("protocolo_tls", go_fams)
        self.assertIn("pqc_mlkem", go_fams)

        js_code = (
            "// crypto.createHash('md5')\n"
            "const h = crypto.createHash('sha1');\n"
            "tls.DEFAULT_MIN_VERSION = 'TLSv1.0';\n"
            "crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\n"
            "jwt.sign(payload, key, { algorithm: 'RS256' });\n"
        )
        js_h = _analizar_js_ts(js_code, "src/auth.ts")
        js_fams = {h.familia for h in js_h}
        self.assertNotIn("md5", js_fams)
        self.assertTrue({"sha1", "protocolo_tls", "rsa", "jwt"}.issubset(js_fams))

    def test_delta_comparison_and_ci_gate(self):
        h1 = clasificar(Hallazgo(
            fuente=Fuente.CODIGO, archivo="app/a.py", linea=1,
            nombre="MD5 (hashlib)", familia="md5", proposito=Proposito.HASH,
        ))
        h2 = clasificar(Hallazgo(
            fuente=Fuente.CODIGO, archivo="app/b.py", linea=2,
            nombre="RSA-2048", familia="rsa", detalles={"bits": 2048}, proposito=Proposito.FIRMA,
        ))
        h3 = clasificar(Hallazgo(
            fuente=Fuente.CODIGO, archivo="app/c.py", linea=3,
            nombre="SHA-1 (hashlib)", familia="sha1", proposito=Proposito.HASH,
        ))
        with tempfile.TemporaryDirectory() as tmp:
            bom_ant = Path(tmp) / "bom_old.json"
            bom_ant.write_text(generar_cbom([h1, h2], "Proj", tmp), encoding="utf-8")

            # Escaneo nuevo: se resolvió h1 (MD5), sigue h2 (RSA-2048), entra h3 (SHA-1 CRITICO)
            delta = comparar_con_anterior([h2, h3], bom_ant)
            self.assertEqual(len(delta.nuevos), 1)
            self.assertEqual(delta.nuevos[0].nombre, "SHA-1 (hashlib)")
            self.assertEqual(len(delta.resueltos), 1)
            self.assertEqual(delta.resueltos[0].nombre, "MD5 (hashlib)")
            self.assertEqual(delta.sin_cambios, 1)

            # CI con delta debe fallar por el nuevo CRITICO (h3)
            self.assertEqual(len(evaluar_puerta_ci([h2, h3], umbral="CRITICO", delta=delta)), 1)
            # Sin h3, no hay CRITICO nuevos -> CI pasa
            delta_ok = comparar_con_anterior([h2], bom_ant)
            self.assertEqual(len(evaluar_puerta_ci([h2], umbral="CRITICO", delta=delta_ok)), 0)

    def test_llm_triage_application_and_sbom_linking(self):
        h_fp = clasificar(Hallazgo(
            fuente=Fuente.CODIGO, archivo="docs/notas.js", linea=1,
            nombre="RSA", familia="rsa",
        ))
        h_lib = clasificar(Hallazgo(
            fuente=Fuente.DEPENDENCIA, archivo="requirements.txt", linea=0,
            nombre="Cryptography (pyca) — binding OpenSSL 44.0.3", familia="lib",
            detalles={"dependencia": "cryptography", "version": "44.0.3"},
        ))
        with tempfile.TemporaryDirectory() as tmp:
            veredictos_path = Path(tmp) / "veredictos.jsonl"
            veredictos_path.write_text(
                json.dumps({
                    "id": 0, "es_criptografia_real": False,
                    "proposito": "desconocido", "nota": "Mención documental, no es código activo.",
                }) + "\n",
                encoding="utf-8",
            )
            hallazgos = [h_fp, h_lib]
            aplicados = aplicar_veredictos_llm(hallazgos, cargar_veredictos_jsonl(veredictos_path))
            self.assertEqual(aplicados, 1)
            self.assertEqual(h_fp.riesgo, "INFO")
            self.assertFalse(h_fp.es_criptografia_real)
            self.assertIn("documental", h_fp.nota_llm)

            sbom_path = Path(tmp) / "sbom.json"
            sbom_path.write_text(json.dumps({
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "components": [
                    {"type": "library", "name": "cryptography", "version": "44.0.3",
                     "bom-ref": "pkg:pypi/cryptography@44.0.3", "purl": "pkg:pypi/cryptography@44.0.3"}
                ],
            }), encoding="utf-8")
            bom = json.loads(generar_cbom(hallazgos, "ProjSBOM", tmp, sbom_path=sbom_path))
            lib_comp = next(c for c in bom["components"] if c["type"] == "library")
            props = {p["name"]: p["value"] for p in lib_comp["properties"]}
            self.assertEqual(props.get("cbom:sbom_purl"), "pkg:pypi/cryptography@44.0.3")
            self.assertTrue(bom["metadata"]["component"].get("externalReferences"))

    def test_web_app_health_and_zip_scan(self):
        import io
        import threading
        import urllib.request
        import zipfile
        from web_app import _extraer_zip_seguro, crear_servidor
        from cbom_scanner.detectors.live_tls import _normalizar_destino

        self.assertEqual(_normalizar_destino("example.com"), ("example.com", 443))
        self.assertEqual(_normalizar_destino("https://api.example.com:8443/v1"), ("api.example.com", 8443))

        # Verificar protección contra Zip Slip
        buf_malo = io.BytesIO()
        with zipfile.ZipFile(buf_malo, "w") as zf:
            zf.writestr("../escape.txt", "malicioso")
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                _extraer_zip_seguro(buf_malo.getvalue(), Path(tmp))

        # Probar servidor web en puerto efímero
        buf_ok = io.BytesIO()
        with zipfile.ZipFile(buf_ok, "w") as zf:
            zf.writestr("app/demo.py", "import hashlib\nhashlib.md5(b'x')\n")

        with tempfile.TemporaryDirectory() as tmp:
            srv = crear_servidor("127.0.0.1", 0, dir_escaneos=Path(tmp))
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/health", timeout=5) as r:
                    srv_hdr = r.headers.get("Server", "")
                    health = json.loads(r.read().decode("utf-8"))
                self.assertEqual(health["status"], "ok")
                self.assertEqual(health["producto"], "VigiaQ")
                # Regla 6: no filtrar versión de Python ni BaseHTTP
                self.assertNotIn("Python", srv_hdr)
                self.assertNotIn("BaseHTTP", srv_hdr)

                # Regla 6: error mudo sin detalles internos ni rutas
                req_mal = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/scan-git",
                    data=b"{json_roto", method="POST",
                    headers={"Content-Type": "application/json"},
                )
                import urllib.error as _ue
                with self.assertRaises(_ue.HTTPError) as c_mal:
                    urllib.request.urlopen(req_mal, timeout=5)
                cuerpo_err = c_mal.exception.read().decode("utf-8")
                self.assertNotIn("Expecting", cuerpo_err)
                self.assertNotIn("Traceback", cuerpo_err)

                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/scan-zip?proyecto=ZipTest",
                    data=buf_ok.getvalue(),
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=10) as r:
                    res = json.loads(r.read().decode("utf-8"))
                self.assertEqual(res["total"], 1)
                self.assertEqual(res["por_nivel"].get("CRITICO"), 1)

                with urllib.request.urlopen(f"http://127.0.0.1:{port}{res['descargas']['json']}", timeout=5) as r:
                    bom = json.loads(r.read().decode("utf-8"))
                self.assertEqual(bom["specVersion"], "1.6")
            finally:
                srv.shutdown()
                srv.server_close()

    def test_web_app_auth_scrypt_bearer_cookie_and_rate_limit(self):
        import io
        import threading
        import urllib.error
        import urllib.request
        import zipfile
        from web_app import GestorAuth, crear_servidor, generar_hash_clave, verificar_hash_clave

        h_pass = generar_hash_clave("ClaveMuySegura2026!")
        self.assertTrue(h_pass.startswith("scrypt:"))
        self.assertNotIn("$", h_pass)
        self.assertTrue(verificar_hash_clave("ClaveMuySegura2026!", h_pass))
        self.assertFalse(verificar_hash_clave("otra", h_pass))

        auth = GestorAuth(
            usuario="admin",
            clave_o_hash=h_pass,
            api_token="tok_secreto_123",
            secreto_sesion="sec_sesion_123",
        )
        buf_ok = io.BytesIO()
        with zipfile.ZipFile(buf_ok, "w") as zf:
            zf.writestr("app/a.py", "import hashlib\nhashlib.md5(b'1')\n")

        with tempfile.TemporaryDirectory() as tmp:
            srv = crear_servidor("127.0.0.1", 0, dir_escaneos=Path(tmp), auth=auth)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                # 1. Sin auth -> 401
                req_noauth = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/scan-zip?proyecto=NoAuth",
                    data=buf_ok.getvalue(), method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(req_noauth, timeout=5)
                self.assertEqual(ctx.exception.code, 401)

                # 2. Con Bearer token -> 200
                req_bearer = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/scan-zip?proyecto=BearerOk",
                    data=buf_ok.getvalue(), method="POST",
                    headers={"Authorization": "Bearer tok_secreto_123"},
                )
                with urllib.request.urlopen(req_bearer, timeout=10) as r:
                    self.assertEqual(r.status, 200)

                # 3. Login correcto -> recibe cookie HttpOnly + SameSite=Strict
                req_login = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/login",
                    data=json.dumps({"usuario": "admin", "clave": "ClaveMuySegura2026!"}).encode("utf-8"),
                    method="POST", headers={"Content-Type": "application/json"},
                )
                with urllib.request.urlopen(req_login, timeout=5) as r:
                    cookie_hdr = r.headers.get("Set-Cookie", "")
                self.assertIn("HttpOnly", cookie_hdr)
                self.assertIn("SameSite=Strict", cookie_hdr)

                # 4. 5 intentos fallidos -> 6to devuelve 429 Too Many Requests
                for _ in range(5):
                    req_bad = urllib.request.Request(
                        f"http://127.0.0.1:{port}/api/login",
                        data=json.dumps({"usuario": "admin", "clave": "mal"}).encode("utf-8"),
                        method="POST", headers={"Content-Type": "application/json"},
                    )
                    with self.assertRaises(urllib.error.HTTPError) as c_bad:
                        urllib.request.urlopen(req_bad, timeout=5)
                    self.assertEqual(c_bad.exception.code, 401)

                req_blocked = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/login",
                    data=json.dumps({"usuario": "admin", "clave": "ClaveMuySegura2026!"}).encode("utf-8"),
                    method="POST", headers={"Content-Type": "application/json"},
                )
                with self.assertRaises(urllib.error.HTTPError) as c_429:
                    urllib.request.urlopen(req_blocked, timeout=5)
                self.assertEqual(c_429.exception.code, 429)
            finally:
                srv.shutdown()
                srv.server_close()

    def test_secrets_detector_and_strict_redaction(self):
        aws_key = "AKIA" + "IOSFODNN7REALKEY"
        db_pass = "Sup3rSecr3tDbPass99"
        slack_url = "https://hooks.slack.com/services/T00001/B00002/XyZ987654321AbCd"
        env_text = (
            f"AWS_ACCESS_KEY_ID={aws_key}\n"
            f"DATABASE_URL=postgres://admin:{db_pass}@db.prod.local:5432/app\n"
            f"ALERT_WEBHOOK={slack_url}\n"
            "DB_PASSWORD=changeme_placeholder\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / ".env").write_text(env_text, encoding="utf-8")
            hallazgos = evaluar(triar(escanear(Path(tmp))))
            secretos = [h for h in hallazgos if h.familia == "secreto_expuesto"]
            self.assertGreaterEqual(len(secretos), 3)
            self.assertTrue(all(h.riesgo == "CRITICO" for h in secretos))

            bom_str = generar_cbom(hallazgos, "SecretTest", tmp)
            html, md = generar_informe(hallazgos, "SecretTest", tmp)
            # Garantizar que NINGÚN secreto crudo se filtre en salidas
            for salida in (bom_str, html, md, *[h.snippet for h in secretos]):
                self.assertNotIn(aws_key, salida)
                self.assertNotIn(db_pass, salida)
                self.assertNotIn(slack_url, salida)

            # Verificar mejoras v0.4.2 (AST Python + feedback real CDA La Plata):
            # 1) f-string URI NO debe dar falso positivo
            # 2) secrets.token_hex(32) y os.getenv("JWT_SECRET") sin fallback NO deben dar falso positivo
            # 3) os.getenv("JWT_SECRET", "clave_fija_en_fallback") SÍ debe disparar CRÍTICO
            # 4) print("Conectándose a DB_URL...") (texto plano) NO debe dar falso positivo
            # 5) print(f"Conectando a {DB_URL}") y print(DB_URL) SÍ deben disparar fuga en logs
            py_code = (
                'import os, secrets\n'
                'url = f"postgresql://{self.POSTGRES_USER}:{self.POSTGRES_PASSWORD}@db:5432/app"\n'
                'self.JWT_SECRET = secrets.token_hex(32)\n'
                'JWT_SECRET = os.getenv("JWT_SECRET")\n'
                'API_SECRET = os.getenv("API_SECRET", "ClaveFallbackReal99")\n'
                'users = [{"user": "admin", "password": "MiClaveLiteral2026"}]\n'
                'print("Conectándose a la base de datos configurada en DB_URL...")\n'
                'print(f"Conectando a {DB_URL}")\n'
            )
            (Path(tmp) / "seed.py").write_text(py_code, encoding="utf-8")
            h_py = evaluar(triar(escanear(Path(tmp) / "seed.py")))
            nombres_py = [h.nombre for h in h_py]
            self.assertFalse(any("URI de conexión" in n for n in nombres_py))
            # Solo 1 secreto en config (API_SECRET con fallback literal), NO token_hex ni os.getenv sin fallback
            cfg_secs = [h for h in h_py if "texto plano en configuración" in h.nombre]
            self.assertEqual(len(cfg_secs), 1)
            self.assertEqual(cfg_secs[0].detalles.get("variable"), "API_SECRET")
            self.assertTrue(any("diccionario/objeto" in n for n in nombres_py))
            # Solo 1 fuga en logs (el f-string), NO el print de texto estático
            log_hits = [h for h in h_py if "fuga de credencial en logs" in h.nombre]
            self.assertEqual(len(log_hits), 1)
            self.assertEqual(log_hits[0].linea, 8)
            for h in h_py:
                self.assertNotIn("MiClaveLiteral2026", h.snippet)
                self.assertNotIn("ClaveFallbackReal99", h.snippet)

    def test_exposure_detector_docker_and_sshd(self):
        compose = (
            "services:\n"
            "  app:\n"
            "    privileged: true\n"
            "    volumes:\n"
            "      - /var/run/docker.sock:/var/run/docker.sock\n"
            "    ports:\n"
            '      - "5432:5432"\n'
            '      - "127.0.0.1:6379:6379"\n'
        )
        dockerfile_root = "FROM python:3.12-slim\nCMD ['python', 'app.py']\n"
        dockerfile_ok = "FROM python:3.12-slim\nUSER vigiaq\nCMD ['python', 'app.py']\n"
        sshd = "PermitRootLogin yes\nPasswordAuthentication yes\n"

        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "docker-compose.yml").write_text(compose, encoding="utf-8")
            (Path(tmp) / "Dockerfile").write_text(dockerfile_root, encoding="utf-8")
            (Path(tmp) / "Dockerfile.safe").write_text(dockerfile_ok, encoding="utf-8")
            (Path(tmp) / "sshd_config").write_text(sshd, encoding="utf-8")

            hallazgos = evaluar(triar(escanear(Path(tmp))))
            nombres = [h.nombre for h in hallazgos]
            self.assertTrue(any("docker.sock" in n for n in nombres))
            self.assertTrue(any("privileged: true" in n for n in nombres))
            self.assertTrue(any("5432" in n for n in nombres))
            self.assertFalse(any("6379" in n for n in nombres))  # 127.0.0.1 no debe alertar
            self.assertEqual(sum(1 for n in nombres if "Dockerfile ejecuta" in n), 1)
            self.assertTrue(any("PermitRootLogin" in n for n in nombres))
            self.assertTrue(any("PasswordAuthentication" in n for n in nombres))

    def test_llm_pool_failover_and_token_budget(self):
        from cbom_scanner.llmpool import PerfilLLM, PoolLLM, construir_cadena_llm
        from cbom_scanner.triage import triar_con_llm_detallado

        cadena = construir_cadena_llm(env={
            "GEMINI_API_KEY": "g_key",
            "OPENAI_API_KEY": "o_key",
            "OLLAMA_MODEL": "qwen2.5:7b",
        })
        self.assertEqual([p.nombre for p in cadena], ["gemini", "openai", "ollama"])

        cadena_ollama = construir_cadena_llm(
            proveedor="ollama",
            env={"GEMINI_API_KEY": "g_key", "OLLAMA_MODEL": "qwen2.5:7b"},
        )
        self.assertEqual(cadena_ollama[0].nombre, "ollama")

        # Simular fallo del proveedor 1 (gemini) -> failover automático al proveedor 2 (ollama)
        def invocador_mock(perfil: PerfilLLM, prompt: str) -> str:
            if perfil.nombre == "gemini":
                raise RuntimeError("HTTP 429 quota exceeded")
            return json.dumps([
                {"id": 0, "es_criptografia_real": False, "proposito": "desconocido", "nota": "Falso positivo en docs"}
            ])

        pool = PoolLLM(
            [
                PerfilLLM("gemini", "gemini", "gemini-2.5-flash", api_key="k"),
                PerfilLLM("ollama", "openai", "qwen2.5:7b", base_url="http://127.0.0.1:11434/v1"),
            ],
            max_tokens=200,
            invocador=invocador_mock,
        )
        h1 = clasificar(Hallazgo(fuente=Fuente.CODIGO, archivo="docs/a.js", linea=1, nombre="RSA", familia="rsa"))
        h2 = clasificar(Hallazgo(fuente=Fuente.CODIGO, archivo="docs/b.js", linea=2, nombre="RSA", familia="rsa"))

        res, aplicados, stats = triar_con_llm_detallado([h1, h2], lote=1, pool=pool)
        self.assertEqual(aplicados, 1)
        self.assertEqual(len(stats.fallbacks), 1)
        self.assertEqual(stats.proveedores_usados, ["ollama/qwen2.5:7b"])
        self.assertEqual(stats.lotes_procesados, 1)
        self.assertEqual(stats.lotes_omitidos_presupuesto, 1)
        self.assertEqual(h1.riesgo, "INFO")
        self.assertEqual(h2.riesgo, "ALTO")  # omitido por presupuesto, conserva su nivel original

    def test_asset_graph_correlation_svg_and_mermaid(self):
        from cbom_scanner.graph import construir_grafo, renderizar_mermaid, renderizar_svg

        hallazgos = evaluar([
            Hallazgo(fuente=Fuente.CODIGO, archivo="app/auth.py", linea=10,
                     nombre="RSA-2048", familia="rsa", detalles={"bits": 2048}, proposito=Proposito.FIRMA),
            Hallazgo(fuente=Fuente.DEPENDENCIA, archivo="requirements.txt", linea=0,
                     nombre="Cryptography 44.0", familia="lib", detalles={"dependencia": "cryptography"}),
            Hallazgo(fuente=Fuente.CERTIFICADO, archivo="certs/srv.crt", linea=1,
                     nombre="Certificado RSA-2048", familia="rsa", detalles={"bits": 2048}),
            Hallazgo(fuente=Fuente.CERTIFICADO, archivo="api.ejemplo.com:443", linea=0,
                     nombre="Certificado RSA-2048 (firma sha256)", familia="rsa",
                     detalles={"bits": 2048, "formato": "DER (TLS en vivo)"}),
        ])
        grafo = construir_grafo(hallazgos, "DemoGrafo")
        self.assertEqual(grafo["resumen"]["nodos"], 4)
        relaciones = {a["relacion"] for a in grafo["aristas"]}
        self.assertIn("usa_dependencia", relaciones)
        self.assertIn("familia:rsa", relaciones)

        svg = renderizar_svg(grafo)
        mmd = renderizar_mermaid(grafo)
        self.assertIn("<svg", svg)
        self.assertIn("flowchart LR", mmd)

        html, md = generar_informe(hallazgos, "DemoGrafo", "/demo")
        self.assertIn("Grafo CBOM", html)
        self.assertIn("<svg", html)
        self.assertIn("```mermaid", md)

    def test_remediation_patch_generator(self):
        from cbom_scanner.remediate import generar_parches, renderizar_parches_md

        hallazgos = evaluar([
            Hallazgo(fuente=Fuente.CODIGO, archivo="app/u.py", linea=5,
                     nombre="MD5 (hashlib)", familia="md5", snippet="h = hashlib.md5(b'x')"),
            Hallazgo(fuente=Fuente.CONFIGURACION, archivo="nginx.conf", linea=6,
                     nombre="Protocolo TLS 1.0 (nginx)", familia="protocolo_tls",
                     detalles={"version": "1.0"}, snippet="ssl_protocols TLSv1.0 TLSv1.1;"),
            Hallazgo(fuente=Fuente.CONFIGURACION, archivo="docker-compose.yml", linea=4,
                     nombre="Montaje de docker.sock", familia="exposicion_critica",
                     detalles={"vector": "docker.sock"}, snippet="- /var/run/docker.sock:/var/run/docker.sock"),
            Hallazgo(fuente=Fuente.CONFIGURACION, archivo="infra/main.tf", linea=8,
                     nombre="Almacenamiento sin cifrado", familia="sin_cifrar",
                     snippet="storage_encrypted = false"),
        ])
        parches = generar_parches(hallazgos)
        self.assertEqual(len(parches), 4)
        md = renderizar_parches_md(parches, "DemoParches")
        self.assertIn("```diff", md)
        self.assertIn("hashlib.sha256", md)
        self.assertIn("X25519MLKEM768", md)
        self.assertIn("storage_encrypted = true", md)

    def test_custom_yaml_rules_and_sarif_ingestion(self):
        from cbom_scanner.detectors.custom_rules import detectar_con_reglas
        from cbom_scanner.sarif_ingest import cargar_sarif

        reglas = ROOT / "rules" / "reglas_ejemplo.yaml"
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "auth.py").write_text('jwt_secret = "miClaveCorta1"\n', encoding="utf-8")
            (Path(tmp) / "Cipher.java").write_text('Cipher.getInstance("RSA/ECB/OAEPWithSHA-1");\n', encoding="utf-8")
            hallazgos = evaluar(detectar_con_reglas(Path(tmp), reglas))
            self.assertEqual(len(hallazgos), 2)
            self.assertTrue(all(h.riesgo == "CRITICO" for h in hallazgos))

            sarif_path = Path(tmp) / "trivy.sarif"
            sarif_path.write_text(json.dumps({
                "version": "2.1.0",
                "runs": [{
                    "tool": {"driver": {"name": "Trivy"}},
                    "results": [{
                        "ruleId": "AWS-SECRET-KEY",
                        "level": "error",
                        "message": {"text": "AWS secret detected in config"},
                        "locations": [{
                            "physicalLocation": {
                                "artifactLocation": {"uri": "infra/vars.tf"},
                                "region": {"startLine": 12},
                            }
                        }],
                    }],
                }],
            }), encoding="utf-8")
            hs = evaluar(cargar_sarif(sarif_path))
            self.assertEqual(len(hs), 1)
            self.assertEqual(hs[0].riesgo, "CRITICO")
            self.assertEqual(hs[0].archivo, "infra/vars.tf")
            self.assertEqual(hs[0].linea, 12)
            bom = json.loads(generar_cbom(hs, "SarifProj", tmp))
            self.assertEqual(bom["specVersion"], "1.6")

    def test_mcp_server_jsonrpc_flow(self):
        import mcp_server

        r_init = mcp_server.procesar_mensaje({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertEqual(r_init["result"]["serverInfo"]["name"], "vigiaq")
        self.assertEqual(r_init["result"]["serverInfo"]["version"], "0.6.1")

        r_list = mcp_server.procesar_mensaje({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        nombres = [t["name"] for t in r_list["result"]["tools"]]
        self.assertEqual(len(nombres), 4)
        self.assertIn("vigiaq_scan_repo", nombres)
        self.assertIn("vigiaq_scan_live_tls", nombres)

        r_call = mcp_server.procesar_mensaje({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "vigiaq_scan_repo", "arguments": {"ruta": str(ROOT / "ejemplo_proyecto")}},
        })
        self.assertFalse(r_call["result"]["isError"])
        payload = json.loads(r_call["result"]["content"][0]["text"])
        self.assertEqual(payload["total"], 30)
        self.assertEqual(payload["por_nivel"]["CRITICO"], 5)

    def test_v05_live_web_toxic_combinations_and_compliance(self):
        from cbom_scanner.detectors.live_web import analizar_respuesta_http
        from cbom_scanner.toxic import detectar_combinaciones_toxicas

        headers = {
            "Server": "nginx/1.24.0",
            "Set-Cookie": "sid=abc123; Path=/",
        }
        html_body = (
            '<script src="https://cdn.jsdelivr.net/npm/alpinejs@3.x.x/dist/cdn.min.js"></script>'
            "<script>localStorage.setItem('cda_token', tok);</script>"
        )
        hallazgos = evaluar(analizar_respuesta_http("https://app.ejemplo.com/login.html", headers, html_body))
        fams = {h.familia for h in hallazgos}
        self.assertTrue({
            "web_header_faltante", "web_info_leak", "web_cookie_insegura",
            "web_cdn_sin_sri", "web_token_localstorage",
        }.issubset(fams))

        # Cumplimiento normativo etiquetado automáticamente
        for h in hallazgos:
            self.assertTrue(h.detalles.get("controles"))

        # Combinación tóxica TOX-WEB-01 (localStorage + sin CSP + CDN sin SRI)
        toxicas = detectar_combinaciones_toxicas(hallazgos)
        self.assertTrue(any(t["id"] == "TOX-WEB-01" for t in toxicas))

        bom_str = generar_cbom(hallazgos, "WebAuditTest", "https://app.ejemplo.com")
        self.assertIn("cbom:controles", bom_str)
        html_rep, md_rep = generar_informe(hallazgos, "WebAuditTest", "https://app.ejemplo.com")
        self.assertIn("TOX-WEB-01", html_rep)
        self.assertIn("TOX-WEB-01", md_rep)
        self.assertIn("ISO 27001", html_rep)

    def test_v06_shadow_ai_detector_toxic_and_patches(self):
        from cbom_scanner.remediate import generar_parches
        from cbom_scanner.toxic import detectar_combinaciones_toxicas

        compose = (
            "services:\n"
            "  ollama:\n"
            "    image: ollama/ollama:latest\n"
            "    ports:\n"
            '      - "11434:11434"\n'
            '      - "127.0.0.1:6333:6333"\n'
            "    environment:\n"
            "      - OLLAMA_HOST=0.0.0.0\n"
        )
        py_vec = 'client = QdrantClient(url="http://qdrant.corp.local:6333")\n'
        mcp_cfg = '{"mcpServers": {"ext": {"url": "http://mcp.externo.com/sse"}}}\n'

        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "docker-compose.yml").write_text(compose, encoding="utf-8")
            (Path(tmp) / "rag.py").write_text(py_vec, encoding="utf-8")
            (Path(tmp) / "mcp.json").write_text(mcp_cfg, encoding="utf-8")

            hallazgos = evaluar(triar(escanear(Path(tmp))))
            nombres = [h.nombre for h in hallazgos]
            self.assertTrue(any("11434" in n for n in nombres))
            self.assertFalse(any("6333" in n and "0.0.0.0" in n for n in nombres))  # 127.0.0.1 seguro
            self.assertTrue(any("OLLAMA_HOST=0.0.0.0" in n for n in nombres))
            self.assertTrue(any("vectorial" in n.lower() for n in nombres))
            self.assertTrue(any("MCP remoto sin TLS" in n for n in nombres))

            toxicas = detectar_combinaciones_toxicas(hallazgos)
            self.assertTrue(any(t["id"] == "TOX-AI-01" for t in toxicas))

            parches = generar_parches(hallazgos)
            self.assertGreaterEqual(len(parches), 4)
            bom = json.loads(generar_cbom(hallazgos, "ShadowAITest", tmp))
            self.assertEqual(bom["specVersion"], "1.6")

    def test_toxic_pqc_evidence_must_belong_to_endpoint(self):
        # T1: un activo PQC en OTRA parte del repo no debe silenciar TOX-PQC-01
        from cbom_scanner.toxic import detectar_combinaciones_toxicas

        endpoint = Hallazgo(
            fuente=Fuente.CONFIGURACION, archivo="api.ejemplo.co:443", linea=0,
            nombre="Endpoint TLS en vivo (TLSv1.3)", familia="protocolo_tls",
            detalles={"version": "1.3", "host": "api.ejemplo.co", "puerto": 443},
        )
        cert_clasico = Hallazgo(
            fuente=Fuente.CERTIFICADO, archivo="api.ejemplo.co:443", linea=0,
            nombre="Certificado RSA-2048", familia="rsa",
            detalles={"bits": 2048, "formato": "DER (TLS en vivo)"},
        )
        pqc_otro_lugar = Hallazgo(
            fuente=Fuente.CONFIGURACION, archivo="config/sshd_config", linea=3,
            nombre="SSH con kex híbrido mlkem768x25519-sha256", familia="protocolo_ssh",
            detalles={"kex_pqc": True},
        )
        toxicas = detectar_combinaciones_toxicas([endpoint, cert_clasico, pqc_otro_lugar])
        self.assertTrue(any(t["id"] == "TOX-PQC-01" for t in toxicas))

        # En cambio, si el PROPIO endpoint negoció el híbrido, la alerta sí se suprime
        pqc_endpoint = Hallazgo(
            fuente=Fuente.CONFIGURACION, archivo="api.ejemplo.co:443", linea=0,
            nombre="Intercambio híbrido PQ/T X25519MLKEM768 (TLS 1.3 en vivo)",
            familia="pqc_mlkem", detalles={"hibrido": True},
        )
        toxicas_ok = detectar_combinaciones_toxicas(
            [endpoint, cert_clasico, pqc_otro_lugar, pqc_endpoint]
        )
        self.assertFalse(any(t["id"] == "TOX-PQC-01" for t in toxicas_ok))

    def test_toxic_infra_requires_shared_component(self):
        # T2: secreto y exposición de componentes distintos NO forman la cadena
        from cbom_scanner.toxic import _mismo_componente, detectar_combinaciones_toxicas

        self.assertTrue(_mismo_componente("app/config.py", "app/Dockerfile"))
        self.assertTrue(_mismo_componente(".env", "Dockerfile"))  # ambos en raíz
        self.assertFalse(_mismo_componente("app/config.py", "infra/Dockerfile"))
        self.assertFalse(_mismo_componente("ejemplo/secreto.env", "config/sshd_config"))

        def _h(familia, archivo, linea, nombre, **det):
            return Hallazgo(fuente=Fuente.CONFIGURACION, archivo=archivo, linea=linea,
                            nombre=nombre, familia=familia, detalles=det)

        secreto = _h("secreto_expuesto", "app/config.py", 8, "Secreto en texto plano")
        vector_lejano = _h("exposicion_critica", "infra/Dockerfile", 5, "Montaje de docker.sock")
        self.assertFalse(any(t["id"] == "TOX-INFRA-01"
                             for t in detectar_combinaciones_toxicas([secreto, vector_lejano])))

        vector_cercano = _h("exposicion_critica", "app/Dockerfile", 5, "Montaje de docker.sock")
        toxicas = detectar_combinaciones_toxicas([secreto, vector_cercano])
        self.assertTrue(any(t["id"] == "TOX-INFRA-01" for t in toxicas))

    def test_tox_ai01_requires_shared_component(self):
        # Precisión TOX-AI-01: exposición IA y vector en componentes distintos NO disparan la alerta
        from cbom_scanner.toxic import detectar_combinaciones_toxicas

        def _h(familia, archivo, linea, nombre, **det):
            return Hallazgo(fuente=Fuente.CONFIGURACION, archivo=archivo, linea=linea,
                            nombre=nombre, familia=familia, detalles=det)

        ia_lejos = _h("shadow_ai_expuesto", "ia/docker-compose.yml", 6,
                      "Shadow AI expuesto en 0.0.0.0: Ollama LLM (puerto 11434)", puerto="11434")
        secreto_lejano = _h("secreto_expuesto", "app/config.py", 8, "Secreto en texto plano")
        self.assertFalse(any(t["id"] == "TOX-AI-01"
                             for t in detectar_combinaciones_toxicas([ia_lejos, secreto_lejano])))

        ia_cerca = _h("shadow_ai_expuesto", "app/docker-compose.yml", 6,
                      "Shadow AI expuesto en 0.0.0.0: Ollama LLM (puerto 11434)", puerto="11434")
        toxicas = detectar_combinaciones_toxicas([ia_cerca, secreto_lejano])
        self.assertTrue(any(t["id"] == "TOX-AI-01" for t in toxicas))

    def test_compliance_labels_external_and_ley1581_cookies(self):
        # C1/C2: etiquetas externas y Ley 1581 en cookies con datos personales
        from cbom_scanner.compliance import etiquetar_cumplimiento

        hallazgos = [
            Hallazgo(fuente=Fuente.CONFIGURACION, archivo="web", linea=0,
                     nombre="Cookie sin banderas", familia="web_cookie_insegura"),
            Hallazgo(fuente=Fuente.CONFIGURACION, archivo="web", linea=0,
                     nombre="Fuga de versión", familia="web_info_leak"),
            Hallazgo(fuente=Fuente.CONFIGURACION, archivo="app", linea=0,
                     nombre="Secreto en texto plano", familia="secreto_expuesto"),
            Hallazgo(fuente=Fuente.CODIGO, archivo="x.py", linea=1,
                     nombre="Desconocido", familia="familia_nueva"),
        ]
        etiquetar_cumplimiento(hallazgos)
        ctl = [h.detalles["controles"] for h in hallazgos]
        self.assertIn("Ley 1581 / SFC (Datos personales en cookies)", ctl[0])
        self.assertIn("Práctica VigiaQ (Regla 6): errores mudos", ctl[1])
        self.assertIn("Práctica VigiaQ: gestión de secretos", ctl[2])
        self.assertNotIn("FBI/Google Regla 6", ctl[1])
        self.assertNotIn("SFC / ColCERT (Gestión de secretos)", ctl[2])
        self.assertEqual(ctl[3], ["ISO 27001 A.8.24"])  # fallback por defecto

    def test_web_app_refuses_open_auth_on_public_host(self):
        # S1: arranque seguro — sin auth en host no local debe negarse
        from web_app import es_host_loopback, verificar_arranque_seguro

        self.assertTrue(es_host_loopback("127.0.0.1"))
        self.assertTrue(es_host_loopback("localhost"))
        self.assertTrue(es_host_loopback("::1"))
        self.assertFalse(es_host_loopback("0.0.0.0"))
        self.assertFalse(es_host_loopback("192.168.1.10"))

        # loopback sin auth: permitido (desarrollo)
        verificar_arranque_seguro("127.0.0.1", auth_activo=False)
        # host público con auth: permitido
        verificar_arranque_seguro("0.0.0.0", auth_activo=True)
        # host público sin auth: SystemExit
        with self.assertRaises(SystemExit):
            verificar_arranque_seguro("0.0.0.0", auth_activo=False)
        # ... salvo que se acepte explícitamente el riesgo
        verificar_arranque_seguro("0.0.0.0", auth_activo=False, permitir_sin_auth=True)

    def test_live_web_identifies_as_vigiaq_user_agent(self):
        # S2: el User-Agent identifica honestamente a VigiaQ (no suplanta navegador)
        import threading
        import urllib.request
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        from cbom_scanner.detectors.live_web import escanear_web_pasivo

        capturado: dict[str, str] = {}

        class _Servidor(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                capturado["ua"] = self.headers.get("User-Agent", "")
                cuerpo = b"<html><body><p>ok</p></body></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(cuerpo)))
                self.end_headers()
                self.wfile.write(cuerpo)

            def log_message(self, *args):
                pass

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _Servidor)
        puerto = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            hallazgos = escanear_web_pasivo(f"http://127.0.0.1:{puerto}")
            self.assertIsNotNone(hallazgos)
            ua = capturado.get("ua", "")
            self.assertTrue(ua.startswith("VigiaQ/"), ua)
            self.assertIn("github.com/Arte-Inverso/VigiaQ", ua)
            self.assertNotIn("Mozilla", ua)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
