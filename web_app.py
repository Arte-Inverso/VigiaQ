#!/usr/bin/env python3
"""Servidor web autocontenido de VigiaQ v0.2 para despliegue en Docker / VPS (Contabo).

Sin dependencias adicionales más allá de `requisitos.txt`.
Endpoints:
  GET  /                           Interfaz web interactiva en español
  GET  /api/health                 Healthcheck para Docker / reverse proxy
  POST /api/scan-zip?proyecto=...  Escanea un archivo .zip enviado en el cuerpo HTTP
  POST /api/scan-git               Clona y escanea un repo Git público (HTTPS)
  POST /api/scan-tls               Inspecciona TLS en vivo de un dominio/servidor
  GET  /descargas/<id>/<archivo>   Descarga bom.json, informe_cbom.html o informe_cbom.md
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import ipaddress
import io
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import time
import uuid
import zipfile
from collections import Counter
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent))

from cbom_scanner import NOMBRE_PRODUCTO, __version__
from cbom_scanner.cbom_serializer import generar_cbom
from cbom_scanner.detectors import escanear
from cbom_scanner.detectors.live_tls import escanear_tls_en_vivo
from cbom_scanner.detectors.live_web import escanear_web_pasivo
from cbom_scanner.graph import construir_grafo
from cbom_scanner.remediate import generar_parches, renderizar_parches_md
from cbom_scanner.report import generar_informe
from cbom_scanner.risk_engine import es_post_cuantico, evaluar
from cbom_scanner.triage import triar

MAX_ZIP_BYTES = 50 * 1024 * 1024  # 50 MB
ARCHIVOS_PERMITIDOS = {"bom.json", "grafo_cbom.json", "informe_cbom.html", "informe_cbom.md", "parches_sugeridos.md"}
RE_SCAN_ID = re.compile(r"^[a-f0-9]{12}$")
RE_GIT_URL = re.compile(r"^https://[A-Za-z0-9._-]+/[A-Za-z0-9._/-]+(?:\.git)?$")

DIR_ESCANEOS = Path(__file__).resolve().parent / "escaneos"

# ---------- Seguridad de acceso (scrypt + cookie HMAC-SHA256 + Bearer + rate limit) ----------

SESSION_COOKIE = "vigiaq_session"
SESSION_TTL_S = 8 * 3600  # 8 horas
MAX_LOGIN_INTENTOS = 5
VENTANA_BLOQUEO_S = 15 * 60  # 15 minutos


def generar_hash_clave(clave: str) -> str:
    """Genera un hash seguro scrypt:salt_hex:dk_hex (sin '$' para compatibilidad con Docker .env)."""
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(clave.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32)
    return f"scrypt:{salt.hex()}:{dk.hex()}"


def verificar_hash_clave(clave: str, almacenado: str) -> bool:
    """Verifica contraseña en tiempo constante (soporta scrypt:, scrypt$ o secreto plano)."""
    if almacenado.startswith(("scrypt:", "scrypt$")):
        sep = ":" if almacenado.startswith("scrypt:") else "$"
        partes = almacenado.split(sep)
        if len(partes) != 3:
            return False
        try:
            salt = bytes.fromhex(partes[1])
            esperado = bytes.fromhex(partes[2])
        except ValueError:
            return False
        calculado = hashlib.scrypt(clave.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=len(esperado))
        return hmac.compare_digest(calculado, esperado)
    return hmac.compare_digest(clave.encode("utf-8"), almacenado.encode("utf-8"))


class GestorAuth:
    """Control de acceso con cookie firmada HMAC-SHA256, Bearer token y anti-fuerza bruta."""

    def __init__(
        self,
        usuario: str = "",
        clave_o_hash: str = "",
        api_token: str = "",
        secreto_sesion: str = "",
    ) -> None:
        self.usuario = usuario.strip()
        self.clave_o_hash = clave_o_hash.strip()
        self.api_token = api_token.strip()
        self.secreto = (secreto_sesion.strip() or secrets.token_hex(32)).encode("utf-8")
        self._fallos: dict[str, list[float]] = {}

    @property
    def activo(self) -> bool:
        return bool(self.clave_o_hash or self.api_token)

    def esta_bloqueado(self, ip: str) -> bool:
        ahora = time.time()
        recientes = [t for t in self._fallos.get(ip, []) if ahora - t < VENTANA_BLOQUEO_S]
        self._fallos[ip] = recientes
        return len(recientes) >= MAX_LOGIN_INTENTOS

    def registrar_fallo(self, ip: str) -> None:
        self._fallos.setdefault(ip, []).append(time.time())

    def limpiar_fallos(self, ip: str) -> None:
        self._fallos.pop(ip, None)

    def autenticar_credenciales(self, usuario: str, clave: str, ip: str) -> bool:
        if self.esta_bloqueado(ip):
            return False
        user_ok = (not self.usuario) or hmac.compare_digest(usuario.strip(), self.usuario)
        pass_ok = bool(self.clave_o_hash) and verificar_hash_clave(clave, self.clave_o_hash)
        if user_ok and pass_ok:
            self.limpiar_fallos(ip)
            return True
        self.registrar_fallo(ip)
        return False

    def emitir_cookie(self, usuario: str) -> str:
        exp = int(time.time()) + SESSION_TTL_S
        payload = base64.urlsafe_b64encode(f"{usuario}|{exp}".encode("utf-8")).decode("ascii")
        firma = hmac.new(self.secreto, payload.encode("ascii"), hashlib.sha256).hexdigest()
        return f"{payload}.{firma}"

    def validar_cookie(self, valor: str) -> bool:
        if not valor or "." not in valor:
            return False
        payload, firma = valor.rsplit(".", 1)
        esperada = hmac.new(self.secreto, payload.encode("ascii"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(firma, esperada):
            return False
        try:
            dec = base64.urlsafe_b64decode(payload.encode("ascii")).decode("utf-8")
            _, exp_s = dec.rsplit("|", 1)
            return int(exp_s) > int(time.time())
        except Exception:  # noqa: BLE001
            return False

    def validar_bearer(self, header_auth: str) -> bool:
        if not self.api_token or not header_auth.startswith("Bearer "):
            return False
        token = header_auth[7:].strip()
        return hmac.compare_digest(token, self.api_token)


HOSTS_LOOPBACK = {"localhost", "::1"}


def es_host_loopback(host: str) -> bool:
    """True si el host de escucha solo es accesible desde la propia máquina."""
    texto = (host or "").strip().lower()
    if texto in HOSTS_LOOPBACK or texto.startswith("127."):
        return True
    try:
        return ipaddress.ip_address(texto).is_loopback
    except ValueError:
        return False


def verificar_arranque_seguro(host: str, auth_activo: bool, permitir_sin_auth: bool = False) -> None:
    """S1: impide publicar la interfaz web SIN autenticación en un host no local.

    Una instancia abierta en 0.0.0.0 expone a internet un escáner de terceros
    (scan-tls / scan-git / scan-zip): el patrón exacto que dejó frameworks
    agénticos expuestos en las noticias. Para arrancar abierta a propósito hay
    que aceptarlo explícitamente con --permitir-sin-auth.
    """
    if auth_activo or permitir_sin_auth or es_host_loopback(host):
        return
    raise SystemExit(
        f"{NOMBRE_PRODUCTO}: arranque negado — la web quedaría ABIERTA (sin autenticación) "
        f"escuchando en {host}. Configure VIGIAQ_PASSWORD_HASH o VIGIAQ_API_TOKEN en .env, "
        "use --host 127.0.0.1 detrás de un reverse proxy con TLS, o fuerce el arranque "
        "abierto con --permitir-sin-auth (no recomendado en producción)."
    )


LOGIN_HTML = f"""<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Acceso — {NOMBRE_PRODUCTO} v{__version__}</title>
<style>
:root {{ --bg:#0f172a; --card:#1e293b; --ink:#f8fafc; --muted:#94a3b8; --accent:#14b8a6; --line:#334155; }}
* {{ box-sizing:border-box; }}
body {{ margin:0; min-height:100vh; display:grid; place-items:center; background:var(--bg); color:var(--ink);
  font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif; padding:1rem; }}
.box {{ width:100%; max-width:380px; background:var(--card); border:1px solid var(--line);
  border-radius:14px; padding:1.8rem; }}
h1 {{ margin:0 0 .3rem; font-size:1.5rem; }}
p {{ margin:0 0 1.2rem; color:var(--muted); font-size:.9rem; }}
label {{ display:block; font-size:.85rem; color:var(--muted); margin:.7rem 0 .25rem; }}
input {{ width:100%; padding:.65rem; border-radius:8px; border:1px solid var(--line);
  background:#0f172a; color:var(--ink); }}
button {{ margin-top:1.2rem; width:100%; padding:.75rem; border:none; border-radius:8px;
  background:var(--accent); color:#042f2e; font-weight:700; font-size:.95rem; cursor:pointer; }}
#err {{ margin-top:.8rem; color:#fca5a5; font-size:.88rem; min-height:1.2em; }}
</style>
</head>
<body>
<div class="box">
  <h1>{NOMBRE_PRODUCTO} <small style="color:var(--accent);font-size:.6em;">v{__version__}</small></h1>
  <p>Acceso restringido · Inventario CBOM Post-Cuántico</p>
  <form id="f">
    <label>Usuario</label>
    <input id="u" type="text" autocomplete="username" required value="admin">
    <label>Contraseña</label>
    <input id="p" type="password" autocomplete="current-password" required>
    <button type="submit">Iniciar sesión</button>
  </form>
  <div id="err"></div>
</div>
<script>
document.getElementById('f').addEventListener('submit', async (e) => {{
  e.preventDefault();
  const err = document.getElementById('err');
  err.textContent = '';
  const resp = await fetch('/api/login', {{
    method: 'POST', headers: {{'Content-Type':'application/json'}},
    body: JSON.stringify({{ usuario: document.getElementById('u').value, clave: document.getElementById('p').value }})
  }});
  if (resp.ok) {{ window.location.href = '/'; return; }}
  const d = await resp.json().catch(() => ({{}}));
  err.textContent = d.error || 'Credenciales inválidas';
}});
</script>
</body>
</html>"""


def _extraer_zip_seguro(data: bytes, destino: Path) -> None:
    """Extrae un .zip validando contra Zip Slip (path traversal)."""
    destino_res = destino.resolve()
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            target = (destino / info.filename).resolve()
            if not target.is_relative_to(destino_res):
                raise ValueError(f"Ruta insegura en ZIP: {info.filename}")
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info) as src, target.open("wb") as dst:
                dst.write(src.read())


def _ejecutar_pipeline(hallazgos_brutos, nombre_proyecto: str, objetivo: str, dir_base: Path) -> dict:
    hallazgos = evaluar(triar(hallazgos_brutos))
    scan_id = uuid.uuid4().hex[:12]
    salida = dir_base / scan_id
    salida.mkdir(parents=True, exist_ok=True)

    bom_json = generar_cbom(hallazgos, nombre_proyecto, objetivo)
    grafo = construir_grafo(hallazgos, nombre_proyecto)
    parches = generar_parches(hallazgos)
    html, md = generar_informe(hallazgos, nombre_proyecto, objetivo)
    (salida / "bom.json").write_text(bom_json, encoding="utf-8")
    (salida / "grafo_cbom.json").write_text(json.dumps(grafo, ensure_ascii=False, indent=2), encoding="utf-8")
    (salida / "parches_sugeridos.md").write_text(renderizar_parches_md(parches, nombre_proyecto), encoding="utf-8")
    (salida / "informe_cbom.html").write_text(html, encoding="utf-8")
    (salida / "informe_cbom.md").write_text(md, encoding="utf-8")

    conteo = dict(Counter(h.riesgo for h in hallazgos))
    return {
        "scan_id": scan_id,
        "proyecto": nombre_proyecto,
        "total": len(hallazgos),
        "por_nivel": conteo,
        "hndl": sum(1 for h in hallazgos if h.hndl),
        "pqc": sum(1 for h in hallazgos if es_post_cuantico(h)),
        "top": [
            {"riesgo": h.riesgo, "nombre": h.nombre, "ubicacion": h.ubicacion, "hndl": h.hndl}
            for h in hallazgos[:10]
        ],
        "descargas": {
            "html": f"/descargas/{scan_id}/informe_cbom.html",
            "json": f"/descargas/{scan_id}/bom.json",
            "grafo": f"/descargas/{scan_id}/grafo_cbom.json",
            "parches": f"/descargas/{scan_id}/parches_sugeridos.md",
            "md": f"/descargas/{scan_id}/informe_cbom.md",
        },
    }


UI_HTML = f"""<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{NOMBRE_PRODUCTO} v{__version__} — Escáner CBOM Post-Cuántico</title>
<style>
:root {{ --bg:#0f172a; --card:#1e293b; --ink:#f8fafc; --muted:#94a3b8; --accent:#14b8a6; --line:#334155; }}
* {{ box-sizing:border-box; }}
body {{ margin:0; background:var(--bg); color:var(--ink);
  font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif; line-height:1.5; }}
main {{ max-width:960px; margin:0 auto; padding:2rem 1.2rem; }}
h1 {{ margin:0 0 .3rem; font-size:2rem; }}
.sub {{ color:var(--muted); margin:0 0 1.6rem; }}
.tabs {{ display:flex; gap:.5rem; margin-bottom:1rem; flex-wrap:wrap; }}
.tab {{ background:var(--card); color:var(--ink); border:1px solid var(--line); padding:.55rem 1rem;
  border-radius:8px; cursor:pointer; font-weight:600; }}
.tab.active {{ background:var(--accent); color:#042f2e; border-color:var(--accent); }}
.panel {{ background:var(--card); border:1px solid var(--line); border-radius:12px; padding:1.25rem; display:none; }}
.panel.active {{ display:block; }}
label {{ display:block; font-size:.88rem; color:var(--muted); margin:.6rem 0 .25rem; }}
input[type=text], input[type=file] {{ width:100%; padding:.65rem; border-radius:8px;
  border:1px solid var(--line); background:#0f172a; color:var(--ink); }}
button.run {{ margin-top:1rem; background:var(--accent); color:#042f2e; border:none; padding:.7rem 1.3rem;
  border-radius:8px; font-weight:700; cursor:pointer; font-size:.95rem; }}
button.run:disabled {{ opacity:.5; cursor:wait; }}
#estado {{ margin-top:1rem; color:#fcd34d; font-size:.92rem; }}
#resultado {{ margin-top:1.5rem; display:none; background:var(--card); border:1px solid var(--line);
  border-radius:12px; padding:1.25rem; }}
.links {{ display:flex; gap:.7rem; flex-wrap:wrap; margin:1rem 0; }}
.links a {{ background:#0f172a; color:var(--accent); border:1px solid var(--accent); padding:.45rem .85rem;
  border-radius:8px; text-decoration:none; font-weight:600; font-size:.88rem; }}
iframe {{ width:100%; height:620px; border:1px solid var(--line); border-radius:8px; background:#fff; margin-top:.8rem; }}
</style>
</head>
<body>
<main>
  <div style="display:flex;justify-content:space-between;align-items:center;gap:1rem;flex-wrap:wrap;">
    <h1>{NOMBRE_PRODUCTO} <small style="color:var(--accent);font-size:.55em;">v{__version__}</small></h1>
    <button class="tab" onclick="cerrarSesion()" style="font-size:.82rem;">Cerrar sesión</button>
  </div>
  <p class="sub">Inventario criptográfico CBOM (CycloneDX 1.6) · NIST IR 8547 (oct. 2026) · FIPS 203/204/205 · IETF RFC 10024</p>

  <div class="tabs">
    <button class="tab active" onclick="verTab('tls', this)">TLS en vivo (Servidor / Dominio)</button>
    <button class="tab" onclick="verTab('git', this)">Repositorio GitHub público</button>
    <button class="tab" onclick="verTab('zip', this)">Subir ZIP de código</button>
  </div>

  <div id="tab-tls" class="panel active">
    <label>Dominio o URL HTTPS en producción</label>
    <input id="tls-url" type="text" placeholder="https://cloudflare.com">
    <label>Nombre del proyecto (opcional)</label>
    <input id="tls-nombre" type="text" placeholder="Mi Servidor Producción">
    <button class="run" onclick="escanearTLS()">Inspeccionar TLS en vivo</button>
  </div>

  <div id="tab-git" class="panel">
    <label>URL HTTPS del repositorio público</label>
    <input id="git-url" type="text" placeholder="https://github.com/usuario/repositorio">
    <label>Nombre del proyecto (opcional)</label>
    <input id="git-nombre" type="text" placeholder="Mi Repositorio">
    <button class="run" onclick="escanearGit()">Clonar y escanear repositorio</button>
  </div>

  <div id="tab-zip" class="panel">
    <label>Archivo .zip del proyecto (máx. 50 MB)</label>
    <input id="zip-file" type="file" accept=".zip">
    <label>Nombre del proyecto (opcional)</label>
    <input id="zip-nombre" type="text" placeholder="Proyecto Interno">
    <button class="run" onclick="escanearZip()">Subir y escanear ZIP</button>
  </div>

  <div id="estado"></div>
  <div id="resultado">
    <h2 id="res-titulo" style="margin-top:0;"></h2>
    <p id="res-resumen" style="color:var(--muted);"></p>
    <div class="links" id="res-links"></div>
    <iframe id="res-iframe"></iframe>
  </div>
</main>
<script>
function verTab(id, btn) {{
  document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
  document.getElementById('tab-' + id).classList.add('active');
  btn.classList.add('active');
}}
function mostrarResultado(data) {{
  const r = document.getElementById('resultado');
  r.style.display = 'block';
  document.getElementById('res-titulo').textContent = 'Resultado: ' + data.proyecto;
  const n = data.por_nivel || {{}};
  document.getElementById('res-resumen').textContent =
    `Total: ${{data.total}} · Críticos: ${{n.CRITICO||0}} · Altos: ${{n.ALTO||0}} · Medios: ${{n.MEDIO||0}} · HNDL: ${{data.hndl}} · Post-cuánticos: ${{data.pqc}}`;
  document.getElementById('res-links').innerHTML =
    `<a href="${{data.descargas.html}}" target="_blank">Abrir Informe HTML</a>` +
    `<a href="${{data.descargas.json}}" download="bom.json">Descargar CBOM (CycloneDX 1.6)</a>` +
    `<a href="${{data.descargas.grafo}}" download="grafo_cbom.json">Descargar Grafo JSON</a>` +
    `<a href="${{data.descargas.parches}}" download="parches_sugeridos.md">Parches Sugeridos</a>` +
    `<a href="${{data.descargas.md}}" download="informe_cbom.md">Descargar Markdown</a>`;
  document.getElementById('res-iframe').src = data.descargas.html;
}}
async function llamar(url, opts) {{
  const est = document.getElementById('estado');
  est.textContent = 'Escaneando con VigiaQ...';
  try {{
    const resp = await fetch(url, opts);
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || 'Error en el escaneo');
    est.textContent = '';
    mostrarResultado(data);
  }} catch (e) {{
    est.textContent = 'Error: ' + e.message;
  }}
}}
function escanearTLS() {{
  llamar('/api/scan-tls', {{
    method: 'POST', headers: {{'Content-Type':'application/json'}},
    body: JSON.stringify({{
      url: document.getElementById('tls-url').value,
      proyecto: document.getElementById('tls-nombre').value
    }})
  }});
}}
function escanearGit() {{
  llamar('/api/scan-git', {{
    method: 'POST', headers: {{'Content-Type':'application/json'}},
    body: JSON.stringify({{
      url: document.getElementById('git-url').value,
      proyecto: document.getElementById('git-nombre').value
    }})
  }});
}}
function escanearZip() {{
  const f = document.getElementById('zip-file').files[0];
  if (!f) {{ document.getElementById('estado').textContent = 'Seleccione un archivo .zip'; return; }}
  const nombre = encodeURIComponent(document.getElementById('zip-nombre').value || f.name.replace(/\\.zip$/i, ''));
  llamar('/api/scan-zip?proyecto=' + nombre, {{ method: 'POST', body: f }});
}}
async function cerrarSesion() {{
  await fetch('/api/logout', {{ method: 'POST' }});
  window.location.href = '/login';
}}
</script>
</body>
</html>"""


class VigiaQHandler(BaseHTTPRequestHandler):
    dir_escaneos: Path = DIR_ESCANEOS
    auth: GestorAuth = GestorAuth()

    def version_string(self) -> str:
        """Regla 6 (FBI/Google): no exponer versión de Python ni BaseHTTP en la cabecera Server."""
        return "VigiaQ"

    def _ip_cliente(self) -> str:
        xff = self.headers.get("X-Forwarded-For", "")
        if xff:
            return xff.split(",")[0].strip()
        return self.client_address[0] if self.client_address else "unknown"

    def _es_https(self) -> bool:
        return self.headers.get("X-Forwarded-Proto", "").lower() == "https"

    def _headers_seguridad(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")

    def _esta_autenticado(self) -> bool:
        if not self.auth.activo:
            return True
        if self.auth.validar_bearer(self.headers.get("Authorization", "")):
            return True
        cookie_hdr = self.headers.get("Cookie", "")
        if cookie_hdr:
            c = SimpleCookie()
            c.load(cookie_hdr)
            if SESSION_COOKIE in c and self.auth.validar_cookie(c[SESSION_COOKIE].value):
                return True
        return False

    def _exigir_auth(self, redirigir_html: bool = False) -> bool:
        if self._esta_autenticado():
            return True
        if redirigir_html:
            self.send_response(HTTPStatus.FOUND)
            self.send_header("Location", "/login")
            self._headers_seguridad()
            self.end_headers()
            return False
        self._enviar_json({"error": "No autorizado. Inicie sesión o envíe Authorization: Bearer <token>."},
                          HTTPStatus.UNAUTHORIZED)
        return False

    def _enviar_json(self, payload: dict, status: int = HTTPStatus.OK, extra_headers: list[tuple[str, str]] | None = None) -> None:
        cuerpo = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(cuerpo)))
        self._headers_seguridad()
        for k, v in (extra_headers or []):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(cuerpo)

    def _leer_cuerpo(self, max_bytes: int = MAX_ZIP_BYTES) -> bytes:
        tam = int(self.headers.get("Content-Length", "0"))
        if tam <= 0 or tam > max_bytes:
            raise ValueError(f"Tamaño de cuerpo inválido ({tam} bytes; máximo {max_bytes}).")
        return self.rfile.read(tam)

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path == "/api/health":
            self._enviar_json({"status": "ok", "producto": NOMBRE_PRODUCTO, "version": __version__,
                               "auth_activa": self.auth.activo})
            return

        if parsed.path == "/login":
            cuerpo = LOGIN_HTML.encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(cuerpo)))
            self._headers_seguridad()
            self.end_headers()
            self.wfile.write(cuerpo)
            return

        if parsed.path == "/":
            if not self._exigir_auth(redirigir_html=True):
                return
            cuerpo = UI_HTML.encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(cuerpo)))
            self._headers_seguridad()
            self.end_headers()
            self.wfile.write(cuerpo)
            return

        if parsed.path.startswith("/descargas/"):
            if not self._exigir_auth(redirigir_html=False):
                return
            partes = parsed.path.strip("/").split("/")
            if len(partes) == 3 and RE_SCAN_ID.match(partes[1]) and partes[2] in ARCHIVOS_PERMITIDOS:
                archivo = self.dir_escaneos / partes[1] / partes[2]
                if archivo.exists():
                    data = archivo.read_bytes()
                    ctype = (
                        "text/html; charset=utf-8" if partes[2].endswith(".html")
                        else ("application/json; charset=utf-8" if partes[2].endswith(".json")
                              else "text/markdown; charset=utf-8")
                    )
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", ctype)
                    self.send_header("Content-Length", str(len(data)))
                    self._headers_seguridad()
                    self.end_headers()
                    self.wfile.write(data)
                    return
            self._enviar_json({"error": "Archivo no encontrado"}, HTTPStatus.NOT_FOUND)
            return

        self._enviar_json({"error": "Ruta no encontrada"}, HTTPStatus.NOT_FOUND)

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        try:
            if parsed.path == "/api/login":
                ip = self._ip_cliente()
                if self.auth.esta_bloqueado(ip):
                    self._enviar_json({"error": "Demasiados intentos fallidos. Intente nuevamente en 15 minutos."},
                                      HTTPStatus.TOO_MANY_REQUESTS)
                    return
                datos = json.loads(self._leer_cuerpo(4096).decode("utf-8"))
                usuario = str(datos.get("usuario") or "")
                clave = str(datos.get("clave") or "")
                if not self.auth.activo or self.auth.autenticar_credenciales(usuario, clave, ip):
                    token_cookie = self.auth.emitir_cookie(usuario or "admin")
                    flags = f"{SESSION_COOKIE}={token_cookie}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_TTL_S}"
                    if self._es_https():
                        flags += "; Secure"
                    self._enviar_json({"status": "ok"}, extra_headers=[("Set-Cookie", flags)])
                    return
                self._enviar_json({"error": "Usuario o contraseña incorrectos."}, HTTPStatus.UNAUTHORIZED)
                return

            if parsed.path == "/api/logout":
                self._enviar_json(
                    {"status": "ok"},
                    extra_headers=[("Set-Cookie", f"{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0")],
                )
                return

            if not self._exigir_auth(redirigir_html=False):
                return

            if parsed.path == "/api/scan-tls":
                datos = json.loads(self._leer_cuerpo(65536).decode("utf-8"))
                url = (datos.get("url") or "").strip()
                if not url:
                    raise ValueError("Debe proporcionar un dominio o URL HTTPS.")
                proyecto = (datos.get("proyecto") or url).strip()
                hallazgos = escanear_tls_en_vivo(url) + escanear_web_pasivo(url)
                res = _ejecutar_pipeline(hallazgos, proyecto, url, self.dir_escaneos)
                self._enviar_json(res)
                return

            if parsed.path == "/api/scan-git":
                datos = json.loads(self._leer_cuerpo(65536).decode("utf-8"))
                url = (datos.get("url") or "").strip()
                if not RE_GIT_URL.match(url):
                    raise ValueError("URL Git inválida. Use una URL HTTPS pública (ej. https://github.com/org/repo).")
                proyecto = (datos.get("proyecto") or url.rstrip("/").rsplit("/", 1)[-1].removesuffix(".git")).strip()
                with tempfile.TemporaryDirectory() as tmp:
                    proc = subprocess.run(
                        ["git", "clone", "--depth", "1", url, tmp],
                        capture_output=True, text=True, timeout=60, check=False,
                    )
                    if proc.returncode != 0:
                        raise RuntimeError(f"No se pudo clonar el repositorio: {proc.stderr.strip()[:200]}")
                    hallazgos = escanear(Path(tmp))
                res = _ejecutar_pipeline(hallazgos, proyecto, url, self.dir_escaneos)
                self._enviar_json(res)
                return

            if parsed.path == "/api/scan-zip":
                qs = parse_qs(parsed.query)
                proyecto = (qs.get("proyecto", ["Proyecto ZIP"])[0] or "Proyecto ZIP").strip()
                data = self._leer_cuerpo(MAX_ZIP_BYTES)
                with tempfile.TemporaryDirectory() as tmp:
                    _extraer_zip_seguro(data, Path(tmp))
                    hallazgos = escanear(Path(tmp))
                res = _ejecutar_pipeline(hallazgos, proyecto, f"{proyecto}.zip", self.dir_escaneos)
                self._enviar_json(res)
                return

            self._enviar_json({"error": "Endpoint no encontrado"}, HTTPStatus.NOT_FOUND)
        except (ValueError, zipfile.BadZipFile, json.JSONDecodeError) as exc:
            self.log_error("Solicitud inválida en %s: %s", parsed.path, exc)
            self._enviar_json({"error": "Solicitud inválida. Verifique los parámetros o el archivo enviado."},
                              HTTPStatus.BAD_REQUEST)
        except Exception as exc:  # noqa: BLE001
            self.log_error("Error interno en %s: %s", parsed.path, exc)
            self._enviar_json({"error": "Error interno al procesar la solicitud."},
                              HTTPStatus.INTERNAL_SERVER_ERROR)


def crear_servidor(
    host: str = "0.0.0.0",
    port: int = 8080,
    dir_escaneos: Path | None = None,
    auth: GestorAuth | None = None,
) -> ThreadingHTTPServer:
    class _Handler(VigiaQHandler):
        pass
    _Handler.dir_escaneos = dir_escaneos or DIR_ESCANEOS
    _Handler.dir_escaneos.mkdir(parents=True, exist_ok=True)
    _Handler.auth = auth if auth is not None else GestorAuth(
        usuario=os.environ.get("VIGIAQ_ADMIN_USER", "admin"),
        clave_o_hash=os.environ.get("VIGIAQ_PASSWORD_HASH") or os.environ.get("VIGIAQ_ADMIN_PASSWORD", ""),
        api_token=os.environ.get("VIGIAQ_API_TOKEN", ""),
        secreto_sesion=os.environ.get("VIGIAQ_SESSION_SECRET", ""),
    )
    return ThreadingHTTPServer((host, port), _Handler)


def main() -> int:
    parser = argparse.ArgumentParser(description=f"Servidor web {NOMBRE_PRODUCTO} v{__version__}")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--generar-credenciales", metavar="CONTRASENA", default=None,
                        help="Genera hash scrypt + API token + secreto de sesión listos para .env")
    parser.add_argument("--permitir-sin-auth", action="store_true",
                        help="Permite arrancar SIN autenticación en un host no local (NO recomendado)")
    args = parser.parse_args()
    if args.generar_credenciales is not None:
        print(f"VIGIAQ_ADMIN_USER=admin")
        print(f"VIGIAQ_PASSWORD_HASH={generar_hash_clave(args.generar_credenciales)}")
        print(f"VIGIAQ_API_TOKEN={secrets.token_urlsafe(32)}")
        print(f"VIGIAQ_SESSION_SECRET={secrets.token_hex(32)}")
        return 0
    auth = GestorAuth(
        usuario=os.environ.get("VIGIAQ_ADMIN_USER", "admin"),
        clave_o_hash=os.environ.get("VIGIAQ_PASSWORD_HASH") or os.environ.get("VIGIAQ_ADMIN_PASSWORD", ""),
        api_token=os.environ.get("VIGIAQ_API_TOKEN", ""),
        secreto_sesion=os.environ.get("VIGIAQ_SESSION_SECRET", ""),
    )
    verificar_arranque_seguro(args.host, auth.activo, args.permitir_sin_auth)
    srv = crear_servidor(args.host, args.port, auth=auth)
    modo_auth = "ACTIVA (scrypt + HMAC-SHA256 / Bearer)" if srv.RequestHandlerClass.auth.activo else "ABIERTA (configure VIGIAQ_PASSWORD_HASH en .env)"
    print(f"{NOMBRE_PRODUCTO} Web v{__version__} escuchando en http://{args.host}:{args.port} · Seguridad: {modo_auth}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
