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
import io
import json
import re
import subprocess
import sys
import tempfile
import uuid
import zipfile
from collections import Counter
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent))

from cbom_scanner import NOMBRE_PRODUCTO, __version__
from cbom_scanner.cbom_serializer import generar_cbom
from cbom_scanner.detectors import escanear
from cbom_scanner.detectors.live_tls import escanear_tls_en_vivo
from cbom_scanner.report import generar_informe
from cbom_scanner.risk_engine import es_post_cuantico, evaluar
from cbom_scanner.triage import triar

MAX_ZIP_BYTES = 50 * 1024 * 1024  # 50 MB
ARCHIVOS_PERMITIDOS = {"bom.json", "informe_cbom.html", "informe_cbom.md"}
RE_SCAN_ID = re.compile(r"^[a-f0-9]{12}$")
RE_GIT_URL = re.compile(r"^https://[A-Za-z0-9._-]+/[A-Za-z0-9._/-]+(?:\.git)?$")

DIR_ESCANEOS = Path(__file__).resolve().parent / "escaneos"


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
    html, md = generar_informe(hallazgos, nombre_proyecto, objetivo)
    (salida / "bom.json").write_text(bom_json, encoding="utf-8")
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
  <h1>{NOMBRE_PRODUCTO} <small style="color:var(--accent);font-size:.55em;">v{__version__}</small></h1>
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
</script>
</body>
</html>"""


class VigiaQHandler(BaseHTTPRequestHandler):
    dir_escaneos: Path = DIR_ESCANEOS

    def _enviar_json(self, payload: dict, status: int = HTTPStatus.OK) -> None:
        cuerpo = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(cuerpo)))
        self.end_headers()
        self.wfile.write(cuerpo)

    def _leer_cuerpo(self, max_bytes: int = MAX_ZIP_BYTES) -> bytes:
        tam = int(self.headers.get("Content-Length", "0"))
        if tam <= 0 or tam > max_bytes:
            raise ValueError(f"Tamaño de cuerpo inválido ({tam} bytes; máximo {max_bytes}).")
        return self.rfile.read(tam)

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path == "/":
            cuerpo = UI_HTML.encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(cuerpo)))
            self.end_headers()
            self.wfile.write(cuerpo)
            return

        if parsed.path == "/api/health":
            self._enviar_json({"status": "ok", "producto": NOMBRE_PRODUCTO, "version": __version__})
            return

        if parsed.path.startswith("/descargas/"):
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
                    self.end_headers()
                    self.wfile.write(data)
                    return
            self._enviar_json({"error": "Archivo no encontrado"}, HTTPStatus.NOT_FOUND)
            return

        self._enviar_json({"error": "Ruta no encontrada"}, HTTPStatus.NOT_FOUND)

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        try:
            if parsed.path == "/api/scan-tls":
                datos = json.loads(self._leer_cuerpo(65536).decode("utf-8"))
                url = (datos.get("url") or "").strip()
                if not url:
                    raise ValueError("Debe proporcionar un dominio o URL HTTPS.")
                proyecto = (datos.get("proyecto") or url).strip()
                hallazgos = escanear_tls_en_vivo(url)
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
            self._enviar_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
        except Exception as exc:  # noqa: BLE001
            self._enviar_json({"error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)


def crear_servidor(host: str = "0.0.0.0", port: int = 8080, dir_escaneos: Path | None = None) -> ThreadingHTTPServer:
    class _Handler(VigiaQHandler):
        pass
    _Handler.dir_escaneos = dir_escaneos or DIR_ESCANEOS
    _Handler.dir_escaneos.mkdir(parents=True, exist_ok=True)
    return ThreadingHTTPServer((host, port), _Handler)


def main() -> int:
    parser = argparse.ArgumentParser(description=f"Servidor web {NOMBRE_PRODUCTO} v{__version__}")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args()
    srv = crear_servidor(args.host, args.port)
    print(f"{NOMBRE_PRODUCTO} Web v{__version__} escuchando en http://{args.host}:{args.port}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
