"""Detector 9 (VigiaQ v0.5) — auditoría pasiva Web/HTTP sobre un endpoint público (--url).

100% pasivo (una sola petición GET de solo lectura): inspecciona cabeceras de
seguridad, cookies, fugas de versión en Server/X-Powered-By, scripts CDN sin
integridad (SRI) y almacenamiento de tokens en localStorage.
"""
from __future__ import annotations

import re
import ssl
import urllib.error
import urllib.request
from urllib.parse import urlparse

from .. import NOMBRE_PRODUCTO, __version__
from ..models import Fuente, Hallazgo, Proposito

RE_SCRIPT_SRC = re.compile(r'<script\b([^>]*\bsrc\s*=\s*["\'](https?://[^"\']+)["\'][^>]*)>', re.I)
RE_INTEGRITY = re.compile(r'\bintegrity\s*=\s*["\']sha(?:256|384|512)-', re.I)
RE_LOCALSTORAGE_TOKEN = re.compile(
    r'localStorage\.setItem\s*\(\s*["\']([^"\']*(?:token|jwt|auth|session|secret)[^"\']*)["\']', re.I
)
RE_VERSION_SERVER = re.compile(r"(nginx|apache|iis|php|express|python|gunicorn|uvicorn)/[\d.]+", re.I)


def analizar_respuesta_http(url: str, headers: dict[str, str], body: str) -> list[Hallazgo]:
    """Analiza cabeceras y HTML ya descargados (útil para pruebas deterministas sin red)."""
    hdrs = {k.lower(): v for k, v in headers.items()}
    parsed = urlparse(url if "://" in url else f"https://{url}")
    host = parsed.netloc or url
    out: list[Hallazgo] = []

    if parsed.scheme == "https" and "strict-transport-security" not in hdrs:
        out.append(Hallazgo(
            fuente=Fuente.CONFIGURACION, archivo=host, linea=0,
            nombre="Cabecera HSTS ausente (Strict-Transport-Security)",
            familia="web_header_faltante", detalles={"header": "Strict-Transport-Security"},
            proposito=Proposito.INTERCAMBIO_LLAVES,
            snippet=f"{url} sin Strict-Transport-Security", confianza=0.95,
        ))

    if "content-security-policy" not in hdrs:
        out.append(Hallazgo(
            fuente=Fuente.CONFIGURACION, archivo=host, linea=0,
            nombre="Cabecera CSP ausente (Content-Security-Policy)",
            familia="web_header_faltante", detalles={"header": "Content-Security-Policy"},
            proposito=Proposito.DESCONOCIDO,
            snippet=f"{url} sin Content-Security-Policy", confianza=0.95,
        ))

    if "x-frame-options" not in hdrs and "frame-ancestors" not in hdrs.get("content-security-policy", "").lower():
        out.append(Hallazgo(
            fuente=Fuente.CONFIGURACION, archivo=host, linea=0,
            nombre="Protección anti-clickjacking ausente (X-Frame-Options / frame-ancestors)",
            familia="web_header_faltante", detalles={"header": "X-Frame-Options"},
            proposito=Proposito.DESCONOCIDO,
            snippet=f"{url} sin X-Frame-Options", confianza=0.90,
        ))

    if hdrs.get("x-content-type-options", "").lower() != "nosniff":
        out.append(Hallazgo(
            fuente=Fuente.CONFIGURACION, archivo=host, linea=0,
            nombre="Cabecera X-Content-Type-Options: nosniff ausente",
            familia="web_header_faltante", detalles={"header": "X-Content-Type-Options"},
            proposito=Proposito.DESCONOCIDO,
            snippet=f"{url} sin nosniff", confianza=0.90,
        ))

    for hname in ("server", "x-powered-by"):
        val = hdrs.get(hname, "")
        if val and RE_VERSION_SERVER.search(val):
            out.append(Hallazgo(
                fuente=Fuente.CONFIGURACION, archivo=host, linea=0,
                nombre=f"Fuga de versión de software en cabecera {hname} ({val[:60]})",
                familia="web_info_leak", detalles={"header": hname, "valor": val[:60]},
                proposito=Proposito.DESCONOCIDO,
                snippet=f"{hname}: {val[:100]}", confianza=0.90,
            ))

    set_cookie = hdrs.get("set-cookie", "")
    if set_cookie:
        sc_low = set_cookie.lower()
        faltantes = [f for f in ("httponly", "secure", "samesite") if f not in sc_low]
        if faltantes:
            out.append(Hallazgo(
                fuente=Fuente.CONFIGURACION, archivo=host, linea=0,
                nombre=f"Cookie de respuesta sin banderas de seguridad ({', '.join(faltantes)})",
                familia="web_cookie_insegura", detalles={"faltantes": faltantes},
                proposito=Proposito.DESCONOCIDO,
                snippet=f"Set-Cookie sin {', '.join(faltantes)}", confianza=0.90,
            ))

    # Análisis pasivo del HTML
    cdns_sin_sri: list[str] = []
    for m in RE_SCRIPT_SRC.finditer(body):
        attrs, src = m.group(1), m.group(2)
        src_host = urlparse(src).netloc.lower()
        if src_host and src_host != host.lower() and "cloudflareinsights.com" not in src_host:
            if not RE_INTEGRITY.search(attrs):
                cdns_sin_sri.append(src)
    if cdns_sin_sri:
        out.append(Hallazgo(
            fuente=Fuente.CODIGO, archivo=host, linea=0,
            nombre=f"Scripts externos CDN sin Subresource Integrity (SRI) ({len(cdns_sin_sri)})",
            familia="web_cdn_sin_sri", detalles={"scripts": cdns_sin_sri[:5]},
            proposito=Proposito.DESCONOCIDO,
            snippet=", ".join(cdns_sin_sri[:2])[:160], confianza=0.90,
        ))

    m_ls = RE_LOCALSTORAGE_TOKEN.search(body)
    if m_ls:
        out.append(Hallazgo(
            fuente=Fuente.CODIGO, archivo=host, linea=0,
            nombre=f"Token de sesión almacenado en localStorage ({m_ls.group(1)})",
            familia="web_token_localstorage", detalles={"clave": m_ls.group(1)},
            proposito=Proposito.DESCONOCIDO,
            snippet=m_ls.group(0)[:160], confianza=0.92,
        ))

    return out


def escanear_web_pasivo(destino: str, timeout: int = 10) -> list[Hallazgo]:
    """Ejecuta una única petición GET pasiva y analiza cabeceras + HTML público.

    S2 (uso responsable): el User-Agent se identifica honestamente como VigiaQ
    (sin suplantar un navegador) y referencia el repositorio para que el
    operador del objetivo pueda reconocer la auditoría y contactar al operador.
    """
    url = destino.strip()
    if "://" not in url:
        url = f"https://{url}"
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": f"{NOMBRE_PRODUCTO}/{__version__} "
                          "(auditoría CBOM pasiva; +https://github.com/Arte-Inverso/VigiaQ)",
        },
    )
    ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            headers = dict(resp.headers.items())
            body = resp.read(250_000).decode("utf-8", errors="ignore")
            return analizar_respuesta_http(resp.geturl() or url, headers, body)
    except urllib.error.HTTPError as exc:
        # Incluso en 401/403/404 podemos auditar cabeceras HTTP pasivas
        headers = dict(exc.headers.items()) if exc.headers else {}
        return analizar_respuesta_http(url, headers, "")
    except Exception:  # noqa: BLE001
        return []
