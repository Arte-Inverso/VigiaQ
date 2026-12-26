"""Detector 6 (VigiaQ v0.3) — secretos y credenciales expuestas en código y configuraciones.

Diseñado frente a intrusiones a velocidad de máquina (Microsoft Security / ColCERT):
detecta credenciales de BD, llaves de nube/API y webhooks públicos hardcodeados,
enmascarando SIEMPRE el valor real antes de guardarlo en `snippet`, `bom.json` o informes.
"""
from __future__ import annotations

import re
from pathlib import Path

from ..models import Fuente, Hallazgo, Proposito
from .util import iterar_archivos, leer_texto, ruta_relativa

SUFIJOS_SECRETOS = {
    ".env", ".py", ".js", ".ts", ".jsx", ".tsx", ".go", ".java", ".php",
    ".yml", ".yaml", ".json", ".toml", ".ini", ".conf", ".cfg", ".properties",
    ".tf", ".xml", ".sh",
}

PLACEHOLDERS = (
    "example", "ejemplo", "changeme", "your_", "tu_", "placeholder",
    "dummy", "fake", "test", "xxxx", "****", "<", "${", "{{",
)


def _enmascarar(valor: str) -> str:
    """Redacta el secreto conservando como máximo 4 caracteres al inicio y al final."""
    v = valor.strip()
    if len(v) <= 8:
        return "****"
    return f"{v[:4]}****{v[-4:]}"


def _es_placeholder(valor: str) -> bool:
    bajo = valor.strip().lower()
    if len(bajo) < 6:
        return True
    # Filtrar interpolaciones dinámicas (f-strings Python `{self.PASS}`, `${VAR}`, `{{var}}`)
    if ("{" in bajo and "}" in bajo) or bajo.startswith("$"):
        return True
    return any(p in bajo for p in PLACEHOLDERS)


def _enmascarar_linea(linea: str, secreto: str) -> str:
    return linea.replace(secreto, _enmascarar(secreto)).strip()[:160]


# (regex, nombre_hallazgo, grupo_secreto, confianza)
PATRONES_SECRETOS = (
    (
        re.compile(r"\b(AKIA[0-9A-Z]{16})\b"),
        "Clave de acceso AWS hardcodeada (AKIA)",
        1,
        0.95,
    ),
    (
        re.compile(r"\b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
        "Token personal de GitHub expuesto",
        1,
        0.95,
    ),
    (
        re.compile(r"\b(sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}|sk_live_[A-Za-z0-9]{16,})\b"),
        "Llave API secreta expuesta (OpenAI/Anthropic/Stripe)",
        1,
        0.92,
    ),
    (
        re.compile(r"\b(AIza[0-9A-Za-z_-]{35})\b"),
        "Llave API de Google/Gemini expuesta",
        1,
        0.95,
    ),
    (
        re.compile(r"(https://(?:hooks\.slack\.com/services|discord(?:app)?\.com/api/webhooks)/[^\s\"'<>]+)"),
        "Webhook público hardcodeado (vector de exfiltración)",
        1,
        0.90,
    ),
    (
        re.compile(r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis)://[^:\s/]+:([^@\s/\"']+)@"),
        "Credencial de base de datos en URI de conexión",
        1,
        0.95,
    ),
    (
        re.compile(
            r"(?i)\b(?:DB_PASSWORD|DATABASE_PASSWORD|JWT_SECRET|API_SECRET|APP_SECRET|PRIVATE_TOKEN)"
            r"\s*[:=]\s*[\"']?([^\s\"'#;]{8,})[\"']?"
        ),
        "Secreto o contraseña en texto plano en configuración",
        1,
        0.85,
    ),
    (
        re.compile(
            r"""(?i)["'](?:password|passwd|clave|pwd)["']\s*:\s*["']([^"'\n\r]{6,})["']"""
        ),
        "Contraseña literal en diccionario/objeto (código fuente)",
        1,
        0.88,
    ),
)

RE_LOG_SECRETO = re.compile(
    r"\b(?:print|console\.log|logger\.\w+|logging\.\w+)\s*\([^)]*\b"
    r"(DB_URL|DATABASE_URL|POSTGRES_PASSWORD|DB_PASSWORD|JWT_SECRET|SECRET_KEY|API_KEY|API_SECRET)\b"
)


def detectar(raiz: Path, excluidos: set[str] | None = None) -> list[Hallazgo]:
    out: list[Hallazgo] = []
    for p in iterar_archivos(raiz, excluidos):
        nombre_l = p.name.lower()
        es_env = nombre_l == ".env" or nombre_l.startswith(".env.")
        if p.suffix.lower() not in SUFIJOS_SECRETOS and not es_env:
            continue
        if nombre_l.endswith((".example", ".sample", ".template")):
            continue
        texto = leer_texto(p)
        if not texto:
            continue
        rel = ruta_relativa(p, raiz)
        for linea_no, linea in enumerate(texto.splitlines(), start=1):
            limpia = linea.lstrip()
            if not limpia or limpia.startswith(("#", "//")):
                continue
            for regex, titulo, grp, conf in PATRONES_SECRETOS:
                for m in regex.finditer(linea):
                    secreto = m.group(grp)
                    if _es_placeholder(secreto):
                        continue
                    snippet_seguro = _enmascarar_linea(linea, secreto)
                    out.append(Hallazgo(
                        fuente=Fuente.CONFIGURACION,
                        archivo=rel,
                        linea=linea_no,
                        nombre=titulo,
                        familia="secreto_expuesto",
                        detalles={"redacted": _enmascarar(secreto)},
                        proposito=Proposito.DESCONOCIDO,
                        snippet=snippet_seguro,
                        confianza=conf,
                    ))
            m_log = RE_LOG_SECRETO.search(linea)
            if m_log:
                out.append(Hallazgo(
                    fuente=Fuente.CODIGO,
                    archivo=rel,
                    linea=linea_no,
                    nombre=f"Posible fuga de credencial en logs/consola ({m_log.group(1)})",
                    familia="exposicion_red",
                    detalles={"variable_log": m_log.group(1)},
                    proposito=Proposito.DESCONOCIDO,
                    snippet=limpia[:160],
                    confianza=0.85,
                ))
    return out
