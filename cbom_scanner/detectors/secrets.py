"""Detector 6 (VigiaQ v0.4.2) — secretos, credenciales y fugas en logs (con AST en Python).

Diseñado frente a intrusiones a velocidad de máquina (Microsoft Security / ColCERT):
  - En Python (`.py`) usa `ast` para distinguir con precisión entre:
      * generación segura (`secrets.token_hex(32)`, `os.getenv("VAR")`) → sin falso positivo,
      * fallback literal peligroso (`os.getenv("DB_URL", "postgres://u:pass@host/db")`) → CRÍTICO,
      * fuga real en logs (`print(DB_URL)`, `print(f"{DB_URL}")`, `logger.info(DB_URL)`) vs.
        texto estático inocuo (`print("Conectándose a DB_URL...")`).
  - Enmascara SIEMPRE el valor real antes de guardarlo en `snippet`, `bom.json` o informes.
"""
from __future__ import annotations

import ast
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

NOMBRES_SECRETO_VAR = {
    "DB_PASSWORD", "DATABASE_PASSWORD", "POSTGRES_PASSWORD",
    "JWT_SECRET", "API_SECRET", "APP_SECRET", "PRIVATE_TOKEN", "SECRET_KEY",
}

NOMBRES_LOG_SENSIBLE = {
    "DB_URL", "DATABASE_URL", "POSTGRES_PASSWORD", "DB_PASSWORD",
    "JWT_SECRET", "SECRET_KEY", "API_KEY", "API_SECRET",
}

RE_DB_URI = re.compile(
    r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis)://[^:\s/]+:([^@\s/\"']+)@"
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


# Patrones de alta señal (aplican a texto/código de cualquier lenguaje)
PATRONES_ALTA_SENAL = (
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
        RE_DB_URI,
        "Credencial de base de datos en URI de conexión",
        1,
        0.95,
    ),
)

PATRON_CONFIG_PLANO = re.compile(
    r"(?i)\b(?:DB_PASSWORD|DATABASE_PASSWORD|POSTGRES_PASSWORD|JWT_SECRET|API_SECRET|APP_SECRET|PRIVATE_TOKEN)"
    r"\s*[:=]\s*[\"']?([^\s\"'#;()]{8,})[\"']?"
)

PATRON_DICT_PASSWORD = re.compile(
    r"""(?i)["'](?:password|passwd|clave|pwd)["']\s*:\s*["']([^"'\n\r]{6,})["']"""
)

# Para JS/TS/Go/Java: exige variable real (sin comillas) o template literal `${VAR}`
RE_LOG_SECRETO_NO_PY = re.compile(
    r"\b(?:console\.log|logger\.\w+)\s*\([^)]*(?:\$\{|[(,\s])"
    r"(DB_URL|DATABASE_URL|POSTGRES_PASSWORD|DB_PASSWORD|JWT_SECRET|SECRET_KEY|API_KEY|API_SECRET)\b(?![\"'])"
)


def _nombre_objetivo_ast(nodo: ast.AST) -> str:
    if isinstance(nodo, ast.Name):
        return nodo.id
    if isinstance(nodo, ast.Attribute):
        return nodo.attr
    return ""


def _nombre_funcion_ast(func: ast.AST) -> str:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return _nombre_funcion_ast(func.value) + "." + func.attr
    return ""


def _extraer_literal_de_valor(nodo: ast.AST) -> str | None:
    """Devuelve el string literal si es constante o fallback literal en os.getenv / os.environ.get."""
    if isinstance(nodo, ast.Constant) and isinstance(nodo.value, str):
        return nodo.value
    if isinstance(nodo, ast.Call):
        fn = _nombre_funcion_ast(nodo.func)
        if fn in ("os.getenv", "getenv", "os.environ.get", "environ.get"):
            # Inspeccionar el 2.º argumento posicional o kwarg `default`
            if len(nodo.args) >= 2 and isinstance(nodo.args[1], ast.Constant) and isinstance(nodo.args[1].value, str):
                return nodo.args[1].value
            for kw in nodo.keywords:
                if kw.arg == "default" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                    return kw.value.value
    return None


def _vars_sensibles_en_expr(nodo: ast.AST) -> list[str]:
    """Encuentra referencias reales a variables sensibles (Name/Attribute) ignorando strings estáticos."""
    encontradas: list[str] = []
    if isinstance(nodo, ast.Constant):
        return encontradas
    if isinstance(nodo, ast.Name):
        if nodo.id.upper() in NOMBRES_LOG_SENSIBLE:
            encontradas.append(nodo.id)
        return encontradas
    if isinstance(nodo, ast.Attribute):
        if nodo.attr.upper() in NOMBRES_LOG_SENSIBLE:
            encontradas.append(nodo.attr)
        return encontradas
    if isinstance(nodo, ast.JoinedStr):
        for parte in nodo.values:
            if isinstance(parte, ast.FormattedValue):
                encontradas.extend(_vars_sensibles_en_expr(parte.value))
        return encontradas
    for hijo in ast.iter_child_nodes(nodo):
        encontradas.extend(_vars_sensibles_en_expr(hijo))
    return encontradas


def _analizar_python_ast(texto: str, rel: str) -> list[Hallazgo]:
    """Análisis preciso por AST para archivos .py (evita falsos positivos en llamadas y textos estáticos)."""
    out: list[Hallazgo] = []
    lineas = texto.splitlines()
    try:
        arbol = ast.parse(texto)
    except SyntaxError:
        return out

    for nodo in ast.walk(arbol):
        # 1. Asignaciones a variables sensibles (`JWT_SECRET = "..."` o `os.getenv("JWT_SECRET", "fijo")`)
        if isinstance(nodo, (ast.Assign, ast.AnnAssign)):
            targets = nodo.targets if isinstance(nodo, ast.Assign) else [nodo.target]
            valor = nodo.value
            if valor is None:
                continue
            for t in targets:
                nombre_var = _nombre_objetivo_ast(t).upper()
                if nombre_var not in NOMBRES_SECRETO_VAR:
                    continue
                literal = _extraer_literal_de_valor(valor)
                if not literal or _es_placeholder(literal):
                    continue
                ln = getattr(nodo, "lineno", 1)
                raw_ln = lineas[ln - 1] if ln <= len(lineas) else ""
                out.append(Hallazgo(
                    fuente=Fuente.CONFIGURACION,
                    archivo=rel,
                    linea=ln,
                    nombre="Secreto o contraseña en texto plano en configuración",
                    familia="secreto_expuesto",
                    detalles={"redacted": _enmascarar(literal), "variable": nombre_var},
                    proposito=Proposito.DESCONOCIDO,
                    snippet=_enmascarar_linea(raw_ln, literal),
                    confianza=0.92,
                ))

        # 2. Contraseñas literales dentro de diccionarios Python (`{"password": "..."}`)
        elif isinstance(nodo, ast.Dict):
            for k, v in zip(nodo.keys, nodo.values):
                if (
                    isinstance(k, ast.Constant) and isinstance(k.value, str)
                    and k.value.lower() in ("password", "passwd", "clave", "pwd")
                    and isinstance(v, ast.Constant) and isinstance(v.value, str)
                    and not _es_placeholder(v.value)
                ):
                    ln = getattr(v, "lineno", getattr(nodo, "lineno", 1))
                    raw_ln = lineas[ln - 1] if ln <= len(lineas) else ""
                    out.append(Hallazgo(
                        fuente=Fuente.CODIGO,
                        archivo=rel,
                        linea=ln,
                        nombre="Contraseña literal en diccionario/objeto (código fuente)",
                        familia="secreto_expuesto",
                        detalles={"redacted": _enmascarar(v.value)},
                        proposito=Proposito.DESCONOCIDO,
                        snippet=_enmascarar_linea(raw_ln, v.value),
                        confianza=0.92,
                    ))

        # 3. Fugas reales de credenciales en print / logger (solo expresiones reales o f-strings)
        elif isinstance(nodo, ast.Call):
            fn = _nombre_funcion_ast(nodo.func)
            es_log = fn == "print" or fn.startswith(("logger.", "logging."))
            if not es_log:
                continue
            vars_exp: list[str] = []
            for arg in nodo.args:
                vars_exp.extend(_vars_sensibles_en_expr(arg))
            for kw in nodo.keywords:
                vars_exp.extend(_vars_sensibles_en_expr(kw.value))
            if vars_exp:
                ln = getattr(nodo, "lineno", 1)
                raw_ln = lineas[ln - 1].strip() if ln <= len(lineas) else ""
                var_u = vars_exp[0]
                out.append(Hallazgo(
                    fuente=Fuente.CODIGO,
                    archivo=rel,
                    linea=ln,
                    nombre=f"Posible fuga de credencial en logs/consola ({var_u})",
                    familia="exposicion_red",
                    detalles={"variable_log": var_u},
                    proposito=Proposito.DESCONOCIDO,
                    snippet=raw_ln[:160],
                    confianza=0.90,
                ))
    return out


def detectar(raiz: Path, excluidos: set[str] | None = None) -> list[Hallazgo]:
    out: list[Hallazgo] = []
    for p in iterar_archivos(raiz, excluidos):
        nombre_l = p.name.lower()
        suf = p.suffix.lower()
        es_env = nombre_l == ".env" or nombre_l.startswith(".env.")
        if suf not in SUFIJOS_SECRETOS and not es_env:
            continue
        if nombre_l.endswith((".example", ".sample", ".template")):
            continue
        texto = leer_texto(p)
        if not texto:
            continue
        rel = ruta_relativa(p, raiz)

        # Patrones universales de alta señal (AWS, GitHub, OpenAI/Stripe, Gemini, Webhooks, URIs de BD)
        for linea_no, linea in enumerate(texto.splitlines(), start=1):
            limpia = linea.lstrip()
            if not limpia or limpia.startswith(("#", "//")):
                continue
            for regex, titulo, grp, conf in PATRONES_ALTA_SENAL:
                for m in regex.finditer(linea):
                    secreto = m.group(grp)
                    if _es_placeholder(secreto):
                        continue
                    out.append(Hallazgo(
                        fuente=Fuente.CONFIGURACION,
                        archivo=rel,
                        linea=linea_no,
                        nombre=titulo,
                        familia="secreto_expuesto",
                        detalles={"redacted": _enmascarar(secreto)},
                        proposito=Proposito.DESCONOCIDO,
                        snippet=_enmascarar_linea(linea, secreto),
                        confianza=conf,
                    ))

        if suf == ".py":
            out.extend(_analizar_python_ast(texto, rel))
        else:
            for linea_no, linea in enumerate(texto.splitlines(), start=1):
                limpia = linea.lstrip()
                if not limpia or limpia.startswith(("#", "//")):
                    continue
                for m in PATRON_CONFIG_PLANO.finditer(linea):
                    secreto = m.group(1)
                    if _es_placeholder(secreto):
                        continue
                    out.append(Hallazgo(
                        fuente=Fuente.CONFIGURACION,
                        archivo=rel,
                        linea=linea_no,
                        nombre="Secreto o contraseña en texto plano en configuración",
                        familia="secreto_expuesto",
                        detalles={"redacted": _enmascarar(secreto)},
                        proposito=Proposito.DESCONOCIDO,
                        snippet=_enmascarar_linea(linea, secreto),
                        confianza=0.85,
                    ))
                for m in PATRON_DICT_PASSWORD.finditer(linea):
                    secreto = m.group(1)
                    if _es_placeholder(secreto):
                        continue
                    out.append(Hallazgo(
                        fuente=Fuente.CODIGO,
                        archivo=rel,
                        linea=linea_no,
                        nombre="Contraseña literal en diccionario/objeto (código fuente)",
                        familia="secreto_expuesto",
                        detalles={"redacted": _enmascarar(secreto)},
                        proposito=Proposito.DESCONOCIDO,
                        snippet=_enmascarar_linea(linea, secreto),
                        confianza=0.88,
                    ))
                m_log = RE_LOG_SECRETO_NO_PY.search(linea)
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
