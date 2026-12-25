"""Detector 8 (VigiaQ v0.4) — reglas declarativas personalizadas en YAML o JSON.

Permite a equipos y comunidad agregar nuevas firmas de detección sin modificar
código Python. Soporta JSON nativo y YAML declarativo ligero sin requerir PyYAML
(si PyYAML está instalado, lo usa automáticamente).
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from ..models import Fuente, Hallazgo, Proposito
from .util import iterar_archivos, leer_texto, ruta_relativa

_PROPOSITOS = {p.value: p for p in Proposito}


def _parsear_yaml_ligero(texto: str) -> list[dict]:
    """Parser ligero para listas de reglas YAML (sin dependencias externas)."""
    try:
        import yaml  # type: ignore
        data = yaml.safe_load(texto)
        if isinstance(data, dict):
            return list(data.get("reglas") or data.get("rules") or [])
        return list(data) if isinstance(data, list) else []
    except ImportError:
        pass

    reglas: list[dict] = []
    actual: dict | None = None
    for cruda in texto.splitlines():
        linea = cruda.strip()
        if not linea or linea.startswith("#") or linea in ("reglas:", "rules:"):
            continue
        if linea.startswith("- "):
            if actual:
                reglas.append(actual)
            actual = {}
            linea = linea[2:].strip()
        if actual is None or ":" not in linea:
            continue
        clave, valor = linea.split(":", 1)
        clave = clave.strip()
        valor = valor.strip()
        if valor.startswith("[") and valor.endswith("]"):
            items = [x.strip().strip("\"'") for x in valor[1:-1].split(",") if x.strip()]
            actual[clave] = items
        else:
            if (valor.startswith('"') and valor.endswith('"')) or (valor.startswith("'") and valor.endswith("'")):
                valor = valor[1:-1]
            actual[clave] = valor
    if actual:
        reglas.append(actual)
    return reglas


def cargar_reglas(ruta: Path) -> list[dict]:
    """Carga y compila reglas desde un archivo .yaml/.yml/.json."""
    texto = ruta.read_text(encoding="utf-8")
    if ruta.suffix.lower() == ".json":
        data = json.loads(texto)
        crudas = data.get("reglas", data.get("rules", [])) if isinstance(data, dict) else data
    else:
        crudas = _parsear_yaml_ligero(texto)

    compiladas: list[dict] = []
    for r in crudas:
        if not isinstance(r, dict) or not r.get("regex"):
            continue
        exts = r.get("extensiones") or r.get("extensions") or []
        if isinstance(exts, str):
            exts = [x.strip() for x in exts.split(",") if x.strip()]
        compiladas.append({
            "id": str(r.get("id") or r.get("nombre") or "regla-custom"),
            "nombre": str(r.get("nombre") or r.get("name") or r.get("id") or "Regla personalizada"),
            "regex": re.compile(str(r["regex"])),
            "familia": str(r.get("familia") or "lib").lower(),
            "proposito": _PROPOSITOS.get(str(r.get("proposito") or "").lower(), Proposito.DESCONOCIDO),
            "extensiones": {e.lower() if e.startswith(".") else f".{e.lower()}" for e in exts},
            "confianza": float(r.get("confianza", 0.85)),
        })
    return compiladas


def detectar_con_reglas(
    raiz: Path,
    ruta_reglas: Path,
    excluidos: set[str] | None = None,
) -> list[Hallazgo]:
    """Ejecuta reglas declarativas personalizadas sobre el repositorio."""
    reglas = cargar_reglas(ruta_reglas)
    if not reglas:
        return []
    out: list[Hallazgo] = []
    for p in iterar_archivos(raiz, excluidos):
        suf = p.suffix.lower()
        aplicables = [r for r in reglas if not r["extensiones"] or suf in r["extensiones"]]
        if not aplicables:
            continue
        texto = leer_texto(p)
        if not texto:
            continue
        rel = ruta_relativa(p, raiz)
        for linea_no, linea in enumerate(texto.splitlines(), start=1):
            limpia = linea.lstrip()
            if not limpia or limpia.startswith(("#", "//")):
                continue
            for r in aplicables:
                if r["regex"].search(linea):
                    out.append(Hallazgo(
                        fuente=Fuente.CONFIGURACION if suf in (".yml", ".yaml", ".json", ".conf", ".tf", ".env") else Fuente.CODIGO,
                        archivo=rel,
                        linea=linea_no,
                        nombre=r["nombre"],
                        familia=r["familia"],
                        detalles={"regla_custom": r["id"]},
                        proposito=r["proposito"],
                        snippet=limpia[:160],
                        confianza=r["confianza"],
                    ))
    return out
