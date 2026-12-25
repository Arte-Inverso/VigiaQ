"""Ingesta estándar SARIF 2.1.0 (VigiaQ v0.4).

Permite importar resultados de herramientas defensivas externas (Trivy, Semgrep,
CodeQL, Nuclei en alcance autorizado) y unificarlos en el informe ejecutivo,
el Grafo CBOM y la puerta CI de VigiaQ.
"""
from __future__ import annotations

import json
from pathlib import Path

from .models import Fuente, Hallazgo, Proposito


def _familia_desde_sarif(nivel: str, regla: str, mensaje: str) -> str:
    texto = f"{regla} {mensaje}".lower()
    if any(k in texto for k in ("secret", "password", "token", "credential", "api_key", "aws")):
        return "secreto_expuesto"
    if any(k in texto for k in ("md5",)):
        return "md5"
    if any(k in texto for k in ("sha1", "sha-1")):
        return "sha1"
    if any(k in texto for k in ("rsa",)):
        return "rsa"
    if any(k in texto for k in ("tls", "ssl")):
        return "protocolo_tls"
    if nivel == "error":
        return "exposicion_critica"
    if nivel == "warning":
        return "exposicion_red"
    return "lib"


def cargar_sarif(ruta: Path) -> list[Hallazgo]:
    """Lee un archivo SARIF 2.1.0 y lo convierte en hallazgos compatibles con VigiaQ."""
    datos = json.loads(ruta.read_text(encoding="utf-8"))
    out: list[Hallazgo] = []
    for run in datos.get("runs") or []:
        herramienta = (
            ((run.get("tool") or {}).get("driver") or {}).get("name")
            or "SARIF"
        )
        for res in run.get("results") or []:
            regla = str(res.get("ruleId") or "regla")
            nivel = str(res.get("level") or "warning").lower()
            mensaje = str((res.get("message") or {}).get("text") or regla).strip()
            locs = res.get("locations") or []
            archivo = "sarif-externo"
            linea = 0
            if locs:
                phys = (locs[0].get("physicalLocation") or {})
                uri = (phys.get("artifactLocation") or {}).get("uri") or ""
                if uri:
                    archivo = uri.replace("\\", "/").removeprefix("file:///")
                linea = int((phys.get("region") or {}).get("startLine") or 0)

            fam = _familia_desde_sarif(nivel, regla, mensaje)
            out.append(Hallazgo(
                fuente=Fuente.CONFIGURACION,
                archivo=archivo,
                linea=linea,
                nombre=f"[{herramienta}] {regla}",
                familia=fam,
                detalles={"sarif_tool": herramienta, "sarif_rule": regla, "sarif_level": nivel},
                proposito=Proposito.DESCONOCIDO,
                snippet=mensaje[:160],
                confianza=0.90,
            ))
    return out
