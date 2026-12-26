#!/usr/bin/env python3
"""Servidor MCP nativo de VigiaQ v0.4 (JSON-RPC 2.0 sobre stdio, sin dependencias extra).

Permite que cualquier cliente MCP (Cursor, Claude Desktop, VS Code, Antigravity)
consulte el inventario CBOM CycloneDX 1.6, inspeccione TLS en vivo, obtenga
parches de remediación o ingiera archivos SARIF 2.1.0 directamente.

Ejemplo de configuración MCP:
{
  "mcpServers": {
    "vigiaq": {
      "command": "python",
      "args": ["/ruta/a/VigiaQ/mcp_server.py"]
    }
  }
}
"""
from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from cbom_scanner import NOMBRE_PRODUCTO, __version__
from cbom_scanner.cbom_serializer import generar_cbom
from cbom_scanner.detectors import escanear
from cbom_scanner.detectors.custom_rules import detectar_con_reglas
from cbom_scanner.detectors.live_tls import escanear_tls_en_vivo
from cbom_scanner.detectors.live_web import escanear_web_pasivo
from cbom_scanner.graph import construir_grafo
from cbom_scanner.remediate import generar_parches, renderizar_parches_md
from cbom_scanner.risk_engine import es_post_cuantico, evaluar
from cbom_scanner.sarif_ingest import cargar_sarif
from cbom_scanner.toxic import detectar_combinaciones_toxicas
from cbom_scanner.triage import triar

PROTOCOL_VERSION = "2024-11-05"

TOOLS = [
    {
        "name": "vigiaq_scan_repo",
        "description": (
            "Escanea un repositorio local con VigiaQ v0.4 (certificados, configs, código AST/estructural, "
            "dependencias, secretos enmascarados y exposición Docker/SSH) y devuelve resumen de riesgos "
            "NIST IR 8547 / HNDL, grafo de activos y CBOM CycloneDX 1.6 opcional."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "ruta": {"type": "string", "description": "Ruta local del repositorio a escanear."},
                "proyecto": {"type": "string", "description": "Nombre del proyecto (opcional)."},
                "ruta_reglas": {"type": "string", "description": "Ruta opcional a archivo YAML/JSON de reglas personalizadas."},
                "incluir_cbom": {"type": "boolean", "description": "Si es true, incluye el JSON CycloneDX 1.6 completo."},
            },
            "required": ["ruta"],
        },
    },
    {
        "name": "vigiaq_scan_live_tls",
        "description": (
            "Inspecciona un endpoint HTTPS en producción en vivo: protocolo TLS, cipher suite, "
            "certificado X.509 y soporte del intercambio híbrido PQ/T X25519MLKEM768 (IETF RFC 10024)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "Dominio o URL HTTPS (ej. https://cloudflare.com)."},
            },
            "required": ["url"],
        },
    },
    {
        "name": "vigiaq_suggest_patches",
        "description": (
            "Escanea un repositorio y genera parches deterministas de auto-remediación en formato diff "
            "(MD5/SHA-1 -> SHA-256, nginx TLS 1.3 + X25519MLKEM768, Docker/SSH, Terraform, secretos)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "ruta": {"type": "string", "description": "Ruta local del repositorio."},
                "proyecto": {"type": "string", "description": "Nombre del proyecto (opcional)."},
            },
            "required": ["ruta"],
        },
    },
    {
        "name": "vigiaq_import_sarif",
        "description": (
            "Importa un archivo SARIF 2.1.0 (Trivy, Semgrep, CodeQL, Nuclei autorizado) y lo evalúa "
            "bajo el motor de riesgo unificado de VigiaQ."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "ruta_sarif": {"type": "string", "description": "Ruta al archivo .sarif / .json."},
            },
            "required": ["ruta_sarif"],
        },
    },
]


def _resumen_hallazgos(hallazgos, proyecto: str, objetivo: str, incluir_cbom: bool = False) -> dict:
    grafo = construir_grafo(hallazgos, proyecto)
    res = {
        "producto": f"{NOMBRE_PRODUCTO} v{__version__}",
        "proyecto": proyecto,
        "total": len(hallazgos),
        "por_nivel": dict(Counter(h.riesgo for h in hallazgos)),
        "hndl": sum(1 for h in hallazgos if h.hndl),
        "post_cuanticos": sum(1 for h in hallazgos if es_post_cuantico(h)),
        "combinaciones_toxicas": detectar_combinaciones_toxicas(hallazgos),
        "grafo_resumen": grafo["resumen"],
        "top_hallazgos": [
            {
                "riesgo": h.riesgo,
                "nombre": h.nombre,
                "ubicacion": h.ubicacion,
                "familia": h.familia,
                "hndl": h.hndl,
                "plazo": h.plazo,
                "recomendacion": h.recomendacion,
            }
            for h in hallazgos[:20]
        ],
    }
    if incluir_cbom:
        res["cbom_cyclonedx_1_6"] = json.loads(generar_cbom(hallazgos, proyecto, objetivo))
    return res


def ejecutar_herramienta(nombre: str, args: dict) -> dict:
    """Ejecuta una herramienta MCP y devuelve el resultado estructurado."""
    if nombre == "vigiaq_scan_repo":
        raiz = Path(str(args.get("ruta") or "")).resolve()
        if not raiz.exists():
            raise ValueError(f"La ruta no existe: {raiz}")
        proyecto = str(args.get("proyecto") or raiz.name)
        brutos = escanear(raiz)
        if args.get("ruta_reglas"):
            brutos.extend(detectar_con_reglas(raiz, Path(str(args["ruta_reglas"])).resolve()))
        hallazgos = evaluar(triar(brutos))
        return _resumen_hallazgos(hallazgos, proyecto, str(raiz), incluir_cbom=bool(args.get("incluir_cbom")))

    if nombre == "vigiaq_scan_live_tls":
        url = str(args.get("url") or "").strip()
        if not url:
            raise ValueError("Debe indicar una URL o dominio HTTPS.")
        hallazgos = evaluar(triar(escanear_tls_en_vivo(url) + escanear_web_pasivo(url)))
        return _resumen_hallazgos(hallazgos, url, url, incluir_cbom=False)

    if nombre == "vigiaq_suggest_patches":
        raiz = Path(str(args.get("ruta") or "")).resolve()
        if not raiz.exists():
            raise ValueError(f"La ruta no existe: {raiz}")
        proyecto = str(args.get("proyecto") or raiz.name)
        hallazgos = evaluar(triar(escanear(raiz)))
        parches = generar_parches(hallazgos)
        return {
            "proyecto": proyecto,
            "total_parches": len(parches),
            "parches": parches,
            "markdown": renderizar_parches_md(parches, proyecto),
        }

    if nombre == "vigiaq_import_sarif":
        ruta = Path(str(args.get("ruta_sarif") or "")).resolve()
        if not ruta.exists():
            raise ValueError(f"Archivo SARIF no encontrado: {ruta}")
        hallazgos = evaluar(triar(cargar_sarif(ruta)))
        return _resumen_hallazgos(hallazgos, ruta.stem, str(ruta), incluir_cbom=False)

    raise KeyError(f"Herramienta MCP desconocida: {nombre}")


def procesar_mensaje(msg: dict) -> dict | None:
    """Procesa un mensaje JSON-RPC 2.0 MCP y devuelve la respuesta (o None si es notificación)."""
    req_id = msg.get("id")
    method = msg.get("method", "")
    params = msg.get("params") or {}

    if method == "notifications/initialized" or req_id is None:
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": NOMBRE_PRODUCTO.lower(), "version": __version__},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}

    if method == "tools/call":
        tool_name = str(params.get("name") or "")
        tool_args = params.get("arguments") or {}
        try:
            resultado = ejecutar_herramienta(tool_name, tool_args)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(resultado, ensure_ascii=False, indent=2)}],
                    "isError": False,
                },
            }
        except Exception as exc:  # noqa: BLE001
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": f"Error en {tool_name}: {exc}"}],
                    "isError": True,
                },
            }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Método no soportado: {method}"},
    }


def main() -> int:
    for linea in sys.stdin:
        linea = linea.strip()
        if not linea:
            continue
        try:
            msg = json.loads(linea)
        except json.JSONDecodeError:
            continue
        resp = procesar_mensaje(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
