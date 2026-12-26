"""Detector 10 (VigiaQ v0.6) — auditoría de Shadow AI e infraestructura LLM/Vectorial.

Detecta infraestructura de IA expuesta o mal configurada en repositorios:
  - Puertos de servidores LLM y BD vectoriales expuestos en 0.0.0.0 en Docker Compose:
      Ollama (11434), Qdrant (6333/6334), Milvus (19530), Weaviate (8080 en imagen weaviate),
      vLLM / OpenWebUI / ChromaDB.
  - Variables peligrosas como `OLLAMA_HOST=0.0.0.0`.
  - Clientes de BD vectoriales (`QdrantClient`, `chromadb.HttpClient`) sobre HTTP sin cifrar
    o sin `api_key`.
  - Endpoints MCP remotos sobre `http://` sin TLS (no loopback).
"""
from __future__ import annotations

import re
from pathlib import Path

from ..models import Fuente, Hallazgo, Proposito
from .util import iterar_archivos, leer_texto, ruta_relativa

RE_COMPOSE_NAME = re.compile(r"^(?:docker-)?compose.*\.ya?ml$", re.I)
RE_PORT_SHADOW_AI = re.compile(
    r'["\']?(?:0\.0\.0\.0:)?(11434|6333|6334|19530)\s*:\s*\d+["\']?'
)
RE_LOOPBACK = re.compile(r"(?:127\.0\.0\.1|localhost):")
RE_OLLAMA_BIND_ALL = re.compile(r"\bOLLAMA_HOST\s*[:=]\s*[\"']?(?:0\.0\.0\.0|::)(?::\d+)?[\"']?", re.I)
RE_AI_IMAGE = re.compile(
    r"^\s*image\s*:\s*[\"']?([^\s\"']*(?:ollama/ollama|vllm/vllm|qdrant/qdrant|chromadb/chroma|milvusdb/milvus|semitechnologies/weaviate|open-webui)[^\s\"']*)[\"']?",
    re.I,
)
RE_VECTOR_HTTP = re.compile(
    r"(?:QdrantClient|chromadb\.HttpClient|WeaviateClient)\s*\([^)]*http://(?!(?:localhost|127\.0\.0\.1))[^\s\"')]+",
    re.I,
)
RE_MCP_INSECURE_URL = re.compile(
    r'["\']url["\']\s*:\s*["\'](http://(?!(?:localhost|127\.0\.0\.1))[^"\']+)["\']',
    re.I,
)

_NOMBRES_PUERTO_AI = {
    "11434": "Ollama LLM",
    "6333": "Qdrant Vector DB (HTTP)",
    "6334": "Qdrant Vector DB (gRPC)",
    "19530": "Milvus Vector DB",
}

SUFIJOS_AI = {".py", ".js", ".ts", ".yml", ".yaml", ".json", ".env", ".tf", ".conf", ".sh"}


def detectar(raiz: Path, excluidos: set[str] | None = None) -> list[Hallazgo]:
    out: list[Hallazgo] = []
    for p in iterar_archivos(raiz, excluidos):
        nombre_l = p.name.lower()
        suf = p.suffix.lower()
        es_compose = bool(RE_COMPOSE_NAME.match(p.name))
        es_env = nombre_l == ".env" or nombre_l.startswith(".env.")
        es_mcp_cfg = "mcp" in nombre_l and suf == ".json"
        if suf not in SUFIJOS_AI and not es_env:
            continue
        texto = leer_texto(p)
        if not texto:
            continue
        rel = ruta_relativa(p, raiz)

        for i, linea in enumerate(texto.splitlines(), start=1):
            limpia = linea.lstrip()
            if not limpia or limpia.startswith(("#", "//")):
                continue

            if es_compose:
                m_port = RE_PORT_SHADOW_AI.search(linea)
                if m_port and not RE_LOOPBACK.search(linea):
                    puerto = m_port.group(1)
                    srv_nom = _NOMBRES_PUERTO_AI.get(puerto, f"Servicio IA ({puerto})")
                    out.append(Hallazgo(
                        fuente=Fuente.CONFIGURACION, archivo=rel, linea=i,
                        nombre=f"Shadow AI expuesto en 0.0.0.0: {srv_nom} (puerto {puerto})",
                        familia="shadow_ai_expuesto",
                        detalles={"servicio_ai": srv_nom, "puerto": puerto},
                        proposito=Proposito.DESCONOCIDO,
                        snippet=limpia[:160], confianza=0.95,
                    ))
                m_img = RE_AI_IMAGE.match(linea)
                if m_img:
                    out.append(Hallazgo(
                        fuente=Fuente.CONFIGURACION, archivo=rel, linea=i,
                        nombre=f"Servicio de IA / BD vectorial declarado ({m_img.group(1)})",
                        familia="shadow_ai_config",
                        detalles={"imagen": m_img.group(1)},
                        proposito=Proposito.DESCONOCIDO,
                        snippet=limpia[:160], confianza=0.80,
                    ))

            if RE_OLLAMA_BIND_ALL.search(linea):
                out.append(Hallazgo(
                    fuente=Fuente.CONFIGURACION, archivo=rel, linea=i,
                    nombre="Servidor Ollama escuchando en todas las interfaces (OLLAMA_HOST=0.0.0.0)",
                    familia="shadow_ai_expuesto",
                    detalles={"servicio_ai": "Ollama", "config": "OLLAMA_HOST"},
                    proposito=Proposito.DESCONOCIDO,
                    snippet=limpia[:160], confianza=0.95,
                ))

            if suf in (".py", ".js", ".ts") and RE_VECTOR_HTTP.search(linea):
                out.append(Hallazgo(
                    fuente=Fuente.CODIGO, archivo=rel, linea=i,
                    nombre="Cliente de base de datos vectorial conectado sin TLS (http://)",
                    familia="shadow_ai_config",
                    detalles={"protocolo": "http"},
                    proposito=Proposito.CIFRADO,
                    snippet=limpia[:160], confianza=0.90,
                ))

            if es_mcp_cfg:
                m_mcp = RE_MCP_INSECURE_URL.search(linea)
                if m_mcp:
                    out.append(Hallazgo(
                        fuente=Fuente.CONFIGURACION, archivo=rel, linea=i,
                        nombre=f"Servidor MCP remoto sin TLS ({m_mcp.group(1)[:60]})",
                        familia="shadow_ai_config",
                        detalles={"mcp_url": m_mcp.group(1)[:120]},
                        proposito=Proposito.INTERCAMBIO_LLAVES,
                        snippet=limpia[:160], confianza=0.92,
                    ))
    return out
