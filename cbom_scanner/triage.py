"""Capa de triaje (v0.2): deduplicación, supresión de falsos positivos y cliente LLM embebido.

Soporta:
  - Reglas deterministas por ruta y snippet.
  - Exportación JSONL (`--prompt-llm`) y carga de veredictos offline (`--aplicar-triaje`).
  - Cliente LLM embebido sin dependencias externas (`--triaje-llm`), compatible con
    APIs OpenAI/Ollama (`OPENAI_API_KEY` / `LLM_API_KEY` / `LLM_BASE_URL`) y Gemini (`GEMINI_API_KEY`).
"""
from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from pathlib import Path

from .models import Hallazgo, Proposito

# Rutas típicas de prueba/documentación → menor confianza
RE_RUIDO = {
    "ruta_prueba": (r"(^|/)(tests?|testing|fixtures?|mocks?|examples?|docs?|samples?)(/|$)", 0.4),
    "minificado": (r"\.min\.(js|css)$", 0.5),
    "lockfile": (r"(package-lock\.json|yarn\.lock|poetry\.lock|Cargo\.lock)$", 0.3),
    "node_modules": (r"(^|/)node_modules(/|$)", 0.0),
}

# Marcas en el snippet que sugieren código de prueba, no criptografía real
MARCAS_PRUEBA = ("test", "example", "sample", "dummy", "fake", "placeholder", "demo")


def _ajustar_por_ruta(h: Hallazgo) -> None:
    ruta = h.archivo.replace("\\", "/")
    for _, (patron, factor) in RE_RUIDO.items():
        if re.search(patron, ruta, re.I):
            h.confianza *= factor
            return


def _ajustar_por_snippet(h: Hallazgo) -> None:
    bajo = h.snippet.lower()
    if any(m in bajo for m in MARCAS_PRUEBA):
        h.confianza *= 0.5


def triar(hallazgos: list[Hallazgo]) -> list[Hallazgo]:
    """Deduplica y ajusta confianza. Devuelve hallazgos en el orden recibido."""
    vistos: set[tuple] = set()
    por_linea_familia: dict[tuple, int] = {}  # (archivo, linea, familia) → índice en resultado
    resultado: list[Hallazgo] = []
    for h in hallazgos:
        if h.clave_dedupe() in vistos:
            continue
        vistos.add(h.clave_dedupe())
        _ajustar_por_ruta(h)
        if h.confianza <= 0.0:
            continue
        _ajustar_por_snippet(h)
        clave_lf = (h.archivo, h.linea, h.familia)
        idx = por_linea_familia.get(clave_lf)
        if idx is not None and resultado[idx].familia == h.familia and h.linea:
            # mismo activo visto por dos patrones en la misma línea: conservar el de mayor confianza
            if h.confianza > resultado[idx].confianza:
                resultado[idx] = h
            continue
        if h.linea:
            por_linea_familia[clave_lf] = len(resultado)
        resultado.append(h)
    return resultado


PROMPT_CABECERA = (
    "Clasifica cada hallazgo criptográfico. Responde en español. Por cada item: "
    '{"id": ..., "es_criptografia_real": true|false, "proposito": "intercambio_de_llaves|firma|cifrado|hash|mac|derivacion_de_claves|desconocido", '
    '"nota": "explicación breve para un informe ejecutivo"}'
)


def exportar_prompt_llm(hallazgos: list[Hallazgo], destino: Path) -> int:
    """Escribe JSONL con los hallazgos y el prompt de clasificación para un LLM."""
    n = 0
    with destino.open("w", encoding="utf-8") as f:
        f.write(json.dumps({"instrucciones": PROMPT_CABECERA}, ensure_ascii=False) + "\n")
        for h in hallazgos:
            registro = {
                "id": n,
                "nombre": h.nombre,
                "familia": h.familia,
                "proposito_actual": h.proposito.value,
                "archivo": h.ubicacion,
                "snippet": h.snippet,
                "confianza_actual": round(h.confianza, 2),
            }
            f.write(json.dumps(registro, ensure_ascii=False) + "\n")
            n += 1
    return n


_PROPOSITOS_VALIDOS = {p.value: p for p in Proposito}


def aplicar_veredictos_llm(hallazgos: list[Hallazgo], veredictos: list[dict]) -> int:
    """Aplica veredictos de triaje LLM sobre la lista de hallazgos evaluados.

    Cada veredicto debe incluir `id` (índice en `hallazgos`) y opcionalmente
    `es_criptografia_real`, `proposito` y `nota`. Devuelve cuántos se aplicaron.
    """
    aplicados = 0
    for v in veredictos:
        idx = v.get("id")
        if not isinstance(idx, int) or idx < 0 or idx >= len(hallazgos):
            continue
        h = hallazgos[idx]
        if "es_criptografia_real" in v and isinstance(v["es_criptografia_real"], bool):
            h.es_criptografia_real = v["es_criptografia_real"]
            if not h.es_criptografia_real:
                h.riesgo = "INFO"
                h.puntaje = 5
                h.hndl = False
                h.plazo = "sin urgencia"
                h.confianza = min(h.confianza, 0.2)
        prop_str = v.get("proposito")
        if isinstance(prop_str, str) and prop_str in _PROPOSITOS_VALIDOS:
            h.proposito = _PROPOSITOS_VALIDOS[prop_str]
        nota = v.get("nota")
        if isinstance(nota, str) and nota.strip():
            h.nota_llm = nota.strip()[:300]
        aplicados += 1
    hallazgos.sort(key=lambda h: (-h.puntaje, h.archivo, h.linea))
    return aplicados


def cargar_veredictos_jsonl(ruta: Path) -> list[dict]:
    """Carga veredictos desde un archivo JSONL o un arreglo JSON."""
    texto = ruta.read_text(encoding="utf-8").strip()
    if not texto:
        return []
    if texto.startswith("["):
        data = json.loads(texto)
        return [x for x in data if isinstance(x, dict)]
    veredictos: list[dict] = []
    for linea in texto.splitlines():
        linea = linea.strip()
        if not linea:
            continue
        obj = json.loads(linea)
        if isinstance(obj, dict) and "id" in obj:
            veredictos.append(obj)
    return veredictos


def _extraer_json_array(texto: str) -> list[dict]:
    limpio = texto.strip()
    if limpio.startswith("```"):
        limpio = re.sub(r"^```[a-zA-Z0-9]*\n?", "", limpio)
        limpio = re.sub(r"\n?```$", "", limpio).strip()
    inicio = limpio.find("[")
    fin = limpio.rfind("]")
    if inicio != -1 and fin != -1 and fin > inicio:
        limpio = limpio[inicio : fin + 1]
    data = json.loads(limpio)
    if isinstance(data, dict) and "items" in data and isinstance(data["items"], list):
        return data["items"]
    return [x for x in data if isinstance(x, dict)] if isinstance(data, list) else []


def _llamar_llm_openai(prompt: str, base_url: str, api_key: str, modelo: str, timeout: int) -> str:
    url = base_url.rstrip("/") + "/chat/completions"
    cuerpo = json.dumps({
        "model": modelo,
        "temperature": 0,
        "messages": [
            {"role": "system", "content": "Responde exclusivamente con un arreglo JSON válido sin texto adicional."},
            {"role": "user", "content": prompt},
        ],
    }).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    req = urllib.request.Request(url, data=cuerpo, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    return data["choices"][0]["message"]["content"]


def _llamar_llm_gemini(prompt: str, api_key: str, modelo: str, timeout: int) -> str:
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{modelo}:generateContent?key={api_key}"
    cuerpo = json.dumps({
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {"temperature": 0, "responseMimeType": "application/json"},
    }).encode("utf-8")
    req = urllib.request.Request(url, data=cuerpo, headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    return data["candidates"][0]["content"]["parts"][0]["text"]


def triar_con_llm(
    hallazgos: list[Hallazgo],
    proveedor: str | None = None,
    modelo: str | None = None,
    base_url: str | None = None,
    api_key: str | None = None,
    lote: int = 15,
    timeout: int = 45,
) -> tuple[list[Hallazgo], int]:
    """Ejecuta el triaje semántico con un LLM embebido (OpenAI-compatible o Gemini)."""
    gemini_key = api_key or os.environ.get("GEMINI_API_KEY", "")
    openai_key = api_key or os.environ.get("LLM_API_KEY") or os.environ.get("OPENAI_API_KEY", "")
    url_efectiva = base_url or os.environ.get("LLM_BASE_URL", "")

    if not proveedor:
        if gemini_key and not url_efectiva and not os.environ.get("OPENAI_API_KEY"):
            proveedor = "gemini"
        else:
            proveedor = "openai"

    if proveedor == "gemini":
        if not gemini_key:
            raise RuntimeError("Falta GEMINI_API_KEY para --triaje-llm con proveedor gemini.")
        modelo_efectivo = modelo or os.environ.get("LLM_MODEL", "gemini-2.5-flash")
    else:
        url_efectiva = url_efectiva or "https://api.openai.com/v1"
        if not openai_key and "localhost" not in url_efectiva and "127.0.0.1" not in url_efectiva:
            raise RuntimeError(
                "Falta OPENAI_API_KEY / LLM_API_KEY (o configure LLM_BASE_URL local como Ollama)."
            )
        modelo_efectivo = modelo or os.environ.get("LLM_MODEL", "gpt-4o-mini")

    todos_veredictos: list[dict] = []
    for inicio in range(0, len(hallazgos), lote):
        bloque = [
            {
                "id": inicio + j,
                "nombre": h.nombre,
                "familia": h.familia,
                "proposito_actual": h.proposito.value,
                "archivo": h.ubicacion,
                "snippet": h.snippet,
                "confianza_actual": round(h.confianza, 2),
            }
            for j, h in enumerate(hallazgos[inicio : inicio + lote])
        ]
        prompt = (
            f"{PROMPT_CABECERA}\nDevuelve SOLO un arreglo JSON con un objeto por item.\n"
            f"Items:\n{json.dumps(bloque, ensure_ascii=False)}"
        )
        try:
            if proveedor == "gemini":
                bruto = _llamar_llm_gemini(prompt, gemini_key, modelo_efectivo, timeout)
            else:
                bruto = _llamar_llm_openai(prompt, url_efectiva, openai_key, modelo_efectivo, timeout)
            todos_veredictos.extend(_extraer_json_array(bruto))
        except (urllib.error.URLError, json.JSONDecodeError, KeyError, IndexError) as exc:
            raise RuntimeError(f"Error en triaje LLM ({proveedor}/{modelo_efectivo}): {exc}") from exc

    aplicados = aplicar_veredictos_llm(hallazgos, todos_veredictos)
    return hallazgos, aplicados
