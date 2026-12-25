"""Pool Multi-LLM con failover automático y presupuesto de tokens (VigiaQ v0.3 · Sprint 2).

Soporta cadena ordenada de proveedores sin dependencias externas:
  - Gemini (`GEMINI_API_KEY`)
  - OpenAI / API compatible (`OPENAI_API_KEY`, `LLM_API_KEY`, `LLM_BASE_URL`)
  - Ollama local (`OLLAMA_BASE_URL`, `OLLAMA_MODEL`)

Si el proveedor principal falla por red, cuota (429) o error HTTP, rota
automáticamente al siguiente perfil disponible en la cadena.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Callable


def estimar_tokens(texto: str) -> int:
    """Estimación conservadora (~4 caracteres por token)."""
    return max(1, (len(texto) + 3) // 4)


@dataclass
class PerfilLLM:
    nombre: str
    proveedor: str  # "gemini" | "openai"
    modelo: str
    base_url: str = ""
    api_key: str = ""
    timeout: int = 45


@dataclass
class EstadisticasPool:
    lotes_procesados: int = 0
    lotes_omitidos_presupuesto: int = 0
    tokens_estimados: int = 0
    proveedores_usados: list[str] = field(default_factory=list)
    fallbacks: list[str] = field(default_factory=list)


def _llamar_openai(perfil: PerfilLLM, prompt: str) -> str:
    url = (perfil.base_url or "https://api.openai.com/v1").rstrip("/") + "/chat/completions"
    cuerpo = json.dumps({
        "model": perfil.modelo,
        "temperature": 0,
        "messages": [
            {"role": "system", "content": "Responde exclusivamente con un arreglo JSON válido sin texto adicional."},
            {"role": "user", "content": prompt},
        ],
    }).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if perfil.api_key:
        headers["Authorization"] = f"Bearer {perfil.api_key}"
    req = urllib.request.Request(url, data=cuerpo, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=perfil.timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    return data["choices"][0]["message"]["content"]


def _llamar_gemini(perfil: PerfilLLM, prompt: str) -> str:
    url = (
        f"https://generativelanguage.googleapis.com/v1beta/models/"
        f"{perfil.modelo}:generateContent?key={perfil.api_key}"
    )
    cuerpo = json.dumps({
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {"temperature": 0, "responseMimeType": "application/json"},
    }).encode("utf-8")
    req = urllib.request.Request(url, data=cuerpo, headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=perfil.timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    return data["candidates"][0]["content"]["parts"][0]["text"]


def construir_cadena_llm(
    proveedor: str | None = None,
    modelo: str | None = None,
    base_url: str | None = None,
    api_key: str | None = None,
    timeout: int = 45,
    env: dict[str, str] | None = None,
) -> list[PerfilLLM]:
    """Construye la cadena ordenada de perfiles LLM a partir de flags y variables de entorno."""
    e = env if env is not None else os.environ
    perfiles: list[PerfilLLM] = []

    gemini_key = (api_key if proveedor == "gemini" else "") or e.get("GEMINI_API_KEY", "")
    openai_key = (api_key if proveedor != "gemini" else "") or e.get("LLM_API_KEY") or e.get("OPENAI_API_KEY", "")
    openai_url = base_url or e.get("LLM_BASE_URL", "")
    ollama_url = e.get("OLLAMA_BASE_URL", "")
    ollama_model = e.get("OLLAMA_MODEL", "")

    if gemini_key:
        perfiles.append(PerfilLLM(
            nombre="gemini",
            proveedor="gemini",
            modelo=(modelo if proveedor in (None, "gemini") else None) or e.get("GEMINI_MODEL") or e.get("LLM_MODEL", "gemini-2.5-flash"),
            api_key=gemini_key,
            timeout=timeout,
        ))
    if openai_key or (openai_url and ("localhost" in openai_url or "127.0.0.1" in openai_url)):
        perfiles.append(PerfilLLM(
            nombre="openai",
            proveedor="openai",
            modelo=(modelo if proveedor in (None, "openai") else None) or e.get("OPENAI_MODEL") or e.get("LLM_MODEL", "gpt-4o-mini"),
            base_url=openai_url or "https://api.openai.com/v1",
            api_key=openai_key,
            timeout=timeout,
        ))
    if ollama_url or ollama_model:
        perfiles.append(PerfilLLM(
            nombre="ollama",
            proveedor="openai",
            modelo=ollama_model or "qwen2.5:7b",
            base_url=(ollama_url or "http://127.0.0.1:11434/v1"),
            api_key="",
            timeout=timeout,
        ))

    if proveedor:
        perfiles.sort(key=lambda p: 0 if (p.nombre == proveedor or p.proveedor == proveedor) else 1)

    return perfiles


class PoolLLM:
    """Ejecuta prompts sobre una cadena de perfiles con failover y control de presupuesto."""

    def __init__(
        self,
        perfiles: list[PerfilLLM],
        max_tokens: int = 0,
        invocador: Callable[[PerfilLLM, str], str] | None = None,
    ) -> None:
        if not perfiles:
            raise RuntimeError(
                "No hay proveedores LLM configurados. Defina GEMINI_API_KEY, OPENAI_API_KEY o OLLAMA_BASE_URL."
            )
        self.perfiles = list(perfiles)
        self.max_tokens = max(0, int(max_tokens))
        self.stats = EstadisticasPool()
        self._invocador = invocador or self._invocar_http

    @staticmethod
    def _invocar_http(perfil: PerfilLLM, prompt: str) -> str:
        if perfil.proveedor == "gemini":
            return _llamar_gemini(perfil, prompt)
        return _llamar_openai(perfil, prompt)

    def tiene_presupuesto(self, prompt: str) -> bool:
        if self.max_tokens <= 0:
            return True
        return (self.stats.tokens_estimados + estimar_tokens(prompt)) <= self.max_tokens

    def completar(self, prompt: str) -> str | None:
        """Envía el prompt con failover. Devuelve None si se agotó el presupuesto de tokens."""
        if not self.tiene_presupuesto(prompt):
            self.stats.lotes_omitidos_presupuesto += 1
            return None

        tokens_in = estimar_tokens(prompt)
        errores: list[str] = []
        for idx, perfil in enumerate(self.perfiles):
            try:
                respuesta = self._invocador(perfil, prompt)
                self.stats.lotes_procesados += 1
                self.stats.tokens_estimados += tokens_in + estimar_tokens(respuesta)
                etiqueta = f"{perfil.nombre}/{perfil.modelo}"
                if etiqueta not in self.stats.proveedores_usados:
                    self.stats.proveedores_usados.append(etiqueta)
                return respuesta
            except (urllib.error.URLError, RuntimeError, TimeoutError, ValueError, KeyError, IndexError) as exc:
                msg = f"{perfil.nombre}/{perfil.modelo}: {exc}"
                errores.append(msg)
                if idx + 1 < len(self.perfiles):
                    self.stats.fallbacks.append(msg)
        raise RuntimeError("Todos los proveedores LLM fallaron -> " + " | ".join(errores))
