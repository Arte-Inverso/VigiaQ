"""Registro de detectores del escáner CBOM (superficies de descubrimiento)."""
from __future__ import annotations

from pathlib import Path

from ..models import Hallazgo
from . import certificates, configs, dependencies, exposure, secrets, shadow_ai, source_code

DETECTORES = (certificates, configs, source_code, dependencies, secrets, exposure, shadow_ai)


def escanear(raiz: Path, excluidos: set[str] | None = None) -> list[Hallazgo]:
    """Ejecuta todos los detectores; un detector roto no aborta el escaneo."""
    hallazgos: list[Hallazgo] = []
    for mod in DETECTORES:
        try:
            hallazgos.extend(mod.detectar(raiz, excluidos))
        except Exception as e:  # noqa: BLE001
            print(f"[aviso] detector '{mod.__name__}' falló: {e}")
    return hallazgos
