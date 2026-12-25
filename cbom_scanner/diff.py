"""Comparación entre escaneos CBOM (delta de migración) y evaluación CI."""
from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from .models import NIVELES, Hallazgo
from .risk_engine import es_post_cuantico


@dataclass
class RegistroPrevio:
    """Resumen de un componente extraído de un bom.json CycloneDX 1.6 anterior."""
    fuente: str
    archivo: str
    familia: str
    nombre: str
    riesgo: str
    hndl: bool

    def firma_delta(self) -> tuple[str, str, str, str]:
        return (self.fuente, self.archivo, self.familia, self.nombre)


@dataclass
class ResultadoDelta:
    """Resultado de comparar el escaneo actual contra un bom.json previo."""
    bom_anterior: str
    nuevos: list[Hallazgo] = field(default_factory=list)
    resueltos: list[RegistroPrevio] = field(default_factory=list)
    sin_cambios: int = 0
    conteo_actual: dict[str, int] = field(default_factory=dict)
    conteo_anterior: dict[str, int] = field(default_factory=dict)
    hndl_delta: int = 0
    pqc_delta: int = 0

    def to_dict(self) -> dict:
        return {
            "bom_anterior": self.bom_anterior,
            "resumen": {
                "nuevos": len(self.nuevos),
                "resueltos": len(self.resueltos),
                "sin_cambios": self.sin_cambios,
                "hndl_delta": self.hndl_delta,
                "pqc_delta": self.pqc_delta,
                "por_nivel_actual": self.conteo_actual,
                "por_nivel_anterior": self.conteo_anterior,
            },
            "nuevos": [
                {
                    "riesgo": h.riesgo,
                    "nombre": h.nombre,
                    "familia": h.familia,
                    "ubicacion": h.ubicacion,
                    "hndl": h.hndl,
                }
                for h in self.nuevos
            ],
            "resueltos": [
                {
                    "riesgo": r.riesgo,
                    "nombre": r.nombre,
                    "familia": r.familia,
                    "archivo": r.archivo,
                    "hndl": r.hndl,
                }
                for r in self.resueltos
            ],
        }


def cargar_bom_anterior(ruta: Path) -> list[RegistroPrevio]:
    """Lee un bom.json CycloneDX 1.6 y extrae sus activos criptográficos."""
    datos = json.loads(ruta.read_text(encoding="utf-8"))
    registros: list[RegistroPrevio] = []
    for comp in datos.get("components") or []:
        props = {p.get("name"): p.get("value", "") for p in (comp.get("properties") or [])}
        archivo = props.get("cbom:archivo", "").replace("\\", "/")
        registros.append(RegistroPrevio(
            fuente=props.get("cbom:fuente", ""),
            archivo=archivo,
            familia=props.get("cbom:familia", ""),
            nombre=comp.get("name", ""),
            riesgo=props.get("cbom:riesgo", "INFO"),
            hndl=props.get("cbom:hndl", "").lower() == "true",
        ))
    return registros


def comparar_con_anterior(hallazgos: list[Hallazgo], ruta_bom_anterior: Path) -> ResultadoDelta:
    """Calcula activos nuevos, resueltos y variación de riesgo respecto al CBOM previo."""
    previos = cargar_bom_anterior(ruta_bom_anterior)

    # Multiconjunto por firma_delta para manejar múltiples ocurrencias en un mismo archivo
    contador_prev = Counter(r.firma_delta() for r in previos)
    contador_act = Counter(h.firma_delta() for h in hallazgos)

    restantes_prev = Counter(contador_prev)
    nuevos: list[Hallazgo] = []
    sin_cambios = 0
    for h in hallazgos:
        firma = h.firma_delta()
        if restantes_prev[firma] > 0:
            restantes_prev[firma] -= 1
            sin_cambios += 1
        else:
            nuevos.append(h)

    restantes_act = Counter(contador_act)
    resueltos: list[RegistroPrevio] = []
    for r in previos:
        firma = r.firma_delta()
        if restantes_act[firma] > 0:
            restantes_act[firma] -= 1
        else:
            resueltos.append(r)

    conteo_act = dict(Counter(h.riesgo for h in hallazgos))
    conteo_prev = dict(Counter(r.riesgo for r in previos))
    hndl_act = sum(1 for h in hallazgos if h.hndl)
    hndl_prev = sum(1 for r in previos if r.hndl)
    pqc_act = sum(1 for h in hallazgos if es_post_cuantico(h))
    pqc_prev = sum(
        1 for r in previos
        if r.familia.startswith("pqc_") or r.familia == "hash_stateful"
        or (r.familia == "protocolo_ssh" and "híbrido" in r.nombre.lower())
    )

    return ResultadoDelta(
        bom_anterior=str(ruta_bom_anterior),
        nuevos=nuevos,
        resueltos=resueltos,
        sin_cambios=sin_cambios,
        conteo_actual=conteo_act,
        conteo_anterior=conteo_prev,
        hndl_delta=hndl_act - hndl_prev,
        pqc_delta=pqc_act - pqc_prev,
    )


def evaluar_puerta_ci(
    hallazgos: list[Hallazgo],
    umbral: str = "CRITICO",
    delta: ResultadoDelta | None = None,
) -> list[Hallazgo]:
    """Devuelve los hallazgos que disparan el fallo de CI según el umbral.

    Si se proporciona `delta`, evalúa únicamente los hallazgos *nuevos* respecto
    al escaneo anterior (política de no regresión).
    """
    umbral_norm = umbral.upper()
    if umbral_norm not in NIVELES:
        raise ValueError(f"Umbral CI inválido: {umbral}. Use uno de {NIVELES}")
    idx_max = NIVELES.index(umbral_norm)
    candidatos = delta.nuevos if delta is not None else hallazgos
    return [h for h in candidatos if h.riesgo in NIVELES and NIVELES.index(h.riesgo) <= idx_max]
