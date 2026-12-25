"""Modelos de datos del escáner CBOM (v0.2)."""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Fuente(str, Enum):
    """Superficie de descubrimiento donde se encontró el hallazgo."""
    CERTIFICADO = "certificado"
    CONFIGURACION = "configuracion"
    CODIGO = "codigo"
    DEPENDENCIA = "dependencia"


class Proposito(str, Enum):
    """Uso criptográfico inferido (drivea el riesgo cuántico)."""
    INTERCAMBIO_LLAVES = "intercambio_de_llaves"
    FIRMA = "firma"
    CIFRADO = "cifrado"
    HASH = "hash"
    MAC = "mac"
    KDF = "derivacion_de_claves"
    DESCONOCIDO = "desconocido"


# Orden de severidad (índice menor = más grave)
NIVELES = ("CRITICO", "ALTO", "MEDIO", "BAJO", "OK", "INFO")


@dataclass
class Hallazgo:
    """Un activo criptográfico descubierto en el repositorio."""
    fuente: Fuente                 # superficie de descubrimiento
    archivo: str                   # ruta relativa al repo escaneado
    linea: int                     # 0 si no aplica (p. ej. archivo binario)
    nombre: str                    # nombre canónico, ej. "RSA-2048", "TLS 1.0"
    familia: str                   # clave del motor de riesgo (rsa, ecc, aes, ...)
    detalles: dict = field(default_factory=dict)
    proposito: Proposito = Proposito.DESCONOCIDO
    snippet: str = ""              # línea de código/config que originó el hallazgo
    confianza: float = 1.0         # 0..1 (AST/alta > regex/config > prueba)
    # — rellenados por el motor de riesgo —
    riesgo: str = ""               # nivel en NIVELES
    puntaje: int = 0               # prioridad 0..100
    recomendacion: str = ""        # acción concreta en español
    plazo: str = ""                # "inmediato", "antes de 2030", ...
    hndl: bool = False             # expuesto a harvest-now-decrypt-later
    # — rellenados opcionalmente por triaje LLM —
    nota_llm: str = ""
    es_criptografia_real: bool | None = None

    @property
    def ubicacion(self) -> str:
        return f"{self.archivo}:{self.linea}" if self.linea else self.archivo

    def clave_dedupe(self) -> tuple:
        return (self.fuente.value, self.archivo, self.linea, self.nombre)

    def firma_delta(self) -> tuple[str, str, str, str]:
        """Identificador estable para comparar escaneos (sin depender del número de línea)."""
        return (self.fuente.value, self.archivo, self.familia, self.nombre)
