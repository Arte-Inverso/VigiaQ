"""VigiaQ v0.2 — inventario criptográfico (CBOM) con riesgo cuántico.

Herramienta de cripto-agilidad: descubre activos criptográficos en un
repositorio (certificados, configuraciones, código fuente y dependencias),
clasifica su exposición cuántica según NIST IR 8547 (final, 27 oct. 2026) y genera:
  - un CBOM válido (CycloneDX 1.6, JSON) con enlace opcional a SBOM,
  - comparación delta entre escaneos y modo CI,
  - triaje asistido por LLM embebido u offline,
  - un reporte ejecutivo en español para tomadores de decisión.
"""

NOMBRE_PRODUCTO = "VigiaQ"
__version__ = "0.4.2"
