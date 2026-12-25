"""Grafo de activos criptográficos (VigiaQ v0.3 · Sprint 3).

Correlaciona hallazgos en cuatro capas arquitectónicas:
  1. Código fuente
  2. Dependencias / SBOM
  3. Configuraciones, certificados y exposición
  4. Producción (TLS en vivo)

Genera salida máquina-legible (`grafo_cbom.json`), SVG autocontenido para
`informe_cbom.html` (sin JS externo) y diagrama Mermaid para `informe_cbom.md`.
"""
from __future__ import annotations

from html import escape

from .models import NIVELES, Fuente, Hallazgo

CAPAS = (
    ("codigo", "Código fuente"),
    ("dependencia", "Dependencias / SBOM"),
    ("infra", "Configs, Certs y Exposición"),
    ("tls_vivo", "Producción (TLS en vivo)"),
)

COLOR_NIVEL = {
    "CRITICO": "#b91c1c",
    "ALTO": "#c2410c",
    "MEDIO": "#a16207",
    "BAJO": "#52525b",
    "OK": "#15803d",
    "INFO": "#71717a",
}

_EXT_A_MANIFIESTO = {
    ".py": ("requirements", "pyproject.toml"),
    ".js": ("package.json",),
    ".ts": ("package.json",),
    ".jsx": ("package.json",),
    ".tsx": ("package.json",),
    ".go": ("go.mod",),
    ".java": ("pom.xml",),
}


def _capa_de(h: Hallazgo) -> str:
    if (
        "TLS en vivo" in h.nombre
        or "TLS 1.3 en vivo" in h.nombre
        or str(h.detalles.get("formato", "")).startswith("DER (TLS en vivo)")
    ):
        return "tls_vivo"
    if h.fuente == Fuente.CODIGO:
        return "codigo"
    if h.fuente == Fuente.DEPENDENCIA:
        return "dependencia"
    return "infra"


def _peor_nivel(niveles: list[str]) -> str:
    validos = [n for n in niveles if n in NIVELES]
    if not validos:
        return "INFO"
    return min(validos, key=lambda n: NIVELES.index(n))


def construir_grafo(hallazgos: list[Hallazgo], nombre_proyecto: str) -> dict:
    """Agrupa hallazgos por (capa, archivo) y construye aristas de correlación."""
    grupos: dict[tuple[str, str], list[Hallazgo]] = {}
    for h in hallazgos:
        capa = _capa_de(h)
        grupos.setdefault((capa, h.archivo), []).append(h)

    nodos: list[dict] = []
    por_capa: dict[str, list[dict]] = {c: [] for c, _ in CAPAS}
    idx = 1
    for capa, _ in CAPAS:
        claves = sorted(k for k in grupos if k[0] == capa)
        for _, archivo in claves[:10]:  # tope visual de 10 nodos por capa
            items = grupos[(capa, archivo)]
            familias = sorted({h.familia for h in items})
            nivel = _peor_nivel([h.riesgo for h in items])
            nodo = {
                "id": f"n{idx}",
                "capa": capa,
                "etiqueta": archivo,
                "riesgo": nivel,
                "cantidad": len(items),
                "familias": familias,
                "hndl": any(h.hndl for h in items),
            }
            nodos.append(nodo)
            por_capa[capa].append(nodo)
            idx += 1

    aristas: list[dict] = []
    vistas: set[tuple[str, str, str]] = set()

    def _agregar_arista(origen: str, destino: str, relacion: str) -> None:
        clave = (origen, destino, relacion)
        if origen != destino and clave not in vistas:
            vistas.add(clave)
            aristas.append({"origen": origen, "destino": destino, "relacion": relacion})

    # 1. Código -> Dependencias (por ecosistema)
    for nc in por_capa["codigo"]:
        ext = "." + nc["etiqueta"].rsplit(".", 1)[-1].lower() if "." in nc["etiqueta"] else ""
        manifiestos = _EXT_A_MANIFIESTO.get(ext, ())
        for nd in por_capa["dependencia"]:
            base = nd["etiqueta"].rsplit("/", 1)[-1].lower()
            if any(base.startswith(m) for m in manifiestos):
                _agregar_arista(nc["id"], nd["id"], "usa_dependencia")

    # 2. Correlación por familia compartida entre capas adyacentes o hacia TLS en vivo
    familias_clave = {"rsa", "ecc", "dh", "protocolo_tls", "jwt", "pqc_mlkem", "pqc_mldsa"}
    for n_src in por_capa["codigo"] + por_capa["infra"]:
        fams_src = set(n_src["familias"]) & familias_clave
        if not fams_src:
            continue
        destinos = por_capa["infra"] if n_src["capa"] == "codigo" else por_capa["tls_vivo"]
        if n_src["capa"] == "codigo":
            destinos = destinos + por_capa["tls_vivo"]
        for n_dst in destinos:
            comunes = sorted(fams_src & set(n_dst["familias"]))
            if comunes:
                _agregar_arista(n_src["id"], n_dst["id"], f"familia:{comunes[0]}")

    return {
        "proyecto": nombre_proyecto,
        "resumen": {
            "nodos": len(nodos),
            "aristas": len(aristas),
            "por_capa": {c: len(por_capa[c]) for c, _ in CAPAS},
        },
        "nodos": nodos,
        "aristas": aristas,
    }


def renderizar_svg(grafo: dict) -> str:
    """Renderiza el grafo en un SVG autocontenido y responsive para informe_cbom.html."""
    nodos = grafo.get("nodos") or []
    aristas = grafo.get("aristas") or []
    if not nodos:
        return ""

    capas_activas = [(c, tit) for c, tit in CAPAS if any(n["capa"] == c for n in nodos)]
    col_w = 225
    pad_x = 18
    box_w = 190
    box_h = 46
    gap_y = 14
    top_y = 46

    max_filas = max(sum(1 for n in nodos if n["capa"] == c) for c, _ in capas_activas)
    width = max(460, len(capas_activas) * col_w + pad_x)
    height = max(140, top_y + max_filas * (box_h + gap_y) + 24)

    posiciones: dict[str, tuple[int, int]] = {}
    elementos: list[str] = []

    # Encabezados de columna
    for ci, (capa, titulo) in enumerate(capas_activas):
        cx = pad_x + ci * col_w
        elementos.append(
            f'<text x="{cx + box_w // 2}" y="24" text-anchor="middle" '
            f'font-size="11" font-weight="700" fill="#475569">{escape(titulo.upper())}</text>'
        )
        col_nodos = [n for n in nodos if n["capa"] == capa]
        for ri, n in enumerate(col_nodos):
            x = cx
            y = top_y + ri * (box_h + gap_y)
            posiciones[n["id"]] = (x, y)

    # Aristas (curvas Bézier suaves detrás de las cajas)
    lineas_svg: list[str] = []
    for a in aristas:
        if a["origen"] not in posiciones or a["destino"] not in posiciones:
            continue
        x1, y1 = posiciones[a["origen"]]
        x2, y2 = posiciones[a["destino"]]
        sx, sy = x1 + box_w, y1 + box_h // 2
        tx, ty = x2, y2 + box_h // 2
        mx = (sx + tx) // 2
        color = "#0f766e" if a["relacion"].startswith("familia:") else "#94a3b8"
        dash = "" if a["relacion"].startswith("familia:") else ' stroke-dasharray="4 3"'
        lineas_svg.append(
            f'<path d="M {sx} {sy} C {mx} {sy}, {mx} {ty}, {tx} {ty}" '
            f'fill="none" stroke="{color}" stroke-width="1.5" opacity="0.75"{dash}/>'
        )

    # Cajas de nodos
    cajas_svg: list[str] = []
    for n in nodos:
        if n["id"] not in posiciones:
            continue
        x, y = posiciones[n["id"]]
        color = COLOR_NIVEL.get(n["riesgo"], "#52525b")
        etiqueta = n["etiqueta"]
        if len(etiqueta) > 24:
            etiqueta = "…" + etiqueta[-23:]
        sub = f"{n['cantidad']} hallazgo(s) · {n['riesgo']}" + (" · HNDL" if n["hndl"] else "")
        cajas_svg.append(
            f'<g>'
            f'<rect x="{x}" y="{y}" width="{box_w}" height="{box_h}" rx="8" '
            f'fill="#ffffff" stroke="{color}" stroke-width="1.8"/>'
            f'<rect x="{x}" y="{y}" width="6" height="{box_h}" rx="3" fill="{color}"/>'
            f'<text x="{x + 13}" y="{y + 19}" font-size="11" font-weight="700" fill="#0f172a">{escape(etiqueta)}</text>'
            f'<text x="{x + 13}" y="{y + 35}" font-size="9.5" fill="#475569">{escape(sub)}</text>'
            f'</g>'
        )

    return (
        f'<div class="envoltura-tabla" style="padding:.8rem;margin:1rem 0;">'
        f'<svg viewBox="0 0 {width} {height}" width="100%" style="max-width:{width}px;height:auto;display:block;margin:0 auto;" '
        f'xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Grafo de activos criptográficos">'
        + "".join(elementos + lineas_svg + cajas_svg)
        + "</svg></div>"
    )


def renderizar_mermaid(grafo: dict) -> str:
    """Genera un bloque Mermaid flowchart LR para informe_cbom.md."""
    nodos = grafo.get("nodos") or []
    aristas = grafo.get("aristas") or []
    if not nodos:
        return ""
    lineas = ["```mermaid", "flowchart LR"]
    for n in nodos:
        etq = n["etiqueta"].replace('"', "'")
        lineas.append(f'  {n["id"]}["{etq} ({n["riesgo"]}, {n["cantidad"]})"]')
    for a in aristas:
        rel = a["relacion"].replace('"', "'")
        lineas.append(f'  {a["origen"]} -->|"{rel}"| {a["destino"]}')
    lineas.append("```")
    return "\n".join(lineas)
