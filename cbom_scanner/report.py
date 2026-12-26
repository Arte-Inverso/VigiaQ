"""Generador de informes en español: HTML autocontenido (responsive) + Markdown."""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from html import escape

from . import NOMBRE_PRODUCTO, __version__
from .diff import ResultadoDelta
from .graph import construir_grafo, renderizar_mermaid, renderizar_svg
from .models import Hallazgo
from .risk_engine import es_post_cuantico
from .toxic import detectar_combinaciones_toxicas

ETIQUETAS = {
    "CRITICO": "Crítico", "ALTO": "Alto", "MEDIO": "Medio",
    "BAJO": "Bajo", "OK": "Resistente", "INFO": "Informativo",
}
COLORES = {
    "CRITICO": "#b91c1c", "ALTO": "#c2410c", "MEDIO": "#a16207",
    "BAJO": "#52525b", "OK": "#15803d", "INFO": "#71717a",
}
PROPOSITOS_ES = {
    "intercambio_de_llaves": "Intercambio de llaves", "firma": "Firma",
    "cifrado": "Cifrado", "hash": "Hash", "mac": "MAC",
    "derivacion_de_claves": "Derivación de claves", "desconocido": "—",
}
FUENTES_ES = {
    "certificado": "Certificado/llave", "configuracion": "Configuración",
    "codigo": "Código fuente", "dependencia": "Dependencia",
}
ORDEN_NIVELES = ("CRITICO", "ALTO", "MEDIO", "BAJO", "OK", "INFO")


def _por_nivel(hallazgos: list[Hallazgo]) -> dict[str, list[Hallazgo]]:
    d: dict[str, list[Hallazgo]] = {}
    for h in hallazgos:
        d.setdefault(h.riesgo, []).append(h)
    return d


def _fmt_controles_html(h: Hallazgo) -> str:
    controles = h.detalles.get("controles") or []
    if not controles:
        return ""
    etiquetas = " ".join(f"[{c}]" for c in controles)
    return f"<br><small><em>Controles:</em> {escape(etiquetas)}</small>"


def _acciones_prioritarias(hallazgos: list[Hallazgo], n: int = 5) -> list[str]:
    acciones, vistas = [], set()
    for h in hallazgos:
        if h.riesgo in ("CRITICO", "ALTO") and h.recomendacion:
            clave = h.recomendacion[:80]
            if clave not in vistas:
                vistas.add(clave)
                acciones.append(h.recomendacion)
            if len(acciones) >= n:
                break
    return acciones


def generar_informe(
    hallazgos: list[Hallazgo],
    nombre_proyecto: str,
    ruta_escaneada: str,
    delta: ResultadoDelta | None = None,
) -> tuple[str, str]:
    """Devuelve (html, md) del informe CBOM en español."""
    conteo = Counter(h.riesgo for h in hallazgos)
    niveles = _por_nivel(hallazgos)
    criticos = conteo.get("CRITICO", 0) + conteo.get("ALTO", 0)
    hndl = sum(1 for h in hallazgos if h.hndl)
    pqc = sum(1 for h in hallazgos if es_post_cuantico(h))
    libs = sum(1 for h in hallazgos if h.fuente.value == "dependencia")
    certs = sum(1 for h in hallazgos if h.fuente.value == "certificado")
    acciones = _acciones_prioritarias(hallazgos)

    es_solo_tls_vivo = bool(hallazgos) and any(
        "Endpoint TLS en vivo" in h.nombre for h in hallazgos
    ) and all(h.linea == 0 for h in hallazgos)

    if es_solo_tls_vivo:
        alcance_html = (
            "<li><strong>Tipo de escaneo (TLS en vivo):</strong> inspecciona el endpoint externo real "
            "(versión TLS negociada, cipher suite, certificado X.509 servido y soporte del intercambio híbrido PQ/T "
            "<code>X25519MLKEM768</code> según IETF RFC 10024).</li>"
            "<li><strong>Limitaciones de esta vista:</strong> no inspecciona código fuente interno, llaves privadas en disco, "
            "bases de datos ni dependencias. Para inventario completo, ejecute VigiaQ sobre el repositorio o configuración del servidor.</li>"
        )
        alcance_md = [
            "- **Tipo de escaneo (TLS en vivo):** inspecciona protocolo TLS negociado, cipher suite, certificado X.509 y soporte híbrido PQ/T `X25519MLKEM768` (RFC 10024).",
            "- **Limitaciones de esta vista:** no cubre código fuente interno, llaves privadas en disco, bases de datos ni dependencias; para visibilidad completa escanee el repositorio con VigiaQ.",
        ]
    else:
        alcance_html = (
            "<li><strong>Cubre:</strong> certificados y llaves (PEM, PKCS#8 DER, PKCS#12, JKS), configuraciones "
            "(nginx, sshd, JWT, Terraform profundo, Kubernetes), código fuente (Python AST; Go y JS/TS estructurales; "
            "Java y otros por patrones), dependencias, <strong>secretos/credenciales expuestas</strong> (con enmascaramiento), "
            "<strong>exposición Docker/SSH</strong> e inspección TLS en vivo (<code>--url</code>).</li>"
            "<li><strong>Capacidades v0.3:</strong> comparación delta entre escaneos, modo CI (no regresión), "
            "enlace CBOM↔SBOM, triaje semántico con LLM embebido u offline y defensa preventiva frente a intrusiones automatizadas.</li>"
            "<li><strong>Limitaciones actuales:</strong> no cubre imágenes de contenedor, análisis dinámico interno, "
            "cifrado a nivel de base de datos ni consultas directas a APIs de nube (solo IaC declarado en el repo).</li>"
        )
        alcance_md = [
            "- **Cubre:** certificados/llaves (PEM/PKCS#8/PKCS#12/JKS), configuraciones (nginx, sshd, JWT, Terraform, K8s), código (Python AST; Go y JS/TS estructurales; Java), dependencias, secretos/credenciales (enmascarados), exposición Docker/SSH e inspección TLS en vivo (`--url`).",
            "- **Capacidades v0.3:** delta de migración, modo CI, enlace CBOM↔SBOM y triaje LLM.",
            "- **Limitaciones actuales:** no cubre imágenes de contenedor, análisis dinámico interno, cifrado de bases de datos ni APIs directas de nube.",
        ]
    toxicas = detectar_combinaciones_toxicas(hallazgos)
    toxicas_html = ""
    if toxicas:
        tox_items = "".join(
            f"<li><span class='badge' style='background:{COLORES[t['severidad']]}'>{ETIQUETAS[t['severidad']]}</span> "
            f"<strong>{escape(t['id'])} — {escape(t['titulo'])}</strong>"
            f"<br><small>{escape(t['descripcion'])}<br><em>Acción:</em> {escape(t['accion'])}</small></li>"
            for t in toxicas
        )
        toxicas_html = (
            f"<h2>Combinaciones tóxicas detectadas ({len(toxicas)})</h2>"
            f"<div class='envoltura-tabla' style='padding:.9rem 1.1rem;border-left:4px solid {COLORES['CRITICO']};'>"
            f"<ul style='margin:0;'>{tox_items}</ul></div>"
        )

    grafo = construir_grafo(hallazgos, nombre_proyecto)
    grafo_svg = renderizar_svg(grafo)
    grafo_html = (
        "<h2>Mapa de activos y correlación (Grafo CBOM)</h2>"
        f"<p class='meta'>Nodos: <strong>{grafo['resumen']['nodos']}</strong> · "
        f"Correlaciones: <strong>{grafo['resumen']['aristas']}</strong> "
        f"(línea discontinua = dependencia; línea continua = familia criptográfica compartida)</p>"
        f"{grafo_svg}"
        if grafo_svg else ""
    )

    fecha_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    # ---------------- HTML ----------------
    tarjetas = (
        _tarjeta(str(len(hallazgos)), "activos criptográficos")
        + _tarjeta(str(criticos), "críticos + altos", COLORES["CRITICO"])
        + _tarjeta(str(hndl), "expuestos a HNDL", COLORES["ALTO"])
        + _tarjeta(str(certs), "certificados/llaves")
        + _tarjeta(str(libs), "librerías de crypto")
        + _tarjeta(str(pqc), "post-cuánticos", COLORES["OK"])
    )

    tabla_filas = "".join(
        f"<tr><td><span class='badge' style='background:{COLORES[h.riesgo]}'>{ETIQUETAS[h.riesgo]}</span></td>"
        f"<td><strong>{escape(h.nombre)}</strong><br><small>{escape(h.snippet[:110])}</small></td>"
        f"<td><code>{escape(h.ubicacion)}</code><br><small>{FUENTES_ES.get(h.fuente.value, h.fuente.value)}</small></td>"
        f"<td>{PROPOSITOS_ES.get(h.proposito.value, '—')}</td>"
        f"<td>{escape(h.plazo)}</td></tr>"
        for h in hallazgos[:25]
    )

    secciones = ""
    for nivel in ORDEN_NIVELES:
        grupo = niveles.get(nivel)
        if not grupo:
            continue
        items = "".join(
            f"<li><strong>{escape(h.nombre)}</strong> — <code>{escape(h.ubicacion)}</code>"
            f"{' <span class=\"hndl\">[HNDL]</span>' if h.hndl else ''}"
            f"<br><small>{escape(h.recomendacion)}</small>"
            f"{_fmt_controles_html(h)}"
            f"{f'<br><small><em>Triaje LLM:</em> {escape(h.nota_llm)}</small>' if h.nota_llm else ''}</li>"
            for h in grupo[:30]
        )
        secciones += (
            f"<h2><span class='badge' style='background:{COLORES[nivel]}'>"
            f"{ETIQUETAS[nivel]} ({len(grupo)})</span></h2><ul>{items}</ul>"
        )

    acciones_html = (
        "<h2>Lo primero que hay que decidir</h2><ol>"
        + "".join(f"<li>{escape(a)}</li>" for a in acciones)
        + "</ol>" if acciones else ""
    )

    delta_html = ""
    if delta is not None:
        nuevos_li = "".join(
            f"<li><span class='badge' style='background:{COLORES[h.riesgo]}'>{ETIQUETAS[h.riesgo]}</span> "
            f"<strong>{escape(h.nombre)}</strong> — <code>{escape(h.ubicacion)}</code></li>"
            for h in delta.nuevos[:20]
        ) or "<li>Ninguno</li>"
        resueltos_li = "".join(
            f"<li><strong>{escape(r.nombre)}</strong> — <code>{escape(r.archivo)}</code> "
            f"<small>(antes {ETIQUETAS.get(r.riesgo, r.riesgo)})</small></li>"
            for r in delta.resueltos[:20]
        ) or "<li>Ninguno</li>"
        delta_html = (
            "<h2>Evolución respecto al escaneo anterior (delta)</h2>"
            f"<p class='meta'>Comparado con <code>{escape(delta.bom_anterior)}</code> · "
            f"Nuevos: <strong>{len(delta.nuevos)}</strong> · Resueltos: <strong>{len(delta.resueltos)}</strong> · "
            f"Sin cambios: <strong>{delta.sin_cambios}</strong> · "
            f"Delta HNDL: <strong>{delta.hndl_delta:+d}</strong> · Delta PQC: <strong>{delta.pqc_delta:+d}</strong></p>"
            f"<h3>Hallazgos nuevos ({len(delta.nuevos)})</h3><ul>{nuevos_li}</ul>"
            f"<h3>Hallazgos resueltos ({len(delta.resueltos)})</h3><ul>{resueltos_li}</ul>"
        )

    html = f"""<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Informe CBOM ({NOMBRE_PRODUCTO}) — {escape(nombre_proyecto)}</title>
<style>
:root {{ --tinta:#18181b; --suave:#52525b; --linea:#e4e4e7; --fondo:#fafafa; }}
* {{ box-sizing: border-box; }}
body {{ margin:0; background:var(--fondo); color:var(--tinta);
  font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
  line-height:1.55; }}
main {{ max-width: 960px; margin: 0 auto; padding: clamp(1rem, 4vw, 3rem); }}
h1 {{ font-size: clamp(1.5rem, 5vw, 2.2rem); margin: 0 0 .3rem; }}
h2 {{ font-size: clamp(1.1rem, 3.5vw, 1.4rem); margin-top: 2rem; }}
.meta {{ color: var(--suave); font-size: .9rem; }}
.tarjetas {{ display:grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
  gap:.8rem; margin: 1.5rem 0; }}
.tarjeta {{ background:#fff; border:1px solid var(--linea); border-radius:10px;
  padding: .8rem 1rem; }}
.tarjeta .n {{ font-size: clamp(1.3rem, 4vw, 1.9rem); font-weight:700; }}
.tarjeta .t {{ color:var(--suave); font-size:.8rem; }}
.badge {{ color:#fff; border-radius: 999px; padding: .15rem .6rem; font-size: .75rem;
  font-weight: 600; white-space: nowrap; }}
.hndl {{ background:#fef3c7; color:#92400e; padding:0 .35rem; border-radius:4px;
  font-size:.75rem; font-weight:600; }}
.envoltura-tabla {{ overflow-x: auto; border:1px solid var(--linea); border-radius:10px;
  background:#fff; }}
table {{ border-collapse: collapse; width: 100%; min-width: 640px; font-size: .9rem; }}
th, td {{ text-align:left; padding:.55rem .8rem; border-bottom:1px solid var(--linea);
  vertical-align: top; }}
th {{ background:#f4f4f5; font-size:.78rem; text-transform:uppercase;
  letter-spacing:.03em; color:var(--suave); }}
code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size:.85em; background:#f4f4f5; padding:0 .3rem; border-radius:4px;
  overflow-wrap:anywhere; }}
small {{ color: var(--suave); overflow-wrap:anywhere; }}
ul, ol {{ padding-left: 1.4rem; }}
li {{ margin: .45rem 0; }}
footer {{ margin-top: 3rem; border-top: 1px solid var(--linea); padding-top: 1rem;
  color: var(--suave); font-size: .85rem; }}
@media (max-width: 640px) {{ th, td {{ padding:.45rem .5rem; }} }}
</style>
</head>
<body><main>
<h1>Informe CBOM — {escape(nombre_proyecto)}</h1>
<p class="meta">Inventario criptográfico y exposición cuántica · {escape(ruta_escaneada)} ·
generado {fecha_iso} · {NOMBRE_PRODUCTO} v{__version__} (CycloneDX 1.6)</p>
<div class="tarjetas">{tarjetas}</div>
{toxicas_html}
{delta_html}
{grafo_html}
{acciones_html}
<h2>Prioridades (top {min(25, len(hallazgos))} de {len(hallazgos)})</h2>
<div class="envoltura-tabla"><table>
<thead><tr><th>Nivel</th><th>Activo</th><th>Ubicación</th><th>Propósito</th><th>Plazo sugerido</th></tr></thead>
<tbody>{tabla_filas}</tbody></table></div>
{secciones}
<h2>Marco de referencia</h2>
<p><strong>NIST IR 8547</strong> (publicación final, 27 oct. 2026) deprecó el uso de RSA, ECC y DH en nuevos sistemas a partir
de 2030 y los prohibirá en estándares NIST después de 2035. Los reemplazos estandarizados son
<strong>ML-KEM (FIPS 203)</strong>, <strong>ML-DSA (FIPS 204)</strong> y <strong>SLH-DSA (FIPS 205)</strong>; el intercambio híbrido
PQ/T <code>X25519MLKEM768</code> (IANA <code>0x11EC</code>) para TLS 1.3 está estandarizado en <strong>IETF RFC 10024</strong>. La etiqueta HNDL señala activos de confidencialidad que protegen
datos de larga vida útil: son vulnerables hoy ('harvest now, decrypt later'), no en 2035.</p>
<h2>Alcance y limitaciones de esta versión</h2>
<ul>
{alcance_html}
</ul>
<footer>Generado por {NOMBRE_PRODUCTO} v{__version__} · metodología de cripto-agilidad ·
salida máquina-legible: <code>bom.json</code> (CycloneDX 1.6)</footer>
</main></body></html>"""

    # ---------------- Markdown ----------------
    md = [f"# Informe CBOM — {nombre_proyecto}",
          "",
          f"Ruta escaneada: `{ruta_escaneada}` · fecha: {fecha_iso} · {NOMBRE_PRODUCTO} v{__version__} (CycloneDX 1.6)",
          "",
          "| Nivel | Cantidad |",
          "|---|---|"]
    for nivel in ORDEN_NIVELES:
        if conteo.get(nivel):
            md.append(f"| {ETIQUETAS[nivel]} | {conteo[nivel]} |")
    md += ["", f"**Expuestos a HNDL:** {hndl} · **Post-cuánticos detectados:** {pqc} · **Combinaciones tóxicas:** {len(toxicas)}", ""]
    if toxicas:
        md += [f"## Combinaciones tóxicas detectadas ({len(toxicas)})", ""]
        for t in toxicas:
            md.append(f"- **[{ETIQUETAS[t['severidad']]}] {t['id']} — {t['titulo']}**")
            md.append(f"  - {t['descripcion']}")
            md.append(f"  - *Acción:* {t['accion']}")
        md.append("")
    if delta is not None:
        md += [
            "## Evolución respecto al escaneo anterior (delta)",
            "",
            f"Comparado con `{delta.bom_anterior}` · **Nuevos:** {len(delta.nuevos)} · "
            f"**Resueltos:** {len(delta.resueltos)} · **Sin cambios:** {delta.sin_cambios} · "
            f"**Delta HNDL:** {delta.hndl_delta:+d} · **Delta PQC:** {delta.pqc_delta:+d}",
            "",
        ]
        if delta.nuevos:
            md.append("### Hallazgos nuevos")
            for h in delta.nuevos[:20]:
                md.append(f"- **[{ETIQUETAS[h.riesgo]}] {h.nombre}** — `{h.ubicacion}`")
            md.append("")
        if delta.resueltos:
            md.append("### Hallazgos resueltos")
            for r in delta.resueltos[:20]:
                md.append(f"- ~~{r.nombre}~~ — `{r.archivo}` *(antes {ETIQUETAS.get(r.riesgo, r.riesgo)})*")
            md.append("")
    grafo_md = renderizar_mermaid(grafo)
    if grafo_md:
        md += [
            "## Mapa de activos y correlación (Grafo CBOM)",
            "",
            grafo_md,
            "",
        ]
    if acciones:
        md += ["## Lo primero que hay que decidir", ""]
        md += [f"{i}. {a}" for i, a in enumerate(acciones, 1)]
        md.append("")
    md += ["## Prioridades", "",
           "| Nivel | Activo | Ubicación | Propósito | Plazo |",
           "|---|---|---|---|---|"]
    for h in hallazgos[:25]:
        md.append(f"| {ETIQUETAS[h.riesgo]} | {h.nombre} | `{h.ubicacion}` | "
                  f"{PROPOSITOS_ES.get(h.proposito.value, '—')} | {h.plazo} |")
    for nivel in ORDEN_NIVELES:
        grupo = niveles.get(nivel)
        if not grupo:
            continue
        md += ["", f"## {ETIQUETAS[nivel]} ({len(grupo)})", ""]
        for h in grupo[:30]:
            md.append(f"- **{h.nombre}** — `{h.ubicacion}`{' *(HNDL)*' if h.hndl else ''}")
            if h.recomendacion:
                md.append(f"  - {h.recomendacion}")
            if h.nota_llm:
                md.append(f"  - *Triaje LLM:* {h.nota_llm}")
    md += ["", "## Marco de referencia",
           "",
           "NIST IR 8547 (publicación final, 27 oct. 2026): RSA/ECC/DH deprecados para nuevos sistemas después de 2030 "
           "y prohibidos después de 2035. Reemplazos NIST: ML-KEM (FIPS 203), ML-DSA (FIPS 204), "
           "SLH-DSA (FIPS 205); híbrido TLS 1.3: X25519MLKEM768 (`0x11EC`, IETF RFC 10024).",
           "",
           f"## Alcance y limitaciones (v{__version__})",
           "",
           *alcance_md,
           "",
           "La salida máquina-legible es `bom.json` (CycloneDX 1.6)."]
    return html, "\n".join(md) + "\n"


def _tarjeta(n: str, texto: str, color: str = "#18181b") -> str:
    return (f"<div class='tarjeta'><div class='n' style='color:{color}'>{escape(n)}</div>"
            f"<div class='t'>{escape(texto)}</div></div>")
