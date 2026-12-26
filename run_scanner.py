#!/usr/bin/env python3
"""CLI del CBOM Scanner Prototipo v0.2 — inventario criptográfico con riesgo cuántico.

Uso:
    python3 run_scanner.py <ruta_del_repo> [--salida DIR] [--proyecto NOMBRE]
                           [--excluir dir1,dir2] [--prompt-llm] [--triaje-llm]
                           [--aplicar-triaje FILE] [--comparar BOM_ANT]
                           [--sbom SBOM_JSON] [--ci] [--fallar-en NIVEL] [--sin-html]

Genera:
    bom.json            CBOM CycloneDX 1.6 validado contra el esquema estricto
    informe_cbom.html   informe ejecutivo en español (responsive)
    informe_cbom.md     informe en Markdown para el repositorio
    triage_llm.jsonl    (opcional) hallazgos listos para clasificar con un LLM
    delta_cbom.json     (opcional) comparación respecto a un escaneo anterior
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from cbom_scanner import NOMBRE_PRODUCTO, __version__
from cbom_scanner.cbom_serializer import generar_cbom
from cbom_scanner.detectors import escanear
from cbom_scanner.detectors.custom_rules import detectar_con_reglas
from cbom_scanner.detectors.live_tls import escanear_tls_en_vivo
from cbom_scanner.detectors.live_web import escanear_web_pasivo
from cbom_scanner.diff import comparar_con_anterior, evaluar_puerta_ci
from cbom_scanner.graph import construir_grafo
from cbom_scanner.remediate import generar_parches, renderizar_parches_md
from cbom_scanner.report import generar_informe
from cbom_scanner.risk_engine import es_post_cuantico, evaluar
from cbom_scanner.sarif_ingest import cargar_sarif
from cbom_scanner.triage import (
    aplicar_veredictos_llm, cargar_veredictos_jsonl,
    exportar_prompt_llm, triar, triar_con_llm_detallado,
)

ORDEN = ("CRITICO", "ALTO", "MEDIO", "BAJO", "OK", "INFO")


def principal() -> int:
    parser = argparse.ArgumentParser(
        description=f"{NOMBRE_PRODUCTO} — inventario criptográfico (CBOM) con riesgo cuántico "
                    "(NIST IR 8547 · FIPS 203/204/205 · RFC 10024)")
    parser.add_argument("ruta", nargs="?", default=None, help="Repositorio o directorio a escanear")
    parser.add_argument("--url", default=None,
                        help="Dominio o URL HTTPS para inspección TLS en vivo (ej. https://ejemplo.com)")
    parser.add_argument("--salida", "-o", default=None,
                        help="Directorio de salida (por defecto: ./cbom_out)")
    parser.add_argument("--proyecto", default=None,
                        help="Nombre del proyecto (por defecto: nombre de la carpeta)")
    parser.add_argument("--excluir", default="",
                        help="Directorios extra a excluir, separados por coma")
    parser.add_argument("--prompt-llm", action="store_true",
                        help="Exporta triage_llm.jsonl para clasificación con LLM")
    parser.add_argument("--triaje-llm", action="store_true",
                        help="Ejecuta triaje semántico con LLM embebido (OpenAI/Ollama/Gemini)")
    parser.add_argument("--llm-proveedor", choices=("openai", "gemini", "ollama"), default=None,
                        help="Proveedor LLM prioritario para --triaje-llm (con failover automático)")
    parser.add_argument("--llm-modelo", default=None,
                        help="Modelo LLM para --triaje-llm (ej. gpt-4o-mini, gemini-2.5-flash, qwen2.5:7b)")
    parser.add_argument("--llm-max-tokens", type=int, default=0,
                        help="Presupuesto máximo estimado de tokens para --triaje-llm (0 = sin tope)")
    parser.add_argument("--aplicar-triaje", default=None,
                        help="Aplica un archivo JSONL/JSON de veredictos LLM offline")
    parser.add_argument("--comparar", default=None,
                        help="Ruta a un bom.json anterior para calcular delta de migración")
    parser.add_argument("--sbom", default=None,
                        help="Ruta a un SBOM CycloneDX JSON para enlazar dependencias")
    parser.add_argument("--reglas", default=None,
                        help="Ruta a archivo YAML/JSON de reglas declarativas personalizadas")
    parser.add_argument("--sarif", default=None,
                        help="Ruta a archivo SARIF 2.1.0 externo (Trivy/Semgrep/CodeQL/Nuclei) para ingesta unificada")
    parser.add_argument("--ci", action="store_true",
                        help="Modo CI: devuelve código 2 si hay hallazgos en/sobre --fallar-en")
    parser.add_argument("--fallar-en", default=None, choices=("CRITICO", "ALTO", "MEDIO", "BAJO"),
                        help="Umbral de severidad para fallar en modo CI (implica --ci; defecto: CRITICO)")
    parser.add_argument("--sugerir-parche", action="store_true",
                        help="Genera parches_sugeridos.md con bloques diff de auto-remediación")
    parser.add_argument("--sin-html", action="store_true",
                        help="No genera el informe HTML (solo JSON y Markdown)")
    args = parser.parse_args()

    if not args.ruta and not args.url and not args.sarif:
        print("[error] debe indicar una ruta de repositorio, --url https://dominio.com o --sarif archivo.sarif")
        return 1

    salida = Path(args.salida) if args.salida else Path.cwd() / "cbom_out"
    salida.mkdir(parents=True, exist_ok=True)

    print(f"{NOMBRE_PRODUCTO} v{__version__}")
    hallazgos = []
    objetivo_label = ""
    if args.ruta:
        raiz = Path(args.ruta).resolve()
        if not raiz.exists():
            print(f"[error] la ruta no existe: {raiz}")
            return 1
        objetivo_label = str(raiz)
        nombre = args.proyecto or raiz.name
        print(f"Escaneando repositorio: {raiz}")
        excluidos = {x.strip() for x in args.excluir.split(",") if x.strip()}
        hallazgos.extend(escanear(raiz, excluidos))
        if args.reglas:
            ruta_reg = Path(args.reglas).resolve()
            if not ruta_reg.exists():
                print(f"[error] archivo de reglas no existe: {ruta_reg}")
                return 1
            extra_reg = detectar_con_reglas(raiz, ruta_reg, excluidos)
            print(f"Reglas personalizadas ({ruta_reg.name}): {len(extra_reg)} hallazgos")
            hallazgos.extend(extra_reg)
    else:
        nombre = args.proyecto or args.url or Path(args.sarif).stem

    if args.sarif:
        ruta_sarif = Path(args.sarif).resolve()
        if not ruta_sarif.exists():
            print(f"[error] archivo SARIF no existe: {ruta_sarif}")
            return 1
        hallazgos_sarif = cargar_sarif(ruta_sarif)
        print(f"Ingesta SARIF ({ruta_sarif.name}): {len(hallazgos_sarif)} hallazgos")
        hallazgos.extend(hallazgos_sarif)
        objetivo_label = f"{objetivo_label} + {ruta_sarif.name}" if objetivo_label else str(ruta_sarif)

    if args.url:
        print(f"Inspeccionando TLS + Web pasivo en vivo: {args.url}")
        try:
            hallazgos.extend(escanear_tls_en_vivo(args.url))
            hallazgos.extend(escanear_web_pasivo(args.url))
        except Exception as exc:  # noqa: BLE001
            print(f"[error] no se pudo conectar a {args.url}: {exc}")
            return 1
        objetivo_label = f"{objetivo_label} + {args.url}" if objetivo_label else args.url

    print(f"Hallazgos brutos: {len(hallazgos)}")
    hallazgos = triar(hallazgos)
    hallazgos = evaluar(hallazgos)
    print(f"Hallazgos tras triaje: {len(hallazgos)}")

    if args.aplicar_triaje:
        ruta_veredictos = Path(args.aplicar_triaje)
        if not ruta_veredictos.exists():
            print(f"[error] archivo de veredictos no existe: {ruta_veredictos}")
            return 1
        n_ap = aplicar_veredictos_llm(hallazgos, cargar_veredictos_jsonl(ruta_veredictos))
        print(f"Veredictos LLM aplicados ({n_ap}): {ruta_veredictos}")

    if args.triaje_llm:
        try:
            hallazgos, n_ap, stats_llm = triar_con_llm_detallado(
                hallazgos, proveedor=args.llm_proveedor, modelo=args.llm_modelo,
                max_tokens=args.llm_max_tokens,
            )
            provs = ", ".join(stats_llm.proveedores_usados) or "ninguno"
            extra = f", {stats_llm.lotes_omitidos_presupuesto} lotes omitidos por presupuesto" if stats_llm.lotes_omitidos_presupuesto else ""
            print(
                f"Triaje LLM completado ({n_ap} hallazgos · ~{stats_llm.tokens_estimados} tokens · "
                f"proveedores: {provs}{extra})"
            )
            if stats_llm.fallbacks:
                print(f"  [failover LLM] se activó respaldo tras: {len(stats_llm.fallbacks)} error(es)")
        except RuntimeError as exc:
            print(f"[error] {exc}")
            return 1

    delta = None
    if args.comparar:
        ruta_ant = Path(args.comparar)
        if not ruta_ant.exists():
            print(f"[error] bom.json anterior no existe: {ruta_ant}")
            return 1
        delta = comparar_con_anterior(hallazgos, ruta_ant)
        (salida / "delta_cbom.json").write_text(
            json.dumps(delta.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8",
        )
        print(
            f"Delta vs {ruta_ant.name}: +{len(delta.nuevos)} nuevos, "
            f"-{len(delta.resueltos)} resueltos, {delta.sin_cambios} sin cambios"
        )

    sbom_path = Path(args.sbom) if args.sbom else None
    if sbom_path and not sbom_path.exists():
        print(f"[error] archivo SBOM no existe: {sbom_path}")
        return 1

    bom_json = generar_cbom(hallazgos, nombre, objetivo_label, sbom_path=sbom_path)
    (salida / "bom.json").write_text(bom_json, encoding="utf-8")
    grafo = construir_grafo(hallazgos, nombre)
    (salida / "grafo_cbom.json").write_text(
        json.dumps(grafo, ensure_ascii=False, indent=2), encoding="utf-8",
    )
    html, md = generar_informe(hallazgos, nombre, objetivo_label, delta=delta)
    (salida / "informe_cbom.md").write_text(md, encoding="utf-8")
    if not args.sin_html:
        (salida / "informe_cbom.html").write_text(html, encoding="utf-8")
    if args.prompt_llm:
        n = exportar_prompt_llm(hallazgos, salida / "triage_llm.jsonl")
        print(f"Prompt LLM exportado ({n} hallazgos): {salida / 'triage_llm.jsonl'}")
    if args.sugerir_parche:
        parches = generar_parches(hallazgos)
        (salida / "parches_sugeridos.md").write_text(
            renderizar_parches_md(parches, nombre), encoding="utf-8",
        )
        print(f"Parches de remediación generados ({len(parches)}): {salida / 'parches_sugeridos.md'}")

    conteo: dict[str, int] = {}
    for h in hallazgos:
        conteo[h.riesgo] = conteo.get(h.riesgo, 0) + 1
    print("\nResumen por nivel de riesgo:")
    for nivel in ORDEN:
        if conteo.get(nivel):
            print(f"  {nivel:<8} {conteo[nivel]}")
    hndl = sum(1 for h in hallazgos if h.hndl)
    pqc = sum(1 for h in hallazgos if es_post_cuantico(h))
    print(f"\nExpuestos a HNDL: {hndl} · Post-cuánticos detectados: {pqc}")

    print("\nTop 10 prioridades:")
    for h in hallazgos[:10]:
        print(f"  [{h.riesgo:<7}] {h.nombre} — {h.ubicacion}")

    archivos = "bom.json, grafo_cbom.json, informe_cbom.md" + ("" if args.sin_html else ", informe_cbom.html")
    if delta is not None:
        archivos += ", delta_cbom.json"
    if args.sugerir_parche:
        archivos += ", parches_sugeridos.md"
    print(f"\nSalida en {salida}: {archivos}")

    if args.ci or args.fallar_en:
        umbral = args.fallar_en or "CRITICO"
        violaciones = evaluar_puerta_ci(hallazgos, umbral=umbral, delta=delta)
        if violaciones:
            alcance = "nuevos " if delta is not None else ""
            print(f"\n[CI FALLO] Se encontraron {len(violaciones)} hallazgos {alcance}en nivel >= {umbral}:")
            for v in violaciones[:10]:
                print(f"  - [{v.riesgo}] {v.nombre} — {v.ubicacion}")
            return 2
        print(f"\n[CI OK] Sin hallazgos {'nuevos ' if delta is not None else ''}en nivel >= {umbral}.")
    return 0


if __name__ == "__main__":
    sys.exit(principal())
