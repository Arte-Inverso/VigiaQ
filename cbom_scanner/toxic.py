"""Motor de Combinaciones Tóxicas (VigiaQ v0.5 — inspirado en CTEM/ASPM).

Correlaciona hallazgos individuales que, al ocurrir juntos, forman una ruta
real de ataque o exposición crítica compuesta.
"""
from __future__ import annotations

import re

from .models import Hallazgo
from .risk_engine import es_post_cuantico


def _directorios(ruta: str) -> list[str]:
    """Componentes de directorio de una ruta (POSIX o Windows), sin el nombre de archivo."""
    partes = [p for p in re.split(r"[\\/]+", ruta.strip()) if p]
    return partes[:-1]


def _mismo_componente(ruta_a: str, ruta_b: str) -> bool:
    """T2: True si dos rutas pertenecen al mismo archivo, carpeta o subárbol común.

    Evita correlacionar un secreto de un módulo (p. ej. `app/`) con una exposición
    de otro (`infra/`). Dos archivos sueltos en la raíz del proyecto SÍ se
    consideran relacionados (p. ej. `.env` + `docker-compose.yml`).
    """
    dir_a, dir_b = _directorios(ruta_a), _directorios(ruta_b)
    if not dir_a and not dir_b:
        return True
    comunes = 0
    for x, y in zip(dir_a, dir_b):
        if x != y:
            break
        comunes += 1
    return comunes >= 1


def detectar_combinaciones_toxicas(hallazgos: list[Hallazgo]) -> list[dict]:
    """Identifica rutas de riesgo compuestas a partir de los hallazgos evaluados."""
    toxicas: list[dict] = []
    fams = {h.familia for h in hallazgos}
    headers_faltantes = {
        str(h.detalles.get("header", ""))
        for h in hallazgos if h.familia == "web_header_faltante"
    }

    # 1. Secuestro de sesión web: token en localStorage + sin CSP (agravado si hay CDN sin SRI)
    if "web_token_localstorage" in fams and "Content-Security-Policy" in headers_faltantes:
        con_cdn = "web_cdn_sin_sri" in fams
        evidencias = [
            h.ubicacion for h in hallazgos
            if h.familia in ("web_token_localstorage", "web_cdn_sin_sri")
            or (h.familia == "web_header_faltante" and h.detalles.get("header") == "Content-Security-Policy")
        ]
        toxicas.append({
            "id": "TOX-WEB-01",
            "severidad": "CRITICO",
            "titulo": "Ruta de secuestro de sesión web (localStorage + sin CSP" + (" + CDN sin SRI)" if con_cdn else ")"),
            "descripcion": (
                "La aplicación guarda tokens de autenticación en localStorage sin cabecera Content-Security-Policy"
                + (" y carga scripts externos de CDN sin hash integrity (SRI)" if con_cdn else "")
                + ". Un XSS o compromiso en el CDN permite robar sesiones activas."
            ),
            "evidencias": sorted(set(evidencias))[:5],
            "accion": "Añadir CSP + SRI en scripts externos y migrar el token de sesión a cookie HttpOnly; Secure; SameSite=Strict.",
        })

    # 2. Escalamiento a root / compromiso total: secreto expuesto + vector de escalamiento (docker.sock/privileged/root/SSH)
    #    T2: solo se correlacionan si comparten componente (mismo subárbol/carpeta),
    #    para no mezclar secretos de un módulo con exposiciones de otro.
    secretos = [h for h in hallazgos if h.familia == "secreto_expuesto"]
    vectores_esc = [
        h for h in hallazgos
        if h.familia == "exposicion_critica"
        or (h.familia == "exposicion_red" and (h.detalles.get("user") or h.detalles.get("puerto")))
    ]
    pares_cadena = [
        (s, v) for s in secretos for v in vectores_esc
        if _mismo_componente(s.archivo, v.archivo)
    ]
    if pares_cadena:
        evidencias = [s.ubicacion for s, _ in pares_cadena[:3]] + [
            v.ubicacion for _, v in pares_cadena[:3]
        ]
        toxicas.append({
            "id": "TOX-INFRA-01",
            "severidad": "CRITICO",
            "titulo": "Cadena de intrusión rápida: secretos en código + exposición de contenedor/SSH",
            "descripcion": (
                "Coexisten credenciales hardcodeadas con configuraciones permisivas de Docker/SSH. "
                "Es el patrón exacto explotado en minutos por marcos agénticos (Microsoft / ColCERT)."
            ),
            "evidencias": sorted(set(evidencias)),
            "accion": "Rotar y extraer secretos a Vault/variables de entorno y endurecer Dockerfile (USER no-root) / puertos a 127.0.0.1.",
        })

    # 3. Exposición HNDL en producción: TLS en vivo sin intercambio híbrido PQ/T + certificado clásico RSA/ECC
    #    T1: la evidencia PQC solo desactiva la alerta si pertenece al propio endpoint
    #    escaneado (mismo `archivo`/etiqueta). Un activo PQC en otra parte del repo
    #    (p. ej. un sshd de laboratorio) no debe silenciar el endpoint TLS real.
    h_endpoint = next((h for h in hallazgos if "Endpoint TLS en vivo" in h.nombre), None)
    certs_clasicos = [h for h in hallazgos if h.familia in ("rsa", "ecc") and "TLS en vivo" in str(h.detalles.get("formato", ""))]
    pqc_en_endpoint = h_endpoint is not None and any(
        es_post_cuantico(h) and h.archivo == h_endpoint.archivo for h in hallazgos
    )
    if h_endpoint is not None and not pqc_en_endpoint and certs_clasicos:
        toxicas.append({
            "id": "TOX-PQC-01",
            "severidad": "ALTO",
            "titulo": "Exposición HNDL en producción: TLS sin intercambio híbrido X25519MLKEM768",
            "descripcion": (
                "El endpoint HTTPS en producción usa criptografía clásica sin soporte detectado del grupo "
                "híbrido post-cuántico X25519MLKEM768 (IETF RFC 10024). El tráfico capturado hoy queda expuesto a HNDL."
            ),
            "evidencias": [certs_clasicos[0].ubicacion],
            "accion": "Habilitar TLS 1.3 con grupo híbrido X25519MLKEM768 en el balanceador, CDN (Cloudflare) o nginx/OpenSSL 3.5+.",
        })

    # 4. Criptografía rota + almacenamiento sin cifrar o TLS obsoleto
    roto_clasico = [h for h in hallazgos if h.familia in ("md5", "sha1", "3des", "rc4", "sin_cifrar")]
    tls_viejo = [h for h in hallazgos if h.familia == "protocolo_tls" and str(h.detalles.get("version", "")) in ("1.0", "1.1")]
    if roto_clasico and tls_viejo:
        toxicas.append({
            "id": "TOX-CRYPTO-01",
            "severidad": "CRITICO",
            "titulo": "Deuda criptográfica crítica acumulada (protocolo TLS obsoleto + algoritmos rotos)",
            "descripcion": (
                "El proyecto combina protocolos TLS 1.0/1.1 obsoletos con primitivas rotas clásicamente "
                "(MD5/SHA-1/3DES/RC4 o almacenamiento sin cifrar)."
            ),
            "evidencias": [tls_viejo[0].ubicacion, roto_clasico[0].ubicacion],
            "accion": "Retirar TLS 1.0/1.1 y algoritmos rotos de inmediato aplicando los parches en parches_sugeridos.md.",
        })

    # 5. Shadow AI crítico: servidor LLM o BD vectorial expuesto + secretos o exposición crítica
    #    Precisión: exige componente común (mismo archivo/subárbol) entre la exposición IA
    #    y el vector, igual que TOX-INFRA-01, para no mezclar módulos distintos.
    ai_expuestos = [h for h in hallazgos if h.familia == "shadow_ai_expuesto"]
    vectores_ai = [
        h for h in hallazgos
        if h.familia in ("secreto_expuesto", "exposicion_critica", "shadow_ai_config")
    ]
    pares_ai = [
        (a, v) for a in ai_expuestos for v in vectores_ai
        if _mismo_componente(a.archivo, v.archivo)
    ]
    if pares_ai:
        evidencias_ai = [a.ubicacion for a, _ in pares_ai[:3]] + [v.ubicacion for _, v in pares_ai[:3]]
        toxicas.append({
            "id": "TOX-AI-01",
            "severidad": "CRITICO",
            "titulo": "Exposición crítica de Shadow AI (infraestructura LLM/Vectorial sin aislamiento)",
            "descripcion": (
                "Se detectaron servidores de IA o bases vectoriales expuestas en 0.0.0.0 junto con "
                "credenciales o configuraciones de IA sin TLS/autenticación. Riesgo directo de robo de prompts, "
                "embeddings corporativos y consumo no autorizado de GPU/API."
            ),
            "evidencias": sorted(set(evidencias_ai)),
            "accion": "Aislar puertos de IA a 127.0.0.1, exigir autenticación y TLS en BD vectoriales/MCP y auditar logs.",
        })

    return toxicas
