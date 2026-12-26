"""Motor de riesgo cuántico (VigiaQ) — clasifica hallazgos según NIST IR 8547.

Marco de referencia verificado:
  - NIST IR 8547 (final, 27 oct. 2026): RSA/ECC/DH deprecados después de 2030,
    prohibidos en estándares NIST después de 2035.
  - FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA): estándares NIST PQC (ago. 2024).
  - IETF RFC 10024: intercambio híbrido PQ/T X25519MLKEM768 (codepoint 0x11EC) para TLS 1.3.
  - Riesgo HNDL ("harvest now, decrypt later"): datos cifrados hoy con RSA/ECC/DH
    pueden descifrarse cuando exista un computador cuántico criptográficamente relevante.
"""
from __future__ import annotations

from .models import Hallazgo, Proposito

# ---------- tablas de familias ----------

FAMILIAS = {
    "rsa": dict(nombre="RSA", vulnerable=True,
                nota="Asimétrico de llave pública; roto por Shor en computadora cuántica suficiente."),
    "ecc": dict(nombre="ECC", vulnerable=True,
                nota="Curvas elípticas (ECDSA, ECDH, X25519, Ed25519); roto por Shor."),
    "dh": dict(nombre="Diffie-Hellman", vulnerable=True,
               nota="Intercambio de llaves finito; roto por Shor."),
    "aes": dict(nombre="AES", vulnerable=False,
                nota="Simétrico; Grover reduce la seguridad efectiva a la mitad."),
    "chacha": dict(nombre="ChaCha20", vulnerable=False,
                   nota="Simétrico de flujo; comportamiento análogo a AES ante Grover."),
    "3des": dict(nombre="3DES/DES", vulnerable=False,
                 nota="Obsoleto clásicamente (bits efectivos ~112 o menos) y degradado por Grover."),
    "rc4": dict(nombre="RC4", vulnerable=False, nota="Roto clásicamente desde 2015."),
    "md5": dict(nombre="MD5", vulnerable=False, nota="Colisiones prácticas desde 2004."),
    "sha1": dict(nombre="SHA-1", vulnerable=False, nota="Colisiones prácticas (SHAttered, 2017)."),
    "sha2": dict(nombre="SHA-2", vulnerable=False, nota="Resistente: Grover solo reduce colisiones cuadráticamente."),
    "sha3": dict(nombre="SHA-3", vulnerable=False, nota="Resistente (Keccak)."),
    "hmac": dict(nombre="HMAC", vulnerable=False, nota="Resistente con SHA-2/SHA-3 subyacentes."),
    "pqc_mlkem": dict(nombre="ML-KEM (FIPS 203)", vulnerable=False, pqc=True,
                      nota="KEM post-cuántico basado en retículos (estándar NIST desde 2024)."),
    "pqc_mldsa": dict(nombre="ML-DSA (FIPS 204)", vulnerable=False, pqc=True,
                      nota="Firma post-cuántica basada en retículos."),
    "pqc_slhdsa": dict(nombre="SLH-DSA (FIPS 205)", vulnerable=False, pqc=True,
                       nota="Firma post-cuántica basada en hash (STATELESS)."),
    "hash_stateful": dict(nombre="XMSS/LMS (SP 800-208)", vulnerable=False, pqc=True,
                          nota="Firmas de hash con estado; NIST las aprueba como transición."),
    "keystore": dict(nombre="Almacén de llaves", vulnerable=False,
                     nota="Contenedor de material criptográfico; el riesgo depende de su contenido."),
    "jwt": dict(nombre="JWT", vulnerable=False, nota="El riesgo lo define el algoritmo 'alg'."),
    "protocolo": dict(nombre="Protocolo", vulnerable=False,
                      nota="El riesgo lo definen la versión y sus cipher suites."),
    "lib": dict(nombre="Librería criptográfica", vulnerable=False,
                nota="Punto de entrada típico para cifrado; revisar su configuración de uso."),
    "sin_cifrar": dict(nombre="Sin cifrado", vulnerable=False,
                       nota="Recurso configurado explícitamente sin cifrado en reposo o tránsito."),
    "secreto_expuesto": dict(nombre="Secreto expuesto", vulnerable=False,
                             nota="Credencial, token o webhook hardcodeado; explotable en minutos por agentes ofensivos."),
    "exposicion_critica": dict(nombre="Exposición crítica", vulnerable=False,
                               nota="Configuración de contenedor o SSH que permite escalamiento a root."),
    "exposicion_red": dict(nombre="Exposición de red/servicio", vulnerable=False,
                           nota="Servicio interno expuesto o configuración permisiva de acceso."),
    "web_header_faltante": dict(nombre="Cabecera HTTP de seguridad faltante", vulnerable=False,
                                nota="Debilita la defensa en navegador frente a XSS, clickjacking o downgrade."),
    "web_cookie_insegura": dict(nombre="Cookie sin banderas de seguridad", vulnerable=False,
                                nota="Expone cookies de sesión a robo por JS o transmisión insegura."),
    "web_cdn_sin_sri": dict(nombre="Script CDN sin SRI", vulnerable=False,
                            nota="Riesgo de cadena de suministro si el CDN externo se compromete."),
    "web_token_localstorage": dict(nombre="Token en localStorage", vulnerable=False,
                                   nota="Accesible desde cualquier script JS en caso de XSS."),
    "web_info_leak": dict(nombre="Fuga de versión HTTP", vulnerable=False,
                          nota="Facilita reconocimiento rápido por marcos agénticos (Regla 6)."),
    "shadow_ai_expuesto": dict(nombre="Shadow AI expuesto", vulnerable=False,
                               nota="Servidor LLM o base de datos vectorial expuesto sin aislamiento ni autenticación."),
    "shadow_ai_config": dict(nombre="Configuración de infraestructura IA", vulnerable=False,
                             nota="Servicio de IA, BD vectorial o MCP que requiere TLS, autenticación y gobierno."),
}

# Propósitos de confidencialidad expuestos a HNDL ("harvest now, decrypt later")
PROPOSITOS_EXPUESTOS = {Proposito.INTERCAMBIO_LLAVES, Proposito.CIFRADO}

BASE_NIVEL = {
    "CRITICO": 90, "ALTO": 75, "MEDIO": 55, "BAJO": 35, "OK": 10, "INFO": 5,
}
BONUS_PROPOSITO = {
    Proposito.INTERCAMBIO_LLAVES: 6,
    Proposito.FIRMA: 4,
    Proposito.CIFRADO: 2,
}
PLAZO_POR_NIVEL = {
    "CRITICO": "inmediato",
    "ALTO": "antes de 2030 (deprecación NIST IR 8547)",
    "MEDIO": "ventana 2027–2030",
    "BAJO": "sin urgencia",
    "OK": "n/a",
    "INFO": "sin urgencia",
}

# ---------- recomendaciones por familia ----------

REC = {
    "rsa": "Reemplazo obligatorio: firmas → ML-DSA (FIPS 204); intercambio de llaves → ML-KEM (FIPS 203) o modo "
           "híbrido X25519MLKEM768 (RFC 10024). Inventario completo antes de planificar la migración.",
    "ecc": "Reemplazo obligatorio: ECDSA → ML-DSA (FIPS 204); ECDH/X25519 → ML-KEM (FIPS 203) o híbrido "
           "X25519MLKEM768 en TLS. Priorizar según exposición HNDL y plazos NIST (2030/2035).",
    "dh": "Reemplazar por ML-KEM (FIPS 203) o híbrido PQ/T; descartar grupos finitos y variantes con SHA-1.",
    "aes": {
        128: "Grover reduce AES-128 a ~64 bits efectivos. Migrar a AES-256.",
        192: "Preferir AES-256 para datos de larga vida útil.",
        256: "AES-256 conserva margen adecuado frente a Grover. Mantener; evitar modos ECB.",
    },
    "chacha": "ChaCha20 (256 bits) conserva margen frente a Grover. Mantener.",
    "3des": "Desactivar de inmediato y reemplazar por AES-256-GCM o ChaCha20-Poly1305.",
    "rc4": "Desactivar de inmediato: roto clásicamente y sin remedio cuántico.",
    "md5": "Reemplazar por SHA-256/SHA-384 (o SHA-3) en todos los usos; prohibir usos nuevos.",
    "sha1": "Reemplazar por SHA-256/SHA-384; revisar firmas y certificados que dependan de SHA-1.",
    "sha2": "SHA-2/256+ es resistente a cuántico para colisiones prácticas. Mantener y documentar en el CBOM.",
    "sha3": "SHA-3 es resistente. Mantener y documentar en el CBOM.",
    "hmac": "HMAC-SHA-256/512 es resistente. Mantener.",
    "pqc_mlkem": "Activo post-cuántico: mantener, versionar y documentar en el CBOM para auditoría. "
                 "Verificar interoperabilidad híbrida PQ/T (RFC 10024) en los endpoints.",
    "pqc_mldsa": "Activo post-cuántico: mantener y documentar. Vigilar tamaño de firmas y certificados en el ciclo de vida.",
    "pqc_slhdsa": "Activo post-cuántico: mantener y documentar; su rendimiento lo hace apto para casos de baja frecuencia.",
    "hash_stateful": "Firma de hash con estado: gestionar el contador de usos con rigor (SP 800-208).",
    "keystore": "Inventariar su contenido (algoritmos, vigencias, cifrado de la llave) y centralizar su gestión.",
    "jwt": {
        "none": "CRÍTICO: token sin firma — desactivar de inmediato; nadie debe aceptar alg=none.",
        "rsa": "JWT con RSA: migrar la firma a ML-DSA o a un esquema híbrido cuando el ecosistema lo soporte.",
        "ecc": "JWT con ECDSA: migrar a ML-DSA/ES256D según madurez de la plataforma.",
        "hmac": "JWT con HMAC-SHA-2: aceptable; documentar gestión de secretos y rotación.",
    },
    "protocolo_tls": {
        "1.0": "Desactivar TLS 1.0/1.1: sin autenticación moderna y con suites rotas. Mínimo TLS 1.2.",
        "1.2": "TLS 1.2 es funcional pero transitorio: planificar 1.3 y el intercambio híbrido X25519MLKEM768.",
        "1.3": "TLS 1.3: activar el grupo híbrido X25519MLKEM768 (IETF RFC 10024, 0x11EC) para protección HNDL inmediata.",
    },
    "protocolo_ssh": {
        "debil": "Actualizar Kex/Ciphers: eliminar diffie-hellman-group14-sha1, arcfour y CBC; usar "
                 "curve25519-sha256 y, si la versión lo soporta, el híbrido mlkem768x25519-sha256.",
        "pqc": "SSH con kex híbrido ML-KEM: mantener y documentar (protección HNDL activa).",
    },
    "lib": "Librería criptográfica detectada: documentar versión y usos en el CBOM; vigilar avisos de seguridad.",
    "sin_cifrar": "Activar cifrado en reposo (AES-256 / KMS gestionado) de inmediato.",
    "secreto_expuesto": "Rotar y revocar la credencial de inmediato y moverla a un gestor de secretos (Vault / Secrets Manager / variables de entorno). "
                        "Los marcos ofensivos agénticos retienen memoria de cada secreto descubierto.",
    "exposicion_critica": "Eliminar de inmediato (quitar docker.sock / privileged: true o desactivar PermitRootLogin en SSH) para cerrar vías de escalamiento a root.",
    "exposicion_red": "Restringir el puerto a 127.0.0.1 o red privada, usar usuario no-root en Dockerfile y exigir autenticación por llave (sin contraseña) en SSH.",
    "web_header_faltante": "Activar la cabecera HTTP de seguridad en el reverse proxy (Nginx/Caddy) o en Cloudflare (HSTS / CSP / X-Frame-Options / nosniff).",
    "web_cookie_insegura": "Emitir cookies de sesión con HttpOnly; Secure; SameSite=Strict.",
    "web_cdn_sin_sri": "Fijar versión exacta del script externo con atributo integrity=\"sha384-...\" crossorigin=\"anonymous\" o servirlo localmente.",
    "web_token_localstorage": "Migrar el token de sesión de localStorage a cookie HttpOnly; Secure; SameSite=Strict y aplicar Content-Security-Policy.",
    "web_info_leak": "Ocultar versiones exactas de software en cabeceras Server y X-Powered-By (server_tokens off en nginx).",
    "shadow_ai_expuesto": "Restringir el servidor LLM/BD vectorial (Ollama, Qdrant, Milvus) a 127.0.0.1 o red privada y exigir autenticación detrás de un proxy HTTPS.",
    "shadow_ai_config": "Inventariar el servicio de IA, exigir TLS (https://) y API key obligatoria en BD vectoriales y servidores MCP remotos.",
}


def _rec_aes(bits) -> str:
    try:
        return REC["aes"][int(bits)]
    except (KeyError, TypeError, ValueError):
        return REC["aes"][256]


def clasificar(h: Hallazgo) -> Hallazgo:
    """Asigna nivel, puntaje, recomendación y plazo a un hallazgo."""
    fam, props = h.familia, h.detalles
    nivel = "INFO"
    rec = ""
    hndl = False

    if fam == "rsa":
        bits = int(props.get("bits") or 0)
        nivel = "ALTO"
        if bits and bits < 1024:
            nivel = "CRITICO"
            rec = f"RSA-{bits} es roto o trivialmente rompible. Retirar de inmediato."
        elif bits and bits < 2048:
            nivel = "CRITICO"
            rec = f"RSA-{bits} está por debajo del mínimo actual (2048). Retirar de inmediato."
        else:
            rec = REC["rsa"]
    elif fam == "ecc":
        curva = props.get("curva") or ""
        nivel = "ALTO"
        if "25519" in curva:
            rec = REC["ecc"]
        else:
            rec = REC["ecc"]
    elif fam == "dh":
        nivel = "ALTO" if "sha1" not in (props.get("kex") or "").lower() else "CRITICO"
        rec = REC["dh"]
    elif fam == "aes":
        bits = int(props["bits"]) if props.get("bits") else None
        modo = (props.get("modo") or "").upper()
        if modo == "ECB":
            nivel = "CRITICO"
            rec = "AES en modo ECB filtra patrones. Reemplazar por GCM; además, preferir claves de 256 bits."
        elif bits is None:
            nivel = "MEDIO"
            rec = ("Tamaño de clave AES no determinable en análisis estático: verificar que sea 256 bits "
                   "(Grover reduce la seguridad efectiva a la mitad).")
        elif bits <= 128:
            nivel = "MEDIO"
            rec = _rec_aes(bits)
        else:
            nivel = "OK"
            rec = _rec_aes(bits)
    elif fam == "chacha":
        nivel, rec = "OK", REC["chacha"]
    elif fam in ("3des", "rc4"):
        nivel, rec = "CRITICO", REC[fam]
    elif fam in ("md5", "sha1"):
        nivel, rec = "CRITICO", REC[fam]
    elif fam in ("sha2", "sha3", "hmac"):
        nivel, rec = "OK", REC[fam]
    elif fam.startswith("pqc_") or fam == "hash_stateful":
        nivel = "OK"
        rec = REC[fam]
    elif fam == "keystore":
        nivel, rec = "BAJO", REC["keystore"]
    elif fam == "jwt":
        alg = (props.get("alg") or "").upper()
        if alg == "NONE":
            nivel, rec = "CRITICO", REC["jwt"]["none"]
        elif alg.startswith(("RS", "PS")):
            nivel, rec = "ALTO", REC["jwt"]["rsa"]
        elif alg.startswith("ES"):
            nivel, rec = "ALTO", REC["jwt"]["ecc"]
        else:
            nivel, rec = "OK", REC["jwt"]["hmac"]
    elif fam == "protocolo_tls":
        ver = str(props.get("version") or "desconocida")
        suites_debiles = bool(props.get("suites_debiles"))
        if ver in ("1.0", "1.1"):
            nivel = "CRITICO"
        elif ver == "1.2":
            nivel = "MEDIO" if not suites_debiles else "ALTO"
        elif ver == "1.3":
            nivel = "OK"
        else:
            nivel = "MEDIO"
        rec = REC["protocolo_tls"].get(ver, REC["protocolo_tls"]["1.2"])
    elif fam == "protocolo_ssh":
        if props.get("kex_pqc"):
            nivel, rec = "OK", REC["protocolo_ssh"]["pqc"]
        else:
            nivel = "ALTO" if props.get("kex_debil") else "MEDIO"
            rec = REC["protocolo_ssh"]["debil"]
    elif fam == "lib":
        nivel, rec = "BAJO", REC["lib"]
    elif fam == "sin_cifrar":
        nivel, rec = "CRITICO", REC["sin_cifrar"]
    elif fam == "secreto_expuesto":
        nivel, rec = "CRITICO", REC["secreto_expuesto"]
    elif fam == "exposicion_critica":
        nivel, rec = "CRITICO", REC["exposicion_critica"]
    elif fam == "exposicion_red":
        nivel = "MEDIO" if props.get("user") else "ALTO"
        rec = REC["exposicion_red"]
    elif fam == "web_header_faltante":
        hdr = str(props.get("header") or "")
        nivel = "MEDIO" if hdr in ("Strict-Transport-Security", "Content-Security-Policy") else "BAJO"
        rec = REC["web_header_faltante"]
    elif fam in ("web_cookie_insegura", "web_token_localstorage"):
        nivel, rec = "ALTO", REC[fam]
    elif fam == "web_cdn_sin_sri":
        nivel, rec = "MEDIO", REC["web_cdn_sin_sri"]
    elif fam == "web_info_leak":
        nivel, rec = "BAJO", REC["web_info_leak"]
    elif fam == "shadow_ai_expuesto":
        nivel, rec = "CRITICO", REC["shadow_ai_expuesto"]
    elif fam == "shadow_ai_config":
        nivel = "MEDIO" if props.get("imagen") else "ALTO"
        rec = REC["shadow_ai_config"]

    # HNDL: asimétricos en intercambio/firma protegen datos que se leen hoy en secreto
    if FAMILIAS.get(fam, {}).get("vulnerable") and h.proposito in PROPOSITOS_EXPUESTOS:
        hndl = True
    # Certificado con vigencia que sobrevive al HNDL → priorizar
    if fam in ("rsa", "ecc") and props.get("not_after_year"):
        try:
            if int(props["not_after_year"]) > 2030:
                hndl = True
        except (TypeError, ValueError):
            pass

    if hndl:
        rec = f"[HNDL] {rec} Datos protegidos hoy pueden descifrarse en el futuro ('harvest now, decrypt later')."

    bonus = BONUS_PROPOSITO.get(h.proposito, 0)
    if hndl:
        bonus += 5
    if h.fuente.value == "certificado":
        bonus += 2
    h.riesgo = nivel
    h.puntaje = min(100, BASE_NIVEL[nivel] + bonus)
    h.recomendacion = rec
    h.plazo = PLAZO_POR_NIVEL[nivel]
    h.hndl = hndl
    return h


def es_post_cuantico(h: Hallazgo) -> bool:
    """True si el hallazgo representa un activo post-cuántico o híbrido PQ/T."""
    if h.familia.startswith("pqc_") or h.familia == "hash_stateful":
        return True
    return h.familia == "protocolo_ssh" and bool(h.detalles.get("kex_pqc"))


def evaluar(hallazgos: list[Hallazgo]) -> list[Hallazgo]:
    """Clasifica todos los hallazgos, añade controles de cumplimiento y ordena por prioridad."""
    from .compliance import etiquetar_cumplimiento

    resultado = [clasificar(h) for h in hallazgos]
    etiquetar_cumplimiento(resultado)
    resultado.sort(key=lambda h: (-h.puntaje, h.archivo, h.linea))
    return resultado
