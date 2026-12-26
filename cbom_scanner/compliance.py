"""Mapeo automático de cumplimiento normativo (VigiaQ v0.5).

Etiqueta cada hallazgo con controles concretos de:
  - NIST IR 8547 / FIPS 203-205 / IETF RFC 10024
  - ISO/IEC 27001:2022 (Anexo A.8)
  - OWASP Top 10
  - Protección de datos Colombia (Ley 1581 / SFC)

Convención: los controles con prefijo "Práctica VigiaQ" son reglas propias de la
herramienta, no normas externas; se etiquetan aparte para no mezclarlas con
normas verificables ante una audiencia externa.
"""
from __future__ import annotations

from .models import Hallazgo

CONTROLES_POR_FAMILIA: dict[str, list[str]] = {
    "rsa": ["NIST IR 8547 (2030/2035)", "ISO 27001 A.8.24", "OWASP A02:Cryptographic Failures"],
    "ecc": ["NIST IR 8547 (2030/2035)", "ISO 27001 A.8.24", "OWASP A02:Cryptographic Failures"],
    "dh": ["NIST IR 8547 (2030/2035)", "ISO 27001 A.8.24", "OWASP A02:Cryptographic Failures"],
    "aes": ["ISO 27001 A.8.24", "OWASP A02:Cryptographic Failures"],
    "3des": ["NIST SP 800-131A", "ISO 27001 A.8.24", "OWASP A02:Cryptographic Failures"],
    "rc4": ["RFC 7465", "ISO 27001 A.8.24", "OWASP A02:Cryptographic Failures"],
    "md5": ["NIST SP 800-131A", "ISO 27001 A.8.24", "OWASP A02:Cryptographic Failures"],
    "sha1": ["NIST SP 800-131A", "ISO 27001 A.8.24", "OWASP A02:Cryptographic Failures"],
    "pqc_mlkem": ["NIST FIPS 203", "IETF RFC 10024", "ISO 27001 A.8.24"],
    "pqc_mldsa": ["NIST FIPS 204", "ISO 27001 A.8.24"],
    "pqc_slhdsa": ["NIST FIPS 205", "ISO 27001 A.8.24"],
    "protocolo_tls": ["IETF RFC 10024", "ISO 27001 A.8.20", "OWASP A02:Cryptographic Failures"],
    "protocolo_ssh": ["ISO 27001 A.8.20", "ISO 27001 A.8.24"],
    "jwt": ["OWASP A07:Auth Failures", "ISO 27001 A.8.24"],
    "sin_cifrar": ["ISO 27001 A.8.24", "Ley 1581 / SFC (Cifrado en reposo)", "OWASP A02:Cryptographic Failures"],
    "secreto_expuesto": ["ISO 27001 A.8.5", "OWASP A07:Auth Failures", "Práctica VigiaQ: gestión de secretos"],
    "exposicion_critica": ["ISO 27001 A.8.9", "ISO 27001 A.8.20", "OWASP A05:Security Misconfiguration"],
    "exposicion_red": ["ISO 27001 A.8.20", "OWASP A05:Security Misconfiguration"],
    "web_header_faltante": ["OWASP A05:Security Misconfiguration", "ISO 27001 A.8.20"],
    "web_cookie_insegura": ["OWASP A07:Auth Failures", "ISO 27001 A.8.5", "Ley 1581 / SFC (Datos personales en cookies)"],
    "web_cdn_sin_sri": ["OWASP A08:Software & Data Integrity", "ISO 27001 A.8.25"],
    "web_token_localstorage": ["OWASP A07:Auth Failures", "ISO 27001 A.8.5"],
    "web_info_leak": ["OWASP A05:Security Misconfiguration", "Práctica VigiaQ (Regla 6): errores mudos"],
    "shadow_ai_expuesto": ["OWASP LLM Top 10", "NIST AI RMF", "ISO 27001 A.8.20", "Ley 1581 (Protección de datos/prompts)"],
    "shadow_ai_config": ["OWASP LLM Top 10", "NIST AI RMF", "ISO 27001 A.8.24"],
    "lib": ["ISO 27001 A.8.8", "OWASP A06:Vulnerable Components"],
}


def etiquetar_cumplimiento(hallazgos: list[Hallazgo]) -> list[Hallazgo]:
    """Añade la lista de controles normativos aplicables en `h.detalles['controles']`."""
    for h in hallazgos:
        controles = list(CONTROLES_POR_FAMILIA.get(h.familia, ["ISO 27001 A.8.24"]))
        if h.hndl and "NIST IR 8547 (HNDL)" not in controles:
            controles.insert(0, "NIST IR 8547 (HNDL)")
        h.detalles["controles"] = controles
    return hallazgos
