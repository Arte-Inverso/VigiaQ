"""Detector 1 — certificados, llaves privadas/públicas y almacenes (PEM/PKCS12/JKS).

Cada hallazgo es un activo CERTIFICATE o RELATED_CRYPTO_MATERIAL del CBOM.
"""
from __future__ import annotations

import re
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import (
    dh, dsa, ec, ed448, ed25519, rsa, x448, x25519,
)
from cryptography.hazmat.primitives.serialization import pkcs12

from ..models import Fuente, Hallazgo, Proposito
from .util import EXTENSIONES_CERT, iterar_archivos, leer_bytes, ruta_relativa

RE_BLOQUE_PEM = re.compile(
    r"-----BEGIN ([A-Z0-9 ]+)-----(.*?)-----END \1-----", re.S
)
TIPOS_LLAVE_PRIVADA = {
    "RSA PRIVATE KEY", "PRIVATE KEY", "EC PRIVATE KEY",
    "ENCRYPTED PRIVATE KEY", "DSA PRIVATE KEY",
}
TIPOS_LLAVE_PUBLICA = {"PUBLIC KEY", "RSA PUBLIC KEY", "EC PUBLIC KEY"}


def _desc_llave(k) -> tuple[str, dict]:
    """Devuelve (tipo, detalles{bits, curva}) de una llave pública o privada."""
    if isinstance(k, (rsa.RSAPrivateKey, rsa.RSAPublicKey)):
        return "RSA", {"bits": k.key_size}
    if isinstance(k, (ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey)):
        return "ECDSA", {"curva": k.curve.name, "bits": k.curve.key_size}
    if isinstance(k, (ed25519.Ed25519PrivateKey, ed25519.Ed25519PublicKey)):
        return "Ed25519", {"bits": 256}
    if isinstance(k, (x25519.X25519PrivateKey, x25519.X25519PublicKey)):
        return "X25519", {"bits": 256}
    if isinstance(k, (ed448.Ed448PrivateKey, ed448.Ed448PublicKey)):
        return "Ed448", {"bits": 448}
    if isinstance(k, (x448.X448PrivateKey, x448.X448PublicKey)):
        return "X448", {"bits": 448}
    if isinstance(k, (dsa.DSAPrivateKey, dsa.DSAPublicKey)):
        return "DSA", {"bits": k.parameters().q.bit_length() if hasattr(k, "parameters") else 0}
    if isinstance(k, (dh.DHPrivateKey, dh.DHPublicKey)):
        return "DH", {"bits": k.key_size}
    if hasattr(k, "key_size"):
        return type(k).__name__, {"bits": k.key_size}
    return type(k).__name__, {}


def _familia_llave(tipo: str) -> str:
    if tipo == "RSA":
        return "rsa"
    if tipo in ("DSA", "DH"):
        return "dh"
    if tipo.startswith(("ECDSA", "Ed", "X")):
        return "ecc"
    return "keystore"


def _certificado(cert, rel: str, linea: int, nombre_archivo: str) -> Hallazgo:
    pub = cert.public_key()
    tipo, det = _desc_llave(pub)
    try:
        firma = cert.signature_hash_algorithm.name
    except Exception:  # noqa: BLE001
        firma = "desconocido"
    try:
        nvb = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before
        nva = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after
        vigencia = f"{nvb:%Y-%m-%d} → {nva:%Y-%m-%d}"
        anio_fin = int(nva.year)
    except Exception:  # noqa: BLE001
        nvb = nva = None
        vigencia, anio_fin = "desconocida", None
    try:
        sujeto = cert.subject.rfc4514_string()
        emisor = cert.issuer.rfc4514_string()
    except Exception:  # noqa: BLE001
        sujeto = emisor = "desconocido"

    det.update({
        "firma": firma, "vigencia": vigencia, "not_after_year": anio_fin,
        "not_before_dt": nvb, "not_after_dt": nva,
        "sujeto": sujeto, "emisor": emisor, "formato": "PEM",
        "autofirmado": sujeto == emisor,
    })
    bits = det.get("bits")
    nombre = f"Certificado {tipo}" + (f"-{bits}" if bits else "") + f" (firma {firma})"
    return Hallazgo(
        fuente=Fuente.CERTIFICADO, archivo=rel, linea=linea, nombre=nombre,
        familia=_familia_llave(tipo), detalles=det,
        proposito=Proposito.FIRMA, snippet=f"{nombre_archivo}: {sujeto}",
        confianza=1.0,
    )


def _bloque_pem(tipo: str, cuerpo: str, rel: str, linea: int, p: Path) -> Hallazgo | None:
    pem = f"-----BEGIN {tipo}-----{cuerpo}-----END {tipo}-----".encode("latin-1", errors="ignore")
    try:
        if tipo == "CERTIFICATE":
            return _certificado(x509.load_pem_x509_certificate(pem), rel, linea, p.name)

        if tipo in TIPOS_LLAVE_PRIVADA:
            try:
                priv = serialization.load_pem_private_key(pem, password=None)
            except TypeError:  # cifrada: requiere contraseña
                return Hallazgo(
                    fuente=Fuente.CERTIFICADO, archivo=rel, linea=linea,
                    nombre="Llave privada (cifrada, algoritmo no interpretable)",
                    familia="keystore", proposito=Proposito.DESCONOCIDO,
                    snippet=f"{p.name} (bloque {tipo})", confianza=0.8,
                )
            tipo_l, det = _desc_llave(priv)
            cifrada = tipo == "ENCRYPTED PRIVATE KEY"
            nombre = "Llave privada " + tipo_l + (f"-{det['bits']}" if det.get("bits") else "")
            if cifrada:
                nombre += " (cifrada)"
            return Hallazgo(
                fuente=Fuente.CERTIFICADO, archivo=rel, linea=linea,
                nombre=nombre, familia=_familia_llave(tipo_l), detalles=det,
                proposito=Proposito.DESCONOCIDO,
                snippet=f"{p.name} (bloque {tipo})", confianza=1.0,
            )

        if tipo in TIPOS_LLAVE_PUBLICA:
            pub = serialization.load_pem_public_key(pem)
            tipo_l, det = _desc_llave(pub)
            proposito = Proposito.INTERCAMBIO_LLAVES if tipo_l in ("X25519", "X448", "DH") else Proposito.FIRMA
            return Hallazgo(
                fuente=Fuente.CERTIFICADO, archivo=rel, linea=linea,
                nombre="Llave pública " + tipo_l + (f"-{det['bits']}" if det.get("bits") else ""),
                familia=_familia_llave(tipo_l), detalles=det, proposito=proposito,
                snippet=f"{p.name} (bloque {tipo})", confianza=1.0,
            )
    except Exception:  # noqa: BLE001
        return Hallazgo(
            fuente=Fuente.CERTIFICADO, archivo=rel, linea=linea,
            nombre=f"Bloque PEM '{tipo}' no interpretable",
            familia="keystore", proposito=Proposito.DESCONOCIDO,
            snippet=f"{p.name}", confianza=0.4,
        )
    return None


def _pkcs12(data: bytes, rel: str) -> Hallazgo:
    bundle = None
    for pwd in (None, b""):
        try:
            bundle = pkcs12.load_key_and_certificates(data, password=pwd)
            break
        except Exception:  # noqa: BLE001
            continue
    if bundle is None:
        return Hallazgo(
            fuente=Fuente.CERTIFICADO, archivo=rel, linea=0,
            nombre="Almacén PKCS#12/PFX (protegido, no interpretable)",
            familia="keystore", proposito=Proposito.DESCONOCIDO,
            snippet=rel, confianza=0.7,
        )
    clave, cert, extras = bundle
    partes = []
    if cert is not None:
        t, d = _desc_llave(cert.public_key())
        partes.append("cert " + t + (f"-{d.get('bits')}" if d.get("bits") else ""))
    if clave is not None:
        t, d = _desc_llave(clave)
        partes.append("llave " + t)
    return Hallazgo(
        fuente=Fuente.CERTIFICADO, archivo=rel, linea=0,
        nombre=f"Almacén PKCS#12 ({', '.join(partes) or 'sin contenido interpretable'})",
        familia="keystore", detalles={"items": partes},
        proposito=Proposito.DESCONOCIDO, snippet=rel, confianza=1.0,
    )


def _jks(data: bytes, rel: str) -> Hallazgo:
    es_jks = data[:4] == b"\xfe\xed\xfe\xed"
    nombre = "Java KeyStore (JKS)" if es_jks else f"Almacén de llaves ({rel.rsplit('.', 1)[-1]})"
    return Hallazgo(
        fuente=Fuente.CERTIFICADO, archivo=rel, linea=0, nombre=nombre,
        familia="keystore", proposito=Proposito.DESCONOCIDO,
        snippet=rel, confianza=0.8,
    )


def _pkcs8_der(data: bytes, rel: str, nombre_archivo: str) -> Hallazgo:
    try:
        priv = serialization.load_der_private_key(data, password=None)
    except TypeError:
        return Hallazgo(
            fuente=Fuente.CERTIFICADO, archivo=rel, linea=0,
            nombre="Llave privada PKCS#8 (cifrada, algoritmo no interpretable)",
            familia="keystore", proposito=Proposito.DESCONOCIDO,
            snippet=f"{nombre_archivo} (PKCS#8 DER)", confianza=0.8,
        )
    except Exception:  # noqa: BLE001
        return Hallazgo(
            fuente=Fuente.CERTIFICADO, archivo=rel, linea=0,
            nombre=f"Archivo PKCS#8 no interpretable ({nombre_archivo})",
            familia="keystore", proposito=Proposito.DESCONOCIDO,
            snippet=nombre_archivo, confianza=0.4,
        )
    tipo_l, det = _desc_llave(priv)
    nombre = "Llave privada " + tipo_l + (f"-{det['bits']}" if det.get("bits") else "")
    return Hallazgo(
        fuente=Fuente.CERTIFICADO, archivo=rel, linea=0,
        nombre=nombre, familia=_familia_llave(tipo_l), detalles=det,
        proposito=Proposito.DESCONOCIDO,
        snippet=f"{nombre_archivo} (PKCS#8 DER)", confianza=1.0,
    )


def detectar(raiz: Path, excluidos: set[str] | None = None) -> list[Hallazgo]:
    out: list[Hallazgo] = []
    for p in iterar_archivos(raiz, excluidos):
        es_cert = p.suffix.lower() in EXTENSIONES_CERT
        data = leer_bytes(p)
        if not data:
            continue
        es_pem = b"-----BEGIN " in data[:4096]
        if not (es_cert or es_pem):
            continue

        rel = ruta_relativa(p, raiz)

        if p.suffix.lower() in (".jks", ".keystore"):
            out.append(_jks(data, rel))
            continue
        if p.suffix.lower() in (".p12", ".pfx"):
            out.append(_pkcs12(data, rel))
            continue
        if p.suffix.lower() == ".p8" and not es_pem:
            out.append(_pkcs8_der(data, rel, p.name))
            continue

        texto = data.decode("latin-1", errors="ignore")
        bloques = list(RE_BLOQUE_PEM.finditer(texto))
        if not bloques:
            if es_cert:
                out.append(Hallazgo(
                    fuente=Fuente.CERTIFICADO, archivo=rel, linea=0,
                    nombre=f"Archivo de certificado/llave no interpretado ({p.name})",
                    familia="keystore", proposito=Proposito.DESCONOCIDO,
                    snippet=p.name, confianza=0.5,
                ))
            continue
        for m in bloques:
            linea = texto[: m.start()].count("\n") + 1
            h = _bloque_pem(m.group(1).strip(), m.group(2), rel, linea, p)
            if h:
                out.append(h)
    return out
