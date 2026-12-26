"""Serializador CBOM — CycloneDX 1.6 (JSON) con cryptoProperties.

Cada hallazgo se convierte en un componente CRYPTOGRAPHIC_ASSET con el tipo de
activo adecuado (ALGORITHM / CERTIFICATE / PROTOCOL / RELATED_CRYPTO_MATERIAL),
o en un componente LIBRARY cuando es una dependencia criptográfica.
La salida se valida contra el esquema estricto 1.6 antes de devolverse.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from cyclonedx.model import ExternalReference, ExternalReferenceType, Property, XsUri
from cyclonedx.model.bom import Bom
from cyclonedx.model.component import Component, ComponentType
from cyclonedx.model.crypto import (
    AlgorithmProperties, CertificateProperties, CryptoAssetType, CryptoFunction,
    CryptoPrimitive, CryptoProperties, ProtocolProperties,
    ProtocolPropertiesCipherSuite, ProtocolPropertiesType,
    RelatedCryptoMaterialProperties, RelatedCryptoMaterialType,
)
from cyclonedx.output import OutputFormat, make_outputter
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

from . import NOMBRE_PRODUCTO, __version__ as VER_HERRAMIENTA
from .models import Fuente, Hallazgo, Proposito

PRIMITIVAS: dict[str, CryptoPrimitive] = {
    "rsa": CryptoPrimitive.PKE, "ecc": CryptoPrimitive.KEY_AGREE,
    "dh": CryptoPrimitive.KEY_AGREE, "aes": CryptoPrimitive.BLOCK_CIPHER,
    "chacha": CryptoPrimitive.STREAM_CIPHER, "3des": CryptoPrimitive.BLOCK_CIPHER,
    "rc4": CryptoPrimitive.STREAM_CIPHER, "md5": CryptoPrimitive.HASH,
    "sha1": CryptoPrimitive.HASH, "sha2": CryptoPrimitive.HASH,
    "sha3": CryptoPrimitive.HASH, "hmac": CryptoPrimitive.MAC,
    "pqc_mlkem": CryptoPrimitive.KEM, "pqc_mldsa": CryptoPrimitive.SIGNATURE,
    "pqc_slhdsa": CryptoPrimitive.SIGNATURE, "hash_stateful": CryptoPrimitive.SIGNATURE,
    "jwt": CryptoPrimitive.UNKNOWN, "keystore": CryptoPrimitive.UNKNOWN,
    "sin_cifrar": CryptoPrimitive.UNKNOWN, "secreto_expuesto": CryptoPrimitive.UNKNOWN,
    "exposicion_critica": CryptoPrimitive.UNKNOWN, "exposicion_red": CryptoPrimitive.UNKNOWN,
    "web_header_faltante": CryptoPrimitive.UNKNOWN, "web_cookie_insegura": CryptoPrimitive.UNKNOWN,
    "web_cdn_sin_sri": CryptoPrimitive.UNKNOWN, "web_token_localstorage": CryptoPrimitive.UNKNOWN,
    "web_info_leak": CryptoPrimitive.UNKNOWN,
    "shadow_ai_expuesto": CryptoPrimitive.UNKNOWN, "shadow_ai_config": CryptoPrimitive.UNKNOWN,
}

FUNCIONES: dict[Proposito, list[CryptoFunction]] = {
    Proposito.FIRMA: [CryptoFunction.SIGN, CryptoFunction.VERIFY],
    Proposito.CIFRADO: [CryptoFunction.ENCRYPT, CryptoFunction.DECRYPT],
    Proposito.HASH: [CryptoFunction.DIGEST],
    Proposito.MAC: [CryptoFunction.TAG],
    Proposito.INTERCAMBIO_LLAVES: [CryptoFunction.KEYGEN, CryptoFunction.ENCAPSULATE],
    Proposito.KDF: [CryptoFunction.KEYDERIVE],
}

PRIMITIVA_RSA_FIRMA = CryptoPrimitive.SIGNATURE


def _props(h: Hallazgo, sbom_match: dict | None = None) -> list[Property]:
    pares = [
        ("cbom:familia", h.familia),
        ("cbom:proposito", h.proposito.value),
        ("cbom:fuente", h.fuente.value),
        ("cbom:archivo", h.archivo),
        ("cbom:linea", str(h.linea or "")),
        ("cbom:riesgo", h.riesgo),
        ("cbom:puntaje", str(h.puntaje)),
        ("cbom:plazo", h.plazo),
        ("cbom:hndl", "true" if h.hndl else "false"),
        ("cbom:confianza", f"{h.confianza:.2f}"),
        ("cbom:snippet", h.snippet[:300]),
    ]
    if h.es_criptografia_real is not None:
        pares.append(("cbom:es_criptografia_real", "true" if h.es_criptografia_real else "false"))
    if h.detalles.get("controles"):
        pares.append(("cbom:controles", "; ".join(str(c) for c in h.detalles["controles"])[:300]))
    if h.nota_llm:
        pares.append(("cbom:nota_llm", h.nota_llm[:300]))
    if sbom_match:
        if sbom_match.get("bom-ref"):
            pares.append(("cbom:sbom_ref", str(sbom_match["bom-ref"])))
        if sbom_match.get("purl"):
            pares.append(("cbom:sbom_purl", str(sbom_match["purl"])))
    return [Property(name=n, value=v) for n, v in pares]


def _algo_props(h: Hallazgo) -> AlgorithmProperties:
    familia = h.familia
    if familia == "rsa" and h.proposito == Proposito.FIRMA:
        primitiva = PRIMITIVA_RSA_FIRMA
    else:
        primitiva = PRIMITIVAS.get(familia, CryptoPrimitive.UNKNOWN)
    bits = h.detalles.get("bits")
    modo = (h.detalles.get("modo") or "").lower()
    param = None
    if familia == "rsa" and bits:
        param = f"rsa-{bits}"
    elif familia == "aes" and bits:
        param = f"aes-{bits}" + (f"-{modo}" if modo else "")
    elif familia in ("md5", "sha1", "sha2", "sha3", "hmac"):
        param = h.nombre.split("—")[0].strip().lower().replace(" ", "-")
    elif familia.startswith("pqc_") or familia == "hash_stateful":
        param = h.nombre.lower().replace(" ", "-")
    elif familia == "jwt":
        param = f"jwt-{(h.detalles.get('alg') or 'desconocido').lower()}"
    curva = h.detalles.get("curva")
    return AlgorithmProperties(
        primitive=primitiva,
        parameter_set_identifier=param or h.nombre,
        curve=curva,
        crypto_functions=FUNCIONES.get(h.proposito) or [CryptoFunction.UNKNOWN],
    )


def _crypto_props(h: Hallazgo) -> CryptoProperties | None:
    if h.fuente == Fuente.DEPENDENCIA:
        return None
    if h.familia == "protocolo_tls":
        suites = []
        if h.detalles.get("suites"):
            suites.append(ProtocolPropertiesCipherSuite(name=h.detalles["suites"][:120]))
        if h.detalles.get("kex"):
            suites.append(ProtocolPropertiesCipherSuite(name=str(h.detalles["kex"])[:120]))
        return CryptoProperties(
            asset_type=CryptoAssetType.PROTOCOL,
            protocol_properties=ProtocolProperties(
                type=ProtocolPropertiesType.TLS,
                version=str(h.detalles.get("version") or ""),
                cipher_suites=suites or None,
            ),
        )
    if h.familia == "protocolo_ssh":
        suites = []
        if h.detalles.get("kex"):
            suites.append(ProtocolPropertiesCipherSuite(name=str(h.detalles["kex"])[:120]))
        if h.detalles.get("cifrador"):
            suites.append(ProtocolPropertiesCipherSuite(name=str(h.detalles["cifrador"])[:120]))
        return CryptoProperties(
            asset_type=CryptoAssetType.PROTOCOL,
            protocol_properties=ProtocolProperties(
                type=ProtocolPropertiesType.SSH,
                version="2",
                cipher_suites=suites or None,
            ),
        )
    if h.fuente == Fuente.CERTIFICADO and "sujeto" in h.detalles:
        return CryptoProperties(
            asset_type=CryptoAssetType.CERTIFICATE,
            certificate_properties=CertificateProperties(
                subject_name=str(h.detalles.get("sujeto"))[:250],
                issuer_name=str(h.detalles.get("emisor"))[:250],
                not_valid_before=h.detalles.get("not_before_dt"),
                not_valid_after=h.detalles.get("not_after_dt"),
                certificate_format=str(h.detalles.get("formato") or "PEM"),
            ),
        )
    if "llave privada" in h.nombre.lower():
        bits = h.detalles.get("bits")
        return CryptoProperties(
            asset_type=CryptoAssetType.RELATED_CRYPTO_MATERIAL,
            related_crypto_material_properties=RelatedCryptoMaterialProperties(
                type=RelatedCryptoMaterialType.PRIVATE_KEY,
                size=int(bits) if bits else None,
            ),
        )
    # por defecto: activo tipo algoritmo
    return CryptoProperties(
        asset_type=CryptoAssetType.ALGORITHM,
        algorithm_properties=_algo_props(h),
    )


def _cargar_indice_sbom(sbom_path: Path | None) -> dict[str, dict]:
    """Indexa componentes de un SBOM CycloneDX JSON por nombre normalizado."""
    if not sbom_path or not sbom_path.exists():
        return {}
    datos = json.loads(sbom_path.read_text(encoding="utf-8"))
    indice: dict[str, dict] = {}
    for comp in datos.get("components") or []:
        nombre = (comp.get("name") or "").strip().lower()
        if nombre:
            indice[nombre] = {
                "bom-ref": comp.get("bom-ref", ""),
                "purl": comp.get("purl", ""),
                "version": comp.get("version", ""),
            }
    return indice


def _buscar_en_sbom(h: Hallazgo, indice_sbom: dict[str, dict]) -> dict | None:
    if not indice_sbom or h.fuente != Fuente.DEPENDENCIA:
        return None
    candidatos = [
        (h.detalles.get("dependencia") or "").lower(),
        h.nombre.lower().split()[0],
    ]
    for clave, info in indice_sbom.items():
        if any(clave == c or clave in c for c in candidatos if c):
            return info
    return None


def generar_cbom(
    hallazgos: list[Hallazgo],
    nombre_proyecto: str,
    ruta_escaneada: str,
    sbom_path: Path | None = None,
) -> str:
    """Construye y valida el CBOM JSON (CycloneDX 1.6). Lanza si la validación falla."""
    indice_sbom = _cargar_indice_sbom(sbom_path)
    componentes = []
    for i, h in enumerate(hallazgos, start=1):
        tipo = ComponentType.LIBRARY if h.fuente == Fuente.DEPENDENCIA else ComponentType.CRYPTOGRAPHIC_ASSET
        sbom_match = _buscar_en_sbom(h, indice_sbom)
        comp = Component(
            type=tipo,
            name=h.nombre[:150] or "activo-desconocido",
            bom_ref=f"cry-{i}",
            version=(h.detalles.get("version") or None) if h.fuente == Fuente.DEPENDENCIA else None,
            properties=_props(h, sbom_match=sbom_match),
        )
        cp = _crypto_props(h)
        if cp is not None:
            comp.crypto_properties = cp
        componentes.append(comp)

    bom = Bom(components=componentes)
    bom.metadata.timestamp = datetime.now(timezone.utc)
    # el proyecto escaneado como componente raíz, con la ruta en propiedades
    props_raiz = [
        Property(name="cbom:ruta_escaneada", value=ruta_escaneada),
        Property(name="cbom:herramienta", value=f"{NOMBRE_PRODUCTO} v{VER_HERRAMIENTA}"),
    ]
    ext_refs = []
    if sbom_path:
        props_raiz.append(Property(name="cbom:sbom_enlazado", value=sbom_path.name))
        ext_refs.append(ExternalReference(
            type=ExternalReferenceType.BOM,
            url=XsUri(sbom_path.resolve().as_uri()),
            comment="SBOM CycloneDX enlazado al inventario criptográfico",
        ))
    comp_raiz = Component(
        type=ComponentType.APPLICATION, name=nombre_proyecto[:150] or "proyecto",
        bom_ref="proyecto-escaneado",
        properties=props_raiz,
        external_references=ext_refs or None,
    )
    bom.metadata.component = comp_raiz
    # grafo de dependencias: la raíz depende de todos los activos inventariados
    from cyclonedx.model.dependency import Dependency
    bom.dependencies = [Dependency(
        ref=comp_raiz.bom_ref,
        dependencies=[Dependency(ref=c.bom_ref) for c in componentes],
    )]

    salida = make_outputter(
        bom=bom, output_format=OutputFormat.JSON, schema_version=SchemaVersion.V1_6
    ).output_as_string()
    JsonStrictValidator(SchemaVersion.V1_6).validate_str(salida)  # lanza si es inválido
    return salida
