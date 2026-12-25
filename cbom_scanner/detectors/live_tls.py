"""Detector 5 (v0.2) — inspección TLS en vivo contra un servidor/dominio en producción.

Conecta al endpoint TLS real para inventariar:
  - Versión de protocolo negociada (TLS 1.0/1.1/1.2/1.3) y cipher suite.
  - Certificado X.509 servido (algoritmo de llave, tamaño/curva, firma, vigencia).
  - Soporte opcional de intercambio híbrido PQ/T X25519MLKEM768 (RFC 10024) vía openssl si está disponible.
"""
from __future__ import annotations

import shutil
import socket
import ssl
import subprocess
from urllib.parse import urlparse

from cryptography import x509

from ..models import Fuente, Hallazgo, Proposito
from .certificates import _certificado


def _normalizar_destino(destino: str, puerto_defecto: int = 443) -> tuple[str, int]:
    texto = destino.strip()
    if "://" not in texto:
        texto = f"https://{texto}"
    parsed = urlparse(texto)
    host = parsed.hostname or destino.strip()
    puerto = parsed.port or puerto_defecto
    return host, puerto


def _probar_hibrido_openssl(host: str, puerto: int, timeout: int = 8) -> bool | None:
    """Usa `openssl s_client -groups X25519MLKEM768` si openssl >= 3.5 está disponible."""
    openssl = shutil.which("openssl")
    if not openssl:
        return None
    try:
        proc = subprocess.run(
            [
                openssl, "s_client",
                "-connect", f"{host}:{puerto}",
                "-servername", host,
                "-groups", "X25519MLKEM768",
                "-brief",
            ],
            input=b"",
            capture_output=True,
            timeout=timeout,
            check=False,
        )
        salida = (proc.stdout + proc.stderr).decode("utf-8", errors="ignore")
        if "X25519MLKEM768" in salida and ("Negotiated" in salida or "Server Temp Key" in salida or "Peer Temp Key" in salida):
            return True
        if "unknown group" in salida.lower() or "invalid" in salida.lower():
            return None
        return False
    except Exception:  # noqa: BLE001
        return None


def escanear_tls_en_vivo(destino: str, timeout: int = 10) -> list[Hallazgo]:
    """Inspecciona un endpoint TLS en producción y devuelve hallazgos compatibles con VigiaQ."""
    host, puerto = _normalizar_destino(destino)
    etiqueta = f"{host}:{puerto}"
    out: list[Hallazgo] = []

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # Queremos inspeccionar incluso certs vencidos o autofirmados

    with socket.create_connection((host, puerto), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls_sock:
            proto = tls_sock.version() or "desconocida"
            cipher_info = tls_sock.cipher()
            der_cert = tls_sock.getpeercert(binary_form=True)

    ver = proto.replace("TLSv", "").replace("SSLv", "").strip()
    suite = cipher_info[0] if cipher_info else ""
    out.append(Hallazgo(
        fuente=Fuente.CONFIGURACION,
        archivo=etiqueta,
        linea=0,
        nombre=f"Endpoint TLS en vivo ({proto})",
        familia="protocolo_tls",
        detalles={"version": ver, "suites": suite, "host": host, "puerto": puerto},
        proposito=Proposito.INTERCAMBIO_LLAVES,
        snippet=f"{etiqueta} -> {proto} / {suite}",
        confianza=1.0,
    ))

    if der_cert:
        cert = x509.load_der_x509_certificate(der_cert)
        h_cert = _certificado(cert, etiqueta, 0, etiqueta)
        h_cert.detalles["formato"] = "DER (TLS en vivo)"
        out.append(h_cert)

    soporte_pq = _probar_hibrido_openssl(host, puerto, timeout=min(timeout, 8))
    if soporte_pq is True:
        out.append(Hallazgo(
            fuente=Fuente.CONFIGURACION,
            archivo=etiqueta,
            linea=0,
            nombre="Intercambio híbrido PQ/T X25519MLKEM768 (TLS 1.3 en vivo)",
            familia="pqc_mlkem",
            detalles={"hibrido": True, "codepoint": "0x11EC", "rfc": "RFC 10024"},
            proposito=Proposito.INTERCAMBIO_LLAVES,
            snippet=f"{etiqueta} negoció X25519MLKEM768",
            confianza=1.0,
        ))
    return out
