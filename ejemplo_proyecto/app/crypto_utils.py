"""Utilidades criptográficas del backend (código de demostración)."""
import hashlib
import os

import jwt
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SECRET_JWT = os.environ["JWT_SECRET"]


def cifrar_dato(gcm_key: bytes, texto: bytes) -> bytes:
    nonce = os.urandom(12)
    return AESGCM(gcm_key).encrypt(nonce, texto, None)


def firma_legado(texto: str) -> str:
    """Hash de integridad del legado (¡revisar!)."""
    return hashlib.md5(texto.encode()).hexdigest()


def generar_llave_firma() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def firmar_token(payload: dict, clave_privada) -> str:
    return jwt.encode(payload, clave_privada, algorithm="RS256")


def firmar_evento(clave: ed25519.Ed25519PrivateKey, evento: bytes) -> bytes:
    return clave.sign(evento)


def resumen_ingesta(datos: bytes) -> str:
    return hashlib.sha256(datos).hexdigest()
