"""Genera el proyecto de ejemplo con artefactos criptográficos reales.

Crea en scripts/example_project/ un mini-repo "empresa demo" con:
  - certificados/llaves reales generados con cryptography (RSA-2048, RSA-1024, EC P-256)
  - código Python/JS/Java con APIs criptográficas típicas
  - configuraciones nginx/sshd (protocolos viejos y un kex híbrido PQC)
  - manifiestos de dependencias (requirements, package.json, go.mod, pom.xml)
  - Terraform con key_spec de KMS y Kubernetes con endpoint TLS
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

RAIZ = Path("/home/z/my-project/scripts/example_project")


def _escribir(rel: str, contenido: str) -> None:
    p = RAIZ / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(contenido, encoding="utf-8")


def _pem_cert(llave_priv, cn: str, dias: int, firma_alg) -> tuple[bytes, bytes]:
    sujeto = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn),
                        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Ejemplo Logística SAS")])
    ahora = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder()
            .subject_name(sujeto).issuer_name(sujeto)
            .public_key(llave_priv.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(ahora - timedelta(days=30))
            .not_valid_after(ahora + timedelta(days=dias))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .sign(llave_priv, firma_alg))
    return (cert.public_bytes(serialization.Encoding.PEM),
            llave_priv.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption()))


def generar_certificados() -> None:
    d = RAIZ / "certs"
    d.mkdir(parents=True, exist_ok=True)

    # servidor moderno: RSA-2048, vigencia hasta 2033 → dispara HNDL
    rsa2048 = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cert, priv = _pem_cert(rsa2048, "servidor.ejemplo-logistica.co", 2400, hashes.SHA256())
    (d / "servidor.crt").write_bytes(cert)
    (d / "servidor.key").write_bytes(priv)

    # legado: RSA-1024 → crítico clásico
    rsa1024 = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    _, priv_old = _pem_cert(rsa1024, "legacy.ejemplo-logistica.co", 365, hashes.SHA256())
    (d / "legacy_1024.key").write_bytes(priv_old)

    # EC P-256 (vulnerable cuánticamente pero clásicamente sana)
    ec256 = ec.generate_private_key(ec.SECP256R1())
    cert_ec, _ = _pem_cert(ec256, "api.ejemplo-logistica.co", 1800, hashes.SHA256())
    (d / "api_ec.pem").write_bytes(cert_ec)


def generar_codigo() -> None:
    _escribir("app/crypto_utils.py", '''"""Utilidades criptográficas del backend (código de demostración)."""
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
''')
    _escribir("app/api_client.js", '''// Cliente de facturación (código de demostración)
const crypto = require('crypto');
const tls = require('tls');
const jwt = require('jsonwebtoken');

function cifrar_tarjeta(clave, texto) {
  const cipher = crypto.createCipheriv('aes-128-cbc', clave, Buffer.alloc(16, 0));
  return Buffer.concat([cipher.update(texto), cipher.final()]);
}

function token_sesion(payload, privKey) {
  return jwt.sign(payload, privKey, { algorithm: 'RS256', expiresIn: '2h' });
}

function socket_seguro(host, puerto) {
  return tls.connect({ host, port: puerto, secureProtocol: 'TLSv1_2_method' });
}

module.exports = { cifrar_tarjeta, token_sesion, socket_seguro };
''')
    _escribir("service/OrderService.java", '''package com.ejemplo.service;

import javax.crypto.Cipher;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;

/** Servicio de órdenes (código de demostración). */
public class OrderService {

    public byte[] cifrar_pedido(byte[] datos, java.security.Key clave) throws Exception {
        Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");
        c.init(Cipher.ENCRYPT_MODE, clave);
        return c.doFinal(datos);
    }

    public java.security.KeyPair generar_par() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        return kpg.generateKeyPair();
    }

    public byte[] huella(byte[] datos) throws Exception {
        return MessageDigest.getInstance("MD5").digest(datos);
    }
}
''')


def generar_configuraciones() -> None:
    _escribir("config/nginx.conf", '''# Proxy de la tienda (demostración)
server {
    listen 443 ssl;
    server_name tienda.ejemplo-logistica.co;

    ssl_protocols TLSv1.0 TLSv1.1 TLSv1.2;
    ssl_ciphers HIGH:!aNULL:!MD5:!3DES;
    ssl_certificate /etc/ssl/servidor.crt;
    ssl_certificate_key /etc/ssl/servidor.key;
}
''')
    _escribir("config/sshd_config", '''# Bastión de operaciones (demostración)
Port 2222
HostKey /etc/ssh/ssh_host_rsa_key
HostKey /etc/ssh/ssh_host_ed25519_key
KexAlgorithms diffie-hellman-group14-sha1,ecdh-sha2-nistp256,mlkem768x25519-sha256
Ciphers aes128-ctr,aes256-gcm@openssh.com
''')
    _escribir("k8s/ingress.yaml", '''apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: tienda-ingress
spec:
  tls:
    - hosts:
        - tienda.ejemplo-logistica.co
      secretName: tienda-tls-cert
''')
    _escribir("infra/main.tf", '''# Claves gestionadas (demostración)
resource "aws_kms_key" "datos_legado" {
  description = "Clave de cifrado de datos legados"
  key_spec    = "RSA_3072"
  is_enabled  = true
}

resource "aws_kms_key" "datos_nuevos" {
  description = "Clave de cifrado de datos nuevos"
  key_spec    = "ECC_NIST_P256"
}
''')


def generar_manifiestos() -> None:
    _escribir("requirements.txt", '''cryptography==44.0.3
PyJWT==2.9.0
pycryptodome==3.21.0
requests==2.32.3
''')
    _escribir("package.json", '''{
  "name": "tienda-web",
  "version": "1.0.0",
  "dependencies": {
    "express": "^4.19.2",
    "jsonwebtoken": "^9.0.2",
    "node-forge": "^1.3.1"
  }
}
''')
    _escribir("go.mod", '''module ejemplo-logistica/worker

go 1.22

require golang.org/x/crypto v0.31.0
''')
    _escribir("pom.xml", '''<?xml version="1.0"?>
<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.ejemplo</groupId>
  <artifactId>ordenes</artifactId>
  <version>1.0.0</version>
  <dependencies>
    <dependency>
      <groupId>org.bouncycastle</groupId>
      <artifactId>bcprov-jdk18on</artifactId>
      <version>1.78</version>
    </dependency>
  </dependencies>
</project>
''')


def generar_readme() -> None:
    _escribir("README.md", '''# Proyecto de ejemplo — "Ejemplo Logística SAS"

Mini-repo de demostración con activos criptográficos deliberadamente variados:
protocolos viejos, hashes rotos, claves cortas, certificados con vigencia larga
(disparan HNDL), un kex SSH híbrido post-cuántico y dependencias típicas.

Úselo para verificar el escáner: `python3 run_scanner.py . --salida cbom_out`
''')


def main() -> None:
    RAIZ.mkdir(parents=True, exist_ok=True)
    generar_certificados()
    generar_codigo()
    generar_configuraciones()
    generar_manifiestos()
    generar_readme()
    print(f"Proyecto de ejemplo creado en {RAIZ}")


if __name__ == "__main__":
    main()
