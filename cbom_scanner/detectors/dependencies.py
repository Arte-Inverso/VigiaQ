"""Detector 4 — dependencias criptográficas en manifiestos (Python/JS/Go/Java).

Cada librería se reporta como componente LIBRARY del CBOM con propiedades
cbom:*, porque es donde suele vivir la criptografía migrable.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from ..models import Fuente, Hallazgo, Proposito
from .util import iterar_archivos, leer_texto, ruta_relativa

# nombre en minúsculas → descripción
DEPS_CONOCIDAS = {
    "cryptography": "Cryptography (pyca) — binding OpenSSL",
    "pycryptodome": "PyCryptodome", "pycryptodomex": "PyCryptodome (namespace X)",
    "pyjwt": "PyJWT", "jose": "python-jose / jose", "jwcrypto": "JWCrypto",
    "pynacl": "PyNaCl (Ed25519/X25519)", "pyopenssl": "pyOpenSSL",
    "m2crypto": "M2Crypto", "paramiko": "Paramiko (SSH)",
    "cffi": "cffi (transporte para cryptography)",
    "node-forge": "node-forge", "jsonwebtoken": "jsonwebtoken (JWT)",
    "jose-browser-runtime": "jose (runtime navegador)",
    "crypto-js": "crypto-js", "sshpk": "sshpk", "bcrypt": "bcrypt",
    "argon2": "argon2", "openpgp": "OpenPGP.js", "tweetnacl": "TweetNaCl",
    "golang.org/x/crypto": "Go x/crypto",
    "jose4j": "jose4j (Java)", "jjwt": "JJWT (Java)",
    "bcprov-jdk15on": "BouncyCastle (prov)", "bcprov-jdk18on": "BouncyCastle (prov)",
    "bcpkix-jdk15on": "BouncyCastle (pkix)", "bcprov": "BouncyCastle",
    "openssl": "OpenSSL (sistema)", "libressl": "LibreSSL", "boringssl": "BoringSSL",
    "wolfssl": "wolfSSL", "mbedtls": "mbedTLS", "libsodium": "libsodium",
    "netty-tcnative": "Netty tcnative (TLS)",
}

RE_REQ = re.compile(r"^\s*([A-Za-z0-9_.\-\[\]]+)\s*(?:[=<>~!]+=?\s*([0-9][^,;\s]*))?")
RE_GO_MODULE = re.compile(r"(golang\.org/x/crypto|github\.com/[\w.\-/]+)\s+(v[\w.\-]+)")
RE_POM_ARTIFACT = re.compile(r"<artifactId>([^<]+)</artifactId>")


def _h(nombre_dep: str, version: str | None, archivo: str) -> Hallazgo:
    nombre = f"{nombre_dep}" + (f" {version}" if version else "")
    return Hallazgo(
        fuente=Fuente.DEPENDENCIA, archivo=archivo, linea=0,
        nombre=nombre, familia="lib",
        detalles={"dependencia": nombre_dep.lower(), "version": version or ""},
        proposito=Proposito.DESCONOCIDO, snippet=archivo, confianza=1.0,
    )


def detectar(raiz: Path, excluidos: set[str] | None = None) -> list[Hallazgo]:
    out: list[Hallazgo] = []
    for p in iterar_archivos(raiz, excluidos):
        nombre = p.name.lower()
        rel = ruta_relativa(p, raiz)

        # --- Python: requirements*.txt ---
        if nombre.startswith("requirements") and nombre.endswith(".txt"):
            for linea in leer_texto(p).splitlines():
                m = RE_REQ.match(linea)
                if not m:
                    continue
                dep = m.group(1).lower().split("[")[0]
                if dep in DEPS_CONOCIDAS:
                    out.append(_h(DEPS_CONOCIDAS[dep], m.group(2), rel))

        # --- Python: pyproject.toml (poetry/uv/pip) ---
        elif nombre == "pyproject.toml":
            texto = leer_texto(p)
            for dep_desc, canon in DEPS_CONOCIDAS.items():
                if "/" in canon:  # go modules no van en pyproject
                    continue
                m = re.search(rf'"({re.escape(dep_desc)}[\w\[\]]*)\s*(?:[=<>~!]\s*([^"]+))?"', texto, re.I)
                if m and dep_desc in DEPS_CONOCIDAS:
                    out.append(_h(canon, m.group(2), rel))

        # --- Node: package.json ---
        elif nombre == "package.json":
            try:
                datos = json.loads(leer_texto(p))
            except json.JSONDecodeError:
                continue
            deps: dict = {}
            for seccion in ("dependencies", "devDependencies"):
                deps.update(datos.get(seccion) or {})
            for dep, ver in deps.items():
                if dep.lower() in DEPS_CONOCIDAS:
                    out.append(_h(DEPS_CONOCIDAS[dep.lower()], ver, rel))

        # --- Go: go.mod ---
        elif nombre == "go.mod":
            for m in RE_GO_MODULE.finditer(leer_texto(p)):
                if m.group(1).lower() in DEPS_CONOCIDAS:
                    out.append(_h(DEPS_CONOCIDAS[m.group(1).lower()], m.group(2), rel))

        # --- Java: pom.xml ---
        elif nombre == "pom.xml":
            for m in RE_POM_ARTIFACT.finditer(leer_texto(p)):
                art = m.group(1).lower()
                if art in DEPS_CONOCIDAS:
                    out.append(_h(DEPS_CONOCIDAS[art], None, rel))

        # --- Node/Python: package-lock irrelevante en v0.1 ---
    return out
