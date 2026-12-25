"""Detector 2 — configuraciones: nginx, sshd, JWT, Terraform/K8s, TLS.

Cada hallazgo se mapea a un activo PROTOCOL/ALGORITHM/RELATED_CRYPTO_MATERIAL
del CBOM según su naturaleza.
"""
from __future__ import annotations

import re
from pathlib import Path

from ..models import Fuente, Hallazgo, Proposito
from .util import iterar_archivos, leer_texto, ruta_relativa

SUFIJOS_CONFIG = {
    ".conf", ".cnf", ".cfg", ".ini", ".yaml", ".yml", ".json", ".toml",
    ".properties", ".tf", ".env", ".xml", ".ini",
}
NOMBRES_CONFIG = re.compile(r"(nginx|httpd|apache2|sshd_config|application|web\.config|server\.xml|settings)", re.I)

# ---------- patrones ----------

RE_NGINX_PROTOCOLS = re.compile(r"ssl_protocols\s+([^;#]+)", re.I)
RE_NGINX_CIPHERS = re.compile(r"ssl_ciphers\s+([^;#]+)", re.I)
RE_SSHD_HOSTKEY = re.compile(r"^\s*HostKey\s+(.+)$", re.M)
RE_SSHD_KEX = re.compile(r"^\s*KexAlgorithms\s+(.+)$", re.M)
RE_SSHD_CIPHERS = re.compile(r"^\s*Ciphers\s+(.+)$", re.M)
RE_JWT_ALG = re.compile(r'["\']alg["\']\s*[:=]\s*["\']?([A-Za-z0-9]+)["\']?')
RE_JWT_CALL = re.compile(r'algorithm\s*[:=]\s*["\']([A-Za-z0-9]+)["\']')
RE_TF_KEYSPEC = re.compile(r'key_spec\s*=\s*"([^"]+)"', re.I)
RE_TF_KEY_ALG = re.compile(r'key_algorithm\s*=\s*"([^"]+)"', re.I)
RE_TF_GCP_KMS_ALG = re.compile(r'algorithm\s*=\s*"((?:RSA|EC)_(?:SIGN|DECRYPT)_[A-Z0-9_]+)"', re.I)
RE_TF_TLS_POLICY = re.compile(
    r'(?:ssl_policy|security_policy|minimum_protocol_version)\s*=\s*"([^"]+)"', re.I,
)
RE_TF_STORAGE_UNENCRYPTED = re.compile(r'storage_encrypted\s*=\s*false\b', re.I)
RE_TLS_MIN = re.compile(
    r"(?:min_proto_version|min_tls_version|ssl_min_proto_version|minimum_tls_version)"
    r"\s*[=:]\s*[\"']?(TLSv?1\.[0-3])", re.I,
)
RE_K8S_TLS_SECRET = re.compile(r"secretName\s*:\s*(\S+)")

KEX_DEBILES = ("diffie-hellman-group1", "diffie-hellman-group14-sha1", "diffie-hellman-group1-sha1", "arcfour")
CIPHERS_SSH_DEBILES = ("3des", "arcfour", "-cbc", "blowfish", "cast128")
TOKENS_SUITE_DEBIL = ("RC4", "3DES", "DES-CBC", "MD5", "NULL", "EXPORT", "CBC-SHA1", "CAMELLIA")

TF_KEYSPECS = {
    "RSA_1024": ("rsa", {"bits": 1024}),
    "RSA_2048": ("rsa", {"bits": 2048}), "RSA_3072": ("rsa", {"bits": 3072}),
    "RSA_4096": ("rsa", {"bits": 4096}),
    "ECC_NIST_P256": ("ecc", {"curva": "P-256", "bits": 256}),
    "ECC_NIST_P384": ("ecc", {"curva": "P-384", "bits": 384}),
    "ECC_NIST_P521": ("ecc", {"curva": "P-521", "bits": 521}),
    "ECC_SECG_P256K1": ("ecc", {"curva": "secp256k1", "bits": 256}),
    "EC_PRIME256V1": ("ecc", {"curva": "P-256", "bits": 256}),
    "EC_SECP384R1": ("ecc", {"curva": "P-384", "bits": 384}),
    "EC_SECP521R1": ("ecc", {"curva": "P-521", "bits": 521}),
}


def _inferir_version_policy_tf(politica: str) -> str:
    p = politica.upper()
    if "1_3" in p or "1.3" in p or "TLS13" in p:
        return "1.3"
    if "1_2" in p or "1.2" in p or "TLS12" in p or "FS-1-2" in p:
        return "1.2"
    if "1_1" in p or "1.1" in p or "TLS11" in p or "FS-1-1" in p:
        return "1.1"
    if "1_0" in p or "1.0" in p or "TLS10" in p or "2016-08" in p or "2015-" in p:
        return "1.0"
    return "desconocida"


def _h(familia, nombre, archivo, linea, detalles, proposito=Proposito.DESCONOCIDO,
       snippet="", confianza=0.9, fuente=Fuente.CONFIGURACION) -> Hallazgo:
    return Hallazgo(
        fuente=fuente, archivo=archivo, linea=linea, nombre=nombre,
        familia=familia, detalles=detalles, proposito=proposito,
        snippet=snippet.strip()[:160], confianza=confianza,
    )


def _lineas_con(texto: str):
    for i, linea in enumerate(texto.splitlines(), start=1):
        yield i, linea


def detectar(raiz: Path, excluidos: set[str] | None = None) -> list[Hallazgo]:
    out: list[Hallazgo] = []
    for p in iterar_archivos(raiz, excluidos):
        sufijo = p.suffix.lower()
        candidato = sufijo in SUFIJOS_CONFIG or NOMBRES_CONFIG.search(p.name)
        if not candidato:
            continue
        texto = leer_texto(p)
        if not texto:
            continue
        rel = ruta_relativa(p, raiz)
        es_sshd = p.name == "sshd_config" or "sshd" in p.name.lower()
        es_nginx = "nginx" in p.name.lower() or "httpd" in p.name.lower() or "apache" in p.name.lower()
        es_tf = sufijo == ".tf"

        for linea_no, linea in _lineas_con(texto):
            limpia = linea.lstrip()
            if not limpia or limpia.startswith(("#", "//", ";")):
                continue

            # --- nginx / TLS ---
            if es_nginx or sufijo in (".conf", ".cnf"):
                for m in RE_NGINX_PROTOCOLS.finditer(linea):
                    for proto in m.group(1).replace(";", " ").split():
                        ver = proto.replace("TLSv", "").replace("SSLv", "").strip()
                        if ver in ("1", "1.0", "1.1", "2") and proto.upper().startswith("SSL"):
                            ver = "1.0"  # SSLv2/v3 → roto
                        familia, nombre = "protocolo_tls", f"Protocolo TLS {ver} (nginx)"
                        if proto.upper().startswith("SSL"):
                            nombre, ver = f"Protocolo SSL ({proto}) — roto", "1.0"
                        out.append(_h(familia, nombre, rel, linea_no,
                                      {"version": ver, "servidor": p.name},
                                      snippet=linea))
                for m in RE_NGINX_CIPHERS.finditer(linea):
                    cadena = m.group(1).strip()
                    debiles = [t for t in TOKENS_SUITE_DEBIL if t.lower() in cadena.lower()]
                    out.append(_h("protocolo_tls", "Cipher suites TLS (lista de configuración)", rel, linea_no,
                                  {"version": "desconocida", "suites": cadena[:200],
                                   "suites_debiles": bool(debiles), "tokens_debiles": debiles},
                                  snippet=linea))

            # --- sshd ---
            if es_sshd:
                for m in RE_SSHD_HOSTKEY.finditer(linea):
                    ruta = m.group(1).strip()
                    tipo = "rsa" if "rsa" in ruta.lower() else ("ecc" if "ecdsa" in ruta.lower() else ("ecc" if "ed25519" in ruta.lower() else None))
                    if tipo:
                        out.append(_h(tipo, f"Llave de host SSH ({Path(ruta).name})", rel, linea_no,
                                      {"rol": "host_key"}, proposito=Proposito.FIRMA,
                                      snippet=linea, confianza=0.7))
                for m in RE_SSHD_KEX.finditer(linea):
                    kexs = [k.strip() for k in m.group(1).split(",") if k.strip()]
                    for kex in kexs:
                        kl = kex.lower()
                        if "mlkem" in kl or "kyber" in kl or "sntrup" in kl:
                            out.append(_h("protocolo_ssh", f"Kex SSH híbrido post-cuántico ({kex})",
                                          rel, linea_no, {"kex_pqc": True, "kex": kex},
                                          snippet=linea, confianza=0.95))
                        elif any(d in kl for d in KEX_DEBILES):
                            out.append(_h("dh", f"Kex SSH débil ({kex})", rel, linea_no,
                                          {"kex": kex}, proposito=Proposito.INTERCAMBIO_LLAVES,
                                          snippet=linea, confianza=0.95))
                for m in RE_SSHD_CIPHERS.finditer(linea):
                    cifs = [c.strip() for c in m.group(1).split(",") if c.strip()]
                    for c in cifs:
                        if any(d in c.lower() for d in CIPHERS_SSH_DEBILES):
                            out.append(_h("3des" if "3des" in c.lower() else "rc4",
                                          f"Cipher SSH débil ({c})", rel, linea_no,
                                          {"cifrador": c}, proposito=Proposito.CIFRADO,
                                          snippet=linea, confianza=0.9))

            # --- JWT ---
            for m in list(RE_JWT_ALG.finditer(linea)) + list(RE_JWT_CALL.finditer(linea)):
                alg = m.group(1)
                if len(alg) > 12:
                    continue
                out.append(_h("jwt", f"JWT con algoritmo '{alg}'", rel, linea_no,
                              {"alg": alg}, proposito=Proposito.FIRMA,
                              snippet=linea, confianza=0.85))

            # --- Terraform ---
            if es_tf:
                for m in RE_TF_KEYSPEC.finditer(linea):
                    spec = m.group(1).upper()
                    familia, det = TF_KEYSPECS.get(spec, ("keystore", {}))
                    nombre = f"Llave KMS {spec}" if familia != "keystore" else f"KMS key_spec '{spec}'"
                    out.append(_h(familia, nombre, rel, linea_no, dict(det),
                                  snippet=linea, confianza=0.95))
                for m in RE_TF_KEY_ALG.finditer(linea):
                    spec = m.group(1).upper()
                    familia, det = TF_KEYSPECS.get(spec, ("keystore", {}))
                    nombre = f"Certificado gestionado ACM ({spec})"
                    out.append(_h(familia, nombre, rel, linea_no, dict(det),
                                  proposito=Proposito.FIRMA, snippet=linea, confianza=0.95))
                for m in RE_TF_GCP_KMS_ALG.finditer(linea):
                    alg_gcp = m.group(1).upper()
                    es_rsa = alg_gcp.startswith("RSA_")
                    bits_m = re.search(r"_(2048|3072|4096)_", alg_gcp)
                    curva_m = re.search(r"_(P256|P384|P521)_", alg_gcp)
                    det = {}
                    if bits_m:
                        det["bits"] = int(bits_m.group(1))
                    if curva_m:
                        det["curva"] = curva_m.group(1).replace("P", "P-")
                        det["bits"] = int(curva_m.group(1)[1:])
                    prop = Proposito.CIFRADO if "DECRYPT" in alg_gcp else Proposito.FIRMA
                    out.append(_h("rsa" if es_rsa else "ecc", f"GCP KMS ({alg_gcp})",
                                  rel, linea_no, det, proposito=prop, snippet=linea, confianza=0.95))
                for m in RE_TF_TLS_POLICY.finditer(linea):
                    politica = m.group(1)
                    ver = _inferir_version_policy_tf(politica)
                    out.append(_h("protocolo_tls", f"Política TLS Terraform ({politica})", rel, linea_no,
                                  {"version": ver, "politica": politica}, snippet=linea, confianza=0.95))
                if RE_TF_STORAGE_UNENCRYPTED.search(linea):
                    out.append(_h("sin_cifrar", "Almacenamiento sin cifrado en reposo (Terraform)", rel, linea_no,
                                  {"storage_encrypted": False}, proposito=Proposito.CIFRADO,
                                  snippet=linea, confianza=0.95))

            # --- versión mínima TLS genérica ---
            for m in RE_TLS_MIN.finditer(linea):
                ver = m.group(1).replace("TLS", "").replace("v", "").strip()
                out.append(_h("protocolo_tls", f"Versión mínima TLS {ver}", rel, linea_no,
                              {"version": ver}, snippet=linea, confianza=0.95))

            # --- Kubernetes TLS ---
            for m in RE_K8S_TLS_SECRET.finditer(linea):
                out.append(_h("protocolo_tls", f"Endpoint TLS en Kubernetes (secret: {m.group(1)})", rel, linea_no,
                              {"version": "desconocida", "secret": m.group(1)},
                              snippet=linea, confianza=0.6))

        # server.xml: connector sslImplementationName / protocol="TLS..."
        if sufijo == ".xml":
            for m in re.finditer(r'protocol\s*=\s*"(TLSv?1\.[0-3])"', texto):
                linea_no = texto[: m.start()].count("\n") + 1
                ver = m.group(1).replace("TLS", "").replace("v", "")
                out.append(_h("protocolo_tls", f"Protocolo TLS {ver} (server.xml)", rel, linea_no,
                              {"version": ver}, snippet=m.group(0), confianza=0.9))
    return out
