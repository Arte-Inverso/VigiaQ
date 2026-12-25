"""Detector 3 — uso de APIs criptográficas en código fuente (v0.2).

Python: análisis AST (llamadas con parámetros reales → alta confianza).
Go y JS/TS: análisis estructural de imports/llamadas + eliminación de comentarios.
Otros lenguajes (Java, etc.): patrones regex sin comentarios.
"""
from __future__ import annotations

import ast
import re
from pathlib import Path

from ..models import Fuente, Hallazgo, Proposito
from .util import iterar_archivos, leer_texto, ruta_relativa

SUFIJOS_CODIGO = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".go", ".java", ".kt", ".rb",
    ".php", ".c", ".cpp", ".h", ".cs", ".swift", ".rs", ".m",
}

# ---------- AST Python ----------

KW_BITS = {"key_size", "modulus_bits", "size", "nbits"}
KW_ALG = {"algorithm", "alg", "hash", "digestmod", "curva"}
CURVAS_CONOCIDAS = {
    "SECP256R1": ("P-256", 256), "SECP384R1": ("P-384", 384), "SECP521R1": ("P-521", 521),
    "SECP256K1": ("secp256k1", 256),
}

# nombre corto de llamada → (familia, nombre_base, proposito, clave bits/curva/alg)
PATRONES_AST = {
    "hashlib.md5": ("md5", "MD5 (hashlib)", Proposito.HASH, None),
    "hashlib.sha1": ("sha1", "SHA-1 (hashlib)", Proposito.HASH, None),
    "hashlib.sha256": ("sha2", "SHA-256 (hashlib)", Proposito.HASH, None),
    "hashlib.sha384": ("sha2", "SHA-384 (hashlib)", Proposito.HASH, None),
    "hashlib.sha512": ("sha2", "SHA-512 (hashlib)", Proposito.HASH, None),
    "hmac.new": ("hmac", "HMAC (hmac)", Proposito.MAC, "alg"),
    "rsa.generate_private_key": ("rsa", "RSA", Proposito.FIRMA, "bits"),
    "RSA.generate": ("rsa", "RSA (pycryptodome)", Proposito.FIRMA, "bits"),
    "rsa.encrypt": ("rsa", "RSA (cifrado)", Proposito.CIFRADO, "bits"),
    "rsa.sign": ("rsa", "RSA (firma)", Proposito.FIRMA, "bits"),
    "ec.generate_private_key": ("ecc", "ECDSA", Proposito.FIRMA, "curva"),
    "ec.ECDH": ("ecc", "ECDH", Proposito.INTERCAMBIO_LLAVES, "curva"),
    "ed25519.Ed25519PrivateKey.generate": ("ecc", "Ed25519", Proposito.FIRMA, None),
    "ed25519.Ed25519PublicKey.verify": ("ecc", "Ed25519", Proposito.FIRMA, None),
    "x25519.X25519PrivateKey.generate": ("ecc", "X25519", Proposito.INTERCAMBIO_LLAVES, None),
    "x448.X448PrivateKey.generate": ("ecc", "X448", Proposito.INTERCAMBIO_LLAVES, None),
    "AESGCM": ("aes", "AES-GCM", Proposito.CIFRADO, None),
    "AESCTR": ("aes", "AES-CTR", Proposito.CIFRADO, None),
    "Fernet": ("aes", "Fernet (AES-128-CBC + HMAC)", Proposito.CIFRADO, None),
    "ChaCha20Poly1305": ("chacha", "ChaCha20-Poly1305", Proposito.CIFRADO, None),
    "ChaCha20": ("chacha", "ChaCha20", Proposito.CIFRADO, None),
    "ARC4.new": ("rc4", "RC4", Proposito.CIFRADO, None),
    "DES.new": ("3des", "DES", Proposito.CIFRADO, None),
    "DES3.new": ("3des", "3DES", Proposito.CIFRADO, None),
    "Blowfish.new": ("3des", "Blowfish", Proposito.CIFRADO, None),
    "jwt.encode": ("jwt", "JWT (firma)", Proposito.FIRMA, "alg"),
    "jwt.decode": ("jwt", "JWT (verificación)", Proposito.FIRMA, "alg"),
    "ssl.SSLContext": ("protocolo_tls", "Contexto TLS", Proposito.DESCONOCIDO, None),
    "ssl.create_default_context": ("protocolo_tls", "Contexto TLS (por defecto)", Proposito.DESCONOCIDO, None),
}


def _nombre_llamada(n) -> str:
    if isinstance(n, ast.Attribute):
        return _nombre_llamada(n.value) + "." + n.attr
    if isinstance(n, ast.Name):
        return n.id
    if isinstance(n, ast.Call):
        return _nombre_llamada(n.func)
    return ""


def _primera_cadena(call: ast.Call) -> str | None:
    for a in call.args:
        if isinstance(a, ast.Constant) and isinstance(a.value, str):
            return a.value
    return None


def _kwarg(call: ast.Call, nombres: set[str]):
    for kw in call.keywords:
        if kw.arg in nombres:
            v = kw.value
            if isinstance(v, ast.Constant):
                return v.value
            if isinstance(v, ast.Attribute):
                return v.attr
            if isinstance(v, ast.Name):
                return v.id
    return None


def _coincide(nombre_completo: str, clave: str) -> bool:
    """Coincidencia de llamada con patrón: exacta o por sufijo cualificado."""
    if nombre_completo == clave or nombre_completo.endswith("." + clave):
        return True
    # Solo permitir coincidencia sin prefijo cuando el patrón en sí es un nombre simple (ej. AESGCM, Fernet)
    return "." not in clave and nombre_completo == clave


def _analizar_python(texto: str, rel: str) -> list[Hallazgo]:
    out: list[Hallazgo] = []
    lineas = texto.splitlines()
    try:
        arbol = ast.parse(texto)
    except SyntaxError:
        return out
    for nodo in ast.walk(arbol):
        if not isinstance(nodo, ast.Call):
            continue
        nombre_completo = _nombre_llamada(nodo.func)
        patron = next((k for k in PATRONES_AST if _coincide(nombre_completo, k)), None)
        if not patron:
            continue
        familia, base, proposito, tipo_param = PATRONES_AST[patron]
        linea_no = nodo.lineno
        snippet = lineas[linea_no - 1].strip() if linea_no <= len(lineas) else ""
        detalles: dict = {}
        nombre = base

        if tipo_param == "bits":
            if patron == "RSA.generate":  # pycryptodome: RSA.generate(bits)
                if nodo.args and isinstance(nodo.args[0], ast.Constant) and isinstance(nodo.args[0].value, int):
                    bits = nodo.args[0].value
                else:
                    bits = _kwarg(nodo, KW_BITS)
            else:
                bits = _kwarg(nodo, KW_BITS)
                if bits is None and len(nodo.args) >= 2 and isinstance(nodo.args[1], ast.Constant):
                    bits = nodo.args[1].value  # rsa.generate_private_key(e, bits)
            if isinstance(bits, int):
                detalles["bits"] = bits
                nombre = f"{base}-{bits}"
        elif tipo_param == "curva":
            curva = _kwarg(nodo, KW_ALG)
            if curva is None and len(nodo.args) >= 1:
                a0 = nodo.args[0]
                if isinstance(a0, ast.Attribute):
                    curva = a0.attr
                elif isinstance(a0, ast.Call):  # ec.generate_private_key(ec.SECP256R1())
                    curva = _nombre_llamada(a0).rsplit(".", 1)[-1]
            curva = (curva or "").upper()
            if curva in CURVAS_CONOCIDAS:
                bonita, bits = CURVAS_CONOCIDAS[curva]
                detalles.update({"curva": curva, "bits": bits})
                nombre = f"{base} {bonita}"
        elif tipo_param == "alg":
            alg = _kwarg(nodo, {"algorithm", "alg", "digestmod", "hash"})
            if alg is None:
                alg = _primera_cadena(nodo)
            if alg:
                detalles["alg"] = str(alg)
                nombre = f"{base} — {alg}"

        out.append(Hallazgo(
            fuente=Fuente.CODIGO, archivo=rel, linea=linea_no, nombre=nombre,
            familia=familia, detalles=detalles, proposito=proposito,
            snippet=snippet[:160], confianza=0.95,
        ))
    return out


# ---------- regex multi-lenguaje ----------

def _r(pattern: str) -> re.Pattern:
    return re.compile(pattern)


# (regex, constructor(nombres) -> dict de hallazgo)
PATRONES_REGEX = (
    (_r(r"\bAES[-_ ]?(128|192|256)(?:[-_ ]?(GCM|CBC|CTR|ECB))?\b"),
     lambda m: {"nombre": f"AES-{m.group(1)}" + (f"-{m.group(2)}" if m.group(2) else ""),
                "familia": "aes", "detalles": {"bits": int(m.group(1)), "modo": m.group(2) or ""},
                "proposito": Proposito.CIFRADO}),
    (_r(r"\bChaCha20(?:[-_ ]?Poly1305)?\b"),
     lambda m: {"nombre": "ChaCha20" + ("-Poly1305" if "POLY" in m.group(0).upper() else ""),
                "familia": "chacha", "detalles": {}, "proposito": Proposito.CIFRADO}),
    (_r(r"\b(?:3DES|DES[-_ ]EDE(?:3)?|TripleDES|DES[-_ ]CBC[-_ ]3)\b"),
     lambda m: {"nombre": "3DES", "familia": "3des", "detalles": {}, "proposito": Proposito.CIFRADO}),
    (_r(r"\bRC4\b|\bARCFOUR\b"),
     lambda m: {"nombre": "RC4", "familia": "rc4", "detalles": {}, "proposito": Proposito.CIFRADO}),
    (_r(r"\bRSA(?:[-_ ]?(1024|2048|3072|4096))?\b(?![A-Za-z])"),
     lambda m: {"nombre": "RSA" + (f"-{m.group(1)}" if m.group(1) else ""),
                "familia": "rsa", "detalles": {"bits": int(m.group(1)) if m.group(1) else None},
                "proposito": Proposito.DESCONOCIDO}),
    (_r(r"\bECDSA\b|\bP[-_ ]?(256|384|521)\b|\bsecp(?:256r1|384r1|521r1)\b|\b[Xx]25519\b|\b[Ee]d25519\b"),
     lambda m: {"nombre": f"ECC ({m.group(0)})", "familia": "ecc", "detalles": {},
                "proposito": (Proposito.INTERCAMBIO_LLAVES if "x25519" in m.group(0).lower()
                              else (Proposito.FIRMA if "ed25519" in m.group(0).lower()
                                    else Proposito.DESCONOCIDO))}),
    (_r(r"\bMD5\b"),
     lambda m: {"nombre": "MD5", "familia": "md5", "detalles": {}, "proposito": Proposito.HASH}),
    (_r(r"\bSHA[-_ ]?1\b"),
     lambda m: {"nombre": "SHA-1", "familia": "sha1", "detalles": {}, "proposito": Proposito.HASH}),
    (_r(r"\bSHA3[-_ ]?(224|256|384|512)\b"),
     lambda m: {"nombre": f"SHA3-{m.group(1)}", "familia": "sha3", "detalles": {}, "proposito": Proposito.HASH}),
    (_r(r"\bSHA(?:2)?[-_ ]?(256|384|512)\b"),
     lambda m: {"nombre": f"SHA-{m.group(1)}", "familia": "sha2", "detalles": {}, "proposito": Proposito.HASH}),
    (_r(r"\bML[-_ ]?KEM[-_ ]?(512|768|1024)\b|\bML[-_ ]?KEM\b|\bKyber768\b|\bKyber1024\b|\bKyber\b"),
     lambda m: {"nombre": f"ML-KEM (post-cuántico){('-' + m.group(1)) if m.group(1) else ''}",
                "familia": "pqc_mlkem", "detalles": {}, "proposito": Proposito.INTERCAMBIO_LLAVES}),
    (_r(r"\bML[-_ ]?DSA\b|\bMLDSA\d*\b|\bDilithium[2345]?\b"),
     lambda m: {"nombre": "ML-DSA (post-cuántico)", "familia": "pqc_mldsa", "detalles": {},
                "proposito": Proposito.FIRMA}),
    (_r(r"\bSLH[-_ ]?DSA\b|\bSPHINCS\+?\b"),
     lambda m: {"nombre": "SLH-DSA (post-cuántico)", "familia": "pqc_slhdsa", "detalles": {},
                "proposito": Proposito.FIRMA}),
    (_r(r"\bX25519MLKEM768\b|\bmlkem768x25519\b|\bX25519Kyber768\b|\bSecP256r1MLKEM768\b"),
     lambda m: {"nombre": f"Intercambio híbrido PQ/T ({m.group(0)})", "familia": "pqc_mlkem",
                "detalles": {"hibrido": True}, "proposito": Proposito.INTERCAMBIO_LLAVES}),
    (_r(r"\bXMSS\b|\bLMS\b|\bHSS\b(?=.*firma|.*sign)", ),
     lambda m: {"nombre": "Firma hash con estado (XMSS/LMS)", "familia": "hash_stateful",
                "detalles": {}, "proposito": Proposito.FIRMA, "confianza": 0.6}),
    (_r(r'(?:Cipher|KeyPairGenerator|MessageDigest|Signature|KeyAgreement|Mac)\.getInstance\(\s*"([^"]+)"'),
     None),  # manejado aparte (Java)
    (_r(r'createCipheriv\(\s*["\']([^"\']+)["\']'),
     None),  # manejado aparte (Node.js)
    (_r(r'generateKeyPair(?:Sync)?\(\s*["\'](\w+)["\']'),
     None),  # manejado aparte (Node.js)
)


def _mapear_java(cadena: str) -> dict | None:
    """Interpreta strings de getInstance de Java."""
    c = cadena.upper()
    if "/" in cadena:  # Cipher transformation
        base = cadena.split("/")[0].upper()
        modo = cadena.split("/")[1].upper() if len(cadena.split("/")) > 1 else ""
        if base == "AES":
            return {"nombre": f"AES-{modo}" if modo else "AES", "familia": "aes",
                    "detalles": {"modo": modo}, "proposito": Proposito.CIFRADO}
        if base in ("DES", "DESEDE"):
            return {"nombre": "3DES", "familia": "3des", "detalles": {}, "proposito": Proposito.CIFRADO}
        if base == "RSA":
            return {"nombre": f"RSA ({cadena})", "familia": "rsa", "detalles": {},
                    "proposito": Proposito.CIFRADO if "ECB" in modo else Proposito.FIRMA}
        if base in ("CHACHA", "CHACHA20"):
            return {"nombre": "ChaCha20", "familia": "chacha", "detalles": {}, "proposito": Proposito.CIFRADO}
        return None
    if c.startswith(("RSA",)):
        return {"nombre": f"RSA (Java · {cadena})", "familia": "rsa", "detalles": {}, "proposito": Proposito.FIRMA}
    if c == "EC" or c.startswith("ECDSA"):
        return {"nombre": "ECDSA (Java)", "familia": "ecc", "detalles": {}, "proposito": Proposito.FIRMA}
    if "ED25519" in c:
        return {"nombre": "Ed25519 (Java)", "familia": "ecc", "detalles": {}, "proposito": Proposito.FIRMA}
    if "X25519" in c or "XDH" in c:
        return {"nombre": "X25519/XDH (Java)", "familia": "ecc", "detalles": {},
                "proposito": Proposito.INTERCAMBIO_LLAVES}
    if "DIFFIEHELLMAN" in c.replace("_", "").replace("-", ""):
        return {"nombre": "Diffie-Hellman (Java)", "familia": "dh", "detalles": {},
                "proposito": Proposito.INTERCAMBIO_LLAVES}
    if "MD5" in c:
        return {"nombre": "MD5 (Java)", "familia": "md5", "detalles": {}, "proposito": Proposito.HASH}
    if c == "SHA-1" or "SHA1WITH" in c:
        return {"nombre": "SHA-1 (Java)", "familia": "sha1", "detalles": {}, "proposito": Proposito.HASH}
    if c.startswith(("SHA-256", "SHA-384", "SHA-512", "SHA256", "SHA384", "SHA512")):
        return {"nombre": f"SHA-{c[-3:] if c[-3:].isdigit() else '256'} (Java)", "familia": "sha2",
                "detalles": {}, "proposito": Proposito.HASH}
    if "HMAC" in c:
        return {"nombre": f"HMAC (Java) — {cadena}", "familia": "hmac", "detalles": {}, "proposito": Proposito.MAC}
    return None


def _mapear_node(cipher: str) -> dict | None:
    c = cipher.upper()
    m = re.match(r"^(AES|DES-EDE3|DES|CHACHA20|IDEA|RC4)[-]?(\d+)?[-]?(\w+)?$", c)
    if not m:
        return None
    base = m.group(1)
    bits = m.group(2)
    modo = m.group(3) or ""
    if base == "AES":
        return {"nombre": f"AES-{bits or '?'}" + (f"-{modo}" if modo else ""),
                "familia": "aes", "detalles": {"bits": int(bits) if bits else None, "modo": modo},
                "proposito": Proposito.CIFRADO}
    if base in ("DES-EDE3", "DES"):
        return {"nombre": "DES/3DES (Node)", "familia": "3des", "detalles": {}, "proposito": Proposito.CIFRADO}
    if base == "CHACHA20":
        return {"nombre": "ChaCha20 (Node)", "familia": "chacha", "detalles": {}, "proposito": Proposito.CIFRADO}
    if base in ("RC4", "IDEA"):
        return {"nombre": f"{base} (Node)", "familia": "rc4", "detalles": {}, "proposito": Proposito.CIFRADO}
    return None


TIPOS_GENERATEKEYPAIR = {
    "RSA": ("rsa", "RSA", Proposito.FIRMA), "EC": ("ecc", "ECDSA", Proposito.FIRMA),
    "ED25519": ("ecc", "Ed25519", Proposito.FIRMA), "X25519": ("ecc", "X25519", Proposito.INTERCAMBIO_LLAVES),
    "DSA": ("dh", "DSA", Proposito.FIRMA), "DH": ("dh", "Diffie-Hellman", Proposito.INTERCAMBIO_LLAVES),
}


def _quitar_comentarios_cstyle(texto: str) -> str:
    """Elimina comentarios /* ... */ y // ... preservando los saltos de línea."""
    def _reemplazar_bloque(m: re.Match) -> str:
        return "\n" * m.group(0).count("\n")

    sin_bloques = re.sub(r"/\*.*?\*/", _reemplazar_bloque, texto, flags=re.S)
    lineas_out = []
    for linea in sin_bloques.splitlines():
        # Evitar cortar URLs tipo https://
        limpia = re.sub(r"(?<!:)//.*$", "", linea)
        lineas_out.append(limpia)
    return "\n".join(lineas_out)


# ---------- analizador estructural Go ----------

RE_GO_RSA_GEN = re.compile(r"\brsa\.GenerateKey\s*\([^,]+,\s*(\d+)\s*\)")
RE_GO_ECDSA_GEN = re.compile(r"\becdsa\.GenerateKey\s*\(\s*elliptic\.(P224|P256|P384|P521)\s*\(\)")
RE_GO_TLS_VER = re.compile(r"\btls\.VersionTLS(10|11|12|13)\b")
RE_GO_TLS_PQC = re.compile(r"\btls\.(X25519MLKEM768|X25519Kyber768Draft00)\b")
RE_GO_IMPORT = re.compile(r'"crypto/(md5|sha1|des|rc4|rsa|ecdsa|ed25519|ecdh|mlkem)"')

_GO_IMPORT_MAP = {
    "md5": ("md5", "MD5 (Go crypto/md5)", Proposito.HASH),
    "sha1": ("sha1", "SHA-1 (Go crypto/sha1)", Proposito.HASH),
    "des": ("3des", "DES/3DES (Go crypto/des)", Proposito.CIFRADO),
    "rc4": ("rc4", "RC4 (Go crypto/rc4)", Proposito.CIFRADO),
    "rsa": ("rsa", "RSA (Go crypto/rsa)", Proposito.FIRMA),
    "ecdsa": ("ecc", "ECDSA (Go crypto/ecdsa)", Proposito.FIRMA),
    "ed25519": ("ecc", "Ed25519 (Go crypto/ed25519)", Proposito.FIRMA),
    "ecdh": ("ecc", "ECDH (Go crypto/ecdh)", Proposito.INTERCAMBIO_LLAVES),
    "mlkem": ("pqc_mlkem", "ML-KEM (Go crypto/mlkem)", Proposito.INTERCAMBIO_LLAVES),
}


def _analizar_go(texto: str, rel: str) -> list[Hallazgo]:
    out: list[Hallazgo] = []
    limpio = _quitar_comentarios_cstyle(texto)
    for i, linea in enumerate(limpio.splitlines(), start=1):
        for m in RE_GO_RSA_GEN.finditer(linea):
            bits = int(m.group(1))
            out.append(Hallazgo(
                fuente=Fuente.CODIGO, archivo=rel, linea=i,
                nombre=f"RSA-{bits} (Go)", familia="rsa", detalles={"bits": bits},
                proposito=Proposito.FIRMA, snippet=linea.strip()[:160], confianza=0.95,
            ))
        for m in RE_GO_ECDSA_GEN.finditer(linea):
            curva = m.group(1)
            out.append(Hallazgo(
                fuente=Fuente.CODIGO, archivo=rel, linea=i,
                nombre=f"ECDSA {curva} (Go)", familia="ecc",
                detalles={"curva": curva.replace("P", "P-"), "bits": int(curva[1:])},
                proposito=Proposito.FIRMA, snippet=linea.strip()[:160], confianza=0.95,
            ))
        for m in RE_GO_TLS_VER.finditer(linea):
            ver = f"{m.group(1)[0]}.{m.group(1)[1]}"
            out.append(Hallazgo(
                fuente=Fuente.CODIGO, archivo=rel, linea=i,
                nombre=f"TLS {ver} (Go crypto/tls)", familia="protocolo_tls",
                detalles={"version": ver}, proposito=Proposito.INTERCAMBIO_LLAVES,
                snippet=linea.strip()[:160], confianza=0.95,
            ))
        for m in RE_GO_TLS_PQC.finditer(linea):
            out.append(Hallazgo(
                fuente=Fuente.CODIGO, archivo=rel, linea=i,
                nombre=f"Intercambio híbrido PQ/T ({m.group(1)}, Go)", familia="pqc_mlkem",
                detalles={"hibrido": True}, proposito=Proposito.INTERCAMBIO_LLAVES,
                snippet=linea.strip()[:160], confianza=0.95,
            ))
        for m in RE_GO_IMPORT.finditer(linea):
            fam, nom, prop = _GO_IMPORT_MAP[m.group(1)]
            out.append(Hallazgo(
                fuente=Fuente.CODIGO, archivo=rel, linea=i,
                nombre=nom, familia=fam, detalles={}, proposito=prop,
                snippet=linea.strip()[:160], confianza=0.85,
            ))
    return out


# ---------- analizador estructural JS/TS ----------

RE_JS_HASH = re.compile(r'\bcreate(?:Hash|Hmac)\(\s*["\']([a-zA-Z0-9_-]+)["\']')
RE_JS_GENKEY = re.compile(
    r'generateKeyPair(?:Sync)?\(\s*["\'](\w+)["\']\s*,\s*\{([^}]{0,220})\}', re.S,
)
RE_JS_MODULUS = re.compile(r'modulusLength\s*:\s*(\d+)')
RE_JS_CURVE = re.compile(r'namedCurve\s*:\s*["\']([^"\']+)["\']')
RE_JS_TLS_MIN = re.compile(r'DEFAULT_MIN_VERSION\s*=\s*["\'](TLSv1\.[0-3])["\']')
RE_JS_JWT_SIGN = re.compile(r'\bjwt\.(?:sign|verify)\([^)]*algorithm[s]?\s*:\s*\[?\s*["\']([A-Za-z0-9]+)["\']')


def _analizar_js_ts(texto: str, rel: str) -> list[Hallazgo]:
    out: list[Hallazgo] = []
    limpio = _quitar_comentarios_cstyle(texto)
    for m in RE_JS_GENKEY.finditer(limpio):
        linea_no = limpio[: m.start()].count("\n") + 1
        tipo = m.group(1).upper()
        opts = m.group(2)
        mapa = TIPOS_GENERATEKEYPAIR.get(tipo)
        if not mapa:
            continue
        fam, base, prop = mapa
        det: dict = {}
        nombre = f"{base} (Node)"
        if fam == "rsa":
            mb = RE_JS_MODULUS.search(opts)
            if mb:
                det["bits"] = int(mb.group(1))
                nombre = f"RSA-{det['bits']} (Node)"
        elif fam == "ecc":
            mc = RE_JS_CURVE.search(opts)
            if mc:
                det["curva"] = mc.group(1)
                nombre = f"ECDSA {mc.group(1)} (Node)"
        snippet = limpio.splitlines()[linea_no - 1].strip()[:160]
        out.append(Hallazgo(
            fuente=Fuente.CODIGO, archivo=rel, linea=linea_no,
            nombre=nombre, familia=fam, detalles=det, proposito=prop,
            snippet=snippet, confianza=0.95,
        ))

    for i, linea in enumerate(limpio.splitlines(), start=1):
        for m in RE_JS_HASH.finditer(linea):
            alg = m.group(1).lower().replace("-", "")
            if alg == "md5":
                fam, nom = "md5", "MD5 (Node crypto)"
            elif alg == "sha1":
                fam, nom = "sha1", "SHA-1 (Node crypto)"
            elif alg in ("sha256", "sha384", "sha512"):
                fam, nom = "sha2", f"SHA-{alg[3:]} (Node crypto)"
            elif alg.startswith("sha3"):
                fam, nom = "sha3", f"{alg.upper()} (Node crypto)"
            else:
                continue
            prop = Proposito.MAC if "Hmac" in m.group(0) else Proposito.HASH
            out.append(Hallazgo(
                fuente=Fuente.CODIGO, archivo=rel, linea=i,
                nombre=nom, familia=fam, detalles={}, proposito=prop,
                snippet=linea.strip()[:160], confianza=0.92,
            ))
        for m in RE_JS_TLS_MIN.finditer(linea):
            ver = m.group(1).replace("TLSv", "")
            out.append(Hallazgo(
                fuente=Fuente.CODIGO, archivo=rel, linea=i,
                nombre=f"Versión mínima TLS {ver} (Node)", familia="protocolo_tls",
                detalles={"version": ver}, proposito=Proposito.INTERCAMBIO_LLAVES,
                snippet=linea.strip()[:160], confianza=0.95,
            ))
        for m in RE_JS_JWT_SIGN.finditer(linea):
            alg = m.group(1)
            out.append(Hallazgo(
                fuente=Fuente.CODIGO, archivo=rel, linea=i,
                nombre=f"JWT (Node) — {alg}", familia="jwt",
                detalles={"alg": alg}, proposito=Proposito.FIRMA,
                snippet=linea.strip()[:160], confianza=0.92,
            ))
    return out


def _analizar_regex(texto: str, rel: str) -> list[Hallazgo]:
    out: list[Hallazgo] = []
    limpio = _quitar_comentarios_cstyle(texto)
    for i, linea in enumerate(limpio.splitlines(), start=1):
        if len(linea) > 400:
            linea = linea[:400]
        for regex, constructor in PATRONES_REGEX:
            for m in regex.finditer(linea):
                if constructor is None:
                    # casos especiales Java / Node
                    captura = m.group(1)
                    if "getInstance" in regex.pattern:
                        hallazgo = _mapear_java(captura)
                    elif "generateKeyPair" in regex.pattern:
                        mapa = TIPOS_GENERATEKEYPAIR.get(captura.upper())
                        hallazgo = ({"nombre": f"{mapa[1]} (Node)", "familia": mapa[0],
                                     "detalles": {}, "proposito": mapa[2]} if mapa else None)
                    else:  # createCipheriv
                        hallazgo = _mapear_node(captura)
                    if not hallazgo:
                        continue
                else:
                    hallazgo = dict(constructor(m))
                out.append(Hallazgo(
                    fuente=Fuente.CODIGO, archivo=rel, linea=i,
                    nombre=hallazgo["nombre"], familia=hallazgo["familia"],
                    detalles=hallazgo.get("detalles", {}),
                    proposito=hallazgo.get("proposito", Proposito.DESCONOCIDO),
                    snippet=linea.strip()[:160],
                    confianza=hallazgo.get("confianza", 0.75),
                ))
    return out


def detectar(raiz: Path, excluidos: set[str] | None = None) -> list[Hallazgo]:
    out: list[Hallazgo] = []
    for p in iterar_archivos(raiz, excluidos):
        if p.suffix.lower() not in SUFIJOS_CODIGO:
            continue
        texto = leer_texto(p)
        if not texto:
            continue
        rel = ruta_relativa(p, raiz)
        suf = p.suffix.lower()
        if suf == ".py":
            out.extend(_analizar_python(texto, rel))
        elif suf == ".go":
            out.extend(_analizar_go(texto, rel))
            out.extend(_analizar_regex(texto, rel))
        elif suf in (".js", ".ts", ".jsx", ".tsx"):
            out.extend(_analizar_js_ts(texto, rel))
            out.extend(_analizar_regex(texto, rel))
        else:
            out.extend(_analizar_regex(texto, rel))
    return out
