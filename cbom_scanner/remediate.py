"""Generador de parches de auto-remediación defensiva (VigiaQ v0.3 · Sprint 4).

Produce sugerencias concretas en formato diff (`antes` → `despues`) para
acelerar la corrección en Pull Requests y pipelines CI/CD.
"""
from __future__ import annotations

import re

from .models import Hallazgo


def _parche_para(h: Hallazgo) -> dict | None:
    fam = h.familia
    snip = h.snippet or ""
    det = h.detalles or {}

    if fam == "md5":
        if "hashlib.md5" in snip:
            despues = snip.replace("hashlib.md5", "hashlib.sha256")
        elif "MD5" in snip:
            despues = snip.replace("MD5", "SHA-256")
        elif "md5" in snip:
            despues = snip.replace("md5", "sha256")
        else:
            despues = "# Reemplazar MD5 por SHA-256 / SHA-3"
        return {
            "titulo": "Reemplazar MD5 por SHA-256",
            "antes": snip or "MD5",
            "despues": despues,
            "justificacion": "MD5 tiene colisiones prácticas desde 2004; migrar a SHA-256 (resistente a Grover).",
        }

    if fam == "sha1":
        despues = re.sub(r"sha[-_]?1", "sha256", snip, flags=re.I) if snip else "# Reemplazar SHA-1 por SHA-256"
        return {
            "titulo": "Reemplazar SHA-1 por SHA-256",
            "antes": snip or "SHA-1",
            "despues": despues,
            "justificacion": "SHA-1 está roto clásicamente (SHAttered); migrar a SHA-256/SHA-384.",
        }

    if fam == "protocolo_tls" and str(det.get("version") or "") in ("1.0", "1.1"):
        if "ssl_protocols" in snip.lower():
            return {
                "titulo": "Subir nginx a TLS 1.3 con híbrido PQ/T X25519MLKEM768",
                "antes": snip,
                "despues": "ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;",
                "justificacion": "TLS 1.0/1.1 son obsoletos; TLS 1.3 + X25519MLKEM768 (RFC 10024) protege contra HNDL.",
            }
        if "ELBSecurityPolicy" in snip or "ssl_policy" in snip or "security_policy" in snip:
            return {
                "titulo": "Actualizar política TLS Terraform a TLS 1.3",
                "antes": snip,
                "despues": 'ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"',
                "justificacion": "Eliminar políticas TLS 1.0/1.1 en balanceadores y API Gateways.",
            }

    if fam == "dh" and "ssh" in h.nombre.lower():
        return {
            "titulo": "Endurecer KexAlgorithms SSH con híbrido post-cuántico",
            "antes": snip or "KexAlgorithms diffie-hellman-group14-sha1",
            "despues": "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256",
            "justificacion": "Elimina DH con SHA-1 y activa protección HNDL híbrida en OpenSSH.",
        }

    if fam == "sin_cifrar":
        return {
            "titulo": "Activar cifrado en reposo en Terraform",
            "antes": snip or "storage_encrypted = false",
            "despues": "storage_encrypted = true\nkms_key_id        = aws_kms_key.prod.arn",
            "justificacion": "Todo volumen o base de datos en nube debe estar cifrado en reposo con KMS.",
        }

    if fam == "secreto_expuesto":
        return {
            "titulo": "Extraer secreto a gestor de secretos y rotar credencial",
            "antes": snip,
            "despues": "# 1) Rotar/revocar inmediatamente la credencial\n# 2) Leer desde variable de entorno o Vault/Secrets Manager",
            "justificacion": "Los agentes ofensivos retienen memoria de credenciales leídas en archivos de configuración.",
        }

    if fam == "exposicion_critica":
        if det.get("vector") == "docker.sock":
            return {
                "titulo": "Eliminar montaje de docker.sock",
                "antes": snip,
                "despues": "# Eliminar montaje de /var/run/docker.sock (o aislar tras un socket-proxy de solo lectura)",
                "justificacion": "Montar docker.sock equivale a otorgar privilegios root del host al contenedor.",
            }
        if det.get("vector") == "privileged":
            return {
                "titulo": "Desactivar modo privileged en Docker",
                "antes": snip,
                "despues": "privileged: false\ncap_drop:\n  - ALL",
                "justificacion": "Principio de mínimo privilegio en contenedores.",
            }
        if det.get("sshd") == "PermitRootLogin":
            return {
                "titulo": "Desactivar acceso SSH directo de root",
                "antes": snip,
                "despues": "PermitRootLogin no",
                "justificacion": "Reduce el riesgo de compromiso total y persistencia SSH.",
            }

    if fam == "exposicion_red":
        if det.get("puerto"):
            p = det["puerto"]
            return {
                "titulo": f"Restringir puerto interno {p} a loopback o red privada",
                "antes": snip,
                "despues": f'- "127.0.0.1:{p}:{p}"  # O eliminar ports y usar red interna Docker',
                "justificacion": "Bases de datos y cachés nunca deben exponerse en 0.0.0.0.",
            }
        if det.get("user"):
            return {
                "titulo": "Agregar usuario no-root en Dockerfile",
                "antes": "# Sin instrucción USER no-root",
                "despues": "RUN useradd -m -u 1000 appuser\nUSER appuser",
                "justificacion": "Limita el impacto ante una ejecución remota de código dentro del contenedor.",
            }
        if det.get("sshd") == "PasswordAuthentication":
            return {
                "titulo": "Desactivar autenticación SSH por contraseña",
                "antes": snip,
                "despues": "PasswordAuthentication no\nPubkeyAuthentication yes",
                "justificacion": "Frena ataques automatizados de fuerza bruta y credential stuffing.",
            }

    if fam == "shadow_ai_expuesto":
        if det.get("config") == "OLLAMA_HOST":
            return {
                "titulo": "Restringir Ollama a interfaz local (127.0.0.1)",
                "antes": snip,
                "despues": "OLLAMA_HOST=127.0.0.1:11434",
                "justificacion": "Evita exponer inferencia LLM corporativa sin autenticación a internet (Shadow AI).",
            }
        if det.get("puerto"):
            p = det["puerto"]
            return {
                "titulo": f"Aislar puerto Shadow AI ({det.get('servicio_ai', p)}) a 127.0.0.1",
                "antes": snip,
                "despues": f'- "127.0.0.1:{p}:{p}"  # O eliminar ports y usar red interna + proxy autenticado',
                "justificacion": "Servidores LLM y bases de datos vectoriales no deben publicarse en 0.0.0.0.",
            }

    if fam == "shadow_ai_config":
        if det.get("protocolo") == "http":
            return {
                "titulo": "Cifrar conexión a base de datos vectorial con HTTPS + API key",
                "antes": snip,
                "despues": snip.replace("http://", "https://") + "  # Añadir api_key desde variable de entorno",
                "justificacion": "Evita transmisión en claro de embeddings y documentos corporativos.",
            }
        if det.get("mcp_url"):
            return {
                "titulo": "Exigir TLS (https://) en servidor MCP remoto",
                "antes": snip,
                "despues": snip.replace("http://", "https://"),
                "justificacion": "El tráfico MCP entre agentes y herramientas debe viajar cifrado bajo TLS 1.3.",
            }

    return None


def generar_parches(hallazgos: list[Hallazgo]) -> list[dict]:
    """Devuelve lista ordenada de parches deterministas sugeridos para los hallazgos."""
    parches: list[dict] = []
    vistos: set[tuple[str, int, str]] = set()
    for h in hallazgos:
        if h.riesgo not in ("CRITICO", "ALTO", "MEDIO"):
            continue
        p = _parche_para(h)
        if not p:
            continue
        clave = (h.archivo, h.linea, p["titulo"])
        if clave in vistos:
            continue
        vistos.add(clave)
        parches.append({
            "riesgo": h.riesgo,
            "archivo": h.archivo,
            "linea": h.linea,
            "ubicacion": h.ubicacion,
            **p,
        })
    return parches


def renderizar_parches_md(parches: list[dict], nombre_proyecto: str) -> str:
    """Formatea los parches sugeridos en Markdown con bloques `diff` listos para PR."""
    lineas = [
        f"# Parches de Auto-Remediación Sugeridos — {nombre_proyecto}",
        "",
        f"Total de parches deterministas generados por **VigiaQ**: **{len(parches)}**",
        "",
    ]
    if not parches:
        lineas.append("No se requieren parches automáticos inmediatos para los hallazgos actuales.")
        return "\n".join(lineas) + "\n"

    for i, p in enumerate(parches, 1):
        lineas += [
            f"## {i}. [{p['riesgo']}] {p['titulo']} — `{p['ubicacion']}`",
            "",
            f"{p['justificacion']}",
            "",
            "```diff",
        ]
        for ln in str(p["antes"]).splitlines():
            lineas.append(f"- {ln}")
        for ln in str(p["despues"]).splitlines():
            lineas.append(f"+ {ln}")
        lineas += ["```", ""]
    return "\n".join(lineas)
