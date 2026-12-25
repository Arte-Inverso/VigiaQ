"""Detector 7 (VigiaQ v0.3) — auditoría de exposición pública, Docker y persistencia SSH.

Detecta configuraciones de alto riesgo aprovechadas en intrusiones automatizadas:
  - docker-compose: montaje de docker.sock, modo privileged, puertos de BD/caché expuestos.
  - Dockerfile: contenedores ejecutándose como root sin instrucción USER no-root.
  - sshd_config: PermitRootLogin yes, PasswordAuthentication yes.
"""
from __future__ import annotations

import re
from pathlib import Path

from ..models import Fuente, Hallazgo, Proposito
from .util import iterar_archivos, leer_texto, ruta_relativa

RE_COMPOSE_NAME = re.compile(r"^(?:docker-)?compose.*\.ya?ml$", re.I)
RE_DOCKER_SOCK = re.compile(r"/var/run/docker\.sock")
RE_PRIVILEGED = re.compile(r"^\s*privileged\s*:\s*true\b", re.I)
RE_PORT_SENSIBLE = re.compile(
    r'["\']?(?:0\.0\.0\.0:)?(5432|3306|27017|6379|9200|2375)\s*:\s*\d+["\']?'
)
RE_PORT_LOOPBACK = re.compile(r"127\.0\.0\.1:")
RE_SSH_ROOT = re.compile(r"^\s*PermitRootLogin\s+yes\b", re.I)
RE_SSH_PASS = re.compile(r"^\s*PasswordAuthentication\s+yes\b", re.I)
RE_DOCKER_USER = re.compile(r"^\s*USER\s+(\S+)", re.I)


def detectar(raiz: Path, excluidos: set[str] | None = None) -> list[Hallazgo]:
    out: list[Hallazgo] = []
    for p in iterar_archivos(raiz, excluidos):
        nombre = p.name
        nombre_l = nombre.lower()
        es_compose = bool(RE_COMPOSE_NAME.match(nombre))
        es_dockerfile = nombre_l == "dockerfile" or nombre_l.startswith("dockerfile.")
        es_sshd = nombre_l == "sshd_config" or "sshd" in nombre_l
        if not (es_compose or es_dockerfile or es_sshd):
            continue

        texto = leer_texto(p)
        if not texto:
            continue
        rel = ruta_relativa(p, raiz)

        if es_compose:
            for i, linea in enumerate(texto.splitlines(), start=1):
                limpia = linea.lstrip()
                if not limpia or limpia.startswith("#"):
                    continue
                if RE_DOCKER_SOCK.search(linea):
                    out.append(Hallazgo(
                        fuente=Fuente.CONFIGURACION, archivo=rel, linea=i,
                        nombre="Montaje de docker.sock en contenedor (riesgo de escalamiento a root)",
                        familia="exposicion_critica", detalles={"vector": "docker.sock"},
                        proposito=Proposito.DESCONOCIDO, snippet=limpia[:160], confianza=0.95,
                    ))
                if RE_PRIVILEGED.search(linea):
                    out.append(Hallazgo(
                        fuente=Fuente.CONFIGURACION, archivo=rel, linea=i,
                        nombre="Contenedor en modo privileged: true",
                        familia="exposicion_critica", detalles={"vector": "privileged"},
                        proposito=Proposito.DESCONOCIDO, snippet=limpia[:160], confianza=0.95,
                    ))
                m_port = RE_PORT_SENSIBLE.search(linea)
                if m_port and not RE_PORT_LOOPBACK.search(linea):
                    puerto = m_port.group(1)
                    out.append(Hallazgo(
                        fuente=Fuente.CONFIGURACION, archivo=rel, linea=i,
                        nombre=f"Puerto de servicio interno expuesto en 0.0.0.0 ({puerto})",
                        familia="exposicion_red", detalles={"puerto": puerto},
                        proposito=Proposito.DESCONOCIDO, snippet=limpia[:160], confianza=0.90,
                    ))

        elif es_dockerfile:
            ultimo_user = None
            ultima_linea_user = 1
            for i, linea in enumerate(texto.splitlines(), start=1):
                limpia = linea.lstrip()
                if not limpia or limpia.startswith("#"):
                    continue
                m_u = RE_DOCKER_USER.match(linea)
                if m_u:
                    ultimo_user = m_u.group(1).strip().lower()
                    ultima_linea_user = i
            if ultimo_user is None or ultimo_user in ("root", "0", "0:0"):
                out.append(Hallazgo(
                    fuente=Fuente.CONFIGURACION, archivo=rel, linea=ultima_linea_user,
                    nombre="Dockerfile ejecuta el contenedor como root (falta USER no-root)",
                    familia="exposicion_red", detalles={"user": ultimo_user or "root (implícito)"},
                    proposito=Proposito.DESCONOCIDO,
                    snippet=f"{nombre}: USER {ultimo_user or 'no definido'}", confianza=0.85,
                ))

        elif es_sshd:
            for i, linea in enumerate(texto.splitlines(), start=1):
                limpia = linea.lstrip()
                if not limpia or limpia.startswith("#"):
                    continue
                if RE_SSH_ROOT.match(linea):
                    out.append(Hallazgo(
                        fuente=Fuente.CONFIGURACION, archivo=rel, linea=i,
                        nombre="SSH permite acceso directo de root (PermitRootLogin yes)",
                        familia="exposicion_critica", detalles={"sshd": "PermitRootLogin"},
                        proposito=Proposito.DESCONOCIDO, snippet=limpia[:160], confianza=0.95,
                    ))
                if RE_SSH_PASS.match(linea):
                    out.append(Hallazgo(
                        fuente=Fuente.CONFIGURACION, archivo=rel, linea=i,
                        nombre="SSH permite autenticación por contraseña (PasswordAuthentication yes)",
                        familia="exposicion_red", detalles={"sshd": "PasswordAuthentication"},
                        proposito=Proposito.DESCONOCIDO, snippet=limpia[:160], confianza=0.90,
                    ))
    return out
