"""Utilidades comunes: recorrido de archivos y lectura segura."""
from __future__ import annotations

from pathlib import Path

DIRS_EXCLUIDOS_DEFECTO = {
    ".git", "node_modules", "venv", ".venv", "env", "dist", "build", "target",
    "__pycache__", ".idea", ".vscode", "cbom_out", "vendor",
}

EXTENSIONES_CERT = {
    ".pem", ".crt", ".cer", ".cert", ".key", ".p12", ".pfx", ".p8",
    ".jks", ".keystore",
}


def ruta_relativa(p: Path, raiz: Path) -> str:
    """Devuelve la ruta relativa normalizada con '/' (compatible con Windows y POSIX)."""
    rel = p.relative_to(raiz) if p.is_relative_to(raiz) else p
    return rel.as_posix()


def iterar_archivos(raiz: Path, excluidos: set[str] | None = None):
    """Itera archivos bajo `raiz`, excluyendo directorios de build/vcs."""
    excluidos = set(excluidos or set()) | DIRS_EXCLUIDOS_DEFECTO
    if raiz.is_file():
        yield raiz
        return
    for p in sorted(raiz.rglob("*")):
        if not p.is_file():
            continue
        partes = p.relative_to(raiz).parts[:-1]
        if any(part in excluidos for part in partes):
            continue
        yield p


def leer_texto(p: Path) -> str:
    try:
        return p.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def leer_bytes(p: Path) -> bytes:
    try:
        return p.read_bytes()
    except OSError:
        return b""
