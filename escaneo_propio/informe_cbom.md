# Informe CBOM — VigiaQ

Ruta escaneada: `C:\computacion cuantica\consecion\EMERTECH\z\cbom-scanner-prototipo` · fecha: 2026-12-25 · VigiaQ v0.2.0 (CycloneDX 1.6)

| Nivel | Cantidad |
|---|---|
| Crítico | 1 |
| Alto | 2 |

**Expuestos a HNDL:** 0 · **Post-cuánticos detectados:** 0

## Lo primero que hay que decidir

1. RSA-1024 está por debajo del mínimo actual (2048). Retirar de inmediato.
2. Reemplazo obligatorio: firmas → ML-DSA (FIPS 204); intercambio de llaves → ML-KEM (FIPS 203) o modo híbrido X25519MLKEM768 (RFC 10024). Inventario completo antes de planificar la migración.
3. Reemplazo obligatorio: ECDSA → ML-DSA (FIPS 204); ECDH/X25519 → ML-KEM (FIPS 203) o híbrido X25519MLKEM768 en TLS. Priorizar según exposición HNDL y plazos NIST (2030/2035).

## Prioridades

| Nivel | Activo | Ubicación | Propósito | Plazo |
|---|---|---|---|---|
| Crítico | RSA-1024 | `make_example_project.py:59` | Firma | inmediato |
| Alto | RSA-2048 | `make_example_project.py:53` | Firma | antes de 2030 (deprecación NIST IR 8547) |
| Alto | ECDSA P-256 | `make_example_project.py:64` | Firma | antes de 2030 (deprecación NIST IR 8547) |

## Crítico (1)

- **RSA-1024** — `make_example_project.py:59`
  - RSA-1024 está por debajo del mínimo actual (2048). Retirar de inmediato.

## Alto (2)

- **RSA-2048** — `make_example_project.py:53`
  - Reemplazo obligatorio: firmas → ML-DSA (FIPS 204); intercambio de llaves → ML-KEM (FIPS 203) o modo híbrido X25519MLKEM768 (RFC 10024). Inventario completo antes de planificar la migración.
- **ECDSA P-256** — `make_example_project.py:64`
  - Reemplazo obligatorio: ECDSA → ML-DSA (FIPS 204); ECDH/X25519 → ML-KEM (FIPS 203) o híbrido X25519MLKEM768 en TLS. Priorizar según exposición HNDL y plazos NIST (2030/2035).

## Marco de referencia

NIST IR 8547 (publicación final, 27 oct. 2026): RSA/ECC/DH deprecados para nuevos sistemas después de 2030 y prohibidos después de 2035. Reemplazos NIST: ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205); híbrido TLS 1.3: X25519MLKEM768 (`0x11EC`, IETF RFC 10024).

## Alcance y limitaciones (v0.2.0)

Cubre certificados/llaves (PEM/PKCS8/PKCS12/JKS), configuraciones (nginx, sshd, JWT, Terraform, K8s), código (Python AST; Go y JS/TS estructurales; resto por patrones) y dependencias. Soporta delta de migración, modo CI, enlace CBOM↔SBOM y triaje LLM. La salida máquina-legible es `bom.json`.
