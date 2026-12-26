# Informe CBOM — VigiaQ

Ruta escaneada: `.` · fecha: 2026-12-26 · VigiaQ v0.6.1 (CycloneDX 1.6)

| Nivel | Cantidad |
|---|---|
| Crítico | 8 |
| Alto | 13 |
| Medio | 7 |
| Bajo | 7 |
| Resistente | 4 |

**Expuestos a HNDL:** 3 · **Post-cuánticos detectados:** 1 · **Combinaciones tóxicas:** 1

## Combinaciones tóxicas detectadas (1)

- **[Crítico] TOX-CRYPTO-01 — Deuda criptográfica crítica acumulada (protocolo TLS obsoleto + algoritmos rotos)**
  - El proyecto combina protocolos TLS 1.0/1.1 obsoletos con primitivas rotas clásicamente (MD5/SHA-1/3DES/RC4 o almacenamiento sin cifrar).
  - *Acción:* Retirar TLS 1.0/1.1 y algoritmos rotos de inmediato aplicando los parches en parches_sugeridos.md.

## Mapa de activos y correlación (Grafo CBOM)

```mermaid
flowchart LR
  n1["cbom_scanner/detectors/live_tls.py (MEDIO, 1)"]
  n2["cbom_scanner/detectors/live_web.py (MEDIO, 1)"]
  n3["ejemplo_proyecto/app/api_client.js (ALTO, 2)"]
  n4["ejemplo_proyecto/app/crypto_utils.py (CRITICO, 5)"]
  n5["ejemplo_proyecto/service/OrderService.java (CRITICO, 3)"]
  n6["make_example_project.py (CRITICO, 3)"]
  n7["web_app.py (OK, 2)"]
  n8["ejemplo_proyecto/go.mod (BAJO, 1)"]
  n9["ejemplo_proyecto/package.json (BAJO, 2)"]
  n10["ejemplo_proyecto/pom.xml (BAJO, 1)"]
  n11["ejemplo_proyecto/requirements.txt (BAJO, 3)"]
  n12["cbom_scanner/detectors/shadow_ai.py (CRITICO, 2)"]
  n13["ejemplo_proyecto/certs/api_ec.pem (ALTO, 1)"]
  n14["ejemplo_proyecto/certs/legacy_1024.key (CRITICO, 1)"]
  n15["ejemplo_proyecto/certs/servidor.crt (ALTO, 1)"]
  n16["ejemplo_proyecto/certs/servidor.key (ALTO, 1)"]
  n17["ejemplo_proyecto/config/nginx.conf (CRITICO, 2)"]
  n18["ejemplo_proyecto/config/sshd_config (CRITICO, 4)"]
  n19["ejemplo_proyecto/infra/main.tf (ALTO, 2)"]
  n20["ejemplo_proyecto/k8s/ingress.yaml (MEDIO, 1)"]
  n1 -->|"usa_dependencia"| n11
  n2 -->|"usa_dependencia"| n11
  n3 -->|"usa_dependencia"| n9
  n4 -->|"usa_dependencia"| n11
  n5 -->|"usa_dependencia"| n10
  n6 -->|"usa_dependencia"| n11
  n7 -->|"usa_dependencia"| n11
  n1 -->|"familia:protocolo_tls"| n17
  n1 -->|"familia:protocolo_tls"| n20
  n2 -->|"familia:protocolo_tls"| n17
  n2 -->|"familia:protocolo_tls"| n20
  n4 -->|"familia:rsa"| n14
  n4 -->|"familia:rsa"| n15
  n4 -->|"familia:rsa"| n16
  n4 -->|"familia:rsa"| n18
  n4 -->|"familia:rsa"| n19
  n5 -->|"familia:rsa"| n14
  n5 -->|"familia:rsa"| n15
  n5 -->|"familia:rsa"| n16
  n5 -->|"familia:rsa"| n18
  n5 -->|"familia:rsa"| n19
  n6 -->|"familia:ecc"| n13
  n6 -->|"familia:rsa"| n14
  n6 -->|"familia:rsa"| n15
  n6 -->|"familia:rsa"| n16
  n6 -->|"familia:ecc"| n18
  n6 -->|"familia:ecc"| n19
```

## Lo primero que hay que decidir

1. [HNDL] Reemplazar por ML-KEM (FIPS 203) o híbrido PQ/T; descartar grupos finitos y variantes con SHA-1. Datos protegidos hoy pueden descifrarse en el futuro ('harvest now, decrypt later').
2. RSA-1024 está por debajo del mínimo actual (2048). Retirar de inmediato.
3. Restringir el servidor LLM/BD vectorial (Ollama, Qdrant, Milvus) a 127.0.0.1 o red privada y exigir autenticación detrás de un proxy HTTPS.
4. Reemplazar por SHA-256/SHA-384 (o SHA-3) en todos los usos; prohibir usos nuevos.
5. Desactivar TLS 1.0/1.1: sin autenticación moderna y con suites rotas. Mínimo TLS 1.2.

## Prioridades

| Nivel | Activo | Ubicación | Propósito | Plazo |
|---|---|---|---|---|
| Crítico | Kex SSH débil (diffie-hellman-group14-sha1) | `ejemplo_proyecto/config/sshd_config:5` | Intercambio de llaves | inmediato |
| Crítico | RSA-1024 | `make_example_project.py:59` | Firma | inmediato |
| Crítico | Llave privada RSA-1024 | `ejemplo_proyecto/certs/legacy_1024.key:1` | — | inmediato |
| Crítico | Servidor Ollama escuchando en todas las interfaces (OLLAMA_HOST=0.0.0.0) | `cbom_scanner/detectors/shadow_ai.py:7` | — | inmediato |
| Crítico | Servidor Ollama escuchando en todas las interfaces (OLLAMA_HOST=0.0.0.0) | `cbom_scanner/detectors/shadow_ai.py:96` | — | inmediato |
| Crítico | MD5 (hashlib) | `ejemplo_proyecto/app/crypto_utils.py:20` | Hash | inmediato |
| Crítico | Protocolo TLS 1.0 (nginx) | `ejemplo_proyecto/config/nginx.conf:6` | — | inmediato |
| Crítico | MD5 | `ejemplo_proyecto/service/OrderService.java:23` | Hash | inmediato |
| Alto | Certificado ECDSA-256 (firma sha256) | `ejemplo_proyecto/certs/api_ec.pem:1` | Firma | antes de 2030 (deprecación NIST IR 8547) |
| Alto | Certificado RSA-2048 (firma sha256) | `ejemplo_proyecto/certs/servidor.crt:1` | Firma | antes de 2030 (deprecación NIST IR 8547) |
| Alto | JWT (Node) — RS256 | `ejemplo_proyecto/app/api_client.js:12` | Firma | antes de 2030 (deprecación NIST IR 8547) |
| Alto | RSA-2048 | `ejemplo_proyecto/app/crypto_utils.py:24` | Firma | antes de 2030 (deprecación NIST IR 8547) |
| Alto | JWT (firma) — RS256 | `ejemplo_proyecto/app/crypto_utils.py:28` | Firma | antes de 2030 (deprecación NIST IR 8547) |
| Alto | Llave de host SSH (ssh_host_rsa_key) | `ejemplo_proyecto/config/sshd_config:3` | Firma | antes de 2030 (deprecación NIST IR 8547) |
| Alto | Llave de host SSH (ssh_host_ed25519_key) | `ejemplo_proyecto/config/sshd_config:4` | Firma | antes de 2030 (deprecación NIST IR 8547) |
| Alto | RSA-2048 | `make_example_project.py:53` | Firma | antes de 2030 (deprecación NIST IR 8547) |
| Alto | ECDSA P-256 | `make_example_project.py:64` | Firma | antes de 2030 (deprecación NIST IR 8547) |
| Alto | Llave privada RSA-2048 | `ejemplo_proyecto/certs/servidor.key:1` | — | antes de 2030 (deprecación NIST IR 8547) |
| Alto | Llave KMS RSA_3072 | `ejemplo_proyecto/infra/main.tf:4` | — | antes de 2030 (deprecación NIST IR 8547) |
| Alto | Llave KMS ECC_NIST_P256 | `ejemplo_proyecto/infra/main.tf:10` | — | antes de 2030 (deprecación NIST IR 8547) |
| Alto | RSA | `ejemplo_proyecto/service/OrderService.java:17` | — | antes de 2030 (deprecación NIST IR 8547) |
| Medio | AES-128-CBC | `ejemplo_proyecto/app/api_client.js:7` | Cifrado | ventana 2027–2030 |
| Medio | AES-GCM | `ejemplo_proyecto/app/crypto_utils.py:15` | Cifrado | ventana 2027–2030 |
| Medio | AES-CBC | `ejemplo_proyecto/service/OrderService.java:11` | Cifrado | ventana 2027–2030 |
| Medio | Contexto TLS (por defecto) | `cbom_scanner/detectors/live_tls.py:67` | — | ventana 2027–2030 |

## Crítico (8)

- **Kex SSH débil (diffie-hellman-group14-sha1)** — `ejemplo_proyecto/config/sshd_config:5` *(HNDL)*
  - [HNDL] Reemplazar por ML-KEM (FIPS 203) o híbrido PQ/T; descartar grupos finitos y variantes con SHA-1. Datos protegidos hoy pueden descifrarse en el futuro ('harvest now, decrypt later').
- **RSA-1024** — `make_example_project.py:59`
  - RSA-1024 está por debajo del mínimo actual (2048). Retirar de inmediato.
- **Llave privada RSA-1024** — `ejemplo_proyecto/certs/legacy_1024.key:1`
  - RSA-1024 está por debajo del mínimo actual (2048). Retirar de inmediato.
- **Servidor Ollama escuchando en todas las interfaces (OLLAMA_HOST=0.0.0.0)** — `cbom_scanner/detectors/shadow_ai.py:7`
  - Restringir el servidor LLM/BD vectorial (Ollama, Qdrant, Milvus) a 127.0.0.1 o red privada y exigir autenticación detrás de un proxy HTTPS.
- **Servidor Ollama escuchando en todas las interfaces (OLLAMA_HOST=0.0.0.0)** — `cbom_scanner/detectors/shadow_ai.py:96`
  - Restringir el servidor LLM/BD vectorial (Ollama, Qdrant, Milvus) a 127.0.0.1 o red privada y exigir autenticación detrás de un proxy HTTPS.
- **MD5 (hashlib)** — `ejemplo_proyecto/app/crypto_utils.py:20`
  - Reemplazar por SHA-256/SHA-384 (o SHA-3) en todos los usos; prohibir usos nuevos.
- **Protocolo TLS 1.0 (nginx)** — `ejemplo_proyecto/config/nginx.conf:6`
  - Desactivar TLS 1.0/1.1: sin autenticación moderna y con suites rotas. Mínimo TLS 1.2.
- **MD5** — `ejemplo_proyecto/service/OrderService.java:23`
  - Reemplazar por SHA-256/SHA-384 (o SHA-3) en todos los usos; prohibir usos nuevos.

## Alto (13)

- **Certificado ECDSA-256 (firma sha256)** — `ejemplo_proyecto/certs/api_ec.pem:1` *(HNDL)*
  - [HNDL] Reemplazo obligatorio: ECDSA → ML-DSA (FIPS 204); ECDH/X25519 → ML-KEM (FIPS 203) o híbrido X25519MLKEM768 en TLS. Priorizar según exposición HNDL y plazos NIST (2030/2035). Datos protegidos hoy pueden descifrarse en el futuro ('harvest now, decrypt later').
- **Certificado RSA-2048 (firma sha256)** — `ejemplo_proyecto/certs/servidor.crt:1` *(HNDL)*
  - [HNDL] Reemplazo obligatorio: firmas → ML-DSA (FIPS 204); intercambio de llaves → ML-KEM (FIPS 203) o modo híbrido X25519MLKEM768 (RFC 10024). Inventario completo antes de planificar la migración. Datos protegidos hoy pueden descifrarse en el futuro ('harvest now, decrypt later').
- **JWT (Node) — RS256** — `ejemplo_proyecto/app/api_client.js:12`
  - JWT con RSA: migrar la firma a ML-DSA o a un esquema híbrido cuando el ecosistema lo soporte.
- **RSA-2048** — `ejemplo_proyecto/app/crypto_utils.py:24`
  - Reemplazo obligatorio: firmas → ML-DSA (FIPS 204); intercambio de llaves → ML-KEM (FIPS 203) o modo híbrido X25519MLKEM768 (RFC 10024). Inventario completo antes de planificar la migración.
- **JWT (firma) — RS256** — `ejemplo_proyecto/app/crypto_utils.py:28`
  - JWT con RSA: migrar la firma a ML-DSA o a un esquema híbrido cuando el ecosistema lo soporte.
- **Llave de host SSH (ssh_host_rsa_key)** — `ejemplo_proyecto/config/sshd_config:3`
  - Reemplazo obligatorio: firmas → ML-DSA (FIPS 204); intercambio de llaves → ML-KEM (FIPS 203) o modo híbrido X25519MLKEM768 (RFC 10024). Inventario completo antes de planificar la migración.
- **Llave de host SSH (ssh_host_ed25519_key)** — `ejemplo_proyecto/config/sshd_config:4`
  - Reemplazo obligatorio: ECDSA → ML-DSA (FIPS 204); ECDH/X25519 → ML-KEM (FIPS 203) o híbrido X25519MLKEM768 en TLS. Priorizar según exposición HNDL y plazos NIST (2030/2035).
- **RSA-2048** — `make_example_project.py:53`
  - Reemplazo obligatorio: firmas → ML-DSA (FIPS 204); intercambio de llaves → ML-KEM (FIPS 203) o modo híbrido X25519MLKEM768 (RFC 10024). Inventario completo antes de planificar la migración.
- **ECDSA P-256** — `make_example_project.py:64`
  - Reemplazo obligatorio: ECDSA → ML-DSA (FIPS 204); ECDH/X25519 → ML-KEM (FIPS 203) o híbrido X25519MLKEM768 en TLS. Priorizar según exposición HNDL y plazos NIST (2030/2035).
- **Llave privada RSA-2048** — `ejemplo_proyecto/certs/servidor.key:1`
  - Reemplazo obligatorio: firmas → ML-DSA (FIPS 204); intercambio de llaves → ML-KEM (FIPS 203) o modo híbrido X25519MLKEM768 (RFC 10024). Inventario completo antes de planificar la migración.
- **Llave KMS RSA_3072** — `ejemplo_proyecto/infra/main.tf:4`
  - Reemplazo obligatorio: firmas → ML-DSA (FIPS 204); intercambio de llaves → ML-KEM (FIPS 203) o modo híbrido X25519MLKEM768 (RFC 10024). Inventario completo antes de planificar la migración.
- **Llave KMS ECC_NIST_P256** — `ejemplo_proyecto/infra/main.tf:10`
  - Reemplazo obligatorio: ECDSA → ML-DSA (FIPS 204); ECDH/X25519 → ML-KEM (FIPS 203) o híbrido X25519MLKEM768 en TLS. Priorizar según exposición HNDL y plazos NIST (2030/2035).
- **RSA** — `ejemplo_proyecto/service/OrderService.java:17`
  - Reemplazo obligatorio: firmas → ML-DSA (FIPS 204); intercambio de llaves → ML-KEM (FIPS 203) o modo híbrido X25519MLKEM768 (RFC 10024). Inventario completo antes de planificar la migración.

## Medio (7)

- **AES-128-CBC** — `ejemplo_proyecto/app/api_client.js:7`
  - Grover reduce AES-128 a ~64 bits efectivos. Migrar a AES-256.
- **AES-GCM** — `ejemplo_proyecto/app/crypto_utils.py:15`
  - Tamaño de clave AES no determinable en análisis estático: verificar que sea 256 bits (Grover reduce la seguridad efectiva a la mitad).
- **AES-CBC** — `ejemplo_proyecto/service/OrderService.java:11`
  - Tamaño de clave AES no determinable en análisis estático: verificar que sea 256 bits (Grover reduce la seguridad efectiva a la mitad).
- **Contexto TLS (por defecto)** — `cbom_scanner/detectors/live_tls.py:67`
  - TLS 1.2 es funcional pero transitorio: planificar 1.3 y el intercambio híbrido X25519MLKEM768.
- **Contexto TLS (por defecto)** — `cbom_scanner/detectors/live_web.py:140`
  - TLS 1.2 es funcional pero transitorio: planificar 1.3 y el intercambio híbrido X25519MLKEM768.
- **Cipher suites TLS (lista de configuración)** — `ejemplo_proyecto/config/nginx.conf:7`
  - TLS 1.2 es funcional pero transitorio: planificar 1.3 y el intercambio híbrido X25519MLKEM768.
- **Endpoint TLS en Kubernetes (secret: tienda-tls-cert)** — `ejemplo_proyecto/k8s/ingress.yaml:9`
  - TLS 1.2 es funcional pero transitorio: planificar 1.3 y el intercambio híbrido X25519MLKEM768.

## Bajo (7)

- **Go x/crypto v0.31.0** — `ejemplo_proyecto/go.mod`
  - Librería criptográfica detectada: documentar versión y usos en el CBOM; vigilar avisos de seguridad.
- **jsonwebtoken (JWT) ^9.0.2** — `ejemplo_proyecto/package.json`
  - Librería criptográfica detectada: documentar versión y usos en el CBOM; vigilar avisos de seguridad.
- **node-forge ^1.3.1** — `ejemplo_proyecto/package.json`
  - Librería criptográfica detectada: documentar versión y usos en el CBOM; vigilar avisos de seguridad.
- **BouncyCastle (prov)** — `ejemplo_proyecto/pom.xml`
  - Librería criptográfica detectada: documentar versión y usos en el CBOM; vigilar avisos de seguridad.
- **Cryptography (pyca) — binding OpenSSL 44.0.3** — `ejemplo_proyecto/requirements.txt`
  - Librería criptográfica detectada: documentar versión y usos en el CBOM; vigilar avisos de seguridad.
- **PyJWT 2.9.0** — `ejemplo_proyecto/requirements.txt`
  - Librería criptográfica detectada: documentar versión y usos en el CBOM; vigilar avisos de seguridad.
- **PyCryptodome 3.21.0** — `ejemplo_proyecto/requirements.txt`
  - Librería criptográfica detectada: documentar versión y usos en el CBOM; vigilar avisos de seguridad.

## Resistente (4)

- **SHA-256 (hashlib)** — `ejemplo_proyecto/app/crypto_utils.py:36`
  - SHA-2/256+ es resistente a cuántico para colisiones prácticas. Mantener y documentar en el CBOM.
- **Kex SSH híbrido post-cuántico (mlkem768x25519-sha256)** — `ejemplo_proyecto/config/sshd_config:5`
  - SSH con kex híbrido ML-KEM: mantener y documentar (protección HNDL activa).
- **HMAC (hmac)** — `web_app.py:136`
  - HMAC-SHA-256/512 es resistente. Mantener.
- **HMAC (hmac)** — `web_app.py:143`
  - HMAC-SHA-256/512 es resistente. Mantener.

## Marco de referencia

NIST IR 8547 (publicación final, 27 oct. 2026): RSA/ECC/DH deprecados para nuevos sistemas después de 2030 y prohibidos después de 2035. Reemplazos NIST: ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205); híbrido TLS 1.3: X25519MLKEM768 (`0x11EC`, IETF RFC 10024).

## Alcance y limitaciones (v0.6.1)

- **Cubre:** certificados/llaves (PEM/PKCS#8/PKCS#12/JKS), configuraciones (nginx, sshd, JWT, Terraform, K8s), código (Python AST; Go y JS/TS estructurales; Java), dependencias, secretos/credenciales (enmascarados), exposición Docker/SSH e inspección TLS en vivo (`--url`).
- **Capacidades v0.3:** delta de migración, modo CI, enlace CBOM↔SBOM y triaje LLM.
- **Limitaciones actuales:** no cubre imágenes de contenedor, análisis dinámico interno, cifrado de bases de datos ni APIs directas de nube.

La salida máquina-legible es `bom.json` (CycloneDX 1.6).
