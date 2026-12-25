# VigiaQ v0.2.0 — Documento Técnico de Funcionalidad, Arquitectura y Programación

**Producto:** VigiaQ (Escáner CBOM Post-Cuántico y Cripto-Agilidad)  
**Versión:** `0.2.0`  
**Repositorio:** https://github.com/Arte-Inverso/VigiaQ  
**Estándares de referencia:** CycloneDX 1.6 (`cryptoProperties`), NIST IR 8547 (publicación final, 27 oct. 2026), NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), IETF RFC 10024 (`X25519MLKEM768`, IANA `0x11EC`).

---

## 1. Resumen Ejecutivo: De Prototipo v0.1 a Plataforma Operativa v0.2

Partiendo del prototipo inicial (`cbom-scanner-prototipo v0.1`), se realizó una auditoría de código, corrección de errores estructurales, expansión funcional hacia **VigiaQ v0.2.0**, endurecimiento de seguridad de acceso, integración continua en GitHub Actions y despliegue productivo en **Docker sobre Contabo**.

| Dimensión | Estado inicial (v0.1) | Estado actual (VigiaQ v0.2.0) |
|---|---|---|
| **Superficies de escaneo** | 4 detectores estáticos básicos | 5 detectores (añade **TLS en vivo** con detección real de `X25519MLKEM768` + Terraform profundo + Go/JS/TS estructurales) |
| **Triaje con IA** | Solo exportación JSONL manual | **Cliente LLM embebido** sin dependencias externas (OpenAI/Ollama/Gemini) + carga offline `--aplicar-triaje` |
| **Gobierno continuo** | Escaneos aislados | **Delta de migración** (`delta_cbom.json`), **modo CI** (`exit 2` ante regresiones) y **enlace CBOM↔SBOM** |
| **Acceso y operación** | Solo CLI local | **CLI + Interfaz Web + API REST** en Docker (puerto `8095` en Contabo) |
| **Seguridad de acceso** | Sin autenticación | **`scrypt` + cookie firmada `HMAC-SHA256` (`HttpOnly`, `SameSite=Strict`) + Bearer token + rate limit** |
| **Calidad** | Sin tests automatizados | **13 pruebas unitarias e integración** + **GitHub Actions CI** en cada push/PR |

---

## 2. Arquitectura del Sistema

VigiaQ sigue una arquitectura modular por tubería (*pipeline*) desacoplada de la interfaz de entrada (CLI o Web/API), lo que garantiza que cualquier escaneo —local, CI, ZIP, GitHub o TLS en vivo— pase exactamente por el mismo motor de triaje, riesgo y validación estricta CycloneDX 1.6.

```mermaid
flowchart TD
    subgraph Entradas["Capa de Entrada y Operación"]
        CLI["CLI: run_scanner.py"]
        WEB["Web + API REST: web_app.py\n(Docker / Contabo :8095)"]
        GHA["GitHub Actions CI\n(.github/workflows/vigiaq-ci.yml)"]
    end

    subgraph Seguridad["Capa de Seguridad Web"]
        AUTH["GestorAuth\nscrypt + Cookie HMAC-SHA256\nBearer Token + Rate Limit 429\nProtección Zip Slip"]
    end

    subgraph Detectores["Capa de Descubrimiento (5 Detectores)"]
        D1["certificates.py\nPEM, PKCS#8 DER, PKCS#12, JKS"]
        D2["configs.py\nnginx, sshd, JWT, K8s, Terraform profundo"]
        D3["source_code.py\nPython AST, Go/JS/TS estructural, Java"]
        D4["dependencies.py\nrequirements, pyproject, package.json, go.mod, pom.xml"]
        D5["live_tls.py\nTLS en vivo + OpenSSL X25519MLKEM768"]
    end

    subgraph Procesamiento["Capa de Inteligencia y Evaluación"]
        TRI["triage.py\nDeduplicación + Rutas POSIX\nCliente LLM embebido / offline"]
        RISK["risk_engine.py\nNIST IR 8547 · FIPS 203/204/205\nRFC 10024 · HNDL"]
        DIFF["diff.py\nDelta vs bom.json previo\nPuerta CI (no regresión)"]
    end

    subgraph Salidas["Capa de Entregables Estándar"]
        CBOM["cbom_serializer.py\nbom.json (CycloneDX 1.6 estricto)\n+ Enlace CBOM↔SBOM"]
        REP["report.py\ninforme_cbom.html + informe_cbom.md\n(Alcance dinámico + Delta + Notas LLM)"]
    end

    WEB --> AUTH --> Detectores
    CLI --> Detectores
    GHA --> CLI
    Detectores --> TRI --> RISK --> DIFF
    DIFF --> CBOM
    DIFF --> REP
```

---

## 3. Funcionalidades Implementadas

### 3.1 Descubrimiento Criptográfico (5 Superficies)
1. **Certificados y llaves (`certificates.py`):**
   - Analiza certificados X.509 PEM, llaves privadas/públicas PEM, almacenes PKCS#12/PFX, Java KeyStore (JKS) y llaves privadas **PKCS#8 DER (`.p8`)**.
   - Extrae algoritmo, tamaño de bits, curva elíptica, algoritmo de firma, sujeto/emisor y vigencia (`not_valid_before`/`not_valid_after`).
2. **Configuraciones e Infraestructura como Código (`configs.py`):**
   - `nginx` (`ssl_protocols`, `ssl_ciphers`), `sshd_config` (`HostKey`, `KexAlgorithms` incluidos híbridos PQ como `mlkem768x25519`, `Ciphers`), `JWT`, `Kubernetes` (`secretName`) y `server.xml`.
   - **Terraform profundo (`.tf`):** `aws_kms_key` (`key_spec`), `aws_acm_certificate` (`key_algorithm`), políticas TLS de ALB/API Gateway/CloudFront (`ssl_policy`, `security_policy`, `minimum_protocol_version`), `aws_db_instance`/`aws_rds_cluster` (`storage_encrypted = false` marcado como `CRITICO`) y `google_kms_crypto_key`.
   - Ignora comentarios (`#`, `//`, `;`) para evitar falsos positivos.
3. **Código fuente (`source_code.py`):**
   - **Python (AST):** inspección del árbol sintáctico real (`ast.parse`) con extracción de `key_size`, curvas y algoritmos JWT, evitando falsos positivos en llamadas locales sin prefijo (`sign()`, `encrypt()`, `new()`, `encode()`).
   - **Go (estructural):** imports `crypto/*`, `rsa.GenerateKey`, `ecdsa.GenerateKey`, `tls.VersionTLS10/11/12/13` y `tls.X25519MLKEM768`.
   - **JS/TS (estructural):** `crypto.createHash`/`createHmac`, `generateKeyPair(Sync)` (`modulusLength`, `namedCurve`), `tls.DEFAULT_MIN_VERSION` y `jwt.sign/verify`.
   - **Java y otros lenguajes:** `Cipher/Signature/KeyPairGenerator/MessageDigest.getInstance(...)` con eliminación previa de comentarios C-style (`//` y `/* ... */`).
4. **Dependencias (`dependencies.py`):**
   - Identifica librerías criptográficas en `requirements*.txt`, `pyproject.toml`, `package.json`, `go.mod` y `pom.xml`.
5. **Inspección TLS en vivo (`live_tls.py`, `--url`):**
   - Conecta directamente a endpoints HTTPS en producción (`host:puerto`) mediante `ssl` + `cryptography.x509`.
   - Reporta protocolo negociado, cipher suite y certificado X.509 real.
   - Ejecuta sondeo con `openssl s_client -groups X25519MLKEM768` para verificar en la red real soporte del intercambio híbrido post-cuántico **RFC 10024**.

### 3.2 Triaje Semántico, Motor de Riesgo y Gobierno
- **Triaje determinista + LLM (`triage.py`):**
  - Normalización de rutas POSIX (`/`), deduplicación por `(archivo, línea, familia)` conservando mayor confianza, reducción de confianza en rutas de prueba/documentación y descarte de `confianza <= 0.0`.
  - **Cliente LLM embebido (`--triaje-llm`):** implementado con `urllib.request` (cero dependencias nuevas), soporta APIs **OpenAI-compatibles / Ollama** (`OPENAI_API_KEY`, `LLM_API_KEY`, `LLM_BASE_URL`) y **Gemini** (`GEMINI_API_KEY`).
  - **Modo offline (`--prompt-llm` / `--aplicar-triaje`):** exporta `triage_llm.jsonl` y aplica veredictos externos; los falsos positivos (`es_criptografia_real=false`) bajan a `INFO` y añaden `nota_llm` al reporte y al CBOM.
- **Motor de riesgo cuántico (`risk_engine.py`):**
  - Niveles: `CRITICO`, `ALTO`, `MEDIO`, `BAJO`, `OK`, `INFO`, con puntaje de prioridad `0..100` y plazo sugerido.
  - **HNDL (*Harvest Now, Decrypt Later*):** aplicado rigurosamente a propósitos de **confidencialidad** (`INTERCAMBIO_LLAVES` y `CIFRADO`) y certificados con vigencia `> 2030`, diferenciándolo de firmas digitales efímeras.
- **Delta de migración y Modo CI (`diff.py`):**
  - `--comparar <bom_anterior.json>` calcula hallazgos **nuevos**, **resueltos**, **sin cambios** y variación de HNDL/PQC mediante multiconjuntos por firma estable `(fuente, archivo, familia, nombre)`. Genera `delta_cbom.json` y una sección visual en HTML/Markdown.
  - `--ci --fallar-en CRITICO|ALTO|MEDIO|BAJO` devuelve código de salida `2` si existen hallazgos en/sobre el umbral (o solo **regresiones nuevas** cuando se combina con `--comparar`).
- **Serialización CycloneDX 1.6 y Enlace SBOM (`cbom_serializer.py`):**
  - Mapea activos a `CRYPTOGRAPHIC_ASSET` (`ALGORITHM`, `CERTIFICATE`, `PROTOCOL`, `RELATED_CRYPTO_MATERIAL`) y dependencias a `LIBRARY`.
  - `--sbom <sbom.json>` cruza librerías por nombre normalizado e inyecta `cbom:sbom_ref`, `cbom:sbom_purl` y una `ExternalReference` tipo `BOM` en el componente raíz.
  - Valida obligatoriamente el JSON resultante con `JsonStrictValidator(SchemaVersion.V1_6)`.

### 3.3 Aplicación Web, API REST y Seguridad (`web_app.py`)
- Servidor multihilo (`ThreadingHTTPServer`, stdlib) sin dependencias externas adicionales.
- **Endpoints:**
  - `GET /api/health` — estado del servicio y flag `auth_activa` (para Docker `HEALTHCHECK`).
  - `GET /login`, `POST /api/login`, `POST /api/logout` — ciclo completo de sesión.
  - `GET /` — interfaz web responsive en español (3 pestañas: TLS en vivo, Repo GitHub público, Subir ZIP + vista previa inline y descargas).
  - `POST /api/scan-tls`, `POST /api/scan-git`, `POST /api/scan-zip?proyecto=...` — ejecución del pipeline y persistencia en `escaneos/<scan_id>/`.
  - `GET /descargas/<scan_id>/<archivo>` — descarga controlada (`bom.json`, `informe_cbom.html`, `informe_cbom.md`).
- **Controles de seguridad implementados:**
  - Hash de contraseña con **`scrypt`** (`n=16384, r=8, p=1, dklen=32`) en formato `scrypt:salt_hex:dk_hex` (sin `$` para compatibilidad nativa con `.env` de Docker Compose) y verificación en tiempo constante (`hmac.compare_digest`).
  - Cookies firmadas **`HMAC-SHA256`** con `HttpOnly`, `SameSite=Strict`, `Max-Age=28800` y `Secure` automático tras proxy HTTPS (`X-Forwarded-Proto: https`).
  - Autenticación de máquina mediante `Authorization: Bearer <VIGIAQ_API_TOKEN>`.
  - **Rate limiting anti-fuerza bruta** por IP (5 fallos → bloqueo de 15 minutos, `HTTP 429`).
  - **Protección contra *Zip Slip*** (`Path.resolve().is_relative_to(...)`), límite de 50 MB y validación estricta de URLs Git HTTPS y nombres de archivo.
  - Cabeceras de endurecimiento: `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`.
  - Generador CLI integrado: `python web_app.py --generar-credenciales "<clave>"`.

---

## 4. Detalle de Programación y Mapa de Archivos

```text
cbom-scanner-prototipo/
├── run_scanner.py                  # CLI principal (repos, --url, --comparar, --ci, --sbom, --triaje-llm)
├── web_app.py                      # Servidor web, API REST, UI embebida y módulo GestorAuth
├── Dockerfile                      # Imagen python:3.12-slim, git, openssl, usuario no-root (uid 1000), HEALTHCHECK
├── docker-compose.yml              # Orquestación Contabo (volumen ./escaneos, env_file .env)
├── DEPLOY_CONTABO.md               # Guía paso a paso de despliegue en Contabo + HTTPS
├── requisitos.txt                  # cyclonedx-python-lib>=11.0, cryptography>=42.0, jsonschema>=4.20
├── .github/workflows/vigiaq-ci.yml # CI en GitHub Actions (tests + generación de CBOM de ejemplo)
├── cbom_scanner/
│   ├── __init__.py                 # Metadatos (NOMBRE_PRODUCTO="VigiaQ", __version__="0.2.0")
│   ├── models.py                   # Dataclass Hallazgo, enums Fuente/Proposito, clave_dedupe(), firma_delta()
│   ├── detectors/
│   │   ├── util.py                 # iterar_archivos(), ruta_relativa() POSIX, lecturas seguras
│   │   ├── certificates.py         # PEM, PKCS#8 DER, PKCS#12, JKS
│   │   ├── configs.py              # nginx, sshd, JWT, K8s, Terraform profundo
│   │   ├── source_code.py          # Python AST, Go/JS/TS estructurales, Java, filtro de comentarios
│   │   ├── dependencies.py         # Manifiestos Python, Node, Go, Java
│   │   └── live_tls.py             # Inspección TLS en vivo + prueba OpenSSL X25519MLKEM768
│   ├── triage.py                   # Reglas de ruido, cliente LLM embebido y aplicación de veredictos
│   ├── risk_engine.py              # Reglas NIST IR 8547 / FIPS / RFC 10024 / HNDL
│   ├── diff.py                     # Comparación delta y puerta CI
│   ├── cbom_serializer.py          # Generación y validación estricta CycloneDX 1.6 + enlace SBOM
│   └── report.py                   # Generador HTML/MD con alcance dinámico (TLS en vivo vs repo)
├── tests/
│   └── test_cbom_scanner.py        # 13 pruebas unitarias e integración (unittest)
└── caso_estudio/
    ├── caso_estudio_vigiaq.html    # Caso de estudio comercial responsive
    └── post_linkedin.md            # Publicación técnica de lanzamiento
```

### Correcciones técnicas clave realizadas durante el desarrollo
1. **Compatibilidad Windows/POSIX:** normalización `.as_posix()` en todos los detectores y `triage.py` para que los filtros de rutas (`tests/`, `docs/`, `node_modules/`) funcionen igual en Windows y Linux.
2. **Precisión AST en Python:** `_coincide()` restringió la coincidencia sin prefijo únicamente a símbolos simples (`AESGCM`, `Fernet`, etc.), eliminando falsos positivos sobre funciones locales como `sign()`, `encrypt()` o `new()`.
3. **Detección de 3DES en Java:** corrección de comparación en mayúsculas (`"DESede"` → `"DESEDE"`).
4. **Llaves PKCS#8 DER (`.p8`):** separación de `.p8` respecto a `.p12`/`.pfx` con decodificador dedicado `_pkcs8_der()`.
5. **Comentarios en configs y código:** filtrado de líneas comentadas y comentarios `//` / `/* ... */` antes de ejecutar detectores.
6. **Rigor en HNDL y plazos:** separación entre confidencialidad (HNDL hoy) y firmas (planificación 2030/2035), y coherencia del mensaje de retiro inmediato para `RSA-1024`.
7. **Despliegue Docker en Contabo:** cambio del separador del hash `scrypt` de `$` a `:` para evitar interpolación de variables en `.env` de Docker Compose, y ajuste de permisos del volumen (`chown -R 1000:1000 /opt/vigiaq/escaneos`) para el usuario no-root del contenedor.

---

## 5. Calidad, Pruebas y Producción

- **Suite de pruebas (`python -m unittest discover -s tests -v`):** **13/13 pruebas en verde (`OK`)**, cubriendo:
  - Normalización de rutas Windows y descarte de `node_modules`.
  - AST Python sin falsos positivos y detección `DESede` en Java.
  - Llaves PKCS#8 DER (`.p8`) y filtrado de comentarios en `nginx`/`SSLv2`.
  - Terraform profundo, Go y JS/TS estructurales sin comentarios.
  - Motor de riesgo (`RSA-1024` y distinción HNDL).
  - Comparación delta + puerta CI (`exit 0` sin regresiones, `exit 2` con críticos).
  - Aplicación de veredictos LLM y enlace CBOM↔SBOM validado contra CycloneDX 1.6.
  - Servidor web: `/api/health`, `/api/scan-zip`, protección *Zip Slip*, autenticación `scrypt` + cookie `HttpOnly/SameSite=Strict`, `Bearer` token y bloqueo `HTTP 429` por fuerza bruta.
- **Producción en Contabo:** desplegado en `/opt/vigiaq` (Docker `vigiaq-cbom`, puerto `8095`), validado en vivo contra `https://cloudflare.com` confirmando detección real de `TLSv1.3`, `ECDSA-256` y el intercambio híbrido post-cuántico `X25519MLKEM768`.

---

## 6. Próximos Pasos Sugeridos (v0.3)

1. Publicar `VigiaQ` en Contabo detrás de un subdominio HTTPS (`vigiaq.tudominio.com`) enlazando el puerto solo a `127.0.0.1:8095:8080`.
2. Ejecutar el primer escaneo real sobre uno de los proyectos productivos propios en `/opt` para documentar un caso de estudio con remediación real (`antes → después` con `delta_cbom.json`).
3. Evolución técnica v0.3: escaneo de imágenes de contenedor (Trivy/CBOMkit), AST completo vía Tree-sitter para JS/TS/Go/Java y auditoría directa de APIs cloud (AWS KMS/ACM, GCP KMS).
