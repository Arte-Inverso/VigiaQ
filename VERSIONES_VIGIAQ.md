# Especificación de Versiones — VigiaQ (`v0.1` → `v0.6.1`)

Documento de referencia que describe qué contiene exactamente cada versión de **VigiaQ**, qué problema resuelve y qué artefactos genera.

---

## Resumen Comparativo

| Versión | Enfoque principal | Detectores / Motores clave | Salidas principales |
|---|---|---|---|
| **v0.1** | Prototipo CBOM inicial | 4 detectores básicos (PEM/P12/JKS, configs, Python AST + regex, deps) | `bom.json` (CycloneDX 1.6), `informe_cbom.html/md`, `triage_llm.jsonl` |
| **v0.2** | Producción, CI/CD, Web y TLS en vivo | + Go/JS/TS estructural, Terraform profundo, PKCS#8 `.p8`, **TLS en vivo (`X25519MLKEM768`)**, Delta/CI, SBOM, App Web segura (`scrypt`/HMAC) | + `delta_cbom.json`, modo CI (`exit 2`), UI Web + API REST en Docker |
| **v0.3** | Defensa a velocidad de máquina | + **Secretos enmascarados**, **Exposición Docker/SSH**, **Pool Multi-LLM (`Gemini→OpenAI→Ollama`)**, **Grafo CBOM SVG/Mermaid**, **Auto-remediación** | + `grafo_cbom.json`, `parches_sugeridos.md`, Regla 6 (errores mudos) |
| **v0.4** | Ecosistema abierto, MCP y precisión AST | + **Servidor MCP nativo**, **Reglas declarativas YAML**, **Ingesta SARIF 2.1.0**, **AST Python en `secrets.py`** (`v0.4.2`) | + `mcp_server.py`, `rules/*.yaml`, `--sarif`, 0 falsos positivos en `f-strings`/CSPRNG/logs |
| **v0.5** | Inteligencia CTEM/ASPM y Cumplimiento | + **Auditoría Web/HTTP pasiva (`--url`)**, **Motor de Combinaciones Tóxicas**, **Mapeo automático ISO 27001 / OWASP / NIST / SFC** | + Alertas de rutas compuestas (`TOX-*`) y etiquetas de cumplimiento en `bom.json` y reportes |
| **v0.6** | Auditoría de Shadow AI | + **Detector Shadow AI (`shadow_ai.py`)** para Ollama/vLLM/Qdrant/Chroma/Milvus/MCP sin TLS + **`TOX-AI-01`** + parches automáticos + **OWASP LLM Top 10 / NIST AI RMF** | + Cobertura completa de infraestructura IA expuesta y BD vectoriales |
| **v0.6.1** | Higiene pre-publicación | Sin detectores nuevos | Salidas regeneradas sin rutas locales, repo listo para publicar |

---

## Detalle por Versión

### v0.1 — Prototipo Base CBOM (Inventario Criptográfico Inicial)
- **Qué hace:** Escanea un repositorio local para inventariar algoritmos y certificados clásicos/PQC y clasificarlos bajo riesgo cuántico.
- **Componentes:**
  - `certificates.py`: certificados X.509 PEM, llaves PEM, PKCS#12 y JKS.
  - `configs.py`: `nginx`, `sshd_config`, `JWT`, `Terraform` (`key_spec`) y `Kubernetes`.
  - `source_code.py`: Python por AST y otros lenguajes por regex.
  - `dependencies.py`: manifiestos de librerías criptográficas (`requirements.txt`, `package.json`, `go.mod`, `pom.xml`).
  - `risk_engine.py`: clasificación NIST IR 8547 (`CRITICO`, `ALTO`, `MEDIO`, `BAJO`, `OK`).
  - `cbom_serializer.py` y `report.py`: salida `bom.json` validada contra CycloneDX 1.6 e informe HTML/MD en español.

### v0.2 — Marca VigiaQ, CI/CD, Delta, TLS en Vivo y Web en Docker
- **Qué hace:** Convierte el prototipo en una plataforma desplegable en producción (Contabo + GitHub Actions) capaz de gobernar cambios continuos y auditar dominios HTTPS reales.
- **Capacidades añadidas:**
  - **Inspección TLS en vivo (`live_tls.py`, `--url`):** verifica versión TLS, cipher suite, certificado X.509 real y soporte de **`X25519MLKEM768` (IETF RFC 10024, `0x11EC`)**.
  - **Delta y Modo CI (`diff.py`, `--comparar`, `--ci`, `--fallar-en`):** calcula hallazgos nuevos/resueltos (`delta_cbom.json`) y detiene el build (`exit 2`) ante regresiones críticas.
  - **Enlace CBOM ↔ SBOM (`--sbom`):** conecta librerías criptográficas con `purl`/`bom-ref` y referencia externa CycloneDX 1.6.
  - **Detectores reforzados:** Go y JS/TS estructurales sin comentarios, Terraform profundo (ACM, ALB/API Gateway TLS, RDS `storage_encrypted = false`, GCP KMS), llaves **PKCS#8 DER (`.p8`)** y rutas POSIX en Windows.
  - **Aplicación Web + API REST segura (`web_app.py` + `Dockerfile`):** 3 pestañas (TLS en vivo, GitHub público, subir `.zip` con protección *Zip Slip*), autenticación **`scrypt` + cookie firmada `HMAC-SHA256` (`HttpOnly`, `SameSite=Strict`)**, `Authorization: Bearer` y bloqueo anti-fuerza bruta (`HTTP 429`).

### v0.3 — Defensa a Velocidad de Máquina (4 Sprints)
- **Qué hace:** Responde directamente a intrusiones automatizadas por marcos agénticos (Microsoft Security / FBI / ColCERT), combinando higiene de secretos, exposición de infraestructura, visibilidad en grafo y remediación rápida.
- **Capacidades añadidas:**
  - **Sprint 1 — `secrets.py` y `exposure.py`:** detección de secretos (AWS, GitHub, OpenAI/Stripe, Gemini, webhooks, URIs de BD) con **enmascaramiento estricto**, más auditoría de `docker.sock`, `privileged: true`, puertos internos en `0.0.0.0`, `Dockerfile` como `root` y `sshd` permisivo.
  - **Sprint 2 — `llmpool.py`:** pool multi-LLM con failover automático (**Gemini → OpenAI → Ollama local**) y control de presupuesto de tokens (`--llm-max-tokens`).
  - **Sprint 3 — `graph.py`:** grafo de correlación de 4 capas (`Código → Dependencias → Infra/Certs → TLS en vivo`) exportado en `grafo_cbom.json`, **SVG inline** en HTML y **Mermaid** en Markdown.
  - **Sprint 4 — `remediate.py` (`--sugerir-parche`) + Regla 6:** genera `parches_sugeridos.md` con bloques `diff` listos para Pull Request, y oculta cabeceras `Server` y trazas internas en `web_app.py`.

### v0.4 (`v0.4.0` → `v0.4.2`) — MCP Nativo, Reglas YAML, SARIF y Precisión AST
- **Qué hace:** Abre VigiaQ al ecosistema de IDEs/agentes defensivos y herramientas estándar del mercado, logrando precisión de grado producción (0 falsos positivos en auditoría real).
- **Capacidades añadidas:**
  - **Servidor MCP nativo (`mcp_server.py`):** JSON-RPC 2.0 sobre `stdio` (sin dependencias extra) exponiendo `vigiaq_scan_repo`, `vigiaq_scan_live_tls`, `vigiaq_suggest_patches` y `vigiaq_import_sarif` para Cursor, Claude, VS Code y Antigravity.
  - **Reglas declarativas YAML/JSON (`custom_rules.py`, `--reglas`):** permite añadir firmas propias sin tocar Python (`rules/reglas_ejemplo.yaml`).
  - **Ingesta SARIF 2.1.0 (`sarif_ingest.py`, `--sarif`):** unifica hallazgos de Trivy, Semgrep, CodeQL o Nuclei autorizado dentro de VigiaQ.
  - **Precisión AST en `secrets.py` (`v0.4.2`):** analiza código Python por AST para distinguir CSPRNG (`secrets.token_hex`) y `os.getenv("VAR")` limpio frente a fallbacks literales peligrosos (`os.getenv("DB_URL", "postgres://...")`), y distingue logs reales (`print(DB_URL)`, `f"{DB_URL}"`) de texto estático inocuo.

### v0.5 — Auditoría Web Pasiva, Combinaciones Tóxicas y Cumplimiento Normativo
- **Qué hace:** Eleva VigiaQ al nivel de plataformas ASPM/CTEM modernas (estilo Wiz / Aikido / SandboxAQ), correlacionando rutas de ataque reales y entregando trazabilidad directa a normas de auditoría.
- **Capacidades añadidas:**
  - **Auditoría Web/HTTP Pasiva (`live_web.py`):** integrada automáticamente en `--url`, Web UI y MCP. Con una sola petición `GET` de solo lectura revisa `HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, fugas de versión (`Server`/`X-Powered-By`), cookies sin `HttpOnly`/`Secure`/`SameSite`, scripts CDN sin `integrity` (SRI) y tokens guardados en `localStorage`.
  - **Motor de Combinaciones Tóxicas (`toxic.py`):** detecta rutas compuestas críticas (`TOX-WEB-01` secuestro de sesión `localStorage` + sin `CSP` + CDN sin SRI; `TOX-INFRA-01` secretos + exposición Docker/SSH; `TOX-PQC-01` producción sin `X25519MLKEM768`; `TOX-CRYPTO-01` TLS obsoleto + algoritmos rotos) destacadas en la portada del informe.
  - **Mapeo automático de Cumplimiento (`compliance.py`):** etiqueta cada hallazgo en `bom.json` (`cbom:controles`) y en el informe HTML/MD con controles exactos de **NIST IR 8547 / FIPS 203–205**, **IETF RFC 10024**, **ISO/IEC 27001:2022 (Anexo A.8)**, **OWASP Top 10** y **Ley 1581 / SFC (Colombia)**.

### v0.6 — Auditoría de Shadow AI e Infraestructura LLM/Vectorial
- **Qué hace:** Detecta servidores de IA, bases de datos vectoriales y conexiones MCP levantadas sin gobierno ni cifrado (*Shadow AI*), uniendo las 3 fronteras críticas de 2026–2027: **PQC + AppSec/Secretos + Seguridad de IA**.
- **Capacidades añadidas:**
  - **Detector Shadow AI (`shadow_ai.py`):** identifica puertos expuestos en `0.0.0.0` de **Ollama (`11434`)**, **Qdrant (`6333`/`6334`)**, **Milvus (`19530`)**, imágenes **vLLM / ChromaDB / Weaviate / OpenWebUI**, `OLLAMA_HOST=0.0.0.0`, clientes vectoriales sobre `http://` sin TLS y configuraciones `mcp*.json` remotas sin TLS.
  - **Combinación Tóxica `TOX-AI-01`:** correlaciona infraestructura Shadow AI expuesta con credenciales o falta de TLS.
  - **Auto-remediación y cumplimiento IA:** parches `diff` automáticos en `remediate.py` y mapeo a **OWASP LLM Top 10** y **NIST AI RMF**.

### v0.6.1 — Higiene pre-publicación y trazabilidad
- **Qué hace:** Paquete de limpieza previo a publicar el repositorio; no añade detectores ni cambia el comportamiento del escaneo.
- **Cambios:**
  - Salidas `escaneo_propio/` y `salida_ejemplo/` regeneradas con la herramienta v0.6.1, sin rutas locales del equipo de desarrollo.
  - `vigiaq_v0.5.0_fixes_auditoria.patch` fuera del tracking de git (patrón `*.patch` en `.gitignore`).
  - README actualizado a v0.6 con secciones de novedades v0.5 y v0.6.
  - Precisión en TOX-AI-01: exige componente común entre la exposición IA y el vector (mismo criterio _mismo_componente que TOX-INFRA-01).
