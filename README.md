# VigiaQ v0.6 — Escáner CBOM Post-Cuántico, MCP Defensivo y Defensa a Velocidad de Máquina

> **Posición 100% defensiva:** VigiaQ es una herramienta estrictamente **defensiva** de visibilidad criptográfica (CBOM CycloneDX 1.6), higiene de secretos/exposición y remediación preventiva. No incluye, enlaza ni distribuye herramientas ofensivas ni exploits.

Inventario criptográfico con riesgo cuántico para repositorios de software.
Descubre los activos criptográficos de un proyecto (certificados, llaves,
configuraciones, código fuente y dependencias), clasifica su exposición frente
a la computación cuántica y genera:

| Archivo | Contenido |
|---|---|
| `bom.json` | CBOM válido contra el esquema **CycloneDX 1.6** (cryptoProperties) |
| `informe_cbom.html` | Informe ejecutivo en español, autocontenido y responsive |
| `informe_cbom.md` | El mismo informe en Markdown para el repositorio |
| `triage_llm.jsonl` | (opcional) hallazgos listos para clasificar con un LLM |
| `delta_cbom.json` | (opcional) evolución respecto a un `bom.json` anterior |
| `grafo_cbom.json` | Grafo de correlación Código ↔ SBOM ↔ Infra ↔ TLS en vivo |
| `parches_sugeridos.md` | (opcional `--sugerir-parche`) bloques `diff` de auto-remediación |

Es el primer producto del plan de cripto-agilidad post-cuántica: el paso 1 de
toda migración es saber **qué** criptografía tiene la organización, y eso es
exactamente lo que esta herramienta automatiza.

## Uso responsable

VigiaQ escanea **únicamente activos propios o autorizados**. El escaneo en vivo
(`--url`, `/api/scan-tls`) es 100% pasivo (una lectura) y se identifica en el
`User-Agent` como `VigiaQ/<versión> (+https://github.com/Arte-Inverso/VigiaQ)`
para que el operador del objetivo pueda reconocer la auditoría y contactar al
operador del escáner. No suplanta navegadores ni oculta su identidad. No escanees
infraestructura de terceros sin autorización escrita. La interfaz web se niega a
arrancar sin autenticación en un host público (`--permitir-sin-auth` lo fuerza
bajo responsabilidad del operador).

---

## Instalación

Requiere Python 3.10+.

```bash
pip install -r requisitos.txt
```

## Uso

```bash
# Escanear un repositorio
python3 run_scanner.py /ruta/al/proyecto

# Con nombre de proyecto y directorio de salida
python3 run_scanner.py /ruta/al/proyecto --proyecto "Mi Empresa" --salida ./cbom_out

# Exportar los hallazgos para triaje con LLM o ejecutar triaje embebido
python3 run_scanner.py /ruta/al/proyecto --prompt-llm
python3 run_scanner.py /ruta/al/proyecto --triaje-llm --llm-proveedor gemini

# Comparar contra un escaneo previo (delta) y activar puerta CI (falla con código 2 si hay CRITICO nuevos)
python3 run_scanner.py /ruta/al/proyecto --comparar ./cbom_anterior/bom.json --ci --fallar-en CRITICO

# Enlazar un SBOM CycloneDX existente
python3 run_scanner.py /ruta/al/proyecto --sbom ./sbom.json
```

Verificación rápida con el proyecto de ejemplo incluido y pruebas unitarias:

```bash
python3 -m unittest discover -s tests -v
python3 run_scanner.py ejemplo_proyecto --salida ./cbom_out
```

Flags principales: `--excluir dir1,dir2`, `--sin-html`, `--prompt-llm`, `--triaje-llm` (`--llm-proveedor`, `--llm-modelo`), `--aplicar-triaje FILE`, `--comparar BOM_ANT`, `--sbom SBOM_JSON`, `--ci`, `--fallar-en CRITICO|ALTO|MEDIO|BAJO`.

## Arquitectura (cuatro detectores + triaje + riesgo + serializador)

1. **Certificados y llaves** (`certificates.py`): PEM (X.509, PKCS8), PKCS#12/PFX
   y Java KeyStore. Extrae algoritmo de llave, tamaño de bits, curva, algoritmo
   de firma, sujeto/emisor y vigencia.
2. **Configuraciones** (`configs.py`): nginx (`ssl_protocols`/`ssl_ciphers`),
   sshd (HostKey, KexAlgorithms, Ciphers), JWT (`alg`), Terraform (`key_spec`
   de KMS), Kubernetes (endpoints TLS) y versiones mínimas TLS.
3. **Código fuente** (`source_code.py`): Python por **AST** (llamadas reales con
   parámetros: tamaños de llave, curvas, algoritmos JWT) y JS/TS/Go/Java por
   patrones regex (Node `crypto`, `crypto/*` de Go, `getInstance` de Java).
4. **Dependencias** (`dependencies.py`): requirements.txt, pyproject.toml,
   package.json, go.mod y pom.xml contra un catálogo de librerías criptográficas.

Luego: **triaje** (deduplicación, supresión de falsos positivos por ruta y
snippet), **motor de riesgo cuántico** y **serializador CycloneDX 1.6** con
validación estricta contra el esquema oficial.

## Motor de riesgo cuántico — marco de referencia

- **NIST IR 8547** (publicación final, 27 oct. 2026): RSA, ECC y DH **deprecados** para nuevos
  sistemas después de 2030 y **prohibidos** en estándares NIST después de 2035.
- **FIPS 203 (ML-KEM), 204 (ML-DSA), 205 (SLH-DSA)**: los reemplazos estandarizados por NIST (ago. 2024).
- **IETF RFC 10024**: intercambio híbrido PQ/T `X25519MLKEM768` (IANA `0x11EC`) para TLS 1.3.
- **HNDL** (*harvest now, decrypt later*): todo intercambio de llaves o firma
  con RSA/ECC que proteja datos de larga vida útil es vulnerable **hoy**, no en
  2035. El informe lo marca con `[HNDL]` y sube la prioridad.

Niveles: `CRITICO` (roto clásicamente o TLS < 1.2), `ALTO` (RSA/ECC/DH en
producción), `MEDIO` (AES-128, TLS 1.2, tamasños indeterminados), `BAJO`
(informativos), `OK` (resistente: SHA-2/3, AES-256, ChaCha20, y todo lo
post-cuántico detectado — ML-KEM, híbridos `mlkem768x25519`, etc.).

## La capa de triaje con LLM (el diferencial)

El triaje determinista deja falsos positivos que solo la semántica resuelve
(por ejemplo, la palabra "RSA" dentro de un documento de texto no es un activo
criptográfico). Con `--prompt-llm` la herramienta exporta `triage_llm.jsonl`
con cada hallazgo (nombre, familia, ubicación, snippet, confianza) más el
prompt de clasificación. Para activarlo con un LLM:

1. Lea el JSONL línea por línea y envíelo al modelo con el prompt incluido.
2. Pida por ítem: `es_criptografia_real`, `proposito`, `nota` en español.
3. Aplique el resultado: los `es_criptografia_real=false` bajan a INFO;
   los demás ajustan propósito y confianza.

Ese circuito (reglas → LLM → reporte) es el núcleo de la metodología
"cripto-agilidad impulsada por IA" que la herramienta ejemplifica.

## Qué hay en este paquete

```
run_scanner.py            CLI principal
cbom_scanner/             paquete Python (detectores, motor, serializador, informe)
make_example_project.py   genera el proyecto de ejemplo (incluye certificados reales)
ejemplo_proyecto/         mini-repo de demostración "Ejemplo Logística SAS"
salida_ejemplo/           resultado del escaneo del ejemplo (CBOM + informes)
escaneo_propio/           resultado del escaneo del propio código de la herramienta
requisitos.txt            dependencias
```

**La lección del escaneo propio** ("nosotros primero"): al escanear su propio
código, la herramienta encontró la generación de llaves del generador de
demostraciones (RSA-1024 para simular legado, RSA-2048 y ECDSA P-256) y las
clasificó correctamente — incluida la RSA-1024 como CRÍTICO. En producción,
la acción sería migrar esa generación a ML-DSA (FIPS 204) vía liboqs.

## Novedades en v0.2

- Análisis estructural para **Go** (`crypto/*`, `rsa.GenerateKey`, `ecdsa.GenerateKey`, `tls.VersionTLS*`, `tls.X25519MLKEM768`) y **JS/TS** (`crypto.createHash/Hmac`, `generateKeyPair`, `DEFAULT_MIN_VERSION`, `jwt.sign/verify`), con eliminación de comentarios C-style.
- Análisis ampliado de **Terraform** (`aws_acm_certificate` `key_algorithm`, políticas TLS de ALB/API Gateway/CloudFront, `storage_encrypted = false` en RDS/EBS, y `google_kms_crypto_key`).
- **Cliente LLM embebido** (`--triaje-llm`) compatible con OpenAI/Ollama y Gemini, más `--aplicar-triaje` para veredictos offline.
- **Comparación entre escaneos** (`--comparar`, `delta_cbom.json`) con sección de evolución en HTML y Markdown.
- **Modo CI** (`--ci` / `--fallar-en`): código de salida `2` en hallazgos o regresiones por encima del umbral.
- **Enlace CBOM ↔ SBOM** (`--sbom`): vincula dependencias criptográficas con `bom-ref`/`purl` y referencia externa CycloneDX 1.6.
- Soporte para llaves privadas **PKCS#8 DER (`.p8`)** y suite de pruebas automatizadas (`tests/`).

## Novedades en v0.4 (MCP Defensivo, Reglas YAML e Ingesta SARIF)

- **Servidor MCP nativo (`mcp_server.py`)** sin dependencias extra (JSON-RPC 2.0 sobre `stdio`): expone `vigiaq_scan_repo`, `vigiaq_scan_live_tls`, `vigiaq_suggest_patches` y `vigiaq_import_sarif` para Cursor, Claude Desktop, VS Code y Antigravity.
- **Reglas declarativas en YAML/JSON (`--reglas rules/reglas_ejemplo.yaml`)**: permite agregar firmas personalizadas sin tocar Python.
- **Ingesta estándar SARIF 2.1.0 (`--sarif resultados.sarif`)**: unifica hallazgos de Trivy, Semgrep, CodeQL o Nuclei autorizado dentro del informe ejecutivo, el Grafo CBOM y la puerta CI.

### Conectar VigiaQ como servidor MCP (Cursor / Claude / VS Code)

```json
{
  "mcpServers": {
    "vigiaq": {
      "command": "python",
      "args": ["/ruta/a/VigiaQ/mcp_server.py"]
    }
  }
}
```

## Novedades en v0.3 (Defensa a Velocidad de Máquina)

- **Detector de secretos con enmascaramiento estricto** (`secrets.py`): AWS, GitHub, OpenAI/Anthropic/Stripe, Gemini, webhooks Slack/Discord y URIs de BD sin filtrar jamás el secreto crudo.
- **Detector de exposición Docker/SSH** (`exposure.py`): `docker.sock`, `privileged: true`, puertos internos en `0.0.0.0`, `Dockerfile` como `root`, `PermitRootLogin` y `PasswordAuthentication`.
- **Pool Multi-LLM con failover automático y presupuesto de tokens** (`llmpool.py`): cadena `Gemini → OpenAI → Ollama local` y flag `--llm-max-tokens`.
- **Grafo de activos criptográficos** (`graph.py`): `grafo_cbom.json` + diagrama **SVG autocontenido** en HTML y **Mermaid** en Markdown.
- **Auto-remediación (`--sugerir-parche`)** (`remediate.py`): genera `parches_sugeridos.md` con bloques `diff` listos para Pull Request.
- **Interfaz Web + API segura en Docker** (`web_app.py`): `scrypt` + cookie firmada `HMAC-SHA256`, `Bearer` token, rate limiting `429` e inspección **TLS en vivo (`--url`)** con detección de `X25519MLKEM768` (IETF RFC 10024).

## Novedades en v0.5 (Auditoría Web Pasiva, Combinaciones Tóxicas y Cumplimiento)

- **Auditoría Web/HTTP pasiva (`live_web.py`)**: con una única petición GET revisa HSTS, CSP, X-Frame-Options, `nosniff`, fugas de versión en `Server`/`X-Powered-By`, cookies sin `HttpOnly`/`Secure`/`SameSite`, scripts CDN sin SRI y tokens en `localStorage`.
- **Motor de Combinaciones Tóxicas (`toxic.py`)**: rutas compuestas `TOX-WEB-01`, `TOX-INFRA-01`, `TOX-PQC-01` y `TOX-CRYPTO-01` destacadas en la portada del informe.
- **Cumplimiento automático (`compliance.py`)**: cada hallazgo se etiqueta con controles de NIST IR 8547 / FIPS 203–205, IETF RFC 10024, ISO/IEC 27001:2022, OWASP Top 10 y Ley 1581 / SFC (Colombia).
- **Seguridad de la propia herramienta (auditoría pre-publicación)**: la web se niega a arrancar sin autenticación en hosts públicos (salvo `--permitir-sin-auth`), el compose publica solo en `127.0.0.1`, y el escaneo en vivo se identifica con su propio User-Agent.

## Novedades en v0.6 (Auditoría de Shadow AI)

- **Detector Shadow AI (`shadow_ai.py`)**: puertos en `0.0.0.0` de Ollama (11434), Qdrant (6333/6334) y Milvus (19530), imágenes vLLM/ChromaDB/Weaviate/OpenWebUI, `OLLAMA_HOST=0.0.0.0`, clientes de BD vectoriales sobre `http://` y servidores MCP remotos sin TLS.
- **Combinación tóxica `TOX-AI-01`**: infraestructura IA expuesta junto a credenciales o clientes sin TLS.
- **Parches automáticos** en `remediate.py` y mapeo a **OWASP LLM Top 10** y **NIST AI RMF**.

## Limitaciones conocidas de la v0.1

- El análisis regex de otros lenguajes puede producir falsos positivos en
  texto/comentarios — es el trabajo del triaje con LLM.
- No cubre: análisis dinámico, cifrado de bases de datos, proveedores de nube
  vía API (solo Terraform declarado en el repo).
- Los tamaños de clave AES deducidos estáticamente pueden ser indeterminables;
  el motor los marca MEDIO con la recomendación de verificación.
