# Hoja de Ruta Técnica — VigiaQ v0.3 ("Defensa a Velocidad de Máquina")

Motivada por los requisitos de **NIST IR 8547 (oct. 2026)** y las lecciones forenses del informe de **Microsoft Security (21 dic. 2026)** y alertas de **ColCERT** sobre marcos ofensivos agénticos (ARTEX / CyberStrikeAI / Hounded), **VigiaQ v0.3** evoluciona de inventario CBOM estático hacia **defensa preventiva automatizada en CI/CD**.

---

## Pilares de VigiaQ v0.3

### 1. Detector 6 — Secretos y Credenciales en Configuraciones (`detectors/secrets.py`)
*Ataca el vector del minuto 7 en intrusiones agénticas: credenciales hardcodeadas en archivos de configuración.*
- Detección de alta precisión (regex + entropía de Shannon) en `.env`, `.php`, `.yml`, `.yaml`, `.json`, `.tf`, `.py`, `.js`, `.go`, `.java`:
  - Cadenas de conexión a BD con contraseña (`postgres://`, `mysql://`, `mongodb+srv://`).
  - Tokens de nube/API (`AWS_SECRET_ACCESS_KEY`, `AKIA...`, `ghp_`, `sk-`, `AIza`, tokens JWT estáticos).
  - Webhooks públicos embebidos (`hooks.slack.com`, `discord.com/api/webhooks`).
- Clasificación automática como `CRITICO` (retiro y rotación inmediata, recordando que los agentes retienen memoria de cualquier credencial vista).
- **Regla de seguridad:** nunca almacenar el secreto completo en `bom.json` ni en reportes — enmascarar siempre (`AKIA****WXYZ`).

### 2. Auditoría de Exposición Pública y Persistencia (`detectors/exposure.py`)
- Revisión de `docker-compose*.yml`: detectar puertos publicados en `0.0.0.0` innecesariamente, montaje del `docker.sock` en servicios web, y contenedores corriendo como `root`.
- Revisión reforzada de `sshd_config`: `PermitRootLogin yes`, `PasswordAuthentication yes`, llaves heredadas sin rotación.
- Revisión de `nginx` / `Kubernetes` / `Terraform`: políticas de salida (*egress*) abiertas sin restricción y endpoints administrativos expuestos.

### 3. Pool Multi-LLM con Failover y Presupuesto (`triage.py` → `llmpool.py`)
*Inspirado en arquitecturas de resiliencia multi-proveedor:*
- Cadena ordenada de proveedores configurable (`GEMINI_API_KEY` → `OPENAI_API_KEY` → `Ollama local`) con *failover* automático si un proveedor falla o agota cuota.
- Presupuesto máximo de tokens y lotes por escaneo (`--llm-max-tokens`) para garantizar costos predecibles en repositorios grandes.

### 4. Grafo de Activos Criptográficos (Código → SBOM → Producción TLS)
- Correlacionar en `bom.json` y en el informe HTML:
  1. Qué archivo de código o Terraform define una llave/algoritmo.
  2. Qué librería del SBOM (`--sbom`) lo implementa.
  3. Qué endpoint TLS en vivo (`--url`) lo expone en producción.
- Permite priorizar remediación por **exposición real externa** (no solo por severidad teórica).

### 5. Agente Defensivo de Auto-Remediación (Modo `--sugerir-parche`)
- Generar parches concretos (diff / instrucciones listas para PR) para hallazgos deterministas de alto impacto:
  - Subir `ssl_protocols` en `nginx` a `TLSv1.3` con `X25519MLKEM768`.
  - Migrar `hashlib.md5` / `sha1` a `sha256` o `hmac`.
  - Activar `storage_encrypted = true` en Terraform RDS/EBS.
  - Sustituir secretos en plano por lectura de variables de entorno / gestor de secretos.

### 6. Escaneo de Contenedores y AST Multi-lenguaje
- Integración opcional con **Trivy** / **CBOMkit** para inventariar criptografía dentro de imágenes Docker (OpenSSL del SO base, certificados del sistema).
- Migración progresiva de los analizadores estructurales de JS/TS, Go y Java a **Tree-sitter** para precisión de AST completa.

---

## Orden recomendado de implementación (4 sprints cortos)

| Sprint | Entregable | Impacto comercial / técnico |
|---|---|---|
| **Sprint 1** | `detectors/secrets.py` (con enmascaramiento) + `detectors/exposure.py` | Ataca directamente los hallazgos de Microsoft/ColCERT (ataques de 13 min). |
| **Sprint 2** | `llmpool.py` (failover multi-LLM + presupuesto de tokens) | Fiabilidad en producción y soporte para clientes regulados con Ollama. |
| **Sprint 3** | Correlación Código ↔ SBOM ↔ TLS en vivo + vista de grafo en HTML | Diferenciador visual inmediato en demos a CISOs y gerentes. |
| **Sprint 4** | `--sugerir-parche` + integración opcional de escaneo de imágenes Docker | Cierra el ciclo de "detectar" a "remediar a velocidad de máquina". |
