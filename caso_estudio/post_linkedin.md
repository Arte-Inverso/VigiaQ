# Post de LinkedIn — Lanzamiento VigiaQ v0.2

El 27 de octubre de 2026 el NIST publicó la versión final de **NIST IR 8547**: RSA, ECC y Diffie-Hellman quedan **deprecados después de 2030** y **prohibidos en estándares NIST después de 2035**.

Parece lejos, pero hay dos realidades incómodas para cualquier equipo de ingeniería en Latinoamérica:
1. Los datos confidenciales con larga vida útil (contratos, logística, salud, finanzas) están expuestos **hoy** al modelo *Harvest Now, Decrypt Later* (HNDL).
2. Casi ninguna organización puede responder en 10 minutos **dónde vive exactamente su criptografía** (certificados, nginx, SSH, código en Python/Node/Go/Java, Terraform, Kubernetes y dependencias).

En lugar de quedarnos en teoría, aplicamos el principio **"nosotros primero"** y construimos **VigiaQ v0.2**, un escáner CBOM (Cryptography Bill of Materials) en español pensado para cripto-agilidad práctica:

- **Estándar abierto real:** genera `bom.json` validado estrictamente contra **CycloneDX 1.6** (`cryptoProperties`) y enlaza dependencias con un **SBOM** existente (`--sbom`).
- **Multi-superficie:** analiza certificados y llaves (PEM, PKCS#8, PKCS#12, JKS), configuraciones (nginx, sshd, Kubernetes, Terraform profundo: ACM, políticas TLS, RDS sin cifrado), código (AST en Python; análisis estructural en Go y JS/TS; Java) y manifiestos de dependencias.
- **Triaje semántico con IA:** cliente LLM embebido (OpenAI, Ollama local o Gemini) para separar criptografía real de menciones en texto o pruebas.
- **Cero regresiones en CI/CD:** compara cada escaneo contra el `bom.json` anterior (`delta_cbom.json`) y falla el build si alguien introduce un hallazgo crítico nuevo.
- **Marco normativo actualizado:** NIST IR 8547 (oct. 2026), FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA) e IETF RFC 10024 (`X25519MLKEM768` para TLS 1.3).

En nuestra prueba sobre un proyecto multi-lenguaje de logística (Python + Node + Java + Go + Terraform + K8s), VigiaQ inventarió **30 activos criptográficos en segundos**: 5 críticos de retiro inmediato (TLS 1.0, RSA-1024, MD5, DH con SHA-1), 11 altos para planificar antes de 2030, 3 expuestos a HNDL y 1 intercambio híbrido post-cuántico (`mlkem768x25519-sha256`).

La transición post-cuántica no empieza cambiando librerías a ciegas; empieza midiendo.

Si lideras tecnología, seguridad o arquitectura en una empresa en LatAm y quieres ver cómo se ve el **CBOM** de uno de tus repositorios en un piloto rápido de 2 a 4 semanas, escríbeme por mensaje directo.

#Ciberseguridad #CriptografiaPostCuantica #PQC #CBOM #CycloneDX #DevSecOps #NIST #CriptoAgilidad #VigiaQ
