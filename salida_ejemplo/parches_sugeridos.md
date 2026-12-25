# Parches de Auto-Remediación Sugeridos — Ejemplo Logística SAS

Total de parches deterministas generados por **VigiaQ**: **4**

## 1. [CRITICO] Endurecer KexAlgorithms SSH con híbrido post-cuántico — `config/sshd_config:5`

Elimina DH con SHA-1 y activa protección HNDL híbrida en OpenSSH.

```diff
- KexAlgorithms diffie-hellman-group14-sha1,ecdh-sha2-nistp256,mlkem768x25519-sha256
+ KexAlgorithms mlkem768x25519-sha256,curve25519-sha256
```

## 2. [CRITICO] Reemplazar MD5 por SHA-256 — `app/crypto_utils.py:20`

MD5 tiene colisiones prácticas desde 2004; migrar a SHA-256 (resistente a Grover).

```diff
- return hashlib.md5(texto.encode()).hexdigest()
+ return hashlib.sha256(texto.encode()).hexdigest()
```

## 3. [CRITICO] Subir nginx a TLS 1.3 con híbrido PQ/T X25519MLKEM768 — `config/nginx.conf:6`

TLS 1.0/1.1 son obsoletos; TLS 1.3 + X25519MLKEM768 (RFC 10024) protege contra HNDL.

```diff
- ssl_protocols TLSv1.0 TLSv1.1 TLSv1.2;
+ ssl_protocols TLSv1.3;
+ ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
```

## 4. [CRITICO] Reemplazar MD5 por SHA-256 — `service/OrderService.java:23`

MD5 tiene colisiones prácticas desde 2004; migrar a SHA-256 (resistente a Grover).

```diff
- return MessageDigest.getInstance("MD5").digest(datos);
+ return MessageDigest.getInstance("SHA-256").digest(datos);
```
