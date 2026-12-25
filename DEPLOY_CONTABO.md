# Despliegue de VigiaQ v0.2 en Contabo con Docker

Guía rápida para instalar y ejecutar **VigiaQ v0.2** (interfaz web + API + CLI) en un VPS Linux de **Contabo** (Ubuntu 22.04 / 24.04 o Debian 12).

## 1. Instalar Docker y Docker Compose en Contabo (si aún no están)

Conéctate por SSH a tu servidor Contabo:

```bash
ssh root@TU_IP_CONTABO
```

Instala Docker oficial y el plugin Compose:

```bash
apt update && apt install -y ca-certificates curl
curl -fsSL https://get.docker.com | sh
docker --version
docker compose version
```

## 2. Subir el proyecto al servidor

**Opción A — Desde GitHub (recomendado):**

```bash
mkdir -p /opt/vigiaq && cd /opt/vigiaq
git clone https://github.com/Arte-Inverso/VigiaQ.git .
```

**Opción B — Copiar directamente desde tu Windows por `scp`:**

```powershell
scp -r "C:\computacion cuantica\consecion\EMERTECH\z\cbom-scanner-prototipo" root@TU_IP_CONTABO:/opt/vigiaq
```

## 3. Construir y levantar el contenedor

```bash
cd /opt/vigiaq
docker compose up -d --build
```

Verifica que esté sano:

```bash
docker ps
curl http://127.0.0.1:8080/api/health
```

Deberías ver: `{"status": "ok", "producto": "VigiaQ", "version": "0.2.0"}`.

## 4. Abrir puerto o publicar con HTTPS (recomendado para producción)

### Prueba rápida por IP (puerto 8080)
```bash
ufw allow 8080/tcp
```
Abre en tu navegador: `http://TU_IP_CONTABO:8080`

### Producción con dominio + HTTPS gratis (Caddy o Nginx)
Si tienes un dominio apuntando a la IP de Contabo (ej. `vigiaq.tudominio.com`), la forma más rápida con HTTPS automático es **Caddy**:

```bash
apt install -y caddy
cat <<'EOF' > /etc/caddy/Caddyfile
vigiaq.tudominio.com {
    reverse_proxy 127.0.0.1:8080
}
EOF
systemctl reload caddy
```

Y cierra el puerto 8080 al exterior (`ufw delete allow 8080/tcp`, dejando solo `80` y `443` abiertos).

## 5. También puedes ejecutar el CLI dentro del contenedor

```bash
# Inspección TLS en vivo desde Contabo
docker exec -it vigiaq-cbom python run_scanner.py --url https://tuempresa.com --salida /app/escaneos/tls_check
```
