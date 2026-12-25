FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends git openssl ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requisitos.txt ./
RUN pip install --no-cache-dir -r requisitos.txt

COPY cbom_scanner ./cbom_scanner
COPY rules ./rules
COPY run_scanner.py web_app.py mcp_server.py README.md ./

RUN useradd -m -u 1000 vigiaq \
    && mkdir -p /app/escaneos \
    && chown -R vigiaq:vigiaq /app

USER vigiaq

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/api/health', timeout=3)" || exit 1

CMD ["python", "web_app.py", "--host", "0.0.0.0", "--port", "8080"]
