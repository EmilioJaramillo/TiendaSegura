# Imagen de producción de TiendaSegura (endurecida)
FROM python:3.15-slim

LABEL org.opencontainers.image.title="TiendaSegura" \
      org.opencontainers.image.description="OCY1102 EP3 - DevSecOps"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    HOST=0.0.0.0 \
    PORT=5000 \
    DEBUG_METRICS=1

# Parches de seguridad del SO + ping (lo usa /diagnostico)
RUN apt-get update \
 && apt-get upgrade -y \
 && apt-get install -y --no-install-recommends iputils-ping \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
RUN useradd --system --uid 10001 --no-create-home appuser

COPY requirements.txt .
# Se actualizan pip y setuptools: la imagen base trae setuptools 70.3.0, que Trivy
# reportó con CVE-2025-47273 (HIGH, path traversal). Se corrige en 78.1.1.
RUN pip install --upgrade pip "setuptools>=78.1.1" && pip install -r requirements.txt

COPY app.py .
RUN mkdir -p /app/data && chown -R appuser:appuser /app

# Nunca correr como root dentro del contenedor
USER appuser
EXPOSE 5000

HEALTHCHECK --interval=15s --timeout=3s --retries=3 \
  CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:5000/health',timeout=3)" || exit 1

CMD ["python", "app.py"]
