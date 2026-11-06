FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_ROOT_USER_ACTION=ignore

WORKDIR /srv

COPY requirements.txt ./
RUN pip install -r requirements.txt

# Sem permissão de escrita no código e sem shell de login.
RUN useradd --system --no-create-home --shell /usr/sbin/nologin appuser
COPY app ./app
USER appuser

EXPOSE 8000

HEALTHCHECK --interval=10s --timeout=3s --start-period=15s --retries=5 \
    CMD ["python", "-c", "import urllib.request as u; u.urlopen(u.Request('http://127.0.0.1:8000/healthz', headers={'Host': 'localhost'}), timeout=2)"]

# --proxy-headers: o IP do cliente vem do X-Forwarded-For definido pelo Caddy, o único
# que alcança este contêiner (a porta 8000 não é publicada).
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips", "*", "--no-server-header"]
