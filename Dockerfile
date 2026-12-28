FROM python:3.12-slim@sha256:c0f2c86bffc717a7b42cb53ff6022ff5f51f25f355ef496fca4b06b316e78fcd

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    VOLK_DATA_DIR=/data \
    VOLK_BIND=0.0.0.0 \
    VOLK_PORT=8765 \
    VOLK_EXECUTION_MODE=read_only

WORKDIR /app
RUN useradd --create-home --uid 10001 volk

COPY pyproject.toml README.md LICENSE constraints.txt ./
COPY app ./app

RUN pip install --no-cache-dir -c constraints.txt . \
    && mkdir -p /data \
    && chown -R volk:volk /app /data

USER volk
VOLUME ["/data"]
EXPOSE 8765

HEALTHCHECK --interval=30s --timeout=5s --start-period=25s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8765/healthz', timeout=3)" || exit 1

CMD ["volk", "serve", "--host", "0.0.0.0", "--port", "8765"]
