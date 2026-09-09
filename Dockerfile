FROM python:3.12-slim

WORKDIR /opt/sigmaforge
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY sigmaforge/ ./sigmaforge/
COPY config/ ./config/
COPY tests/ ./tests/

ENV SIGMAFORGE_HOME=/opt/sigmaforge \
    SIGMAFORGE_HOST=0.0.0.0 \
    SIGMAFORGE_PORT=8787 \
    PYTHONUNBUFFERED=1

EXPOSE 8787
HEALTHCHECK --interval=30s --timeout=4s --start-period=5s \
  CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8787/api/health').read()" || exit 1

CMD ["python", "-m", "sigmaforge.cli", "serve", "--host", "0.0.0.0", "--port", "8787"]
