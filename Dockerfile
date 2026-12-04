FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    FL_DATA_DIR=/app/data \
    PORT=8000

WORKDIR /app

RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin fastlink

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py config.py campaigns.json ./
COPY core ./core
COPY templates ./templates
COPY static ./static
COPY data/scanner_ranges.txt ./data/scanner_ranges.txt

RUN mkdir -p /app/data && chown -R fastlink:fastlink /app

USER fastlink

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=4s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=3).status == 200 else 1)"

CMD ["waitress-serve", "--host=0.0.0.0", "--port=8000", "--threads=8", "--call", "app:create_app", "--trusted-proxy=*", "--trusted-proxy-headers=x-forwarded-for x-forwarded-proto"]
