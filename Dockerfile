# Keeper Zoom App Dockerfile
FROM python:3.12-slim

WORKDIR /app

ENV HOME=/home/keeper \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    ZOOM_CONFIG_PATH=/app/config/zoom_config.yaml

# Create a non-root runtime user
RUN groupadd --gid 1000 keeper && \
    useradd --uid 1000 --gid 1000 --home-dir /home/keeper --create-home \
    --shell /usr/sbin/nologin keeper

# Copy requirements first
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY src/ ./src/
COPY run_zoom.py .

# Code stays root-owned and read-only; only logs and state are writable by the runtime user
RUN chmod -R a+rX /app/src && \
    chmod a+r /app/run_zoom.py && \
    mkdir -p /app/logs /app/data /app/config && \
    chmod a+rx /app/config && \
    chown 1000:1000 /app/logs /app/data

# Run the application as a numeric non-root user
USER 1000:1000

EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import sys, urllib.request; sys.exit(0 if urllib.request.urlopen('http://localhost:3000/health', timeout=3).status == 200 else 1)"

CMD ["python", "run_zoom.py"]
