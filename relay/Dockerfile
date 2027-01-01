FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    DATABASE_PATH=/data/relay.db

WORKDIR /app

COPY backend/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt && rm -f /tmp/requirements.txt

COPY __init__.py /app/relay/__init__.py
COPY backend/ /app/relay/backend/
COPY frontend/ /app/relay/frontend/
COPY run.sh /run.sh
RUN chmod +x /run.sh && mkdir -p /data

EXPOSE 8000
CMD ["/run.sh"]
