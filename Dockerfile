FROM python:3.12-slim
WORKDIR /app
COPY requirements-server.txt .
RUN pip install --no-cache-dir -r requirements-server.txt
COPY . .
RUN python seed_db.py && python seed_docs.py \
    && useradd --create-home app && mkdir -p /data && chown -R app /app /data
USER app
ENV BIND_HOST=0.0.0.0 AUDIT_LOG=/data/audit.jsonl PYTHONUNBUFFERED=1