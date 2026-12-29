#!/usr/bin/env sh
# Seed the database on first boot, then serve with gunicorn.
# Re-running is safe: ingest_alerts.py skips alert IDs that already exist.
set -e

echo "[entrypoint] generating safe simulated alerts..."
python generate_alerts.py

echo "[entrypoint] ingesting alerts into the database..."
python ingest_alerts.py

echo "[entrypoint] starting SentinelOps on ${HOST:-0.0.0.0}:${PORT:-5000}"
exec gunicorn --bind "${HOST:-0.0.0.0}:${PORT:-5000}" --workers "${WEB_CONCURRENCY:-2}" --timeout 60 app:app
