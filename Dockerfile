FROM docker:29-cli AS cli
FROM python:3.13-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
WORKDIR /app
COPY protocol.py ./

FROM base AS broker
COPY --from=cli /usr/local/bin/docker /usr/local/bin/docker
RUN pip install --no-cache-dir Flask==3.1.3 Werkzeug==3.1.9 gunicorn==26.2.0
COPY broker.py broker_config.py ./
CMD ["gunicorn", "-c", "broker_config.py", "broker:app"]

FROM base AS web
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py ./
COPY services/ services/
COPY templates/ templates/
COPY static/ static/
USER 65532:65532
EXPOSE 10400
CMD ["gunicorn", "--bind=0.0.0.0:10400", "--workers=1", "--threads=16", "--timeout=960", "--graceful-timeout=30", "--limit-request-line=4094", "app:app"]
