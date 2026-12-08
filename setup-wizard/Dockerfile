# Cloud Run Dockerfile for Public Stateless GE <-> SAP Parameter-Driven Setup Studio
# Built from a staged context containing ONLY .agents/skills/ and setup-wizard/ (via deploy_setup_studio.sh)
ARG PYTHON_IMAGE=python:3.12-slim
FROM ${PYTHON_IMAGE}

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOST=0.0.0.0 \
    PORT=8080 \
    WIZARD_HOSTED_STATELESS=true

RUN apt-get update && apt-get install -y --no-install-recommends openssl ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir --quiet "httpx>=0.27.0,<1.0.0" "starlette>=0.37.0" \
    && useradd --create-home --uid 10001 wizarduser

WORKDIR /app
COPY .agents/skills /app/.agents/skills
COPY setup-wizard /app/setup-wizard
RUN chown -R wizarduser:wizarduser /app

USER wizarduser
EXPOSE 8080

ENTRYPOINT ["python3", "/app/setup-wizard/server.py"]
