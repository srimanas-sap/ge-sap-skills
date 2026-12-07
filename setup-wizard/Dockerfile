# Optional Cloud Run Dockerfile to host the GM3 Setup Wizard UI in read-only download mode
ARG PYTHON_IMAGE=python:3.11-slim
FROM ${PYTHON_IMAGE}

RUN useradd --create-home --uid 10001 wizarduser
WORKDIR /app/setup-wizard
COPY . /app/setup-wizard
RUN chown -R wizarduser:wizarduser /app

USER wizarduser
ENV HOST=0.0.0.0
ENV PORT=8080
ENV WIZARD_READONLY_HOSTING=true
EXPOSE 8080

ENTRYPOINT ["python3", "/app/setup-wizard/server.py"]
