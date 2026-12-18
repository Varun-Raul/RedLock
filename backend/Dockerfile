# Heimdall in a container, with every scanner installed: Bandit, Semgrep and Gitleaks.
# Build:  docker build -t heimdall backend
# Scan:   docker run --rm -v /path/to/repo:/target:ro -v ./reports:/reports heimdall scan /target --out /reports
# Demo:   docker run --rm heimdall
# The target is mounted read-only and is never executed.
FROM python:3.12-slim

ARG GITLEAKS_VERSION=8.21.2
RUN apt-get update \
 && apt-get install -y --no-install-recommends git curl ca-certificates \
 && curl -sSfL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" \
    | tar -xz -C /usr/local/bin gitleaks \
 && apt-get purge -y curl && apt-get autoremove -y && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY pyproject.toml ./
COPY heimdall ./heimdall
RUN pip install --no-cache-dir ".[dev]" semgrep langchain-ollama

RUN useradd --create-home heimdall && mkdir /reports && chown heimdall /reports
USER heimdall
# Lets the container reach Ollama running on the host for --triage ollama.
ENV OLLAMA_HOST=http://host.docker.internal:11434

ENTRYPOINT ["python", "-m", "heimdall"]
