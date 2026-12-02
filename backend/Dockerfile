FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    SEMGREP_SEND_METRICS=off \
    SEMGREP_ENABLE_VERSION_CHECK=0 \
    SEMGREP_BIN=/opt/semgrep/bin/semgrep \
    ARTIFACTS_DIR=/data/artifacts \
    DATA_DIR=/data/corpus \
    WORK_DIR=/data/work

RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt requirements-ml.txt ./
RUN pip install -r requirements.txt

# Semgrep lives in its own virtualenv so its pinned dependencies cannot clash with FastAPI's.
# If it cannot be installed (unsupported platform), SafeTriage still runs with Bandit + builtin.
ARG INSTALL_SEMGREP=true
RUN if [ "$INSTALL_SEMGREP" = "true" ]; then \
      (python -m venv /opt/semgrep && /opt/semgrep/bin/pip install "semgrep>=1.80" && /opt/semgrep/bin/semgrep --version) \
      || (echo "WARNING: semgrep could not be installed - continuing without it" && rm -rf /opt/semgrep); \
    fi

ARG INSTALL_ML_EXTRAS=false
RUN if [ "$INSTALL_ML_EXTRAS" = "true" ]; then pip install -r requirements-ml.txt; fi

COPY . .
RUN sed -i 's/\r$//' entrypoint.sh \
    && chmod +x entrypoint.sh \
    && useradd --create-home --uid 10001 app \
    && mkdir -p /data/artifacts /data/corpus /data/work \
    && chown -R app:app /data /app

USER app
EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=5s --start-period=30s --retries=5 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=4)" || exit 1

ENTRYPOINT ["./entrypoint.sh"]
CMD ["serve"]
