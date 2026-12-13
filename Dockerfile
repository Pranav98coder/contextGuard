# ContextGuard - context-aware vulnerability detection and remediation
# Build:  docker build -t contextguard .
# Run:    docker run --env-file .env.example -p 8080:8080 contextguard      -> http://localhost:8080
# Tests:  docker run --rm --network=none contextguard python -m pytest

# ---- 1. build the React UI ---------------------------------------------------------------------
FROM node:22-alpine AS ui
WORKDIR /ui
COPY code/src/frontend/package.json code/src/frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY code/src/frontend/ ./
RUN npm run build

# ---- 2. runtime: FastAPI + analyzers + tests ---------------------------------------------------
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/app/code/src \
    CG_DATA_DIR=/data CG_HOST=0.0.0.0 CG_PORT=8080 CG_LLM_PROVIDER=none CG_AUTH=on
# git is optional (commit-range scans); without it the built-in patch applier is used
RUN (apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/*) \
    || echo "git not installed: using the built-in patch applier"
WORKDIR /app
COPY code/requirements.txt code/constraints.txt ./code/
RUN pip install --no-cache-dir -r code/requirements.txt -c code/constraints.txt
COPY pytest.ini ./
COPY code/src ./code/src
COPY code/test ./code/test
# optional repository archives (*.zip placed in repo-archives/), extracted read-only into /data/archives at start-up
COPY repo-archives/ ./repo-archives/
COPY --from=ui /ui/dist ./code/src/frontend/dist
RUN useradd --create-home --uid 10001 cg && mkdir -p /data && chown -R cg /data /app
USER cg
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health')"
CMD ["python", "-m", "contextguard", "serve", "--host", "0.0.0.0", "--port", "8080"]
