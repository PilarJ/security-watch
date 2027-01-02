FROM ghcr.io/google/osv-scanner:v2.7.0 AS osv
FROM composer:2 AS composer
# Pinned by digest (Trivy release artifacts were compromised in March 2026, CVE-2026-33634).
FROM ghcr.io/aquasecurity/trivy:0.76.1@sha256:790fd66d1697395d8693d1acaa1ea702406a20f109b6fc7bac8db623eca6c06c AS trivy

FROM node:22-bookworm-slim

# Toolchains available to the AI fixer. Extend this list for your stack
# (e.g. golang, ruby-full, openjdk-17-jdk-headless, maven) and add the
# matching commands to `ai_allowed_commands` in repos.json.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      git ca-certificates curl unzip \
      python3 python3-pip python3-venv \
      php-cli php-xml php-mbstring php-curl php-zip php-intl php-bcmath php-gd php-mysql php-sqlite3 \
 && rm -rf /var/lib/apt/lists/* \
 && corepack enable

RUN pip3 install --no-cache-dir --break-system-packages semgrep==1.182.1
RUN npm install -g @anthropic-ai/claude-code@2.1.308 && npm cache clean --force

# Error reporting (Sentry), kept in its own directory so it cannot clash with the tools above.
COPY requirements.txt /tmp/requirements.txt
RUN pip3 install --no-cache-dir --break-system-packages --require-hashes --target /app/lib -r /tmp/requirements.txt \
 && rm /tmp/requirements.txt

COPY --from=osv /osv-scanner /usr/local/bin/osv-scanner
COPY --from=composer /usr/bin/composer /usr/local/bin/composer
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
COPY watch.py patch_watch.py error_reporting.py /app/

# Full git SHA of the code in this image, passed by `make up` and the self-update.
ARG SENTRY_RELEASE=""
ENV SENTRY_RELEASE=$SENTRY_RELEASE

USER node
WORKDIR /home/node
ENV PYTHONUNBUFFERED=1
ENTRYPOINT ["python3", "/app/watch.py"]
