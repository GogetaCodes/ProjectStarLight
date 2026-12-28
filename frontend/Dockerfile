# syntax=docker/dockerfile:1.7
# BF8: Outside frontend. Stage 1 builds with Vite 5. Stage 2 serves on
# :8080 via nginxinc/nginx-unprivileged (non-root). The API base URL is
# resolved at runtime from /config.json so one image ships everywhere.

# The API base prefix prepended to every axios request. Leave empty ("") so
# the axios calls to `/api/v1/...` go to the same origin, where nginx proxies
# `/api/` -> http://backend:8000 (see nginx.conf). Setting a non-empty value
# would cause duplicated paths like `/api/api/v1/...`.
ARG VITE_API_BASE=""

FROM node:20-alpine AS builder
WORKDIR /app

COPY package.json package-lock.json* ./
RUN --mount=type=cache,target=/root/.npm \
    if [ -f package-lock.json ]; then npm ci --no-audit --no-fund; \
    else npm install --no-audit --no-fund; fi

COPY . .
ENV NODE_ENV=production
RUN npm run build

ARG VITE_API_BASE
RUN printf '{"api_base":"%s"}\n' "$VITE_API_BASE" > /app/dist/config.json


# Stage 2 base — nginxinc/nginx-unprivileged:1.30.0-alpine, pinned by digest
# for SSDLC reproducibility. Bumped from 1.27-alpine to clear Snyk-flagged
# Alpine 3.21 OpenSSL (CVE-2026-31789, CVE-2026-28390) and libxml2
# (SNYK-ALPINE321-LIBXML2-13509047 / -13509051) advisories. Refresh the
# digest with `docker manifest inspect nginxinc/nginx-unprivileged:1.30.0-alpine`
# whenever the floating tag is rebuilt upstream.
FROM nginxinc/nginx-unprivileged:1.30.0-alpine@sha256:5aec6e6f83950cb816ac54c11749b1c8a3088e8b8b275ec0120218ad6c825006

COPY --chown=nginx:nginx nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=builder --chown=nginx:nginx /app/dist /usr/share/nginx/html

USER 101
EXPOSE 8080

HEALTHCHECK --interval=15s --timeout=5s --retries=6 --start-period=10s \
  CMD wget -qO- http://127.0.0.1:8080/healthz || exit 1

CMD ["nginx", "-g", "daemon off;"]