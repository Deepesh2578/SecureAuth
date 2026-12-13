# syntax=docker/dockerfile:1.7

# Build stage
FROM node:24.23.0-alpine3.25 AS build
WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund

COPY . .

# Served same-origin by the proxy. A value of "/" normalizes to an empty Axios
# baseURL, so the SPA calls /api/... on the origin that served it.
ARG VITE_API_BASE_URL=/
ENV VITE_API_BASE_URL=$VITE_API_BASE_URL

RUN npm run build

# Runtime stage: unprivileged nginx serving the static SPA and proxying /api/.
FROM nginxinc/nginx-unprivileged:1.31.7-alpine3.24

COPY --from=build /app/dist /usr/share/nginx/html
COPY nginx.conf /etc/nginx/conf.d/default.conf

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD wget -qO- http://127.0.0.1:8080/healthz >/dev/null || exit 1
