FROM --platform=$BUILDPLATFORM golang:1.27.4-bookworm AS colab-proxy-build
WORKDIR /src
COPY proxybridge/go.mod proxybridge/go.sum ./
RUN go mod download
COPY proxybridge/*.go ./
RUN go test ./...
ARG TARGETOS
ARG TARGETARCH
ARG TARGETVARIANT
RUN GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH:-amd64} GOARM=${TARGETVARIANT#v} CGO_ENABLED=0 \
    go build -trimpath -ldflags="-s -w" -o /colab-proxy-bridge .

FROM node:22-alpine AS web
WORKDIR /web
COPY web/package*.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/app/api LORA_FIZGIG_ALLOW_LAN=1
WORKDIR /app
COPY requirements.lock ./
COPY LICENSE ./LICENSE
COPY docs/licenses/ ./licenses/
RUN pip install --no-cache-dir -r requirements.lock
COPY packages/studio-client/ ./packages/studio-client/
RUN pip install --no-cache-dir --no-deps ./packages/studio-client
COPY api/ ./api/
COPY scripts/ ./scripts/
COPY migrations/ ./migrations/
COPY alembic.ini ./
COPY --from=web /web/dist ./web/dist
COPY --from=colab-proxy-build /colab-proxy-bridge /usr/local/bin/colab-proxy-bridge
COPY proxybridge/LICENSE proxybridge/NOTICE.txt /usr/local/share/colab-proxy-bridge/
RUN chmod -R a+rX api scripts migrations licenses /usr/local/share/colab-proxy-bridge \
    && chmod a+r alembic.ini LICENSE \
    && groupadd -g 10001 studio && useradd -u 10001 -g studio -d /data studio \
    && mkdir /data && chown studio:studio /data
USER studio
EXPOSE 8788
CMD ["uvicorn","app.main:app","--host","0.0.0.0","--port","8788","--no-access-log"]
