# syntax=docker/dockerfile:1

FROM golang:1.27-alpine AS builder

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY internal ./internal
COPY schemas ./schemas

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/sal-log ./cmd/sal-log \
    && CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/sal-keygen ./cmd/sal-keygen

FROM alpine:3.21

RUN apk add --no-cache ca-certificates tzdata \
    && addgroup -g 10001 -S sal \
    && adduser -u 10001 -S -G sal -H sal \
    && mkdir -p /app/schemas /data/log \
    && chown -R sal:sal /app /data/log \
    && chmod 0755 /data/log

WORKDIR /app

COPY --from=builder /out/sal-log /usr/local/bin/sal-log
COPY --from=builder /out/sal-keygen /usr/local/bin/sal-keygen
COPY --chown=sal:sal schemas/manifest-v0.1.schema.json /app/schemas/manifest-v0.1.schema.json
COPY --chown=sal:sal schemas/events-v0.1.schema.json /app/schemas/events-v0.1.schema.json

USER sal:sal

ENV SAL_LISTEN_ADDR=:8081 \
    SAL_LOG_DIR=/data/log \
    SAL_SCHEMA_PATH=/app/schemas/manifest-v0.1.schema.json

EXPOSE 8081

ENTRYPOINT ["/usr/local/bin/sal-log"]
