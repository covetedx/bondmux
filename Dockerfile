FROM golang:1.24-alpine AS builder

WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal

RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/bondmux-server ./cmd/bondmux-server

FROM alpine:3.21

RUN adduser -D -H -u 10001 bondmux && mkdir -p /data && chown bondmux:bondmux /data
COPY --from=builder /out/bondmux-server /usr/local/bin/bondmux-server

USER bondmux
VOLUME ["/data"]
EXPOSE 10550/tcp

ENTRYPOINT ["/usr/local/bin/bondmux-server"]
CMD ["-config", "/data/server.json", "-listen", "0.0.0.0:10550", "-status", "127.0.0.1:10551"]
