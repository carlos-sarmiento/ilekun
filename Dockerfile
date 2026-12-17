# syntax=docker/dockerfile:1.7
FROM golang:alpine AS build

WORKDIR /src
COPY go.mod go.sum ./
ARG GOPROXY=https://proxy.golang.org
RUN go mod download
COPY . .
RUN version="$(cat VERSION)" \
    && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=${version}" -o /out/ilekun ./cmd/ilekun

FROM alpine:latest

# Node.js (npx) and Python with uv (uvx) run common stdio MCP servers. The
# writable paths are 1777 so any deployer-chosen uid:gid can use them:
# /var/lib/ilekun is the data volume (database, keys, stdio working
# directories and the npm/uv caches under cache/), /run/ilekun receives the
# mounted config.
# APK_MIRROR optionally points apk at a mirror; the original repositories
# file is restored in the same RUN.
ARG APK_MIRROR=
RUN cp /etc/apk/repositories /tmp/apk-repositories \
    && if [ -n "$APK_MIRROR" ]; then sed -i "s#https\?://dl-cdn.alpinelinux.org/alpine#${APK_MIRROR%/}#" /etc/apk/repositories; fi \
    && apk add --no-cache ca-certificates tzdata nodejs npm python3 uv \
    && mv /tmp/apk-repositories /etc/apk/repositories \
    && install -d -m 1777 /run/ilekun /var/lib/ilekun

COPY --from=build /out/ilekun /usr/local/bin/ilekun
COPY --chmod=0644 LICENSE /usr/share/licenses/ilekun/

RUN chmod -R a+rX /usr/local/bin

# HOME and caches for anything the main process runs itself; stdio children
# get their own HOME and caches under the data directory's cache/.
ENV HOME=/tmp \
    XDG_CACHE_HOME=/tmp/.cache \
    npm_config_cache=/tmp/.npm \
    npm_config_update_notifier=false \
    UV_CACHE_DIR=/tmp/.cache/uv

USER 10001:10001
WORKDIR /var/lib/ilekun
EXPOSE 8690
ENTRYPOINT ["/usr/local/bin/ilekun"]
CMD ["-config", "/run/ilekun/config.yaml"]
