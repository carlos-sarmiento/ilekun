FROM golang:alpine AS build
WORKDIR /src
COPY go.mod main.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/hello .

FROM alpine:latest
COPY --from=build /out/hello /usr/local/bin/hello
RUN chmod a+rx /usr/local/bin/hello
USER 1025:1025
ENTRYPOINT ["/usr/local/bin/hello"]
