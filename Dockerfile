# syntax=docker/dockerfile:1
# Multi-stage build for micro-waf. No Docker Compose prerequisite.
FROM golang:1.26-alpine AS build
WORKDIR /src
RUN apk add --no-cache ca-certificates git
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/waf ./cmd/waf

FROM gcr.io/distroless/static-debian12:nonroot
WORKDIR /
COPY --from=build /out/waf /usr/local/bin/waf
COPY policies/default.yaml /etc/micro-waf/default.yaml
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/waf"]
CMD ["-config", "/etc/micro-waf/default.yaml"]
