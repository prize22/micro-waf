# micro-waf

An inline reverse-proxy web application firewall (micro-WAF) in Go — a single static binary that sits in front of any `.com` web app, REST/GraphQL API, VPS service, or containerized workload and enforces a small, declarative, auditable rule set.

> **Scope.** This repository is Repo #1 of a three-tool defensive suite: the inline reverse-proxy / micro-WAF **only**. The SSRF egress sidecar and the runtime process guard live in separate repositories and are deliberately not part of this codebase.

## Status

| Stage | Scope | State |
|-------|-------|-------|
| **1** | Repo bootstrap, config schema, strict YAML validator, multi-host router | done |
| **2** | Iterative anti-evasion normalizer, rule engine, benign + encoded-attack regression corpora | done |
| **3** | `httputil.ReverseProxy` middleware, `trusted_proxies` IP extraction, token-bucket rate limiting, atomic hot-reload, redacting JSON logs | done |
| **4** | TLS/ACME wiring, graceful shutdown, health/metrics, packaging (Dockerfile/systemd), release prep | done |

Release notes: [`docs/releases/v0.1.0.md`](docs/releases/v0.1.0.md).

## Quickstart

```sh
# validate config
go run ./cmd/waf -config policies/default.yaml

# run the HTTP data plane (Stage 4: TLS/redirect/admin supported via config)
go run ./cmd/waf -serve -config policies/default.yaml

# build a static binary
go build -trimpath -ldflags="-s -w" -o waf ./cmd/waf
./waf -serve -config /etc/micro-waf/config.yaml -log-file /var/log/micro-waf/waf.log -admin-listen 127.0.0.1:9090
```

## Deployment topologies

### 1) `.com` / VPS behind CDN or L7 LB (Cloudflare / ALB / Nginx / Caddy)
Terminate public TLS at the edge. Run micro-waf on an internal listener and **only** trust forwarded headers from the edge CIDRs.

```yaml
server:
  http_listen: ":8080"
  tls:
    mode: disabled        # TLS terminated upstream
  admin_listen: "127.0.0.1:9090"   # keep metrics internal
trusted_proxies:
  - 173.245.48.0/20        # example Cloudflare range (use the real published ranges)
  - 103.21.244.0/22
```

**Security note:** `X-Forwarded-For` / `CF-Connecting-IP` are trusted **only** when the immediate peer is inside `trusted_proxies`. If `trusted_proxies` is empty (or the peer is not trusted), forwarded headers are ignored and the peer IP is used. `0.0.0.0/0` and `::/0` are rejected by config validation.

### 2) Direct TLS on a VPS (`:443`)
Manual PEM:

```yaml
server:
  http_listen: ":80"
  https_listen: ":443"
  redirect_http_to_https: true
  admin_listen: "127.0.0.1:9090"
  tls:
    mode: manual
    cert_file: /etc/micro-waf/tls/fullchain.pem
    key_file:  /etc/micro-waf/tls/privkey.pem
```

ACME/autocert (scoped to configured non-wildcard route hosts; HTTP-01 challenge served on `http_listen`):

```yaml
server:
  http_listen: ":80"
  https_listen: ":443"
  redirect_http_to_https: true
  tls:
    mode: acme
    acme:
      enabled: true
      email: ops@example.com
      cache_dir: /var/lib/micro-waf/acme
```

Missing/unreadable manual cert/key files fail loudly at startup (and reload validation/build where applicable).

### 3) API sidecar / internal service
Run on loopback or an internal port in front of an app process; no public TLS required.

```yaml
server:
  http_listen: "127.0.0.1:8080"
  tls:
    mode: disabled
```

### 4) Optional Docker (no Compose required)
```sh
docker build -t micro-waf:local .
docker run --rm -p 8080:8080 \
  -v $(pwd)/policies/default.yaml:/etc/micro-waf/config.yaml:ro \
  micro-waf:local -serve -config /etc/micro-waf/config.yaml
```
The image runs as non-root (`distroless` nonroot user). Mount certs/config as needed.

### systemd
See [`deploy/micro-waf.service`](deploy/micro-waf.service). `SIGHUP` reloads config (validate-then-swap; old runtime kept on failure) and reopens the log file for `logrotate`.

## Config reference (high level)

See [`policies/default.yaml`](policies/default.yaml) for a working annotated example.

- `default_mode`: `enforce` | `monitor` (route can override).
- `server`: `http_listen`, optional `https_listen`, `redirect_http_to_https`, `admin_listen`, `tls.mode` (`disabled|manual|acme`), manual cert/key or ACME.
- `trusted_proxies`: CIDRs of real edge proxies (never `0.0.0.0/0` / `::/0`).
- `normalizer`: `max_decode_rounds`, JSON extraction bounds.
- `upstream_tls`: timeout / handshake timeout defaults.
- `policies[].rules[]`: declarative rules.
- `routes[]`: host + path_prefix routing and per-route overrides.

### Rule model
Targets: `uri_normalized`, `query`, `body_text`, `body_json_values`, `header` (named), `method`, `host`, `client_ip`.
Operators: RE2 `pattern/regex`, `contains_any`, `cidr` (IP/CIDR; IPv4-mapped IPv6 normalized). Composition: legacy single predicate, `match`, `all_of`, `any_of`.
Actions: `allow` (terminal), `log` (continues evaluation), `block`, `challenge` (terminal; `status_code` 400–599, default 403).
Exceptions: legacy regex list, or structured `paths` / `required_headers` (independent OR semantics in V1).

## Security & operational notes

- **Strict config/load:** unknown fields, duplicate keys, bad regexes/CIDRs, duplicate route keys/rule IDs/upstream URLs are rejected. Invalid reloads keep the last good runtime.
- **Normalization (anti-evasion):** iterative percent-decode (bounded, flags over-encoding/loops), path canonicalization (backslash/`//`/dot-segment resolution, lexical `..` handling), control/NUL/invalid-UTF8 flags, bounded JSON scalar extraction (depth/value/byte caps). Original request metadata is not mutated.
- **XFF safety:** forwarded client IP is used only for trusted peers; untrusted peers cannot spoof client identity.
- **Rate limiting:** per-route token bucket, keyed by `client_ip` (default) or `header:<name>` with fallback to client IP; bounded memory with TTL eviction.
- **Logging:** JSON lines with `request_id` correlation; sensitive headers (`Authorization`, `Cookie`, `Set-Cookie`, API keys/tokens/secrets) are redacted.
- **Admin endpoints:** bind `server.admin_listen` to an internal address. `/healthz` (liveness), `/readyz` (active runtime ready), `/metrics` (Prometheus text: requests/blocked/monitor/429/upstream errors/reload failures/successes).
- **No DNS resolution** in CIDR/IP matching.
- **Certs:** manual cert/key load errors fail loudly. ACME is scoped to configured non-wildcard route hosts and uses HTTP-01 on `http_listen`.

## V1 limitations (honest)

- Rule engine is deterministic/RE2-based (no ML, no JS challenge solver, no bot score).
- Body inspection is bounded and buffered up to `max_body_bytes` (large streaming bodies are not fully inspected).
- No TLS session ticket/key rotation controls beyond Go defaults; no mTLS client auth.
- No distributed rate-limit state (in-process only).
- ACME supports non-wildcard hosts (HTTP-01); wildcard/DNS-01 not implemented.
- No admin API for rule editing (reload is file + SIGHUP / process restart).
- Metrics are basic counters (no per-route labels to avoid cardinality blowup).

## Development

```sh
gofmt -l .
go vet ./...
go test ./... -count=1
```

## Layout

```
cmd/waf/            entry point (-config validation, -serve data plane)
internal/config/    schema, strict YAML load, semantic validation
internal/normalize/ anti-evasion normalization & JSON extraction
internal/rules/     rule model, validation, match engine
internal/router/    host+longest-prefix route matching
internal/proxy/     client IP extraction, runtime, handler, reverse proxy
internal/ratelimit/ token bucket limiter
internal/logger/    redacting JSON logger (SIGHUP reopen)
internal/metrics/   Prometheus-style counters
policies/           sample config
deploy/             systemd unit
Dockerfile          optional container build
```
