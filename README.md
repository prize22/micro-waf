# micro-waf

An inline reverse-proxy web application firewall (micro-WAF) in Go — a
single static binary that sits in front of any `.com` web app, REST/GraphQL
API, VPS service, or containerized workload and enforces a small,
declarative, auditable rule set.

> **Scope.** This repository is Repo #1 of a three-tool defensive suite:
> the inline reverse-proxy / micro-WAF **only**. The SSRF egress sidecar
> and the runtime process guard live in separate repositories and are
> deliberately not part of this codebase.

## Status — Stage 1 of 4

| Stage | Scope | State |
|-------|-------|-------|
| **1** | Repo bootstrap, config schema, strict YAML validator, multi-host router | done |
| **2** | Iterative anti-evasion normalizer, rule engine, benign + encoded-attack regression corpora | done |
| **3** | `httputil.ReverseProxy` middleware, `trusted_proxies` IP extraction, token-bucket rate limiting, atomic hot-reload, redacting JSON logs | done |
| 4 | TLS/ACME wiring, graceful shutdown, health/metrics, packaging (Dockerfile/systemd), release | planned |

## Quickstart

```sh
# validate the bundled sample configuration
go run ./cmd/waf -config policies/default.yaml

# build the binary
go build -o waf ./cmd/waf
./waf -check
```

Stage 1 implements configuration loading and strict validation only.
`-serve` (the proxy data path) arrives in Stage 3.

## Edge topologies

1. **Direct TLS** — the WAF terminates `:443` itself (manual PEM per host
   or ACME, wired in Stage 4), optionally redirecting `:80` with `308`.
2. **Behind CDN/LB** — Cloudflare, ALB, nginx, Caddy…: leave
   `https_listen` empty and enumerate `trusted_proxies` CIDRs. Only those
   proxies' `X-Forwarded-For` / `CF-Connecting-IP` headers are trusted;
   every other client's forwarding headers are ignored. `0.0.0.0/0` and
   `::/0` are rejected because they would make every client trusted.
3. **Upstream TLS controls** — per-upstream SNI override
   (`tls_server_name`) and `tls_insecure_skip_verify` (defaults to
   `false`), plus global handshake/total timeouts.

## Configuration at a glance

See [`policies/default.yaml`](policies/default.yaml) — a fully annotated,
loadable sample. Highlights:

- **Strict by construction.** Unknown fields, duplicate keys, unknown
  policies, malformed hosts/prefixes, bad regexes, duplicate rule IDs and
  duplicate upstream URLs are all rejected at load time. A configuration
  that cannot be fully validated never becomes active — the foundation for
  Stage 3's atomic hot-reload.
- **Deterministic routing.** Requests match on normalized `Host`
  (case-folded, port-stripped) plus the longest `path_prefix`, with exact
  hosts beating `*.wildcards` and boundary-aware prefixes (`/api` matches
  `/api/users` but not `/apifoo`).
- **ReDoS-safe rules.** Patterns are RE2 (linear-time matching), bounded
  in length, compiled at load time, and restricted to bounded targets
  (`uri_normalized`, `query`, `body_text`, `body_json_values`).
- **Per-route overrides.** `mode` (`monitor`/`enforce`), `rate_limit`,
  `max_body_bytes`, and `policies` can all be tuned per route on top of
  fleet-wide defaults.

## Design notes (later stages, already shaped)

- Structured JSON logs redact `Authorization`, `Cookie`, and API-key
  headers and attach a `request_id` correlation ID (Stage 3).
- Hot-reload validates the incoming document completely before swapping
  the active router (Stage 3).

## Development

```sh
go test ./...
go vet ./...
gofmt -l .
```

Package layout:

```
cmd/waf/            entry point (Stage 1: strict config check)
internal/config/    schema, strict YAML load, semantic validation
internal/rules/     rule/policy model, compile-time validation
internal/router/    normalized-host + longest-prefix matching
policies/           sample configuration bundles
```