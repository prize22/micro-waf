# micro-waf

**micro-waf** is a small, inline **reverse-proxy Web Application Firewall** written in Go. You put it in front of a web app or API, and it inspects every request before that request reaches your backend.

In plain English: it sits between the internet (or your CDN/load balancer) and your real service. It cleans up tricky/obfuscated request data (so attackers can’t hide payloads with encoding tricks), checks requests against simple YAML rules you control, rate-limits abusive traffic, and writes redacted JSON audit logs. If a request looks bad, it can block it in `enforce` mode—or just log what *would* have been blocked in `monitor` mode while you tune rules safely.

It is built for real-world deployment shapes: a `.com` behind Cloudflare/Nginx/ALB, a VPS with direct TLS, an internal API sidecar, or a container. It ships as a single Go binary (Docker optional).

> **Scope.** This repository is **Repo #1** of a three-tool defensive suite: the inline reverse-proxy / micro-WAF only. 
## Status & release

| Stage | Scope | State |
|---|---|---|
| **1** | Repo bootstrap, config schema, strict YAML validator, multi-host router | done |
| **2** | Iterative anti-evasion normalizer, rule engine, benign + encoded-attack regression corpora | done |
| **3** | Reverse-proxy middleware, `trusted_proxies` IP extraction, token-bucket rate limiting, atomic hot-reload, redacting JSON logs | done |
| **4** | TLS/ACME wiring, graceful shutdown, health/metrics, packaging (Dockerfile/systemd), release prep | done |

Release notes: [`docs/releases/v0.1.2.md`](docs/releases/v0.1.2.md) | previous: [`v0.1.0`](docs/releases/v0.1.0.md)

## Shipped default policy (what `policies/default.yaml` actually covers)

`policies/default.yaml` is a runnable starter policy (**monitor mode** by default for safe rollout; flip to `enforce` after shadow verification). It currently ships with these baseline rule groups:

- **SQLi (block/log-by-mode):** `UNION`/`UNION ALL`/`UNION(SELECT...)` shapes (incl. comment/whitespace/paren evasions), boolean tautologies such as `OR 'a'='a'` / `OR 1=1`, stacked markers (`/* */`, `; DROP/ALTER/...`), and time-based probes (`SLEEP(...)`, `BENCHMARK(...)`, `WAITFOR DELAY`) across `query`, `body_text`, `body_json_values`, URI, and selected headers (`Cookie`, `User-Agent`).
- **CMD injection (block):** shell metacharacters/command substitution (`;`, backticks, `$()`, `&&`, `||`) and common command launchers (`curl`, `wget`, `nc`, `bash`, etc.) across query/body/JSON values.
- **Path traversal / sensitive-path probing (block):** raw/encoded/backslash traversal variants and sensitive paths (`/etc/passwd`, `/proc/self`, Windows system paths, `.git`, `.env`, `.ssh`) across `uri_raw`/`uri_decoded`/`uri_normalized`, query, and body targets.
- **XSS (block/log-by-mode):** common markup/handler indicators (`javascript:`, event-handler attributes on risky tags, `<svg ... on...>`, script-src/closing-script markers) across query/body/JSON/headers. Bare prose mentions like `<script>` without executable tag context are intentionally not blocked (trade-off).
- **SSRF metadata hints (block/log-by-mode):** link-local/metadata endpoint indicators (e.g. `169.254.169.254`, `metadata.googleinternal`).
- **Noisy probes (log):** common admin/dotfile probes logged (not blocked) as a signal.

The default policy intentionally has **no broad param-name exceptions** (no `q=` bypass). Tune false positives with narrow, structured exceptions (`exceptions.paths`, required header matches) scoped to the rule/route you mean.

**False-positive trade-offs (shipped):** rules are structural/multi-signal to reduce noise, so some benign text passes: `learn python programming`, `best perl books`, `issue #42`, `a;b`, `credit union select account`, prose `2 and 2 = 4`, prose `--`, and `../../utils` in content. This also means novel/obfuscated attacks can evade these baseline rules—use monitor-first tuning and add scoped rules for your app.

## Out of scope / limitations (be explicit)

- **Not full CRS/WAF parity.** This is a small, auditable baseline rule engine (RE2 predicates), not a ModSecurity/OWASP CRS replacement. Coraza+CRS engine selection exists in config validation but **is explicitly rejected at load in this build** because no offline pinned/embedded CRS bundle is vendored here; native engine is the active engine.
- **No full protocol/parser coverage.** It inspects normalized request metadata, query strings, bounded bodies, extracted JSON scalar values, and bounded `multipart/form-data` text fields/filenames (part/field/total caps). It does not deeply parse every content type (XML, GraphQL AST, binary formats, etc.).
- **No streaming-body / chunk-by-chunk inspection.** Bodies are read up to `max_body_bytes` for inspection, then forwarded.
- **Compressed bodies:** bounded `gzip`/`deflate` are decompressed for inspection (output capped). Invalid encodings return `400`; unsupported encodings (e.g. `br`) return `415`; oversized decoded bodies return `413`. `fail_mode` controls decode/parse inspection faults.
- **No automatic HTTPS/DNS-01 ACME.** ACME is **HTTP-01 only** (port 80 challenge). Use manual certs or an edge-terminated TLS topology for DNS-01/wildcard/complex cases.
- **Rule quality is your responsibility.** Start in `monitor`, review logs, then enforce. Regex rules can miss novel payloads and can also create false positives if written too broadly.

## Monitor vs enforce

- **`monitor`**: evaluate rules and log `monitor_block` / `monitor_challenge` decisions, but forward the request upstream. Use this for safe rollout/tuning.
- **`enforce`**: apply blocking/challenge actions (e.g. `403`/`429`). Use after validating false-positive rate on real traffic.

Invalid configs are rejected and never swapped in (reload/serve fails closed on bad config).

## Hardening controls (current)

- **`fail_mode`**: `closed` (default, fail safe) or `open` (fail open for inspection decode/parse faults; use only with explicit risk acceptance).
- **`max_inflight`**: global in-flight request semaphore (0 disables). Rejects with `503` when saturated.
- **`max_body_bytes_global`**: coarse global concurrent body-memory budget (0 disables). Rejects with `503` when budget is exhausted.
- **`disabled_rule_ids`**: exact-ID kill switch for native rules/virtual patches (no rule-file edit required).
- **WebSocket upgrades** (`Upgrade: websocket` + `Connection: upgrade`): pass-through after route match, trusted-proxy client IP extraction, and rate-limit checks; body buffering/inspection is skipped for the upgrade request.
- **Forwarding hygiene**: spoofed `X-Forwarded-For`/`CF-Connecting-IP`/`True-Client-IP`/`X-Real-IP` stripped; derived client IP set per `trusted_proxies`; no duplicate WAF hop.

## License

MIT — see [`LICENSE`](LICENSE).

## How it works (request pipeline)

For each incoming request, micro-waf processes it in this order:

1. **Trusted-proxy client IP check** — If the immediate peer is in `trusted_proxies`, the WAF safely reads `X-Forwarded-For` / `CF-Connecting-IP` (right-to-left, stripping trusted hops) to get the real client IP. If the peer is *not* trusted, forwarded headers are ignored (anti-spoofing).
2. **Route match** — The request is matched by normalized `Host` (case-folded, port-stripped) + longest boundary-aware `path_prefix`. Exact host beats `*.wildcard` (a wildcard does not match the apex).
3. **Per-route rate limit** — Token-bucket limit is applied (keyed by client IP by default, or a configured header with client-IP fallback). Over-limit requests get `429`.
4. **Body bound / inspection input** — Request bodies are read (bounded by the route’s `max_body_bytes`, default 10 MiB) for `POST`/`PUT`/`PATCH` and also for bounded non-standard/`GET` bodies when present. Oversized bodies are rejected (`413`); allowed bodies are preserved for upstream forwarding. Bounded `gzip`/`deflate` bodies are decompressed for inspection (invalid `400`, unsupported encoding `415`, oversize `413`). Bounded `multipart/form-data` fields/filenames are extracted for inspection (malformed `400`, oversize `413`). WebSocket upgrades bypass body buffering/inspection after route+IP+rate-limit checks.
5. **Anti-evasion normalizer** — The WAF builds *normalized* views for inspection (without mutating original request metadata): iterative percent-decode (bounded, flags loops/over-encoding), query decoding treats `+` as space (form semantics) while path decoding does not, malformed `%` escapes are isolated/flagged without aborting decoding of the rest of the query, path canonicalization (`\`, `//`, dot-segment/`..` lexical resolution), control/NUL/invalid-UTF8 flags, and bounded JSON scalar extraction (depth/value/byte caps). Traversal signals remain inspectable via raw/decoded path targets as well as the canonical normalized path.
6. **Rule engine** — Compiled RE2/predicate rules evaluate targets (`uri_raw`, `uri_decoded`, `uri_normalized`, `query`, `body_text`, `body_json_values`, headers, method, host, client_ip). Actions: `allow`, `log`, `challenge`, `block` (with structured path/header exceptions). The shipped default policy avoids broad param-name exceptions (for example a global `q=` bypass) because a benign parameter must not disable detection for other parameters or the whole request.
7. **Monitor / enforce decision** — In `monitor` mode, matches are logged as “would block/challenge” but the request is forwarded. In `enforce` mode, blocking actions are enforced. Invalid/unsafe config never goes live (validation happens before swap).
8. **Weighted upstream proxy** — Allowed requests are forwarded via `httputil.ReverseProxy` to weighted upstreams (weight `0` drains an upstream), with hop-by-hop header cleanup and redacted JSON audit logging (`request_id`, route, rule, action, status, latency, normalization flags). Outbound forwarding headers are normalized: spoofed client `X-Forwarded-For`/`CF-Connecting-IP`/`True-Client-IP`/`X-Real-IP` are not trusted/passed through; `X-Forwarded-For` is set to the derived client IP (per `trusted_proxies`), and the WAF's own hop is not duplicated.

## Step-by-step guide

### 1) Build / install

**Prerequisite:** Go **1.26.0** (matches `go.mod`).

```sh
# clone
git clone https://github.com/prize22/micro-waf.git
cd micro-waf

# build a static binary
go build -trimpath -ldflags="-s -w" -o waf ./cmd/waf

# (optional) quick help/check
./waf -h
./waf -config policies/default.yaml
```

**Optional Docker (no Docker Compose required):**

```sh
docker build -t micro-waf:local .
docker run --rm -p 8080:8080 \
  -v $(pwd)/policies/default.yaml:/etc/micro-waf/config.yaml:ro \
  micro-waf:local -serve -config /etc/micro-waf/config.yaml
```

The image is multi-stage and runs as a non-root distroless user.

### 2) Write and validate config & rules

Start from [`policies/default.yaml`](policies/default.yaml) (annotated, runnable sample). It shows routes, policies, rule targets/actions, rate limits, and TLS/trusted-proxy examples.

Validate before running (the process exits non-zero on invalid config):

```sh
./waf -config /path/to/config.yaml
```

What validation catches (fail-closed): unknown YAML fields, duplicate keys, bad regexes (RE2), invalid CIDRs/hosts/prefixes, duplicate route keys/rule IDs/upstream URLs, invalid TLS/rate-limit settings, and unknown policy references.

**Minimal route example:**

```yaml
default_mode: monitor
server:
  http_listen: ":8080"
  admin_listen: "127.0.0.1:9090"   # keep admin internal

routes:
  - host: app.example.com
    path_prefix: /
    mode: monitor
    max_body_bytes: 1048576
    rate_limit:
      requests_per_second: 100
      burst: 200
      key: client_ip              # or header:X-Api-Key (falls back to client IP)
    policies: [sqli-basic, traversal-basic]
    upstreams:
      - url: http://127.0.0.1:3000
        weight: 1
```

### 3) Run in `monitor` mode first, then flip to `enforce`

1. Set `default_mode: monitor` (or per-route `mode: monitor`).
2. Start the WAF and send real traffic through it.
3. Review JSON logs for `monitor_block` / `monitor_challenge` decisions and tune rules/exceptions.
4. Flip to `enforce` per-route first, then globally:

```yaml
default_mode: enforce
```

Reload safely (see step 5) — invalid configs are rejected and the last good runtime stays active.

### 4) Choose a deployment topology

#### A. Behind Cloudflare / Nginx / Caddy / ALB (TLS terminated at the edge)
Run micro-waf on an internal listener. **Only** trust forwarded headers from your real edge/CDN CIDRs.

```yaml
server:
  http_listen: ":8080"
  tls:
    mode: disabled                 # TLS is terminated upstream
  admin_listen: "127.0.0.1:9090"

trusted_proxies:
  - 173.245.48.0/20                # EXAMPLE — replace with your CDN/LB real CIDRs
  - 103.21.244.0/22
```

> **Anti-spoofing warning:** `X-Forwarded-For` / `CF-Connecting-IP` are trusted **only** when the immediate peer is inside `trusted_proxies`. If `trusted_proxies` is empty or the peer is not trusted, forwarded headers are ignored and the peer IP is used. `0.0.0.0/0` and `::/0` are rejected. Never widen this to “the whole internet”.

#### B. Direct TLS on a VPS (`:443`)
Manual PEM:

```yaml
server:
  http_listen: ":80"
  https_listen: ":443"
  redirect_http_to_https: true     # 308 redirect on :80
  admin_listen: "127.0.0.1:9090"
  tls:
    mode: manual
    cert_file: /etc/micro-waf/tls/fullchain.pem
    key_file:  /etc/micro-waf/tls/privkey.pem
```

ACME/autocert (non-wildcard route hosts only; HTTP-01 challenge served on `http_listen`):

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

Manual cert/key load/parse errors fail loudly at startup and are re-validated on reload.

#### C. API sidecar / internal service
```yaml
server:
  http_listen: "127.0.0.1:8080"
  tls:
    mode: disabled
```

#### D. Optional systemd
See [`deploy/micro-waf.service`](deploy/micro-waf.service). It runs as a non-root user, enables `SIGHUP` reload, and binds capability for low ports if needed.

```sh
sudo cp ./waf /usr/local/bin/waf
sudo mkdir -p /etc/micro-waf /var/log/micro-waf /var/lib/micro-waf
sudo cp policies/default.yaml /etc/micro-waf/config.yaml
sudo cp deploy/micro-waf.service /etc/systemd/system/micro-waf.service
sudo systemctl daemon-reload
sudo systemctl enable --now micro-waf
```

### 5) Hot-reload, log rotation, and admin endpoints

**Start serving:**

```sh
./waf -serve -config /etc/micro-waf/config.yaml \
  -log-file /var/log/micro-waf/waf.log \
  -admin-listen 127.0.0.1:9090
```

**Hot reload (atomic validate-then-swap):**

```sh
sudo systemctl reload micro-waf
# or directly:
kill -HUP $(pidof waf)
```

`SIGHUP` reopens the log file (for `logrotate`) and reloads config. If the new config is invalid, or manual TLS cert/key material is missing/unreadable/invalid, the reload fails loudly in logs and the **last good runtime stays active**.

**Admin endpoints** (bind to loopback/internal only):

- `GET /healthz` — liveness (`200 ok`)
- `GET /readyz` — readiness / active runtime present (`200 ready`)
- `GET /metrics` — Prometheus-style counters (`micro_waf_requests_total`, `blocked_total`, `monitor_total`, `rate_limited_total`, `upstream_errors_total`, `reload_failures_total`, `reload_success_total`)

Do **not** expose the admin listener on a public interface.

**Logs:** JSON lines to stdout (and optional `-log-file`). Sensitive headers (`Authorization`, `Cookie`, `Set-Cookie`, API keys/tokens/secrets) are redacted.

### 6) Known v0.1.0 limitations

See full notes in [`docs/releases/v0.1.0.md`](docs/releases/v0.1.0.md). Key limits:

- **No wildcard / DNS-01 ACME yet.** ACME is non-wildcard, HTTP-01 only, scoped to configured non-wildcard route hosts.
- **No streaming-only body inspection.** Bodies are buffered/bounded by `max_body_bytes` for inspection; oversized bodies return `413`.
- **`trusted_proxies` must be exact.** Forwarded client IP is trusted only for configured proxy CIDRs; misconfiguration can create spoofing risk (`0.0.0.0/0`/`::/0` rejected).
- **Admin listener must stay internal.** Admin endpoints are separate and opt-in; never publish them publicly.
- No distributed rate-limit state, no mTLS client auth, no JS challenge/bot scoring, no admin rule-edit API, basic counters only.

## Config & rule reference (quick)

See [`policies/default.yaml`](policies/default.yaml) for a full annotated example.

- `default_mode`: `enforce` | `monitor` (route can override)
- `server`: `http_listen`, optional `https_listen`, `redirect_http_to_https`, `admin_listen`, `tls.mode` (`disabled|manual|acme`)
- `trusted_proxies`: real edge/CDN/LB CIDRs only
- `normalizer`: `max_decode_rounds`, JSON extraction bounds
- `upstream_tls`: timeout / handshake timeout defaults
- `policies[].rules[]`: declarative rules
- `routes[]`: host + `path_prefix`, per-route mode/body/rate/policies/upstreams

**Rule model (summary):**
- Targets: `uri_normalized`, `query`, `body_text`, `body_json_values`, `header` (named), `method`, `host`, `client_ip`
- Operators: RE2 `pattern/regex`, `contains_any`, `cidr` (IP/CIDR; IPv4-mapped IPv6 normalized)
- Composition: legacy single predicate, `match`, `all_of`, `any_of`
- Actions: `allow` (terminal), `log` (continues), `block`, `challenge` (terminal; `status_code` 400–599, default 403)
- Exceptions: legacy regex list, or structured `paths` / `required_headers` (independent OR semantics in V1)

## Security notes

- Strict config/load: invalid configs never go live; reloads are atomic.
- No DNS resolution in CIDR/IP matching.
- Request metadata is not mutated by normalization; logs redact sensitive headers.
- Use `monitor` before `enforce` for new rules.
- Keep admin endpoints internal and `trusted_proxies` minimal/exact.

## Development

```sh
gofmt -l .
go vet ./...
go test ./... -count=1
go test -race ./... -count=1
```

## Layout

```text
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
docs/releases/      release notes
Dockerfile          optional container build
```
