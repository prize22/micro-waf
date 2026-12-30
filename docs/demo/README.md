# Virtual-patching demo (snippet -> block exploit, allow benign)

This demo shows the virtual-patching flow:

1. `docs/demo/findings.json` contains a sample finding (`/search`, param `q`, SQLi).
2. `cmd/waf -snippet-in` generates a schema-valid rule snippet.
3. A local WAF is started in **enforce** mode with that generated rule in front of a dummy backend.
4. Proof: malicious request is blocked (`403`), benign request passes (`200`).

## Run

```sh
bash docs/demo/run.sh
```

Requirements: `go`, `python3`, `curl` available locally. Runs fully local (dummy backend on localhost). No external services.

## Notes

- This demonstrates native-rule virtual patching (`-snippet-in` / `internal/rules`).
- It does **not** require Coraza/CRS.
- The repo's shipped default policy remains `monitor` by default; the demo uses an explicit enforce config for proof.
