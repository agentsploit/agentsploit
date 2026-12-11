# Running AgentSploit in a container

The image packages the `agentsploit` CLI as a reproducible, non-root container
so it can run as a **stateless job** (one scan per invocation) under a scheduler
such as Breach360, or as the long-running **web API / UI**.

## Build

```bash
docker build -t agentsploit:latest .
```

The build is multi-stage: a builder stage produces a wheel (pure-Python; the
prebuilt web frontend is bundled in via hatchling's `artifacts` directive, so no
Node toolchain is needed), and the runtime stage installs just that wheel into a
slim image running as the non-root user `agentsploit` (uid 10001).

## Stateless scan job (the engine model)

The entrypoint is the `agentsploit` CLI, so each `docker run` executes **one job
to completion and exits with its status** (`0` = no findings, `1` = findings or
error). There is no shared in-container state between runs — a scheduler can fan
out as many as it likes. Mount a volume at `/work/engagements` to collect the
session artifacts (the `engagements/<engagement_id>/<session_id>/` tree):

```bash
mkdir -p engagements

# Scan a reachable MCP server, writing JSON to the mounted volume:
docker run --rm \
  -v "$PWD/engagements:/work/engagements" \
  agentsploit:latest \
  scan mcp http://target-host:8080 \
    --auth /work/auth.yaml \
    -f json -o /work/engagements/scan.json
```

Supply the engagement authorization by mounting an `auth.yaml` into `/work`
(e.g. `-v "$PWD/auth.yaml:/work/auth.yaml:ro"`). For local/mock targets you can
use `--training` instead of `--auth`.

Redact secrets/PII from the report and the persisted manifest with `--mask`
(canary tokens are always preserved).

The exit code makes it CI-friendly:

```bash
docker run --rm -v "$PWD/engagements:/work/engagements" agentsploit:latest \
  scan mcp "$TARGET" --auth /work/auth.yaml && echo "clean" || echo "findings"
```

## Web API / UI

```bash
docker compose up --build
# -> http://localhost:8800
```

The compose service runs `agentsploit serve --host 0.0.0.0` (the CLI defaults to
`localhost`, which is unreachable from outside the container) against the mounted
`./engagements` volume.

- **Read-only by default.** Without an `--auth` file the UI can browse past
  sessions but cannot launch scans. To enable running scans from the UI, mount
  an authorization file and add `--auth /work/auth.yaml` to the service
  `command` (or `--training` for local/mock targets only).
- **API token.** The `/api/*` routes require a bearer token; `serve` writes/reads
  the admin token under the container user's home. Retrieve it from the service
  logs or the token file inside the container when wiring up an external client.
- **Health.** The compose healthcheck is a TCP liveness probe on port 8800 (the
  API router requires a token, so a strict `200` check isn't meaningful).

## Reproducibility notes

- The base image is pinned by tag (`python:3.12-slim-bookworm`). For a fully
  reproducible image, pin it by digest (`python:3.12-slim-bookworm@sha256:...`).
- The project declares dependencies with `>=` floors and ships no lockfile, so
  transitive versions resolve at build time. For byte-reproducible deps, build
  the wheel against a pinned constraints file (`pip install -c constraints.txt`).

## Not in this image: externalized job store

The web API's `JobStore` (`web/jobs.py`) is per-process in-memory with a
concurrency cap and no persistence, queue, or tenancy key. Horizontal scaling
and multi-tenant scheduling (ask #3) need that store externalized behind a
shared backend — that is the next step for an embeddable engine, deliberately
out of scope for this image, which already covers the stateless single-job and
single-instance web models.
