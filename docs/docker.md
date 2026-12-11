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
to completion and exits with its status**:

| exit code | meaning |
|-----------|---------|
| `0` | scan completed, no findings |
| `1` | scan completed with findings, **or** the scan errored mid-run |
| `2` | usage / authorization error (bad flags, unresolved `--auth`, etc.) |

There is no shared in-container state between runs — a scheduler can fan out as
many as it likes. Mount a volume at `/work/engagements` to collect the session
artifacts (the `engagements/<engagement_id>/<session_id>/` tree).

> **Bind-mount ownership (Linux).** The container runs as the non-root user
> `agentsploit` (uid 10001). A **host bind mount** keeps the host directory's
> ownership, so uid 10001 cannot write to it unless you either run as a matching
> user with `--user "$(id -u):$(id -g)"` (shown below) or `chown 10001:10001` the
> host directory first. (Docker Desktop on macOS/Windows remaps bind ownership
> automatically, which is why this only bites on native Linux.) To avoid the
> issue entirely, use a **named volume** — it inherits the image's uid-10001
> ownership on first creation: `-v agentsploit-engagements:/work/engagements`.

```bash
mkdir -p engagements

# Scan a reachable MCP server, writing JSON to a host bind mount. --user makes
# the process run as you (the owner of ./engagements) so the writes succeed.
docker run --rm \
  --user "$(id -u):$(id -g)" \
  -v "$PWD/engagements:/work/engagements" \
  -v "$PWD/auth.yaml:/work/auth.yaml:ro" \
  agentsploit:latest \
  scan mcp http://target-host:8080 \
    --auth /work/auth.yaml \
    -f json -o /work/engagements/scan.json
```

Supply the engagement authorization by mounting an `auth.yaml` into `/work` (as
above). For local/mock targets you can use `--training` instead of `--auth`.

The exit code makes it CI-friendly — distinguish an error from findings rather
than treating every non-zero as a finding:

```bash
docker run --rm --user "$(id -u):$(id -g)" \
  -v "$PWD/engagements:/work/engagements" \
  -v "$PWD/auth.yaml:/work/auth.yaml:ro" \
  agentsploit:latest scan mcp "$TARGET" --auth /work/auth.yaml
case $? in
  0) echo "clean" ;;
  1) echo "findings (or scan error)" ;;
  *) echo "usage/auth error" ;;
esac
```

## Web API / UI

```bash
docker compose up --build
# -> http://localhost:8800
```

The compose service runs `agentsploit serve --host 0.0.0.0` (the CLI defaults to
`localhost`, which is unreachable from outside the container) against a named
`agentsploit-engagements` volume (writable by the non-root container user; see
the bind-mount note above for why a host bind is avoided here). Inspect or export
its contents with `docker compose cp` / `docker run -v agentsploit-engagements:…`.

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
