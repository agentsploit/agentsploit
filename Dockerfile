# syntax=docker/dockerfile:1

# ---- builder: build a wheel (pure-Python; bundles the prebuilt web frontend) ----
# Pinned by tag. For a fully reproducible image, pin by digest instead, e.g.
#   FROM python:3.12-slim-bookworm@sha256:<digest> AS builder
FROM python:3.12-slim-bookworm AS builder

WORKDIR /src
RUN pip install --no-cache-dir build==1.2.2.post1

# Only what the build backend needs. The version is static in pyproject, so no
# git metadata is required; the prebuilt frontend under src/.../web/frontend is
# shipped into the wheel via hatchling's `artifacts` directive.
COPY pyproject.toml README.md ./
COPY src ./src
RUN python -m build --wheel --outdir /dist

# ---- runtime: install the wheel into a slim, non-root image ----
FROM python:3.12-slim-bookworm AS runtime

LABEL org.opencontainers.image.title="AgentSploit" \
      org.opencontainers.image.description="Offensive security framework for AI agents and MCP servers" \
      org.opencontainers.image.source="https://github.com/agentsploit/agentsploit" \
      org.opencontainers.image.licenses="Apache-2.0"

ENV PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# Non-root runtime user; /work is the writable cwd where ./engagements lands.
RUN useradd --create-home --uid 10001 agentsploit \
    && mkdir -p /work/engagements \
    && chown -R agentsploit:agentsploit /work

COPY --from=builder /dist/*.whl /tmp/
RUN pip install --no-cache-dir /tmp/*.whl && rm -f /tmp/*.whl

USER agentsploit
WORKDIR /work

# Artifacts are written to ./engagements (relative to WORKDIR). Mount a volume
# here to persist them across one-shot `docker run` job invocations.
VOLUME ["/work/engagements"]

# Stateless job entrypoint: each `docker run` executes one CLI invocation to
# completion and exits with its status (0 = no findings, 1 = findings or a scan
# error, 2 = usage/auth error), so a scheduler (e.g. Breach360) can fan out jobs
# without any shared state. On a Linux host bind mount, run as a user that owns
# the mounted dir (`--user "$(id -u):$(id -g)"`) or use a named volume, since the
# non-root uid 10001 cannot write a host-owned bind mount. See docs/docker.md.
#
#   docker run --rm --user "$(id -u):$(id -g)" \
#       -v "$PWD/engagements:/work/engagements" -v "$PWD/auth.yaml:/work/auth.yaml:ro" \
#       agentsploit scan mcp http://target:8080 --auth /work/auth.yaml -f json -o /work/engagements/scan.json
#
# For the long-running web API/UI instead, see docker-compose.yml.
ENTRYPOINT ["agentsploit"]
CMD ["--help"]
