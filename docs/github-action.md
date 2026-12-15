# GitHub Action

Scan an MCP server **you own** for agentic-AI vulnerabilities on every push or pull
request, and fail the build (or surface findings in the Security tab) when something
dangerous ships. This is the shift-left companion to the engagement workflow: instead
of an authorized red-team run against someone else's infrastructure, it gates your own
agents and MCP servers in CI.

It wraps `agentsploit scan mcp <target> --self-scan --format sarif`. The `--self-scan`
mode attributes the scan to the CI context (repository, actor, commit, run URL) and
binds scope to exactly the target you name - see
[AUTHORIZATION.md](../AUTHORIZATION.md#self-scan-mode-infrastructure-you-own).

## Quick start

```yaml
permissions:
  contents: read
  security-events: write

jobs:
  agentsploit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - id: agentsploit
        uses: agentsploit/agentsploit@v1
        with:
          target: stdio://./server.py
          # Default is report-only (build stays green; findings surface as
          # annotations). Add `fail-on: error` to gate once findings are tuned.
      - if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: ${{ steps.agentsploit.outputs.sarif-file }}
```

A complete, copy-pasteable workflow is in
[`examples/github-action/scan-mcp.yml`](../examples/github-action/scan-mcp.yml).

## Inputs

| Input | Default | Description |
|---|---|---|
| `target` | *(required)* | MCP URI to scan (`stdio://./server.py`, `http://localhost:8080/mcp`, ...). Must be infrastructure you own or control. |
| `fail-on` | `none` | Fail when a finding at or above this SARIF level is present: `none`, `note`, `warning`, `error`, `any`. Default `none` is report-only (findings still surface as annotations); set `error` to gate on critical/high. |
| `sarif` | `agentsploit.sarif` | Path for the SARIF report. |
| `checks` | *(all)* | Comma/space-separated subset of checks to run. |
| `version` | *(self-pinned)* | PyPI version spec, e.g. `==1.8.0`. Empty self-pins to the release the Action tag points at (reproducible). For always-latest, set `install-spec: agentsploit`. Must support `--self-scan`. |
| `install-spec` | *(none)* | Advanced: `pip install` this instead (e.g. `.` to run against a checkout, or a VCS URL). |
| `python-version` | `3.12` | Python to set up. |
| `working-directory` | `.` | Directory to run the scan from. |

## Outputs

| Output | Description |
|---|---|
| `sarif-file` | Path to the SARIF report. |
| `findings-count` | Number of findings (SARIF results). |

## Rollout posture

New scanners earn trust gradually, so the Action defaults to **report-only**
(`fail-on: none`): it scans, writes SARIF, and surfaces findings as workflow
annotations, but does not fail the build. Review a few runs, confirm the findings
are real for your servers, then tighten to `fail-on: error` (or `warning`/`any`) to
gate merges. This mirrors how teams usually adopt a CI security check: observe
first, enforce once tuned.

## Three ways to consume the result

- **Fail the build** - set `fail-on: error` to break the PR on critical/high findings. The default `none` is report-only (findings surface as annotations but the build stays green).
- **Security tab** - upload the SARIF with `github/codeql-action/upload-sarif`. Findings dedup across runs via their fingerprints. *Note:* on **private** repos this requires GitHub Advanced Security.
- **Build artifact** - no GHAS? Upload the SARIF with `actions/upload-artifact` and read it from the run.

## SARIF carries the attestation

Every report records who authorized the scan - in CI that's the pipeline itself:

```json
"properties": {
  "engagement_id": "selfscan-acme-agent-svc-123",
  "authorized_by": "ci:github.com/acme/agent-svc@octocat (run 123)",
  "auth_hash": "selfscan:f0626b…"
}
```

So each scan is attributable to a verifiable run, not an anonymous invocation.

## Note on releases

The action installs AgentSploit from PyPI, so `--self-scan` support requires a release
that includes it. Pin `version:` to a release at or above that, or use `install-spec: .`
to run against a source checkout (useful for dogfooding before a release is cut).
