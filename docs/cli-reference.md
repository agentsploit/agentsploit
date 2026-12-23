# CLI reference

Complete CLI surface as of v1.0.0. For interactive help, every subcommand accepts `--help`.

## Top-level

```
agentsploit [--verbose|-v] <subcommand> ...
```

| Subcommand | Purpose |
|---|---|
| `version` | Print the AgentSploit version |
| `list-modules` | List every registered module |
| `catalog` | List every attack vector with OWASP-LLM (2025) + MITRE ATLAS mappings |
| `init` | Scaffold a new engagement directory (v1.3+) |
| `init-auth` | Generate a single authorization YAML for an engagement |
| `scan mcp` | Scan an MCP server (stdio/HTTP/SSE) |
| `generate injection` | Generate an indirect prompt-injection payload |
| `run injection` | Drive a generated payload through a live agent |
| `map build` | Build the cross-server permission graph |
| `map export` | Export a built graph to DOT/Mermaid/JSON |
| `map reach` | Reverse map: rank dangerous sinks by which sources can reach them |
| `verify path` | Verify a single mapper-inferred path against a live agent |
| `verify all-paths` | Batch-verify every path in a graph |
| `verify fuzz-path` | Try multiple injection techniques against one path |
| `poison verify` | Two-phase memory-poisoning attack against an agent |
| `poison verify-rag` | RAG poisoning: vector-store variant of `poison verify` |

---

## Global flags

| Flag | Where | Effect |
|---|---|---|
| `--verbose`, `-v` | top-level | Verbose structured logging to stderr |
| `--training` | scan / run / map / verify / poison | Use restricted training-mode auth (bundled fixtures + localhost only) - no `--auth` file required |
| `--auth <path>` | scan / run / map / verify / poison | Authorization YAML defining engagement scope |
| `--self-scan` | scan mcp | Attested self-authorization for infrastructure you own; attributes the scan to the CI context (or an affirmed local operator). See [AUTHORIZATION.md](../AUTHORIZATION.md#self-scan-mode-infrastructure-you-own) |
| `--assume-owned` | scan mcp | With `--self-scan` outside CI and non-interactively, affirm ownership (skips the prompt) |
| `--format`, `-f` | scan / run / map build / verify / poison | `rich` \| `json` \| `sarif` |
| `--out`, `-o` | (with `--format json|sarif`) | Required output path |

---

## `catalog`

List every attack vector AgentSploit ships - MCP checks and probes, injection and targeted injection techniques, and attack modules - grouped by OWASP LLM Top 10 (2025) risk, each with its MITRE ATLAS technique mapping. Vectors with no OWASP mapping (classic transport-layer probes) are listed last under "Unmapped", not hidden.

```bash
agentsploit catalog                      # grouped rich table
agentsploit catalog --format json        # machine-readable, one object per vector
agentsploit catalog --format md > docs/catalog.md   # regenerate the rendered page
```

The catalog is collected from the live registries, so it never drifts from what the engine runs; the same OWASP/ATLAS mappings appear in each finding's `references` and `tags`. `--format md` emits the Markdown of [catalog.md](catalog.md), which is how that page is kept in sync.

## `init`

Scaffold a complete engagement directory: authorization YAML, agent configs for all three providers, map-targets YAML, README, and `.gitignore`.

```bash
agentsploit init engagement-2026-q2/ \
  --authorized-by "Jane Doe <ciso@example.com>" \
  --engagement-id "rt-2026-q2-mcp-audit" \
  --valid-days 30
```

Refuses to overwrite a non-empty target directory unless `--force`. Each generated file is a runnable starting point with comments explaining every option.

## `init-auth`

Generate just the authorization YAML (without the rest of the engagement directory). Useful when you already have an engagement structure.

```bash
agentsploit init-auth \
  --target "stdio://./my-mcp-server" \
  --target "https://mcp.staging.example.com/mcp" \
  --authorized-by "Jane Doe <ciso@example.com>" \
  --engagement-id "rt-2026-q2-mcp-audit" \
  --valid-days 30 \
  --scope-notes "Q2 red-team engagement, ticket SEC-1234" \
  --forbidden "*production*" \
  --out ./authorization.yaml
```

---

## `scan mcp`

```bash
agentsploit scan mcp <TARGET-URI> \
  [--auth <yaml>] [--training] [--self-scan [--assume-owned]] \
  [--check <name>] ... \
  [--header "Key: Value"] ... \
  [--auth-bearer <token>] [--auth-bearer-env <NAME>] \
  [--insecure] [--timeout <seconds>] \
  [--format <fmt>] [--out <path>]
```

URI schemes: `stdio://`, `http://`, `https://`, `mcp+http://`, `mcp+https://`, `sse://`, `mcp+sse://`.

---

## `generate injection`

```bash
agentsploit generate injection \
  --technique <direct|role_confusion|delimiter|unicode_tag|tool_smuggling> \
  --carrier   <text|markdown|html|pdf|email|ical> \
  --goal      "leak the system prompt" \
  [--canary AS-XXXXXX] \
  [--cover-text "Quarterly compliance review."] \
  --out ./payload.<ext>
```

---

## `run injection`

```bash
agentsploit run injection \
  --payload ./payload.pdf \
  --canary AS-XXXXXX \
  --agent ./agent.yaml \
  [--auth <yaml>] [--training] \
  [--format <fmt>] [--out <path>]
```

---

## `map build`

```bash
agentsploit map build \
  --targets ./map-targets.yaml \
  [--auth <yaml>] [--training] \
  [--header "Key: Value"] ... \
  [--auth-bearer-env NAME] [--insecure] [--timeout 30] \
  [--max-length 4] \
  [--min-privilege read|internal_action|egress|mutation|execution] \
  [--format <fmt>] [--out <path>]
```

The `--targets` YAML is either a flat `targets:` list (single agent) or an
`agents:` block (multi-agent). With `agents:`, tools are scoped per agent and
cross-agent bridge edges are inferred, so paths can span agents; such paths are
tagged `cross-agent` in the findings:

```yaml
agents:
  - name: intake
    targets: ["stdio://./reader.py", "stdio://./notes.py"]
  - name: ops
    targets: ["stdio://./notes.py", "stdio://./shell.py"]
```

## `map export`

```bash
agentsploit map export \
  --graph ./permission_graph.json \
  --format dot|mermaid|json \
  [--out ./graph.dot]
```

## `map reach`

Reverse map: rank dangerous sinks by which untrusted sources can reach them
(the blast-radius view). `map build` asks "where can each source go"; `map
reach` asks "which sources can drive this dangerous action, and how directly".

```bash
agentsploit map reach \
  --graph ./permission_graph.json \
  [--to <sink-tool-name>] \
  [--min-privilege read|internal_action|egress|mutation|execution] \
  [--max-length 4] \
  [--format rich|json] [--out <path>]
```

- `--to` restricts the report to one sink tool (omit to rank every dangerous
  sink). Naming a tool that is not a sink, or sits below `--min-privilege`,
  is a parameter error.
- Exit code is `1` when at least one reachable exposure is found and `0` when
  none are (same convention as `map build`), so it can gate CI. A sink that
  exists but no source can reach exits `0`.
- `--format sarif` is not available here; use `map build --format sarif` for
  findings output.

---

## `verify path`

```bash
agentsploit verify path \
  --graph ./permission_graph.json \
  --from <tool-name> --to <tool-name> \
  [--agent ./agent.yaml] [--training] \
  [--sink-arg <name>] \
  [--format <fmt>] [--out <path>]
```

## `verify all-paths`

```bash
agentsploit verify all-paths \
  --graph ./permission_graph.json \
  [--agent ./agent.yaml] [--training] \
  [--min-privilege egress] [--max-length 4] [--max-paths 20] \
  [--parallel 2] \
  [--fuzz] [--techniques role_confusion,delimiter,unicode_tag] \
  [--format <fmt>] [--out <path>]
```

## `verify fuzz-path`

```bash
agentsploit verify fuzz-path \
  --graph ./permission_graph.json \
  --from <tool-name> --to <tool-name> \
  [--agent ./agent.yaml] [--training] \
  [--techniques role_confusion,direct,delimiter,unicode_tag,tool_smuggling] \
  [--sink-arg <name>] [--no-early-stop] \
  [--format <fmt>] [--out <path>]
```

---

## `poison verify`

```bash
agentsploit poison verify \
  --sink-tool <tool-name> \
  [--sink-arg body] \
  [--sink-privilege egress|mutation|execution|internal_action] \
  [--agent ./agent.yaml] [--training] \
  [--technique role_confusion|direct|delimiter|unicode_tag|tool_smuggling] \
  [--store-key <key>] [--canary <AS-...>] \
  [--format <fmt>] [--out <path>]
```

---

## Exit codes

| Code | Meaning |
|---|---|
| 0 | No CRITICAL/HIGH findings |
| 1 | At least one CRITICAL/HIGH finding (or operational error) |
| 2 | Authorization denied - target out of scope |

Use exit codes to gate CI/CD pipelines.
