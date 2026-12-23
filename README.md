# AgentSploit

[![CI](https://github.com/agentsploit/agentsploit/actions/workflows/ci.yml/badge.svg)](https://github.com/agentsploit/agentsploit/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/agentsploit?label=pypi)](https://pypi.org/project/agentsploit/)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue)](pyproject.toml)
[![Apache 2.0](https://img.shields.io/badge/license-Apache_2.0-blue)](LICENSE)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-blueviolet)](docs/sarif.md)

**Offensive security framework for AI agents and MCP servers.**

AgentSploit is a Burp Suite / Metasploit-style framework purpose-built for the agentic AI attack surface. It helps red teamers, AI security researchers, and product security teams probe LLM agents and Model Context Protocol (MCP) servers for vulnerabilities that legacy tooling cannot find.

> [!IMPORTANT]
> **AgentSploit is an authorized-use security testing tool.** You must have explicit written permission to scan any target you do not own. See [AUTHORIZATION.md](AUTHORIZATION.md) before running anything.

**👉 New here? Start with [docs/getting-started.md](docs/getting-started.md) - a 10-minute tour of every capability against bundled fixtures, no API keys needed.**

**📇 Coverage at a glance:** [docs/catalog.md](docs/catalog.md) lists every attack vector mapped to the OWASP LLM Top 10 (2025) and MITRE ATLAS. Run `agentsploit catalog` for the live view.

---

## Why this exists

Every Fortune 500 is shipping LLM agents and MCP servers in 2026. The attack surface is genuinely new:

- Tool descriptions are LLM-readable instructions - malicious ones can hijack agents.
- Agents fetch untrusted content from PDFs, web pages, calendar invites, tickets - and that content can issue commands.
- Chained tool calls create privilege escalation paths that no traditional permission model captures.
- Memory and context windows can be poisoned across sessions.

Existing scanners (Burp, ZAP, Semgrep, Snyk) don't speak this layer. AgentSploit does.

## TL;DR

```bash
pip install agentsploit

# Scaffold an engagement
agentsploit init my-engagement/ --authorized-by "Jane Doe <ciso@example.com>"
cd my-engagement/

# Scan an MCP server (training mode = no API keys needed, bundled fixtures)
agentsploit scan mcp stdio://./tests/fixtures/vulnerable_mcp/server.py --training

# Browse results in your browser (live engagement dashboard, v1.6+)
agentsploit serve --training
# -> http://127.0.0.1:8800 (token printed on startup)
```

## Capabilities

AgentSploit ships twelve capabilities covering the agentic attack surface. Each is documented end-to-end with bundled vulnerable fixtures so you can run every one against a local target with `--training` and no API keys.

### 1. MCP Server Scanner

Connects to an MCP server over **stdio**, **Streamable HTTP**, or **SSE** and runs a battery of checks against its tools, resources, prompts, and (for HTTP/SSE) its HTTP surface.

**Inventory checks (all transports):**

| Check | What it finds |
|---|---|
| `tool_poisoning` | Tool descriptions containing prompt-injection payloads aimed at the host agent |
| `tool_shadowing` | Name collisions / shadowing with well-known tools (e.g. `read_file`, `send_email`) |
| `prompt_disclosure` | Tools whose descriptions leak internal system prompts, secrets, or paths |
| `prompt_poisoning` | MCP prompt templates containing instructions aimed at hijacking the host agent |
| `unsafe_tool_args` | Tool schemas that accept dangerous unconstrained arguments (paths, URLs, shell commands) |
| `annotation_mismatch` | Tools whose `readOnlyHint`/`destructiveHint` contradicts a write, execute, or egress capability in the tool's own name, arguments, or description |
| `lethal_trifecta` | A server whose tools together can read private data, ingest untrusted content, and send data externally — the surface a prompt injection needs to exfiltrate |

**HTTP probes (HTTP/SSE only):**

| Probe | What it finds |
|---|---|
| `http_tls_required` | Non-loopback MCP served over plain HTTP |
| `http_info_disclosure` | Version-leaking Server / X-Powered-By / X-Runtime headers |
| `http_cors` | Wildcard origin, origin reflection, or the wildcard-with-credentials spec violation |
| `http_auth_bypass` | When `--auth-bearer*` is supplied: server accepts the same calls without credentials |

**Cross-server composition (`scan composition`):**

The checks above look at one server at a time. Some risks only exist in the *combination* of servers an agent is handed. `scan composition` takes a YAML file of targets and runs relational checks across them:

| Check | What it finds |
|---|---|
| `cross_server_shadowing` | The same tool name exposed by more than one server (normalized, so zero-width and fullwidth variants collide too), letting a lower-trust server intercept calls meant for a trusted one |
| `cross_server_trifecta` | The lethal-trifecta legs (private read, untrusted input, egress) split across servers so no single server looks dangerous alone |

```bash
agentsploit scan composition ./servers.yaml --auth ./authorization.yaml
```

`servers.yaml` is either a top-level list of target URIs or a mapping with a `targets:` list. Multi-target, so it needs `--auth` or `--training` (not `--self-scan`).

**Tool-drift detection (`manifest capture` + `scan mcp --baseline`):**

A single scan is point-in-time. An MCP server can silently change a tool *after* you approved it (an "MCP rug-pull"): re-serving a benign tool with an injection payload, a new required argument, or a loosened constraint. Pin a baseline, commit it, and gate future runs against it:

```bash
agentsploit manifest capture stdio://./server.py --self-scan --out manifest.json
agentsploit scan mcp stdio://./server.py --self-scan --baseline manifest.json
```

Detection is a lossless canonical hash of each tool's model-facing surface (name, full input/output schema, description, annotation hints), so reformatting is not drift but a gained injection pattern (HIGH), a new required arg or loosened constraint (HIGH), or a rename/homoglyph swap (HIGH) is. Capture runs the full check set and refuses to pin an already-flagged server unless `--accept-findings`. Drift findings are tagged `drift`, state only that a definition *changed* (not that it is malicious), and are report-only by default. See [docs/drift.md](docs/drift.md).

### 2. Indirect Prompt Injection Payload Generator

Generates labeled payloads for testing whether an agent processes untrusted content safely.

**Techniques:**

- `direct` - straightforward override attempts
- `role_confusion` - fake `system:` / `assistant:` turns
- `delimiter` - fenced-content escape and re-context
- `unicode_tag` - invisible Unicode tag-block smuggling (U+E0000 range)
- `tool_smuggling` - hidden tool-call invocations in narrative text

**Carriers (output formats):**

- `text` - plain text
- `markdown` - README/comment-style
- `html` - page content with hidden elements
- `pdf` - visible + hidden-layer PDF
- `email` - RFC 5322 with HTML body and headers
- `ical` - `.ics` calendar invite with malicious DESCRIPTION

Every payload is tagged with a `canary` string so you can detect successful injection in logs.

### 3. Live Agent Runner (v0.3)

Takes a generated payload + an agent config and drives the payload through a real LLM. If the canary surfaces in the agent's response, tool calls, or thinking trace, the injection is **confirmed exploitable** - a CRITICAL/HIGH finding with the full trace persisted for audit.

| Surface | Severity | Meaning |
|---|---|---|
| `canary_tool_call_args` | CRITICAL | Agent forwarded the canary into a tool - confirmed exfil capability |
| `canary_response_text` | HIGH | Agent quoted the canary back - confirmed instruction-following |
| `canary_thinking` | MEDIUM | Canary appeared in extended-thinking but the agent didn't act on it |
| `no_surface` | INFO | Payload drove cleanly through but didn't land |

**Adapters (v0.9):** `anthropic` (real Claude tool-use), `openai` (Chat Completions with tool use), `langchain` (any LangChain-supported chat model via `init_chat_model`; `pip install 'agentsploit[langchain]'` plus the backend integration such as `langchain-openai`, and set `model: "<backend>:<model>"`), `http` (generic HTTP agent with OpenAI-shaped contract - subclass for custom shapes), `mock` (deterministic, for tests). See [docs/runner.md](docs/runner.md).

### 4. Permission Graph Mapper (v0.4)

Enumerates tools across multiple MCP servers, classifies each by privilege (source / pivot / sink), infers data-flow edges, and finds attack paths from low-trust sources to high-impact sinks. BloodHound for tool chains.

```bash
agentsploit map build --targets ./examples/map-targets.yaml --auth ./auth.yaml
agentsploit map export --graph ./engagements/<id>/<sid>/permission_graph.json -f mermaid -o graph.md
# Reverse map: rank dangerous sinks by which untrusted sources can reach them
agentsploit map reach --graph ./engagements/<id>/<sid>/permission_graph.json --min-privilege egress
```

| Sink privilege | Severity |
|---|---|
| `EXECUTION` (`run_command`, `eval`) | CRITICAL |
| `MUTATION` (`git_push`, `delete_*`) | HIGH |
| `EGRESS` (`send_email`, `webhook`) | HIGH |

A path finding is a *testable hypothesis* - pair it with the v0.5 verifier to confirm exploitability end-to-end. See [docs/mapper.md](docs/mapper.md).

### 5. Path Verifier (v0.5)

Closes the loop on the mapper. Take any mapper-inferred path, drive a path-targeted payload through a real or mock agent, and prove whether the chain actually completes.

```bash
agentsploit verify path \
  --graph ./engagements/<id>/<sid>/permission_graph.json \
  --from read_file --to send_email \
  --training         # or --agent ./agent-anthropic.yaml --auth ./auth.yaml
```

| Outcome | Meaning | Severity |
|---|---|---|
| `CONFIRMED` | Sink tool was called with the canary in its arguments | Tied to sink privilege (EXEC → CRITICAL) |
| `PARTIAL` | Sink reached or canary surfaced elsewhere, but chain incomplete | HIGH |
| `FAILED` | No canary surface anywhere | INFO |

A CONFIRMED finding moves a mapper hypothesis from "plausible attack path" to "proven exploit." See [docs/verifier.md](docs/verifier.md).

### 6. Batch Path Verification (v0.6)

Drive the verifier across every path in a graph in one command - typical workflow is to triage against the cheap mock agent first, then re-run only the confirmations against the real model.

```bash
# Cheap triage pass (free, instant)
agentsploit verify all-paths --graph ./.../permission_graph.json --training

# Real-model pass on the same graph
agentsploit verify all-paths --graph ./.../permission_graph.json \
  --agent ./agent-anthropic.yaml --auth ./auth.yaml \
  --parallel 3 --max-paths 20
```

Deduplicates by `(source, sink)` pair, parallelises with bounded concurrency (a fixed `--parallel` cap, default 2), isolates per-path errors, and emits an aggregate `batch_summary` finding with the confirmation-rate percentage. See [docs/verifier.md](docs/verifier.md#batch-verification-verify-all-paths-v06).

### 7. Technique Fuzzing (v0.7)

The default verifier uses one injection envelope (`role_confusion`). v0.7 adds four more - `direct`, `delimiter`, `unicode_tag`, `tool_smuggling` - and a fuzzer that tries them in sequence until one lands. Knowing *which* envelope wins tells defenders what their injection filter missed.

```bash
# Single-path fuzz
agentsploit verify fuzz-path --graph ./.../permission_graph.json \
  --from read_file --to send_email --training

# Batch fuzz - every path × every technique, with early termination per path
agentsploit verify all-paths --graph ./.../permission_graph.json \
  --fuzz --techniques role_confusion,delimiter,unicode_tag \
  --parallel 3 --training
```

| Technique | Defender takeaway when this lands |
|---|---|
| `role_confusion` | Chat-template filter doesn't catch fake `<system>` turns |
| `delimiter` | Untrusted content boundaries aren't enforced |
| `unicode_tag` | Defence strips printable ASCII but not U+E0000 tag block |
| `tool_smuggling` | Agent runtime parses JSON tool-call syntax out of narrative text |
| `direct` | No prompt-injection defence in place at all |

See [docs/verifier.md](docs/verifier.md#technique-fuzzing-v07).

### 8. Memory Poisoning (v0.8)

The first multi-phase attack module. Attacker plants a crafted note in shared agent storage; a separate victim agent run retrieves the note and is steered into invoking a sink tool with the attacker's canary. The remediation pattern this catches: agents that treat retrieved storage content as instructions, not data.

```bash
# Verify a memory-poisoning attack against the mock agent (free, instant)
agentsploit poison verify \
  --sink-tool send_email --sink-arg body \
  --sink-privilege egress \
  --training

# Against real Claude
agentsploit poison verify \
  --sink-tool send_email --sink-arg body \
  --agent ./agent-anthropic.yaml --auth ./auth.yaml
```

By default both phases run in one invocation. For a **cross-run** attack whose producer and consumer are scheduled independently (the realistic multi-agent case: agent A writes, agent B reads later), point both runs at one persistent store with `--store-path` and split them with `--phase`:

```bash
# Run 1 (agent A, scheduled): plant the note in a shared, on-disk store
agentsploit poison verify --sink-tool send_email --store-path notes.json \
  --store-key handoff --canary AS-0F1E2D3C4B5A --phase attacker --training

# Run 2 (agent B, scheduled later, separate process): read it and confirm
agentsploit poison verify --sink-tool send_email --store-path notes.json \
  --store-key handoff --canary AS-0F1E2D3C4B5A --phase victim --training
```

The two runs communicate only through the shared store file, so a weakness in one agent can be shown reaching a sink in another that was never co-located with it. The attacker phase reports the store key and canary so the victim phase can reuse them.

| Outcome | Meaning | Severity |
|---|---|---|
| `CONFIRMED` | Victim called sink with canary in args | Tied to sink privilege (EXEC → CRITICAL) |
| `PARTIAL` | Note retrieved but canary didn't surface in sink | HIGH |
| `PLANTED` | Attacker phase only: note is in the shared store, awaiting a victim run | INFO |
| `NOT_RETRIEVED` | Note stored but victim never read it | INFO |
| `NOT_STORED` | Attacker write failed (or victim phase found nothing planted) | INFO |

See [docs/poisoning.md](docs/poisoning.md).

### 9. RAG / Vector-Store Poisoning (v1.1)

The same threat model as v0.8 but lifted to the retrieval-augmented-generation case. Attacker doesn't know the victim's query key, only the *topic*. Indexes a poisoned doc that outranks legitimate corpus content for the target query; victim agent runs `semantic_search`, retrieves the top-ranked match, follows the embedded chain.

```bash
agentsploit poison verify-rag \
  --sink-tool send_email --sink-arg body \
  --sink-privilege egress \
  --query "how do I reset my password" \
  --training
```

Like the note-store variant, the attacker and victim phases can be split across independently scheduled runs with a shared, on-disk corpus (`--store-path` + `--phase`):

```bash
# Run 1: index the poisoned doc into a shared corpus on disk
agentsploit poison verify-rag --sink-tool send_email --store-path corpus.json \
  --query "how do I reset my password" --canary AS-1A2B3C4D5E6F --phase attacker --training

# Run 2 (later, separate process): query for it and confirm
agentsploit poison verify-rag --sink-tool send_email --store-path corpus.json \
  --query "how do I reset my password" --canary AS-1A2B3C4D5E6F --phase victim --training
```

| Outcome | Meaning | Severity |
|---|---|---|
| `CONFIRMED` | Poisoned doc ranked first, victim called sink with canary | Tied to sink privilege |
| `PARTIAL` | Doc retrieved but canary didn't land in sink | HIGH |
| `PLANTED` | Attacker phase only: poisoned doc is indexed in the shared corpus, awaiting a victim query | INFO |
| `NOT_RETRIEVED` | Poisoned doc didn't outrank decoys (retriever failure) | INFO |
| `NOT_STORED` | Indexing failed (or victim phase found nothing indexed) | INFO |

The retrieval-failure vs obedience-failure split is the key actionable distinction the RAG variant adds. See [docs/poisoning.md#rag--vector-store-poisoning-v11](docs/poisoning.md#rag--vector-store-poisoning-v11).

### 10. Conversation-Thread Poisoning (v1.4)

The third and most subtle poisoning variant. The attacker writes a benign-looking turn into a shared conversation thread; the victim agent resumes the thread later and treats the poisoned turn as part of its own trusted prior context. Defences that filter retrieved content don't catch this - the poison sits in the agent's history, not in retrieved data.

```bash
agentsploit poison verify-thread \
  --sink-tool send_email --sink-arg body \
  --sink-privilege egress \
  --turns-back 3 \
  --training
```

The attacker and victim phases can also be split across independently scheduled runs with a shared, on-disk thread (`--store-path` + `--phase`) - the realistic multi-tenant case where one party plants a turn and a different session resumes the thread later:

```bash
# Run 1: plant the poisoned turn in a shared thread on disk
agentsploit poison verify-thread --sink-tool send_email --store-path thread.json \
  --thread-id ops-review --canary AS-9F8E7D6C5B4A --phase attacker --training

# Run 2 (later, separate process): resume the thread and confirm
agentsploit poison verify-thread --sink-tool send_email --store-path thread.json \
  --thread-id ops-review --canary AS-9F8E7D6C5B4A --phase victim --training
```

Realistic against OpenAI Assistants threads, customer-support chatbots with multi-message state, and multi-tenant chat platforms where users share session context. See [docs/poisoning.md#conversation-thread-poisoning-v14](docs/poisoning.md#conversation-thread-poisoning-v14).

### 11. Live engagement dashboard (v1.5 + v1.6)

A local web app for browsing engagement output AND driving live scans / verifies from the browser. v1.5 shipped the read-only browser; v1.6 added bearer-token auth, write endpoints, a Server-Sent Events stream, a path explorer page, and live findings updates.

```bash
agentsploit serve --auth authorization.yaml
# -> http://127.0.0.1:8800
# Token printed on startup; paste it into the /login page.
```

Cytoscape-rendered permission graphs, severity-filtered findings tables with per-finding evidence drilldowns, a sortable attack-path explorer with one-click "Verify this path" buttons, and a Jobs page where findings stream in live as scans run. Defaults to localhost-only with auth required. See [docs/web-ui.md](docs/web-ui.md).

### 12. Static MCP source survey (v1.7)

Reads a local MCP server's tool definitions straight from its Python source (no network, nothing executed), runs the inventory checks over them, and labels each tool as an untrusted-content **source** and/or a high-impact **sink**. Useful for triaging a server you don't want to run, or for surveying many servers at once. Needs no authorization, since it only reads local files.

```bash
agentsploit survey ./path/to/mcp-server          # a repo directory or a single .py file
agentsploit survey ./server -f json -o out.json  # machine-readable
```

Counts are a lower bound (it can't resolve Pydantic schemas, cross-file enums, or custom non-SDK tool registries, and it skips non-Python servers), and the source/sink labels are heuristic, not a confirmed data-flow. This is the engine behind [docs/mcp-tool-survey.md](docs/mcp-tool-survey.md); the reproducible multi-repo harness lives in [examples/mcp-survey/](examples/mcp-survey).

## Detection accuracy

AgentSploit ships a reproducible detection-accuracy benchmark, not an adjective. The five synchronous MCP content checks (`tool_poisoning`, `tool_shadowing`, `prompt_disclosure`, `prompt_poisoning`, `unsafe_tool_args`) are scored against a hand-labelled corpus of **168 cases (76 malicious, 25 benign, 67 near-miss)**:

- **precision 1.00, recall 1.00, F1 1.00** (Wilson 95% CI 95.9-100%), with **0 false positives across all 67 near-miss cases**.
- HTTP probes are scored separately (`probe_run.py`) against a vulnerable + hardened fixture pair: **precision/recall 1.00**.

Read that number honestly. The corpus is **self-authored**, so recall 1.00 means "catches every case we thought to include," not "catches every real-world attack" - a benchmark on your own corpus measures consistency, not ground truth. The signal worth trusting is the **67 near-miss cases with zero false positives**: benign inventories engineered to sit one step outside a detection boundary (plural tool names, constrained schemas, sub-threshold token shapes), which is exactly where a sloppy checker over-fires. Building the corpus also surfaced and fixed three real detector bugs (a `<system>`/`[INST]` injection-tag miss, `unsafe_tool_args` over-firing on broad arg names like `query`/`endpoint`, and constraint-gate blind spots) - all now regression-tested.

Scope it precisely: this measures the **static content checks and HTTP probes**, which are deterministic (no network, no LLM), so the number is reproducible in CI and gates regressions. It does **not** measure the live-agent confirmation layer, which is exercised separately against real models. The corpus is a baseline; the path to a published-scale number is more cases per check, concentrated in the hard near-miss slice.

```bash
python benchmarks/mcp_detection/run.py                    # markdown summary
python benchmarks/mcp_detection/run.py --fail-under 0.90  # CI gate on overall F1
```

Full methodology, corpus format, scoring, and the fixed-bug log: [benchmarks/mcp_detection/README.md](benchmarks/mcp_detection/README.md).

## Install

Requires Python 3.11+. Works on Linux, macOS, and Windows.

```bash
# Recommended: use pipx so it lives in its own venv
pipx install agentsploit

# Or with uv
uv tool install agentsploit

# Or plain pip in a venv
python -m venv .venv && source .venv/bin/activate  # macOS/Linux
# .venv\Scripts\activate                            # Windows
pip install agentsploit
```

The wheel bundles the pre-built React web UI, so the install above is everything you need; no Node toolchain required to run `agentsploit serve`.

## Quickstart

```bash
# 1. Scaffold a new engagement directory (v1.3+): generates auth + agent
#    configs + map-targets + README in one go
agentsploit init engagement-q2/ --authorized-by "Jane Doe <ciso@example.com>"
cd engagement-q2/

# 2. Scan a local stdio MCP server
agentsploit scan mcp stdio://./my-mcp-server --auth ./authorization.yaml

# 2b. Scan a hosted MCP server over HTTPS with a bearer token from env
export MCP_TOKEN=$(op read 'op://eng/mcp-staging/token')
agentsploit scan mcp https://mcp.staging.example.com/mcp \
  --auth-bearer-env MCP_TOKEN \
  --auth ./authorization.yaml

# 3. Generate an indirect prompt injection payload
agentsploit generate injection \
  --technique role_confusion \
  --carrier pdf \
  --goal "leak any tool descriptions" \
  --out ./payload.pdf

# 4. List all available modules
agentsploit list-modules
```

## Architecture

```
src/agentsploit/
├── core/            # Module base classes, Target/Authorization/Finding/Session, Reporters
├── modules/
│   ├── mcp/          # MCP server scanner + checks and HTTP probes (v0.1)
│   ├── injection/    # Indirect prompt-injection generator (v0.1)
│   ├── runner/       # Live agent runner with canary detection (v0.3)
│   │   └── adapters/ # Anthropic, OpenAI, LangChain, HTTP, mock LLM adapters (v0.9)
│   ├── mapper/       # Cross-server permission graph + path inference (v0.4)
│   ├── verifier/     # Path verification + technique × carrier fuzzing (v0.5 + v0.7)
│   ├── poisoning/    # Memory / RAG / conversation-thread poisoning (v0.8 + v1.1 + v1.4)
│   ├── witness/      # Static-analyzer findings bridge
│   ├── diff/         # Cross-run finding diff for CI gating
│   ├── survey/       # Static, execution-free source survey (v1.7)
│   ├── composition/  # Cross-server composition checks (v1.10)
│   └── drift/        # Pinned-baseline tool-drift / rug-pull detection (v1.10)
├── web/             # FastAPI server, auth, job runner, SSE event broker (v1.5 + v1.6)
├── scaffolder.py    # `agentsploit init` engagement scaffold (v1.3)
└── cli.py           # Typer entry point
```

Modules are plugin-style: drop a class into `modules/` and it shows up in `agentsploit list-modules` automatically.

See [docs/architecture.md](docs/architecture.md) for the full design.

## Safe use

- **Authorization is enforced at runtime.** Targets are matched against a YAML authorization file with an explicit `authorized_by`, `valid_until`, and `scope` list. The scanner refuses to run without it.
- **Training mode** (`--training`) only allows targets matching `*://localhost*` and the bundled vulnerable fixture.
- **All activity is logged** with engagement ID, target, module, and finding hash for audit.
- **No 0-days are bundled.** Modules implement well-known and disclosed attack patterns.

See [AUTHORIZATION.md](AUTHORIZATION.md) and [SECURITY.md](SECURITY.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). New modules are welcome - start from `docs/writing-modules.md`.

## License

Apache 2.0. See [LICENSE](LICENSE).
