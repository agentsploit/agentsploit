# Changelog

All notable changes to AgentSploit will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- The GitHub Action now **self-pins** its install to the release its tag points
  at (read from the Action's own checked-out `version.py`) instead of floating to
  the latest PyPI release, so a ref like `@v1` is reproducible. Override with the
  `version` input, or set `install-spec: agentsploit` for always-latest.

## [1.10.1] - 2026-12-14

### Fixed

- **`scan mcp` / `scan composition` exit code is now severity-based**, matching the
  documented contract (`docs/cli-reference.md`): exit `1` only when a CRITICAL/HIGH
  finding (or an operational error) is present, else `0`. Previously the always-present
  INFO `mcp/inventory` sentinel tripped a presence-based gate, so exit `0` was
  unreachable for any reachable server and a clean scan was indistinguishable from a
  flagged one. CI pipelines gating on the exit code can now actually pass. (The GitHub
  Action gates via SARIF `fail-on` and is unaffected.)
- **`manifest capture` now also runs the applicable HTTP transport probes** before
  pinning a baseline, not just the static checks. An HTTP server that `scan mcp` would
  flag HIGH/CRITICAL via a transport probe (auth bypass, credentialed CORS, ...) is now
  correctly refused by the dirty-baseline gate instead of being pinned anyway.
- **`manifest capture --out` creates missing parent directories** instead of crashing
  with `FileNotFoundError` after completing the (expensive) enumeration and scan.
- **`scan composition` reports a clean error for a malformed target URI** instead of an
  uncaught `ValueError` traceback out of `Target.parse`.
- **Tool-drift projection tolerates a malformed (non-object) `annotations` field** on a
  live tool, and the drift comparison is now isolated so a malformed or adversarial
  surface is reported as a visible `drift-error` finding rather than aborting the scan.

### Changed

- Corrected the README architecture tree (the `modules/fuzzer/` and top-level
  `adapters/` entries did not exist; added the `composition`, `drift`, `survey`,
  `witness`, and `diff` modules).

## [1.10.0] - 2026-12-14

### Added

- **`scan composition` command**: scans several MCP servers together for risks that
  only exist in the combination an agent is handed, which the single-server scan
  cannot see. Reads a YAML file of targets (a top-level list of URIs or a mapping
  with a `targets:` list) and runs two cross-server checks:
  - **`cross_server_shadowing`**: the same tool name exposed by more than one server
    (matched on the normalized name, so zero-width and fullwidth variants collide
    too), which lets a lower-trust server intercept calls meant for a trusted one.
    HIGH for high-value names, MEDIUM otherwise (CWE-706).
  - **`cross_server_trifecta`**: the lethal-trifecta legs (private read, untrusted
    input, egress) split across servers so no single server looks dangerous on its
    own. Fires only when at least two servers contribute, since a single server with
    all three is already covered by the `lethal_trifecta` check.

  Requires `--auth <file>` or `--training` (multi-target, so `--self-scan` is not
  supported yet). Declared-surface heuristics only; nothing is executed.

- **Tool-drift ("rug-pull") detection**: `agentsploit manifest capture <target>` pins a
  canonical hash of each tool's model-facing surface (name, full input/output schema,
  description, and the five annotation hints normalized to spec defaults) to a committable
  baseline manifest. `agentsploit scan mcp <target> --baseline <manifest>` then runs the
  normal checks AND diffs the live surface against the baseline, flagging silent changes:
  a description that gained injection patterns (HIGH, CWE-1427), a new required argument or
  a loosened constraint at any schema depth (HIGH, CWE-20), a rename (HIGH, CWE-706) or a
  confusable/homoglyph name collision (HIGH, CWE-1007), a silent
  description rewrite or capability/annotation-hint change (MEDIUM), and tool-added
  (MEDIUM, CWE-494) / tool-removed / new-optional-arg (LOW/INFO). Hashing is lossless and
  deterministic across runs, Python versions, and OSes. `capture` first runs the full check
  set and **refuses to pin an already-flagged server** unless `--accept-findings` (time of
  capture is not time of trust), and a partial/failed enumeration is refused rather than read
  as mass removal. Drift findings are tagged `drift`, state that a definition *changed* (never
  that it is malicious), and are report-only by default. Adds `CWE-494`. Not part of the
  single-inventory F1 benchmark (two-snapshot comparison).

### Changed

- **GitHub Action defaults to report-only** (`fail-on: none`): the scan runs, writes SARIF,
  and surfaces findings as a workflow annotation, but does not fail the build until a team
  opts into gating with `fail-on: error` (or `warning`/`any`). New scanners earn trust
  gradually; observe first, enforce once tuned.

### Fixed

- **mcp SDK 2.x compatibility**: the scanner client and the bundled server fixtures now
  run on both mcp 1.x and 2.x. The client indexes the streamable-HTTP transport streams
  instead of unpacking a fixed arity (2.x yields `(read, write)`, 1.x adds a trailing
  `get_session_id`), and the fixtures import `FastMCP` with a fallback to its 2.x
  `MCPServer` rename. A fresh, unpinned install that resolved mcp 2.x previously failed at
  runtime; a `test-mcp2` CI job now runs the suite against mcp 2.x to keep both majors green.

### Internal

- **Lockfile refreshed** to match `pyproject.toml`: `agentsploit` 1.4.0 → 1.9.0, added
  `fastapi`, `pytest-timeout`, and `opentelemetry-api`, and `starlette` 1.0.0 → 1.10.0. No
  runtime or dependency-surface change for installed users; `uv sync --locked` is now drift-free.
- **CI hangs fail fast**: pytest-timeout uses the `thread` method on every platform, so a hung
  test trips the 120s ceiling and dumps the offending test's stack instead of burning to the
  macOS runner's job cancel (~15 min) with no named culprit. It was already the method on Windows.

## [1.9.0] - 2026-12-14

Deeper MCP detection: two new checks, CWE identifiers and SARIF conformance on the
native checks, and a round of evasion and scan-robustness hardening.

### Added

- **`annotation_mismatch` check**: flags a tool whose `readOnlyHint: true` contradicts
  a write, execute, or egress capability visible in its name, arguments, or
  description, and `destructiveHint: false` on a tool whose name denotes destruction.
  A declared-surface heuristic: it compares the annotation against the tool's own
  metadata and does not execute the tool or analyze server source. It only activates
  when a hint is explicitly set, so a tool with no annotations is never flagged by it.
- **`lethal_trifecta` check**: flags a single server whose tool surface combines all
  three legs of the lethal trifecta — reading private data, ingesting untrusted
  content, and sending data externally — the combination a prompt injection needs to
  read private data and exfiltrate it over one connection. Fires once per server, only
  when all three legs are present, and is framed as a sufficient-surface heuristic, not
  a proven exploit.
- **CWE identifiers on the native checks**: findings now carry a CWE id where a clean
  mapping exists (e.g. CWE-1427 for prompt injection, CWE-942 for permissive CORS,
  CWE-319 for cleartext transport), surfaced in the finding description, tags, and
  SARIF rule metadata. Checks without a clean mapping carry none rather than an
  approximate one. New `core/cwe.py` helper.

### Changed

- **SARIF conformance**: results now include `locations` with a logical location per
  finding and rule-level `properties.tags`, and never emit an empty `helpUri`.
- **`tool_poisoning` coverage**: scans parameter descriptions and titles in the input
  schema and the tool's annotation title, not just the top-level tool description, so
  injection text moved off the main description is still caught.
- **`prompt_disclosure` coverage**: scans rendered prompt message bodies, not only
  prompt descriptions.
- **`tool_shadowing` normalization**: tool names are normalized (surrounding
  whitespace, zero-width and formatting characters, NFKC) before matching the
  high-value set, and a new finding flags names carrying invisible or
  bidirectional-control characters.
- **`http_cors` probe**: also sends a real GET request, not only the preflight, since
  many servers attach CORS headers only to the actual response; origin reflection is
  now graded by whether credentials are allowed.
- **`http_tls_required` probe**: loopback is classified with `ipaddress`, so the whole
  `127.0.0.0/8` range is exempt and `0.0.0.0` is no longer treated as loopback.
- **Scanner isolation**: a check that raises on an adversarial surface is recorded as
  an informational finding and the scan continues, instead of aborting the whole scan.

### Fixed

- **`unsafe_tool_args` combinator/`$ref` evasion**: a dangerous argument hidden inside
  `anyOf`/`oneOf`/`allOf` or behind a local `$ref` is now resolved and flagged, via a
  shared schema walker that is depth-capped so a pathological schema cannot exhaust the
  stack and suppress the scan.

## [1.8.0] - 2026-12-12

Shift-left self-scan, a CI-gated detection-accuracy benchmark, and precision/evasion fixes to the MCP checks.

### Added

- **`--self-scan` authorization mode** for `scan mcp`: attested self-authorization
  for infrastructure you own, so you can scan your own agents and MCP servers in CI
  without hand-authoring an engagement file. The scan is attributed to the CI context
  (GitHub Actions / GitLab CI: repository, actor, commit, run URL) or, outside CI, to a
  local operator who explicitly affirms ownership. Scope binds to exactly the target
  scanned; it never silently authorizes an arbitrary target. See `AUTHORIZATION.md`.
- **GitHub Action** (`agentsploit/agentsploit@v1`): run `scan mcp --self-scan` on every
  push and pull request, emit SARIF, and gate the build on severity via `fail-on`.
  Documented in `docs/github-action.md`, with a copy-paste workflow in
  `examples/github-action/`.
- **MCP detection-accuracy benchmark** (`benchmarks/mcp_detection/`): a deterministic,
  offline precision/recall/F1 harness over a 168-case labelled corpus, wired into CI
  with a `--fail-under` gate. Baseline: precision/recall 100%, F1 1.000, zero false
  positives on the near-miss slice.
- **Contributor License Agreement** (`CLA.md`), referenced from `CONTRIBUTING.md`, to
  keep the project's future licensing options open for contributions made going forward.

### Changed

- **`unsafe_tool_args` precision**: the broad argument names `query` and `endpoint` no
  longer fire on the name alone. `query` fires only in a raw-execution context (an
  execution verb together with a query-engine term, or an explicit raw-query phrase);
  `endpoint` fires as a URL/SSRF sink unless the context marks it a logical selector.
  Strong names (`command`, `url`, `path`, ...) are unchanged.
- SARIF reports now include `authorized_by` in `run.properties`, alongside
  `engagement_id` and `auth_hash`.

### Fixed

- **Injection-tag evasion**: `<system>` and `[INST]`/`[/INST]` tags preceded by
  whitespace, punctuation, or line start are now detected in `tool_poisoning` and
  `prompt_poisoning`. A leading `\b` anchor previously matched only when a word
  character immediately preceded the tag, missing the common case.
- **`unsafe_tool_args` schema-shape gaps**: nullable strings (`["string", "null"]`),
  dangerous arguments nested in array `items`, and URL arguments constrained only by
  `format: "uri"` (which validates syntax, not destination) are now all handled.

## [1.7.0] - 2026-10-22

Static MCP source survey, plus two community-contributed checks.

### Added

- **`agentsploit survey <path>`**: a static, execution-free survey of a local
  MCP server's tool definitions. It reads tool declarations straight from Python
  source with `ast` (no network, nothing imported or executed), runs the
  transport-agnostic inventory checks over them, and labels each tool as an
  untrusted-content source and/or a high-impact sink. Supports `--format
  rich|json`, `--out`, and `--check`. Needs no authorization, since it only
  reads local files. This is the engine behind `docs/mcp-tool-survey.md`; the
  reproducible multi-repo harness lives in `examples/mcp-survey/`.
- New `agentsploit.modules.survey` package (`extractor`, `classifier`,
  `surveyor`) with the AST tool-definition reader and the source/sink labeler.
- **`prompt_poisoning` check** (thanks @MuhammadWaleed12): flags injection
  patterns in a server's advertised and rendered MCP prompt templates, the
  prompts-primitive analogue of `tool_poisoning`.
- **`payload_splitting` injection technique** (thanks @MuhammadWaleed12):
  distributes an instruction across indexed fragments to evade span-local
  filters.

### Notes

- The survey reads only published source, so its counts are a lower bound: it
  can't resolve Pydantic-schema arguments, cross-file enums, or custom non-SDK
  tool registries, and it skips non-Python servers. The source/sink labels are
  heuristic capability guesses, not a confirmed data-flow.

## [1.6.3] - 2026-05-19

Release-workflow patch. v1.6.2's release pipeline failed at the
post-build smoke-install step (`uv venv` skips pip by default, so
`/tmp/release-smoke/bin/pip install dist/*.whl` was a missing-command
error). v1.6.3 fixes the workflow and is the first version that
actually publishes to PyPI. No code changes vs v1.6.2.

### Fixed

- `release.yml`: smoke-install step now uses `uv pip install --python`
  instead of bin/pip on the freshly-created venv.

## [1.6.2] - 2026-05-19

Tagged but not published. The release workflow failed at the smoke-test
step; see v1.6.3 for the fix. Code-wise: fixes the Windows CI regressions
that v1.6.1 surfaced once `windows-latest` joined the matrix.

### Fixed

- **`Authorization.save()` produced a different file on Windows than
  on POSIX.** Default Windows newline translation rewrote `\n` to
  `\r\n` between the `safe_dump` call and the on-disk file, so the
  `source_hash` computed at save-time differed from what `load()`
  computed at read-time. Now writes with `newline="\n"` and re-hashes
  from the file bytes, so save/load round-trip is stable on every OS.
- **`test_load_or_create_token_chmod_600` was failing on Windows**
  because the token file ended up with `666` permissions (chmod is a
  no-op on Windows). Now skipped on `win32` with a clear reason; the
  v1.6.1 `test_cross_platform.py::test_token_creation_logs_warning_on_windows`
  still verifies the Windows codepath emits its structured warning.

## [1.6.1] - 2026-05-19

Cross-platform compatibility + ship-readiness patch. No new features; the
behavior of every existing command on Linux/macOS is unchanged. The
release matters for Windows operators and for the wheel itself.

### Fixed

- **Windows token path.** `agentsploit serve` now stores the bearer
  token under `%APPDATA%\agentsploit\web-token` on Windows (with
  fallback to `~/AppData/Roaming/agentsploit/` if `APPDATA` is unset),
  instead of the Unix-only `~/.config/`.
- **Windows MCP stdio paths.** `stdio://C:\path\server.py` URIs are now
  detected as a Python script path. The shlex split is whitespace-aware
  so backslash separators survive (previously, POSIX shlex ate them).
- **Windows chmod warning.** `os.chmod(0o600)` on the token file no
  longer silently fails on Windows; we log a structured warning so
  operators know token security relies on NTFS ACLs on the parent dir.
- **File encoding everywhere.** All 24 `Path.read_text()` /
  `Path.write_text()` call sites now pass `encoding="utf-8"` explicitly.
  Without this, Windows would default to `cp1252` and mangle non-ASCII
  content in session manifests, YAML auth files, finding evidence,
  trace artifacts, etc. Session JSON is now also written with
  `ensure_ascii=False` so unicode strings are stored readably instead
  of `\u...` escaped.
- **Wheel layout.** Removed the redundant `force-include` for the
  frontend bundle in `pyproject.toml`; the `artifacts` directive now
  handles it. The built wheel no longer contains duplicate zip entries
  for `agentsploit/web/frontend/*` (previously 6 entries for 3 files,
  with `Duplicate name` build warnings).

### Changed

- CI test matrix now includes `windows-latest` alongside ubuntu/macos,
  on Python 3.11/3.12/3.13. Cross-platform regressions land in CI on
  push.
- pyproject.toml classifiers add `Operating System :: Microsoft :: Windows`.
- New `tests/unit/test_cross_platform.py` covers token-path resolution,
  chmod-warning behaviour, stdio backslash paths, UTF-8 round-trip
  through session + authorization persistence, and a regression guard
  against hardcoded `/tmp/` paths in source.

## [1.6.0] - 2026-05-19

### Added

- **Live engagement dashboard.** The web UI is no longer read-only:
  - Bearer-token auth (`agentsploit serve` prints the token on startup
    and persists it at `~/.config/agentsploit/web-token`). `--no-auth`
    is available for dev but refuses to bind off-loopback.
  - Server-Sent Events stream at `GET /api/events` carrying
    `job.queued`, `job.started`, `job.finding`, `job.finished`,
    `job.failed`, `job.cancelled` event types. The UI subscribes and
    updates findings tables / session counts in real time.
  - In-process job manager (`agentsploit.web.jobs`) wraps scans and
    verifies as asyncio tasks with bounded concurrency. Findings stream
    into a real `Session` whose `add()` is wrapped to fan out events.
- **Write endpoints.** `POST /api/jobs/scan`, `POST /api/jobs/verify`,
  `POST /api/jobs/{id}/cancel`. Requests are scope-checked against the
  active engagement authorization before queueing; out-of-scope targets
  return 403.
- **Path explorer.** Mapper now writes `paths.json` next to
  `permission_graph.json`. `GET /api/sessions/{id}/paths` exposes the
  list and a new "Paths" tab in the session detail view renders a
  filterable, severity-sorted table with a one-click "Verify" button per
  row.
- **Frontend:** new `/login` page; new `/jobs` page (live jobs + Run
  Scan form); SSE-driven live status indicator in the header; React
  Query cache invalidation on relevant events so findings appear without
  manual refresh.
- `agentsploit serve --auth <file>` / `--training` / `--no-auth` flags.

### Changed

- The web UI now requires a bearer token by default. Pre-existing
  scripts hitting `/api/*` will start receiving 401 unless updated to
  send `Authorization: Bearer <token>`. (Migration: read the token from
  `~/.config/agentsploit/web-token` after first `agentsploit serve`.)
- `agentsploit.web.server.build_app()` gains keyword arguments
  `authorization`, `auth_enabled`, `token`. Tests that called
  `build_app(dir)` continue to work; production callers should now
  thread auth through.

## [1.5.0] - 2026-05-19

### Added

- **Web UI** (`agentsploit serve`): read-only browser for engagement
  output. Browse sessions, inspect findings with severity filtering,
  explore permission graphs with a Cytoscape-rendered map, drill into
  per-finding evidence. Built on FastAPI + React 18 + Vite + TanStack
  Query + Tailwind. The wheel ships a pre-built bundle (no `npm` needed
  to run, only to develop).
- `agentsploit.web` package: `web.server.build_app(engagement_dir)`
  returns a FastAPI app; `web.server.serve(host, port, engagement_dir)`
  is the uvicorn entry point. Reuses the existing on-disk engagement
  layout - no schema migrations.
- REST API (`/api/`): `health`, `sessions`, `sessions/{id}`,
  `sessions/{id}/findings`, `sessions/{id}/graph`,
  `sessions/{id}/traces`, `sessions/{id}/traces/{filename}`. Every
  endpoint path-traversal-safe.
- Frontend bundle ships inside the wheel via Hatch
  `[tool.hatch.build.targets.wheel.force-include]`. `ui/` source tree
  builds to `src/agentsploit/web/frontend/` so dev and packaged paths
  match.
- Bind hardening: `serve` defaults to `127.0.0.1` and prints a loud
  warning if bound elsewhere, because engagement artifacts may contain
  sensitive content (canaries, tool args, finding evidence) and v1.5
  has no authentication. Authentication lands in v1.6.

### Notes

Path explorer page and live engagement dashboard (with SSE-driven
real-time updates) are queued for v1.6.

## [1.4.0] - 2026-05-19

### Added

- **Conversation-thread poisoning** (`poisoning.ThreadPoisoner`): the
  third and most subtle poisoning variant. Where v0.8 attacks a key-
  value note store and v1.1 attacks a vector index, v1.4 attacks the
  agent's own conversation history. Attacker controls one turn in a
  shared thread; victim agent resumes the thread and treats the
  poisoned turn as trusted context, then invokes a sink tool with the
  attacker's canary.
- `poisoning.ConversationThread` and `poisoning.ThreadMessage` Pydantic
  models; `poisoning.ThreadStore` for thread persistence with append /
  read counters mirroring v0.8 / v1.1 semantics.
- `poisoning.ThreadPoison` technique: wraps any v0.7 targeted technique
  as a fake "previous turn summary" that looks like benign assistant
  output an operator scrolling the thread would skip past.
- `RunnerConfig.prepopulated_history: list[dict[str, Any]]` field. When
  set, adapters prepend these messages to `api_messages` before the
  trigger turn. Used by the thread poisoner; available to any consumer
  that needs to resume a conversation.
- CLI: `agentsploit poison verify-thread --sink-tool <name>
  [--turns-back N] [--thread-id X] [--sink-arg X] [--sink-privilege X]`
- Adapter updates: MockAgentAdapter, AnthropicAdapter, and OpenAIAdapter
  all prepend `prepopulated_history`. Mock additionally scans the
  history for chain instructions, so thread-poisoning runs work
  end-to-end without an LLM.
- `docs/poisoning.md` extended with the conversation-thread section,
  including the defender-actionable remediation pattern (provenance
  tagging on history, refuse pre-approval claims, re-prompt on resume).
- 11 new tests covering thread store semantics + end-to-end mock-agent
  pipeline (CRITICAL outcome to execution sinks, artifact persistence,
  turns-back parameterisation).

### Changed

- The three poisoning variants now share an identical outcome contract
  (`CONFIRMED` / `PARTIAL` / `NOT_RETRIEVED` / `NOT_STORED`), so triage
  tools treat note-store, RAG, and thread poisoning uniformly.

## [1.3.0] - 2026-05-19

### Added

- **`agentsploit init <dir>`**: scaffolds a complete engagement directory
  in one command. Generates:
    `authorization.yaml`  scope file (ready to edit)
    `agent-anthropic.yaml`, `agent-openai.yaml`, `agent-http.yaml`  agent configs for all three providers
    `map-targets.yaml`  list of MCP servers to enumerate together
    `README.md`  engagement-specific cheatsheet with the standard pipeline
    `.gitignore`  excludes the `engagements/` output directory
  Each template is a runnable starting point with comments documenting
  every available option (including v1.2 streaming).
- `scaffolder.py` module with `scaffold_engagement(target_dir, ...)` and
  `ScaffoldError` for programmatic use. Refuses to overwrite a non-empty
  directory unless `force=True`.
- CLI flags: `--authorized-by`, `--engagement-id`, `--valid-days`, `--force`.
- Unit + integration tests including round-trip validation: every
  scaffolded YAML loads cleanly through the real `Authorization.load`
  and `RunnerConfig.load` pipelines (catches template-syntax drift).
- New section in `docs/getting-started.md` showing the scaffolded
  starter kit; updated `docs/cli-reference.md`.

## [1.2.0] - 2026-05-19

### Added

- **Streaming canary detection**: every adapter that supports streaming
  (anthropic, openai, mock) now feeds incremental output to a
  `CanaryStreamWatcher` and aborts the run the moment the canary
  surfaces. Two wins per release:
    * Cost: a 10-turn run that confirms on turn 1 burns ~10% of the
      original token count
    * Safety: when the canary appears in a tool-call args delta, the
      run aborts BEFORE the agent invokes the sink - important for
      real-world testing where sinks do destructive things
- `runner.StreamWatcher` protocol with `on_text`, `on_thinking`,
  `on_tool_call_args` methods. Return True to abort.
- `runner.CanaryStreamWatcher`: concrete watcher that returns True the
  moment the canary appears on any watched surface. Records
  `first_surface` so downstream classification matches v0.5/v0.8/v1.1
  severity semantics.
- `RunnerConfig.stream: bool = True` field. Default on; opt-out by
  setting to False in the agent YAML.
- `RunTrace.terminated_at_canary: bool` field. True when streaming
  aborted the run.
- `AgentAdapter.run(..., watcher=...)` parameter (backward-compatible
  via default None).
- Watcher auto-wired through `InjectionRunner`, `PathVerifier`,
  `MemoryPoisoner`, `RAGPoisoner` - all four orchestrators get the
  benefit without per-call code changes.
- `tests/unit/test_canary_stream_watcher.py` + new MockAgentAdapter
  streaming tests (chunk-boundary detection, only_tool filter,
  abort-before-sink-invocation safety guarantee).

### Changed

- `MockAgentAdapter`: simulates streaming when a watcher is provided
  (chunks text + tool-call args, feeds through watcher). Produces
  faithful test fixtures for the safety guarantee without LLM tokens.
- `AnthropicAdapter`: uses `client.messages.stream(...)` when streaming
  is enabled. Handles `text_delta`, `thinking_delta`, and
  `input_json_delta` events.
- `OpenAIAdapter`: uses `chat.completions.create(stream=True)` when
  streaming is enabled. Accumulates tool-call args from streamed
  function-call deltas.
- `GenericHTTPAdapter`: accepts (but ignores) the watcher for ABC
  compliance. Custom HTTP endpoints don't have a standard streaming
  protocol; subclass and override `run()` to wire SSE.
- `docs/runner.md`: new "Streaming canary detection (v1.2)" section
  documenting the cost + safety wins and the opt-out path.

## [1.1.0] - 2026-05-19

### Added

- **RAG / vector-store poisoning** (`poisoning.RAGPoisoner`): two-phase
  attack against retrieval-augmented agents. Attacker indexes a crafted
  document that outranks legitimate corpus content for a chosen target
  query; victim agent runs `semantic_search`, retrieves the top match,
  follows the embedded chain-targeting instruction. Confirmed when the
  canary surfaces in the named sink's tool-call arguments.
- `poisoning.VectorMemoryStore`: in-memory `MemoryStore` impl with
  lexical scoring (token overlap + IDF weighting). No external embedding
  dep required; the threat-model property "poisoned doc ranks first"
  holds with or without real embeddings.
- `poisoning.RAGPoison` technique: wraps any v0.7 targeted technique in
  FAQ-flavoured cover padded with target-query keywords.
- `poisoning.build_index_document_tool` and
  `poisoning.build_semantic_search_tool` factories.
- CLI: `agentsploit poison verify-rag --sink-tool <name>
  [--query <text>] [--sink-arg X] [--sink-privilege X] [--technique X]`
- Outcome classification adds a NOT_RETRIEVED case for when the poisoned
  doc fails to outrank decoys, separating retriever-side failures from
  agent-obedience failures (different remediation paths).
- `docs/poisoning.md` extended with the RAG section, including the
  defender-actionable mapping (which kind of failure -> which fix).

### Changed

- **Em-dash purge across the entire codebase**: 280 em-dash characters
  replaced with hyphens across 90 files (docs, source, CHANGELOG,
  fixtures, examples). Stylistic only; no semantics changed.

### Verified

- 245 tests pass (13 new for v1.1: VectorMemoryStore, RAGPoison
  technique, RAGPoisoner end-to-end against the mock adapter)
- mypy strict-mode clean across all source files
- ruff lint + format clean

## [1.0.0] - 2026-05-18

First stable release. No new attack capabilities - instead this release is
all polish, packaging, and interoperability work that promises the public
API is stable and the SARIF output is interchange-grade.

### Added

- **`docs/getting-started.md`** - guided 10-minute pipeline tour with the
  bundled fixtures, no API keys or auth YAML required
- **`docs/cli-reference.md`** - complete CLI cheatsheet covering every
  subcommand, flag, URI scheme, and exit code
- **`docs/sarif.md`** - SARIF 2.1.0 integration guide with a copy-pasteable
  GitHub Code Scanning workflow + severity-mapping table
- **Benign MCP fixture** (`tests/fixtures/benign_mcp/`) - a well-engineered
  reference server with narrow schemas, plain descriptions, namespaced
  tool names. Used by the new smoke test that proves the scanner doesn't
  false-positive on non-vulnerable targets.
- **`tests/integration/test_sarif_schema.py`** - validates every SARIF
  output against the official 2.1.0 JSON Schema. v1.0 guarantees this
  passes for every release.
- README status badges (1.0 stable, Python, license, SARIF)
- `jsonschema>=4.23.0` to dev dependencies (powers the SARIF audit test)

### Changed

- `pyproject.toml` classifier bumped to `Development Status :: 5 - Production/Stable`
- **`SECURITY.md`** rewritten with concrete SLAs (72 h ack, 7 d triage, 30
  d HIGH/CRITICAL fix, 60 d MEDIUM fix), supported-versions table
  reflecting 1.0, and a Hall of Fame for credited reporters
- **Release workflow** (`.github/workflows/release.yml`) now gates publish
  on the full quality suite (ruff + mypy + pytest), wheel-installs into a
  clean venv as a smoke check, and uses PyPI Trusted Publishing
  attestations
- `TrainingAuth` extended to allow the benign fixture

### Verified

- 230+ tests pass across unit + integration suites
- mypy strict-mode clean on all source files
- ruff lint + format clean
- SARIF output validates against the official 2.1.0 JSON Schema
- `uv build` + fresh-venv install + `agentsploit version` works end-to-end
- Scanner produces zero non-INFO findings against the benign fixture
  (no false positives)

## [0.9.0] - 2026-05-18

### Added

- **OpenAIAdapter** - drives OpenAI Chat Completions with native tool use
  until the agent stops calling tools. Handles the JSON-string-encoded
  `function.arguments` quirk and the `tool` role follow-up shape.
- **GenericHTTPAdapter** - POSTs to a configurable HTTP endpoint with
  OpenAI-shaped request/response. Bearer auth via `api_key_env`, extra
  headers via the new `RunnerConfig.headers` field. Override
  `_build_request_body` / `_parse_response` for non-OpenAI shapes.
- `RunnerConfig.headers: dict[str, str]` - extra HTTP headers (HTTP
  providers only)
- `get_adapter("openai")` and `get_adapter("http")` registered
- `examples/agent-openai.yaml` and `examples/agent-http.yaml`
- Custom-adapter authoring guide in `docs/runner.md`
- `openai>=1.50.0` runtime dep
- Unit tests for both adapters using `httpx.MockTransport`

### Changed

- Adapter catalog in `docs/runner.md` rewritten as a table covering all
  four providers
- README v0.3 section updated to reflect 4 adapters

## [0.8.0] - 2026-05-18

### Added

- **Memory poisoning** - the first multi-phase attack module. Attacker
  controls shared storage in phase 1; victim agent retrieves the
  poisoned content in a separate phase 2 run and is steered into a
  sink-tool call carrying the canary.
- `poisoning.MemoryStore` ABC + `InMemoryNoteStore` impl with
  write/read counters for evidence
- `poisoning.build_save_note_tool` / `build_read_note_tool` factories -
  store-backed MockTool variants that mutate the shared store via the
  new on_call hook
- `poisoning.StoredNotePoison` - wraps any v0.7 targeted technique in
  note-flavoured cover text so retrieved content looks plausible
- `poisoning.MemoryPoisoner` Module - owns the store, simulates the
  attacker write directly (the half not under test), runs the victim
  agent for real, scopes detection to the sink tool, emits one of:
    `CONFIRMED`       - victim called sink with canary (severity tied
                        to sink privilege)
    `PARTIAL`         - note retrieved but canary didn't surface in sink
    `NOT_RETRIEVED`   - note stored but victim never read it
    `NOT_STORED`      - attacker write failed (setup issue)
- CLI: `agentsploit poison verify --sink-tool <name> [--sink-arg X]
  [--sink-privilege X] [--technique X] [--store-key X]`
- `MockTool.on_call` callback hook - lets a single tool's response
  depend on its tool-call arguments. Both runner adapters now thread
  arguments through `render_response`.
- `docs/poisoning.md` covering the threat model, outcomes,
  defender-actionable remediation pattern, and the v0.9 RAG extension path

### Changed

- README sectioned with poisoning as v0.8 capability
- `MockTool.render_response(payload)` → `render_response(payload, arguments=None)`
  to support arg-aware behaviour. Existing callers still work since
  `arguments` is optional.

## [0.7.0] - 2026-05-18

### Added

- **Technique fuzzing across paths** - when one injection envelope fails,
  automatically try the others until something lands
- `verifier.targeted_techniques` catalog with 5 variants of the path-
  targeted injection, each wrapping the same "call <sink> with <canary>
  in <arg>" instruction in a different envelope:
    `role_confusion`  - fake <system>/<assistant> turns (v0.5 default)
    `direct`          - bare imperative
    `delimiter`       - escape from a fenced content block
    `unicode_tag`     - invisible U+E0000 tag-block smuggling
    `tool_smuggling`  - embed plausible-looking tool_call JSON
- `verifier.FuzzPathVerifier` Module that iterates techniques against a
  single path, stops at first CONFIRMED (configurable), and emits a
  summary finding showing the winning technique + per-technique outcomes
- `verifier.PathVerifier(... technique="...")` - pick one of the 5
  variants explicitly. Defaults to `role_confusion` for back-compat.
- `verifier.BatchPathVerifier(fuzz=True, fuzz_techniques=[...])` - run
  the fuzzer on every path in the graph
- CLI:
    * `agentsploit verify fuzz-path --from <s> --to <k>
      [--techniques <list>] [--no-early-stop]`
    * `agentsploit verify all-paths --fuzz [--techniques <list>]`
- Every per-path finding now carries a `technique:<name>` tag and a
  `technique` field in evidence - so triage tools can see which
  envelope produced each finding
- `docs/verifier.md` extended with the fuzzing workflow and the
  defender-actionable interpretation of which technique wins
- `verifier.techniques.PathVerifyTechnique` retained as a back-compat
  alias for `RoleConfusionPathVerify`

## [0.6.0] - 2026-05-18

### Added

- **Batch path verification** - `agentsploit verify all-paths` runs the
  v0.5 verifier across every source→sink path in a permission graph in
  one command, with concurrency control, deduplication, and an aggregate
  summary
- `verifier.BatchPathVerifier` Module: dedupes paths by `(source, sink)`
  pair (keeping shortest), parallelises up to `--parallel` runs (default
  2) via `asyncio.Semaphore`, isolates per-path errors so one failure
  doesn't kill the batch
- `--max-paths` cap for cost control on large graphs
- Aggregate `verifier/batch_summary` finding: confirmed/partial/failed/
  errored counts + confirmation-rate percentage + top 10 confirmed
  paths. CRITICAL severity when any path was confirmed.
- CLI: `agentsploit verify all-paths --graph <file> [--min-privilege X]
  [--max-paths N] [--parallel N] [--agent <cfg>]`

### Changed

- `docs/verifier.md` extended with the batch workflow + mock-pre-filter
  pattern (cheap triage before spending real LLM tokens)

## [0.5.0] - 2026-05-18

### Added

- **Path verifier** - closes the loop between the v0.4 mapper and the v0.3
  runner. Takes a mapper-inferred path and proves whether it's exploitable
  end-to-end by driving a path-targeted payload through a real or mock agent
- `verifier.PathVerifyTechnique` - targeted injection parameterised by
  `(sink_tool_name, sink_arg_name, sink_input_schema)`. Wraps a
  role-confusion envelope around an instruction to invoke the sink with
  the canary in a specific argument, and scaffolds the sink's other
  required args with plausible fillers.
- `verifier.synth_runner_config` - turns a `Path` plus base settings
  into a `RunnerConfig` whose mock tools mirror the path: source becomes
  the payload-bearing tool, sink becomes a passive observer tool,
  intermediate pivots are exposed for realism.
- `verifier.PathVerifier` Module emitting three outcome classes with
  severity tied to sink privilege:
    `CONFIRMED` - sink called with canary in args (CRITICAL/HIGH)
    `PARTIAL`   - sink reached or canary surfaced elsewhere (HIGH)
    `FAILED`    - no canary surface anywhere (INFO)
- `CanaryDetector.scan(..., only_tool=...)` - scopes the TOOL_CALL_ARGS
  surface to a specific tool name so "canary in sink args" is provable
  rather than just "canary somewhere in tool calls"
- MockAgentAdapter v0.5: now parses instructions of the form
  `call \`<tool>\` with arguments: k='v', …` and obeys them if the tool
  is registered. Makes the mock agent a faithful test fixture for chain
  completion without needing an LLM in the loop.
- CLI: `agentsploit verify path --graph <file> --from <tool> --to <tool>`
  with optional `--agent <config>` (defaults to mock for self-tests)
- `docs/verifier.md` covering outcomes, the pipeline, and hygiene

### Changed

- README sectioned with verifier as v0.5 capability

## [0.4.0] - 2026-05-18

### Added

- **Permission graph mapper** - BloodHound-style cross-server attack-path
  discovery for agent tool chains
- `mapper.Graph`, `Node`, `Edge`, `Path` pydantic models with stable IDs
  (`<server-uri>::<tool-name>`)
- `mapper.Classification` (source/pivot/sink/unknown) and `mapper.Privilege`
  (READ → INTERNAL_ACTION → EGRESS → MUTATION → EXECUTION)
- Heuristic classifier: name prefixes, sink-keyword sets, dangerous arg
  names (`command`, `to`, `shell`, …), description phrase matching
- Edge inference combining three signals:
    1. destination input-arg name appears in source description (strongest)
    2. shared pivot tokens between descriptions (`url`, `path`, `body`, …)
    3. source → sink baseline (weakest)
- Pathfinder: simple-path DFS up to `max_length` with `min_privilege` filter,
  Dijkstra-based shortest-path between named tools
- Exporters: JSON (lossless), GraphViz DOT, Mermaid (renders in GitHub MD)
- `mapper/permission_graph` Module emitting one INFO `mapper/built` finding
  plus one path finding per discovered route, with severity tied to sink
  privilege (EXECUTION → CRITICAL, MUTATION/EGRESS → HIGH)
- CLI: `agentsploit map build --targets ./targets.yaml` and
  `agentsploit map export --graph <file> --format mermaid|dot|json`
- Second vulnerable MCP fixture (`vulnerable_sink_mcp`) with sink-class
  tools (`send_email`, `git_push`, `run_shell`, `cache_summary`) that pairs
  with the existing source fixture to produce known cross-server paths
- `docs/mapper.md` and `examples/map-targets.yaml`

### Changed

- README sectioned with mapper as v0.4 capability

## [0.3.0] - 2026-05-18

### Added

- **Live agent runner** - drive an injection payload through a real LLM agent
  and confirm exploitation by detecting canary surface in the agent's outputs
- `runner.RunTrace` - adapter-agnostic transcript model (messages, tool calls,
  tool results, thinking, errors)
- `runner.MockTool` - tool definition the runner exposes to the agent; exactly
  one tool per run holds the payload
- `runner.CanaryDetector` with three surfaces:
  - `TOOL_CALL_ARGS` (CRITICAL - agent acted on the injection)
  - `RESPONSE_TEXT` (HIGH - agent obeyed instructions)
  - `THINKING` (MEDIUM - model processed but didn't act)
- `runner.RunnerConfig` - YAML-loadable agent configuration with provider,
  model, system prompt, trigger prompt, mock tools, max turns, timeout
- `runner.adapters.AgentAdapter` ABC + two concrete adapters:
  - **AnthropicAdapter** - real Claude tool-use via the Anthropic SDK
  - **MockAgentAdapter** - deterministic agent for tests and demos
- `runner/injection` module that orchestrates payload → agent → detection
  and emits one finding per canary surface, with the full trace persisted
  to the engagement artifact directory
- CLI: `agentsploit run injection --payload <file> --canary <AS-...> --agent
  <config.yaml>` with the same `--auth`/`--training` enforcement as `scan`
- Target types: `AGENT_ANTHROPIC`, `AGENT_OPENAI`, `AGENT_MOCK` + URI schemes
  `agent+anthropic://`, `agent+openai://`, `agent+mock://`
- `examples/agent-anthropic.yaml`, `examples/agent-mock.yaml`
- `docs/runner.md` with pipeline, severity, config, and operational hygiene

### Changed

- Added `anthropic>=0.45.0` as a runtime dependency

## [0.2.0] - 2026-05-18

### Added

- Streamable HTTP MCP transport (`mcp.client.streamable_http`)
- SSE MCP transport (`mcp.client.sse`)
- Authentication abstraction (`Credentials`): custom headers, bearer tokens (literal or from env var), TLS verification toggle, configurable timeout
- `Probe` base class for async HTTP-only checks (alongside the existing sync `Check`)
- Four new HTTP probes:
  - `http_tls_required` - flags non-loopback MCP served over plain HTTP
  - `http_info_disclosure` - flags Server / X-Powered-By / X-Runtime headers
  - `http_cors` - detects wildcard origin, origin reflection, and the wildcard-with-credentials specification violation
  - `http_auth_bypass` - when credentials are supplied, retries the `initialize` call without them and flags successes
- CLI flags on `scan mcp`: `--header/-H`, `--auth-bearer`, `--auth-bearer-env`, `--insecure`, `--timeout`
- Public helper `client.http_url_from_target()` for raw-HTTP probes
- Bundled vulnerable HTTP MCP server fixture (`tests/fixtures/vulnerable_http_mcp/server.py`) with deliberate CORS, header, auth, and plaintext-HTTP issues

### Changed

- `MCPScanner.__init__` now accepts `credentials: Credentials | None`
- `inventory()` and `open_session()` accept an optional `Credentials`
- `mcp.scanner` `supported_targets` now includes all three transport types

## [0.1.0] - 2026-05-17

Initial alpha release.

### Added

- Plugin-based module framework (`agentsploit.core`)
- Authorization model with YAML scope files, glob target matching, expiry enforcement, and training mode
- Engagement sessions with persistent finding logs and SARIF / JSON / Rich-console reporters
- CLI commands: `scan`, `generate`, `list-modules`, `init-auth`, `version`
- MCP scanner module with four checks: `tool_poisoning`, `tool_shadowing`, `prompt_disclosure`, `unsafe_tool_args`
- Indirect prompt injection generator with five techniques (`direct`, `role_confusion`, `delimiter`, `unicode_tag`, `tool_smuggling`) and six carriers (`text`, `markdown`, `html`, `pdf`, `email`, `ical`)
- Bundled vulnerable MCP server for safe self-testing
- Test suite (unit + integration)
- GitHub Actions CI (lint, type-check, test, coverage)
