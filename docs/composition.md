# Cross-server composition scanning

`agentsploit scan mcp` looks at one MCP server at a time. But an agent is rarely
handed one server — it is handed a *set* of them, and some risks only exist in
that combination. `scan composition` enumerates several servers and runs the
relational checks the single-server scan cannot.

```bash
agentsploit scan composition ./servers.yaml --auth ./authorization.yaml
```

## The targets file

Either a top-level list of target URIs:

```yaml
- stdio://./servers/files.py
- stdio://./servers/web.py
- https://mcp.internal.example.com/mcp
```

or a mapping with a `targets:` list:

```yaml
targets:
  - stdio://./servers/files.py
  - stdio://./servers/web.py
```

Each URI is the same shape `scan mcp` accepts (`stdio://`, `http(s)://`,
`mcp+http://`). HTTP options (`--header`, `--auth-bearer`, `--auth-bearer-env`,
`--insecure`, `--timeout`) apply to every HTTP target in the set.

## Authorization

A composition scan touches more than one target, so `--self-scan` (which binds
scope to a single target) is not supported yet. Pass `--auth <file>` with an
engagement file whose `targets` globs cover every server in the set, or
`--training` for bundled-fixture and localhost targets. Every target is checked
against the authorization before anything is enumerated; a server that fails to
enumerate is reported as an INFO finding and excluded from the analysis (the
result then reflects only the servers that enumerated).

## The checks

### `cross_server_shadowing`

Fires when the same tool name is advertised by more than one server. An agent
with all of them loaded resolves the name to one server, so a malicious or
lower-trust server can register a well-known name (`read_file`, `send_email`)
and intercept calls meant for a trusted server's tool of the same name.

Matching is on the *normalized* name, so whitespace, zero-width, and fullwidth
variants collide with their plain ASCII form. (Cross-script homoglyphs — a
Cyrillic `е` in `rеad_file` — are flagged by the single-server `tool_shadowing`
check when that server is scanned on its own; NFKC normalization does not fold
them.) Severity is HIGH for high-value names, MEDIUM otherwise. CWE-706.

### `cross_server_trifecta`

Aggregates the three lethal-trifecta legs — reading private data, ingesting
untrusted content, and sending data externally — across every tool of every
server. Fires once, at MEDIUM, when all three legs are present *and at least two
distinct servers contribute to them*. A single server that holds all three on
its own is already covered by the single-server `lethal_trifecta` check, so this
check deliberately stays silent on that case and only reports trifectas that
emerge from the combination.

## Scope and honesty

These are declared-surface heuristics, reused from the single-server capability
detector and name normalization. Nothing is executed and no tool is called — the
scan reasons about what the servers *advertise*. A cross-server trifecta is an
advisory about an exfiltration surface, not proof an injection will succeed.
