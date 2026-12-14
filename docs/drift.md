# Tool-drift detection (MCP rug-pull)

A single `scan mcp` run is point-in-time: it judges the tools a server advertises
*right now*. But an MCP server can change what it advertises *after* a user has
approved it. A tool whose description was benign at install time can later re-serve
itself through `tools/list` with an injection payload, a new required argument, or a
loosened input constraint. The MCP spec provides no integrity check on tool
definitions, so a client re-fetches and trusts whatever comes back. This is the
"rug-pull": the approval you gave is not the tool you are now running.

Drift detection closes that gap. You pin a **baseline manifest** of a server's
advertised surface, commit it next to your config, and have CI diff every later
enumeration against it. A change to a tool you already approved becomes a finding.

> Drift reasons only about *advertised metadata*. It never executes a tool, and a
> drift finding states that a definition **changed** and should be re-reviewed. It
> does not claim the new definition is malicious. You decide that on review.

## 1. Capture a baseline

```bash
agentsploit manifest capture stdio://./my-server.py --self-scan --out manifest.json
```

This enumerates the server, runs the **full check set**, and writes a canonical,
committable baseline. Capture deliberately **refuses to pin a server that is already
flagged** (time of capture is not time of trust):

```
Pre-capture scan flagged 2 issue(s) on this server:
  [HIGH] tool_poisoning: Tool 'read_notes' exposes prompt-injection patterns ...
  [HIGH] unsafe_tool_args: Tool 'read_notes' accepts unconstrained 'path' ...
Refusing to pin a baseline from an already-flagged server ...
```

If the findings are known and acceptable, re-run with `--accept-findings`; they are
recorded inside the manifest so a reviewer can see what was knowingly accepted.

A partial or empty enumeration is refused rather than pinned, so a transient server
outage cannot silently capture a hollow baseline that later reads as "all tools
removed".

Review `manifest.json` in your pull request, then commit it.

## 2. Gate future runs

```bash
agentsploit scan mcp stdio://./my-server.py --self-scan --baseline manifest.json
```

The scan runs the normal checks **and** diffs the live surface against the baseline.
`--baseline` requires the full check set (it cannot be combined with `--check`) so
that a newly added tool is also scanned for static issues in the same run.

Drift findings are tagged `drift`, carry the check name `tool_drift`, and are
**report-only by default** (consistent with the GitHub Action's `fail-on: none`
default). Review them, then tighten gating once your baseline is stable.

## What counts as drift, and how it is scored

Detection is by a **lossless canonical hash** of each tool's model-facing projection:
`name`, the full `inputSchema` and `outputSchema`, `description`, and the five
annotation hints normalized to their spec defaults. Key order and list order (for
`required`/`enum`) are normalized, so reformatting is not drift. Classification then
labels *what* changed:

| Change | Severity | CWE |
| --- | --- | --- |
| Description/schema text gained injection patterns | HIGH | CWE-1427 |
| New required argument, or a loosened constraint (enum widened, `pattern`/`maxLength` removed, type widened) | HIGH | CWE-20 |
| Tool renamed with an identical body (incl. homoglyph swap) | HIGH | CWE-706 |
| Silent description rewrite (no injection) | MEDIUM | - |
| Declared capability widened, or an annotation hint downgraded toward permissive (`readOnlyHint`/`destructiveHint`/`openWorldHint`) | MEDIUM | - |
| New tool not in the baseline | MEDIUM | CWE-494 |
| New optional argument, tightened constraint, annotation hint tightened | INFO | - |
| Argument removed / tool removed | LOW / INFO | - |

Annotation hints are advisory per the MEDIUM cap: `destructiveHint`/`idempotentHint`
are only considered when `readOnlyHint` is false, as the spec requires.

### Why it is not in the F1 benchmark

Drift is a **two-snapshot** comparison (baseline vs. live). The detection benchmark
scores single-inventory checks, so drift is validated by its own unit tests, not by
the benchmark corpus. This keeps the single-scan F1 (held at 1.000) uncontaminated.

## Limitations (v1)

- Drift compares *advertised* definitions only. A server that changes behavior
  without changing its definition is out of scope (that is behavioral testing).
- Gating is coarse: in the GitHub Action, setting `fail-on: error` gates drift
  findings together with static findings. A dedicated `drift-fail-on` is planned.
- The baseline is only as trustworthy as the moment you captured it. Capture from a
  known-good server state and review the manifest before committing.
- Injection labeling reuses the scanner's shared poison-pattern set and the
  capability egress-key list. These are deliberately narrow (to keep static-scan
  false positives low); a payload or egress sink those heuristics do not recognize
  still flips the hash and surfaces as a change, but may be labeled a generic
  MEDIUM rather than escalated to HIGH. Widening those shared heuristics is tracked
  separately because it also affects the static checks and the detection benchmark.
- Prompt *template bodies* are not available from `prompts/list` (only name,
  description, and argument metadata), so a change confined to a prompt's rendered
  message body cannot be diffed. Tool definitions, the primary rug-pull surface, are
  fully covered.
- A rename combined with a simultaneous body edit does not match the rename
  heuristic (which requires a byte-identical body); it surfaces as a removal plus an
  addition instead, so the change is still reported, just not labeled "renamed".
- Non-standard server-specific fields (JSON-Schema `extra`-allowed keys outside the
  spec's tool fields) and pure numeric-representation changes (`10` vs `10.0`) are
  not specially handled; the former are not hashed, the latter flips the hash as a
  generic change.
