"""mcp-witness wire-in: ingest mcp-witness static-analyzer findings as AgentSploit Findings.

mcp-witness (a separate tool) statically analyses an MCP server's tool surface
and reports MCP-S-xxx rule hits (description injection, SSRF-prone URL params,
overbroad capabilities, transport/CORS issues, ...). This module adapts that
output into the AgentSploit Finding pipeline so witness results flow through the
same session, reporters (rich/json/sarif), and web API as native findings.

mcp-witness itself is never modified and is an *optional* runtime dependency:
- ingest mode reads a witness JSON report you already produced; and
- live mode enumerates the target (via AgentSploit's own authorized MCP client)
  and shells out to the `mcp-witness-analyze` CLI if it is on PATH.
Only the static, offline analyzer path is used - never the fuzzer, the
server-launching capture/audit wrappers, or the disclosure tooling.
"""

from agentsploit.modules.witness.witness import (
    WitnessAnalyzerError,
    WitnessScanner,
    finding_from_witness,
    load_witness_records,
    map_severity,
)

__all__ = [
    "WitnessAnalyzerError",
    "WitnessScanner",
    "finding_from_witness",
    "load_witness_records",
    "map_severity",
]
