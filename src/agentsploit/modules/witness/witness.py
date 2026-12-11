"""WitnessScanner - adapt mcp-witness static-analyzer output into Findings."""

from __future__ import annotations

import json
import shutil
import subprocess
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar

from agentsploit.core.finding import Evidence, Finding, Severity
from agentsploit.core.module import Category, Module, ModuleMeta
from agentsploit.core.target import TargetType
from agentsploit.modules.mcp.auth import Credentials
from agentsploit.modules.mcp.client import MCPClientError, inventory
from agentsploit.utils.logging import get_logger

if TYPE_CHECKING:
    from agentsploit.core.session import Session
    from agentsploit.core.target import Target

log = get_logger(__name__)

# mcp-witness severity strings -> AgentSploit Severity. Unknown/absent strings
# map to MEDIUM so an unexpected value is never silently hidden at INFO; the raw
# string is always preserved in evidence.
_SEVERITY_MAP: dict[str, Severity] = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
}

# mcp-witness `category` -> the CWE it maps to, for honest references. We attach
# CWE identifiers (public, stable) and never a CVE id: mcp-witness's 6 CVEs are
# package-specific and are not present in machine finding output, so inferring a
# CVE from a category alone would be fabrication. Categories without a clean,
# defensible CWE are deliberately left unmapped (no reference) rather than
# forced into an approximate one.
_CATEGORY_CWE: dict[str, tuple[str, str]] = {
    "tool.input.ssrf": ("CWE-918", "Server-Side Request Forgery (SSRF)"),
    "tool.input.sql_injection": ("CWE-89", "SQL Injection"),
    "tool.input.command_injection": ("CWE-78", "OS Command Injection"),
    "tool.input.path_traversal": ("CWE-22", "Path Traversal"),
    "tool.description_injection": ("CWE-74", "Improper Neutralization (Injection)"),
    "tool.sensitive_logging": ("CWE-532", "Insertion of Sensitive Information into Log File"),
    "transport.origin_unchecked": ("CWE-346", "Origin Validation Error"),
    "transport.cors_wildcard_credentials": (
        "CWE-942",
        "Permissive Cross-domain Policy with Untrusted Domains",
    ),
}
_CWE_URL = "https://cwe.mitre.org/data/definitions/{num}.html"

# Short, accurate remediation per category family. Falls back to a generic line
# for categories we have not written specific guidance for.
_CATEGORY_REMEDIATION: dict[str, str] = {
    "tool.input.ssrf": (
        "Constrain URL/host parameters: enforce a scheme allowlist, deny link-local, "
        "loopback and cloud-metadata ranges (169.254.169.254, 127.0.0.0/8, ::1), and "
        "resolve-then-validate to prevent DNS-rebinding."
    ),
    "tool.input.sql_injection": (
        "Use parameterised queries / prepared statements; never interpolate tool "
        "arguments into SQL. Constrain inputs with a schema and an allowlist."
    ),
    "tool.input.command_injection": (
        "Never pass tool arguments to a shell. Use argument-vector execution with a "
        "fixed binary and a validated, allowlisted argument set."
    ),
    "tool.input.path_traversal": (
        "Canonicalise and confine paths to an allowed root; reject '..', absolute "
        "paths, and symlinks that escape the sandbox."
    ),
    "tool.description_injection": (
        "Treat tool descriptions as untrusted data, not model instructions. Strip or "
        "neutralise imperative/instruction-like phrasing and render descriptions in a "
        "clearly delimited, non-instruction context."
    ),
    "tool.annotation_lying": (
        "Make tool annotations (readOnlyHint/destructiveHint/...) match actual "
        "behaviour; do not mark a mutating or networked tool as read-only."
    ),
    "tool.shadowing": (
        "Namespace tools per server and reject servers that redefine or shadow the "
        "names of trusted tools."
    ),
    "tool.name_collision": (
        "Namespace tools per server so colliding tool names cannot be resolved "
        "ambiguously by the agent."
    ),
    "tool.overbroad_capability": (
        "Apply least privilege: split overbroad tools, require explicit approval for "
        "high-privilege (egress/mutation/execution) actions, and scope credentials."
    ),
    "tool.sensitive_logging": (
        "Redact secrets and personal data before logging; never log raw tool "
        "arguments or responses that may contain credentials."
    ),
    "transport.origin_unchecked": (
        "Validate the Origin header against an allowlist and bind the server to "
        "loopback for local use to defeat DNS-rebinding."
    ),
    "transport.cors_wildcard_credentials": (
        "Do not combine 'Access-Control-Allow-Origin: *' with credentialed requests; "
        "echo only explicitly allowlisted origins."
    ),
}
_GENERIC_REMEDIATION = (
    "Review the flagged tool against the mcp-witness rule and apply least-privilege, "
    "input-validation, and untrusted-content handling as appropriate."
)

# Categories where the flaw is intrinsic to the tool/server and does not depend
# on an agent consuming anything (the "independent of any agent" framing is only
# accurate here). Injection-into-the-tool and sensitive-logging rules. The
# transport.* and agent-facing (description_injection / annotation_lying /
# shadowing / name_collision / overbroad) categories get different wording.
_TOOL_INTRINSIC_CATEGORIES = frozenset(
    {
        "tool.input.ssrf",
        "tool.input.sql_injection",
        "tool.input.command_injection",
        "tool.input.path_traversal",
        "tool.sensitive_logging",
    }
)


def _provenance_clause(category: str) -> str:
    """Category-accurate provenance sentence appended to a finding description.

    The locus and exploitation model differ by category, so the wording is
    gated rather than a single blanket claim.
    """
    if category.startswith("transport."):
        return (
            "Reported by mcp-witness static analysis of the MCP server's HTTP "
            "transport configuration (a transport-layer defect in the server, "
            "not a specific tool)."
        )
    if category in _TOOL_INTRINSIC_CATEGORIES:
        return (
            "Reported by mcp-witness static analysis of the MCP server's declared "
            "tool surface (the flaw is in the tool/server itself, independent of "
            "any agent)."
        )
    return (
        "Reported by mcp-witness static analysis of the MCP server's declared "
        "tool surface (exploitation depends on an agent/model consuming this "
        "declared surface)."
    )


def map_severity(raw: str | None) -> Severity:
    """Map an mcp-witness severity string to a Severity (unknown -> MEDIUM)."""
    if raw is None:
        return Severity.MEDIUM
    return _SEVERITY_MAP.get(raw.strip().lower(), Severity.MEDIUM)


def load_witness_records(data: Any) -> list[dict[str, Any]]:
    """Normalise parsed mcp-witness output to a flat list of finding dicts.

    Accepts the `mcp-witness-analyze --format json` top-level array, or the
    `mcp-witness-audit --format json` object (findings under ``findings``).
    """
    if isinstance(data, list):
        records = data
    elif isinstance(data, dict):
        records = data.get("findings", [])
    else:
        records = []
    return [r for r in records if isinstance(r, dict)]


def _references_for(category: str) -> tuple[list[str], str | None]:
    """Return (reference URLs, cwe_id) for a witness category."""
    mapped = _CATEGORY_CWE.get(category)
    if mapped is None:
        return [], None
    cwe_id, _name = mapped
    num = cwe_id.split("-", 1)[1]
    return [_CWE_URL.format(num=num)], cwe_id


def finding_from_witness(
    record: dict[str, Any],
    *,
    module: str,
    target_uri: str,
    source: str,
) -> Finding:
    """Map one mcp-witness static-analyzer finding dict to a Finding.

    `source` is where the witness records came from (a report path or the
    captured-tools artifact), recorded in evidence for provenance.
    """
    rule_id = str(record.get("rule_id") or "UNKNOWN")
    category = str(record.get("category") or "")
    tool_name = str(record.get("tool_name") or "")
    message = str(record.get("message") or "")
    raw_severity = record.get("severity")
    witness_file = record.get("file")
    witness_line = record.get("line")
    witness_evidence = record.get("evidence")

    refs, cwe_id = _references_for(category)

    where = f" in `{tool_name}`" if tool_name and not tool_name.startswith("<") else ""
    title_bits = " ".join(p for p in (rule_id, category) if p)
    title = f"mcp-witness {title_bits}{where}".strip()

    description = message or f"mcp-witness rule {rule_id} matched."
    if category:
        description += f"\n\nCategory: {category}."
    if cwe_id:
        description += f" Maps to {cwe_id}."
    description += "\n\n" + _provenance_clause(category)

    remediation = _CATEGORY_REMEDIATION.get(category, _GENERIC_REMEDIATION)

    tags = ["witness", "mcp"]
    if rule_id and rule_id != "UNKNOWN":
        tags.append(rule_id)
    if category:
        tags.append(category)
    if cwe_id:
        tags.append(cwe_id.lower())
    if tool_name and not tool_name.startswith("<"):
        tags.append(f"tool:{tool_name}")

    return Finding(
        module=module,
        check=rule_id,
        target=target_uri,
        severity=map_severity(raw_severity if isinstance(raw_severity, str) else None),
        title=title,
        description=description,
        remediation=remediation,
        references=refs,
        evidence=Evidence(
            artifact_path=source,
            extra={
                "source": "mcp-witness",
                "rule_id": rule_id,
                "category": category,
                "tool_name": tool_name,
                "witness_severity": raw_severity,
                "witness_file": witness_file,
                "witness_line": witness_line,
                "witness_evidence": witness_evidence,
                "cwe": cwe_id,
            },
        ),
        tags=tags,
    )


# ----- analyzer invocation (live mode) ---------------------------------------


class WitnessAnalyzerError(RuntimeError):
    """The mcp-witness analyzer was found and run, but failed (timeout, non-zero
    exit with no output, or unparseable output). Distinct from 'not installed',
    which is signalled by returning None."""


WitnessAnalyzer = Callable[[Path], "list[dict[str, Any]] | None"]
"""An analyzer hook: given a captured-tools JSON path, return witness finding
dicts, or None when mcp-witness is NOT installed. If the analyzer is present
but fails, it raises WitnessAnalyzerError. Injectable for testing."""

_ANALYZE_BIN = "mcp-witness-analyze"
_ANALYZE_TIMEOUT = 120.0


def _analyze_via_cli(captured_path: Path) -> list[dict[str, Any]] | None:
    """Run `mcp-witness-analyze <captured.json> --format json` if on PATH.

    This is the static, offline analyzer: it reads the captured tools/list JSON
    we wrote and runs pattern/AST rules. It makes no network calls and launches
    no server.

    Returns None only when the CLI is not installed (not on PATH). If the CLI
    is present but the run fails - a timeout, a non-zero exit with no output, or
    output that is not valid JSON - it raises WitnessAnalyzerError so the caller
    can report "ran but failed" rather than mislabelling it as "not installed".
    """
    exe = shutil.which(_ANALYZE_BIN)
    if exe is None:
        return None
    try:
        # Fixed binary resolved via PATH, no shell, args are our own file path.
        proc = subprocess.run(
            [exe, str(captured_path), "--format", "json"],
            capture_output=True,
            text=True,
            timeout=_ANALYZE_TIMEOUT,
            check=False,  # non-zero exit just means "findings >= fail-on"; stdout still valid
        )
    except (OSError, subprocess.SubprocessError) as e:
        raise WitnessAnalyzerError(f"{_ANALYZE_BIN} failed to run: {e}") from e
    stdout = proc.stdout.strip()
    if not stdout:
        raise WitnessAnalyzerError(
            f"{_ANALYZE_BIN} produced no output (exit {proc.returncode}): "
            f"{proc.stderr.strip()[:300]}"
        )
    try:
        return load_witness_records(json.loads(stdout))
    except json.JSONDecodeError as e:
        raise WitnessAnalyzerError(f"{_ANALYZE_BIN} emitted invalid JSON: {e}") from e


class WitnessScanner(Module):
    """Ingest mcp-witness static-analyzer findings for an MCP target."""

    META: ClassVar[ModuleMeta] = ModuleMeta(
        name="witness/scanner",
        category=Category.SCANNER,
        description=(
            "Adapt mcp-witness static-analyzer output into AgentSploit findings. "
            "In ingest mode, parse a witness JSON report; in live mode, enumerate "
            "the target's tool surface and run the offline `mcp-witness-analyze` "
            "CLI against it. mcp-witness is an optional external tool and is never "
            "modified; only its static, offline analyzer is used."
        ),
        references=[
            "https://cwe.mitre.org/data/definitions/918.html",
            "https://modelcontextprotocol.io/",
        ],
        supported_targets=[
            TargetType.MCP_STDIO,
            TargetType.MCP_HTTP,
            TargetType.MCP_SSE,
        ],
        tags=["witness", "mcp", "scanner"],
    )

    def __init__(
        self,
        *,
        report_path: Path | None = None,
        credentials: Credentials | None = None,
        analyzer: WitnessAnalyzer | None = None,
    ) -> None:
        self.report_path = report_path
        self.credentials = credentials or Credentials()
        # Analyzer hook (defaults to the mcp-witness-analyze CLI). Injectable so
        # the live path is testable without the external tool installed.
        self._analyze: WitnessAnalyzer = analyzer or _analyze_via_cli

    async def run(self, target: Target, session: Session) -> AsyncIterator[Finding]:
        if self.report_path is not None:
            async for finding in self._run_ingest(target, session):
                yield finding
        else:
            async for finding in self._run_live(target, session):
                yield finding

    # ----- modes --------------------------------------------------------------

    async def _run_ingest(self, target: Target, session: Session) -> AsyncIterator[Finding]:
        path = self.report_path
        assert path is not None
        log.info("witness.ingest", report=str(path))
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as e:
            yield self._error_finding(
                target,
                check="witness/report",
                title="Could not read mcp-witness report",
                description=f"Failed to read/parse the witness report at {path}: {e}",
                remediation="Pass a valid `mcp-witness-analyze --format json` report path.",
            )
            return
        records = load_witness_records(data)
        for finding in self._emit(records, target.uri, source=str(path)):
            yield finding

    async def _run_live(self, target: Target, session: Session) -> AsyncIterator[Finding]:
        log.info("witness.live", target=target.uri)
        try:
            inv = await inventory(target, self.credentials)
        except MCPClientError as e:
            yield self._error_finding(
                target,
                check="witness/transport",
                title="Could not enumerate MCP server for witness analysis",
                description=str(e),
                remediation="Verify the target URI, transport, and any required credentials.",
            )
            return

        captured_path = session.artifact_dir / "witness-captured-tools.json"
        captured_path.write_text(
            json.dumps({"tools": inv.tools}, indent=2, default=str),
            encoding="utf-8",
        )

        try:
            records = self._analyze(captured_path)
        except WitnessAnalyzerError as e:
            yield self._error_finding(
                target,
                check="witness/analyze_failed",
                title="mcp-witness analyzer ran but failed",
                description=(
                    "Enumerated the target and wrote the captured tool surface to "
                    f"{captured_path}, and the `{_ANALYZE_BIN}` analyzer was invoked, "
                    f"but it failed before producing findings: {e}"
                ),
                remediation=(
                    "Inspect the mcp-witness analyzer (the tool is installed but did not "
                    "complete) - e.g. re-run it directly on the captured-tools file, or "
                    "pass a known-good report via `--report`."
                ),
                artifact_path=str(captured_path),
            )
            return
        if records is None:
            yield self._error_finding(
                target,
                check="witness/unavailable",
                title="mcp-witness analyzer not available",
                description=(
                    "Enumerated the target and wrote the captured tool surface to "
                    f"{captured_path}, but the `{_ANALYZE_BIN}` CLI was not found on "
                    "PATH, so no static analysis was run."
                ),
                remediation=(
                    "Install mcp-witness so `mcp-witness-analyze` is on PATH, or run it "
                    "yourself and pass the JSON report via `--report`."
                ),
                artifact_path=str(captured_path),
            )
            return

        for finding in self._emit(records, target.uri, source=str(captured_path)):
            yield finding

    # ----- helpers ------------------------------------------------------------

    def _emit(
        self, records: list[dict[str, Any]], target_uri: str, *, source: str
    ) -> list[Finding]:
        findings = [
            finding_from_witness(r, module=self.META.name, target_uri=target_uri, source=source)
            for r in records
        ]
        log.info("witness.done", count=len(findings), source=source)
        return findings

    def _error_finding(
        self,
        target: Target,
        *,
        check: str,
        title: str,
        description: str,
        remediation: str,
        artifact_path: str | None = None,
    ) -> Finding:
        return Finding(
            module=self.META.name,
            check=check,
            target=target.uri,
            severity=Severity.INFO,
            title=title,
            description=description,
            remediation=remediation,
            evidence=Evidence(artifact_path=artifact_path, extra={"source": "mcp-witness"}),
            tags=["witness", "mcp"],
        )
