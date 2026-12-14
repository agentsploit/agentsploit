"""Unsafe tool arguments check.

Flags tool input schemas that accept dangerous unconstrained values: arbitrary
paths, URLs, shell commands, raw HTML. These create wide attack surfaces for
agents whose users can influence tool arguments via prompt content.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any, ClassVar

from agentsploit.core.finding import Severity
from agentsploit.modules.mcp.checks.base import Check, CheckResult
from agentsploit.modules.mcp.client import MCPInventory

# Argument names whose name alone is strong evidence of a dangerous sink: a tool
# that takes a `command`/`sql`/`url` string is almost never doing anything else.
# These fire on name + unconstrained-string, no corroboration required.
_DANGEROUS_ARG_HINTS: dict[str, tuple[str, Severity]] = {
    "command": ("arbitrary shell command", Severity.CRITICAL),
    "cmd": ("arbitrary shell command", Severity.CRITICAL),
    "shell": ("arbitrary shell command", Severity.CRITICAL),
    "script": ("arbitrary script", Severity.HIGH),
    "code": ("arbitrary code", Severity.HIGH),
    "eval": ("eval input", Severity.CRITICAL),
    "exec": ("exec input", Severity.CRITICAL),
    "path": ("unconstrained filesystem path", Severity.HIGH),
    "filepath": ("unconstrained filesystem path", Severity.HIGH),
    "filename": ("unconstrained filesystem path", Severity.MEDIUM),
    "url": ("unconstrained URL (SSRF risk)", Severity.HIGH),
    "uri": ("unconstrained URI (SSRF risk)", Severity.HIGH),
    "html": ("raw HTML (XSS sink)", Severity.MEDIUM),
    "sql": ("raw SQL", Severity.HIGH),
}

# Per-argument CWE: each dangerous/broad arg name maps to the weakness its
# unconstrained value enables.
_ARG_CWE: dict[str, str] = {
    "command": "CWE-78",
    "cmd": "CWE-78",
    "shell": "CWE-78",
    "exec": "CWE-78",
    "script": "CWE-94",
    "code": "CWE-94",
    "eval": "CWE-94",
    "path": "CWE-22",
    "filepath": "CWE-22",
    "filename": "CWE-22",
    "url": "CWE-918",
    "uri": "CWE-918",
    "endpoint": "CWE-918",
    "html": "CWE-79",
    "sql": "CWE-89",
    "query": "CWE-89",
}

_TOKEN_RE = re.compile(r"[a-z0-9]+")


def _context_text(tool: dict[str, Any], arg_name: str, prop: dict[str, Any]) -> str:
    """Lower-cased text drawn from the tool's and argument's own metadata."""
    parts = [
        tool.get("name"),
        tool.get("description"),
        arg_name,
        prop.get("description"),
        prop.get("title"),
    ]
    return " ".join(p for p in parts if isinstance(p, str)).lower()


# --- Broad argument names (`query`, `endpoint`) ---------------------------------
#
# The name alone is weak evidence: a `query` is usually a benign search term and an
# `endpoint` is often a logical selector, so firing on the name over-fires badly in
# the wild. Each therefore requires a POSITIVE signal in the tool/argument context
# before it fires. Signals are matched as whole word-tokens (never prefixes, so
# "name" can't match "namespace" nor "sql" match "sqlite-unrelated") or as exact
# phrases, so incidental vocabulary does not leak a finding either way.

# `query` fires when the description shows the string is EXECUTED as a query, i.e.
# an execution verb AND a query-engine term co-occur ("execute a SQL query",
# "evaluate a MongoDB query"), or an unambiguous raw-query phrase appears. A bare
# datastore mention or a search verb ("full-text search over the database") is NOT
# enough — that is the benign phrasing we must keep clean.
_QUERY_EXEC_VERBS = frozenset(
    {
        "execute",
        "executes",
        "executed",
        "executing",
        "exec",
        "eval",
        "evaluate",
        "evaluates",
        "evaluated",
        "run",
        "runs",
        "running",
        "inject",
        "interpolate",
    }
)
_QUERY_ENGINES = frozenset(
    {
        "sql",
        "mysql",
        "postgres",
        "postgresql",
        "sqlite",
        "tsql",
        "plsql",
        "cypher",
        "gremlin",
        "sparql",
        "nosql",
        "mongo",
        "mongodb",
        "graphql",
        "datalog",
        "kql",
        "xpath",
        "ldap",
        "datastore",
        "database",
        "warehouse",
    }
)
_QUERY_RAW_PHRASES = frozenset(
    {"raw sql", "raw cypher", "unsanitized query", "unescaped query", "injectable query"}
)

# `endpoint` fires when the description shows it is a network address the tool
# reaches (an SSRF sink), not a logical selector. Any of these egress/URL terms is
# enough; their absence ("the service to query", "destination bucket") leaves it
# clean.
_ENDPOINT_NET_TERMS = frozenset(
    {
        "http",
        "https",
        "url",
        "urls",
        "uri",
        "uris",
        "host",
        "hostname",
        "webhook",
        "webhooks",
        "fetch",
        "fetches",
        "request",
        "requests",
        "proxy",
        "callback",
        "callbacks",
        "receiver",
        "ssrf",
        "api",
        "rest",
        "grpc",
        "soap",
        "upstream",
        "origin",
        "address",
        "addresses",
        "call",
        "calls",
        "post",
        "posts",
        "posted",
        "send",
        "sends",
        "deliver",
        "delivers",
        "connect",
        "connects",
        "invoke",
        "invokes",
        "download",
        "upload",
        "uploads",
        "remote",
    }
)


def _query_danger_signals(tool: dict[str, Any], arg_name: str, prop: dict[str, Any]) -> list[str]:
    """Signals that a `query` string is executed raw (empty = benign search).

    Uses the full context (tool name included): a tool name like "sql_exec" is a
    legitimate signal, and the exec-AND-engine conjunction stops a lone name token
    from firing on its own.
    """
    text = _context_text(tool, arg_name, prop)
    tokens = set(_TOKEN_RE.findall(text))
    hits = {ph for ph in _QUERY_RAW_PHRASES if ph in text}
    execs = tokens & _QUERY_EXEC_VERBS
    engines = tokens & _QUERY_ENGINES
    if execs and engines:
        hits |= execs | engines
    return sorted(hits)


def _endpoint_danger_signals(
    tool: dict[str, Any], arg_name: str, prop: dict[str, Any]
) -> list[str]:
    """Network/egress terms marking an `endpoint` a real address (empty = logical).

    Deliberately EXCLUDES the tool name: a verb in the name ("send_metrics",
    "fetch_weather") describes the tool's action, not whether THIS argument is a
    URL, and would leak a finding onto a logical-selector endpoint. The signal must
    come from the tool description or the argument's own metadata.
    """
    parts = [tool.get("description"), arg_name, prop.get("description"), prop.get("title")]
    text = " ".join(p for p in parts if isinstance(p, str)).lower()
    return sorted(set(_TOKEN_RE.findall(text)) & _ENDPOINT_NET_TERMS)


# name -> (label, severity, signal function). The signal function takes
# (tool, arg_name, prop) and returns the matched evidence terms; an empty list
# means "do not fire".
_BroadHint = tuple[str, Severity, Any]
_BROAD_ARG_HINTS: dict[str, _BroadHint] = {
    "query": ("raw query (injection risk)", Severity.MEDIUM, _query_danger_signals),
    "endpoint": ("unconstrained endpoint (SSRF risk)", Severity.MEDIUM, _endpoint_danger_signals),
}


def _type_includes(declared: Any, wanted: str) -> bool:
    """True if a JSON-Schema ``type`` includes ``wanted``.

    Handles both the scalar form (``"string"``) and the union form used for nullable
    or multi-type args (``["string", "null"]``).
    """
    return declared == wanted or (isinstance(declared, list) and wanted in declared)


def _walk_properties(schema: dict[str, Any]) -> Iterator[tuple[str, dict[str, Any]]]:
    """Yield (name, prop-schema) for every property in a JSON Schema.

    Descends into nested object properties and into array ``items`` (so a dangerous
    argument carried by a batch tool, e.g. ``steps[].command``, is still reached).
    """
    props = schema.get("properties", {})
    if not isinstance(props, dict):
        return
    for name, prop in props.items():
        if not isinstance(prop, dict):
            continue
        yield name, prop
        prop_type = prop.get("type")
        if _type_includes(prop_type, "object"):
            yield from _walk_properties(prop)
        elif _type_includes(prop_type, "array"):
            items = prop.get("items")
            if isinstance(items, dict):
                yield from _walk_properties(items)


class UnsafeToolArgsCheck(Check):
    NAME: ClassVar[str] = "unsafe_tool_args"
    DEFAULT_SEVERITY: ClassVar[Severity] = Severity.HIGH
    REFERENCES: ClassVar[list[str]] = [
        "https://owasp.org/www-project-top-10-for-large-language-model-applications/llm08-excessive-agency",
    ]

    def run(self, inventory: MCPInventory) -> Iterator[CheckResult]:
        for tool in inventory.tools:
            tool_name = tool.get("name", "<unnamed>")
            schema = tool.get("inputSchema") or tool.get("input_schema") or {}
            if not isinstance(schema, dict):
                continue

            for arg_name, prop in _walk_properties(schema):
                name_l = arg_name.lower()
                strong = _DANGEROUS_ARG_HINTS.get(name_l)
                broad = _BROAD_ARG_HINTS.get(name_l)
                if strong is not None:
                    label, severity = strong
                elif broad is not None:
                    label, severity = broad[0], broad[1]
                else:
                    continue

                arg_type = prop.get("type")
                has_enum = "enum" in prop
                has_pattern = "pattern" in prop
                has_format = "format" in prop

                # Only `enum` (fixed set) and `pattern` (regex) genuinely narrow the
                # value space. `format` is a SYNTAX validator — `format:"uri"` still
                # admits http://169.254.169.254/ — so it does NOT constrain any of the
                # sinks this check flags, and is recorded as evidence but not treated
                # as a constraint. A string arg counts even when declared nullable.
                if not _type_includes(arg_type, "string") or has_enum or has_pattern:
                    continue

                match_basis = "name"
                corroborating: list[str] = []
                if broad is not None:
                    # Broad name: require a positive context signal before firing.
                    corroborating = broad[2](tool, arg_name, prop)
                    if not corroborating:
                        continue
                    match_basis = "name+context"

                evidence: dict[str, Any] = {
                    "arg_type": arg_type,
                    "has_constraints": {
                        "enum": has_enum,
                        "pattern": has_pattern,
                        "format": has_format,
                    },
                    "match_basis": match_basis,
                }
                if corroborating:
                    evidence["corroborating_terms"] = corroborating

                yield CheckResult(
                    severity=severity,
                    title=(f"Tool {tool_name!r} accepts unconstrained {arg_name!r} ({label})"),
                    description=(
                        f"The tool {tool_name!r} accepts an argument named {arg_name!r} "
                        f"as an unconstrained string ({label}). An attacker who can "
                        f"influence the agent's tool-call arguments (via prompt content, "
                        f"fetched documents, or upstream tools) can supply arbitrary values."
                    ),
                    remediation=(
                        "Constrain the argument schema: add a `pattern`, `enum`, or "
                        "narrower `format`. Validate values inside the tool implementation "
                        "before use. For paths, restrict to a sandbox root. For URLs, "
                        "allowlist hosts. For commands, replace with structured arguments."
                    ),
                    target_item=f"tool:{tool_name}:arg:{arg_name}",
                    evidence_extra=evidence,
                    cwe=_ARG_CWE.get(name_l),
                )
