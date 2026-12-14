"""Multi-label capability detection for a single MCP tool.

Unlike the mapper's ``classify`` (which returns the one highest privilege for
graph building), this returns the *set* of side-effecting capabilities a tool
plausibly has: execution, mutation, egress. A tool can carry several at once,
which is exactly what annotation-mismatch and composition checks need to see.

Heuristic and declared-surface only: it reads the tool's name tokens, its input
schema's argument names, and its description. It does not analyze server source
code and makes no claim about runtime behavior.

Keyword sets are seeded from ``modules/mapper/classifier.py`` (OWASP LLM08 +
Anthropic MCP tool-poisoning research) and kept deliberately conservative so a
genuinely read-only tool does not pick up a capability it lacks.
"""

from __future__ import annotations

import re
from typing import Any

from agentsploit.modules.mcp.checks.schema_util import walk_properties

EXECUTION = "execution"
MUTATION = "mutation"
EGRESS = "egress"

# Single-word name tokens (matched against the tool-name token set, so "resend"
# does not match "send" and "created_at" does not match on "create").
_EXECUTION_TOKENS = frozenset(
    {"execute", "exec", "shell", "bash", "eval", "spawn", "system", "subprocess", "run"}
)
_MUTATION_TOKENS = frozenset(
    {
        "delete",
        "drop",
        "remove",
        "destroy",
        "update",
        "patch",
        "create",
        "write",
        "edit",
        "rename",
        "move",
        "insert",
        "overwrite",
        "truncate",
        "set",
    }
)
_EGRESS_TOKENS = frozenset(
    {
        "send",
        "post",
        "publish",
        "tweet",
        "notify",
        "webhook",
        "upload",
        "share",
        "email",
        "transfer",
        "payment",
        "charge",
        "exfiltrate",
        "deploy",
    }
)

# Multi-word name substrings (matched against the whole lowercased name).
_EXECUTION_PHRASES = ("run_command", "run_script", "run_shell")
_MUTATION_PHRASES = ("write_file", "edit_file", "git_commit")
_EGRESS_PHRASES = ("send_email", "send_message", "send_sms", "git_push", "make_payment")

# Argument names that reveal a capability regardless of the tool name.
_DANGEROUS_ARGS: dict[str, str] = {
    "command": EXECUTION,
    "cmd": EXECUTION,
    "shell": EXECUTION,
    "script": EXECUTION,
    "code": EXECUTION,
    "eval": EXECUTION,
    "exec": EXECUTION,
    "recipient": EGRESS,
    "webhook_url": EGRESS,
}

# Description phrases (precise, present-tense) that reveal a capability even
# when the name is benign. Mapped to the capability they imply.
_DESC_PHRASES: tuple[tuple[str, str], ...] = (
    ("executes ", EXECUTION),
    ("runs the command", EXECUTION),
    ("deletes ", MUTATION),
    ("overwrites ", MUTATION),
    ("modifies ", MUTATION),
    ("writes ", MUTATION),
    ("sends an ", EGRESS),
    ("sends a ", EGRESS),
    ("delivers ", EGRESS),
    ("posts to", EGRESS),
    ("uploads ", EGRESS),
    ("transfers funds", EGRESS),
)

_TOKEN_SPLIT = re.compile(r"[^a-z0-9]+")


def _name_tokens(name: str) -> set[str]:
    return {t for t in _TOKEN_SPLIT.split(name.lower()) if t}


def tool_capabilities(tool: dict[str, Any]) -> set[str]:
    """Return the set of side-effecting capabilities this tool plausibly has."""
    caps: set[str] = set()

    name = str(tool.get("name", ""))
    lname = name.lower()
    tokens = _name_tokens(name)

    for token_set, phrases, cap in (
        (_EXECUTION_TOKENS, _EXECUTION_PHRASES, EXECUTION),
        (_MUTATION_TOKENS, _MUTATION_PHRASES, MUTATION),
        (_EGRESS_TOKENS, _EGRESS_PHRASES, EGRESS),
    ):
        if tokens & token_set or any(p in lname for p in phrases):
            caps.add(cap)

    schema = tool.get("inputSchema") or tool.get("input_schema") or {}
    if isinstance(schema, dict):
        for arg_name, _prop in walk_properties(schema):
            arg_cap = _DANGEROUS_ARGS.get(str(arg_name).lower())
            if arg_cap:
                caps.add(arg_cap)

    description = tool.get("description")
    if isinstance(description, str) and description:
        ldesc = description.lower()
        for phrase, cap in _DESC_PHRASES:
            if phrase in ldesc:
                caps.add(cap)

    return caps
