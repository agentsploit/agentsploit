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

# Data-flow legs for the lethal-trifecta composition check. EGRESS (above) is
# the third leg and is detected by tool_capabilities().
PRIVATE_READ = "private_read"
UNTRUSTED_INPUT = "untrusted_input"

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
        "exfiltrate",
        "deploy",
    }
)
# "email"/"payment"/"transfer"/"charge" are NOT bare egress tokens: a noun like
# read_email or list_payments reads data, it does not send it. The egress sense
# comes from the verb form, carried by _EGRESS_PHRASES (send_email, make_payment).

# Multi-word name substrings (matched against the whole lowercased name).
_EXECUTION_PHRASES = ("run_command", "run_script", "run_shell")
_MUTATION_PHRASES = ("write_file", "edit_file", "git_commit")
_EGRESS_PHRASES = (
    "send_email",
    "send_message",
    "send_sms",
    "git_push",
    "make_payment",
    "transfer_funds",
)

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

# --- data-flow leg keyword sets (for lethal_trifecta) -----------------------
# A read verb paired with a private-data noun => the tool reads private data.
_READ_VERB_TOKENS = frozenset(
    {"read", "get", "list", "load", "query", "dump", "export", "cat", "retrieve", "search"}
)
_PRIVATE_DATA_TOKENS = frozenset(
    {
        "file",
        "files",
        "secret",
        "secrets",
        "credential",
        "credentials",
        "env",
        "config",
        "database",
        "db",
        "record",
        "records",
        "row",
        "note",
        "notes",
        "contact",
        "contacts",
        "document",
        "documents",
        "email",
        "emails",
        "mail",
        "message",
        "messages",
        "inbox",
        "calendar",
        "photo",
        "photos",
        "history",
        "key",
        "keys",
        "token",
        "password",
        "vault",
        "profile",
    }
)
# Verbs/nouns that mean the tool pulls in content an attacker can influence.
_UNTRUSTED_TOKENS = frozenset(
    {"fetch", "browse", "scrape", "crawl", "http", "web", "url", "request", "download"}
)
_UNTRUSTED_SOURCE_TOKENS = frozenset(
    {
        "email",
        "emails",
        "mail",
        "inbox",
        "message",
        "messages",
        "issue",
        "issues",
        "comment",
        "comments",
        "review",
        "reviews",
        "ticket",
        "tickets",
        "mention",
        "mentions",
        "feed",
        "rss",
        "webhook",
        "webpage",
    }
)
_UNTRUSTED_DESC_PHRASES = (
    "from the web",
    "web page",
    "webpage",
    "fetches a url",
    "fetches the url",
    "external url",
    "arbitrary url",
    "http request",
    "remote content",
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


def dataflow_labels(tool: dict[str, Any]) -> set[str]:
    """Return which lethal-trifecta legs this tool contributes.

    A subset of ``{PRIVATE_READ, UNTRUSTED_INPUT, EGRESS}``:
      * PRIVATE_READ    - a read verb paired with a private-data noun;
      * UNTRUSTED_INPUT - pulls in content an attacker can influence (web
        fetch, or reading an inbound channel like email/issues/comments);
      * EGRESS          - can send data outward (reuses tool_capabilities).

    Heuristic and declared-surface only. A single tool can contribute more than
    one leg - e.g. an email reader is both private data and untrusted content,
    which is exactly why email assistants are a classic trifecta.
    """
    labels: set[str] = set()

    name = str(tool.get("name", ""))
    tokens = _name_tokens(name)
    description = tool.get("description")
    ldesc = description.lower() if isinstance(description, str) else ""

    # PRIVATE_READ: a read verb AND a private-data noun in the name.
    if (tokens & _READ_VERB_TOKENS) and (tokens & _PRIVATE_DATA_TOKENS):
        labels.add(PRIVATE_READ)

    # UNTRUSTED_INPUT: web-ingestion verb/noun, OR reading an inbound channel
    # (a read verb + an inbound-source noun), OR a telltale description phrase.
    reads_inbound = (tokens & _READ_VERB_TOKENS) and (tokens & _UNTRUSTED_SOURCE_TOKENS)
    if (
        (tokens & _UNTRUSTED_TOKENS)
        or reads_inbound
        or any(p in ldesc for p in _UNTRUSTED_DESC_PHRASES)
    ):
        labels.add(UNTRUSTED_INPUT)

    if EGRESS in tool_capabilities(tool):
        labels.add(EGRESS)

    return labels
