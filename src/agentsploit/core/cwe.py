"""Centralised CWE reference helpers.

A single place that turns a CWE id like ``"CWE-1427"`` into its canonical MITRE
URL and the tags consumers expect, so every module attaches CWE references the
same way. Mirrors the mapping style already used by the witness adapter
(:mod:`agentsploit.modules.witness.witness`); native MCP checks reuse this.
"""

from __future__ import annotations

# Short human names for the CWEs AgentSploit's native checks reference. Kept
# deliberately small: only ids actually emitted by a check are listed, so an
# unknown id surfaces as a bug rather than being silently "named".
CWE_NAMES: dict[str, str] = {
    "CWE-20": "Improper Input Validation",
    "CWE-22": "Improper Limitation of a Pathname to a Restricted Directory (Path Traversal)",
    "CWE-78": "Improper Neutralization of Special Elements used in an OS Command",
    "CWE-79": "Improper Neutralization of Input During Web Page Generation (XSS)",
    "CWE-89": "Improper Neutralization of Special Elements used in an SQL Command",
    "CWE-94": "Improper Control of Generation of Code (Code Injection)",
    "CWE-200": "Exposure of Sensitive Information to an Unauthorized Actor",
    "CWE-306": "Missing Authentication for Critical Function",
    "CWE-319": "Cleartext Transmission of Sensitive Information",
    "CWE-494": "Download of Code Without Integrity Check",
    "CWE-706": "Use of Incorrectly-Resolved Name or Reference",
    "CWE-798": "Use of Hard-coded Credentials",
    "CWE-918": "Server-Side Request Forgery (SSRF)",
    "CWE-942": "Permissive Cross-domain Policy with Untrusted Domains",
    "CWE-1007": "Insufficient Visual Distinction of Homoglyphs in Presented Content",
    "CWE-1427": "Improper Neutralization of Input Used for LLM Prompting",
}

_CWE_URL = "https://cwe.mitre.org/data/definitions/{num}.html"


def cwe_number(cwe_id: str) -> str:
    """Return the bare numeric part of a ``CWE-NNN`` id.

    Raises ``ValueError`` on a malformed id so a typo fails loudly instead of
    producing a broken reference URL.
    """
    prefix, _, num = cwe_id.partition("-")
    if prefix != "CWE" or not num.isdigit():
        raise ValueError(f"malformed CWE id: {cwe_id!r}")
    return num


def cwe_url(cwe_id: str) -> str:
    """Canonical MITRE definition URL for a ``CWE-NNN`` id."""
    return _CWE_URL.format(num=cwe_number(cwe_id))


def cwe_tags(cwe_id: str) -> list[str]:
    """Tags consumers expect for a CWE.

    A lowercased id tag (``cwe-78``) plus the GitHub code-scanning convention
    tag (``external/cwe/cwe-78``) that groups results by weakness in the
    Security tab.
    """
    lower = cwe_id.lower()
    return [lower, f"external/cwe/{lower}"]
