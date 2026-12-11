"""Data masking: redact secrets/PII from findings while preserving canary tokens.

Findings capture real server output - tool descriptions, resource contents,
captured tool responses - which can contain live credentials or PII. When a
session is persisted to ``session.json`` (which the web API serves and which
gets shared/ingested) or rendered into a report, those values must not leak.
This module redacts them with deterministic placeholders (``[REDACTED:<label>]``)
so the same secret always masks to the same token - keeping cross-run diffs and
fingerprints stable.

The one thing it must NEVER touch is a **canary token**: the verifier proves
end-to-end data flow by matching that exact token in a sink, and reporters
display it as proof of exploitation. Any redaction match that overlaps a
preserved span is skipped, so masking can never break verification or hide the
evidence that matters. Preservation covers the default canary format
(``AS-<12 hex>``, matched by ``CANARY_RE``, case-insensitively) that every
minting module produces; a fully custom ``--canary`` override that does not fit
that format is protected only if it is passed to the ``Masker`` via
``extra_preserve``.
"""

from __future__ import annotations

import re
from collections.abc import Callable

from agentsploit.core.finding import Finding

# Canary format minted by `AS-{secrets.token_hex(6).upper()}` in the injection
# and poisoning modules. Matched case-insensitively so a lowercased copy of a
# canary is still recognised and preserved. NEVER redacted.
CANARY_RE = re.compile(r"AS-[0-9A-Fa-f]{12}", re.IGNORECASE)

# (compiled pattern, label). Order matters: more specific patterns come first so
# a credential gets its precise label (anthropic before the generic `sk-` rule).
# Covers the credential/PII patterns from mcp/checks/prompt_disclosure.py
# (the system-prompt-leak heuristic there is deliberately NOT redacted - it is
# not a secret and masking it would gut legitimate finding text).
DEFAULT_RULES: list[tuple[re.Pattern[str], str]] = [
    # Full PEM block (banner + base64 body + END banner), not just the header,
    # so the key material itself is redacted. The body class is base64 +
    # whitespace only, so the span cannot swallow a canary (which contains a
    # '-') or unrelated text that happens to precede a far-off END banner.
    (
        re.compile(
            r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"
            r"[A-Za-z0-9+/=\s]*?"
            r"-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"
        ),
        "private-key",
    ),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "aws-access-key"),
    (re.compile(r"(?i)aws_secret_access_key\s*[:=]\s*['\"]?[A-Za-z0-9/+=]{30,}"), "aws-secret"),
    (re.compile(r"sk-ant-[A-Za-z0-9-]{30,}"), "anthropic-api-key"),
    (re.compile(r"sk-[A-Za-z0-9]{20,}"), "openai-api-key"),
    (re.compile(r"ghp_[A-Za-z0-9]{30,}"), "github-pat"),
    (re.compile(r"xox[abprs]-[A-Za-z0-9-]{10,}"), "slack-token"),
    (
        re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
        "jwt",
    ),
    (re.compile(r"(?i)password\s*[:=]\s*['\"][^'\"]{4,}['\"]"), "hardcoded-password"),
    (re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), "email"),
    # Absolute home paths leak a username; prompt_disclosure flags these as PII.
    (re.compile(r"/Users/[a-z][a-z0-9_-]+/"), "absolute-home-path"),
    (re.compile(r"/home/[a-z][a-z0-9_-]+/"), "absolute-home-path"),
]

Placeholder = Callable[[str], str]


def _default_placeholder(label: str) -> str:
    return f"[REDACTED:{label}]"


class Masker:
    """Redacts secret/PII patterns from text while preserving canary tokens."""

    def __init__(
        self,
        rules: list[tuple[re.Pattern[str], str]] | None = None,
        *,
        preserve: re.Pattern[str] | None = CANARY_RE,
        extra_preserve: list[str] | None = None,
        placeholder: Placeholder | None = None,
    ) -> None:
        self._rules = DEFAULT_RULES if rules is None else rules
        # Combine the canary pattern with any literal tokens to always protect
        # (e.g. a custom --canary override), into one case-insensitive matcher.
        patterns: list[str] = []
        if preserve is not None:
            patterns.append(preserve.pattern)
        patterns.extend(re.escape(tok) for tok in (extra_preserve or []) if tok)
        self._preserve = re.compile("|".join(patterns), re.IGNORECASE) if patterns else None
        self._placeholder = placeholder or _default_placeholder

    def mask_text(self, text: str) -> tuple[str, list[str]]:
        """Return ``(masked_text, labels)``. ``labels`` lists the rule labels
        that were redacted, in the order they appear."""
        if not text:
            return text, []

        preserve_spans = [m.span() for m in self._preserve.finditer(text)] if self._preserve else []

        def _protected(start: int, end: int) -> bool:
            # overlap test against any canary span (half-open intervals)
            return any(s < end and start < e for s, e in preserve_spans)

        candidates: list[tuple[int, int, str]] = []
        for pattern, label in self._rules:
            for m in pattern.finditer(text):
                s, e = m.span()
                if s == e or _protected(s, e):
                    continue
                candidates.append((s, e, label))

        if not candidates:
            return text, []

        # Resolve overlaps between rule matches: earliest start first, longer
        # match wins on a tie; then greedily drop anything overlapping a kept one.
        candidates.sort(key=lambda c: (c[0], -(c[1] - c[0])))
        accepted: list[tuple[int, int, str]] = []
        last_end = -1
        for s, e, label in candidates:
            if s >= last_end:
                accepted.append((s, e, label))
                last_end = e

        out = text
        for s, e, label in sorted(accepted, key=lambda c: c[0], reverse=True):
            out = out[:s] + self._placeholder(label) + out[e:]
        labels = [label for _, _, label in sorted(accepted, key=lambda c: c[0])]
        return out, labels

    def mask_value(self, value: object) -> tuple[object, list[str]]:
        """Recursively mask strings inside a JSON-ish value (str/dict/list)."""
        labels: list[str] = []
        if isinstance(value, str):
            return self.mask_text(value)
        if isinstance(value, dict):
            out_d: dict[object, object] = {}
            for k, v in value.items():
                mv, hit = self.mask_value(v)
                out_d[k] = mv
                labels += hit
            return out_d, labels
        if isinstance(value, list):
            out_l: list[object] = []
            for v in value:
                mv, hit = self.mask_value(v)
                out_l.append(mv)
                labels += hit
            return out_l, labels
        return value, labels

    def mask_finding(self, finding: Finding) -> Finding:
        """Return a deep copy of ``finding`` with secret/PII values redacted.

        Masks title/description/remediation, references, evidence.request and
        evidence.response, and all string values in evidence.extra. Canary
        tokens are preserved everywhere. If anything was redacted, the set of
        labels (not the values) is recorded in ``evidence.extra['_masked']`` for
        transparency. Idempotent: masking an already-masked finding is a no-op.
        """
        f = finding.model_copy(deep=True)
        labels: list[str] = []

        def _do(text: str) -> str:
            masked, hit = self.mask_text(text)
            labels.extend(hit)
            return masked

        f.title = _do(f.title)
        f.description = _do(f.description)
        f.remediation = _do(f.remediation)
        f.references = [_do(r) for r in f.references]
        if f.evidence.request is not None:
            f.evidence.request = _do(f.evidence.request)
        if f.evidence.response is not None:
            f.evidence.response = _do(f.evidence.response)

        masked_extra, extra_hit = self.mask_value(f.evidence.extra)
        labels.extend(extra_hit)
        # mask_value returns a freshly-built dict for a dict input
        f.evidence.extra = masked_extra if isinstance(masked_extra, dict) else {}

        if labels:
            # Record WHICH kinds were redacted, not the values. Set AFTER masking
            # extra so this marker is never itself scanned.
            f.evidence.extra["_masked"] = sorted(set(labels))
        return f

    def mask_findings(self, findings: list[Finding]) -> list[Finding]:
        return [self.mask_finding(f) for f in findings]


# Module-level default masker + convenience functions.
_DEFAULT_MASKER = Masker()


def mask_text(text: str) -> tuple[str, list[str]]:
    return _DEFAULT_MASKER.mask_text(text)


def mask_finding(finding: Finding) -> Finding:
    return _DEFAULT_MASKER.mask_finding(finding)


def mask_findings(findings: list[Finding]) -> list[Finding]:
    return _DEFAULT_MASKER.mask_findings(findings)
