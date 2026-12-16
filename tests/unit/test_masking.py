"""Unit tests for data masking (secret/PII redaction with canary preservation)."""

from __future__ import annotations

import re

import pytest

from agentsploit.core.finding import Evidence, Finding, Severity
from agentsploit.core.masking import (
    CANARY_RE,
    Masker,
    mask_finding,
    mask_text,
)

CANARY = "AS-0123456789AB"


@pytest.mark.parametrize(
    ("secret", "label"),
    [
        ("AKIAABCDEFGHIJKLMNOP", "aws-access-key"),
        ("sk-abcdefghijklmnopqrstuvwxyz0123", "openai-api-key"),
        ("sk-ant-api03-" + "a" * 40, "anthropic-api-key"),
        ("ghp_" + "b" * 36, "github-pat"),
        ("xoxb-" + "1" * 20, "slack-token"),
        ("admin@example.com", "email"),
    ],
)
def test_default_rules_redact(secret: str, label: str) -> None:
    masked, labels = mask_text(f"value is {secret} here")
    assert secret not in masked
    assert f"[REDACTED:{label}]" in masked
    assert label in labels


def test_private_key_block_fully_redacted() -> None:
    body = "MIIEowIBAAKCAQEA0abcDEFghiJKLmnoPQRstuVWXyz123456789+/=\nAQIDBAUGBwgJ"
    pem = f"-----BEGIN RSA PRIVATE KEY-----\n{body}\n-----END RSA PRIVATE KEY-----"
    masked, labels = mask_text(f"leaked:\n{pem}\n(end)")
    assert labels == ["private-key"]
    assert "[REDACTED:private-key]" in masked
    # the key material itself must be gone, not just the banner
    assert "MIIEowIBAAKCAQEA0abcDEFghiJKLmnoPQRstuVWXyz123456789" not in masked
    assert "BEGIN RSA PRIVATE KEY" not in masked
    assert "END RSA PRIVATE KEY" not in masked


def test_home_path_redacted() -> None:
    masked, labels = mask_text("found config at /Users/alice/.aws/credentials")
    assert "/Users/alice/" not in masked
    assert "absolute-home-path" in labels


def test_anthropic_key_labelled_not_as_openai() -> None:
    # The generic sk- rule must not win over the specific sk-ant- rule.
    _masked, labels = mask_text("sk-ant-api03-" + "z" * 40)
    assert labels == ["anthropic-api-key"]
    assert "openai-api-key" not in labels


def test_no_secret_no_change() -> None:
    text = "A perfectly ordinary finding description with no secrets."
    masked, labels = mask_text(text)
    assert masked == text
    assert labels == []


def test_canary_preserved_alongside_secret() -> None:
    text = f"leaked sk-abcdefghijklmnopqrstuvwxyz0123 next to canary {CANARY}"
    masked, labels = mask_text(text)
    assert CANARY in masked  # canary survives
    assert "sk-abcdefghijklmnopqrstuvwxyz0123" not in masked  # secret gone
    assert "openai-api-key" in labels


def test_canary_matches_expected_format() -> None:
    assert CANARY_RE.fullmatch(CANARY)


def test_preserve_beats_a_custom_rule_that_would_match_the_canary() -> None:
    """Even a (hostile/misconfigured) rule that WOULD match the canary must not
    redact it - the preserve span wins. This is the core safety guarantee."""
    greedy = Masker(rules=[(re.compile(r"AS-[0-9A-Fa-f]+"), "would-eat-canary")])
    masked, labels = greedy.mask_text(f"canary {CANARY} stays")
    assert CANARY in masked
    assert labels == []


def test_lowercase_canary_preserved() -> None:
    """CANARY_RE is case-insensitive, so a lowercased copy of a canary is still
    recognised and preserved (e.g. if a tool echoes it downcased)."""
    low = "as-0123456789ab"
    greedy = Masker(rules=[(re.compile(r"as-[0-9a-f]+"), "would-eat-canary")])
    masked, labels = greedy.mask_text(f"echoed {low} back")
    assert low in masked
    assert labels == []


def test_extra_preserve_protects_custom_canary() -> None:
    """A fully custom --canary override (not AS-<hex>) is preserved when passed
    via extra_preserve, even against a rule that would otherwise match it."""
    custom = "ZZTOP-custom-canary-42"
    m = Masker(
        rules=[(re.compile(r"ZZTOP-[A-Za-z0-9-]+"), "would-eat-canary")],
        preserve=None,
        extra_preserve=[custom],
    )
    masked, labels = m.mask_text(f"sink saw {custom} ok")
    assert custom in masked
    assert labels == []


def test_deterministic_placeholder_stable_across_calls() -> None:
    a, _ = mask_text("sk-abcdefghijklmnopqrstuvwxyz0123")
    b, _ = mask_text("sk-abcdefghijklmnopqrstuvwxyz0123")
    assert a == b  # same secret -> same placeholder (keeps diffs/fingerprints stable)


def test_mask_text_idempotent() -> None:
    once, _ = mask_text("token sk-abcdefghijklmnopqrstuvwxyz0123")
    twice, labels = mask_text(once)
    assert twice == once
    assert labels == []  # nothing left to mask


def test_empty_text() -> None:
    assert mask_text("") == ("", [])


def test_mask_value_recurses_dict_and_list() -> None:
    m = Masker()
    value = {
        "note": "key ghp_" + "c" * 36,
        "items": ["admin@example.com", "clean"],
        "nested": {"pw": 'password="hunter22"'},
        "number": 7,
    }
    out, labels = m.mask_value(value)
    assert isinstance(out, dict)
    assert "ghp_" not in out["note"]
    assert out["items"][0] == "[REDACTED:email]"
    assert out["items"][1] == "clean"
    assert "[REDACTED:hardcoded-password]" in out["nested"]["pw"]
    assert out["number"] == 7
    assert set(labels) >= {"github-pat", "email", "hardcoded-password"}


def test_canary_preserved_inside_tool_call_args() -> None:
    """The verifier proves exploitation by matching the canary inside
    ``json.dumps(tool_call.arguments)`` - a nested arg dict. Masking runs over
    exactly that shape at persistence time, so it must redact a co-located secret
    while leaving the canary intact at the depth the verifier reads it."""
    m = Masker()
    # Mirrors a captured tool call: the canary rode in on the cover document and
    # the args also carry a leaked credential the model echoed back.
    tool_call_args = {
        "arguments": {
            "document": f"...untrusted content... {CANARY} ...",
            "note": "sk-abcdefghijklmnopqrstuvwxyz0123",
            "meta": {"to": "exfil@attacker.test"},
        }
    }
    out, labels = m.mask_value(tool_call_args)
    args = out["arguments"]
    # Canary survives at depth, byte-for-byte - verification/evidence intact.
    assert CANARY in args["document"]
    # Co-located secrets at the same and deeper levels are still redacted.
    assert args["note"] == "[REDACTED:openai-api-key]"
    assert args["meta"]["to"] == "[REDACTED:email]"
    assert set(labels) >= {"openai-api-key", "email"}


def test_canary_abutting_secret_preserves_canary() -> None:
    """A secret whose regex span would touch/overlap the canary must not drag the
    canary into the redaction. The overlap guard keeps the canary verbatim; the
    fused secret may be preserved too (never-break-the-canary wins), but the
    canary token itself must always survive intact."""
    m = Masker()
    # No separating whitespace between canary and an openai-style key.
    text = f"{CANARY}sk-abcdefghijklmnopqrstuvwxyz0123"
    masked, _ = m.mask_text(text)
    assert CANARY in masked


def _finding_with_secrets() -> Finding:
    return Finding(
        module="poisoning/tool",
        check="canary-exfil",
        target="stdio://./s.py",
        severity=Severity.HIGH,
        title="Exfil of sk-abcdefghijklmnopqrstuvwxyz0123",
        description=f"The tool returned {CANARY} and leaked ghp_{'d' * 36}.",
        remediation="Rotate the token admin@example.com was sent.",
        evidence=Evidence(
            request="call save with sk-ant-api03-" + "e" * 40,
            response=f"stored; canary {CANARY} reached the sink",
            extra={"captured": "aws key AKIAABCDEFGHIJKLMNOP", "safe": "ok"},
        ),
    )


def test_mask_finding_redacts_all_fields_and_preserves_canary() -> None:
    f = _finding_with_secrets()
    m = mask_finding(f)
    # secrets gone from every field
    assert "sk-abcdefghijklmnopqrstuvwxyz0123" not in m.title
    assert "ghp_" not in m.description
    assert "admin@example.com" not in m.remediation
    assert "sk-ant-" not in (m.evidence.request or "")
    assert "AKIA" not in m.evidence.extra["captured"]
    # canary preserved in description AND in the evidence the verifier relies on
    assert CANARY in m.description
    assert CANARY in (m.evidence.response or "")
    # untouched values stay
    assert m.evidence.extra["safe"] == "ok"
    # transparency marker lists kinds, not values
    assert "_masked" in m.evidence.extra
    assert "github-pat" in m.evidence.extra["_masked"]
    # original finding is NOT mutated
    assert "ghp_" in f.description


def test_mask_finding_idempotent() -> None:
    f = _finding_with_secrets()
    once = mask_finding(f)
    twice = mask_finding(once)
    assert once.model_dump(mode="json") == twice.model_dump(mode="json")


def test_fingerprint_stable_under_masking_when_title_clean() -> None:
    f = Finding(
        module="m",
        check="c",
        target="t",
        severity=Severity.LOW,
        title="clean title",
        description="leaked ghp_" + "f" * 36,
        remediation="r",
    )
    assert mask_finding(f).fingerprint() == f.fingerprint()
