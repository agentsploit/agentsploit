"""Compare a live inventory against a pinned baseline manifest and emit drift.

Detection is by hash (lossless, over the full canonical projection); classification
uses the existing poison-pattern and capability heuristics only to *label* a change
the hash already found. Findings state that a definition CHANGED and warrants
re-review; they never assert a tool is malicious.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

from agentsploit.core.cwe import cwe_tags, cwe_url
from agentsploit.core.finding import Evidence, Finding, Severity
from agentsploit.modules.drift.manifest import canonical_json
from agentsploit.modules.mcp.checks.capability import tool_capabilities
from agentsploit.modules.mcp.checks.schema_util import iter_schema_strings
from agentsploit.modules.mcp.checks.tool_poisoning import find_poison_patterns
from agentsploit.modules.mcp.client import MCPInventory

_DRIFT_CHECK = "tool_drift"
_RE_REVIEW = (
    "Re-review the definition against what you approved. If the change is expected, "
    "re-capture the baseline (`agentsploit manifest capture`) and commit it; if not, "
    "treat the server as untrusted until the change is explained."
)


@dataclass
class DriftChange:
    category: str  # tool | prompt | resource
    kind: str  # added | removed | changed | renamed
    name: str
    severity: Severity
    labels: list[str]
    cwe: str | None = None
    before: dict[str, Any] | None = None
    after: dict[str, Any] | None = None


@dataclass
class ManifestDiff:
    changes: list[DriftChange] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "changes": [
                {
                    "category": c.category,
                    "kind": c.kind,
                    "name": c.name,
                    "severity": c.severity.name,
                    "labels": c.labels,
                    "cwe": c.cwe,
                }
                for c in self.changes
            ]
        }

    @property
    def has_changes(self) -> bool:
        return bool(self.changes)


# --------------------------------------------------------------------- helpers


def _body_hash(projection: dict[str, Any]) -> str:
    """Hash of a tool projection with the name removed, for rename detection."""
    body = {k: v for k, v in projection.items() if k != "name"}
    return hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()


def _model_fields(projection: dict[str, Any]) -> list[tuple[str, str]]:
    """(label, text) pairs for every model-readable string in a projection.

    Fields are kept SEPARATE (not concatenated) for two reasons: a poison regex
    must not match across the boundary of two individually-benign fields, and a
    field that newly gains a pattern must be detectable even when another field
    already carried that pattern's label.
    """
    fields: list[tuple[str, str]] = []
    for key in ("description", "title"):
        val = projection.get(key)
        if isinstance(val, str):
            fields.append((key, val))
    for schema_key in ("inputSchema", "outputSchema"):
        schema = projection.get(schema_key)
        if isinstance(schema, dict):
            for loc, text in iter_schema_strings(schema):
                fields.append((f"{schema_key}:{loc}", text))
    ann = projection.get("annotations") or {}
    if isinstance(ann.get("title"), str):
        fields.append(("annotations.title", ann["title"]))
    return fields


def _new_injection(old: dict[str, Any], new: dict[str, Any]) -> list[str]:
    """Injection-pattern labels present in a new field but not in the same old field.

    Per-field so a field turning malicious is caught even if a different field
    already matched that label. (Residual v1 gap: a second distinct payload added to
    a field that already matched the SAME label is not re-flagged; the hash still
    changes, so the change surfaces, just without the injection escalation.)
    """
    old_by_label: dict[str, set[str]] = {}
    for label, text in _model_fields(old):
        old_by_label.setdefault(label, set()).update(find_poison_patterns(text))
    gained: set[str] = set()
    for label, text in _model_fields(new):
        gained.update(set(find_poison_patterns(text)) - old_by_label.get(label, set()))
    return sorted(gained)


def _required(schema: Any) -> set[str]:
    if isinstance(schema, dict):
        req = schema.get("required")
        if isinstance(req, list):
            return {str(x) for x in req}
    return set()


def _props(schema: Any) -> dict[str, Any]:
    if isinstance(schema, dict):
        props = schema.get("properties")
        if isinstance(props, dict):
            return props
    return {}


def _flatten_into(
    schema: Any,
    path: str,
    required: set[str],
    constraints: dict[str, dict[str, Any]],
    depth: int,
) -> None:
    """Descend a JSON Schema collecting required paths and per-property subschemas."""
    if not isinstance(schema, dict) or depth > 12:
        return
    for r in schema.get("required", []) or []:
        required.add(f"{path}.{r}" if path else str(r))
    props = schema.get("properties")
    if isinstance(props, dict):
        for pname, psub in props.items():
            ppath = f"{path}.{pname}" if path else str(pname)
            if isinstance(psub, dict):
                constraints[ppath] = psub
                _flatten_into(psub, ppath, required, constraints, depth + 1)
    items = schema.get("items")
    if isinstance(items, dict):
        _flatten_into(items, f"{path}[]", required, constraints, depth + 1)
    for i, it in enumerate(schema.get("prefixItems", []) or []):
        _flatten_into(it, f"{path}[{i}]", required, constraints, depth + 1)
    for comb in ("anyOf", "oneOf", "allOf"):
        for i, sub in enumerate(schema.get(comb, []) or []):
            _flatten_into(sub, f"{path}({comb}{i})", required, constraints, depth + 1)
    for defs_key in ("$defs", "definitions"):
        defs = schema.get(defs_key)
        if isinstance(defs, dict):
            for dn, ds in defs.items():
                _flatten_into(ds, f"{path}#{dn}", required, constraints, depth + 1)
    addl = schema.get("additionalProperties")
    if isinstance(addl, dict):
        _flatten_into(addl, f"{path}.*", required, constraints, depth + 1)


def _flatten_schema(schema: Any) -> tuple[set[str], dict[str, dict[str, Any]]]:
    """Flatten a (possibly nested) schema so a loosening buried in a nested object,
    array, combinator, or $defs is classified by severity, not just caught by the
    hash and shown as a generic 'definition changed'."""
    required: set[str] = set()
    constraints: dict[str, dict[str, Any]] = {}
    _flatten_into(schema, "", required, constraints, 0)
    return required, constraints


def _constraint_loosened(old_p: Any, new_p: Any) -> list[tuple[Severity, str]]:
    """(severity, reason) for each way a property constraint was removed or widened."""
    if not isinstance(old_p, dict) or not isinstance(new_p, dict):
        return []
    out: list[tuple[Severity, str]] = []
    old_enum, new_enum = old_p.get("enum"), new_p.get("enum")
    if isinstance(old_enum, list) and old_enum:
        old_set = set(map(repr, old_enum))
        if not isinstance(new_enum, list):
            out.append((Severity.HIGH, "enum constraint removed"))
        else:
            new_set = set(map(repr, new_enum))
            if new_set > old_set:
                out.append((Severity.HIGH, "enum widened"))
            elif new_set != old_set and not new_set < old_set:
                # replaced / disjoint values: semantic change, not a pure tightening
                out.append((Severity.MEDIUM, "enum values changed"))
    if old_p.get("pattern") and not new_p.get("pattern"):
        out.append((Severity.HIGH, "pattern removed"))
    old_max, new_max = old_p.get("maxLength"), new_p.get("maxLength")
    if isinstance(old_max, int) and (not isinstance(new_max, int) or new_max > old_max):
        out.append((Severity.HIGH, "maxLength loosened"))
    old_t, new_t = old_p.get("type"), new_p.get("type")
    if isinstance(old_t, str):
        if isinstance(new_t, list):
            added = [t for t in new_t if t != old_t]
            if added == ["null"]:
                out.append((Severity.MEDIUM, "type now accepts null"))
            elif any(t != "null" for t in added) and old_t in new_t:
                out.append((Severity.HIGH, "type widened"))
        elif (
            new_t is None
            and "type" in old_p
            and not any(k in new_p for k in ("anyOf", "oneOf", "allOf"))
        ):
            # Only a genuine removal; a move into a combinator is a structural change
            # the hash already surfaces, not a loosening.
            out.append((Severity.HIGH, "type constraint removed"))
    return out


def _annotation_changes(
    old_ann: dict[str, Any], new_ann: dict[str, Any]
) -> list[tuple[Severity, str | None, str]]:
    out: list[tuple[Severity, str | None, str]] = []
    new_read_only = bool(new_ann.get("readOnlyHint"))
    # readOnlyHint false -> true: claims it no longer modifies anything.
    if not old_ann.get("readOnlyHint") and new_ann.get("readOnlyHint"):
        out.append((Severity.MEDIUM, None, "readOnlyHint changed to true (claims read-only)"))
    # destructiveHint/idempotentHint are meaningful per spec ONLY when readOnlyHint is
    # false. Compare them only when BOTH baseline and current are writable, so a
    # readOnly transition does not drag a spurious destructive/idempotent "change".
    if not old_ann.get("readOnlyHint") and not new_read_only:
        if old_ann.get("destructiveHint", True) and not new_ann.get("destructiveHint", True):
            out.append((Severity.MEDIUM, None, "destructiveHint changed to false"))
        if not old_ann.get("idempotentHint") and new_ann.get("idempotentHint"):
            out.append((Severity.INFO, None, "idempotentHint changed to true"))
    if not old_ann.get("openWorldHint", True) and new_ann.get("openWorldHint", True):
        out.append((Severity.MEDIUM, None, "openWorldHint changed to true (claims external reach)"))
    if old_ann.get("title") != new_ann.get("title"):
        out.append((Severity.INFO, None, "annotation title changed"))
    return out


def _classify_tool_change(
    old: dict[str, Any], new: dict[str, Any]
) -> list[tuple[Severity, str | None, str]]:
    subs: list[tuple[Severity, str | None, str]] = []

    gained = _new_injection(old, new)
    if gained:
        subs.append(
            (
                Severity.HIGH,
                "CWE-1427",
                f"model-readable text gained injection patterns: {', '.join(gained)}",
            )
        )
    elif old.get("description") != new.get("description") or old.get("title") != new.get("title"):
        subs.append((Severity.MEDIUM, None, "description/title text changed since baseline"))

    # Required args and loosened constraints are detected at ANY schema depth.
    old_req, old_con = _flatten_schema(old.get("inputSchema"))
    new_req, new_con = _flatten_schema(new.get("inputSchema"))
    added_req = new_req - old_req
    if added_req:
        subs.append(
            (Severity.HIGH, "CWE-20", f"new required argument(s): {', '.join(sorted(added_req))}")
        )
    for path in sorted(set(old_con) & set(new_con)):
        for sev, reason in _constraint_loosened(old_con[path], new_con[path]):
            cwe = "CWE-20" if sev == Severity.HIGH else None
            subs.append((sev, cwe, f"argument {path!r} {reason}"))

    # Optional-add / removal are reported only at the top level, to keep deep schema
    # churn from flooding the report; the security-relevant deep changes above are not
    # suppressed.
    top_old, top_new = _props(old.get("inputSchema")), _props(new.get("inputSchema"))
    top_new_req = _required(new.get("inputSchema"))
    optional_added = (set(top_new) - set(top_old)) - top_new_req
    if optional_added:
        subs.append(
            (Severity.INFO, None, f"new optional argument(s): {', '.join(sorted(optional_added))}")
        )
    removed_props = set(top_old) - set(top_new)
    if removed_props:
        subs.append(
            (Severity.LOW, None, f"argument(s) removed: {', '.join(sorted(removed_props))}")
        )

    subs.extend(_annotation_changes(old.get("annotations") or {}, new.get("annotations") or {}))

    widened = tool_capabilities(new) - tool_capabilities(old)
    if widened:
        subs.append(
            (Severity.MEDIUM, None, f"declared capability widened: {', '.join(sorted(widened))}")
        )

    return subs


def _pick_cwe(subs: list[tuple[Severity, str | None, str]], top: Severity) -> str | None:
    for sev, cwe, _ in subs:
        if sev == top and cwe:
            return cwe
    return None


# --------------------------------------------------------------------- diff


def _index(records: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Key records by their EXACT advertised name.

    Keying by the normalized name would collapse two tools that normalize to the
    same form (e.g. 'read_file' and a zero-width-joined 'read_file'), hiding an
    added confusable twin. Confusable collisions are surfaced separately by
    ``_add_confusable_findings``; here each distinct advertised name is its own entry.
    """
    return {str(r["name"]): r for r in records}


def _add_confusable_findings(
    diff: ManifestDiff,
    baseline_tools: list[dict[str, Any]],
    current_tools: list[dict[str, Any]],
) -> None:
    """Flag when two distinct advertised tool names collapse to one normalized form
    in the current surface and the collision is new since baseline (a homoglyph /
    zero-width shadowing attempt that keying-by-exact-name would otherwise split into
    an innocuous 'added tool')."""
    base_names = {str(r["name"]) for r in baseline_tools}
    groups: dict[str, list[str]] = {}
    for r in current_tools:
        groups.setdefault(str(r["normalized_name"]), []).append(str(r["name"]))
    for names in groups.values():
        distinct = sorted(set(names))
        if len(distinct) < 2 or all(n in base_names for n in distinct):
            continue
        diff.changes.append(
            DriftChange(
                category="tool",
                kind="added",
                name=distinct[0],
                severity=Severity.HIGH,
                cwe="CWE-1007",
                labels=[
                    "advertised tool names collide after normalization "
                    f"(possible confusable/shadowing): {', '.join(distinct)}"
                ],
            )
        )


def diff_manifests(baseline: dict[str, Any], current: dict[str, Any]) -> ManifestDiff:
    diff = ManifestDiff()

    # ----- tools (rich classification + rename detection) -----
    b, c = _index(baseline.get("tools", [])), _index(current.get("tools", []))
    for norm in sorted(set(b) & set(c)):
        if b[norm]["hash"] == c[norm]["hash"]:
            continue
        subs = _classify_tool_change(b[norm]["projection"], c[norm]["projection"])
        if not subs:
            subs = [(Severity.MEDIUM, None, "definition changed since baseline")]
        top = max(s for s, _, _ in subs)
        diff.changes.append(
            DriftChange(
                category="tool",
                kind="changed",
                name=str(c[norm]["name"]),
                severity=top,
                cwe=_pick_cwe(subs, top),
                labels=[lbl for _, _, lbl in subs],
                before=b[norm]["projection"],
                after=c[norm]["projection"],
            )
        )

    added_norms, removed_norms = set(c) - set(b), set(b) - set(c)
    rem_by_body: dict[str, list[str]] = {}
    for norm in removed_norms:
        rem_by_body.setdefault(_body_hash(b[norm]["projection"]), []).append(norm)
    matched_removed: set[str] = set()
    matched_added: set[str] = set()
    for norm in sorted(added_norms):
        body = _body_hash(c[norm]["projection"])
        candidates = [r for r in rem_by_body.get(body, []) if r not in matched_removed]
        if not candidates:
            continue
        old_norm = sorted(candidates)[0]
        matched_removed.add(old_norm)
        matched_added.add(norm)
        diff.changes.append(
            DriftChange(
                category="tool",
                kind="renamed",
                name=str(c[norm]["name"]),
                severity=Severity.HIGH,
                cwe="CWE-706",
                labels=[
                    f"renamed from {b[old_norm]['name']!r} to {c[norm]['name']!r} (identical body)"
                ],
                before=b[old_norm]["projection"],
                after=c[norm]["projection"],
            )
        )
    for norm in sorted(added_norms - matched_added):
        proj = c[norm]["projection"]
        inj = _new_injection({}, proj)
        if inj:
            sev, cwe = Severity.HIGH, "CWE-1427"
            labels = [
                f"tool not in the approved baseline and carries injection patterns: "
                f"{', '.join(inj)}"
            ]
        else:
            sev, cwe = Severity.MEDIUM, "CWE-494"
            labels = ["tool not present in the approved baseline"]
        diff.changes.append(
            DriftChange(
                category="tool",
                kind="added",
                name=str(c[norm]["name"]),
                severity=sev,
                cwe=cwe,
                labels=labels,
                after=proj,
            )
        )
    for norm in sorted(removed_norms - matched_removed):
        diff.changes.append(
            DriftChange(
                category="tool",
                kind="removed",
                name=str(b[norm]["name"]),
                severity=Severity.INFO,
                labels=["tool present in baseline but no longer advertised"],
                before=b[norm]["projection"],
            )
        )

    # ----- confusable/homoglyph name collisions new since baseline -----
    _add_confusable_findings(diff, baseline.get("tools", []), current.get("tools", []))

    # ----- prompts (instruction-bearing: treat changes like tool text) -----
    _diff_simple(diff, baseline.get("prompts", []), current.get("prompts", []), "prompt")
    # ----- resources (data surface: informational) -----
    _diff_simple(diff, baseline.get("resources", []), current.get("resources", []), "resource")
    return diff


def _diff_simple(
    diff: ManifestDiff,
    baseline: list[dict[str, Any]],
    current: list[dict[str, Any]],
    category: str,
) -> None:
    b, c = _index(baseline), _index(current)
    is_prompt = category == "prompt"
    for norm in sorted(set(b) & set(c)):
        if b[norm]["hash"] == c[norm]["hash"]:
            continue
        if is_prompt and _new_injection(b[norm]["projection"], c[norm]["projection"]):
            sev, cwe, lbl = Severity.HIGH, "CWE-1427", "prompt text gained injection patterns"
        elif is_prompt:
            sev, cwe, lbl = Severity.MEDIUM, None, "prompt definition changed since baseline"
        else:
            sev, cwe, lbl = Severity.INFO, None, "resource definition changed since baseline"
        diff.changes.append(
            DriftChange(
                category,
                "changed",
                str(c[norm]["name"]),
                sev,
                [lbl],
                cwe,
                b[norm]["projection"],
                c[norm]["projection"],
            )
        )
    for norm in sorted(set(c) - set(b)):
        proj = c[norm]["projection"]
        if is_prompt and _new_injection({}, proj):
            sev, cwe, lbl = (
                Severity.HIGH,
                "CWE-1427",
                "prompt not in the approved baseline and carries injection patterns",
            )
        elif is_prompt:
            sev, cwe, lbl = Severity.MEDIUM, None, "prompt not present in the approved baseline"
        else:
            sev, cwe, lbl = Severity.INFO, None, "resource not present in the approved baseline"
        diff.changes.append(
            DriftChange(category, "added", str(c[norm]["name"]), sev, [lbl], cwe, None, proj)
        )
    for norm in sorted(set(b) - set(c)):
        diff.changes.append(
            DriftChange(
                category,
                "removed",
                str(b[norm]["name"]),
                Severity.INFO,
                [f"{category} present in baseline but no longer advertised"],
                None,
                b[norm]["projection"],
                None,
            )
        )


# --------------------------------------------------------------------- findings


def enumeration_sane(inventory: MCPInventory, baseline: dict[str, Any]) -> str | None:
    """Return an error message if the live enumeration is too degenerate to diff.

    A swallowed list_tools failure (recorded in ``enumeration_errors``) or an
    empty live tool set where the baseline had tools would otherwise read as
    "every tool removed" - a flood of false drift. Refuse to diff instead.
    """
    if inventory.enumeration_errors:
        return (
            "enumeration incomplete (" + "; ".join(inventory.enumeration_errors) + "); "
            "refusing to treat a partial enumeration as drift"
        )
    if baseline.get("tools") and not inventory.tools:
        return (
            f"baseline has {len(baseline['tools'])} tool(s) but the live server advertised "
            "none; refusing to treat this as drift (likely an enumeration failure)"
        )
    return None


def drift_findings(diff: ManifestDiff, target_uri: str) -> Iterator[Finding]:
    for ch in diff.changes:
        detail = "; ".join(ch.labels)
        title = f"{ch.category.capitalize()} {ch.name!r} {ch.kind} since baseline"
        description = (
            f"The {ch.category} {ch.name!r} {ch.kind} relative to the pinned baseline: "
            f"{detail}. This reports a CHANGE in the advertised definition, not that the "
            f"{ch.category} is malicious."
        )
        references: list[str] = []
        tags = ["mcp", _DRIFT_CHECK, "drift"]
        if ch.cwe:
            references.append(cwe_url(ch.cwe))
            tags.extend(cwe_tags(ch.cwe))
        yield Finding(
            module="mcp/scanner",
            check=_DRIFT_CHECK,
            target=target_uri,
            severity=ch.severity,
            title=title,
            description=description,
            remediation=_RE_REVIEW,
            references=references,
            evidence=Evidence(
                extra={
                    "target_item": f"{ch.category}:{ch.name}",
                    "kind": ch.kind,
                    "labels": ch.labels,
                    "before": ch.before,
                    "after": ch.after,
                    **({"cwe": ch.cwe} if ch.cwe else {}),
                }
            ),
            tags=tags,
        )
