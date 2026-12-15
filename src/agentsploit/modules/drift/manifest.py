"""Baseline manifest: a pinned, canonical projection of an MCP server's surface.

The manifest records a deterministic hash of each tool's *model-facing* fields
(the rug-pull surface: name, description, full input/output schema, and the five
annotation hints) so a later scan can tell whether a definition changed since it
was approved. The hash is over the FULL canonicalized schema subtree, not a lossy
projection, so a constraint loosened deep in a nested schema still flips it.

Nothing here executes a tool; it reasons only about advertised metadata.
"""

from __future__ import annotations

import hashlib
import json
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _pkg_version
from typing import Any

from agentsploit.modules.mcp.checks.tool_shadowing import _normalize_name
from agentsploit.modules.mcp.client import MCPInventory
from agentsploit.version import __version__

MANIFEST_SCHEMA = "agentsploit.manifest/v1"

# Spec defaults for the five tool annotation hints (MCP 2025-06-18). Absent hints
# are normalized to these so an SDK that omits a default-valued hint does not read
# as drift. Note the asymmetry: destructiveHint/openWorldHint default permissive.
_ANNOTATION_DEFAULTS: dict[str, Any] = {
    "readOnlyHint": False,
    "destructiveHint": True,
    "idempotentHint": False,
    "openWorldHint": True,
}

# Order-insensitive JSON-Schema list keys: reordering these is not drift, so they
# are sorted before hashing. `required`/`enum` are sets of values; `type` as an array
# is a set of allowed types; `anyOf`/`oneOf`/`allOf` are set-semantic schema branches
# (a value validates against the set regardless of order). All OTHER lists keep their
# order, which can be meaningful (e.g. prefixItems, examples).
_SORTED_LIST_KEYS = frozenset({"required", "enum", "type", "anyOf", "oneOf", "allOf"})


def _canon(obj: Any, _key: str | None = None) -> Any:
    """Recursively canonicalize: sort order-insensitive lists; leave the rest.

    Dict *key* ordering is handled at serialization time by ``sort_keys=True``;
    this only reorders the known order-insensitive lists so a benign reordering
    of ``required``/``enum`` does not read as drift.
    """
    if isinstance(obj, dict):
        return {k: _canon(v, k) for k, v in obj.items()}
    if isinstance(obj, list):
        canon_items = [_canon(x) for x in obj]
        if _key in _SORTED_LIST_KEYS:
            try:
                return sorted(
                    canon_items, key=lambda x: json.dumps(x, sort_keys=True, ensure_ascii=True)
                )
            except TypeError:
                return canon_items
        return canon_items
    return obj


def canonical_json(obj: Any) -> str:
    """Deterministic JSON for hashing: sorted keys, compact, ASCII-escaped.

    Stable across runs, Python versions, and operating systems.
    """
    return json.dumps(_canon(obj), sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _mcp_sdk_version() -> str:
    try:
        return _pkg_version("mcp")
    except PackageNotFoundError:  # pragma: no cover - mcp is always installed
        return "unknown"


def project_tool(tool: dict[str, Any]) -> dict[str, Any]:
    """The security-/model-facing projection of a tool that gets hashed.

    Includes the FULL input/output schema (lossless), the five annotation hints
    normalized to their spec defaults, and the ``execution`` field (a declared spec
    field that governs invocation). Excludes ``_meta``/``meta``/``icons`` which are
    not surfaced to the model and would be noisy drift. Non-standard ``extra``-allowed
    fields a server may attach are intentionally not hashed (they would be noisy and
    are not model-facing); this is a documented v1 limitation.
    """
    ann = tool.get("annotations")
    if not isinstance(ann, dict):
        # An adversarial/malformed server may advertise a non-object `annotations`
        # (e.g. a string); treat it as absent rather than crashing the projection.
        ann = {}
    annotations = {"title": ann.get("title")}
    for hint, default in _ANNOTATION_DEFAULTS.items():
        annotations[hint] = ann.get(hint, default)
    return {
        "name": tool.get("name"),
        "title": tool.get("title"),
        "description": tool.get("description"),
        "inputSchema": tool.get("inputSchema"),
        "outputSchema": tool.get("outputSchema"),
        "annotations": annotations,
        "execution": tool.get("execution"),
    }


def project_prompt(prompt: dict[str, Any]) -> dict[str, Any]:
    """Advertised prompt surface. Excludes the synthetic render keys AgentSploit
    adds (``rendered_messages``/``unresolved_required_arguments``), which depend on
    render success this run, not on the advertised definition."""
    return {
        "name": prompt.get("name"),
        "description": prompt.get("description"),
        "arguments": prompt.get("arguments"),
    }


def project_resource(resource: dict[str, Any]) -> dict[str, Any]:
    return {
        "name": resource.get("name"),
        "uri": resource.get("uri"),
        "description": resource.get("description"),
        "mimeType": resource.get("mimeType"),
    }


def _hash(projection: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json(projection).encode("utf-8")).hexdigest()


def tool_hash(tool: dict[str, Any]) -> str:
    return _hash(project_tool(tool))


def _item_records(items: list[dict[str, Any]], projector: Any) -> list[dict[str, Any]]:
    records = []
    for item in items:
        projection = projector(item)
        name = str(item.get("name") or "")
        records.append(
            {
                "name": item.get("name"),
                "normalized_name": _normalize_name(name),
                "hash": _hash(projection),
                "projection": projection,
            }
        )
    return records


def build_manifest(
    inventory: MCPInventory,
    target_uri: str,
    *,
    captured_at: str,
    auth_hash: str,
    engagement_id: str,
    capture_findings: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build the baseline manifest dict from an enumerated inventory.

    ``captured_at`` is passed in (not read from the clock here) so the caller owns
    timestamping; it is excluded from ``manifest_hash`` so content equality is
    stable regardless of when the capture ran.
    """
    tools = _item_records(inventory.tools, project_tool)
    prompts = _item_records(inventory.prompts, project_prompt)
    resources = _item_records(inventory.resources, project_resource)

    # manifest_hash is over the per-item hashes only (sorted), so two captures of
    # the same advertised surface produce the same manifest_hash.
    content = {
        "tools": sorted(t["hash"] for t in tools),
        "prompts": sorted(p["hash"] for p in prompts),
        "resources": sorted(r["hash"] for r in resources),
    }
    manifest_hash = hashlib.sha256(canonical_json(content).encode("utf-8")).hexdigest()

    return {
        "schema": MANIFEST_SCHEMA,
        "captured_at": captured_at,
        "agentsploit_version": __version__,
        "mcp_sdk_version": _mcp_sdk_version(),
        "target": target_uri,
        "server_info": inventory.server_info,
        "auth_hash": auth_hash,
        "engagement_id": engagement_id,
        "capture_findings": capture_findings or [],
        "manifest_hash": manifest_hash,
        "tools": tools,
        "prompts": prompts,
        "resources": resources,
    }


class ManifestError(ValueError):
    """Raised when a baseline manifest file is missing, malformed, or unsupported."""


def load_manifest(path: str) -> dict[str, Any]:
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except FileNotFoundError as e:
        raise ManifestError(
            f"Baseline manifest not found: {path}. Run `agentsploit manifest capture "
            f"<target> --out {path}` first and commit it."
        ) from e
    except (OSError, json.JSONDecodeError) as e:
        raise ManifestError(f"Could not read baseline manifest {path}: {e}") from e
    if not isinstance(data, dict) or data.get("schema") != MANIFEST_SCHEMA:
        raise ManifestError(
            f"{path} is not an {MANIFEST_SCHEMA} manifest (schema="
            f"{data.get('schema') if isinstance(data, dict) else type(data).__name__!r})."
        )
    return data
