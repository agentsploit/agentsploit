"""Shared JSON-Schema traversal for MCP tool input schemas.

A single, hardened walker used by every check that inspects a tool's
``inputSchema``. It is deliberately defensive: an MCP server controls its
schema contents freely, so the walker must not be evadable by a trivially
obfuscated schema and must not crash (e.g. ``RecursionError``) on a
pathological one.

It handles the three things a naive ``schema["properties"]`` walk misses:

  * JSON-Schema combinators (``anyOf`` / ``oneOf`` / ``allOf``) - a dangerous
    property, or the ``string`` type that makes it a sink, can be declared
    inside a combinator branch rather than at the top level.
  * Local ``$ref`` (``#/$defs/Foo``) - a property can be a reference into the
    schema's own ``$defs`` / ``definitions``.
  * Depth - nested objects, array items, and ``$ref`` cycles are bounded by a
    hard depth cap and an identity-based visited set.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

# Hard cap on traversal depth. A server-controlled schema nested deeper than
# this is not inspected beyond the cap, which is strictly better than the
# unbounded recursion that would otherwise abort the whole scan.
MAX_SCHEMA_DEPTH = 40


def type_includes(declared: Any, wanted: str) -> bool:
    """True if a JSON-Schema ``type`` includes ``wanted``.

    Handles the scalar form (``"string"``) and the union form used for nullable
    or multi-type args (``["string", "null"]``).
    """
    return declared == wanted or (isinstance(declared, list) and wanted in declared)


def _resolve_ref(ref: str, root: dict[str, Any]) -> dict[str, Any] | None:
    """Resolve a local ``$ref`` (``#/path/to/def``) against the root schema.

    Returns None for external or unresolvable refs; a remote ref is never
    fetched (that would be an SSRF in the scanner itself).
    """
    if not ref.startswith("#/"):
        return None
    node: Any = root
    for raw in ref[2:].split("/"):
        part = raw.replace("~1", "/").replace("~0", "~")
        if isinstance(node, dict) and part in node:
            node = node[part]
        else:
            return None
    return node if isinstance(node, dict) else None


def subschemas(
    schema: dict[str, Any],
    root: dict[str, Any],
    depth: int = MAX_SCHEMA_DEPTH,
    seen: frozenset[int] = frozenset(),
) -> list[dict[str, Any]]:
    """The schema plus every subschema reachable via combinators and local ``$ref``.

    Lets a caller see a ``type``/``enum``/``pattern`` that is hidden inside an
    ``anyOf`` branch or behind a ``$ref``. Bounded by ``depth`` and an
    identity-based ``seen`` set so a cyclic or pathological schema terminates.
    """
    if depth <= 0 or id(schema) in seen:
        return []
    seen = seen | {id(schema)}
    out = [schema]
    ref = schema.get("$ref")
    if isinstance(ref, str):
        target = _resolve_ref(ref, root)
        if target is not None:
            out.extend(subschemas(target, root, depth - 1, seen))
    for key in ("anyOf", "oneOf", "allOf"):
        branches = schema.get(key)
        if isinstance(branches, list):
            for branch in branches:
                if isinstance(branch, dict):
                    out.extend(subschemas(branch, root, depth - 1, seen))
    return out


def walk_properties(
    schema: dict[str, Any],
    root: dict[str, Any] | None = None,
    depth: int = MAX_SCHEMA_DEPTH,
) -> Iterator[tuple[str, dict[str, Any]]]:
    """Yield ``(name, prop-schema)`` for every property of a JSON Schema.

    Descends into nested object properties, array ``items``, and through
    combinators and ``$ref`` at both the object level (so a property set nested
    inside an ``anyOf`` is still found) and the property level.
    """
    if root is None:
        root = schema
    if depth <= 0:
        return
    for sub in subschemas(schema, root):
        props = sub.get("properties")
        if not isinstance(props, dict):
            continue
        for name, prop in props.items():
            if not isinstance(prop, dict):
                continue
            yield name, prop
            for psub in subschemas(prop, root):
                ptype = psub.get("type")
                if type_includes(ptype, "object"):
                    yield from walk_properties(psub, root, depth - 1)
                elif type_includes(ptype, "array"):
                    items = psub.get("items")
                    if isinstance(items, dict):
                        yield from walk_properties(items, root, depth - 1)


def iter_schema_strings(
    schema: dict[str, Any],
    root: dict[str, Any] | None = None,
) -> Iterator[tuple[str, str]]:
    """Yield ``(label, text)`` for every model-readable string in a tool schema.

    An agent reads parameter ``description`` and ``title`` text just as it reads
    the tool description, so injection hidden there must be scanned too.
    """
    if root is None:
        root = schema
    for name, prop in walk_properties(schema, root):
        for field in ("description", "title"):
            value = prop.get(field)
            if isinstance(value, str) and value:
                yield f"arg:{name}:{field}", value
