"""Tool-drift (rug-pull) detection: pin an MCP server's advertised surface to a
baseline manifest and flag silent changes to it on a later scan.

The single-server scan is point-in-time; a tool description or schema can mutate
after a user has approved it (an "MCP rug pull"). This module canonically hashes
each tool's model-facing projection into a committable baseline, then diffs a
later enumeration against it. It reasons only about advertised metadata and never
executes a tool; a drift finding states a definition CHANGED, not that it is malicious.
"""

from agentsploit.modules.drift.drift import (
    DriftChange,
    ManifestDiff,
    diff_manifests,
    drift_findings,
    enumeration_sane,
)
from agentsploit.modules.drift.manifest import (
    MANIFEST_SCHEMA,
    ManifestError,
    build_manifest,
    canonical_json,
    load_manifest,
    project_tool,
    tool_hash,
)

__all__ = [
    "MANIFEST_SCHEMA",
    "DriftChange",
    "ManifestDiff",
    "ManifestError",
    "build_manifest",
    "canonical_json",
    "diff_manifests",
    "drift_findings",
    "enumeration_sane",
    "load_manifest",
    "project_tool",
    "tool_hash",
]
