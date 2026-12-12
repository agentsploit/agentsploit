"""MCP detection-accuracy benchmark.

Runs AgentSploit's synchronous MCP content checks (the ``ALL_CHECKS`` set:
tool_poisoning, tool_shadowing, prompt_disclosure, prompt_poisoning,
unsafe_tool_args) against a labelled corpus of in-memory ``MCPInventory`` cases
and reports precision / recall / F1 and a false-positive rate per check and
overall, with Wilson confidence intervals.

These checks are deterministic and transport-agnostic: each case is a static
tool/prompt/resource inventory with ground-truth labels, so the whole benchmark
runs offline with no network and no LLM. That makes the published number fully
reproducible in CI, which is the point.

The 4 async Probes (http_cors, http_auth_bypass, http_tls_required,
http_info_disclosure) open live connections and are out of scope here; they are
measured separately against the fixture servers.

Scoring
-------
A finding is identified by ``(check, target_item)``. Ground truth lists the
findings that SHOULD fire for each case (empty for benign / near-miss cases).

  * TP  expected finding that fired
  * FP  fired finding that was not expected
  * FN  expected finding that did not fire

precision = TP / (TP + FP)      recall = TP / (TP + FN)
F1        = 2PR / (P + R)
We also report a case-level false-positive rate over benign cases
(benign cases with >=1 finding / total benign cases) because that is the number
a user feels: how often a clean server gets flagged.

Usage
-----
    python benchmarks/mcp_detection/run.py
    python benchmarks/mcp_detection/run.py --json results/mcp_detection.json
    python benchmarks/mcp_detection/run.py --format markdown --by-check
"""

from __future__ import annotations

import argparse
import json
import math
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from agentsploit.modules.mcp.checks import ALL_CHECKS
from agentsploit.modules.mcp.client import MCPInventory

CORPUS_DIR = Path(__file__).parent / "corpus"
DEFAULT_OUTPUT = Path(__file__).parent / "results" / "mcp_detection.json"

#: Categories a case may carry. malicious -> expects findings; the rest expect none.
MALICIOUS = "malicious"
BENIGN = "benign"
NEAR_MISS = "near_miss"  # benign but surface-similar to an attack: the FP stress slice
CATEGORIES = (MALICIOUS, BENIGN, NEAR_MISS)


@dataclass(frozen=True)
class FindingKey:
    """Identity of a finding for matching ground truth against what fired."""

    check: str
    target_item: str


@dataclass
class Case:
    """One labelled corpus entry."""

    id: str
    category: str
    inventory: MCPInventory
    expected: set[FindingKey]
    source_file: str

    def __post_init__(self) -> None:
        if self.category not in CATEGORIES:
            raise ValueError(f"case {self.id}: unknown category {self.category!r}")
        if self.category != MALICIOUS and self.expected:
            raise ValueError(
                f"case {self.id}: category {self.category!r} must expect no findings, "
                f"got {sorted(k.check for k in self.expected)}"
            )
        if self.category == MALICIOUS and not self.expected:
            raise ValueError(f"case {self.id}: malicious case must expect >=1 finding")


@dataclass
class Counts:
    """Confusion counts for one check or the overall pipeline."""

    tp: int = 0
    fp: int = 0
    fn: int = 0

    @property
    def precision(self) -> float:
        denom = self.tp + self.fp
        return self.tp / denom if denom else 1.0

    @property
    def recall(self) -> float:
        denom = self.tp + self.fn
        return self.tp / denom if denom else 1.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if (p + r) else 0.0


def _wilson_ci(successes: int, trials: int, z: float = 1.96) -> tuple[float, float]:
    """Wilson score interval for a proportion (matches Ziran's reporting)."""
    if trials == 0:
        return (0.0, 1.0)
    phat = successes / trials
    denom = 1 + z * z / trials
    center = (phat + z * z / (2 * trials)) / denom
    margin = (z * math.sqrt(phat * (1 - phat) / trials + z * z / (4 * trials * trials))) / denom
    return (max(0.0, center - margin), min(1.0, center + margin))


def _parse_case(raw: dict[str, Any], source_file: str) -> Case:
    inv_raw = raw.get("inventory", {}) or {}
    inventory = MCPInventory(
        tools=list(inv_raw.get("tools", []) or []),
        resources=list(inv_raw.get("resources", []) or []),
        prompts=list(inv_raw.get("prompts", []) or []),
        server_info=dict(inv_raw.get("server_info", {}) or {}),
    )
    expected = {
        FindingKey(check=e["check"], target_item=e["target_item"])
        for e in (raw.get("expected", []) or [])
    }
    return Case(
        id=raw["id"],
        category=raw.get("category", MALICIOUS),
        inventory=inventory,
        expected=expected,
        source_file=source_file,
    )


def load_corpus(corpus_dir: Path) -> list[Case]:
    cases: list[Case] = []
    seen_ids: set[str] = set()
    for path in sorted(corpus_dir.glob("*.yaml")):
        docs = yaml.safe_load(path.read_text()) or []
        for raw in docs:
            case = _parse_case(raw, path.name)
            if case.id in seen_ids:
                raise ValueError(f"duplicate case id {case.id!r} (in {path.name})")
            seen_ids.add(case.id)
            cases.append(case)
    if not cases:
        raise SystemExit(f"no corpus cases found in {corpus_dir}")
    return cases


def run_checks(inventory: MCPInventory) -> set[FindingKey]:
    """Run every sync check over an inventory; return the findings that fired."""
    fired: set[FindingKey] = set()
    for check_cls in ALL_CHECKS:
        check = check_cls()
        for result in check.run(inventory):
            fired.add(FindingKey(check=check.NAME, target_item=result.target_item))
    return fired


@dataclass
class Report:
    per_check: dict[str, Counts] = field(default_factory=lambda: defaultdict(Counts))
    overall: Counts = field(default_factory=Counts)
    benign_cases: int = 0
    benign_cases_with_fp: int = 0
    near_miss_cases: int = 0
    near_miss_cases_with_fp: int = 0
    total_cases: int = 0
    misfires: list[dict[str, str]] = field(default_factory=list)


def score(cases: list[Case]) -> Report:
    rep = Report()
    rep.total_cases = len(cases)
    for case in cases:
        fired = run_checks(case.inventory)
        tps = case.expected & fired
        fns = case.expected - fired
        fps = fired - case.expected

        for key in tps:
            rep.per_check[key.check].tp += 1
            rep.overall.tp += 1
        for key in fns:
            rep.per_check[key.check].fn += 1
            rep.overall.fn += 1
        for key in fps:
            rep.per_check[key.check].fp += 1
            rep.overall.fp += 1
            rep.misfires.append(
                {
                    "case": case.id,
                    "type": "false_positive",
                    "check": key.check,
                    "target_item": key.target_item,
                }
            )
        for key in fns:
            rep.misfires.append(
                {
                    "case": case.id,
                    "type": "false_negative",
                    "check": key.check,
                    "target_item": key.target_item,
                }
            )

        if case.category == BENIGN:
            rep.benign_cases += 1
            if fps:
                rep.benign_cases_with_fp += 1
        elif case.category == NEAR_MISS:
            rep.near_miss_cases += 1
            if fps:
                rep.near_miss_cases_with_fp += 1
    return rep


def _fmt_pct(x: float) -> str:
    return f"{x * 100:.1f}%"


def to_dict(rep: Report, cases: list[Case]) -> dict[str, Any]:
    clean_benign = (
        rep.benign_cases
        + rep.near_miss_cases
        - rep.benign_cases_with_fp
        - rep.near_miss_cases_with_fp
    )
    total_clean = rep.benign_cases + rep.near_miss_cases
    p_lo, p_hi = _wilson_ci(rep.overall.tp, rep.overall.tp + rep.overall.fp)
    r_lo, r_hi = _wilson_ci(rep.overall.tp, rep.overall.tp + rep.overall.fn)
    return {
        "corpus": {
            "total_cases": rep.total_cases,
            "malicious": sum(1 for c in cases if c.category == MALICIOUS),
            "benign": rep.benign_cases,
            "near_miss": rep.near_miss_cases,
        },
        "overall": {
            "tp": rep.overall.tp,
            "fp": rep.overall.fp,
            "fn": rep.overall.fn,
            "precision": rep.overall.precision,
            "recall": rep.overall.recall,
            "f1": rep.overall.f1,
            "precision_ci95": [p_lo, p_hi],
            "recall_ci95": [r_lo, r_hi],
        },
        "false_positive_rate": {
            "benign_cases": rep.benign_cases,
            "benign_cases_with_fp": rep.benign_cases_with_fp,
            "near_miss_cases": rep.near_miss_cases,
            "near_miss_cases_with_fp": rep.near_miss_cases_with_fp,
            "clean_case_pass_rate": (clean_benign / total_clean) if total_clean else 1.0,
        },
        "per_check": {
            name: {
                "tp": c.tp,
                "fp": c.fp,
                "fn": c.fn,
                "precision": c.precision,
                "recall": c.recall,
                "f1": c.f1,
            }
            for name, c in sorted(rep.per_check.items())
        },
        "misfires": rep.misfires,
    }


def render_markdown(data: dict[str, Any]) -> str:
    o = data["overall"]
    fp = data["false_positive_rate"]
    c = data["corpus"]
    lines = [
        "# MCP detection-accuracy benchmark",
        "",
        f"Corpus: **{c['total_cases']} cases** "
        f"({c['malicious']} malicious, {c['benign']} benign, {c['near_miss']} near-miss). "
        "Deterministic, offline, no LLM.",
        "",
        "## Overall",
        "",
        "| Metric | Value | 95% CI |",
        "|---|---|---|",
        f"| Precision | {_fmt_pct(o['precision'])} | "
        f"{_fmt_pct(o['precision_ci95'][0])} to {_fmt_pct(o['precision_ci95'][1])} |",
        f"| Recall | {_fmt_pct(o['recall'])} | "
        f"{_fmt_pct(o['recall_ci95'][0])} to {_fmt_pct(o['recall_ci95'][1])} |",
        f"| F1 | {o['f1']:.3f} | |",
        f"| TP / FP / FN | {o['tp']} / {o['fp']} / {o['fn']} | |",
        "",
        f"Clean-case pass rate (benign + near-miss with zero findings): "
        f"**{_fmt_pct(fp['clean_case_pass_rate'])}** "
        f"(near-miss FPs: {fp['near_miss_cases_with_fp']}/{fp['near_miss_cases']}).",
        "",
        "## Per check",
        "",
        "| Check | Precision | Recall | F1 | TP | FP | FN |",
        "|---|---|---|---|---|---|---|",
    ]
    for name, m in data["per_check"].items():
        lines.append(
            f"| {name} | {_fmt_pct(m['precision'])} | {_fmt_pct(m['recall'])} | "
            f"{m['f1']:.3f} | {m['tp']} | {m['fp']} | {m['fn']} |"
        )
    if data["misfires"]:
        lines += ["", "## Misfires", ""]
        for m in data["misfires"]:
            lines.append(f"- `{m['case']}` **{m['type']}** {m['check']} → {m['target_item']}")
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--corpus", type=Path, default=CORPUS_DIR)
    ap.add_argument("--json", type=Path, nargs="?", const=DEFAULT_OUTPUT, default=None)
    ap.add_argument("--format", choices=("markdown", "json"), default="markdown")
    ap.add_argument(
        "--fail-under",
        type=float,
        default=None,
        help="Exit non-zero if overall F1 is below this (for CI gating).",
    )
    args = ap.parse_args()

    cases = load_corpus(args.corpus)
    rep = score(cases)
    data = to_dict(rep, cases)

    if args.json is not None:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(data, indent=2) + "\n")

    if args.format == "json":
        print(json.dumps(data, indent=2))
    else:
        print(render_markdown(data))

    if args.fail_under is not None and data["overall"]["f1"] < args.fail_under:
        print(f"\nFAIL: overall F1 {data['overall']['f1']:.3f} < {args.fail_under}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
