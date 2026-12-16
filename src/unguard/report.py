"""Text, JSON and SARIF 2.1.0 reports."""

from __future__ import annotations

import json
from collections import defaultdict

from . import __version__
from .operators import OPERATORS
from .runner import Result, Summary

_C = {"high": "\033[1;31m", "medium": "\033[33m", "low": "\033[36m", "dim": "\033[2m",
      "bold": "\033[1m", "green": "\033[32m", "red": "\033[31m", "reset": "\033[0m"}

LABEL = {"reached": "UNASSERTED", "unreached": "UNREACHED", "unknown": "SURVIVED"}
EXPLAIN = {
    "reached": "tests execute this code, but nothing fails when the control is gone",
    "unreached": "no test ever executes this control's effect path",
    "unknown": "the test suite still passes without this control",
}
_ORDER = {"reached": 0, "unknown": 1, "unreached": 2}
_SEV = {"high": 0, "medium": 1, "low": 2}


def _ordered(results: list[Result]) -> list[Result]:
    return sorted(results, key=lambda r: (_ORDER[r.reach], _SEV[r.mutant.info.severity],
                                          r.mutant.file, r.mutant.line))


def breakdown(summary: Summary) -> dict[str, tuple[int, int]]:
    """category -> (killed, total)"""
    out: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for r in summary.results:
        out[r.mutant.info.category][1] += 1
        out[r.mutant.info.category][0] += r.status == "killed"
    return {k: (v[0], v[1]) for k, v in sorted(out.items())}


def render_text(summary: Summary, color: bool = False, show_killed: bool = False) -> str:
    def c(k: str, s: str) -> str:
        return f"{_C[k]}{s}{_C['reset']}" if color else s

    n = len(summary.results)
    lines = [c("bold", f"unguard {__version__}") + " - security mutation testing",
             c("dim", f"tests: {' '.join(summary.test_cmd)}   baseline {summary.baseline_seconds:.1f}s   "
                      f"timeout {summary.timeout:.0f}s")]
    if n == 0:
        lines += ["", *(summary.warnings or ["nothing to do"])]
        return "\n".join(lines) + "\n"
    score = summary.score or 0.0
    colour = "green" if score >= 80 else "red" if score < 50 else "bold"
    lines += ["", c(colour, f"Security mutation score: {score:.0f}%") +
              f"  ({summary.killed} killed, {len(summary.survived)} survived, {n} mutants, "
              f"{summary.files} files)",
              c("dim", "  " + "   ".join(f"{k} {a}/{b}" for k, (a, b) in breakdown(summary).items())), ""]

    survivors = _ordered(summary.survived)
    last_reach = None
    for r in survivors:
        m = r.mutant
        if r.reach != last_reach:
            last_reach = r.reach
            lines.append(c("bold", f"{LABEL[r.reach]}") + c("dim", f" - {EXPLAIN[r.reach]}"))
        where = f"{m.file}:{m.line}" + (f"  {m.function}()" if m.function else "")
        lines.append(f"  {c(m.info.severity, '[' + m.info.severity.upper() + ']')} {where}  "
                     f"{c('dim', m.operator)}")
        lines.append(f"      {m.info.title}")
        lines.append(c("dim", f"      - {m.original}"))
        lines.append(c("dim", f"      + {m.mutated}" if m.mutated else "      + (removed)"))
        lines.append(f"      fix: {m.info.advice}")
        lines.append("")
    if not survivors:
        lines += ["Every mutated security control was caught by the test suite.", ""]
    if show_killed:
        lines.append(c("bold", "KILLED"))
        for r in summary.results:
            if r.status == "killed":
                m = r.mutant
                by = f"  by {r.killed_by}" if r.killed_by else ""
                lines.append(c("dim", f"  {m.file}:{m.line}  {m.operator}{by}"))
        lines.append("")
    lines += [c("dim", f"warning: {w}") for w in summary.warnings]
    return "\n".join(lines).rstrip() + "\n"


def render_json(summary: Summary) -> str:
    def item(r: Result) -> dict:
        m = r.mutant
        return {"id": m.id, "file": m.file, "line": m.line, "column": m.col, "function": m.function,
                "operator": m.operator, "category": m.info.category, "severity": m.info.severity,
                "original": m.original, "mutated": m.mutated, "status": r.status, "reach": r.reach,
                "killed_by": r.killed_by, "timed_out": r.timed_out, "seconds": round(r.seconds, 2)}

    return json.dumps({
        "tool": "unguard", "version": __version__, "project": summary.project,
        "test_command": summary.test_cmd, "baseline_seconds": round(summary.baseline_seconds, 2),
        "score": None if summary.score is None else round(summary.score, 1),
        "killed": summary.killed, "survived": len(summary.survived), "mutants": len(summary.results),
        "by_category": {k: {"killed": a, "total": b} for k, (a, b) in breakdown(summary).items()},
        "results": [item(r) for r in summary.results], "warnings": summary.warnings}, indent=2) + "\n"


_LEVEL = {"high": "error", "medium": "warning", "low": "note"}
_SCORE = {"high": "8.0", "medium": "5.0", "low": "3.0"}


def render_sarif(summary: Summary) -> str:
    rules = [{
        "id": o.id, "shortDescription": {"text": o.title}, "help": {"text": o.advice},
        "defaultConfiguration": {"level": _LEVEL[o.severity]},
        "properties": {"tags": ["security", "test-gap", o.category], "security-severity": _SCORE[o.severity]},
    } for o in OPERATORS.values()]
    results = []
    for r in _ordered(summary.survived):
        m = r.mutant
        results.append({
            "ruleId": m.operator,
            "level": _LEVEL[m.info.severity],
            "message": {"text": f"{m.info.title}{' in ' + m.function + '()' if m.function else ''}: "
                                f"{EXPLAIN[r.reach]}. {m.info.advice}"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": m.file},
                                                "region": {"startLine": m.line, "startColumn": m.col}}}],
            "partialFingerprints": {"unguard/v1": f"{m.operator}|{m.file}|{m.function}|{m.original}"},
            "properties": {"reach": r.reach},
        })
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "unguard", "version": __version__,
                                      "informationUri": "https://github.com/ErenYeager1836/unguard",
                                      "rules": rules}}, "results": results}]}, indent=2) + "\n"
