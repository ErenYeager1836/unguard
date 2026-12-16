"""Command-line interface."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .operators import OPERATORS
from .report import render_json, render_sarif, render_text
from .runner import BaselineFailed, default_test_cmd, parse_test_cmd, run


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="unguard",
        description="Security mutation testing: remove or weaken your security controls and see "
                    "whether your tests notice. Your working tree is never modified.",
        epilog="Example: unguard . --test-cmd 'python -m pytest -x -q'")
    p.add_argument("project", nargs="?", default=".", help="project root (default: .)")
    p.add_argument("--test-cmd", metavar="CMD",
                   help="command that runs the tests and exits non-zero on failure "
                        "(default: pytest if installed, else unittest)")
    p.add_argument("--path", action="append", default=[], metavar="PATH",
                   help="only mutate this file or directory, relative to the project (repeatable)")
    p.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                   help="skip source files matching this glob (repeatable)")
    p.add_argument("--operators", metavar="A,B", help="only run these operators (see --list-operators)")
    p.add_argument("-j", "--workers", type=int, metavar="N", help="parallel test runs (default: 4)")
    p.add_argument("--timeout", type=float, metavar="SEC",
                   help="per-mutant limit (default: 4x the baseline, at least 10s)")
    p.add_argument("--max-mutants", type=int, metavar="N", help="test a random sample of at most N mutants")
    p.add_argument("--seed", type=int, default=0, help="seed for --max-mutants (default: 0)")
    p.add_argument("-f", "--format", choices=["text", "json", "sarif"], default="text")
    p.add_argument("-o", "--output", help="write the report to a file")
    p.add_argument("--sarif-out", metavar="FILE",
                   help="also write a SARIF report to FILE (from the same run, so the suite runs once)")
    p.add_argument("--show-killed", action="store_true", help="also list mutants the tests caught")
    p.add_argument("--min-score", type=float, metavar="PCT",
                   help="exit 1 if the security mutation score is below PCT")
    p.add_argument("--list-operators", action="store_true", help="print the operator catalog and exit")
    p.add_argument("--no-color", action="store_true")
    p.add_argument("--version", action="version", version=f"unguard {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.list_operators:
        for o in OPERATORS.values():
            print(f"{o.id:26} {o.category:10} {o.severity:7} {o.title}")
        return 0

    project = Path(args.project)
    if not project.is_dir():
        print(f"unguard: {project} is not a directory", file=sys.stderr)
        return 2
    operators = None
    if args.operators:
        operators = {o.strip() for o in args.operators.split(",") if o.strip()}
        unknown = operators - set(OPERATORS)
        if unknown:
            print(f"unguard: unknown operator(s): {', '.join(sorted(unknown))}", file=sys.stderr)
            return 2
    cmd = parse_test_cmd(args.test_cmd, project) if args.test_cmd else default_test_cmd()

    tty = sys.stderr.isatty()

    def progress(done: int, total: int, res) -> None:
        if tty:
            print(f"\r[{done}/{total}] {res.status:8} {res.mutant.file}:{res.mutant.line}\033[K",
                  end="", file=sys.stderr, flush=True)

    try:
        summary = run(project, cmd, paths=args.path, exclude=args.exclude, operators=operators,
                      workers=args.workers, timeout=args.timeout, max_mutants=args.max_mutants,
                      seed=args.seed, progress=progress)
    except BaselineFailed as exc:
        print(f"unguard: {exc}\n{exc.output}", file=sys.stderr)
        return 2
    finally:
        if tty:
            print("\r\033[K", end="", file=sys.stderr)

    if args.format == "json":
        out = render_json(summary)
    elif args.format == "sarif":
        out = render_sarif(summary)
    else:
        color = not args.no_color and not args.output and sys.stdout.isatty()
        out = render_text(summary, color=color, show_killed=args.show_killed)
    if args.output:
        Path(args.output).write_text(out, encoding="utf-8")
    else:
        sys.stdout.write(out)

    if args.sarif_out:
        Path(args.sarif_out).write_text(render_sarif(summary), encoding="utf-8")

    if args.min_score is not None and summary.score is not None and summary.score < args.min_score:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
