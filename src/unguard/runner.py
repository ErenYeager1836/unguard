"""Run a project's test suite against every security mutant.

The project is copied (once per worker) and the mutations are applied to the copies, so
your working tree is never modified. One extra baseline run traces which lines execute,
which lets survivors be split into "no test reaches this control" and "tests run it but
would not notice it removed".
"""

from __future__ import annotations

import contextlib
import fnmatch
import glob
import importlib.util
import json
import os
import queue
import random
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from .operators import OPERATORS, Mutant, find_mutants

PRUNE_DIRS = {".git", ".hg", "__pycache__", ".venv", "venv", "node_modules", ".tox", ".nox", ".mypy_cache",
              ".pytest_cache", ".ruff_cache", "dist", "build", "site-packages", ".eggs"}
COPY_IGNORE = shutil.ignore_patterns(*PRUNE_DIRS, "*.egg-info")
TEST_DIRS = {"test", "tests", "testing", "__tests__"}
TRACE_DIR = Path(__file__).with_name("_trace")
KILLED_BY = [re.compile(r"^(?:FAILED|ERROR) ([^\s(]\S*)", re.MULTILINE),  # pytest
             re.compile(r"^(?:FAIL|ERROR): (.+)$", re.MULTILINE)]  # unittest


class BaselineFailed(Exception):
    def __init__(self, message: str, output: str = ""):
        super().__init__(message)
        self.output = output


@dataclass
class Result:
    mutant: Mutant
    status: str  # killed | survived
    reach: str  # reached | unreached | unknown
    seconds: float
    killed_by: str = ""
    timed_out: bool = False


@dataclass
class Summary:
    project: str
    test_cmd: list[str]
    baseline_seconds: float
    timeout: float
    files: int
    results: list[Result]
    warnings: list[str] = field(default_factory=list)

    @property
    def killed(self) -> int:
        return sum(r.status == "killed" for r in self.results)

    @property
    def survived(self) -> list[Result]:
        return [r for r in self.results if r.status == "survived"]

    @property
    def score(self) -> float | None:
        return 100.0 * self.killed / len(self.results) if self.results else None


# --------------------------------------------------------------------------- #
# discovery
# --------------------------------------------------------------------------- #

def is_test_path(rel: str) -> bool:
    parts = rel.split("/")
    name = parts[-1]
    return (bool(TEST_DIRS.intersection(parts[:-1])) or name.startswith("test_") or name.endswith("_test.py")
            or name in ("conftest.py", "setup.py", "noxfile.py"))


def collect_sources(project: Path, paths: Iterable[str] = (), exclude: Iterable[str] = ()) -> list[str]:
    """Relative paths of the Python files that may be mutated."""
    roots = [project / p for p in paths] or [project]
    found: set[str] = set()
    for root in roots:
        if root.is_file():
            found.add(root.relative_to(project).as_posix())
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in PRUNE_DIRS and not d.endswith(".egg-info")]
            for fn in filenames:
                if fn.endswith(".py"):
                    found.add((Path(dirpath) / fn).relative_to(project).as_posix())
    excl = list(exclude)
    return sorted(r for r in found if not is_test_path(r)
                  and not any(fnmatch.fnmatch(r, g) for g in excl))


def default_test_cmd() -> list[str]:
    if importlib.util.find_spec("pytest"):
        return [sys.executable, "-m", "pytest", "-x", "-q", "-p", "no:cacheprovider"]
    return [sys.executable, "-m", "unittest", "discover"]


def parse_test_cmd(cmd: str, project: Path) -> list[str]:
    argv = shlex.split(cmd)
    first = Path(argv[0])
    if not first.is_absolute() and len(first.parts) > 1 and (project / first).exists():
        argv[0] = str((project / first).resolve())  # a project-relative venv python
    return argv


# --------------------------------------------------------------------------- #
# process handling
# --------------------------------------------------------------------------- #

def _env(copy: Path, extra: dict[str, str] | None = None, tracer: bool = False) -> dict[str, str]:
    env = dict(os.environ)
    paths = [str(copy)] + ([str(copy / "src")] if (copy / "src").is_dir() else [])
    if tracer:
        paths.insert(0, str(TRACE_DIR))
    if env.get("PYTHONPATH"):
        paths.append(env["PYTHONPATH"])
    env["PYTHONPATH"] = os.pathsep.join(paths)  # beats an editable install of the original tree
    env["PYTHONDONTWRITEBYTECODE"] = "1"  # a stale .pyc must never mask a mutation
    env.update(extra or {})
    return env


def _exec(cmd: list[str], cwd: Path, env: dict[str, str], timeout: float) -> tuple[int | None, str, float]:
    start = time.monotonic()
    kw = {"start_new_session": True} if os.name == "posix" else {}
    proc = subprocess.Popen(cmd, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, errors="replace", **kw)
    try:
        out, _ = proc.communicate(timeout=timeout)
        return proc.returncode, out, time.monotonic() - start
    except subprocess.TimeoutExpired:
        if os.name == "posix":
            with contextlib.suppress(ProcessLookupError):
                os.killpg(proc.pid, signal.SIGKILL)
        else:
            proc.kill()
        out, _ = proc.communicate()
        return None, out, time.monotonic() - start


def _killed_by(output: str) -> str:
    for rx in KILLED_BY:
        m = rx.search(output)
        if m:
            return m.group(1).strip()
    return ""


# --------------------------------------------------------------------------- #
# main entry
# --------------------------------------------------------------------------- #

def run(project: Path, test_cmd: list[str], *, paths: Iterable[str] = (), exclude: Iterable[str] = (),
        operators: set[str] | None = None, workers: int | None = None, timeout: float | None = None,
        max_mutants: int | None = None, seed: int = 0,
        progress: Callable[[int, int, Result], None] | None = None) -> Summary:
    project = project.resolve()
    enabled = set(operators) if operators else set(OPERATORS)
    sources = collect_sources(project, paths, exclude)
    originals: dict[str, bytes] = {}
    mutants: list[Mutant] = []
    for rel in sources:
        data = (project / rel).read_bytes()
        found = find_mutants(rel, data, enabled)
        if found:
            originals[rel] = data
            mutants += found
    warnings: list[str] = []
    if max_mutants and len(mutants) > max_mutants:
        mutants = sorted(random.Random(seed).sample(mutants, max_mutants), key=lambda m: m.id)
        warnings.append(f"sampled {max_mutants} of the available mutants (seed {seed})")
    if not mutants:
        return Summary(str(project), test_cmd, 0.0, 0.0, len(sources), [],
                       ["no security controls were found to mutate"])

    workers = max(1, min(workers or min(4, os.cpu_count() or 1), len(mutants)))
    tmp = Path(tempfile.mkdtemp(prefix="unguard-"))
    try:
        copies = []
        for i in range(workers):
            dst = tmp / f"w{i}"
            shutil.copytree(project, dst, ignore=COPY_IGNORE, symlinks=True)
            copies.append(dst)

        # baseline: must pass on unmodified code; also traces which lines run
        trace_out = str(tmp / "trace")
        tracer_env = {"UNGUARD_TARGETS": os.pathsep.join(str(copies[0] / r) for r in originals),
                      "UNGUARD_TRACE_OUT": trace_out}
        rc, out, base_s = _exec(test_cmd, copies[0], _env(copies[0], tracer_env, tracer=True), 1800)
        if rc != 0:
            tail = "\n".join(out.strip().splitlines()[-25:])
            raise BaselineFailed("the test suite does not pass on the unmodified project "
                                 f"(exit {rc}); fix that first", tail)
        hits = _read_trace(tmp, copies[0], originals, warnings)
        timeout = timeout or max(10.0, base_s * 4)

        free: queue.Queue[Path] = queue.Queue()
        for c in copies:
            free.put(c)

        def work(m: Mutant) -> Result:
            copy = free.get()
            target = copy / m.file
            try:
                target.write_bytes(m.apply(originals[m.file]))
                rc, out, secs = _exec(test_cmd, copy, _env(copy), timeout)
            finally:
                target.write_bytes(originals[m.file])
                free.put(copy)
            killed = rc is None or rc != 0
            return Result(m, "killed" if killed else "survived", _reach(m, hits), secs,
                          _killed_by(out) if killed and rc is not None else ("timeout" if killed else ""),
                          timed_out=rc is None)

        results: list[Result] = []
        with ThreadPoolExecutor(max_workers=workers) as pool:
            for i, res in enumerate(pool.map(work, mutants), 1):
                results.append(res)
                if progress:
                    progress(i, len(mutants), res)
        return Summary(str(project), test_cmd, base_s, timeout, len(sources), results, warnings)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _read_trace(tmp: Path, copy: Path, originals: dict[str, bytes], warnings: list[str]):
    files = glob.glob(str(tmp / "trace.*"))
    if not files:
        if sys.version_info < (3, 12):
            warnings.append("line tracing needs Python 3.12+; survivors are not split into reached/unreached")
        else:
            warnings.append("no trace was produced (another tool may hold the monitoring slot, or the "
                            "test command does not run Python); survivors are not split into "
                            "reached/unreached")
        return None
    real_to_rel = {os.path.realpath(copy / r): r for r in originals}
    hits: dict[str, set[int]] = {r: set() for r in originals}
    for f in files:
        try:
            data = json.loads(Path(f).read_text())
        except (OSError, ValueError):
            continue
        for real, lines in data.items():
            if real in real_to_rel:
                hits[real_to_rel[real]].update(lines)
    if not any(hits.values()):
        warnings.append("the baseline run executed none of the mutated files: either the tests do not touch "
                        "this code, or they import an installed copy instead of the project directory "
                        "(mutations would then never be seen)")
        return None
    return hits


def _reach(m: Mutant, hits: dict[str, set[int]] | None) -> str:
    if hits is None:
        return "unknown"
    lo, hi = m.cover
    return "reached" if any(lo <= ln <= hi for ln in hits.get(m.file, ())) else "unreached"
