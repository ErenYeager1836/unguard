import json
import shutil
import sys
import textwrap
from pathlib import Path

import pytest

from unguard.cli import main
from unguard.runner import BaselineFailed, collect_sources, is_test_path, run

DEMO = Path(__file__).parent.parent / "examples" / "demo_app"
UNITTEST = [sys.executable, "-m", "unittest", "discover", "-s", "tests"]
TRACING = sys.version_info >= (3, 12)  # sys.monitoring: needed to tell reached from unreached
needs_tracing = pytest.mark.skipif(not TRACING, reason="line tracing needs Python 3.12+")


@pytest.fixture(scope="module")
def demo():
    return run(DEMO, UNITTEST, workers=2)


def by_op(summary, op):
    return [r for r in summary.results if r.mutant.operator == op]


def where(summary, fn, op):
    return next(r for r in summary.results if r.mutant.function == fn and r.mutant.operator == op)


def test_demo_score_and_totals(demo):
    assert len(demo.results) == 12
    assert demo.killed == 4
    assert round(demo.score) == 33


def test_tested_controls_are_killed(demo):
    assert where(demo, "get_profile", "remove-auth-decorator").status == "killed"
    assert any(r.status == "killed" and r.mutant.function == "wrapper"
               for r in by_op(demo, "bypass-guard-clause"))  # login_required's guard is tested
    assert where(demo, "check_login", "bypass-credential-check").status == "killed"
    secure = [r for r in by_op(demo, "weaken-transport") if r.mutant.original.startswith("secure=")]
    assert secure and secure[0].status == "killed"


@needs_tracing
def test_survivors_are_split_into_unasserted_and_unreached(demo):
    # tests call delete_user() as an admin, so the decorator's effect path runs but nothing checks it
    deco = where(demo, "delete_user", "remove-auth-decorator")
    assert (deco.status, deco.reach) == ("survived", "reached")
    # no test ever sends a forged signature or another user's document
    assert where(demo, "verify_webhook", "bypass-guard-clause").reach == "unreached"
    assert where(demo, "update_document", "bypass-guard-clause").reach == "unreached"
    # the sanitizer in render_comment runs on plain text; read_upload is never called
    assert where(demo, "render_comment", "remove-sanitizer").reach == "reached"
    assert where(demo, "read_upload", "remove-sanitizer").reach == "unreached"
    httponly = next(r for r in by_op(demo, "weaken-transport") if r.mutant.original.startswith("httponly"))
    assert (httponly.status, httponly.reach) == ("survived", "reached")


def test_killed_by_names_the_failing_test(demo):
    r = where(demo, "check_login", "bypass-credential-check")
    assert "test_right_and_wrong_password" in r.killed_by


def test_the_working_tree_is_never_modified(tmp_path):
    before = {p: p.read_bytes() for p in DEMO.rglob("*.py")}
    run(DEMO, UNITTEST, workers=1, operators={"remove-sanitizer"})
    assert {p: p.read_bytes() for p in DEMO.rglob("*.py")} == before
    assert not list(DEMO.rglob("*.pyc")) and not list(DEMO.rglob("__pycache__"))


def make_project(tmp_path, source, tests):
    (tmp_path / "tests").mkdir()
    (tmp_path / "svc.py").write_text(textwrap.dedent(source))
    (tmp_path / "tests" / "test_svc.py").write_text(textwrap.dedent(tests))
    return tmp_path


def test_failing_baseline_is_reported_not_mutated(tmp_path):
    proj = make_project(tmp_path, "def f(u):\n    if not u:\n        raise PermissionError()\n",
                        "import unittest\nclass T(unittest.TestCase):\n"
                        "    def test_x(self):\n        self.fail('red')\n")
    with pytest.raises(BaselineFailed) as exc:
        run(proj, UNITTEST, workers=1)
    assert "red" in exc.value.output


def test_a_hanging_mutant_is_killed_by_the_timeout(tmp_path):
    proj = make_project(tmp_path, """
        def f(user):
            if not user:
                raise PermissionError("no")
            while True:
                pass
        """, """
        import unittest, svc
        class T(unittest.TestCase):
            def test_anonymous(self):
                with self.assertRaises(PermissionError):
                    svc.f(None)
        """)
    s = run(proj, UNITTEST, workers=1, timeout=3)
    assert len(s.results) == 1
    r = s.results[0]
    assert (r.status, r.timed_out, r.killed_by) == ("killed", True, "timeout")


def test_no_controls_means_no_mutants(tmp_path):
    proj = make_project(tmp_path, "def add(a, b):\n    return a + b\n",
                        "import unittest, svc\nclass T(unittest.TestCase):\n"
                        "    def test_a(self):\n        self.assertEqual(svc.add(1, 2), 3)\n")
    s = run(proj, UNITTEST)
    assert s.results == [] and "no security controls" in s.warnings[0]


def test_sampling_is_deterministic(tmp_path):
    a = run(DEMO, UNITTEST, workers=2, max_mutants=5, seed=7)
    b = run(DEMO, UNITTEST, workers=2, max_mutants=5, seed=7)
    assert [r.mutant.id for r in a.results] == [r.mutant.id for r in b.results] and len(a.results) == 5


@needs_tracing
def test_tests_that_import_an_installed_copy_are_flagged(tmp_path):
    # the tests load the module by absolute path, so the project copy is never imported
    proj = make_project(tmp_path, "def f(u):\n    if not u:\n        raise PermissionError()\n", "")
    (proj / "tests" / "test_svc.py").write_text(textwrap.dedent(f"""
        import importlib.util, unittest
        spec = importlib.util.spec_from_file_location("svc_orig", {str(proj / 'svc.py')!r})
        svc = importlib.util.module_from_spec(spec); spec.loader.exec_module(svc)
        class T(unittest.TestCase):
            def test_x(self):
                with self.assertRaises(PermissionError):
                    svc.f(None)
        """))
    s = run(proj, UNITTEST, workers=1)
    assert any("executed none of the mutated files" in w for w in s.warnings)
    assert all(r.reach == "unknown" for r in s.results)


def test_source_discovery_skips_tests_and_vendored_dirs(tmp_path):
    for rel in ["a.py", "pkg/b.py", "tests/test_a.py", "test_top.py", "conftest.py", "setup.py",
                ".venv/lib/x.py", "node_modules/y.py", "build/z.py", "pkg/c_test.py"]:
        f = tmp_path / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text("x = 1\n")
    assert collect_sources(tmp_path) == ["a.py", "pkg/b.py"]
    assert collect_sources(tmp_path, paths=["pkg"]) == ["pkg/b.py"]
    assert collect_sources(tmp_path, exclude=["pkg/*"]) == ["a.py"]
    assert is_test_path("src/tests/helpers.py") and not is_test_path("src/contest.py")


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

CMD = "python -m unittest discover -s tests"


def test_cli_text_json_sarif(tmp_path, capsys):
    assert main([str(DEMO), "--test-cmd", CMD, "--no-color", "-j", "2"]) == 0
    out = capsys.readouterr().out
    assert "Security mutation score: 33%" in out
    if TRACING:
        assert "UNASSERTED" in out and "UNREACHED" in out
    else:
        assert "UNASSERTED" not in out and "SURVIVED" in out

    assert main([str(DEMO), "--test-cmd", CMD, "-f", "json", "-j", "2"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["mutants"] == 12 and data["killed"] == 4 and data["by_category"]["authn"]["killed"] == 1

    sarif = tmp_path / "r.sarif"
    assert main([str(DEMO), "--test-cmd", CMD, "-f", "sarif", "-o", str(sarif), "-j", "2"]) == 0
    doc = json.loads(sarif.read_text())
    assert doc["version"] == "2.1.0" and len(doc["runs"][0]["results"]) == 8
    expected = {"reached", "unreached"} if TRACING else {"unknown"}
    assert {r["properties"]["reach"] for r in doc["runs"][0]["results"]} == expected


def test_cli_min_score_gate_and_errors(capsys):
    assert main([str(DEMO), "--test-cmd", CMD, "--min-score", "90", "-j", "2"]) == 1
    capsys.readouterr()
    assert main([str(DEMO), "--test-cmd", CMD, "--min-score", "20", "-j", "2"]) == 0
    capsys.readouterr()
    assert main([str(DEMO), "--operators", "nope"]) == 2
    assert main(["/does/not/exist"]) == 2
    assert main(["--list-operators"]) == 0
    assert "remove-auth-decorator" in capsys.readouterr().out


def test_cli_operator_filter(capsys):
    assert main([str(DEMO), "--test-cmd", CMD, "--operators", "remove-sanitizer", "-f", "json", "-j", "1"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert {r["operator"] for r in data["results"]} == {"remove-sanitizer"} and data["mutants"] == 2


def test_copy_fixture_is_isolated(tmp_path):
    shutil.copytree(DEMO, tmp_path / "d")
    assert run(tmp_path / "d", UNITTEST, workers=1, operators={"bypass-credential-check"}).killed == 1


def test_cli_sarif_out_writes_a_second_report_from_one_run(tmp_path, capsys):
    sarif = tmp_path / "extra.sarif"
    assert main([str(DEMO), "--test-cmd", CMD, "--no-color", "-j", "2", "--sarif-out", str(sarif)]) == 0
    text = capsys.readouterr().out
    assert "Security mutation score: 33%" in text  # the normal text report still goes to stdout
    doc = json.loads(sarif.read_text())
    assert doc["version"] == "2.1.0" and len(doc["runs"][0]["results"]) == 8


@pytest.mark.skipif(TRACING, reason="only meaningful where line tracing is unavailable")
def test_without_line_tracing_everything_still_runs_but_reach_is_unknown(demo):
    assert demo.killed == 4 and len(demo.results) == 12
    assert {r.reach for r in demo.results} == {"unknown"}
    assert any("line tracing needs Python 3.12+" in w for w in demo.warnings)
