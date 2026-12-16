# unguard

**Security mutation testing: delete your security controls and see whether your tests notice.**

[![CI](https://github.com/ErenYeager1836/unguard/actions/workflows/ci.yml/badge.svg)](https://github.com/ErenYeager1836/unguard/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen)
![License](https://img.shields.io/badge/license-MIT-green)

Code coverage tells you which lines your tests *run*. It does not tell you whether they would
*fail* if a line were wrong. For a security control that gap is the whole problem: a test can
execute your `@admin_required` decorator on every run and still pass if someone deletes it.

`unguard` finds the code that **is** a security control, an auth decorator, a guard that raises
403, a signature check, an ownership filter, a sanitizer, a cookie flag, removes or weakens each one
in turn (in a throwaway copy, never your working tree), and runs your tests. Every mutant that
survives is a control that nothing protects.

```text
Security mutation score: 33%  (4 killed, 8 survived, 12 mutants, 1 files)
  authn 1/1   authz 2/6   transport 1/3   validation 0/2

UNASSERTED - tests execute this code, but nothing fails when the control is gone
  [HIGH] app.py:73  delete_user()  remove-auth-decorator
      - @admin_required
      + (decorator removed from delete_user())
      fix: Add a test that calls this function or endpoint without credentials, or as an
           unprivileged user, and asserts it is rejected (401/403).

UNREACHED - no test ever executes this control's effect path
  [HIGH] app.py:80  update_document()  bypass-guard-clause
      - doc["owner"] != request.user.name
      + False
      fix: Add a test that reaches the denial path (wrong owner, missing role, invalid input) ...
```

## What makes it different

- **It mutates controls, not arithmetic.** General mutation testers (mutmut, Cosmic Ray) flip `<` to
  `<=`; they have no idea which `if` is the authorization check. unguard's operators are
  built around security semantics, and each survivor comes with the test you are missing.
- **Two kinds of survivor.** A baseline run traces which lines execute (`sys.monitoring`), so a
  survivor is either **UNASSERTED** (tests run the code, nothing would fail without the control: a
  weak test) or **UNREACHED** (no test ever exercises the denial path: a missing test).
- **Safe by construction.** Mutations run in per-worker copies of your project. Your files are never
  touched, `.pyc` files are disabled so a stale cache cannot mask a mutation, and a hanging mutant is
  killed with its whole process group.
- **Refuses to guess.** The suite must pass on the unmodified code first. If your tests import an
  installed copy instead of the project directory, unguard detects that mutations are invisible and
  says so, instead of reporting a meaningless 0%.

## Operators

| Operator | Removes or weakens | Category |
|---|---|---|
| `remove-auth-decorator` | `@login_required`, `@permission_required`, `@jwt_required`, `@admin_required`, ... | authz |
| `drop-route-dependencies` | `dependencies=[Depends(get_current_user)]` on FastAPI routes | authz |
| `bypass-guard-clause` | `if <cond>: raise Forbidden / HTTPException(403) / abort(401) / return ..., 403` becomes `if False` | authz |
| `drop-ownership-filter` | `.filter(Note.id == id, Note.owner_id == user.id)` loses the owner term (IDOR protection) | authz |
| `swap-permission-class` | DRF `IsAuthenticated`, `IsAdminUser`, ... become `AllowAny` | authz |
| `bypass-credential-check` | `compare_digest`, `check_password`, `verify_signature`, ... always return `True` | authn |
| `skip-jwt-verification` | `jwt.decode(..., options={"verify_signature": True})` becomes `False`; same for `verify_exp` | authn |
| `remove-sanitizer` | `html.escape`, `shlex.quote`, `os.path.basename`, `secure_filename`, `bleach.clean`, ... become the identity function | validation |
| `weaken-transport` | `verify=True`, `check_hostname`, `ssl.CERT_REQUIRED`, `secure=True`, `httponly=True`, `samesite=` | transport |
| `bypass-rate-limit-check` | an `if ...: raise HTTPException(429)` that can never trigger | abuse |
| `remove-rate-limit` | `@limiter.limit(...)`, `@throttle` | abuse |

`unguard --list-operators` prints the catalog. Every mutant is a single edit, is checked to compile,
and is spliced into the original bytes, so comments and formatting are untouched.

## Install and use

```bash
pip install git+https://github.com/ErenYeager1836/unguard

unguard . --test-cmd "python -m pytest -x -q"
unguard . --test-cmd "$PWD/.venv/bin/python -m pytest -x -q" -j 8
unguard . --path app/auth --operators bypass-guard-clause,drop-ownership-filter
unguard . --test-cmd "pytest -x -q" -f sarif -o unguard.sarif --min-score 70
```

| Flag | Purpose |
|---|---|
| `--test-cmd CMD` | Command that runs your tests and exits non-zero on failure. Use `-x` (stop at first failure) so killed mutants return fast. Default: pytest if installed, else unittest |
| `--path PATH` | Mutate only this file or directory (repeatable) |
| `--exclude GLOB` | Skip source files matching a glob |
| `--operators A,B` | Only run these operators |
| `-j, --workers N` | Parallel test runs, each in its own project copy (default 4) |
| `--timeout SEC` | Per-mutant limit (default: 4x baseline, at least 10s) |
| `--max-mutants N` / `--seed` | Test a reproducible random sample |
| `-f text|json|sarif` | Output format; SARIF lists survivors as code-scanning alerts |
| `--min-score PCT` | Exit 1 below this score (a CI gate) |
| `--show-killed` | Also list mutants the tests caught, and which test caught each |

Exit codes: `0` ok, `1` score below `--min-score`, `2` usage error or a baseline that does not pass.

**Tip.** If your pytest config forces plugins you do not need during mutation (for example
`--cov` in `addopts`), override it: `--test-cmd "python -m pytest -x -q -o addopts="`.

## Validation

| Target | Mutants | Caught | Score |
|---|---|---|---|
| [`examples/demo_app`](examples/demo_app), a small service with deliberate test gaps | 12 | 4 | 33% |
| [`secure-api`](https://github.com/ErenYeager1836/secure-api), a real FastAPI service (JWT auth, per-user note isolation, login rate limiting, 39 tests) | 15 | 15 | 100% |

On the demo, unguard reports exactly the gaps built into it: four **UNASSERTED** survivors (the
`delete_user` decorator, the `html.escape` call, and two cookie flags) and four **UNREACHED** ones
(three denial paths and a path-sanitizer that no test ever triggers).

On the real service, every mutant is caught, and `--show-killed` shows each by the *appropriate*
test: dropping the owner term from the note queries is caught by `test_anti_idor_read_cross_user`,
`..._update_cross_user` and `..._delete_cross_user`; flipping `verify_exp` by
`test_expired_token_rejected`; flipping `verify_signature` by `test_wrong_algorithm_none_rejected`;
removing the login rate limiter by `test_login_rate_limiting_...`. A well-tested security codebase
scores 100% instead of drowning in false alarms.

Running against `secure-api` also exposed three blind spots in the first version of the operators
(ownership enforced by a query filter plus a 404, `jwt.decode` calls that pass an `options=` dict,
and rate-limit checks that raise 429 instead of 401/403). All three are now covered and have tests.


## GitHub Action

```yaml
permissions:
  contents: read
  security-events: write   # lets the action upload findings to code scanning

jobs:
  unguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: { python-version: "3.12" }
      - run: pip install -e ".[test]"        # whatever your tests need
      - uses: ErenYeager1836/unguard@v0
        with:
          test-command: python -m pytest -x -q
          min-score: 70
```

Set up Python and install your dependencies first; the action runs your tests with the `python`
on the PATH. Surviving mutants appear in **Security > Code scanning**, one alert per untested control.

| Input | Default | Purpose |
|---|---|---|
| `test-command` | required | Command that runs your tests and exits non-zero on failure |
| `path` | `.` | Project root |
| `scope` | | Only mutate these files or directories (space-separated) |
| `operators` | | Only run these operators (comma-separated) |
| `min-score` | | Fail the job below this security mutation score (percent) |
| `workers` | 4 | Parallel test runs |
| `upload-sarif` | `true` | Upload to code scanning (needs `security-events: write`) |

Outputs: `sarif-file` and `exit-code`. A mutation run costs about `mutants x suite time / workers`,
so scope it with `scope` and `operators` on large projects.

## How it works

1. **Find controls.** Each file is parsed with `ast`; the operators match controls by structure and
   name (for example, an `if` whose body raises a 401/403 is a guard; a call named `compare_digest`
   in a branch condition is a credential check).
2. **Mutate by splicing.** A mutant is a byte range of the original source plus a replacement. Offsets
   are byte offsets, so non-ASCII source is handled correctly.
3. **Baseline.** The suite runs once on unmodified code with a tiny `sys.monitoring` tracer injected
   through `sitecustomize`, recording which lines of the target files execute.
4. **Run mutants.** Each mutant is written into a worker's copy, the suite runs, and the file is
   restored. A non-zero exit or a timeout means *killed*; exit 0 means *survived*.
5. **Classify.** A survivor whose "effect path" lines (the denial branch of a guard, the body of a
   decorated function) ran in the baseline is `UNASSERTED`; otherwise `UNREACHED`.

## Limitations

- **Heuristic, name-based detection.** unguard finds controls by common names and shapes. A custom
  check called `ensure_ok(user)` is not recognized, and a very different authorization style will be
  missed. A survivor list is a floor on your test gaps, not a ceiling.
- **A killed mutant is not proof of a good test.** A mutant that makes the whole app crash is "killed"
  by any test. `--show-killed` lists which test caught each mutant so you can check.
- **Equivalent mutants.** Occasionally a mutation does not change behavior (a guard that is already
  unreachable), which shows up as a survivor.
- **Needs a deterministic, reasonably fast test suite.** Cost is roughly `mutants x suite time /
  workers`. Use `--path`, `--operators` and `--max-mutants` to scope it.
- **Line tracing needs Python 3.12+.** On older versions everything still runs, but survivors are not
  split into reached and unreached.
- **Python only**, and POSIX is the tested platform.

## Prior art

Security-specific mutation operators have been studied for Java (for example
[Mutation Analysis for Security](https://arxiv.org/pdf/1309.6149) and PIT-based operators). Tools
such as Hadrian and authz-mutation-tester test running APIs by mutating HTTP requests. As far as I
could find, there is no practical tool that mutates the *source* of Python security controls and
reports which ones your tests do not protect. That is the gap unguard fills.

## Development

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
pytest -q && ruff check .
```

## Responsible use

unguard only reads your project and runs your own test suite on private copies of it.

## License

MIT
