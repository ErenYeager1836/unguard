import textwrap
from pathlib import Path

import pytest

from unguard.operators import OPERATORS, find_mutants


def mutants(src: str, only: str | None = None):
    data = textwrap.dedent(src).encode()
    found = find_mutants("m.py", data, {only} if only else None)
    return data, found


def applied(src: str, op: str) -> list[str]:
    """The full text of each mutant of one operator."""
    data, found = mutants(src, op)
    return [m.apply(data).decode() for m in found]


def ops(src: str) -> set[str]:
    return {m.operator for m in mutants(src)[1]}


# --------------------------------------------------------------------------- #
# authentication / authorization decorators
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("deco", [
    "login_required", "login_required()", "permission_required('x.y')", "jwt_required",
    "flask_login.login_required", "app.auth.requires_auth", "admin_required", "roles_required('a')",
    "token_required", "staff_member_required", "user_passes_test(lambda u: u.ok)", "authenticated",
    "fresh_login_required", "requires_permission('x')",
])
def test_auth_decorators_are_removed(deco):
    out = applied(f"@{deco}\ndef view(request):\n    return 1\n", "remove-auth-decorator")
    assert len(out) == 1 and "def view(request):" in out[0] and "@" not in out[0]


@pytest.mark.parametrize("deco", ["app.route('/')", "functools.wraps(f)", "cache", "staticmethod",
                                  "dataclass", "property", "lru_cache(maxsize=1)"])
def test_other_decorators_are_left_alone(deco):
    assert applied(f"@{deco}\ndef view():\n    pass\n", "remove-auth-decorator") == []


def test_only_the_auth_decorator_goes_when_stacked():
    out = applied("@app.route('/a')\n@login_required\n@cache\ndef v(r):\n    return 1\n",
                  "remove-auth-decorator")
    assert out == ["@app.route('/a')\n@cache\ndef v(r):\n    return 1\n"]


def test_rate_limit_decorators():
    assert len(applied("@limiter.limit('5/minute')\ndef v():\n    pass\n", "remove-rate-limit")) == 1
    assert applied("@limit\ndef v():\n    pass\n", "remove-rate-limit") == []  # needs a limit-ish path
    assert len(applied("@throttle(10)\ndef v():\n    pass\n", "remove-rate-limit")) == 1


# --------------------------------------------------------------------------- #
# guard clauses
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("body", [
    "raise PermissionError('no')",
    "raise Forbidden()",
    "raise Unauthorized",
    "raise PermissionDenied",
    "raise HTTPException(status_code=403)",
    "raise HTTPException(401, 'nope')",
    "raise HTTPException(status_code=status.HTTP_403_FORBIDDEN)",
    "abort(403)",
    "return jsonify(error='no'), 403",
    "return Response(status=401)",
    "return HttpResponseForbidden()",
])
def test_denial_bodies_make_a_guard(body):
    out = applied(f"def f(u):\n    if not u.ok:\n        {body}\n    return 1\n", "bypass-guard-clause")
    assert out == [f"def f(u):\n    if False:\n        {body}\n    return 1\n"]


@pytest.mark.parametrize("body", [
    "raise ValueError('bad')",
    "raise HTTPException(status_code=404)",
    "return 200",
    "return None",
    "log.warning('x')",
    "abort(404)",
])
def test_non_denial_branches_are_not_guards(body):
    assert applied(f"def f(u):\n    if not u.ok:\n        {body}\n    return 1\n", "bypass-guard-clause") == []


def test_elif_guard_and_constant_tests():
    src = "def f(u):\n    if u.a:\n        return 1\n    elif u.b != 'x':\n        raise Forbidden()\n"
    assert len(applied(src, "bypass-guard-clause")) == 1
    assert applied("def f():\n    if True:\n        raise Forbidden()\n", "bypass-guard-clause") == []


# --------------------------------------------------------------------------- #
# credential checks
# --------------------------------------------------------------------------- #

def test_credential_call_in_a_branch_and_in_a_return():
    src = """
    def check(a, b):
        return hmac.compare_digest(a, b)

    def login(u, p):
        if check_password(u, p) and u.active:
            return True
        return False
    """
    out = applied(src, "bypass-credential-check")
    assert len(out) == 2
    assert any("return True\n" in o.split("def login")[0] for o in out)
    assert any("if True and u.active" in o for o in out)


def test_credential_call_used_as_a_value_is_not_mutated():
    src = "def f(u, p):\n    user = authenticate(u, p)\n    return user\n"
    assert applied(src, "bypass-credential-check") == []


def test_credential_inside_a_guard_is_covered_by_the_guard_mutant_only():
    src = "def f(a, b):\n    if not hmac.compare_digest(a, b):\n        raise Unauthorized()\n"
    assert ops(src) == {"bypass-guard-clause"}


def test_compound_guard_keeps_the_finer_credential_mutant_too():
    src = ("def f(a, b, ok):\n    if not ok or not hmac.compare_digest(a, b):\n"
           "        raise Unauthorized()\n")
    assert ops(src) == {"bypass-guard-clause", "bypass-credential-check"}


# --------------------------------------------------------------------------- #
# sanitizers
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("call,expected", [
    ("html.escape(x)", "x"),
    ("escape(x)", "x"),
    ("shlex.quote(name)", "name"),
    ("os.path.basename(p)", "p"),
    ("secure_filename(f.filename)", "f.filename"),
    ("bleach.clean(text, tags=[])", "text"),
    ("sanitize_input(v)", "v"),
    ("re.escape(s)", "s"),
])
def test_sanitizers_become_identity(call, expected):
    out = applied(f"def f(x, name, p, f, text, v, s):\n    return {call}\n", "remove-sanitizer")
    assert out and out[0].strip().endswith(f"return {expected}")


def test_constant_and_unrelated_calls_are_not_sanitizers():
    assert applied("def f():\n    return html.escape('<b>')\n", "remove-sanitizer") == []
    assert applied("def f(x):\n    return os.path.join('a', x)\n", "remove-sanitizer") == []
    assert applied("def f(x):\n    return str.strip(x)\n", "remove-sanitizer") == []


# --------------------------------------------------------------------------- #
# transport, JWT, permissions, dependencies
# --------------------------------------------------------------------------- #

def test_transport_flags():
    src = ("def f(r, ctx):\n    requests.get(u, verify=True)\n"
           "    r.set_cookie('s', t, secure=True, httponly=True, samesite='Lax')\n"
           "    ctx.check_hostname = True\n    ctx.verify_mode = ssl.CERT_REQUIRED\n")
    out = applied(src, "weaken-transport")
    assert len(out) == 6
    joined = "\n---\n".join(out)
    for needle in ("verify=False", "secure=False", "httponly=False", "samesite=None",
                   "check_hostname = False", "ssl.CERT_NONE"):
        assert needle in joined


def test_transport_leaves_unrelated_and_already_off_alone():
    assert applied("def f():\n    g(verify=False, secure=False, other=True, samesite='None')\n",
                   "weaken-transport") == []


def test_jwt_verification_skip_handles_trailing_commas():
    plain = applied("def f(t):\n    return jwt.decode(t, key, algorithms=['HS256'])\n", "skip-jwt-verification")
    assert plain == ["def f(t):\n    return jwt.decode(t, key, algorithms=['HS256'], "
                     "options={\"verify_signature\": False})\n"]
    trailing = applied("def f(t):\n    return jwt.decode(\n        t,\n        key,\n    )\n", "skip-jwt-verification")
    assert len(trailing) == 1 and ",\n    , options" not in trailing[0]
    merged = applied("def f(t):\n    return jwt.decode(t, options={'require': ['exp']})\n", "skip-jwt-verification")
    expected = ("def f(t):\n    return jwt.decode(t, "
                "options={\"verify_signature\": False, 'require': ['exp']})\n")
    assert merged == [expected]
    empty = applied("def f(t):\n    return jwt.decode(t, options={})\n", "skip-jwt-verification")
    assert empty == ["def f(t):\n    return jwt.decode(t, options={\"verify_signature\": False})\n"]
    assert applied("def f(t, o):\n    return jwt.decode(t, options=o)\n", "skip-jwt-verification") == []
    assert applied("def f(t):\n    return jwt.decode(t, options={'verify_signature': True})\n",
                   "skip-jwt-verification") == [
        "def f(t):\n    return jwt.decode(t, options={'verify_signature': False})\n"]
    assert applied("def f(t):\n    return base64.decode(t)\n", "skip-jwt-verification") == []


def test_permission_classes_swapped_for_allow_any():
    src = ("class V:\n    permission_classes = [IsAuthenticated, MyPerm]\n\n"
           "@permission_classes([permissions.IsAdminUser])\ndef f(r):\n    pass\n")
    out = applied(src, "swap-permission-class")
    assert len(out) == 2 and all("AllowAny" in o for o in out)


def test_route_dependencies_dropped_only_for_auth_like_deps():
    src = ("@app.get('/a', dependencies=[Depends(get_current_user)])\ndef a():\n    pass\n\n"
           "@app.get('/b', dependencies=[Depends(get_db)])\ndef b():\n    pass\n")
    out = applied(src, "drop-route-dependencies")
    assert len(out) == 1 and "dependencies=[])" in out[0] and "get_db" in out[0]


# --------------------------------------------------------------------------- #
# mechanics
# --------------------------------------------------------------------------- #

def test_every_mutant_compiles_and_differs_from_the_original():
    src = (Path(__file__).parent.parent / "examples" / "demo_app" / "app.py").read_bytes()
    found = find_mutants("app.py", src)
    assert found
    for m in found:
        new = m.apply(src)
        assert new != src
        compile(new, "app.py", "exec")
        assert m.operator in OPERATORS


def test_offsets_are_byte_offsets_with_non_ascii_source():
    src = "def f(u):\n    msg = 'héllo wörld ✓'; ok = u.ok\n    if not ok:\n        raise Forbidden()\n"
    out = applied(src, "bypass-guard-clause")
    assert out == [src.replace("if not ok:", "if False:")]


def test_syntax_errors_and_empty_files_give_no_mutants():
    assert find_mutants("m.py", b"def (:\n") == []
    assert find_mutants("m.py", b"") == []


def test_operator_filter_and_unique_ids():
    src = "@login_required\ndef f(u):\n    if not u:\n        raise Forbidden()\n"
    _, only = mutants(src, "remove-auth-decorator")
    assert {m.operator for m in only} == {"remove-auth-decorator"}
    _, allm = mutants(src)
    assert len({m.id for m in allm}) == len(allm)


# --------------------------------------------------------------------------- #
# ownership scoping (IDOR protection) and rate-limit checks
# --------------------------------------------------------------------------- #

def test_ownership_term_is_removed_from_a_multi_condition_filter():
    src = ("def get(db, note_id, current_user):\n"
           "    return db.query(Note).filter(Note.id == note_id, Note.owner_id == current_user.id).first()\n")
    assert applied(src, "drop-ownership-filter") == [
        "def get(db, note_id, current_user):\n"
        "    return db.query(Note).filter(Note.id == note_id).first()\n"]


def test_ownership_term_first_multiline_and_sole():
    first = applied("def g(db, c, user):\n    return db.query(N).filter(N.owner_id == user.id, N.id == c)\n",
                    "drop-ownership-filter")
    assert first == ["def g(db, c, user):\n    return db.query(N).filter(N.id == c)\n"]
    multi = applied("def g(db, c, user):\n    return db.query(N).filter(\n        N.id == c,\n"
                    "        N.owner_id == user.id,\n    )\n", "drop-ownership-filter")
    assert len(multi) == 1 and "owner_id" not in multi[0] and "N.id == c" in multi[0]
    sole = applied("def g(db, user):\n    return db.query(N).filter(N.owner_id == user.id).all()\n",
                   "drop-ownership-filter")
    assert sole == ["def g(db, user):\n    return db.query(N).filter().all()\n"]


def test_ownership_keyword_and_reversed_forms():
    kw = applied("def g(request):\n    return Note.objects.filter(pk=1, owner=request.user)\n",
                 "drop-ownership-filter")
    assert kw == ["def g(request):\n    return Note.objects.filter(pk=1)\n"]
    rev = applied("def g(db, user):\n    return db.query(N).filter(user.id == N.user_id)\n",
                  "drop-ownership-filter")
    assert len(rev) == 1
    assert len(applied("def g(request):\n    return get_object_or_404(Note, pk=1, user=request.user)\n",
                       "drop-ownership-filter")) == 1


def test_unrelated_filters_are_not_ownership():
    for src in ("def g(db):\n    return db.query(N).filter(N.status == 'open')\n",
                "def g(db, x):\n    return db.query(N).filter(N.owner_id == x)\n",  # x is not user-like
                "def g(d):\n    return d.get('user')\n",
                "def g(db, u):\n    return db.query(N).order_by(N.owner_id == u.id)\n"):
        assert applied(src, "drop-ownership-filter") == [], src


def test_throttle_denials_are_rate_limit_checks_not_authz_guards():
    src = ("def f(r):\n    if r.count > 5:\n"
           "        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS)\n")
    assert ops(src) == {"bypass-rate-limit-check"}
    assert ops("def f(r):\n    if r.n:\n        raise RateLimitExceeded()\n") == {"bypass-rate-limit-check"}
    assert ops("def f(r):\n    if r.n:\n        return Response(status=429)\n") == {"bypass-rate-limit-check"}
    assert ops("def f(r):\n    if r.n:\n        raise HTTPException(status_code=403)\n") == {"bypass-guard-clause"}


def test_jwt_explicit_true_options_are_flipped():
    src = ("def f(t):\n    return jwt.decode(t, k, algorithms=['HS256'],\n"
           "        options={'verify_signature': True, 'verify_exp': True, 'require': ['exp']})\n")
    out = applied(src, "skip-jwt-verification")
    assert len(out) == 2
    assert any("'verify_signature': False" in o and "'verify_exp': True" in o for o in out)
    assert any("'verify_exp': False" in o and "'verify_signature': True" in o for o in out)
    off = ("def f(t):\n    return jwt.decode(t, k, options={'verify_signature': False})\n")
    assert applied(off, "skip-jwt-verification") == []
