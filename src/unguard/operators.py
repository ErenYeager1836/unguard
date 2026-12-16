"""Security mutation operators.

A general mutation tester flips ``<`` to ``<=`` and ``+`` to ``-``. These operators do
something narrower: they find code that *is a security control* (an authentication
decorator, a guard clause that raises 403, a signature check, a sanitizer, a TLS or
cookie flag) and remove or weaken exactly that control. If the test suite still
passes, nothing protects the control.

Mutations are byte-range splices of the original source, so everything outside the
mutated range (comments, formatting) is untouched and every mutant is a one-edit change.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator
from dataclasses import dataclass


@dataclass(frozen=True)
class Operator:
    id: str
    title: str
    category: str
    severity: str  # high | medium | low
    advice: str


OPERATORS: dict[str, Operator] = {o.id: o for o in [
    Operator("remove-auth-decorator", "Authentication or authorization decorator removed", "authz", "high",
             "Add a test that calls this function or endpoint without credentials, or as an unprivileged "
             "user, and asserts it is rejected (401/403)."),
    Operator("drop-route-dependencies", "Route-level auth dependencies dropped", "authz", "high",
             "Add a test that calls the route unauthenticated and asserts 401/403."),
    Operator("bypass-guard-clause", "Denial guard can never trigger", "authz", "high",
             "Add a test that reaches the denial path (wrong owner, missing role, invalid input) and "
             "asserts the error."),
    Operator("bypass-credential-check", "Credential or signature check always passes", "authn", "high",
             "Add a test that presents a wrong or forged credential, password or signature and asserts "
             "it is rejected."),
    Operator("skip-jwt-verification", "JWT signature verification skipped", "authn", "high",
             "Add a test that presents a token with an invalid signature and asserts it is rejected."),
    Operator("swap-permission-class", "Permission class replaced with AllowAny", "authz", "high",
             "Add a test that calls the view as an anonymous or unprivileged user and asserts rejection."),
    Operator("remove-sanitizer", "Sanitizer or escaper removed", "validation", "medium",
             "Add a test that passes a hostile payload (<script>, ../../etc/passwd, shell metacharacters) "
             "and asserts the output is neutralised."),
    Operator("weaken-transport", "TLS or cookie protection switched off", "transport", "medium",
             "Add a test that asserts the protection is on (verification enabled, Secure/HttpOnly "
             "cookie flags set)."),
    Operator("drop-ownership-filter", "Ownership scoping removed from a query", "authz", "high",
             "Add a test where user B reads, edits or deletes user A's object and asserts it is not "
             "found or forbidden (an IDOR test)."),
    Operator("bypass-rate-limit-check", "Rate-limit check can never trigger", "abuse", "low",
             "Add a test that exceeds the limit and asserts the request is throttled (429)."),
    Operator("remove-rate-limit", "Rate limit or throttle removed", "abuse", "low",
             "Add a test that exceeds the limit and asserts the request is throttled (429)."),
]}


@dataclass(frozen=True)
class Mutant:
    file: str  # path relative to the project root, with "/" separators
    operator: str
    line: int
    col: int
    start: int  # byte offsets into the original file
    end: int
    replacement: bytes
    original: str  # short, single-line form for display
    mutated: str
    function: str  # enclosing function, "" at module level
    cover: tuple[int, int]  # inclusive line range that shows the control's effect path ran

    @property
    def id(self) -> str:
        return f"{self.file}:{self.line}:{self.col}:{self.operator}"

    @property
    def info(self) -> Operator:
        return OPERATORS[self.operator]

    def apply(self, source: bytes) -> bytes:
        return source[: self.start] + self.replacement + source[self.end:]


# --------------------------------------------------------------------------- #
# name tables
# --------------------------------------------------------------------------- #

def _rx(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE)


AUTH_DECORATOR = _rx(
    r"(?:login|fresh_login|permission|permissions|role|roles|admin|staff_member|token|api_key|auth|"
    r"jwt|superuser|scope|scopes)_?required|requires?_(?:auth\w*|login|role\w*|permission\w*|admin\w*|"
    r"scope\w*|user\w*|token)|authenticated|authorize\w*|user_passes_test|verify_jwt\w*|"
    r"jwt_required|has_permission|protected|csrf_protect|permission_classes|requires")
RATE_DECORATOR = _rx(r"(?:rate_?limit(?:ed)?|ratelimit(?:ed)?|throttle\w*|limit)")
AUTHISH_DEP = _rx(r"auth|user|token|permission|role|admin|verify|login|jwt|api_?key|security|scope|"
                  r"principal|credential")
DENY_EXC = _rx(r"(?:forbidden|unauthori[sz]ed|permissiondenied|permissionerror|notauthori[sz]ed|"
               r"authenticationfailed|accessdenied|notauthenticated|authorizationerror|authenticationerror)")
DENY_WORD = _rx(r"unauthori[sz]ed|forbidden")
THROTTLE_EXC = _rx(r"(?:ratelimit\w*|toomanyrequests|throttled|ratelimitexceeded)")
THROTTLE_WORD = _rx(r"too_?many|rate_?limit|throttl")
OWNER_FIELDS = _rx(r"(?:owner|owner_id|user|user_id|author|author_id|created_by|tenant|tenant_id|account|"
                   r"account_id|org|org_id|organi[sz]ation|organi[sz]ation_id|customer|customer_id|profile|"
                   r"profile_id)")
USERISH = _rx(r"user|current|request|\bme\b|principal|tenant|account|\borg|owner|auth|session|actor|identity")
SCOPED_CALLS = frozenset({"filter", "filter_by", "where", "get", "get_object_or_404", "get_or_404"})
CRED_CALL = _rx(
    r"(?:compare_digest|constant_time_compare|check_password(?:_hash)?|verify_password|verify_signature|"
    r"checkpw|verify_(?:token|hmac|sig\w*|jwt|webhook\w*|request)|validate_(?:token|signature|password|"
    r"credentials?)|is_valid_(?:token|signature|password|credentials?)|authenticate|check_(?:token|"
    r"signature|credentials?)|verify|check_hash|hmac_valid\w*|valid_(?:signature|token))")
SANITIZERS = _rx(
    r"(?:escape|html\.escape|markupsafe\.escape|cgi\.escape|re\.escape|bleach\.clean|shlex\.quote|"
    r"pipes\.quote|secure_filename|(?:os\.path\.)?basename|(?:urllib\.parse\.|parse\.)?quote(?:_plus)?|"
    r"sanitize\w*|sanitise\w*|escape_\w+|strip_tags|clean_html)")
PERM_CLASSES = frozenset({"IsAuthenticated", "IsAdminUser", "IsAuthenticatedOrReadOnly",
                          "DjangoModelPermissions", "DjangoObjectPermissions"})
ROUTE_VERBS = frozenset({"get", "post", "put", "patch", "delete", "head", "options", "route", "api_route"})
TRANSPORT_KW = {"verify": "TLS verification", "check_hostname": "hostname checking",
                "secure": "Secure cookie flag", "httponly": "HttpOnly cookie flag",
                "http_only": "HttpOnly cookie flag"}
ALLOW_ANY = '__import__("rest_framework.permissions", fromlist=["AllowAny"]).AllowAny'


def dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = dotted(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Call):
        return dotted(node.func)
    return ""


def last(name: str) -> str:
    return name.rsplit(".", 1)[-1]


def _status_kind(node: ast.AST) -> str | None:
    kind = None
    for n in ast.walk(node):
        if isinstance(n, ast.Constant) and not isinstance(n.value, bool):
            if n.value in (401, 403):
                return "authz"
            if n.value == 429:
                kind = "throttle"
        if isinstance(n, ast.Name | ast.Attribute):
            if DENY_WORD.search(dotted(n)):
                return "authz"
            if THROTTLE_WORD.search(dotted(n)):
                kind = "throttle"
    return kind


def deny_kind(stmt: ast.stmt) -> str | None:
    """'authz' if the statement refuses access (401/403), 'throttle' for a 429, else None."""
    if isinstance(stmt, ast.Raise) and stmt.exc is not None:
        name = last(dotted(stmt.exc))
        if DENY_EXC.fullmatch(name):
            return "authz"
        if THROTTLE_EXC.fullmatch(name):
            return "throttle"
        if isinstance(stmt.exc, ast.Call) and name in ("HTTPException", "abort"):
            return _status_kind(stmt.exc)
        return None
    if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
        if last(dotted(stmt.value.func)) in ("abort", "send_error"):
            return _status_kind(stmt.value)
        return None
    if isinstance(stmt, ast.Return) and stmt.value is not None:
        return _status_kind(stmt.value)
    return None


def is_denial(stmt: ast.stmt) -> bool:
    return deny_kind(stmt) is not None


def bool_calls(expr: ast.AST) -> Iterator[ast.Call]:
    """Calls whose truth value decides the branch: ``f(x)``, ``not f(x)``, ``f(x) and g(y)``."""
    if isinstance(expr, ast.Call):
        yield expr
    elif isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.Not):
        yield from bool_calls(expr.operand)
    elif isinstance(expr, ast.BoolOp):
        for v in expr.values:
            yield from bool_calls(v)


# --------------------------------------------------------------------------- #
# finder
# --------------------------------------------------------------------------- #

class _Finder(ast.NodeVisitor):
    def __init__(self, rel: str, src: bytes, tree: ast.Module, enabled: set[str]):
        self.rel, self.src, self.enabled = rel, src, enabled
        self.out: dict[tuple, Mutant] = {}
        self.stack: list[str] = []
        self.offs = [0]
        for line in src.splitlines(keepends=True):
            self.offs.append(self.offs[-1] + len(line))
        # calls whose truth value matters, and guard-clause tests (to avoid duplicate mutants)
        self.cred_ctx: set[int] = set()
        self.guard_test_calls: set[int] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.If | ast.While | ast.IfExp | ast.Assert):
                for c in bool_calls(node.test):
                    self.cred_ctx.add(id(c))
            elif isinstance(node, ast.Return) and isinstance(node.value, ast.Call):
                self.cred_ctx.add(id(node.value))
            if isinstance(node, ast.If) and any(is_denial(s) for s in node.body):
                t = node.test
                if isinstance(t, ast.UnaryOp) and isinstance(t.op, ast.Not):
                    t = t.operand
                if isinstance(t, ast.Call):
                    self.guard_test_calls.add(id(t))

    # -- helpers -----------------------------------------------------------

    def off(self, line: int, col: int) -> int:
        return self.offs[line - 1] + col

    def rng(self, node: ast.AST) -> tuple[int, int]:
        return (self.off(node.lineno, node.col_offset), self.off(node.end_lineno, node.end_col_offset))

    def text(self, a: int, b: int) -> str:
        s = " ".join(self.src[a:b].decode("utf-8", "replace").split())
        return s if len(s) <= 90 else s[:87] + "..."

    def emit(self, op: str, node: ast.AST, start: int, end: int, repl: bytes, mutated: str,
             cover: tuple[int, int], original: str | None = None) -> None:
        if op not in self.enabled:
            return
        m = Mutant(self.rel, op, node.lineno, node.col_offset + 1, start, end, repl,
                   original if original is not None else self.text(start, end), mutated,
                   self.stack[-1] if self.stack else "", cover)
        self.out.setdefault((start, end, repl, op), m)

    def replace(self, op: str, node: ast.AST, repl: str, cover: tuple[int, int] | None = None) -> None:
        a, b = self.rng(node)
        self.emit(op, node, a, b, repl.encode(), repl, cover or (node.lineno, node.end_lineno))

    # -- functions and decorators -------------------------------------------

    def _function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        body_cover = (node.body[0].lineno, node.end_lineno)
        self.stack.append(node.name)  # decorator mutants belong to the function they decorate
        for dec in node.decorator_list:
            name = last(dotted(dec))
            full = dotted(dec).lower()
            op = None
            if AUTH_DECORATOR.fullmatch(name):
                op = "remove-auth-decorator"
            elif RATE_DECORATOR.fullmatch(name) and (
                    name.lower() != "limit" or any(w in full for w in ("limiter", "ratelimit", "rate_limit"))):
                op = "remove-rate-limit"  # a bare "@limit" is too ambiguous to treat as a rate limit
            if op:
                a = self.offs[dec.lineno - 1]
                b = self.offs[dec.end_lineno]
                self.emit(op, dec, a, b, b"", f"(decorator removed from {node.name}())", body_cover,
                          original="@" + self.text(*self.rng(dec)))
        self.generic_visit(node)
        self.stack.pop()

    visit_FunctionDef = visit_AsyncFunctionDef = _function

    # -- branches ----------------------------------------------------------------

    def visit_If(self, node: ast.If) -> None:
        deny = next((st for st in node.body if is_denial(st)), None)
        if deny is not None and not isinstance(node.test, ast.Constant):
            op = "bypass-rate-limit-check" if deny_kind(deny) == "throttle" else "bypass-guard-clause"
            self.replace(op, node.test, "False", (deny.lineno, deny.end_lineno))
        self.generic_visit(node)

    # -- calls -----------------------------------------------------------------

    def visit_Call(self, node: ast.Call) -> None:
        name = dotted(node.func)
        short = last(name)
        self._credential(node, name, short)
        self._sanitizer(node, name)
        self._jwt(node, name)
        self._dependencies(node)
        self._ownership(node, short)
        self._transport_kwargs(node)
        if short == "permission_classes" and node.args:
            self._perm_elements(node.args[0])
        self.generic_visit(node)

    def _credential(self, node: ast.Call, name: str, short: str) -> None:
        if id(node) not in self.cred_ctx or id(node) in self.guard_test_calls:
            return
        if CRED_CALL.fullmatch(short):
            self.replace("bypass-credential-check", node, "True")

    def _sanitizer(self, node: ast.Call, name: str) -> None:
        if not node.args or isinstance(node.args[0], ast.Starred | ast.Constant):
            return
        if SANITIZERS.fullmatch(name) or (SANITIZERS.fullmatch(last(name)) and "." not in name):
            a, b = self.rng(node)
            ra, rb = self.rng(node.args[0])
            self.emit("remove-sanitizer", node, a, b, self.src[ra:rb], self.text(ra, rb),
                      (node.lineno, node.end_lineno))

    def _jwt(self, node: ast.Call, name: str) -> None:
        if not name.lower().endswith("jwt.decode"):
            return
        cover = (node.lineno, node.end_lineno)
        opts = next((k for k in node.keywords if k.arg == "options"), None)
        if opts is not None:
            if not isinstance(opts.value, ast.Dict):
                return  # options built elsewhere: cannot be edited safely
            keys = {k.value: v for k, v in zip(opts.value.keys, opts.value.values, strict=True)
                    if isinstance(k, ast.Constant)}
            for key in ("verify_signature", "verify_exp"):  # explicit True -> False
                v = keys.get(key)
                if isinstance(v, ast.Constant) and v.value is True:
                    a, b = self.rng(v)
                    self.emit("skip-jwt-verification", v, a, b, b"False", f'"{key}": False', cover,
                              original=f'"{key}": True')
            if "verify_signature" not in keys:  # absent: add it to the literal
                at = self.rng(opts.value)[0] + 1  # just after "{"
                ins = '"verify_signature": False' + (", " if opts.value.keys else "")
                self.emit("skip-jwt-verification", node, at, at, ins.encode(), ins.rstrip(", "), cover,
                          original=self.text(*self.rng(node)))
            return
        close = self.rng(node)[1] - 1  # the ")"
        j = close
        while j > 0 and self.src[j - 1:j] in (b" ", b"\t", b"\n", b"\r"):
            j -= 1
        has_args = bool(node.args or node.keywords)
        sep = "" if (not has_args or self.src[j - 1:j] == b",") else ", "
        ins = f'{sep}options={{"verify_signature": False}}'
        self.emit("skip-jwt-verification", node, close, close, ins.encode(), ins.strip(", "), cover,
                  original=self.text(*self.rng(node)))

    def _owner_term(self, item: ast.AST) -> bool:
        """``Model.owner_id == current_user.id`` or ``owner=request.user``."""
        if isinstance(item, ast.keyword):
            return bool(item.arg and OWNER_FIELDS.fullmatch(item.arg) and USERISH.search(dotted(item.value)))
        if isinstance(item, ast.Compare) and len(item.ops) == 1 and isinstance(item.ops[0], ast.Eq):
            pairs = ((item.left, item.comparators[0]), (item.comparators[0], item.left))
            return any(isinstance(a, ast.Attribute | ast.Name) and OWNER_FIELDS.fullmatch(last(dotted(a)))
                       and USERISH.search(dotted(b)) for a, b in pairs)
        return False

    def _ownership(self, node: ast.Call, short: str) -> None:
        if short not in SCOPED_CALLS:
            return
        items = sorted([*node.args, *node.keywords], key=lambda n: (n.lineno, n.col_offset))
        for i, item in enumerate(items):
            if not self._owner_term(item):
                continue
            a, b = self.rng(item)
            if i < len(items) - 1:  # swallow the following comma and whitespace
                start, end = a, self.rng(items[i + 1])[0]
            elif i > 0:  # last term: swallow the preceding comma
                start, end = self.rng(items[i - 1])[1], b
            else:
                start, end = a, b
            self.emit("drop-ownership-filter", item, start, end, b"", "(ownership term removed)",
                      (node.lineno, node.end_lineno), original=self.text(a, b))

    def _dependencies(self, node: ast.Call) -> None:
        for kw in node.keywords:
            if kw.arg != "dependencies" or not isinstance(kw.value, ast.List):
                continue
            deps = [e for e in kw.value.elts if isinstance(e, ast.Call)
                    and last(dotted(e.func)) in ("Depends", "Security")
                    and e.args and AUTHISH_DEP.search(dotted(e.args[0]))]
            if deps:
                a, b = self.rng(kw.value)
                cover = (node.lineno, node.end_lineno)
                self.emit("drop-route-dependencies", kw.value, a, b, b"[]", "[]", cover)

    def _transport_kwargs(self, node: ast.Call) -> None:
        cover = (node.lineno, node.end_lineno)
        for kw in node.keywords:
            if kw.arg is None or not isinstance(kw.value, ast.Constant):
                continue
            key, val = kw.arg.lower(), kw.value.value
            if key in TRANSPORT_KW and val is True:
                new = "False"
            elif key == "samesite" and str(val).lower() in ("strict", "lax"):
                new = "None"
            else:
                continue
            a, b = self.rng(kw.value)
            self.emit("weaken-transport", kw.value, a, b, new.encode(), f"{kw.arg}={new}", cover,
                      original=f"{kw.arg}={self.text(a, b)}")

    # -- assignments and attributes -------------------------------------------

    def visit_Assign(self, node: ast.Assign) -> None:
        for tgt in node.targets:
            if isinstance(tgt, ast.Name) and tgt.id == "permission_classes":
                self._perm_elements(node.value)
            if isinstance(tgt, ast.Attribute) and tgt.attr in ("verify", "check_hostname") \
                    and isinstance(node.value, ast.Constant) and node.value.value is True:
                self.replace("weaken-transport", node.value, "False")
        self.generic_visit(node)

    def _perm_elements(self, value: ast.AST) -> None:
        if not isinstance(value, ast.List | ast.Tuple):
            return
        for el in value.elts:
            if last(dotted(el)) in PERM_CLASSES:
                self.replace("swap-permission-class", el, ALLOW_ANY)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if node.attr == "CERT_REQUIRED":
            a, b = self.rng(node)
            base = self.src[self.off(node.value.lineno, node.value.col_offset):
                            self.off(node.value.end_lineno, node.value.end_col_offset)]
            self.emit("weaken-transport", node, a, b, base + b".CERT_NONE", "CERT_NONE",
                      (node.lineno, node.end_lineno))
        self.generic_visit(node)


def find_mutants(rel: str, source: bytes, enabled: set[str] | None = None) -> list[Mutant]:
    """Every valid single-edit security mutant of one file, ordered by position."""
    try:
        tree = ast.parse(source, filename=rel)
    except (SyntaxError, ValueError):
        return []
    finder = _Finder(rel, source, tree, enabled if enabled is not None else set(OPERATORS))
    finder.visit(tree)
    valid = []
    for m in sorted(finder.out.values(), key=lambda m: (m.start, m.operator)):
        try:
            compile(m.apply(source), rel, "exec")
        except (SyntaxError, ValueError):
            continue  # an edit that does not parse is not a mutant
        valid.append(m)
    return valid
