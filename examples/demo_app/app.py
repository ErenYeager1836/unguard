"""A tiny account service with several security controls.

Its test suite (tests/test_app.py) has deliberate gaps: some controls are protected by a
test, others are not. Run `unguard examples/demo_app --test-cmd "python -m unittest discover -s tests"`
to see which.
"""

import hashlib
import hmac
import html
import os
from dataclasses import dataclass

UPLOAD_DIR = "/srv/uploads"
SECRET = b"demo-secret"


class Unauthorized(Exception):
    pass


class Forbidden(Exception):
    pass


@dataclass
class User:
    name: str
    is_admin: bool = False


@dataclass
class Request:
    user: User | None = None


class Response:
    def __init__(self):
        self.cookies = {}

    def set_cookie(self, name, value, **flags):
        self.cookies[name] = (value, flags)


def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode()).hexdigest()


USERS = {"alice": hash_password("correct horse")}


def login_required(fn):
    def wrapper(request, *args, **kwargs):
        if request.user is None:
            raise Unauthorized("login required")
        return fn(request, *args, **kwargs)
    return wrapper


def admin_required(fn):
    def wrapper(request, *args, **kwargs):
        if request.user is None or not request.user.is_admin:
            raise Forbidden("admin only")
        return fn(request, *args, **kwargs)
    return wrapper


@login_required
def get_profile(request):
    return {"name": request.user.name}


@admin_required
def delete_user(request, name):
    USERS.pop(name, None)
    return True


def update_document(request, doc, text):
    if doc["owner"] != request.user.name:
        raise Forbidden("not your document")
    doc["text"] = text
    return doc


def check_login(username, password):
    return hmac.compare_digest(hash_password(password), USERS.get(username, ""))


def verify_webhook(body: bytes, signature: str) -> bool:
    expected = hmac.new(SECRET, body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature):
        raise Unauthorized("bad signature")
    return True


def render_comment(text: str) -> str:
    return "<p>" + html.escape(text) + "</p>"


def read_upload(name: str) -> str:
    return os.path.join(UPLOAD_DIR, os.path.basename(name))


def set_session_cookie(response, token):
    response.set_cookie("sid", token, secure=True, httponly=True, samesite="Strict")
