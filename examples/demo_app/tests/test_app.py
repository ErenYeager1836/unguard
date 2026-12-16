import hashlib
import hmac
import unittest

import app


class ProfileTests(unittest.TestCase):
    def test_anonymous_is_rejected(self):
        with self.assertRaises(app.Unauthorized):
            app.get_profile(app.Request(user=None))

    def test_logged_in_user_sees_profile(self):
        req = app.Request(user=app.User("alice"))
        self.assertEqual(app.get_profile(req), {"name": "alice"})


class AdminTests(unittest.TestCase):
    def test_admin_can_delete(self):  # no test that a non-admin is refused
        req = app.Request(user=app.User("root", is_admin=True))
        self.assertTrue(app.delete_user(req, "mallory"))


class DocumentTests(unittest.TestCase):
    def test_owner_can_edit(self):  # no test that another user is refused
        doc = {"owner": "alice", "text": "old"}
        app.update_document(app.Request(user=app.User("alice")), doc, "new")
        self.assertEqual(doc["text"], "new")


class LoginTests(unittest.TestCase):
    def test_right_and_wrong_password(self):
        self.assertTrue(app.check_login("alice", "correct horse"))
        self.assertFalse(app.check_login("alice", "wrong"))


class WebhookTests(unittest.TestCase):
    def test_valid_signature_accepted(self):  # no test with a forged signature
        sig = hmac.new(app.SECRET, b"payload", hashlib.sha256).hexdigest()
        self.assertTrue(app.verify_webhook(b"payload", sig))


class RenderTests(unittest.TestCase):
    def test_plain_text(self):  # no test with a <script> payload
        self.assertEqual(app.render_comment("hello"), "<p>hello</p>")


class CookieTests(unittest.TestCase):
    def test_cookie_is_secure(self):  # HttpOnly and SameSite are not checked
        resp = app.Response()
        app.set_session_cookie(resp, "t0ken")
        self.assertTrue(resp.cookies["sid"][1]["secure"])


if __name__ == "__main__":
    unittest.main()
