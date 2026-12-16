import unittest
from types import SimpleNamespace
from unittest.mock import patch

from fastapi import HTTPException

from app.security.auth import (
    ADMIN_USERNAME,
    create_session,
    get_session_payload,
    require_csrf,
    verify_admin_password,
)


class AuthTests(unittest.TestCase):

    def setUp(self):
        self.token, self.csrf = create_session()
        self.request = SimpleNamespace(
            cookies={"kiwahang_session": self.token}
        )

    def test_valid_session(self):
        payload = get_session_payload(self.request)
        self.assertEqual(payload["sub"], ADMIN_USERNAME)
        self.assertEqual(payload["csrf"], self.csrf)

    def test_invalid_username_rejected(self):
        self.assertFalse(
            verify_admin_password("wrong-user", "wrong-password")
        )

    def test_wrong_password_rejected(self):
        self.assertFalse(
            verify_admin_password(ADMIN_USERNAME, "wrong-password")
        )

    def test_tampered_session_rejected(self):
        payload_part, signature_part = self.token.split(".", 1)
        changed = ("A" if signature_part[0] != "A" else "B")
        tampered = payload_part + "." + changed + signature_part[1:]

        request = SimpleNamespace(
            cookies={"kiwahang_session": tampered}
        )

        with self.assertRaises(HTTPException) as context:
            get_session_payload(request)

        self.assertEqual(context.exception.status_code, 401)

    def test_malformed_base64_session_rejected(self):
        request = SimpleNamespace(
            cookies={"kiwahang_session": "!!!!.invalid"}
        )

        with self.assertRaises(HTTPException) as context:
            get_session_payload(request)

        self.assertEqual(context.exception.status_code, 401)

    def test_unicode_session_token_rejected(self):
        request = SimpleNamespace(
            cookies={"kiwahang_session": "अवैध-token.signature"}
        )

        with self.assertRaises(HTTPException) as context:
            get_session_payload(request)

        self.assertEqual(context.exception.status_code, 401)

    def test_missing_session_rejected(self):
        request = SimpleNamespace(cookies={})

        with self.assertRaises(HTTPException) as context:
            get_session_payload(request)

        self.assertEqual(context.exception.status_code, 401)

    def test_expired_session_rejected(self):
        with patch("app.security.auth.time.time", return_value=9999999999):
            with self.assertRaises(HTTPException) as context:
                get_session_payload(self.request)

        self.assertEqual(context.exception.status_code, 401)

    def test_valid_csrf_token(self):
        username = require_csrf(self.request, self.csrf)
        self.assertEqual(username, ADMIN_USERNAME)

    def test_invalid_csrf_token_rejected(self):
        with self.assertRaises(HTTPException) as context:
            require_csrf(self.request, "wrong-csrf-token")

        self.assertEqual(context.exception.status_code, 403)

    def test_missing_csrf_token_rejected(self):
        with self.assertRaises(HTTPException) as context:
            require_csrf(self.request, None)

        self.assertEqual(context.exception.status_code, 403)


if __name__ == "__main__":
    unittest.main()
