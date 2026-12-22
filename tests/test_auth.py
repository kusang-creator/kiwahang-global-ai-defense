import unittest
import hashlib
import hmac
import json
import app.security.auth as auth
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

    def test_invalid_base64_character_in_payload_rejected(self):
        payload_part, signature_part = self.token.split(".", 1)
        tampered = payload_part + chr(33) + "." + signature_part
        request = SimpleNamespace(
            cookies={"kiwahang_session": tampered}
        )

        with self.assertRaises(HTTPException) as context:
            get_session_payload(request)

        self.assertEqual(context.exception.status_code, 401)

    def test_invalid_base64_character_in_signature_rejected(self):
        payload_part, signature_part = self.token.split(".", 1)
        tampered = payload_part + "." + signature_part + chr(33)
        request = SimpleNamespace(
            cookies={"kiwahang_session": tampered}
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


    def _make_signed_token_with_payload(self, payload):
        encoded = auth._encode(
            json.dumps(
                payload,
                separators=(",", ":"),
                sort_keys=True,
            ).encode("utf-8")
        )
        signature = hmac.new(
            auth.SESSION_SECRET.encode("utf-8"),
            encoded.encode("ascii"),
            hashlib.sha256,
        ).digest()
        return f"{encoded}.{auth._encode(signature)}"

    def _make_signed_token_with_expiry(self, expiry):
        payload = {
            "sub": ADMIN_USERNAME,
            "exp": expiry,
            "csrf": "test-csrf-token",
            "sid": "test-session-id",
        }
        encoded = auth._encode(
            json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        )
        signature = hmac.new(
            auth.SESSION_SECRET.encode("utf-8"),
            encoded.encode("ascii"),
            hashlib.sha256,
        ).digest()
        return f"{encoded}.{auth._encode(signature)}"

    def test_boolean_true_expiry_rejected(self):
        token = self._make_signed_token_with_expiry(True)
        request = SimpleNamespace(cookies={"kiwahang_session": token})

        with self.assertRaises(HTTPException) as context:
            get_session_payload(request)

        self.assertEqual(context.exception.status_code, 401)

    def test_boolean_false_expiry_rejected(self):
        token = self._make_signed_token_with_expiry(False)
        request = SimpleNamespace(cookies={"kiwahang_session": token})

        with self.assertRaises(HTTPException) as context:
            get_session_payload(request)

        self.assertEqual(context.exception.status_code, 401)

    def test_revoke_created_session_accepts_valid_signature(self):
        token = self._make_signed_token_with_expiry(9999999999)

        with patch("app.security.auth.revoke_session") as mock_revoke:
            auth.revoke_created_session(token)

        mock_revoke.assert_called_once_with("test-session-id")

    def test_revoke_created_session_rejects_invalid_signature(self):
        token = self._make_signed_token_with_expiry(9999999999)
        payload_part, signature_part = token.split(".", 1)
        changed = ("A" if signature_part[0] != "A" else "B")
        tampered = payload_part + "." + changed + signature_part[1:]

        with patch("app.security.auth.revoke_session") as mock_revoke:
            with self.assertRaises(ValueError):
                auth.revoke_created_session(tampered)

        mock_revoke.assert_not_called()

    def test_revoke_created_session_rejects_malformed_token(self):
        with patch("app.security.auth.revoke_session") as mock_revoke:
            with self.assertRaises(ValueError):
                auth.revoke_created_session("malformed-token")

        mock_revoke.assert_not_called()


    def test_signed_list_payload_rejected(self):
        token = self._make_signed_token_with_payload([])
        request = SimpleNamespace(
            cookies={"kiwahang_session": token}
        )

        with self.assertRaises(HTTPException) as context:
            get_session_payload(request)

        self.assertEqual(context.exception.status_code, 401)

    def test_signed_string_payload_rejected(self):
        token = self._make_signed_token_with_payload("invalid-payload")
        request = SimpleNamespace(
            cookies={"kiwahang_session": token}
        )

        with self.assertRaises(HTTPException) as context:
            get_session_payload(request)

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


    def test_session_registration_error_attempts_cleanup(self):
        with patch(
            "app.security.auth.register_session",
            side_effect=RuntimeError("registration failed"),
        ), patch("app.security.auth.revoke_session") as mock_revoke:
            with self.assertRaisesRegex(RuntimeError, "registration failed"):
                create_session()

        mock_revoke.assert_called_once()

    def test_registration_error_is_preserved_if_cleanup_also_fails(self):
        with patch(
            "app.security.auth.register_session",
            side_effect=RuntimeError("registration failed"),
        ), patch(
            "app.security.auth.revoke_session",
            side_effect=RuntimeError("cleanup failed"),
        ) as mock_revoke:
            with self.assertRaisesRegex(RuntimeError, "registration failed"):
                create_session()

        mock_revoke.assert_called_once()


if __name__ == "__main__":
    unittest.main()
