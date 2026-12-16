import hashlib
import time

from app.database.database import get_connection


def hash_session_id(session_id: str) -> str:
    return hashlib.sha256(session_id.encode("utf-8")).hexdigest()


def register_session(session_id: str, username: str, expires_at: int) -> None:
    connection = get_connection()
    try:
        connection.execute(
            """
            INSERT INTO admin_sessions
                (session_id_hash, username, expires_at, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (hash_session_id(session_id), username, expires_at, int(time.time())),
        )
        connection.commit()
    finally:
        connection.close()


def is_session_active(session_id: str, username: str) -> bool:
    connection = get_connection()
    try:
        row = connection.execute(
            """
            SELECT 1
            FROM admin_sessions
            WHERE session_id_hash = ?
              AND username = ?
              AND expires_at > ?
              AND revoked_at IS NULL
            """,
            (hash_session_id(session_id), username, int(time.time())),
        ).fetchone()
        return row is not None
    finally:
        connection.close()


def revoke_session(session_id: str) -> None:
    connection = get_connection()
    try:
        connection.execute(
            """
            UPDATE admin_sessions
            SET revoked_at = ?
            WHERE session_id_hash = ?
              AND revoked_at IS NULL
            """,
            (int(time.time()), hash_session_id(session_id)),
        )
        connection.commit()
    finally:
        connection.close()


def login_lock_remaining(client_key: str, limit: int = 5, window: int = 900) -> int:
    now = int(time.time())
    connection = get_connection()
    try:
        rows = connection.execute(
            """
            SELECT attempted_at
            FROM login_attempts
            WHERE client_key = ?
              AND successful = 0
              AND attempted_at > ?
            ORDER BY attempted_at ASC
            """,
            (client_key, now - window),
        ).fetchall()

        if len(rows) < limit:
            return 0

        return max(1, rows[0]["attempted_at"] + window - now)
    finally:
        connection.close()


def record_login_attempt(client_key: str, successful: bool) -> None:
    connection = get_connection()
    try:
        connection.execute(
            """
            INSERT INTO login_attempts (client_key, attempted_at, successful)
            VALUES (?, ?, ?)
            """,
            (client_key, int(time.time()), int(successful)),
        )
        if successful:
            connection.execute(
                """
                DELETE FROM login_attempts
                WHERE client_key = ? AND successful = 0
                """,
                (client_key,),
            )
        connection.commit()
    finally:
        connection.close()
