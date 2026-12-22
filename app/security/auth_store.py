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
              AND status IN ('pending', 'failed')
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
        connection.execute("BEGIN IMMEDIATE")
        now = int(time.time())
        status = "success" if successful else "failed"

        connection.execute(
            """
            INSERT INTO login_attempts
                (client_key, attempted_at, successful, status)
            VALUES (?, ?, ?, ?)
            """,
            (client_key, now, int(successful), status),
        )

        if successful:
            connection.execute(
                """
                DELETE FROM login_attempts
                WHERE client_key = ? AND status = 'failed'
                """,
                (client_key,),
            )

        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def reserve_login_attempt(
    client_key: str,
    limit: int = 5,
    window: int = 900,
) -> tuple[int | None, int]:
    """Atomically reserve one pending login attempt."""
    connection = get_connection()
    try:
        connection.execute("BEGIN IMMEDIATE")
        now = int(time.time())
        cutoff = now - window

        # Remove only expired pending reservations for this client.
        connection.execute(
            '''
            DELETE FROM login_attempts
            WHERE client_key = ?
              AND status = 'pending'
              AND attempted_at <= ?
            ''',
            (client_key, cutoff),
        )

        rows = connection.execute(
            """
            SELECT attempted_at
            FROM login_attempts
            WHERE client_key = ?
              AND status IN ('pending', 'failed')
              AND attempted_at > ?
            ORDER BY attempted_at ASC
            """,
            (client_key, cutoff),
        ).fetchall()

        if len(rows) >= limit:
            remaining = max(1, rows[0]["attempted_at"] + window - now)
            connection.commit()
            return None, remaining

        cursor = connection.execute(
            """
            INSERT INTO login_attempts
                (client_key, attempted_at, successful, status)
            VALUES (?, ?, 0, 'pending')
            """,
            (client_key, now),
        )
        reservation_id = cursor.lastrowid
        connection.commit()
        return reservation_id, 0
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def finalize_login_attempt(
    reservation_id: int,
    client_key: str,
    successful: bool,
) -> None:
    """Finalize exactly one pending reservation."""
    connection = get_connection()
    try:
        connection.execute("BEGIN IMMEDIATE")
        status = "success" if successful else "failed"

        cursor = connection.execute(
            """
            UPDATE login_attempts
            SET successful = ?, status = ?
            WHERE id = ? AND client_key = ? AND status = 'pending'
            """,
            (int(successful), status, reservation_id, client_key),
        )

        if cursor.rowcount != 1:
            raise ValueError("Login reservation missing or already finalized")

        if successful:
            connection.execute(
                """
                DELETE FROM login_attempts
                WHERE client_key = ? AND status = 'failed'
                """,
                (client_key,),
            )

        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def cleanup_expired_sessions(
    now: int | None = None,
    revoked_retention_seconds: int = 30 * 24 * 60 * 60,
    login_attempt_retention_seconds: int = 30 * 24 * 60 * 60,
    pending_reservation_max_age_seconds: int = 900,
) -> int:
    """Delete expired sessions and login-attempt records past their retention limits."""
    current_time = int(time.time()) if now is None else int(now)
    revoked_cutoff = current_time - revoked_retention_seconds
    login_attempt_cutoff = current_time - login_attempt_retention_seconds
    pending_cutoff = current_time - pending_reservation_max_age_seconds

    connection = get_connection()
    try:
        connection.execute("BEGIN IMMEDIATE")

        session_cursor = connection.execute(
            """
            DELETE FROM admin_sessions
            WHERE expires_at <= ?
               OR (revoked_at IS NOT NULL AND revoked_at <= ?)
            """,
            (current_time, revoked_cutoff),
        )

        finalized_cursor = connection.execute(
            """
            DELETE FROM login_attempts
            WHERE status IN ('success', 'failed')
              AND attempted_at <= ?
            """,
            (login_attempt_cutoff,),
        )

        pending_cursor = connection.execute(
            """
            DELETE FROM login_attempts
            WHERE status = 'pending'
              AND attempted_at <= ?
            """,
            (pending_cutoff,),
        )

        deleted_count = (
            session_cursor.rowcount
            + finalized_cursor.rowcount
            + pending_cursor.rowcount
        )
        connection.commit()
        return deleted_count
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()
