from app.database.database import get_connection


VALID_STATUSES = ("New", "Investigating", "Resolved")


def get_investigation(event_id):
    connection = get_connection()

    try:
        row = connection.execute("""
            SELECT
                e.id,
                e.event_type,
                e.source,
                e.description,
                e.severity,
                e.created_at AS event_created_at,
                i.status,
                i.assigned_to,
                i.summary,
                i.created_at AS investigation_created_at,
                i.updated_at
            FROM security_events e
            LEFT JOIN event_investigations i ON i.event_id = e.id
            WHERE e.id = ?
        """, (event_id,)).fetchone()

        if row is None:
            return None

        result = dict(row)

        history = connection.execute("""
            SELECT old_status, new_status, note, changed_at
            FROM investigation_history
            WHERE event_id = ?
            ORDER BY id DESC
        """, (event_id,)).fetchall()

        result["history"] = [dict(item) for item in history]
        return result

    finally:
        connection.close()


def update_investigation_status(
    event_id,
    new_status,
    note=None,
    assigned_to=None,
    summary=None,
):
    if new_status not in VALID_STATUSES:
        raise ValueError("Invalid investigation status")

    connection = get_connection()

    try:
        event = connection.execute(
            "SELECT id FROM security_events WHERE id = ?",
            (event_id,),
        ).fetchone()

        if event is None:
            return None

        connection.execute("""
            INSERT OR IGNORE INTO event_investigations (event_id, status)
            VALUES (?, 'New')
        """, (event_id,))

        current = connection.execute("""
            SELECT status FROM event_investigations
            WHERE event_id = ?
        """, (event_id,)).fetchone()

        old_status = current["status"]

        connection.execute("""
            UPDATE event_investigations
            SET status = ?,
                assigned_to = COALESCE(?, assigned_to),
                summary = COALESCE(?, summary),
                updated_at = CURRENT_TIMESTAMP
            WHERE event_id = ?
        """, (new_status, assigned_to, summary, event_id))

        if old_status != new_status or note:
            connection.execute("""
                INSERT INTO investigation_history
                    (event_id, old_status, new_status, note)
                VALUES (?, ?, ?, ?)
            """, (event_id, old_status, new_status, note))

        connection.commit()

        return get_investigation(event_id)

    finally:
        connection.close()
