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
            SELECT old_status, new_status, note, changed_at,
                   field_name, old_value, new_value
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
    assigned_to_provided=None,
    summary_provided=None,
):
    if new_status not in VALID_STATUSES:
        raise ValueError("Invalid investigation status")

    if assigned_to_provided is None:
        assigned_to_provided = assigned_to is not None

    if summary_provided is None:
        summary_provided = summary is not None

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
            SELECT status, assigned_to, summary
            FROM event_investigations
            WHERE event_id = ?
        """, (event_id,)).fetchone()

        old_status = current["status"]
        old_assigned_to = current["assigned_to"]
        old_summary = current["summary"]

        new_assigned_to = (
            assigned_to if assigned_to_provided else old_assigned_to
        )
        new_summary = (
            summary if summary_provided else old_summary
        )

        connection.execute("""
            UPDATE event_investigations
            SET status = ?,
                assigned_to = ?,
                summary = ?,
                updated_at = CURRENT_TIMESTAMP
            WHERE event_id = ?
        """, (
            new_status,
            new_assigned_to,
            new_summary,
            event_id,
        ))

        if old_status != new_status or note:
            connection.execute("""
                INSERT INTO investigation_history
                    (event_id, old_status, new_status, note,
                     field_name, old_value, new_value)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                event_id,
                old_status,
                new_status,
                note,
                "status" if old_status != new_status else "note",
                old_status if old_status != new_status else None,
                new_status if old_status != new_status else None,
            ))

        for field_name, old_value, new_value, provided in (
            ("assigned_to", old_assigned_to, new_assigned_to,
             assigned_to_provided),
            ("summary", old_summary, new_summary,
             summary_provided),
        ):
            if provided and new_value != old_value:
                connection.execute("""
                    INSERT INTO investigation_history
                        (event_id, old_status, new_status, field_name,
                         old_value, new_value)
                    VALUES (?, ?, ?, ?, ?, ?)
                """, (
                    event_id,
                    new_status,
                    new_status,
                    field_name,
                    old_value,
                    new_value,
                ))

        connection.commit()
        return get_investigation(event_id)

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()
