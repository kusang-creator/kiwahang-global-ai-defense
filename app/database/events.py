from app.database.database import get_connection


def log_event(event_type, description, source="unknown", severity="low"):
    connection = get_connection()

    try:
        cursor = connection.execute(
            """
            INSERT INTO security_events
            (event_type, source, description, severity)
            VALUES (?, ?, ?, ?)
            """,
            (event_type, source, description, severity)
        )
        connection.commit()
        return cursor.lastrowid
    finally:
        connection.close()


def get_events(limit=50):
    connection = get_connection()

    try:
        rows = connection.execute(
            """
            SELECT * FROM security_events
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,)
        ).fetchall()

        events = [dict(row) for row in rows]

        for event in events:
            description = event["description"]
            event["risk_score"] = 0

            if description.startswith("Risk score: "):
                try:
                    event["risk_score"] = int(
                        description.split(";", 1)[0].replace("Risk score: ", "")
                    )
                except ValueError:
                    pass

        return events
    finally:
        connection.close()


def log_analysis(event_type, description, source, risk_score, severity, matched_indicators):
    connection = get_connection()

    try:
        cursor = connection.execute(
            """
            INSERT INTO security_events
            (event_type, source, description, severity)
            VALUES (?, ?, ?, ?)
            """,
            (
                event_type,
                source,
                f"Risk score: {risk_score}; Matched: {', '.join(matched_indicators)}; Original: {description}",
                severity
            )
        )
        connection.commit()
        return cursor.lastrowid
    finally:
        connection.close()



def get_event_by_id(event_id):
    connection = get_connection()

    try:
        row = connection.execute(
            "SELECT * FROM security_events WHERE id = ?",
            (event_id,)
        ).fetchone()

        if row is None:
            return None

        event = dict(row)
        description = event["description"]
        event["risk_score"] = 0

        if description.startswith("Risk score: "):
            try:
                event["risk_score"] = int(
                    description.split(";", 1)[0].replace("Risk score: ", "")
                )
            except ValueError:
                pass

        return event
    finally:
        connection.close()
