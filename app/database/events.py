import json

from app.database.database import get_connection


def _get_columns(connection):
    rows = connection.execute(
        "PRAGMA table_info(security_events)"
    ).fetchall()
    return {row["name"] for row in rows}


def _legacy_risk_score(description):
    if not description.startswith("Risk score: "):
        return 0

    try:
        return int(
            description.split(";", 1)[0].replace("Risk score: ", "")
        )
    except (ValueError, AttributeError):
        return 0


def _decode_indicators(value, description=""):
    if value:
        try:
            decoded = json.loads(value)
            if isinstance(decoded, list):
                return decoded
        except (TypeError, ValueError):
            pass

    if "Matched: " in description:
        try:
            section = description.split("Matched: ", 1)[1]
            section = section.split(";", 1)[0]
            return [
                item.strip()
                for item in section.split(",")
                if item.strip()
            ]
        except (IndexError, AttributeError):
            pass

    return []


def log_event(event_type, description, source="unknown", severity="low"):
    connection = get_connection()
    try:
        cursor = connection.execute(
            """
            INSERT INTO security_events
            (event_type, source, description, severity)
            VALUES (?, ?, ?, ?)
            """,
            (event_type, source, description, severity),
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
            (limit,),
        ).fetchall()

        events = []

        for row in rows:
            event = dict(row)
            description = event.get("description") or ""

            stored_score = event.get("risk_score")
            event["risk_score"] = (
                stored_score
                if stored_score is not None
                else _legacy_risk_score(description)
            )

            event["matched_indicators"] = _decode_indicators(
                event.get("matched_indicators"),
                description,
            )

            events.append(event)

        return events
    finally:
        connection.close()


def log_analysis(
    event_type,
    description,
    source,
    risk_score,
    severity,
    matched_indicators,
    confidence_score=None,
):
    connection = get_connection()
    try:
        indicators = (
            matched_indicators
            if isinstance(matched_indicators, list)
            else []
        )

        # Keep the existing description format for backward compatibility.
        stored_description = (
            f"Risk score: {risk_score}; "
            f"Matched: {', '.join(str(item) for item in indicators)}; "
            f"Original: {description}"
        )

        columns = _get_columns(connection)

        insert_columns = [
            "event_type",
            "source",
            "description",
            "severity",
        ]

        values = [
            event_type,
            source,
            stored_description,
            severity,
        ]

        if "risk_score" in columns:
            insert_columns.append("risk_score")
            values.append(risk_score)

        if "confidence_score" in columns:
            insert_columns.append("confidence_score")
            values.append(confidence_score)

        if "matched_indicators" in columns:
            insert_columns.append("matched_indicators")
            values.append(
                json.dumps(indicators, ensure_ascii=False)
            )

        placeholders = ", ".join("?" for _ in values)
        column_sql = ", ".join(insert_columns)

        cursor = connection.execute(
            f"""
            INSERT INTO security_events ({column_sql})
            VALUES ({placeholders})
            """,
            values,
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
            (event_id,),
        ).fetchone()

        if row is None:
            return None

        event = dict(row)
        description = event.get("description") or ""

        stored_score = event.get("risk_score")
        event["risk_score"] = (
            stored_score
            if stored_score is not None
            else _legacy_risk_score(description)
        )

        event["matched_indicators"] = _decode_indicators(
            event.get("matched_indicators"),
            description,
        )

        return event
    finally:
        connection.close()
