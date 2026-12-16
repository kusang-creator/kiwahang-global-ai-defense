import sqlite3

from app.database.database import DB_PATH


def migrate_foreign_keys():
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row

    try:
        connection.execute("PRAGMA foreign_keys = OFF")

        existing = {
            row["name"]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }

        required = {
            "security_events",
            "event_investigations",
            "investigation_history",
        }

        if not required.issubset(existing):
            raise RuntimeError("Required database tables are missing.")

        for table in ("event_investigations", "investigation_history"):
            foreign_keys = connection.execute(
                f"PRAGMA foreign_key_list({table})"
            ).fetchall()

            if foreign_keys:
                valid = (
                    len(foreign_keys) == 1
                    and foreign_keys[0]["from"] == "event_id"
                    and foreign_keys[0]["table"] == "security_events"
                    and foreign_keys[0]["to"] == "id"
                    and foreign_keys[0]["on_delete"].upper() == "RESTRICT"
                )

                if not valid:
                    raise RuntimeError(
                        f"{table}: Existing Foreign Key is incorrect. Migration stopped."
                    )

                print(f"{table}: Correct Foreign Key already exists.")

            elif f"{table}_new" in existing:
                raise RuntimeError(
                    f"Temporary table {table}_new already exists."
                )

        connection.execute("BEGIN IMMEDIATE")

        if not connection.execute(
            "PRAGMA foreign_key_list(event_investigations)"
        ).fetchall():
            connection.execute("""
                CREATE TABLE event_investigations_new (
                    event_id INTEGER PRIMARY KEY,
                    status TEXT NOT NULL DEFAULT 'New'
                        CHECK(status IN ('New', 'Investigating', 'Resolved')),
                    assigned_to TEXT,
                    summary TEXT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (event_id)
                        REFERENCES security_events(id)
                        ON DELETE RESTRICT
                )
            """)

            connection.execute("""
                INSERT INTO event_investigations_new
                    (event_id, status, assigned_to, summary,
                     created_at, updated_at)
                SELECT event_id, status, assigned_to, summary,
                       created_at, updated_at
                FROM event_investigations
            """)

            connection.execute("DROP TABLE event_investigations")
            connection.execute("""
                ALTER TABLE event_investigations_new
                RENAME TO event_investigations
            """)

        if not connection.execute(
            "PRAGMA foreign_key_list(investigation_history)"
        ).fetchall():
            connection.execute("""
                CREATE TABLE investigation_history_new (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id INTEGER NOT NULL,
                    old_status TEXT,
                    new_status TEXT NOT NULL,
                    note TEXT,
                    changed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    field_name TEXT,
                    old_value TEXT,
                    new_value TEXT,
                    FOREIGN KEY (event_id)
                        REFERENCES security_events(id)
                        ON DELETE RESTRICT
                )
            """)

            connection.execute("""
                INSERT INTO investigation_history_new
                    (id, event_id, old_status, new_status, note,
                     changed_at, field_name, old_value, new_value)
                SELECT id, event_id, old_status, new_status, note,
                       changed_at, field_name, old_value, new_value
                FROM investigation_history
            """)

            connection.execute("DROP TABLE investigation_history")
            connection.execute("""
                ALTER TABLE investigation_history_new
                RENAME TO investigation_history
            """)

        violations = connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall()

        if violations:
            raise RuntimeError(
                f"Foreign key violations found: {violations}"
            )

        connection.commit()
        print("FOREIGN KEY MIGRATION SUCCESSFUL")

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


if __name__ == "__main__":
    migrate_foreign_keys()
