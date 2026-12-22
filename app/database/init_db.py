from app.database.database import get_connection


def initialize_database():
    connection = get_connection()

    try:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS security_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_type TEXT NOT NULL,
                source TEXT,
                description TEXT NOT NULL,
                severity TEXT NOT NULL DEFAULT 'low',
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # Add structured security-event fields without changing existing records.
        event_columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(security_events)"
            ).fetchall()
        }

        event_migrations = {
            "risk_score": "INTEGER",
            "confidence_score": "INTEGER",
            "matched_indicators": "TEXT",
        }

        for column, column_type in event_migrations.items():
            if column not in event_columns:
                connection.execute(
                    f"ALTER TABLE security_events "
                    f"ADD COLUMN {column} {column_type}"
                )

        connection.execute("""
            CREATE TABLE IF NOT EXISTS event_investigations (
                event_id INTEGER PRIMARY KEY,
                status TEXT NOT NULL DEFAULT 'New'
                    CHECK(status IN ('New', 'Investigating', 'Resolved')),
                assigned_to TEXT,
                summary TEXT,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                ,FOREIGN KEY (event_id) REFERENCES security_events(id) ON DELETE RESTRICT
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS investigation_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id INTEGER NOT NULL,
                old_status TEXT,
                new_status TEXT NOT NULL,
                note TEXT,
                changed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                ,FOREIGN KEY (event_id) REFERENCES security_events(id) ON DELETE RESTRICT
            )
        """)

        history_columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(investigation_history)"
            ).fetchall()
        }

        for column in ("field_name", "old_value", "new_value"):
            if column not in history_columns:
                connection.execute(
                    f"ALTER TABLE investigation_history ADD COLUMN {column} TEXT"
                )

        connection.execute("""
            INSERT OR IGNORE INTO event_investigations (event_id, status)
            SELECT id, 'New' FROM security_events
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS admin_sessions (
                session_id_hash TEXT PRIMARY KEY,
                username TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                created_at INTEGER NOT NULL,
                revoked_at INTEGER
            )
        """)

        connection.execute("""
           CREATE TABLE IF NOT EXISTS login_attempts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                client_key TEXT NOT NULL,
                attempted_at INTEGER NOT NULL,
                successful INTEGER NOT NULL DEFAULT 0
            )
        """)
        columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(login_attempts)"
            ).fetchall()
        }

        if "status" not in columns:
            connection.execute("""
                ALTER TABLE login_attempts
                ADD COLUMN status TEXT NOT NULL DEFAULT 'failed'
                CHECK(status IN ('pending', 'failed', 'success'))
            """)

            connection.execute("""
                UPDATE login_attempts
                SET status = CASE
                    WHEN successful = 1 THEN 'success'
                    ELSE 'failed'
                END
            """)
        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_login_attempts_client_time
            ON login_attempts(client_key, attempted_at)
        """)

        connection.execute('''
            CREATE TABLE IF NOT EXISTS threat_iocs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ioc_type TEXT NOT NULL
                    CHECK(ioc_type IN ('ip', 'domain', 'url', 'hash')),
                ioc_value TEXT NOT NULL
                    CHECK(length(trim(ioc_value)) > 0),
                source TEXT NOT NULL DEFAULT 'manual',
                confidence INTEGER
                    CHECK(confidence IS NULL OR confidence BETWEEN 0 AND 100),
                first_seen TEXT,
                last_seen TEXT,
                is_active INTEGER NOT NULL DEFAULT 1
                    CHECK(is_active IN (0, 1)),
                notes TEXT,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(ioc_type, ioc_value)
            )
        ''')

        connection.execute('''
            CREATE INDEX IF NOT EXISTS idx_threat_iocs_type_active
            ON threat_iocs(ioc_type, is_active)
        ''')

        connection.commit()

    finally:
        connection.close()


if __name__ == "__main__":
    initialize_database()
    print("KIWAHANG INVESTIGATION DATABASE READY")
