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
        connection.commit()
    finally:
        connection.close()

if __name__ == "__main__":
    initialize_database()
    print("KIWAHANG SECURITY DATABASE READY")
