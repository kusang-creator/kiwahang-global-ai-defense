import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).resolve().parents[2] / "logs" / "kiwahang.db"

def get_connection():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection
