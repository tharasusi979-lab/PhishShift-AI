import sqlite3
from pathlib import Path
from datetime import datetime

DB_PATH = Path(__file__).resolve().parent.parent / "phishshift.db"

def get_connection():
    return sqlite3.connect(DB_PATH)

def initialize_db():
    with get_connection() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                result TEXT NOT NULL,
                risk_score REAL NOT NULL,
                scan_time TEXT NOT NULL
            )
        """)

def save_scan(url, result, risk_score):
    initialize_db()
    with get_connection() as conn:
        conn.execute(
            """INSERT INTO scans
            (url, result, risk_score, scan_time)
            VALUES (?, ?, ?, ?)""",
            (
                str(url),
                str(result),
                float(risk_score),
                datetime.now().isoformat(timespec="seconds")
            )
        )

def get_history():
    initialize_db()
    with get_connection() as conn:
        cursor = conn.execute("""
            SELECT
                id AS ID,
                url AS URL,
                result AS Result,
                risk_score AS 'Risk Score',
                scan_time AS 'Scan Time'
            FROM scans
            ORDER BY id DESC
        """)
        columns = [description[0] for description in cursor.description]
        return [dict(zip(columns, row)) for row in cursor.fetchall()]

def clear_history():
    initialize_db()
    with get_connection() as conn:
        conn.execute("DELETE FROM scans")

initialize_db()
