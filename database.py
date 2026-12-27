import sqlite3

DATABASE = "agentshield.db"


def initialize_database():
    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS action_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            action TEXT NOT NULL,
            risk_score INTEGER,
            risk TEXT,
            decision TEXT,
            reason TEXT,
            approval_status TEXT DEFAULT 'NOT_REQUIRED',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    conn.commit()
    conn.close()


def save_action(action, result):
    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO action_history
        (action, risk_score, risk, decision, reason, approval_status)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (
        action,
        result["risk_score"],
        result["risk"],
        result["decision"],
        result["reason"],
        "PENDING" if result["decision"] == "APPROVAL REQUIRED" else "NOT_REQUIRED"
    ))

    conn.commit()
    conn.close()


def get_history():
    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    cursor.execute("""
        SELECT id, action, risk_score, risk, decision, approval_status, created_at
        FROM action_history
        ORDER BY id DESC
        LIMIT 10
    """)

    history = cursor.fetchall()
    conn.close()

    return history


def update_approval(action_id, status):
    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    cursor.execute("""
        UPDATE action_history
        SET approval_status = ?
        WHERE id = ?
          AND decision = 'APPROVAL REQUIRED'
          AND approval_status = 'PENDING'
    """, (status, action_id))

    updated = cursor.rowcount > 0
    conn.commit()
    conn.close()
    return updated


def migrate_database():
    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    cursor.execute("PRAGMA table_info(action_history)")
    columns = [column[1] for column in cursor.fetchall()]

    if "approval_status" not in columns:
        cursor.execute("""
            ALTER TABLE action_history
            ADD COLUMN approval_status TEXT DEFAULT 'NOT_REQUIRED'
        """)

    conn.commit()
    conn.close()

migrate_database()