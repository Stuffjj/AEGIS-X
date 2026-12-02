import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).resolve().parents[1] / "aegis_x.db"

connection = sqlite3.connect(DB_PATH)

try:
    connection.execute("BEGIN IMMEDIATE")

    migrations = {
        "authorization_decisions": {
            "expires_at": "DATETIME",
            "consumed_at": "DATETIME",
        },
        "agent_activity_records": {
            "authorization_decision_id": (
                "VARCHAR(36) REFERENCES authorization_decisions(decision_id)"
            ),
        },
    }

    for table, columns in migrations.items():
        existing = {
            row[1] for row in connection.execute(
                f"PRAGMA table_info({table})"
            ).fetchall()
        }

        for column, definition in columns.items():
            if column not in existing:
                connection.execute(
                    f"ALTER TABLE {table} ADD COLUMN {column} {definition}"
                )
                print(f"Added {table}.{column}")
            else:
                print(f"Already exists: {table}.{column}")

    connection.execute("""
        CREATE INDEX IF NOT EXISTS
        ix_activity_authorization_decision_id
        ON agent_activity_records(authorization_decision_id)
    """)

    connection.commit()
    print("Migration completed successfully.")

except Exception:
    connection.rollback()
    raise

finally:
    connection.close()
