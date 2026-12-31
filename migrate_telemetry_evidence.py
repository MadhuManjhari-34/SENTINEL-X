import sqlite3
from pathlib import Path

DATABASE_PATH = (
    Path(__file__).resolve().parent
    / "backend"
    / "sentinel_x.db"
)

if not DATABASE_PATH.exists():
    raise FileNotFoundError(
        f"Database not found: {DATABASE_PATH}"
    )

connection = sqlite3.connect(DATABASE_PATH)

try:
    connection.execute("PRAGMA foreign_keys = ON")

    columns = {
        row[1]
        for row in connection.execute(
            "PRAGMA table_info(evidence)"
        ).fetchall()
    }

    if "telemetry_event_id" not in columns:
        connection.execute("""
            ALTER TABLE evidence
            ADD COLUMN telemetry_event_id INTEGER
            REFERENCES telemetry_events(id)
        """)
        print("Added telemetry_event_id column.")
    else:
        print("telemetry_event_id already exists.")

    connection.execute("""
        CREATE INDEX IF NOT EXISTS
        ix_evidence_telemetry_event_id
        ON evidence (telemetry_event_id)
    """)

    connection.commit()

    foreign_key_errors = connection.execute(
        "PRAGMA foreign_key_check"
    ).fetchall()

    if foreign_key_errors:
        raise RuntimeError(
            f"Foreign key check failed: {foreign_key_errors}"
        )

    print("Migration completed successfully.")
    print("Foreign key check passed.")

except Exception:
    connection.rollback()
    raise

finally:
    connection.close()