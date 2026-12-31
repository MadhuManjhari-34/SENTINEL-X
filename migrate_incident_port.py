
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
    connection.execute("PRAGMA foreign_keys = OFF")
    connection.execute("BEGIN")

    connection.execute("""
        CREATE TABLE incidents_new (
            id INTEGER NOT NULL PRIMARY KEY,
            incident_type VARCHAR(100) NOT NULL,
            severity VARCHAR(20) NOT NULL,
            source_ip VARCHAR(45) NOT NULL,
            destination_ip VARCHAR(45) NOT NULL,
            destination_port INTEGER NULL,
            description TEXT NOT NULL,
            status VARCHAR(30) NOT NULL,
            detected_at DATETIME NOT NULL,
            created_at DATETIME NOT NULL
        )
    """)

    connection.execute("""
        INSERT INTO incidents_new (
            id, incident_type, severity,
            source_ip, destination_ip, destination_port,
            description, status, detected_at, created_at
        )
        SELECT
            id, incident_type, severity,
            source_ip, destination_ip, destination_port,
            description, status, detected_at, created_at
        FROM incidents
    """)

    connection.execute("DROP TABLE incidents")
    connection.execute(
        "ALTER TABLE incidents_new RENAME TO incidents"
    )

    connection.execute("""
        CREATE INDEX ix_incidents_id ON incidents (id)
    """)
    connection.execute("""
        CREATE INDEX ix_incidents_incident_type
        ON incidents (incident_type)
    """)
    connection.execute("""
        CREATE INDEX ix_incidents_severity
        ON incidents (severity)
    """)
    connection.execute("""
        CREATE INDEX ix_incidents_status
        ON incidents (status)
    """)

    connection.commit()

    print("Incident table migration completed.")

except Exception:
    connection.rollback()
    raise

finally:
    connection.execute("PRAGMA foreign_keys = ON")

    foreign_key_errors = connection.execute(
        "PRAGMA foreign_key_check"
    ).fetchall()

    connection.close()

if foreign_key_errors:
    raise RuntimeError(
        f"Foreign key check failed: {foreign_key_errors}"
    )

print("Foreign key check passed.")
