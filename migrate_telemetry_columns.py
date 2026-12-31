
import sqlite3

from backend.app.database.connection import DATABASE_PATH


def migrate():
    connection = sqlite3.connect(DATABASE_PATH)

    try:
        cursor = connection.cursor()

        cursor.execute("PRAGMA table_info(telemetry_events)")
        columns = {
            row[1] for row in cursor.fetchall()
        }

        if "destination_port" not in columns:
            cursor.execute(
                """
                ALTER TABLE telemetry_events
                ADD COLUMN destination_port INTEGER
                """
            )
            print("Added destination_port")

        if "protocol" not in columns:
            cursor.execute(
                """
                ALTER TABLE telemetry_events
                ADD COLUMN protocol VARCHAR(20)
                """
            )
            print("Added protocol")

        connection.commit()
        print("Telemetry migration completed successfully.")

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


if __name__ == "__main__":
    migrate()
