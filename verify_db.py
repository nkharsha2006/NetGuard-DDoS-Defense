
import sqlite3
from pathlib import Path

db_path = Path(__file__).resolve().parent / "traffic.db"

if not db_path.exists():
    print("Database not found:", db_path)
    raise SystemExit(1)

with sqlite3.connect(db_path) as conn:
    tables = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table'"
    ).fetchall()

    print("Database:", db_path)
    print("Tables:", tables)

    table_names = {row[0] for row in tables}

    if "traffic_windows" not in table_names:
        print("The traffic_windows table does not exist yet.")
        raise SystemExit(1)

    total = conn.execute(
        "SELECT COUNT(*) FROM traffic_windows"
    ).fetchone()[0]

    print("Total windows:", total)
    print("\nLatest records:")

    rows = conn.execute(
        """
        SELECT *
        FROM traffic_windows
        ORDER BY id DESC
        LIMIT 5
        """
    ).fetchall()

    for row in rows:
        print(row)

