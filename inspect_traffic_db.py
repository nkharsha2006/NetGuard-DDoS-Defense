import sqlite3
from pathlib import Path

db_path = Path("data/traffic.db")

print("Database exists:", db_path.exists())

if not db_path.exists():
    print("traffic.db was not found.")
    raise SystemExit

connection = sqlite3.connect(db_path)
cursor = connection.cursor()

tables = cursor.execute(
    "SELECT name FROM sqlite_master WHERE type='table'"
).fetchall()

print("\nTables:", tables)

for table in tables:
    table_name = table[0]

    print("\n" + "=" * 45)
    print("TABLE:", table_name)

    columns = cursor.execute(
        f'PRAGMA table_info("{table_name}")'
    ).fetchall()

    print("COLUMNS:")
    for column in columns:
        print(column)

    count = cursor.execute(
        f'SELECT COUNT(*) FROM "{table_name}"'
    ).fetchone()[0]

    print("TOTAL ROWS:", count)

connection.close()
