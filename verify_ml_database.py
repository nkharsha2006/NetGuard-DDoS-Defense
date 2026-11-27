from pathlib import Path
from src.database import TrafficDatabase

db = TrafficDatabase(Path("data/traffic.db"))

print("Threshold records:",
      db.connection.execute(
          "SELECT COUNT(*) FROM traffic_windows"
      ).fetchone()[0])

print("ML prediction records:",
      db.connection.execute(
          "SELECT COUNT(*) FROM ml_prediction_windows"
      ).fetchone()[0])

tables = db.connection.execute(
    "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
).fetchall()

print("Tables:", [row[0] for row in tables])

db.close()
