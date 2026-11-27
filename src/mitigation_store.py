import json
import sqlite3
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DB_PATH = PROJECT_ROOT / "data" / "mitigation.db"


class MitigationStore:
    """
    Persistent storage for dry-run mitigation decisions.

    This database is separate from traffic.db.

    Current source snapshots are rate-limited to reduce disk writes.
    Decision events are stored when the decision state changes.

    No firewall commands are executed by this module.
    """

    def __init__(
        self,
        db_path=DEFAULT_DB_PATH,
        snapshot_interval=1.0,
    ):
        self.db_path = Path(db_path).resolve()
        self.db_path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        self.snapshot_interval = float(snapshot_interval)

        if self.snapshot_interval <= 0:
            raise ValueError(
                "snapshot_interval must be greater than zero"
            )

        self._lock = threading.Lock()
        self._last_snapshot_write = {}

        self._initialize_database()

    @staticmethod
    def _utc_now():
        return datetime.now(timezone.utc).isoformat()

    @contextmanager
    def _connect(self):
        connection = sqlite3.connect(
            self.db_path,
            timeout=10.0,
        )
        connection.row_factory = sqlite3.Row

        try:
            connection.execute("PRAGMA busy_timeout = 10000")
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def _initialize_database(self):
        with self._connect() as connection:
            connection.execute("PRAGMA journal_mode = WAL")

            connection.execute("""
                CREATE TABLE IF NOT EXISTS mitigation_current_sources (
                    source_ip TEXT PRIMARY KEY,
                    action TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    reasons_json TEXT NOT NULL,
                    evidence_json TEXT NOT NULL,
                    dry_run INTEGER NOT NULL,
                    updated_at REAL NOT NULL,
                    updated_at_utc TEXT NOT NULL,
                    active INTEGER NOT NULL DEFAULT 1
                )
            """)

            connection.execute("""
                CREATE TABLE IF NOT EXISTS mitigation_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    source_ip TEXT NOT NULL,
                    action TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    reasons_json TEXT NOT NULL,
                    evidence_json TEXT NOT NULL,
                    dry_run INTEGER NOT NULL,
                    event_type TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    created_at_utc TEXT NOT NULL
                )
            """)

            connection.execute("""
                CREATE INDEX IF NOT EXISTS
                idx_mitigation_events_created_at
                ON mitigation_events(created_at DESC)
            """)

            connection.execute("""
                CREATE INDEX IF NOT EXISTS
                idx_mitigation_events_source_ip
                ON mitigation_events(source_ip)
            """)

            connection.execute("""
                CREATE TABLE IF NOT EXISTS capture_status (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    status TEXT NOT NULL,
                    process_id INTEGER,
                    started_at REAL,
                    heartbeat_at REAL,
                    stopped_at REAL,
                    config_json TEXT NOT NULL
                )
            """)

    @staticmethod
    def _validate_decision(decision):
        if not isinstance(decision, dict):
            raise TypeError("decision must be a dictionary")

        required = (
            "source_ip",
            "action",
            "scope",
            "reasons",
            "evidence",
            "dry_run",
        )

        missing = [
            field for field in required
            if field not in decision
        ]

        if missing:
            raise ValueError(
                f"Missing decision fields: {missing}"
            )

        if not isinstance(decision["reasons"], list):
            raise TypeError("decision reasons must be a list")

        if not isinstance(decision["evidence"], dict):
            raise TypeError("decision evidence must be a dictionary")

        if not isinstance(decision["dry_run"], bool):
            raise TypeError("dry_run must be a boolean")

        return {
            "source_ip": str(decision["source_ip"]),
            "action": str(decision["action"]),
            "scope": str(decision["scope"]),
            "reasons_json": json.dumps(
                decision["reasons"],
                default=str,
                sort_keys=True,
            ),
            "evidence_json": json.dumps(
                decision["evidence"],
                default=str,
                sort_keys=True,
            ),
            "dry_run": int(decision["dry_run"]),
        }

    def publish_decision(
        self,
        decision,
        state_changed=False,
    ):
        """
        Publish the latest source decision.

        Current-state snapshots are rate-limited per source.
        Meaningful state changes are always added to event history.
        """

        values = self._validate_decision(decision)
        source_ip = values["source_ip"]

        now = time.time()
        now_utc = self._utc_now()
        monotonic_now = time.monotonic()

        with self._lock:
            last_write = self._last_snapshot_write.get(
                source_ip,
                0.0,
            )

            should_update_snapshot = (
                state_changed
                or last_write == 0.0
                or (
                    monotonic_now - last_write
                    >= self.snapshot_interval
                )
            )

            if not should_update_snapshot:
                return False

            with self._connect() as connection:
                connection.execute("""
                    INSERT INTO mitigation_current_sources (
                        source_ip,
                        action,
                        scope,
                        reasons_json,
                        evidence_json,
                        dry_run,
                        updated_at,
                        updated_at_utc,
                        active
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)

                    ON CONFLICT(source_ip) DO UPDATE SET
                        action = excluded.action,
                        scope = excluded.scope,
                        reasons_json = excluded.reasons_json,
                        evidence_json = excluded.evidence_json,
                        dry_run = excluded.dry_run,
                        updated_at = excluded.updated_at,
                        updated_at_utc = excluded.updated_at_utc,
                        active = 1
                """, (
                    values["source_ip"],
                    values["action"],
                    values["scope"],
                    values["reasons_json"],
                    values["evidence_json"],
                    values["dry_run"],
                    now,
                    now_utc,
                ))

                if state_changed:
                    connection.execute("""
                        INSERT INTO mitigation_events (
                            source_ip,
                            action,
                            scope,
                            reasons_json,
                            evidence_json,
                            dry_run,
                            event_type,
                            created_at,
                            created_at_utc
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """, (
                        values["source_ip"],
                        values["action"],
                        values["scope"],
                        values["reasons_json"],
                        values["evidence_json"],
                        values["dry_run"],
                        "STATE_CHANGED",
                        now,
                        now_utc,
                    ))

            self._last_snapshot_write[source_ip] = monotonic_now

        return True

    def mark_source_inactive(self, source_ip):
        """Mark a source inactive when it leaves SourceTracker."""

        with self._connect() as connection:
            connection.execute("""
                UPDATE mitigation_current_sources
                SET active = 0
                WHERE source_ip = ?
            """, (str(source_ip),))

        with self._lock:
            self._last_snapshot_write.pop(
                str(source_ip),
                None,
            )

    def start_capture(self, config=None, process_id=None):
        """Record that the live capture process has started."""

        now = time.time()
        config_json = json.dumps(
            config or {},
            default=str,
            sort_keys=True,
        )

        with self._connect() as connection:
            connection.execute("""
                INSERT INTO capture_status (
                    id,
                    status,
                    process_id,
                    started_at,
                    heartbeat_at,
                    stopped_at,
                    config_json
                )
                VALUES (1, 'RUNNING', ?, ?, ?, NULL, ?)

                ON CONFLICT(id) DO UPDATE SET
                    status = 'RUNNING',
                    process_id = excluded.process_id,
                    started_at = excluded.started_at,
                    heartbeat_at = excluded.heartbeat_at,
                    stopped_at = NULL,
                    config_json = excluded.config_json
            """, (
                process_id,
                now,
                now,
                config_json,
            ))

    def heartbeat_capture(self):
        """Update the capture process heartbeat."""

        with self._connect() as connection:
            connection.execute("""
                UPDATE capture_status
                SET heartbeat_at = ?
                WHERE id = 1 AND status = 'RUNNING'
            """, (time.time(),))

    def stop_capture(self):
        """Record a normal capture shutdown."""

        now = time.time()

        with self._connect() as connection:
            connection.execute("""
                UPDATE capture_status
                SET status = 'STOPPED',
                    heartbeat_at = ?,
                    stopped_at = ?
                WHERE id = 1
            """, (now, now))

    def get_current_sources(self, limit=200):
        if limit < 1:
            raise ValueError("limit must be positive")

        with self._connect() as connection:
            rows = connection.execute("""
                SELECT *
                FROM mitigation_current_sources
                ORDER BY active DESC, updated_at DESC
                LIMIT ?
            """, (limit,)).fetchall()

        return [
            self._decode_source_row(row)
            for row in rows
        ]

    def get_recent_events(self, limit=100):
        if limit < 1:
            raise ValueError("limit must be positive")

        with self._connect() as connection:
            rows = connection.execute("""
                SELECT *
                FROM mitigation_events
                ORDER BY id DESC
                LIMIT ?
            """, (limit,)).fetchall()

        results = []

        for row in rows:
            item = dict(row)
            item["reasons"] = json.loads(
                item.pop("reasons_json")
            )
            item["evidence"] = json.loads(
                item.pop("evidence_json")
            )
            item["dry_run"] = bool(item["dry_run"])
            results.append(item)

        return results

    def get_capture_status(self):
        with self._connect() as connection:
            row = connection.execute("""
                SELECT *
                FROM capture_status
                WHERE id = 1
            """).fetchone()

        if row is None:
            return {
                "status": "NOT_STARTED",
                "process_id": None,
                "started_at": None,
                "heartbeat_at": None,
                "stopped_at": None,
                "config": {},
            }

        result = dict(row)
        result["config"] = json.loads(
            result.pop("config_json")
        )

        return result

    @staticmethod
    def _decode_source_row(row):
        item = dict(row)
        item["reasons"] = json.loads(
            item.pop("reasons_json")
        )
        item["evidence"] = json.loads(
            item.pop("evidence_json")
        )
        item["dry_run"] = bool(item["dry_run"])
        item["active"] = bool(item["active"])
        return item
