
import json
import math
import sqlite3
from datetime import datetime
from pathlib import Path


class TrafficDatabase:
    """Store threshold traffic features and four-model ML predictions."""

    ML_FEATURE_COLUMNS = (
        "flow_count",
        "flow_duration_mean",
        "total_fwd_packets_sum",
        "total_backward_packets_sum",
        "flow_packets_per_second_mean",
        "flow_bytes_per_second_mean",
        "packet_length_mean",
        "syn_flag_count_sum",
        "ack_flag_count_sum",
        "rst_flag_count_sum",
    )

    ML_ADDITIONAL_COLUMNS = {
        "decision_tree_prediction": "TEXT",
        "decision_tree_status": "TEXT",
        "decision_tree_attack_probability": "REAL",
        "xgboost_prediction": "TEXT",
        "xgboost_status": "TEXT",
        "xgboost_attack_probability": "REAL",
    }

    def __init__(self, db_path="data/traffic.db"):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)

        self.connection = sqlite3.connect(self.db_path)
        self.connection.row_factory = sqlite3.Row

        self._create_table()
        self._create_ml_prediction_table()
        self._migrate_ml_prediction_table()

    def _create_table(self):
        """Create the existing threshold-feature table without changing it."""
        self.connection.execute("""
            CREATE TABLE IF NOT EXISTS traffic_windows (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                window_start REAL NOT NULL,
                window_seconds REAL NOT NULL,
                packet_count INTEGER NOT NULL,
                total_bytes INTEGER NOT NULL,
                packets_per_second REAL NOT NULL,
                bytes_per_second REAL NOT NULL,
                tcp_count INTEGER NOT NULL,
                udp_count INTEGER NOT NULL,
                icmp_count INTEGER NOT NULL,
                syn_count INTEGER NOT NULL,
                ack_count INTEGER NOT NULL,
                rst_count INTEGER NOT NULL,
                unique_source_ips INTEGER NOT NULL,
                average_packet_size REAL NOT NULL,
                average_inter_arrival_seconds REAL NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """)
        self.connection.commit()

    def _create_ml_prediction_table(self):
        """Create the four-model prediction table."""
        self.connection.execute("""
            CREATE TABLE IF NOT EXISTS ml_prediction_windows (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                window_start REAL NOT NULL,
                window_seconds REAL NOT NULL,
                description TEXT,

                flow_count REAL NOT NULL,
                flow_duration_mean REAL NOT NULL,
                total_fwd_packets_sum REAL NOT NULL,
                total_backward_packets_sum REAL NOT NULL,
                flow_packets_per_second_mean REAL NOT NULL,
                flow_bytes_per_second_mean REAL NOT NULL,
                packet_length_mean REAL NOT NULL,
                syn_flag_count_sum REAL NOT NULL,
                ack_flag_count_sum REAL NOT NULL,
                rst_flag_count_sum REAL NOT NULL,

                decision_tree_prediction TEXT,
                decision_tree_status TEXT,
                decision_tree_attack_probability REAL,

                random_forest_prediction TEXT,
                random_forest_status TEXT,
                random_forest_attack_probability REAL,

                svc_prediction TEXT,
                svc_status TEXT,
                svc_decision_score REAL,
                svc_decision_score_favors TEXT,

                xgboost_prediction TEXT,
                xgboost_status TEXT,
                xgboost_attack_probability REAL,

                models_agree INTEGER NOT NULL,
                combined_prediction TEXT NOT NULL,
                results_json TEXT NOT NULL,

                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """)
        self.connection.commit()

    def _migrate_ml_prediction_table(self):
        """Add missing four-model columns without deleting existing records."""
        existing_columns = {
            row["name"]
            for row in self.connection.execute(
                "PRAGMA table_info(ml_prediction_windows)"
            ).fetchall()
        }

        for column_name, column_type in self.ML_ADDITIONAL_COLUMNS.items():
            if column_name not in existing_columns:
                self.connection.execute(
                    f"""
                    ALTER TABLE ml_prediction_windows
                    ADD COLUMN {column_name} {column_type}
                    """
                )

        self.connection.commit()

    @staticmethod
    def _convert_timestamp(value):
        """
        Convert numeric or formatted date-time timestamps to Unix seconds.

        Naive ISO date-time strings use the computer's local timezone.
        Timezone-aware strings retain their timezone.
        """
        if value is None:
            raise ValueError("window_start cannot be None")

        if isinstance(value, datetime):
            timestamp = value.timestamp()
        else:
            try:
                timestamp = float(value)
            except (TypeError, ValueError):
                timestamp_text = str(value).strip()

                if not timestamp_text:
                    raise ValueError("window_start cannot be empty")

                if timestamp_text.endswith("Z"):
                    timestamp_text = (
                        timestamp_text[:-1] + "+00:00"
                    )

                try:
                    parsed_datetime = datetime.fromisoformat(
                        timestamp_text
                    )
                except ValueError as error:
                    raise ValueError(
                        f"Unsupported window_start timestamp: {value!r}"
                    ) from error

                timestamp = parsed_datetime.timestamp()

        if not math.isfinite(timestamp):
            raise ValueError(
                f"window_start must be a finite timestamp: {value!r}"
            )

        return timestamp

    @staticmethod
    def _find_model_result(results, model_fragment):
        """Find a model result without depending on capitalization."""
        for model_name, result in results.items():
            if model_fragment in str(model_name).lower():
                return result
        return {}

    @staticmethod
    def _as_float_or_none(value):
        """Convert a value to a finite float or return None."""
        if value is None:
            return None

        try:
            converted = float(value)
        except (TypeError, ValueError):
            return None

        if not math.isfinite(converted):
            return None

        return converted

    def insert_features(self, features):
        """Insert one threshold-feature dictionary and return its row ID."""
        if not features:
            raise ValueError("Features cannot be empty")

        columns = (
            "window_start",
            "window_seconds",
            "packet_count",
            "total_bytes",
            "packets_per_second",
            "bytes_per_second",
            "tcp_count",
            "udp_count",
            "icmp_count",
            "syn_count",
            "ack_count",
            "rst_count",
            "unique_source_ips",
            "average_packet_size",
            "average_inter_arrival_seconds",
        )

        values = [features[column] for column in columns]
        placeholders = ", ".join("?" for _ in columns)

        cursor = self.connection.execute(
            f"""
            INSERT INTO traffic_windows ({", ".join(columns)})
            VALUES ({placeholders})
            """,
            values,
        )

        self.connection.commit()
        return cursor.lastrowid

    def insert_ml_prediction(
        self,
        features,
        results,
        description="",
        combined_prediction=None,
    ):
        """Save one ML window and all four model outputs."""

        if not features:
            raise ValueError("ML features cannot be empty")

        if not isinstance(results, dict):
            raise TypeError("Model results must be a dictionary")

        missing = [
            name for name in self.ML_FEATURE_COLUMNS
            if name not in features
        ]

        if missing:
            raise ValueError(f"Missing ML features: {missing}")

        # Retrieve all four model outputs.
        decision_tree = self._find_model_result(
            results, "decision tree"
        )

        rf = self._find_model_result(
            results, "random forest"
        )

        svc = self._find_model_result(
            results, "svc"
        )

        xgboost = self._find_model_result(
            results, "xgboost"
        )

        model_results = {
            "Decision Tree": decision_tree,
            "Random Forest": rf,
            "SVC": svc,
            "XGBoost": xgboost,
        }

        # Validate that every model completed inference.
        for model_name, result in model_results.items():
            if not isinstance(result, dict):
                raise TypeError(
                    f"Invalid result for {model_name}"
                )

            prediction = result.get("prediction")

            if prediction not in ("ATTACK", "BENIGN"):
                raise ValueError(
                    f"Missing or invalid prediction for {model_name}"
                )

        predictions = [
            result["prediction"]
            for result in model_results.values()
        ]
        attack_count = predictions.count("ATTACK")

        if combined_prediction is None:
            if attack_count >= 3:
                combined_prediction = "ATTACK"
            elif attack_count <= 1:
                combined_prediction = "BENIGN"
            else:
                combined_prediction = rf["prediction"]

        if combined_prediction not in ("ATTACK", "BENIGN", "DISAGREEMENT"):
            raise ValueError(
                f"Invalid combined_prediction: {combined_prediction!r}"
            )

        # Agreement means all four models predict the same class.
        models_agree = int(
            len(set(predictions)) == 1
        )

        window_start = self._convert_timestamp(
            features.get("window_start")
        )

        window_seconds = float(
            features.get("window_seconds", 1.0)
        )

        if not math.isfinite(window_seconds):
            raise ValueError("window_seconds must be finite")

        feature_values = [
            float(features[name])
            for name in self.ML_FEATURE_COLUMNS
        ]

        if not all(
            math.isfinite(value)
            for value in feature_values
        ):
            raise ValueError(
                "ML features must contain finite numeric values"
            )

        # Prepare all database columns.
        columns = [
            "window_start",
            "window_seconds",
            "description",
            *self.ML_FEATURE_COLUMNS,

            "decision_tree_prediction",
            "decision_tree_status",
            "decision_tree_attack_probability",

            "random_forest_prediction",
            "random_forest_status",
            "random_forest_attack_probability",

            "svc_prediction",
            "svc_status",
            "svc_decision_score",
            "svc_decision_score_favors",

            "xgboost_prediction",
            "xgboost_status",
            "xgboost_attack_probability",

            "models_agree",
            "combined_prediction",
            "results_json",
        ]

        values = [
            window_start,
            window_seconds,
            str(description),
            *feature_values,

            decision_tree["prediction"],
            decision_tree.get("status"),
            self._as_float_or_none(
                decision_tree.get("attack_probability")
            ),

            rf["prediction"],
            rf.get("status"),
            self._as_float_or_none(
                rf.get("attack_probability")
            ),

            svc["prediction"],
            svc.get("status"),
            self._as_float_or_none(
                svc.get("decision_score")
            ),
            svc.get("decision_score_favors"),

            xgboost["prediction"],
            xgboost.get("status"),
            self._as_float_or_none(
                xgboost.get("attack_probability")
            ),

            models_agree,
            combined_prediction,
            json.dumps(
                results,
                default=str,
                sort_keys=True,
            ),
        ]

        placeholders = ", ".join(
            "?" for _ in columns
        )

        cursor = self.connection.execute(
            f"""
            INSERT INTO ml_prediction_windows (
                {", ".join(columns)}
            )
            VALUES ({placeholders})
            """,
            values,
        )

        self.connection.commit()
        return cursor.lastrowid

    def get_recent(self, limit=10):
        """Return the most recent threshold-feature records."""
        if limit < 1:
            raise ValueError("limit must be positive")

        cursor = self.connection.execute(
            """
            SELECT * FROM traffic_windows
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        )

        return [
            dict(row)
            for row in cursor.fetchall()
        ]

    def get_recent_ml_predictions(self, limit=10):
        """Return the most recent four-model prediction records."""
        if limit < 1:
            raise ValueError("limit must be positive")

        cursor = self.connection.execute(
            """
            SELECT * FROM ml_prediction_windows
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        )

        return [
            dict(row)
            for row in cursor.fetchall()
        ]

    def close(self):
        """Close the SQLite database connection."""
        self.connection.close()
