from pathlib import Path
import json
import os
import sqlite3
import subprocess
import sys
import time
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from pydantic import BaseModel

PROJECT_ROOT = (
    Path(__file__).resolve().parent
    if (Path(__file__).resolve().parent / "data").exists()
    else Path(__file__).resolve().parent.parent
)
if str(PROJECT_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT / "src"))
import firewall_controller as fc
DATABASE_PATH = PROJECT_ROOT / "data" / "traffic.db"
MITIGATION_DATABASE_PATH = PROJECT_ROOT / "data" / "mitigation.db"
RESULTS_PATH = PROJECT_ROOT / "results"
WINDOW_RESULTS = RESULTS_PATH / "window_model_comparison.json"
FOUR_MODEL_RESULTS = RESULTS_PATH / "four_model_comparison.json"
SSDP_RESULTS = RESULTS_PATH / "ssdp_unseen_evaluation_results.json"

# The live capture process sends a heartbeat every five seconds.
# A heartbeat older than this is treated as stale, not as active capture.
CAPTURE_HEARTBEAT_TIMEOUT_SECONDS = 15

# Global reference for live capture process managed from the dashboard
MANAGED_CAPTURE_PROCESS: subprocess.Popen | None = None

app = FastAPI(
    title="DDoS Protection Dashboard API",
    description=(
        "Full control and monitoring API for traffic, 4-model ML predictions, "
        "evaluation results, interface configuration, and live capture."
    ),
    version="2.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.middleware("http")
async def firewall_ip_block_middleware(request: Request, call_next):
    """
    Application-Level WAF Enforcement:
    Blocks inbound HTTP/API requests from any IP address currently in the
    NetGuard firewall block list.
    """
    client_host = request.client.host if request.client else "127.0.0.1"
    normalized_ip = client_host.split(":")[-1] if ":" in client_host and "." in client_host else client_host

    if fc.is_firewall_enabled():
        blocked_ips = fc.get_blocked_ips()
        if client_host in blocked_ips or normalized_ip in blocked_ips:
            config = fc._read_config()
            detail = config.get("blocked_details", {}).get(client_host) or config.get("blocked_details", {}).get(normalized_ip, {})
            reason = detail.get("reason", "DDoS Protection Threshold Exceeded")
            duration = detail.get("duration_hours", 24)

            accept = request.headers.get("accept", "")
            if "application/json" in accept or request.url.path.startswith("/api/"):
                return Response(
                    content=json.dumps({
                        "error": "FORBIDDEN",
                        "status_code": 403,
                        "detail": f"Access Denied: Your IP {normalized_ip} has been blocked by NetGuard DDoS Protection Firewall.",
                        "blocked_ip": normalized_ip,
                        "reason": reason,
                        "lease_duration_hours": duration,
                    }),
                    status_code=403,
                    media_type="application/json",
                )

            html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>403 Forbidden - NetGuard DDoS Protection</title>
    <style>
        body {{
            background: #0b132b;
            color: #f87171;
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            display: flex;
            align-items: center;
            justify-content: center;
            height: 100vh;
            margin: 0;
        }}
        .card {{
            background: #1c2541;
            border: 1px solid #ef4444;
            border-radius: 12px;
            padding: 40px;
            max-width: 520px;
            text-align: center;
            box-shadow: 0 10px 25px rgba(0,0,0,0.5);
        }}
        h1 {{ margin: 0 0 12px 0; color: #ef4444; font-size: 26px; }}
        p {{ color: #cbd5e1; font-size: 14px; line-height: 1.6; margin: 8px 0; }}
        .badge {{ background: rgba(239,68,68,0.2); color: #fca5a5; padding: 4px 10px; border-radius: 6px; font-weight: bold; font-size: 13px; }}
    </style>
</head>
<body>
    <div class="card">
        <h1>403 FORBIDDEN - ACCESS DENIED</h1>
        <p>Your IP address <span class="badge">{normalized_ip}</span> has been <strong>BLOCKED</strong> by NetGuard DDoS Protection.</p>
        <p><strong>Reason:</strong> {reason}</p>
        <p><strong>Lease Duration:</strong> {duration} Hours (Temporary Protection Lease)</p>
        <p style="color: #64748b; font-size: 12px; margin-top: 20px;">NetGuard Automated Firewall & Mitigation Engine</p>
    </div>
</body>
</html>"""
            return Response(
                content=html_content,
                status_code=403,
                media_type="text/html",
            )

    return await call_next(request)


class CaptureConfigRequest(BaseModel):
    interface: str
    protected_ip: str | None = None
    allowlist: list[str] | None = None
    web_threshold: float = 100.0
    network_threshold: float = 300.0

def detect_host_network_defaults() -> dict[str, Any]:
    """Detect current outbound IP, default gateway, and platform for Windows and Cloud VMs."""
    local_ip = "127.0.0.1"
    gateway = None
    try:
        import socket
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()
    except Exception:
        pass

    if os.name == "nt":
        gateway = "192.168.0.1"
    else:
        try:
            # On Linux / Cloud VM (AWS, GCP, Azure): parse 'ip route show default'
            out = subprocess.check_output(["ip", "route", "show", "default"], text=True)
            parts = out.split()
            if "via" in parts:
                gateway = parts[parts.index("via") + 1]
        except Exception:
            gateway = "10.0.0.1"

    return {
        "detected_ip": local_ip,
        "default_gateway": gateway or "192.168.0.1",
        "platform": "windows" if os.name == "nt" else "linux/cloud",
    }

def get_available_interfaces() -> list[dict[str, Any]]:
    """Enumerate clean, usable network adapters on Windows, Linux, and Cloud VMs."""
    interfaces = []
    seen = set()

    # Windows specific enumeration
    if os.name == "nt":
        try:
            from scapy.arch.windows import get_windows_if_list
            raw = get_windows_if_list()
            for item in raw:
                desc = item.get("description", "")
                name = item.get("name", "")
                if not name or name in seen:
                    continue
                if any(skip in desc for skip in [
                    "Filter", "Scheduler", "WAN Miniport", "Kernel Debug",
                    "Tunneling", "6to4", "IP-HTTPS"
                ]):
                    continue
                if any(skip in name for skip in ["-Npcap", "Local Area Connection*"]):
                    continue
                seen.add(name)
                ips = [
                    ip for ip in item.get("ips", [])
                    if not ip.startswith("fe80::") and not ip.startswith("169.254.")
                ]
                interfaces.append({
                    "name": name,
                    "description": desc,
                    "ips": ips,
                    "has_ip": len(ips) > 0,
                })
        except Exception:
            pass

    # Linux / Cloud VM enumeration (AWS EC2, GCP, Azure, DigitalOcean)
    if not interfaces:
        try:
            from scapy.all import get_if_list, get_if_addr
            for iface_name in get_if_list():
                if iface_name in seen or iface_name.startswith("docker") or iface_name.startswith("br-"):
                    continue
                seen.add(iface_name)
                ips = []
                try:
                    addr = get_if_addr(iface_name)
                    if addr and addr != "0.0.0.0":
                        ips.append(addr)
                except Exception:
                    pass
                interfaces.append({
                    "name": iface_name,
                    "description": f"Cloud Network Interface ({iface_name})",
                    "ips": ips,
                    "has_ip": len(ips) > 0,
                })
        except Exception:
            pass

    # General fallback if no interfaces found
    if not interfaces:
        defaults = detect_host_network_defaults()
        interfaces = [
            {
                "name": "eth0" if os.name != "nt" else "Wi-Fi",
                "description": "Primary Network Adapter",
                "ips": [defaults["detected_ip"]],
                "has_ip": True,
            }
        ]

    interfaces.sort(key=lambda x: (not x["has_ip"], x["name"]))
    return interfaces


def get_connection():
    """Open the traffic database in read-only mode."""
    if not DATABASE_PATH.exists():
        raise HTTPException(status_code=503, detail="Traffic database was not found.")
    try:
        connection = sqlite3.connect(
            DATABASE_PATH.as_uri() + "?mode=ro", uri=True, timeout=5
        )
        connection.row_factory = sqlite3.Row
        return connection
    except sqlite3.Error as exc:
        raise HTTPException(
            status_code=503, detail=f"Traffic database connection failed: {exc}"
        )


def get_mitigation_connection():
    """Open the mitigation database in read-only mode."""
    if not MITIGATION_DATABASE_PATH.exists():
        raise HTTPException(
            status_code=503,
            detail="Mitigation database was not found. Start the integrated live-capture process first.",
        )
    try:
        connection = sqlite3.connect(
            MITIGATION_DATABASE_PATH.as_uri() + "?mode=ro",
            uri=True,
            timeout=5,
        )
        connection.row_factory = sqlite3.Row
        return connection
    except sqlite3.Error as exc:
        raise HTTPException(
            status_code=503,
            detail=f"Mitigation database connection failed: {exc}",
        )


def fetch_all(query: str, parameters: tuple = ()) -> list[dict[str, Any]]:
    connection = get_connection()
    try:
        rows = connection.execute(query, parameters).fetchall()
        return [dict(row) for row in rows]
    except sqlite3.Error as exc:
        raise HTTPException(status_code=500, detail=f"Database query failed: {exc}")
    finally:
        connection.close()


def fetch_one(query: str, parameters: tuple = ()) -> dict[str, Any] | None:
    connection = get_connection()
    try:
        row = connection.execute(query, parameters).fetchone()
        return dict(row) if row else None
    except sqlite3.Error as exc:
        raise HTTPException(status_code=500, detail=f"Database query failed: {exc}")
    finally:
        connection.close()


def mitigation_fetch_all(query: str, parameters: tuple = ()) -> list[dict[str, Any]]:
    connection = get_mitigation_connection()
    try:
        rows = connection.execute(query, parameters).fetchall()
        return [dict(row) for row in rows]
    except sqlite3.Error as exc:
        raise HTTPException(
            status_code=500, detail=f"Mitigation database query failed: {exc}"
        )
    finally:
        connection.close()


def mitigation_fetch_one(
    query: str, parameters: tuple = ()
) -> dict[str, Any] | None:
    connection = get_mitigation_connection()
    try:
        row = connection.execute(query, parameters).fetchone()
        return dict(row) if row else None
    except sqlite3.Error as exc:
        raise HTTPException(
            status_code=500, detail=f"Mitigation database query failed: {exc}"
        )
    finally:
        connection.close()


def parse_json_field(value: Any, fallback: Any) -> Any:
    if value is None:
        return fallback
    try:
        return json.loads(value)
    except (TypeError, json.JSONDecodeError):
        return fallback


def normalize_mitigation_source(row: dict[str, Any]) -> dict[str, Any]:
    row["reasons"] = parse_json_field(row.pop("reasons_json", None), [])
    row["evidence"] = parse_json_field(row.pop("evidence_json", None), {})
    row["dry_run"] = bool(row.get("dry_run"))
    row["active"] = bool(row.get("active"))
    try:
        blocked_ips = set(fc.get_blocked_ips())
        if row.get("source_ip") in blocked_ips:
            row["action"] = "BLOCKED"
            row["scope"] = "FIREWALL_ENFORCED"
            row["dry_run"] = False
            row["reasons"] = ["Active native OS firewall rule dropping all inbound/outbound packets"]
    except Exception:
        pass
    return row


def normalize_mitigation_event(row: dict[str, Any]) -> dict[str, Any]:
    row["reasons"] = parse_json_field(row.pop("reasons_json", None), [])
    row["evidence"] = parse_json_field(row.pop("evidence_json", None), {})
    row["dry_run"] = bool(row.get("dry_run"))
    return row


def get_capture_status_data() -> dict[str, Any]:
    """Return stored capture status plus a heartbeat-based effective status."""
    capture = mitigation_fetch_one(
        """
        SELECT id, status, process_id, started_at, heartbeat_at,
               stopped_at, config_json
        FROM capture_status
        WHERE id = 1
        """
    )

    if capture is None:
        return {
            "status": "NOT_STARTED",
            "reported_status": "NOT_STARTED",
            "is_stale": False,
            "heartbeat_timeout_seconds": CAPTURE_HEARTBEAT_TIMEOUT_SECONDS,
            "process_id": None,
            "started_at": None,
            "heartbeat_at": None,
            "stopped_at": None,
            "config": {},
            "note": "No capture session has been recorded yet.",
        }

    reported_status = str(capture.get("status") or "UNKNOWN").upper()
    heartbeat_at = capture.get("heartbeat_at")
    is_stale = False
    effective_status = reported_status
    note = "Capture status is read from the mitigation database."

    if reported_status == "RUNNING":
        heartbeat_age = (
            max(0.0, time.time() - float(heartbeat_at))
            if heartbeat_at is not None
            else None
        )
        is_stale = (
            heartbeat_age is None
            or heartbeat_age > CAPTURE_HEARTBEAT_TIMEOUT_SECONDS
        )
        if is_stale:
            effective_status = "STALE"
            note = (
                "The last capture heartbeat is missing or older than "
                f"{CAPTURE_HEARTBEAT_TIMEOUT_SECONDS} seconds. Capture is not "
                "reported as actively running."
            )
        else:
            note = "A recent capture heartbeat has been received."

    return {
        "status": effective_status,
        "reported_status": reported_status,
        "is_stale": is_stale,
        "heartbeat_timeout_seconds": CAPTURE_HEARTBEAT_TIMEOUT_SECONDS,
        "process_id": capture.get("process_id"),
        "started_at": capture.get("started_at"),
        "heartbeat_at": heartbeat_at,
        "stopped_at": capture.get("stopped_at"),
        "config": parse_json_field(capture.get("config_json"), {}),
        "note": note,
    }


def read_result_file(path: Path) -> dict[str, Any]:
    if not path.exists():
        raise HTTPException(
            status_code=404, detail=f"Evaluation result file not found: {path.name}"
        )
    try:
        with path.open("r", encoding="utf-8") as file:
            return json.load(file)
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=500, detail=f"Invalid JSON in {path.name}: {exc}")
    except OSError as exc:
        raise HTTPException(status_code=500, detail=f"Could not read {path.name}: {exc}")


@app.get("/")
def root():
    index_path = PROJECT_ROOT / "dashboard" / "dist" / "index.html"
    if index_path.exists():
        return FileResponse(str(index_path))
    return {
        "application": "DDoS Protection Dashboard API",
        "version": "1.3.0",
        "status": "online",
    }


@app.get("/api/health")
def health():
    connection = get_connection()
    try:
        connection.execute("SELECT 1").fetchone()
        return {
            "api_status": "online",
            "database_status": "connected",
            "database_path": str(DATABASE_PATH),
        }
    finally:
        connection.close()


@app.get("/api/dashboard/summary")
def dashboard_summary():
    traffic = fetch_one("""
        SELECT
            COUNT(*) AS total_windows,
            COALESCE(SUM(packet_count), 0) AS total_packets,
            COALESCE(SUM(total_bytes), 0) AS total_bytes,
            COALESCE(AVG(packets_per_second), 0) AS average_pps,
            COALESCE(MAX(packets_per_second), 0) AS peak_pps,
            COALESCE(MAX(unique_source_ips), 0) AS peak_unique_sources
        FROM traffic_windows
    """)
    predictions = fetch_one("""
        SELECT
            COUNT(*) AS total_predictions,
            COALESCE(SUM(CASE WHEN combined_prediction = 'ATTACK' THEN 1 ELSE 0 END), 0) AS attack_predictions,
            COALESCE(SUM(CASE WHEN combined_prediction = 'BENIGN' THEN 1 ELSE 0 END), 0) AS benign_predictions
        FROM ml_prediction_windows
    """)
    latest_traffic = fetch_one("""
        SELECT created_at FROM traffic_windows ORDER BY id DESC LIMIT 1
    """)
    latest_prediction = fetch_one("""
        SELECT created_at, combined_prediction,
               decision_tree_prediction, random_forest_prediction,
               svc_prediction, xgboost_prediction
        FROM ml_prediction_windows ORDER BY id DESC LIMIT 1
    """)
    return {
        "traffic": traffic,
        "predictions": predictions,
        "latest_traffic": latest_traffic,
        "latest_prediction": latest_prediction,
    }


@app.get("/api/traffic/recent")
def recent_traffic(limit: int = Query(default=30, ge=1, le=500)):
    rows = fetch_all("""
        SELECT
            id, window_start, created_at, packet_count, total_bytes,
            packets_per_second, bytes_per_second, tcp_count, udp_count,
            icmp_count, syn_count, ack_count, rst_count, unique_source_ips,
            average_packet_size
        FROM traffic_windows
        ORDER BY id DESC
        LIMIT ?
    """, (limit,))
    return {"count": len(rows), "records": list(reversed(rows))}


@app.get("/api/predictions/recent")
def recent_predictions(limit: int = Query(default=30, ge=1, le=500)):
    rows = fetch_all("""
        SELECT
            id, window_start, created_at, description, flow_count,
            decision_tree_prediction, decision_tree_status, decision_tree_attack_probability,
            random_forest_prediction, random_forest_status, random_forest_attack_probability,
            svc_prediction, svc_status, svc_decision_score, svc_decision_score_favors,
            xgboost_prediction, xgboost_status, xgboost_attack_probability,
            models_agree, combined_prediction, results_json
        FROM ml_prediction_windows
        ORDER BY id DESC
        LIMIT ?
    """, (limit,))
    return {"count": len(rows), "records": list(reversed(rows))}


@app.get("/api/network/detect")
def detect_network_environment():
    """Detect local IP, gateway, and cloud/platform environment."""
    return detect_host_network_defaults()


@app.get("/api/interfaces")
def list_network_interfaces():
    """Return available network interfaces with assigned IP addresses."""
    ifaces = get_available_interfaces()
    return {
        "count": len(ifaces),
        "interfaces": ifaces,
    }


@app.post("/api/capture/start")
def start_capture_service(config: CaptureConfigRequest):
    """Start or restart the live packet capture process with the specified interface and IP."""
    global MANAGED_CAPTURE_PROCESS

    # Gracefully stop any existing process first
    if MANAGED_CAPTURE_PROCESS is not None and MANAGED_CAPTURE_PROCESS.poll() is None:
        try:
            MANAGED_CAPTURE_PROCESS.terminate()
            MANAGED_CAPTURE_PROCESS.wait(timeout=2)
        except Exception:
            pass
        MANAGED_CAPTURE_PROCESS = None

    # Auto-resolve protected IP if not explicitly supplied
    protected_ip = config.protected_ip
    if not protected_ip:
        for iface in get_available_interfaces():
            if iface["name"] == config.interface and iface["ips"]:
                protected_ip = iface["ips"][0]
                break
        if not protected_ip:
            protected_ip = "192.168.0.143"

    python_exe = sys.executable
    script_path = PROJECT_ROOT / "src" / "live_capture.py"

    cmd = [
        python_exe,
        str(script_path),
        "--interface", config.interface,
        "--protected-ip", protected_ip,
    ]
    if config.allowlist:
        cmd.extend(["--allowlist", *config.allowlist])
    if config.web_threshold:
        cmd.extend(["--web-threshold", str(config.web_threshold)])
    if config.network_threshold:
        cmd.extend(["--network-threshold", str(config.network_threshold)])

    try:
        proc = subprocess.Popen(
            cmd,
            cwd=str(PROJECT_ROOT),
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0,
        )
        MANAGED_CAPTURE_PROCESS = proc
        return {
            "status": "started",
            "process_id": proc.pid,
            "interface": config.interface,
            "protected_ip": protected_ip,
            "message": f"Capture successfully started on {config.interface} protecting {protected_ip}",
        }
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed to start live capture: {exc}")


@app.post("/api/capture/stop")
def stop_capture_service():
    """Stop the live capture process."""
    global MANAGED_CAPTURE_PROCESS
    stopped = False

    if MANAGED_CAPTURE_PROCESS is not None and MANAGED_CAPTURE_PROCESS.poll() is None:
        try:
            MANAGED_CAPTURE_PROCESS.terminate()
            MANAGED_CAPTURE_PROCESS.wait(timeout=2)
            stopped = True
        except Exception:
            pass
        MANAGED_CAPTURE_PROCESS = None

    # Check database capture status for any previous PID and terminate it if still running
    try:
        capture_info = get_capture_status_data()
        pid = capture_info.get("process_id")
        if pid and os.name == "nt":
            subprocess.run(["taskkill", "/F", "/PID", str(pid)], capture_output=True)
            stopped = True
    except Exception:
        pass

    # Mark capture status as STOPPED in mitigation database
    if MITIGATION_DATABASE_PATH.exists():
        try:
            with sqlite3.connect(MITIGATION_DATABASE_PATH, timeout=5) as conn:
                conn.execute(
                    "UPDATE capture_status SET status = 'STOPPED', stopped_at = ? WHERE id = 1",
                    (time.time(),),
                )
                conn.commit()
        except Exception:
            pass

    return {
        "status": "stopped",
        "terminated": stopped,
        "message": "Live capture stopped successfully",
    }


class FirewallToggleRequest(BaseModel):
    enabled: bool


class FirewallUnblockRequest(BaseModel):
    source_ip: str


class FirewallBlockRequest(BaseModel):
    source_ip: str
    reason: str = "Manual Administrator Block"
    duration_hours: float = 24.0


@app.get("/api/firewall/status")
def firewall_status_endpoint():
    """Return the current firewall enforcement status and blocked IP list."""
    return fc.get_firewall_status()


@app.post("/api/firewall/enable")
def enable_firewall_endpoint():
    """Enable active firewall blocking."""
    return fc.set_firewall_state(True)


@app.post("/api/firewall/disable")
def disable_firewall_endpoint():
    """Disable active firewall blocking and return to safe dry-run mode."""
    return fc.set_firewall_state(False)


@app.post("/api/firewall/toggle")
def toggle_firewall_endpoint(request: FirewallToggleRequest):
    """Toggle firewall state."""
    return fc.set_firewall_state(request.enabled)


@app.post("/api/firewall/unblock")
def unblock_source_ip(request: FirewallUnblockRequest):
    """Manually unblock an IP address."""
    return fc.unblock_ip(request.source_ip)


@app.post("/api/firewall/block")
def block_source_ip(request: FirewallBlockRequest):
    """Manually block an IP address with temporary duration (24-48h)."""
    return fc.block_ip(
        request.source_ip,
        reason=request.reason,
        duration_hours=request.duration_hours,
    )


@app.get("/api/ml/analysis")
def ml_analysis():
    window_results = read_result_file(WINDOW_RESULTS)
    four_model_results = read_result_file(FOUR_MODEL_RESULTS)
    ssdp_results = read_result_file(SSDP_RESULTS)
    return {
        "status": "available",
        "evaluation_metadata": {
            "dataset": four_model_results.get("dataset"),
            "total_windows": four_model_results.get("total_windows"),
            "training_windows": four_model_results.get("training_windows"),
            "testing_windows": four_model_results.get("testing_windows"),
            "split_method": four_model_results.get("split_method"),
            "features": four_model_results.get("features", []),
        },
        "window_model_comparison": window_results,
        "four_model_comparison": four_model_results,
        "ssdp_unseen_evaluation": ssdp_results,
    }


@app.get("/api/analytics/attack")
def attack_analytics(
    traffic_limit: int = Query(default=300, ge=10, le=2000),
    prediction_limit: int = Query(default=500, ge=10, le=2000),
):
    """Read-only analytics. Prediction labels are model outputs, not ground truth."""

    prediction_summary = fetch_one("""
        SELECT
            COUNT(*) AS total_predictions,
            COALESCE(SUM(CASE WHEN UPPER(combined_prediction) = 'ATTACK' THEN 1 ELSE 0 END), 0) AS attack_predictions,
            COALESCE(SUM(CASE WHEN UPPER(combined_prediction) = 'BENIGN' THEN 1 ELSE 0 END), 0) AS benign_predictions,
            COALESCE(SUM(
                CASE WHEN combined_prediction IS NULL
                    OR UPPER(combined_prediction) NOT IN ('ATTACK', 'BENIGN')
                THEN 1 ELSE 0 END
            ), 0) AS other_predictions
        FROM (
            SELECT combined_prediction
            FROM ml_prediction_windows
            ORDER BY id DESC
            LIMIT ?
        )
    """, (prediction_limit,))

    prediction_trend = fetch_all("""
        SELECT
            id, window_start, created_at, combined_prediction,
            random_forest_prediction, svc_prediction, models_agree
        FROM (
            SELECT
                id, window_start, created_at, combined_prediction,
                random_forest_prediction, svc_prediction, models_agree
            FROM ml_prediction_windows
            ORDER BY id DESC
            LIMIT ?
        )
        ORDER BY id ASC
    """, (prediction_limit,))

    traffic_trend = fetch_all("""
        SELECT
            id, window_start, created_at, packet_count, total_bytes,
            packets_per_second, bytes_per_second, unique_source_ips
        FROM (
            SELECT
                id, window_start, created_at, packet_count, total_bytes,
                packets_per_second, bytes_per_second, unique_source_ips
            FROM traffic_windows
            ORDER BY id DESC
            LIMIT ?
        )
        ORDER BY id ASC
    """, (traffic_limit,))

    protocol_totals = fetch_one("""
        SELECT
            COALESCE(SUM(tcp_count), 0) AS tcp_packets,
            COALESCE(SUM(udp_count), 0) AS udp_packets,
            COALESCE(SUM(icmp_count), 0) AS icmp_packets
        FROM (
            SELECT tcp_count, udp_count, icmp_count
            FROM traffic_windows
            ORDER BY id DESC
            LIMIT ?
        )
    """, (traffic_limit,))

    flag_totals = fetch_one("""
        SELECT
            COALESCE(SUM(syn_count), 0) AS syn_packets,
            COALESCE(SUM(ack_count), 0) AS ack_packets,
            COALESCE(SUM(rst_count), 0) AS rst_packets
        FROM (
            SELECT syn_count, ack_count, rst_count
            FROM traffic_windows
            ORDER BY id DESC
            LIMIT ?
        )
    """, (traffic_limit,))

    top_traffic_windows = fetch_all("""
        SELECT
            id, window_start, created_at, packet_count, total_bytes,
            packets_per_second, bytes_per_second, unique_source_ips
        FROM traffic_windows
        ORDER BY packets_per_second DESC, id DESC
        LIMIT 10
    """)

    return {
        "status": "available",
        "data_scope": {
            "traffic_records_used": len(traffic_trend),
            "prediction_records_used": len(prediction_trend),
            "prediction_note": (
                "ATTACK and BENIGN counts are stored ML predictions, "
                "not independently verified ground-truth labels."
            ),
            "traffic_note": (
                "Protocol and TCP flag totals are calculated from the "
                "selected recent stored traffic windows."
            ),
        },
        "prediction_summary": prediction_summary,
        "prediction_trend": prediction_trend,
        "traffic_trend": traffic_trend,
        "protocol_totals": protocol_totals,
        "flag_totals": flag_totals,
        "top_traffic_windows": top_traffic_windows,
    }


@app.get("/api/mitigation/summary")
def mitigation_summary():
    """Read-only mitigation counts and capture state."""
    counts = mitigation_fetch_one("""
        SELECT
            COUNT(*) AS total_sources,
            COALESCE(SUM(CASE WHEN active = 1 THEN 1 ELSE 0 END), 0) AS active_sources,
            COALESCE(SUM(CASE WHEN active = 1 AND action = 'WOULD_BLOCK' THEN 1 ELSE 0 END), 0) AS would_block_sources,
            COALESCE(SUM(CASE WHEN active = 1 AND action = 'MONITOR' THEN 1 ELSE 0 END), 0) AS monitoring_sources,
            COALESCE(SUM(CASE WHEN active = 1 AND action = 'ALLOWLISTED' THEN 1 ELSE 0 END), 0) AS allowlisted_sources,
            COALESCE(SUM(CASE WHEN active = 1 AND action IN ('PROTECTED_ADDRESS', 'SSH_PROTECTED') THEN 1 ELSE 0 END), 0) AS protected_sources
        FROM mitigation_current_sources
    """)
    event_count = mitigation_fetch_one(
        "SELECT COUNT(*) AS total_events FROM mitigation_events"
    )
    capture = get_capture_status_data()
    is_fw_enabled = fc.is_firewall_enabled()
    return {
        "status": "available",
        "mode": "ACTIVE_BLOCKING" if is_fw_enabled else "DRY_RUN",
        "firewall_blocking_enabled": is_fw_enabled,
        "source_counts": counts,
        "total_events": event_count["total_events"] if event_count else 0,
        "capture": capture,
        "note": (
            "Active firewall blocking is ENABLED on host firewall."
            if is_fw_enabled
            else "WOULD_BLOCK represents a proposed action only. This API operates in safe DRY-RUN simulation mode."
        ),
    }


@app.get("/api/mitigation/sources")
def mitigation_sources(
    limit: int = Query(default=200, ge=1, le=500),
    include_inactive: bool = Query(default=False),
):
    """Return persisted source decisions; no firewall or capture action is performed."""
    if include_inactive:
        rows = mitigation_fetch_all("""
            SELECT source_ip, action, scope, reasons_json, evidence_json,
                   dry_run, updated_at, updated_at_utc, active
            FROM mitigation_current_sources
            ORDER BY active DESC, updated_at DESC
            LIMIT ?
        """, (limit,))
    else:
        rows = mitigation_fetch_all("""
            SELECT source_ip, action, scope, reasons_json, evidence_json,
                   dry_run, updated_at, updated_at_utc, active
            FROM mitigation_current_sources
            WHERE active = 1
            ORDER BY updated_at DESC
            LIMIT ?
        """, (limit,))
    return {
        "count": len(rows),
        "include_inactive": include_inactive,
        "records": [normalize_mitigation_source(row) for row in rows],
    }


@app.get("/api/mitigation/events")
def mitigation_events(limit: int = Query(default=100, ge=1, le=500)):
    """Return recent mitigation events, newest first."""
    rows = mitigation_fetch_all("""
        SELECT id, source_ip, action, scope, reasons_json, evidence_json,
               dry_run, event_type, created_at, created_at_utc
        FROM mitigation_events
        ORDER BY id DESC
        LIMIT ?
    """, (limit,))
    records = [normalize_mitigation_event(row) for row in rows]
    return {"count": len(records), "records": records}


@app.get("/api/mitigation/capture-status")
def mitigation_capture_status():
    """Return capture status, downgrading stale RUNNING heartbeats to STALE."""
    return get_capture_status_data()


@app.get("/api/system/status")
def system_status():
    latest_traffic = fetch_one("""
        SELECT id, created_at
        FROM traffic_windows
        ORDER BY id DESC
        LIMIT 1
    """)
    latest_prediction = fetch_one("""
        SELECT id, created_at, combined_prediction
        FROM ml_prediction_windows
        ORDER BY id DESC
        LIMIT 1
    """)

    # Keep system status useful even before the mitigation database is created.
    mitigation_available = MITIGATION_DATABASE_PATH.exists()
    if mitigation_available:
        capture = get_capture_status_data()
        capture_status = capture["status"]
        mitigation_mode = "dry_run"
    else:
        capture = None
        capture_status = "unknown"
        mitigation_mode = "not_connected"

    return {
        "api_status": "online",
        "database_status": "connected",
        "capture_status": capture_status,
        "capture": capture,
        "capture_note": (
            capture["note"]
            if capture
            else "Mitigation database has not been created; capture status is unknown."
        ),
        "latest_traffic": latest_traffic,
        "latest_prediction": latest_prediction,
        "mitigation_mode": "active_blocking" if fc.is_firewall_enabled() else "dry_run",
        "firewall_blocking_enabled": fc.is_firewall_enabled(),
    }


# Mount compiled dashboard UI
dist_dir = PROJECT_ROOT / "dashboard" / "dist"
if dist_dir.exists():
    app.mount("/", StaticFiles(directory=str(dist_dir), html=True), name="frontend_app")
