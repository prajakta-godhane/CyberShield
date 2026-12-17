from flask import Flask, request, jsonify, session, g
import joblib
import pandas as pd
from pathlib import Path
import math
import mysql.connector
import os
import hmac
import json
import secrets
from functools import wraps
from dotenv import load_dotenv
from werkzeug.security import check_password_hash
from app.db import get_db_connection
from app.security import (
    agent_key_exists,
    authenticated_agent_key,
    digest_agent_key,
    enrollment_token_matches,
    rate_limit,
    require_agent_key,
    require_csrf,
    require_user,
    csrf_token,
)

BASE_DIR = Path(__file__).resolve().parent.parent

load_dotenv(BASE_DIR / ".env")
app = Flask(__name__)
if os.getenv("CYBERSHIELD_ENV", "development").lower() == "production" and not os.getenv("FLASK_SECRET_KEY"):
    raise RuntimeError("FLASK_SECRET_KEY must be configured in production")
app.secret_key = os.getenv("FLASK_SECRET_KEY") or secrets.token_hex(32)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=os.getenv("SESSION_COOKIE_SECURE", "false").lower() == "true",
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=60 * 60 * 8,
    MAX_CONTENT_LENGTH=8 * 1024 * 1024,
)
trusted_proxy_count = int(os.getenv("TRUSTED_PROXY_COUNT", "0"))
if trusted_proxy_count > 0:
    from werkzeug.middleware.proxy_fix import ProxyFix
    app.wsgi_app = ProxyFix(
        app.wsgi_app,
        x_for=trusted_proxy_count,
        x_proto=trusted_proxy_count,
        x_host=trusted_proxy_count,
    )
DEMO_MODE = os.getenv("CYBERSHIELD_DEMO_MODE", "false").lower() == "true"


# =====================================
# API KEY AUTHENTICATION
# =====================================


def require_admin(function):
    @wraps(function)
    @require_user
    def decorated(*args, **kwargs):
        if session.get("role") != "admin":
            return jsonify({"error": "Administrator role required"}), 403
        return function(*args, **kwargs)
    return decorated


@app.route("/auth/csrf", methods=["GET"])
def get_csrf_token():
    return jsonify({"csrf_token": csrf_token()})


@app.route("/auth/session", methods=["GET"])
def get_auth_session():
    if not session.get("user_id"):
        return jsonify({"authenticated": False}), 200
    return jsonify({"authenticated": True, "username": session.get("username"), "role": session.get("role")})


@app.route("/auth/login", methods=["POST"])
@rate_limit("login", 5, 60)
@require_csrf
def login():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Invalid JSON body"}), 400
    username = str(data.get("username") or "").strip()
    password = data.get("password")
    if not username or not isinstance(password, str) or len(password) > 1024:
        return jsonify({"error": "Invalid username or password"}), 401
    connection = None
    cursor = None
    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)
        cursor.execute("SELECT user_id, username, password_hash, role FROM app_users WHERE username = %s AND is_active = TRUE", (username,))
        user = cursor.fetchone()
        if not user or not check_password_hash(user["password_hash"], password):
            return jsonify({"error": "Invalid username or password"}), 401
        session.clear()
        session.permanent = True
        session["user_id"] = int(user["user_id"])
        session["username"] = user["username"]
        session["role"] = user["role"]
        csrf_token()
        return jsonify({"authenticated": True, "username": user["username"], "role": user["role"], "csrf_token": csrf_token()})
    except (mysql.connector.Error, RuntimeError):
        app.logger.exception("Dashboard login could not reach the database")
        return jsonify({"error": "Authentication service unavailable"}), 503
    finally:
        if cursor:
            cursor.close()
        if connection and connection.is_connected():
            connection.close()


@app.route("/auth/logout", methods=["POST"])
@require_user
@require_csrf
def logout():
    session.clear()
    return jsonify({"authenticated": False})


# =====================================
# LOAD CYBERSHIELD ML MODEL
# =====================================

MODEL_PATH = BASE_DIR / "models" / "cybershield_live_model_v1.joblib"
FEATURE_PROFILE_PATH = BASE_DIR / "models" / "unsw_nb15_live_feature_profile.json"

package = joblib.load(MODEL_PATH)

model = package["model"]
threshold = package["threshold"]

required_features = list(package.get("features") or model.feature_names_in_)
categorical_features = {"proto", "service", "state"}
FEATURE_PIPELINE_VERSION = "2.0.0"
try:
    with FEATURE_PROFILE_PATH.open(encoding="utf-8") as profile_stream:
        feature_profile = json.load(profile_stream)
except (OSError, json.JSONDecodeError):
    feature_profile = None


def assess_feature_domain(features):
    """Return input fields that were not present in the model's training domain."""
    if not isinstance(feature_profile, dict):
        return ["training_profile_unavailable"]
    expected = feature_profile.get("features", {})
    issues = []
    for name in required_features:
        spec = expected.get(name)
        if not spec:
            issues.append(name)
            continue
        value = features[name]
        if spec.get("type") == "categorical":
            allowed = set(spec.get("levels", []))
            if str(value).strip().lower() not in allowed:
                issues.append(name)
        else:
            try:
                number = float(value)
            except (TypeError, ValueError):
                issues.append(name)
                continue
            if not math.isfinite(number) or number < spec["min"] or number > spec["max"]:
                issues.append(name)
    return issues


def normalize_model_features(features):
    if not isinstance(features, dict):
        return None, "features must be a JSON object"

    missing = [name for name in required_features if name not in features]
    if missing:
        return None, {"error": "Missing required features", "missing_features": missing}

    normalized = {}
    for name in required_features:
        value = features[name]
        if value is None:
            return None, f"{name} cannot be null"
        if name in categorical_features:
            if not isinstance(value, str) or not value.strip():
                return None, f"{name} must be non-empty text"
            normalized[name] = value.strip()
            continue

        try:
            number = float(value)
        except (TypeError, ValueError):
            return None, f"{name} must be a valid finite number"
        if not math.isfinite(number):
            return None, f"{name} must be a valid finite number"
        normalized[name] = number

    return normalized, None


def make_prediction_records(feature_rows):
    frame = pd.DataFrame(feature_rows, columns=required_features)
    for name, categories in package.get("categorical_levels", {}).items():
        if name in frame.columns:
            frame[name] = pd.Categorical(
                frame[name].fillna("-").astype(str).str.strip().str.lower(),
                categories=categories,
            )
    probabilities = model.predict_proba(frame)[:, 1]
    return [float(value) for value in probabilities]


# =====================================
# HOME ENDPOINT
# =====================================


@app.route("/", methods=["GET"])
def home():

    return jsonify({"message": "Welcome to CyberShield API", "status": "Running"})


# =====================================
# HEALTH CHECK
# =====================================


@app.route("/health", methods=["GET"])
def health():
    database_status = "available"
    sensor_status = "offline"
    last_capture_at = None
    connection = None
    cursor = None
    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)
        cursor.execute("""
            SELECT MAX(captured_at) AS last_capture_at,
                   MAX(captured_at) >= NOW() - INTERVAL 180 SECOND AS capture_recent
            FROM network_flows
        """)
        capture = cursor.fetchone()
        if capture and capture["last_capture_at"]:
            last_capture_at = capture["last_capture_at"].isoformat()
            sensor_status = "online" if capture["capture_recent"] else "offline"
    except (mysql.connector.Error, RuntimeError):
        database_status = "unavailable"
        app.logger.exception("Health check could not reach MySQL")
    finally:
        if cursor:
            cursor.close()
        if connection and connection.is_connected():
            connection.close()

    if DEMO_MODE:
        sensor_status = "demo"

    return jsonify({
        "status": "healthy",
        "database_status": database_status,
        "sensor_status": sensor_status,
        "last_capture_at": last_capture_at,
        "model": package["model_name"],
        "version": package["model_version"],
        "feature_count": len(required_features),
        "live_inference_ready": True,
        "feature_profile_loaded": isinstance(feature_profile, dict),
        "demo_mode": DEMO_MODE,
        "live_accuracy_measured": False,
        "production_readiness": "blocked_pending_labeled_local_validation",
    })


# =====================================
# AGENT REGISTRATION
# =====================================


@app.route("/register", methods=["POST"])
@rate_limit("agent-enrollment", 10, 60)
def register_agent():

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({"error": "Invalid JSON"}), 400

    if DEMO_MODE:
        return jsonify({"error": "Agent enrollment is disabled in demo mode"}), 403

    supplied_agent_key = request.headers.get("X-Agent-Key", "")
    already_enrolled = authenticated_agent_key(data.get("agent_id"), supplied_agent_key)
    if already_enrolled is None:
        return jsonify({"error": "Authentication service unavailable"}), 503
    if not already_enrolled and not enrollment_token_matches(
        request.headers.get("X-Enrollment-Token", "")
    ):
        return jsonify({"error": "Valid enrollment token required for a new agent"}), 401
    if not already_enrolled:
        has_existing_key = agent_key_exists(data.get("agent_id"))
        if has_existing_key is None:
            return jsonify({"error": "Authentication service unavailable"}), 503
        if has_existing_key:
            return jsonify({"error": "Agent already has a credential; an administrator must rotate it"}), 409
    new_agent_key = secrets.token_urlsafe(48) if not already_enrolled else None

    required_fields = ["agent_id", "hostname", "ip_address", "operating_system"]

    missing = [
        field
        for field in required_fields
        if not isinstance(data.get(field), str) or not data[field].strip()
    ]

    if missing:
        return (
            jsonify(
                {"error": "Missing or invalid agent information", "fields": missing}
            ),
            400,
        )

    connection = None
    cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor()

        query = """
            INSERT INTO agents
            (agent_id, hostname, ip_address, operating_system, status)
            VALUES (%s, %s, %s, %s, 'Active')
            ON DUPLICATE KEY UPDATE
                hostname = VALUES(hostname),
                ip_address = VALUES(ip_address),
                operating_system = VALUES(operating_system),
                status = 'Active',
                last_seen = CURRENT_TIMESTAMP
        """

        values = (
            data["agent_id"],
            data["hostname"],
            data["ip_address"],
            data["operating_system"],
        )

        cursor.execute(query, values)
        if new_agent_key:
            cursor.execute(
                """INSERT INTO agent_api_keys (agent_id, key_hash, revoked_at)
                   VALUES (%s, %s, NULL)
                   ON DUPLICATE KEY UPDATE key_hash = VALUES(key_hash),
                     created_at = CURRENT_TIMESTAMP, revoked_at = NULL""",
                (data["agent_id"], digest_agent_key(new_agent_key)),
            )
        connection.commit()

        return (
            jsonify(
                {
                    "message": "Agent registered successfully",
                    "agent_id": data["agent_id"],
                    "status": "Active",
                    **({"agent_key": new_agent_key} if new_agent_key else {}),
                }
            ),
            201,
        )

    except (mysql.connector.Error, RuntimeError):

        if connection and connection.is_connected():
            connection.rollback()

        app.logger.exception("Agent registration failed")

        return jsonify({"error": "Database operation failed"}), 500

    finally:
        if cursor:
            cursor.close()

        if connection and connection.is_connected():
            connection.close()


# =====================================
# VIEW REGISTERED AGENTS
# =====================================


@app.route("/agents", methods=["GET"])
@require_user
def get_agents():

    connection = None
    cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        cursor.execute("""
            SELECT
                a.agent_id,
                a.hostname,
                a.ip_address,
                a.operating_system,
                CASE WHEN MAX(nf.captured_at) >= NOW() - INTERVAL 180 SECOND
                     THEN 'Online' ELSE 'Offline' END AS status,
                a.registered_at,
                COALESCE(MAX(nf.captured_at), a.last_seen) AS last_seen,
                MAX(nf.captured_at) AS last_capture_at
            FROM agents a
            LEFT JOIN network_flows nf ON nf.agent_id = a.agent_id
            GROUP BY a.agent_id, a.hostname, a.ip_address, a.operating_system,
                     a.registered_at, a.last_seen
            ORDER BY a.registered_at DESC
        """)

        agents = cursor.fetchall()

        for agent in agents:
            for field in ["registered_at", "last_seen", "last_capture_at"]:
                if agent[field]:
                    agent[field] = agent[field].isoformat()

        return jsonify({"total_agents": len(agents), "agents": agents})

    except (mysql.connector.Error, RuntimeError):

        app.logger.exception("Unable to retrieve agents")

        return jsonify({"error": "Database operation failed"}), 500

    finally:
        if cursor:
            cursor.close()

        if connection and connection.is_connected():
            connection.close()


@app.route("/agents/<agent_id>/key", methods=["POST"])
@require_admin
@require_csrf
def rotate_agent_key(agent_id):
    if DEMO_MODE:
        return jsonify({"error": "Agent keys are disabled in demo mode"}), 403
    new_key = secrets.token_urlsafe(48)
    connection = None
    cursor = None
    try:
        connection = get_db_connection()
        cursor = connection.cursor()
        cursor.execute("SELECT agent_id FROM agents WHERE agent_id = %s", (agent_id,))
        if cursor.fetchone() is None:
            return jsonify({"error": "Agent not found"}), 404
        cursor.execute(
            """INSERT INTO agent_api_keys (agent_id, key_hash, revoked_at)
               VALUES (%s, %s, NULL)
               ON DUPLICATE KEY UPDATE key_hash = VALUES(key_hash),
                 created_at = CURRENT_TIMESTAMP, revoked_at = NULL""",
            (agent_id, digest_agent_key(new_key)),
        )
        connection.commit()
        return jsonify({"agent_id": agent_id, "agent_key": new_key}), 200
    except (mysql.connector.Error, RuntimeError):
        if connection and connection.is_connected():
            connection.rollback()
        app.logger.exception("Agent key rotation failed")
        return jsonify({"error": "Unable to rotate agent key"}), 500
    finally:
        if cursor:
            cursor.close()
        if connection and connection.is_connected():
            connection.close()


# =====================================
# ML PREDICTION AND ALERT STORAGE
# =====================================


@app.route("/predict", methods=["POST"])
@require_user
@require_csrf
def predict():

    if DEMO_MODE:
        return jsonify({"error": "Prediction writes are disabled in demo mode"}), 403
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Invalid JSON request"}), 400
    features, validation_error = normalize_model_features(data.get("features"))
    if validation_error:
        if isinstance(validation_error, dict):
            return jsonify(validation_error), 400
        return jsonify({"error": validation_error}), 400

    out_of_domain = assess_feature_domain(features)
    if out_of_domain:
        return jsonify({
            "error": "Model input is outside its UNSW-NB15 training domain",
            "requires_review": True,
            "out_of_domain_features": out_of_domain,
        }), 422

    try:
        probability = make_prediction_records([features])[0]
    except Exception:
        app.logger.exception("Model prediction failed")
        return jsonify({"error": "Model prediction failed"}), 500
    prediction = int(probability >= threshold)
    result = "Attack" if prediction == 1 else "Normal"
    alert_saved = False
    alert_id = None

    if prediction == 1:
        connection = None
        cursor = None
        try:
            connection = get_db_connection()
            cursor = connection.cursor()
            provenance = data.get("provenance")
            if not isinstance(provenance, dict):
                provenance = {}
            provenance = {
                **provenance,
                "agent_id": data.get("agent_id"),
                "model_name": package["model_name"],
                "model_version": package["model_version"],
            }
            cursor.execute(
                """
                INSERT INTO security_alerts
                (agent_id, prediction, probability, threshold_value, details)
                VALUES (%s, %s, %s, %s, %s)
            """,
                (
                    data.get("agent_id") or None,
                    result,
                    probability,
                    threshold,
                    json.dumps(
                        {"features": features, "provenance": provenance},
                        allow_nan=False,
                    ),
                ),
            )
            alert_id = int(cursor.lastrowid)
            connection.commit()
            alert_saved = True
        except (mysql.connector.Error, RuntimeError, ValueError, TypeError):
            if connection and connection.is_connected():
                connection.rollback()
            app.logger.exception("Failed to save security alert")
            return jsonify({"error": "Prediction generated, but alert could not be saved"}), 500
        finally:
            if cursor:
                cursor.close()
            if connection and connection.is_connected():
                connection.close()

    return jsonify(
        {
            "prediction": prediction,
            "result": result,
            "attack_probability": round(probability, 4),
            "threshold": threshold,
            "alert_saved": alert_saved,
            "alert_id": alert_id,
            "model": package["model_name"],
            "model_version": package["model_version"],
        }
    )


# =====================================
# VIEW SECURITY ALERTS
# =====================================


@app.route("/alerts", methods=["GET"])
@require_user
def get_alerts():

    connection = None
    cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        cursor.execute("""
            SELECT
                alert_id,
                agent_id,
                prediction,
                probability,
                threshold_value,
                details,
                created_at
            FROM security_alerts
            ORDER BY created_at DESC
            LIMIT 100
        """)

        alerts = cursor.fetchall()

        cursor.execute("""
            SELECT
                COUNT(*) AS total_alerts,
                COALESCE(SUM(prediction = 'Attack'), 0) AS attack_alerts,
                COALESCE(SUM(prediction = 'Normal'), 0) AS normal_alerts,
                COALESCE(SUM(
                    JSON_VALID(details) AND
                    JSON_EXTRACT(details, '$.provenance.capture_id') IS NOT NULL
                ), 0) AS live_alerts,
                COALESCE(SUM(
                    nf.flow_id IS NULL OR
                    JSON_EXTRACT(nf.flow_data, '$.model_prediction') IS NULL
                ), 0) AS alerts_without_flow_outcome
            FROM security_alerts sa
            LEFT JOIN network_flows nf ON nf.flow_id = CAST(
                JSON_UNQUOTE(JSON_EXTRACT(
                    IF(JSON_VALID(sa.details), sa.details, '{}'),
                    '$.provenance.source_flow_id'
                )) AS UNSIGNED
            )
        """)
        counts = cursor.fetchone()

        for alert in alerts:
            if alert["created_at"]:
                alert["created_at"] = alert["created_at"].isoformat()
            details = alert.get("details")
            if isinstance(details, str):
                try:
                    alert["details"] = json.loads(details)
                except json.JSONDecodeError:
                    alert["details"] = {}
            elif not isinstance(details, dict):
                alert["details"] = {}
            provenance = alert["details"].get("provenance", {})
            alert["event_source"] = (
                "live_capture" if provenance.get("capture_id") else "historical_or_unlinked"
            )

        return jsonify({
            "total_alerts": int(counts["total_alerts"]),
            "attack_alerts": int(counts["attack_alerts"]),
            "normal_alerts": int(counts["normal_alerts"]),
            "live_alerts": int(counts["live_alerts"]),
            "alerts_without_flow_outcome": int(counts["alerts_without_flow_outcome"]),
            "returned_alerts": len(alerts),
            "alerts": alerts,
        })

    except (mysql.connector.Error, RuntimeError):

        app.logger.exception("Unable to retrieve alerts")

        return jsonify({"error": "Database operation failed"}), 500

    finally:
        if cursor:
            cursor.close()

        if connection and connection.is_connected():
            connection.close()


@app.route("/analytics/alerts-by-device", methods=["GET"])
@require_user
def alerts_by_device():
    connection = None
    cursor = None
    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)
        cursor.execute("""
            SELECT
                COALESCE(a.hostname, 'Unknown device') AS device,
                COUNT(*) AS alerts
            FROM security_alerts sa
            LEFT JOIN agents a ON a.agent_id = sa.agent_id
            WHERE JSON_VALID(sa.details)
              AND JSON_EXTRACT(sa.details, '$.provenance.capture_id') IS NOT NULL
            GROUP BY sa.agent_id, a.hostname
            ORDER BY alerts DESC, device ASC
        """)
        devices = [{"device": row["device"], "alerts": int(row["alerts"])} for row in cursor.fetchall()]
        return jsonify({"devices": devices, "live_alerts": sum(item["alerts"] for item in devices)})
    except (mysql.connector.Error, RuntimeError):
        app.logger.exception("Alert analytics query failed")
        return jsonify({"error": "Database operation failed"}), 500
    finally:
        if cursor:
            cursor.close()
        if connection and connection.is_connected():
            connection.close()


@app.route("/network-activity", methods=["GET"])
@require_user
def get_network_activity():
    try:
        flow_file = (
            Path(__file__).resolve().parent.parent / "data" / "live_flows_v7_14.csv"
        )

        if not flow_file.exists():
            return jsonify({"error": "Network flow CSV not found"}), 404

        df = pd.read_csv(flow_file)

        columns = [
            "session_id",
            "protocol",
            "source_ip",
            "source_port",
            "destination_ip",
            "destination_port",
            "session_start_reason",
            "session_end_reason",
            "direction_confirmed",
            "fwd_packets",
            "bwd_packets",
            "total_packets",
            "fwd_bytes",
            "bwd_bytes",
            "total_bytes",
            "duration",
            "packet_length_mean",
            "packets_per_second",
            "bytes_per_second",
            "syn_retransmissions",
            "fwd_tcp_retransmissions",
            "bwd_tcp_retransmissions",
            "handshake_complete",
            "connection_status",
            "capture_status",
        ]

        available_columns = [column for column in columns if column in df.columns]

        flows = json.loads(df[available_columns].to_json(orient="records"))

        protocol_counts = (
            df["protocol"].value_counts().to_dict() if "protocol" in df.columns else {}
        )

        return jsonify(
            {
                "total_flows": len(df),
                "total_packets": int(df["total_packets"].sum()),
                "total_bytes": int(df["total_bytes"].sum()),
                "protocol_counts": protocol_counts,
                "flows": flows,
            }
        )

    except Exception:
        app.logger.exception("Unable to read saved network activity")
        return jsonify({"error": "Unable to read saved network activity"}), 500


# ============================================================
# NETWORK FLOW INGESTION
# ============================================================

@app.route("/network-flows", methods=["POST"])
@rate_limit("agent-upload", 120, 60)
@require_agent_key
def receive_network_flows():
    connection = None
    cursor = None
    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({"error": "Invalid JSON body"}), 400

    if DEMO_MODE:
        return jsonify({"error": "Live telemetry uploads are disabled in demo mode"}), 403

    agent_id = data.get("agent_id")
    if agent_id != g.agent_id:
        return jsonify({"error": "Agent credential does not match agent_id"}), 403
    flows = data.get("flows")
    if not isinstance(agent_id, str) or not agent_id.strip():
        return jsonify({"error": "agent_id is required"}), 400
    if not isinstance(flows, list):
        return jsonify({"error": "flows must be a list"}), 400
    if len(flows) > 1000:
        return jsonify({"error": "Maximum 1000 flows per request"}), 400
    if any(not isinstance(flow, dict) for flow in flows):
        return jsonify({"error": "Every flow must be an object"}), 400

    capture_id = data.get("capture_id")
    if not isinstance(capture_id, str) or not capture_id.strip():
        capture_id = next(
            (flow.get("capture_id") for flow in flows
             if isinstance(flow.get("capture_id"), str) and flow["capture_id"].strip()),
            None,
        )

    normalized_features = []
    scored_indexes = []
    needs_review_by_index = {}
    for index, flow in enumerate(flows):
        raw_features = flow.get("model_features")
        if raw_features is None:
            normalized_features.append(None)
            continue
        features, validation_error = normalize_model_features(raw_features)
        if validation_error:
            detail = validation_error if isinstance(validation_error, dict) else {"error": validation_error}
            return jsonify({"flow_index": index, **detail}), 400
        if not capture_id or flow.get("session_id") is None:
            return jsonify({
                "error": "capture_id and session_id are required for model-scored flows",
                "flow_index": index,
            }), 400
        normalized_features.append(features)
        domain_issues = assess_feature_domain(features)
        if domain_issues:
            needs_review_by_index[index] = domain_issues
        else:
            scored_indexes.append(index)

    probabilities = []
    if scored_indexes:
        try:
            probabilities = make_prediction_records(
                [normalized_features[index] for index in scored_indexes]
            )
        except Exception:
            app.logger.exception("Live flow batch prediction failed")
            return jsonify({"error": "Live flow prediction failed"}), 500

    prediction_by_index = {}
    for position, flow_index in enumerate(scored_indexes):
        probability = float(probabilities[position])
        prediction_by_index[flow_index] = {
            "prediction": "Attack" if probability >= threshold else "Normal",
            "attack_probability": round(probability, 6),
            "threshold": threshold,
        }

    insert_query = """
        INSERT INTO network_flows (
            agent_id, session_id, protocol, source_ip, source_port,
            destination_ip, destination_port, total_packets, total_bytes,
            duration, connection_status, capture_status, direction_confirmed,
            flow_data
        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
    """
    stored_ids = []
    try:
        connection = get_db_connection()
        cursor = connection.cursor()
        cursor.execute("SELECT agent_id FROM agents WHERE agent_id = %s", (agent_id,))
        if cursor.fetchone() is None:
            return jsonify({"error": "Agent is not registered"}), 404

        for flow_index, flow in enumerate(flows):
            flow_to_store = dict(flow)
            if capture_id and not flow_to_store.get("capture_id"):
                flow_to_store["capture_id"] = capture_id
            outcome = prediction_by_index.get(flow_index)
            if outcome:
                flow_to_store.update({
                    "model_prediction": outcome["prediction"],
                    "attack_probability": outcome["attack_probability"],
                    "model_threshold": outcome["threshold"],
                    "model_name": package["model_name"],
                    "model_version": package["model_version"],
                })
            elif flow_index in needs_review_by_index:
                fields = needs_review_by_index[flow_index]
                flow_to_store.update({
                    "inference_status": "needs_review",
                    "inference_reason": "Input contains features outside the model training range",
                    "model_input_drift": fields,
                    "model_feature_profile_version": feature_profile.get("profile_version")
                    if feature_profile else None,
                })
            flow_json = json.dumps(flow_to_store, allow_nan=False)
            cursor.execute(
                insert_query,
                (
                    agent_id,
                    flow.get("session_id"),
                    flow.get("protocol"),
                    flow.get("source_ip"),
                    flow.get("source_port"),
                    flow.get("destination_ip"),
                    flow.get("destination_port"),
                    flow.get("total_packets", 0),
                    flow.get("total_bytes", 0),
                    flow.get("duration", 0),
                    flow.get("connection_status"),
                    flow.get("capture_status"),
                    bool(flow.get("direction_confirmed", False)),
                    flow_json,
                ),
            )
            stored_ids.append(int(cursor.lastrowid))

        cursor.execute(
            "UPDATE agents SET last_seen = CURRENT_TIMESTAMP, status = 'Active' WHERE agent_id = %s",
            (agent_id,),
        )

        predictions = []
        alerts_created = 0
        for position, flow_index in enumerate(scored_indexes):
            probability = probabilities[position]
            prediction = int(probability >= threshold)
            result = "Attack" if prediction else "Normal"
            item = {
                "flow_id": stored_ids[flow_index],
                "session_id": flows[flow_index].get("session_id"),
                "prediction": result,
                "attack_probability": round(probability, 4),
                "threshold": threshold,
                "alert_saved": False,
            }
            if prediction:
                provenance = {
                    "source_flow_id": stored_ids[flow_index],
                    "session_id": flows[flow_index].get("session_id"),
                    "capture_id": flows[flow_index].get("capture_id") or capture_id,
                    "captured_at_epoch": flows[flow_index].get("captured_at_epoch"),
                    "source_tool": flows[flow_index].get("source_tool", "Argus + Zeek"),
                    "agent_id": agent_id,
                    "model_name": package["model_name"],
                    "model_version": package["model_version"],
                }
                cursor.execute(
                    """
                    INSERT INTO security_alerts
                    (agent_id, prediction, probability, threshold_value, details)
                    VALUES (%s, %s, %s, %s, %s)
                    """,
                    (
                        agent_id,
                        result,
                        probability,
                        threshold,
                        json.dumps(
                            {
                                "features": normalized_features[flow_index],
                                "provenance": provenance,
                            },
                            allow_nan=False,
                        ),
                    ),
                )
                item["alert_saved"] = True
                item["alert_id"] = int(cursor.lastrowid)
                alerts_created += 1
            predictions.append(item)

        connection.commit()
        return jsonify({
            "message": "Network flows stored successfully",
            "agent_id": agent_id,
            "capture_id": capture_id,
            "received_flows": len(flows),
            "stored_flows": len(stored_ids),
            "scored_flows": len(scored_indexes),
            "unscored_flows": len(flows) - len(scored_indexes) - len(needs_review_by_index),
            "needs_review_flows": len(needs_review_by_index),
            "alerts_created": alerts_created,
            "needs_review": [
                {
                    "flow_id": stored_ids[index],
                    "session_id": flows[index].get("session_id"),
                    "out_of_domain_features": features,
                }
                for index, features in needs_review_by_index.items()
            ],
            "predictions": predictions,
        }), 201

    except (ValueError, TypeError):
        if connection and connection.is_connected():
            connection.rollback()
        return jsonify({"error": "Invalid flow data"}), 400
    except (mysql.connector.Error, RuntimeError):
        if connection and connection.is_connected():
            connection.rollback()
        app.logger.exception("Network flow ingestion or scoring failed")
        return jsonify({"error": "Database operation failed"}), 500
    finally:
        if cursor:
            cursor.close()
        if connection and connection.is_connected():
            connection.close()


# ============================================================
# RETRIEVE NETWORK FLOWS
# ============================================================

@app.route("/network-flows", methods=["GET"])
@require_user
def get_network_flows():

    connection = None
    cursor = None

    try:
        agent_id = request.args.get("agent_id")

        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        where_clause = " WHERE agent_id = %s" if agent_id else ""
        params = (agent_id,) if agent_id else ()

        cursor.execute(
            """
            SELECT
                COUNT(*) AS total_flows,
                COALESCE(SUM(total_packets), 0) AS total_packets,
                COALESCE(SUM(total_bytes), 0) AS total_bytes
            FROM network_flows
            """ + where_clause,
            params,
        )
        summary = cursor.fetchone()

        cursor.execute(
            """
            SELECT COALESCE(protocol, 'Unknown') AS protocol, COUNT(*) AS count
            FROM network_flows
            """ + where_clause + " GROUP BY protocol",
            params,
        )
        protocol_counts = {
            row["protocol"]: int(row["count"])
            for row in cursor.fetchall()
        }

        cursor.execute(
            """
            SELECT
                COUNT(CASE WHEN outcome IS NOT NULL THEN 1 END) AS scored_flows,
                COALESCE(SUM(outcome = 'Attack'), 0) AS attack_predictions,
                COALESCE(SUM(outcome = 'Normal'), 0) AS normal_predictions,
                COALESCE(SUM(inference_status = 'needs_review'), 0) AS needs_review_flows
            FROM (
                SELECT JSON_UNQUOTE(JSON_EXTRACT(
                    IF(JSON_VALID(flow_data), flow_data, '{}'),
                    '$.model_prediction'
                )) AS outcome,
                JSON_UNQUOTE(JSON_EXTRACT(
                    IF(JSON_VALID(flow_data), flow_data, '{}'),
                    '$.inference_status'
                )) AS inference_status
                FROM network_flows
            """ + where_clause + " ) AS flow_outcomes",
            params,
        )
        prediction_row = cursor.fetchone()
        prediction_summary = {
            "scored_flows": int(prediction_row["scored_flows"]),
            "attack_predictions": int(prediction_row["attack_predictions"]),
            "normal_predictions": int(prediction_row["normal_predictions"]),
            "needs_review_flows": int(prediction_row["needs_review_flows"]),
        }

        query = """
            SELECT
                nf.flow_id,
                nf.agent_id,
                a.hostname,
                nf.session_id,
                nf.protocol,
                nf.source_ip,
                nf.source_port,
                nf.destination_ip,
                nf.destination_port,
                nf.total_packets,
                nf.total_bytes,
                nf.duration,
                nf.connection_status,
                nf.capture_status,
                nf.direction_confirmed,
                nf.flow_data,
                nf.captured_at
            FROM network_flows nf
            LEFT JOIN agents a
                ON nf.agent_id = a.agent_id
        """

        if agent_id:
            query += " WHERE nf.agent_id = %s"
            cursor.execute(
                query + " ORDER BY nf.captured_at DESC, nf.flow_id DESC LIMIT 100",
                (agent_id,)
            )
        else:
            cursor.execute(
                query + " ORDER BY nf.captured_at DESC, nf.flow_id DESC LIMIT 100"
            )

        flows = cursor.fetchall()

        for flow in flows:
            if flow["captured_at"]:
                flow["captured_at"] = flow["captured_at"].isoformat()
            flow_data = flow.get("flow_data")
            if isinstance(flow_data, str):
                try:
                    flow_data = json.loads(flow_data)
                except json.JSONDecodeError:
                    flow_data = {}
            if not isinstance(flow_data, dict):
                flow_data = {}
            flow["capture_id"] = flow_data.get("capture_id")
            flow["source_tool"] = flow_data.get("source_tool")
            flow["inference_status"] = flow_data.get("inference_status", "legacy")
            flow["inference_reason"] = flow_data.get("inference_reason", "")
            flow["captured_at_epoch"] = flow_data.get("captured_at_epoch")
            flow["model_prediction"] = flow_data.get("model_prediction")
            flow["attack_probability"] = flow_data.get("attack_probability")
            flow["model_threshold"] = flow_data.get("model_threshold")
            flow["model_name"] = flow_data.get("model_name")
            flow["model_version"] = flow_data.get("model_version")
            flow["feature_pipeline_version"] = flow_data.get("feature_pipeline_version")
            flow["model_input_drift"] = flow_data.get("model_input_drift", [])
            flow["flow_data"] = None

        return jsonify({
            "total_flows": int(summary["total_flows"]),
            "total_packets": int(summary["total_packets"]),
            "total_bytes": int(summary["total_bytes"]),
            "protocol_counts": protocol_counts,
            "prediction_summary": prediction_summary,
            "returned_flows": len(flows),
            "flows": flows
        })

    except (mysql.connector.Error, RuntimeError):
        app.logger.exception("Network flow retrieval failed")

        return jsonify({
            "error": "Unable to retrieve network flows"
        }), 500

    finally:
        if cursor:
            cursor.close()

        if connection and connection.is_connected():
            connection.close()


def wilson_interval(successes, total, z=1.96):
    if total <= 0:
        return None
    rate = successes / total
    z2 = z * z
    denominator = 1 + z2 / total
    center = (rate + z2 / (2 * total)) / denominator
    margin = z * math.sqrt((rate * (1 - rate) + z2 / (4 * total)) / total) / denominator
    return [max(0.0, center - margin), min(1.0, center + margin)]


@app.route("/flow-reviews", methods=["POST"])
@require_user
@require_csrf
def create_flow_review():
    if DEMO_MODE:
        return jsonify({"error": "Flow review writes are disabled in demo mode"}), 403
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Invalid JSON body"}), 400
    try:
        flow_id = int(data.get("flow_id"))
    except (TypeError, ValueError):
        return jsonify({"error": "flow_id must be a positive integer"}), 400
    if flow_id <= 0:
        return jsonify({"error": "flow_id must be a positive integer"}), 400

    verdict = str(data.get("verdict") or "").strip().lower()
    if verdict not in {"benign", "malicious", "inconclusive"}:
        return jsonify({"error": "verdict must be benign, malicious, or inconclusive"}), 400
    reviewer = str(data.get("reviewer") or "").strip()
    if len(reviewer) < 2 or len(reviewer) > 128:
        return jsonify({"error": "reviewer must contain 2 to 128 characters"}), 400
    notes = str(data.get("notes") or "").strip()
    if len(notes) > 2000:
        return jsonify({"error": "notes must be 2000 characters or fewer"}), 400

    connection = None
    cursor = None
    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)
        cursor.execute("SELECT flow_data FROM network_flows WHERE flow_id = %s", (flow_id,))
        row = cursor.fetchone()
        if row is None:
            return jsonify({"error": "Flow not found"}), 404
        flow_data = row.get("flow_data")
        if isinstance(flow_data, str):
            try:
                flow_data = json.loads(flow_data)
            except json.JSONDecodeError:
                flow_data = {}
        if not isinstance(flow_data, dict):
            flow_data = {}
        cursor.execute(
            """
            INSERT INTO flow_reviews (
                flow_id, verdict, reviewer, notes, model_prediction,
                attack_probability, model_threshold, model_name, model_version,
                feature_pipeline_version, capture_id
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (
                flow_id,
                verdict,
                reviewer,
                notes or None,
                flow_data.get("model_prediction"),
                flow_data.get("attack_probability"),
                flow_data.get("model_threshold"),
                flow_data.get("model_name"),
                flow_data.get("model_version"),
                flow_data.get("feature_pipeline_version"),
                flow_data.get("capture_id"),
            ),
        )
        review_id = int(cursor.lastrowid)
        connection.commit()
        included = (
            verdict != "inconclusive"
            and flow_data.get("model_prediction") in {"Attack", "Normal"}
            and flow_data.get("model_version") == package.get("model_version")
            and flow_data.get("feature_pipeline_version") == FEATURE_PIPELINE_VERSION
        )
        return jsonify({
            "review_id": review_id,
            "flow_id": flow_id,
            "verdict": verdict,
            "included_in_current_model_metrics": included,
        }), 201
    except (mysql.connector.Error, RuntimeError):
        if connection and connection.is_connected():
            connection.rollback()
        app.logger.exception("Unable to save flow review")
        return jsonify({"error": "Unable to save flow review"}), 500
    finally:
        if cursor:
            cursor.close()
        if connection and connection.is_connected():
            connection.close()


@app.route("/model-validation", methods=["GET"])
@require_user
def get_model_validation():
    connection = None
    cursor = None
    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)
        cursor.execute("""
            SELECT fr.review_id, fr.flow_id, fr.verdict, fr.reviewer, fr.notes,
                   fr.model_prediction, fr.attack_probability, fr.model_threshold,
                   fr.model_name, fr.model_version, fr.feature_pipeline_version,
                   fr.created_at
            FROM flow_reviews fr
            JOIN (
                SELECT flow_id, MAX(review_id) AS review_id
                FROM flow_reviews
                GROUP BY flow_id
            ) latest ON latest.review_id = fr.review_id
            ORDER BY fr.created_at DESC
        """)
        reviews = cursor.fetchall()
        confusion = {"true_positive": 0, "false_positive": 0, "true_negative": 0, "false_negative": 0}
        verdict_counts = {"benign": 0, "malicious": 0, "inconclusive": 0}
        current_model_reviews = []
        for review in reviews:
            verdict_counts[review["verdict"]] = verdict_counts.get(review["verdict"], 0) + 1
            if (
                review["verdict"] not in {"benign", "malicious"}
                or review["model_prediction"] not in {"Attack", "Normal"}
                or review["model_version"] != package.get("model_version")
                or review["feature_pipeline_version"] != FEATURE_PIPELINE_VERSION
            ):
                continue
            current_model_reviews.append(review)
            truth_attack = review["verdict"] == "malicious"
            predicted_attack = review["model_prediction"] == "Attack"
            if truth_attack and predicted_attack:
                confusion["true_positive"] += 1
            elif truth_attack:
                confusion["false_negative"] += 1
            elif predicted_attack:
                confusion["false_positive"] += 1
            else:
                confusion["true_negative"] += 1

        benign_n = confusion["false_positive"] + confusion["true_negative"]
        malicious_n = confusion["true_positive"] + confusion["false_negative"]
        total_labeled = benign_n + malicious_n
        predicted_positive = confusion["true_positive"] + confusion["false_positive"]
        correct = confusion["true_positive"] + confusion["true_negative"]
        accuracy = correct / total_labeled if total_labeled else None
        fpr = confusion["false_positive"] / benign_n if benign_n else None
        recall = confusion["true_positive"] / malicious_n if malicious_n else None
        precision = confusion["true_positive"] / predicted_positive if predicted_positive else None
        fpr_interval = wilson_interval(confusion["false_positive"], benign_n)
        recall_interval = wilson_interval(confusion["true_positive"], malicious_n)
        enough_labels = benign_n >= 1000 and malicious_n >= 100
        gate_passed = bool(
            enough_labels
            and fpr_interval and fpr_interval[1] <= 0.02
            and recall_interval and recall_interval[0] >= 0.90
        )
        return jsonify({
            "model_name": package.get("model_name"),
            "model_version": package.get("model_version"),
            "feature_pipeline_version": FEATURE_PIPELINE_VERSION,
            "live_accuracy_measured": len(current_model_reviews) > 0,
            "production_ready": False,
            "gate_status": "local_metrics_passed_holdout_required" if gate_passed else "collecting_independent_labels",
            "reviewed_flows": len(reviews),
            "current_model_reviewed_flows": len(current_model_reviews),
            "verdict_counts": verdict_counts,
            "confusion_matrix": confusion,
            "benign_samples": benign_n,
            "malicious_samples": malicious_n,
            "accuracy": accuracy,
            "accuracy_95_ci": wilson_interval(correct, total_labeled),
            "false_positive_rate": fpr,
            "false_positive_rate_95_ci": fpr_interval,
            "recall": recall,
            "recall_95_ci": recall_interval,
            "precision": precision,
            "minimum_samples": {"benign": 1000, "malicious": 100},
            "acceptance_targets": {"false_positive_rate_upper_95_ci": 0.02, "recall_lower_95_ci": 0.90},
            "recent_reviews": [
                {
                    "review_id": int(item["review_id"]),
                    "flow_id": int(item["flow_id"]),
                    "verdict": item["verdict"],
                    "reviewer": item["reviewer"],
                    "model_prediction": item["model_prediction"],
                    "model_version": item["model_version"],
                    "feature_pipeline_version": item["feature_pipeline_version"],
                    "created_at": item["created_at"].isoformat() if item["created_at"] else None,
                }
                for item in reviews[:50]
            ],
        })
    except (mysql.connector.Error, RuntimeError):
        app.logger.exception("Unable to retrieve model validation metrics")
        return jsonify({"error": "Unable to retrieve model validation metrics"}), 500
    finally:
        if cursor:
            cursor.close()
        if connection and connection.is_connected():
            connection.close()

# =====================================
# RUN FLASK SERVER
# =====================================

if __name__ == "__main__":

    app.run(host="0.0.0.0", port=5000, debug=False)
