"""Session, per-agent key, CSRF, and database-backed rate-limit helpers."""

from functools import wraps
import hashlib
import hmac
import os
import time

import mysql.connector
from flask import current_app, g, jsonify, request, session

from app.db import get_db_connection


def digest_agent_key(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def require_user(function):
    @wraps(function)
    def decorated(*args, **kwargs):
        if not session.get("user_id"):
            return jsonify({"error": "Authentication required"}), 401
        return function(*args, **kwargs)
    return decorated


def authenticated_agent_key(agent_id, provided_key):
    if not isinstance(agent_id, str) or not agent_id or not isinstance(provided_key, str) or not provided_key:
        return False
    connection = None
    cursor = None
    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)
        cursor.execute(
            "SELECT key_hash FROM agent_api_keys WHERE agent_id = %s AND revoked_at IS NULL",
            (agent_id,),
        )
        row = cursor.fetchone()
        return bool(row and hmac.compare_digest(row["key_hash"], digest_agent_key(provided_key)))
    except (mysql.connector.Error, RuntimeError):
        current_app.logger.exception("Agent credential lookup failed")
        return None
    finally:
        if cursor:
            cursor.close()
        if connection and connection.is_connected():
            connection.close()


def agent_key_exists(agent_id):
    """Prevent the enrollment token from replacing an existing sensor key."""
    connection = None
    cursor = None
    try:
        connection = get_db_connection()
        cursor = connection.cursor()
        cursor.execute("SELECT 1 FROM agent_api_keys WHERE agent_id = %s", (agent_id,))
        return cursor.fetchone() is not None
    except (mysql.connector.Error, RuntimeError):
        current_app.logger.exception("Agent credential status lookup failed")
        return None
    finally:
        if cursor:
            cursor.close()
        if connection and connection.is_connected():
            connection.close()


def require_agent_key(function):
    @wraps(function)
    def decorated(*args, **kwargs):
        data = request.get_json(silent=True)
        agent_id = data.get("agent_id") if isinstance(data, dict) else None
        if not isinstance(agent_id, str):
            return jsonify({"error": "Valid agent credential required"}), 401
        valid = authenticated_agent_key(agent_id, request.headers.get("X-Agent-Key", ""))
        if valid is None:
            return jsonify({"error": "Authentication service unavailable"}), 503
        if not valid:
            return jsonify({"error": "Valid agent credential required"}), 401
        g.agent_id = agent_id
        return function(*args, **kwargs)
    return decorated


def csrf_token():
    token = session.get("csrf_token")
    if not token:
        import secrets
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def require_csrf(function):
    @wraps(function)
    def decorated(*args, **kwargs):
        expected = session.get("csrf_token", "")
        provided = request.headers.get("X-CSRF-Token", "")
        if not expected or not hmac.compare_digest(expected, provided):
            return jsonify({"error": "Invalid CSRF token"}), 400
        return function(*args, **kwargs)
    return decorated


def rate_limit(scope, limit, window_seconds):
    """Fixed-window limit shared across API workers through MySQL; fail closed."""
    def decorate(function):
        @wraps(function)
        def decorated(*args, **kwargs):
            period = int(time.time() // window_seconds)
            identity = f"{scope}:{request.remote_addr or 'unknown'}"
            bucket = hashlib.sha256(identity.encode("utf-8")).hexdigest()
            connection = None
            cursor = None
            try:
                connection = get_db_connection()
                cursor = connection.cursor(dictionary=True)
                cursor.execute(
                    """
                    INSERT INTO api_rate_limits (bucket_key, bucket_period, request_count)
                    VALUES (%s, %s, 1)
                    ON DUPLICATE KEY UPDATE
                      request_count = IF(bucket_period = VALUES(bucket_period), request_count + 1, 1),
                      bucket_period = VALUES(bucket_period)
                    """,
                    (bucket, period),
                )
                connection.commit()
                cursor.execute(
                    "SELECT request_count FROM api_rate_limits WHERE bucket_key = %s",
                    (bucket,),
                )
                row = cursor.fetchone()
                if not row or row["request_count"] > limit:
                    return jsonify({"error": "Rate limit exceeded"}), 429
            except Exception:
                if connection and connection.is_connected():
                    connection.rollback()
                return jsonify({"error": "Rate limiter unavailable"}), 503
            finally:
                if cursor:
                    cursor.close()
                if connection and connection.is_connected():
                    connection.close()
            return function(*args, **kwargs)
        return decorated
    return decorate


def enrollment_token_matches(provided):
    expected = os.getenv("CYBERSHIELD_AGENT_ENROLLMENT_TOKEN", "")
    return bool(expected and provided and hmac.compare_digest(expected, provided))
