"""Add user, agent-key, and shared rate-limit tables idempotently."""

import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))
from app.db import get_db_connection  # noqa: E402


DDL = (
    """CREATE TABLE IF NOT EXISTS app_users (
      user_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
      username VARCHAR(128) NOT NULL UNIQUE,
      password_hash VARCHAR(255) NOT NULL,
      role VARCHAR(24) NOT NULL DEFAULT 'analyst',
      is_active BOOLEAN NOT NULL DEFAULT TRUE,
      created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
      CONSTRAINT chk_app_users_role CHECK (role IN ('admin', 'analyst'))
    ) ENGINE=InnoDB""",
    """CREATE TABLE IF NOT EXISTS agent_api_keys (
      agent_id VARCHAR(64) NOT NULL PRIMARY KEY,
      key_hash CHAR(64) NOT NULL,
      created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
      revoked_at TIMESTAMP NULL,
      CONSTRAINT fk_agent_api_keys_agent FOREIGN KEY (agent_id)
        REFERENCES agents (agent_id) ON UPDATE CASCADE ON DELETE CASCADE
    ) ENGINE=InnoDB""",
    """CREATE TABLE IF NOT EXISTS api_rate_limits (
      bucket_key CHAR(64) NOT NULL PRIMARY KEY,
      bucket_period BIGINT NOT NULL,
      request_count INT UNSIGNED NOT NULL,
      updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
      INDEX idx_api_rate_limits_updated (updated_at)
    ) ENGINE=InnoDB""",
)


def main():
    connection = get_db_connection()
    cursor = connection.cursor()
    try:
        for statement in DDL:
            cursor.execute(statement)
        connection.commit()
        print("Authentication and rate-limit tables are ready.")
    except Exception:
        connection.rollback()
        raise
    finally:
        cursor.close()
        connection.close()


if __name__ == "__main__":
    main()
