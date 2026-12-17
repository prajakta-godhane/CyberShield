"""Create or update a CyberShield dashboard user without exposing passwords in shell history."""

import getpass
import sys
from pathlib import Path

from werkzeug.security import generate_password_hash

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))
from app.db import get_db_connection  # noqa: E402


def main():
    username = input("Username: ").strip()
    role = input("Role [admin/analyst]: ").strip().lower() or "admin"
    if len(username) < 3 or role not in {"admin", "analyst"}:
        raise SystemExit("Use a username with at least 3 characters and role admin or analyst.")
    password = getpass.getpass("Password (12+ characters): ")
    confirmation = getpass.getpass("Confirm password: ")
    if len(password) < 12 or password != confirmation:
        raise SystemExit("Password must be at least 12 characters and both entries must match.")
    connection = get_db_connection()
    cursor = connection.cursor()
    try:
        cursor.execute(
            """INSERT INTO app_users (username, password_hash, role, is_active)
               VALUES (%s, %s, %s, TRUE)
               ON DUPLICATE KEY UPDATE password_hash = VALUES(password_hash),
                 role = VALUES(role), is_active = TRUE""",
            (username, generate_password_hash(password), role),
        )
        connection.commit()
    finally:
        cursor.close()
        connection.close()
    print(f"Dashboard user {username!r} is ready.")


if __name__ == "__main__":
    main()
