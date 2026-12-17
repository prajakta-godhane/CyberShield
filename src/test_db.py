
import sys
from pathlib import Path
import mysql.connector

sys.path.append(str(Path(__file__).resolve().parents[1]))

from app.db import get_db_connection

try:
    connection = get_db_connection()
    print("CyberShield MySQL connection successful!")

    connection.close()

except mysql.connector.Error as error:
    print("Database connection failed:", error)
