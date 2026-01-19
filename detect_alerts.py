import pyodbc
from datetime import datetime, timedelta
import time

# ---------------- DB CONNECTION ----------------
conn = pyodbc.connect(
    "DRIVER={SQL Server};"
    r"SERVER=DESKTOP-KUFE54Q\MSSQLSERVER2022;"
    "DATABASE=TestDB;"
    "Trusted_Connection=yes;"
)
cursor = conn.cursor()

print(" Connected to TestDB")
print(" Alert detection started...\n")


# ---------------- SETTINGS ----------------
FAILED_LOGIN_THRESHOLD = 5
TIME_WINDOW_MINUTES = 5
SEVERITY = "High"

# ---------------- ALERT DETECTION ----------------
def detect_bruteforce():
    time_limit = datetime.now() - timedelta(minutes=TIME_WINDOW_MINUTES)

    cursor.execute("""
        SELECT UserName, IPAddress, COUNT(*) AS FailedAttempts
        FROM SecurityLogs
        WHERE EventType = 'Login'
          AND Status = 'Failed'
          AND EventTime >= ?
        GROUP BY UserName, IPAddress
        HAVING COUNT(*) >= ?
    """, time_limit, FAILED_LOGIN_THRESHOLD)

    results = cursor.fetchall()

    for row in results:
        username = row.UserName
        ip = row.IPAddress
        attempts = row.FailedAttempts

        description = (
            f"Threshold Breach: {attempts} failed logins "
            f"for user '{username}' from IP {ip} "
            f"within {TIME_WINDOW_MINUTES} minutes"
        )

        # 🔁 Avoid duplicate alerts
        cursor.execute("""
            SELECT COUNT(*) FROM Alerts
            WHERE AlertType = 'Brute Force'
              AND IPAddress = ?
              AND AlertTime >= ?
        """, ip, time_limit)

        exists = cursor.fetchone()[0]

        if exists == 0:
            cursor.execute("""
                INSERT INTO Alerts (AlertType, Severity, Description, AlertTime, IPAddress)
                VALUES (?, ?, ?, ?, ?)
            """, "Brute Force", SEVERITY, description, datetime.now(), ip)

            conn.commit()
            print(f" 🚨 ALERT → {username} | {ip} | Attempts: {attempts}")

# ================= RUN =================
detect_bruteforce()

cursor.close()
conn.close()