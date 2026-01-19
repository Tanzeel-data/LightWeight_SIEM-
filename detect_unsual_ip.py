import pyodbc
from datetime import datetime

# ---------------- DB CONNECTION ----------------
conn = pyodbc.connect(
    "DRIVER={SQL Server};"
    r"SERVER=DESKTOP-KUFE54Q\MSSQLSERVER2022;"
    "DATABASE=TestDB;"
    "Trusted_Connection=yes;"
)
cursor = conn.cursor()

print(" Connected to TestDB")
print(" Unusual IP detection started...\n")

# ---------------- USER → EXPECTED IP BASELINE ----------------
USER_IP_MAP = {
    "admin": "10.0.0.5",
    "user1": "192.168.1.10",
    "user2": "192.168.1.11",
    "hr": "192.168.1.12",
    "finance": "172.16.0.3"
}

SEVERITY = "Medium"

# ---------------- UNUSUAL IP DETECTION ----------------
def detect_unusual_ip():

    cursor.execute("""
        SELECT UserName, IPAddress, EventTime
        FROM SecurityLogs
        WHERE EventType = 'Login'
    """)

    rows = cursor.fetchall()

    for row in rows:
        username = row.UserName
        ip = row.IPAddress

        expected_ip = USER_IP_MAP.get(username)

        # Skip unknown users
        if expected_ip is None:
            continue

        # 🔴 Unusual IP detected
        if ip != expected_ip:
            description = (
                f"Unusual IP detected for user '{username}'. "
                f"Expected IP: {expected_ip}, Actual IP: {ip}"
            )

            # 🔁 Avoid duplicate alerts
            cursor.execute("""
                SELECT COUNT(*) FROM Alerts
                WHERE AlertType = 'Unusual IP Access'
                  AND Description = ?
            """, description)

            exists = cursor.fetchone()[0]

            if exists == 0:
                cursor.execute("""
                    INSERT INTO Alerts (AlertType, Severity, Description, AlertTime)
                    VALUES (?, ?, ?, ?)
                """, "Unusual IP Access", SEVERITY, description, datetime.now())

                conn.commit()
                print(f" ⚠️ ALERT → {username} logged in from unusual IP {ip}")

# ---------------- RUN ----------------
detect_unusual_ip()

cursor.close()
conn.close()

print("\n Unusual IP detection completed.")
