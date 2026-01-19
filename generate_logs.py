import pyodbc
import random
import time
from datetime import datetime

# -------------------- DATABASE CONNECTION --------------------
conn = pyodbc.connect(
    "DRIVER={SQL Server};"
    r"SERVER=DESKTOP-KUFE54Q\MSSQLSERVER2022;"
    "DATABASE=TestDB;"
    "Trusted_Connection=yes;"
)
cursor = conn.cursor()

print("✅ Connected to TestDB")

# -------------------- SAMPLE DATA --------------------
users = ["admin", "user1", "user2", "finance", "hr"]
ips = ["192.168.1.10", "192.168.1.11", "192.168.1.12", "10.0.0.5", "172.16.0.3"]




# -------------------- USER → IP MAPPING --------------------
USER_IP_MAP = {
    "admin": "10.0.0.5",
    "user1": "192.168.1.10",
    "user2": "192.168.1.11",
    "hr": "192.168.1.12",
    "finance": "172.16.0.3"
}

users = list(USER_IP_MAP.keys())

# -------------------- LOG GENERATOR --------------------
def generate_log():
    user = random.choice(users)
    ip = USER_IP_MAP[user] 

    # 70% success, 30% failure
    status = random.choices(["Success", "Failed"], weights=[70, 30])[0]

    cursor.execute("""
        INSERT INTO SecurityLogs (UserName, IPAddress, EventType, Status, EventTime)
        VALUES (?, ?, ?, ?, ?)
    """, user, ip, "Login", status, datetime.now())

    conn.commit()
    print(f"📝 Log Inserted → {user} | {ip} | {status}")


# -------------------- REAL-TIME SIMULATION --------------------
print("🚀 SIEM Log Generation Started (Ctrl+C to stop)\n")

while True:
    generate_log()
    time.sleep(2)   # every 2 seconds
