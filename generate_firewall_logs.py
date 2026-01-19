import pyodbc
import random
import time
from datetime import datetime

# ---------------- DB CONNECTION ----------------
conn = pyodbc.connect(
    "DRIVER={SQL Server};"
    r"SERVER=DESKTOP-KUFE54Q\MSSQLSERVER2022;"
    "DATABASE=TestDB;"
    "Trusted_Connection=yes;"
)
cursor = conn.cursor()

print("✅ Connected to TestDB (Firewall Logs)")

# ---------------- FIXED USER → IP MAP ----------------
USER_IP_MAP = {
    "admin": "10.0.0.5",
    "user1": "192.168.1.10",
    "user2": "192.168.1.11",
    "hr": "192.168.1.12",
    "finance": "172.16.0.3"
}

USERS = list(USER_IP_MAP.keys())

# ---------------- DESTINATION IPS (20) ----------------
DESTINATION_IPS = [f"172.16.1.{i}" for i in range(1, 21)]

# ---------------- PORTS ----------------
RESERVED_PORTS = [22, 80, 443, 3306, 8080]
EPHEMERAL_PORTS = list(range(49152, 65536))

PROTOCOLS = ["TCP", "UDP"]
ACTIONS = ["ALLOW", "DENY"]

# ---------------- LOG GENERATOR ----------------
def generate_firewall_log():
    direction = random.choice(["OUTBOUND", "INBOUND"])
    protocol = random.choice(PROTOCOLS)

    if direction == "OUTBOUND":
        user = random.choice(USERS)
        source_ip = USER_IP_MAP[user]
        destination_ip = random.choice(DESTINATION_IPS)

        source_port = random.choice(EPHEMERAL_PORTS)
        destination_port = random.choice(RESERVED_PORTS + EPHEMERAL_PORTS)

    else:  # INBOUND
        user = random.choice(USERS)
        source_ip = f"203.0.113.{random.randint(1,254)}"   # external attacker
        destination_ip = USER_IP_MAP[user]

        source_port = random.choice(EPHEMERAL_PORTS)
        destination_port = random.choice(RESERVED_PORTS)

    # Realistic behavior:
    # - Sensitive ports more likely to be DENY
    if destination_port in [22, 3306]:
        action = random.choices(["DENY", "ALLOW"], weights=[80, 20])[0]
    else:
        action = random.choices(["ALLOW", "DENY"], weights=[70, 30])[0]

    cursor.execute("""
        INSERT INTO FirewallLogs
        (UserName, SourceIP, DestinationIP, SourcePort, DestinationPort,
         Protocol, Action, Direction, LogTime)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    """,
        user if direction == "OUTBOUND" else None,
        source_ip,
        destination_ip,
        source_port,
        destination_port,
        protocol,
        action,
        direction,
        datetime.now()
    )

    conn.commit()

    print(f"🔥 FW LOG → {direction} | {source_ip}:{source_port} → "
          f"{destination_ip}:{destination_port} | {action}")

# ---------------- RUN SIMULATION ----------------
print("🚀 Firewall Log Generation Started (Ctrl+C to stop)\n")

try:
    while True:
        generate_firewall_log()
        time.sleep(2)  # every 2 seconds
except KeyboardInterrupt:
    print("\n🛑 Stopped by user")
    cursor.close()
    conn.close()
