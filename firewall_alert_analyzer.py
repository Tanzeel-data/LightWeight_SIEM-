import pyodbc
from datetime import datetime, timedelta

# ---------------- DB CONNECTION ----------------
conn = pyodbc.connect(
    "DRIVER={SQL Server};"
    r"SERVER=DESKTOP-KUFE54Q\MSSQLSERVER2022;"
    "DATABASE=TestDB;"
    "Trusted_Connection=yes;"
)
cursor = conn.cursor()
print("✅ Connected to TestDB (Extended Firewall Analyzer)")

# ---------------- SETTINGS ----------------
DENY_THRESHOLD = 5            # Standard DENY threshold
EPHEMERAL_PORT_THRESHOLD = 10 # Number of different ephemeral ports to detect scanning
TIME_WINDOW_MINUTES = 5       # Look-back window
SENSITIVE_PORTS = [22, 3306, 443]  # Critical ports
EPHEMERAL_PORTS_RANGE = range(1024, 65536)
SEVERITY_HIGH = "High"
SEVERITY_MEDIUM = "Medium"
SEVERITY_LOW = "Low"

# Role-based mapping
USER_ROLE_MAP = {
    "admin": "Admin",
    "user1": "Employee",
    "user2": "Employee",
    "hr": "HR",
    "finance": "Finance"
}

# ---------------- ALERT DETECTION ----------------
def detect_firewall_alerts():
    time_limit = datetime.now() - timedelta(minutes=TIME_WINDOW_MINUTES)

    # 1️⃣ Repeated DENY events (per source → dest IP + port)
    cursor.execute("""
        SELECT SourceIP, DestinationIP, DestinationPort, Direction, COUNT(*) AS DenyCount
        FROM FirewallLogs
        WHERE Action='DENY' AND LogTime >= ?
        GROUP BY SourceIP, DestinationIP, DestinationPort, Direction
        HAVING COUNT(*) >= ?
    """, time_limit, DENY_THRESHOLD)
    
    deny_results = cursor.fetchall()

    for row in deny_results:
        src_ip = row.SourceIP
        dst_ip = row.DestinationIP
        dst_port = row.DestinationPort
        direction = row.Direction
        deny_count = row.DenyCount

        # Check if source IP belongs to known user role
        role = USER_ROLE_MAP.get(src_ip, "Unknown")

        # Adjust severity based on port and role
        if dst_port in SENSITIVE_PORTS or role == "Admin":
            severity = SEVERITY_HIGH
        else:
            severity = SEVERITY_MEDIUM

        description = (
            f"{deny_count} blocked {direction} connection attempts from {src_ip} "
            f"to {dst_ip}:{dst_port} | Role: {role}"
        )

        # Avoid duplicate alerts in last 1 hour
        cursor.execute("""
            SELECT COUNT(*) FROM Alerts
            WHERE AlertType='Firewall DENY'
              AND Description=?
              AND AlertTime >= ?
        """, description, datetime.now() - timedelta(hours=1))
        exists = cursor.fetchone()[0]

        if exists == 0:
            cursor.execute("""
                INSERT INTO Alerts (AlertType, Severity, Description, AlertTime, IPAddress)
                VALUES (?, ?, ?, ?, ?)
            """, "Firewall DENY", severity, description, datetime.now(), src_ip)
            conn.commit()
            print(f"🚨 ALERT → {description} | Severity: {severity}")

    # 2️⃣ Ephemeral port scan detection
    cursor.execute("""
        SELECT SourceIP, COUNT(DISTINCT DestinationPort) AS PortsHit
        FROM FirewallLogs
        WHERE Action='DENY' 
          AND DestinationPort BETWEEN 1024 AND 65535
          AND LogTime >= ?
        GROUP BY SourceIP
        HAVING COUNT(DISTINCT DestinationPort) >= ?
    """, time_limit, EPHEMERAL_PORT_THRESHOLD)

    scan_results = cursor.fetchall()

    for row in scan_results:
        src_ip = row.SourceIP
        ports_hit = row.PortsHit
        description = (
            f"Suspicious ephemeral port scan detected from {src_ip} "
            f"→ hit {ports_hit} different ports within {TIME_WINDOW_MINUTES} minutes"
        )

        # Avoid duplicate
        cursor.execute("""
            SELECT COUNT(*) FROM Alerts
            WHERE AlertType='Ephemeral Port Scan'
              AND Description=?
              AND AlertTime >= ?
        """, description, datetime.now() - timedelta(hours=1))
        exists = cursor.fetchone()[0]

        if exists == 0:
            cursor.execute("""
                INSERT INTO Alerts (AlertType, Severity, Description, AlertTime, IPAddress)
                VALUES (?, ?, ?, ?, ?)
            """, "Ephemeral Port Scan", SEVERITY_HIGH, description, datetime.now(), src_ip)
            conn.commit()
            print(f"🚨 ALERT → {description} | Severity: {SEVERITY_HIGH}")

# ---------------- RUN ANALYZER ----------------
detect_firewall_alerts()

cursor.close()
conn.close()
