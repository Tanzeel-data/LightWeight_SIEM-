import pyodbc

# Define parameters
DRIVER_NAME = 'SQL Server'
SERVER_NAME = r'DESKTOP-KUFE54Q\MSSQLSERVER2022'  # raw string fixes \M
DATABASE_NAME = 'TestDB'

# Create connection string
connection_string = f"DRIVER={{{DRIVER_NAME}}};SERVER={SERVER_NAME};DATABASE={DATABASE_NAME};Trusted_Connection=yes;"

# Connect
try:
    conn = pyodbc.connect(connection_string)
    cursor = conn.cursor()
    print("✅ Connection successful:", conn)
except Exception as e:
    print("❌ Connection failed:", e)

print(" Connected to TestDB successfully")

# Check SecurityLogs table
cursor.execute("SELECT * FROM SecurityLogs")
rows = cursor.fetchall()
print("SecurityLogs rows:", rows)

# Check Alerts table
cursor.execute("SELECT * FROM Alerts")
rows = cursor.fetchall()
print("Alerts rows:", rows)

# Check Users table (optional)
cursor.execute("SELECT * FROM Users")
rows = cursor.fetchall()
print("Users rows:", rows)




