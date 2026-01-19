CREATE TABLE SecurityLogs (
    LogID INT IDENTITY(1,1) PRIMARY KEY,
    UserName VARCHAR(50) NOT NULL,
    IPAddress VARCHAR(20) NOT NULL,
    EventType VARCHAR(50) NOT NULL,
    Status VARCHAR(20) NOT NULL,
    EventTime DATETIME NOT NULL
);

CREATE TABLE Alerts (
    AlertID INT IDENTITY(1,1) PRIMARY KEY,
    AlertType VARCHAR(100) NOT NULL,
    Severity VARCHAR(20) NOT NULL,
    Description VARCHAR(255),
    AlertTime DATETIME NOT NULL
);

CREATE TABLE Users (
    UserID INT IDENTITY(1,1) PRIMARY KEY,
    UserName VARCHAR(50) NOT NULL,
    Role VARCHAR(20) NOT NULL
);

select * from SecurityLogs;


SELECT * FROM Alerts ORDER BY AlertTime DESC;

select * from Users;

DECLARE @i INT = 1;

WHILE @i <= 6
BEGIN
    INSERT INTO SecurityLogs (UserName, IPAddress, EventType, Status, EventTime)
    VALUES ('user1', '192.168.1.50', 'Login', 'Failed', GETDATE());

    SET @i = @i + 1;
END

sp_help Alerts;
ALTER TABLE Alerts
ADD IPAddress VARCHAR(50);

 
 INSERT INTO SecurityLogs (UserName, IPAddress, EventType, Status, EventTime)
VALUES
('user1', '192.168.1.99', 'Login', 'Failed', GETDATE()),
('user1', '192.168.1.99', 'Login', 'Failed', DATEADD(SECOND, -10, GETDATE())),
('user1', '192.168.1.99', 'Login', 'Failed', DATEADD(SECOND, -20, GETDATE())),
('user1', '192.168.1.99', 'Login', 'Failed', DATEADD(SECOND, -30, GETDATE())),
('user1', '192.168.1.99', 'Login', 'Failed', DATEADD(SECOND, -40, GETDATE()));


INSERT INTO Users (UserName, Role) VALUES
('admin', 'Admin'),
('user1', 'User'),
('user2', 'User'),
('hr', 'HR'),
('finance', 'Finance');


CREATE TABLE FirewallLogs (
    LogID INT IDENTITY(1,1) PRIMARY KEY,      -- Unique log ID
    Timestamp DATETIME NOT NULL,               -- Time of the firewall event
    SourceIP VARCHAR(50) NOT NULL,            -- IP of the sender
    DestIP VARCHAR(50) NOT NULL,              -- Destination IP
    SourcePort INT NULL,                       -- Optional source port
    DestPort INT NULL,                         -- Optional destination port
    Protocol VARCHAR(10) NOT NULL,            -- TCP / UDP / ICMP etc.
    Action VARCHAR(10) NOT NULL,              -- Allowed / Blocked
    RuleID INT NULL,                           -- Optional reference to FirewallRules table
    Description VARCHAR(255) NULL             -- Extra info
);

CREATE TABLE FirewallRules (
    RuleID INT IDENTITY(1,1) PRIMARY KEY,
    SourceIP VARCHAR(50),
    DestIP VARCHAR(50),
    Allowed BIT NOT NULL,           -- 1 = allowed, 0 = blocked
    Description VARCHAR(255) NULL
);


SELECT * FROM SecurityLogs

drop table FirewallLogs

CREATE TABLE FirewallLogs (
    LogID INT IDENTITY(1,1) PRIMARY KEY,      -- Unique log ID
    UserName VARCHAR(50),                      -- Internal user (NULL for external source)
    SourceIP VARCHAR(50) NOT NULL,            -- Source IP
    DestinationIP VARCHAR(50) NOT NULL,       -- Destination IP
    SourcePort INT,                            -- Source port
    DestinationPort INT,                       -- Destination port
    Protocol VARCHAR(10),                      -- TCP / UDP
    Action VARCHAR(10) NOT NULL,              -- ALLOW / DENY
    Direction VARCHAR(10) NOT NULL,           -- OUTBOUND / INBOUND
    LogTime DATETIME NOT NULL                  -- Timestamp
);

select * from FirewallLogs

DECLARE @i INT = 1;
WHILE @i <= 5
BEGIN
    INSERT INTO FirewallLogs
    (SourceIP, DestinationIP, DestinationPort, Protocol, Action, Direction, LogTime)
    VALUES
    ('192.168.1.10', '172.167.3.1', 8080, 'TCP', 'DENY', 'OUTBOUND', GETDATE());

    SET @i = @i + 1;
END

DECLARE @i INT = 1;
WHILE @i <= 5
BEGIN
    INSERT INTO FirewallLogs
    (SourceIP, DestinationIP, DestinationPort, Protocol, Action, Direction, LogTime)
    VALUES
    ('192.168.1.10', '172.167.3.2', 22, 'TCP', 'DENY', 'OUTBOUND', GETDATE());

    SET @i = @i + 1;
END

DECLARE @port INT = 20000;

WHILE @port <= 20010
BEGIN
    INSERT INTO FirewallLogs
    (SourceIP, DestinationIP, DestinationPort, Protocol, Action, Direction, LogTime)
    VALUES
    ('192.168.1.10', '172.167.3.5', @port, 'TCP', 'DENY', 'OUTBOUND', GETDATE());

    SET @port = @port + 1;
END

DECLARE @i INT = 1;
WHILE @i <= 6
BEGIN
    INSERT INTO FirewallLogs
    (SourceIP, DestinationIP, DestinationPort, Protocol, Action, Direction, LogTime)
    VALUES
    ('10.9.8.8', '10.0.0.5', 443, 'TCP', 'DENY', 'INBOUND', GETDATE());

    SET @i = @i + 1;
END


SELECT * FROM Alerts

-- USER1 brute force from SAME (ASSIGNED) IP within 5 minutes
INSERT INTO SecurityLogs (UserName, IPAddress, EventType, Status, EventTime)
VALUES
('user1','192.168.1.10','Login','Failed', DATEADD(SECOND,-30,GETDATE())),
('user1','192.168.1.10','Login','Failed', DATEADD(SECOND,-60,GETDATE())),
('user1','192.168.1.10','Login','Failed', DATEADD(SECOND,-90,GETDATE())),
('user1','192.168.1.10','Login','Failed', DATEADD(SECOND,-120,GETDATE())),
('user1','192.168.1.10','Login','Failed', DATEADD(SECOND,-150,GETDATE()));


-- USER2 unusual IP + brute force from that IP
INSERT INTO SecurityLogs (UserName, IPAddress, EventType, Status, EventTime)
VALUES
('user2','10.10.10.10','Login','Failed', DATEADD(SECOND,-30,GETDATE())),
('user2','10.10.10.10','Login','Failed', DATEADD(SECOND,-60,GETDATE())),
('user2','10.10.10.10','Login','Failed', DATEADD(SECOND,-90,GETDATE())),
('user2','10.10.10.10','Login','Failed', DATEADD(SECOND,-120,GETDATE())),
('user2','10.10.10.10','Login','Failed', DATEADD(SECOND,-150,GETDATE()));

-- USER1 multiple unusual IP attempts
INSERT INTO SecurityLogs (UserName, IPAddress, EventType, Status, EventTime)
VALUES
('user1','172.16.0.3','Login','Success', DATEADD(SECOND,-20,GETDATE())),
('user1','10.0.0.5','Login','Success', DATEADD(SECOND,-40,GETDATE())),
('user1','192.168.1.50','Login','Success', DATEADD(SECOND,-60,GETDATE()));


-- USER1 brute force from SAME IP within 5 minutes
INSERT INTO SecurityLogs (UserName, IPAddress, EventType, Status, EventTime)
VALUES
('user1','192.168.1.99','Login','Failed', DATEADD(SECOND,-30,GETDATE())),
('user1','192.168.1.99','Login','Failed', DATEADD(SECOND,-60,GETDATE())),
('user1','192.168.1.99','Login','Failed', DATEADD(SECOND,-90,GETDATE())),
('user1','192.168.1.99','Login','Failed', DATEADD(SECOND,-120,GETDATE())),
('user1','192.168.1.99','Login','Failed', DATEADD(SECOND,-150,GETDATE()));

INSERT INTO SecurityLogs (UserName, IPAddress, EventType, Status, EventTime)
VALUES
('admin','192.168.1.10','Login','Success',GETDATE()),
('finance','192.168.1.12','Login','Success',GETDATE()),
('hr','10.0.0.5','Login','Success',GETDATE());

INSERT INTO FirewallLogs
(SourceIP, DestinationIP, DestinationPort, Protocol, Action, Direction, LogTime)
VALUES
('192.168.1.10','172.167.3.1',8080,'TCP','DENY','OUTBOUND',DATEADD(SECOND,-10,GETDATE())),
('192.168.1.10','172.167.3.1',8080,'TCP','DENY','OUTBOUND',DATEADD(SECOND,-20,GETDATE())),
('192.168.1.10','172.167.3.1',8080,'TCP','DENY','OUTBOUND',DATEADD(SECOND,-30,GETDATE())),
('192.168.1.10','172.167.3.1',8080,'TCP','DENY','OUTBOUND',DATEADD(SECOND,-40,GETDATE())),
('192.168.1.10','172.167.3.1',8080,'TCP','DENY','OUTBOUND',DATEADD(SECOND,-50,GETDATE()));

INSERT INTO FirewallLogs
(SourceIP, DestinationIP, DestinationPort, Protocol, Action, Direction, LogTime)
VALUES
('192.168.1.10','172.167.3.2',49152,'TCP','DENY','OUTBOUND',GETDATE()),
('192.168.1.10','172.167.3.2',49200,'TCP','DENY','OUTBOUND',GETDATE()),
('192.168.1.10','172.167.3.2',49300,'TCP','DENY','OUTBOUND',GETDATE()),
('192.168.1.10','172.167.3.2',49400,'TCP','DENY','OUTBOUND',GETDATE()),
('192.168.1.10','172.167.3.2',49500,'TCP','DENY','OUTBOUND',GETDATE()),
('192.168.1.10','172.167.3.2',49600,'TCP','DENY','OUTBOUND',GETDATE()),
('192.168.1.10','172.167.3.2',49700,'TCP','DENY','OUTBOUND',GETDATE()),
('192.168.1.10','172.167.3.2',49800,'TCP','DENY','OUTBOUND',GETDATE()),
('192.168.1.10','172.167.3.2',49900,'TCP','DENY','OUTBOUND',GETDATE()),
('192.168.1.10','172.167.3.2',50000,'TCP','DENY','OUTBOUND',GETDATE()),
('192.168.1.10','172.167.3.2',50100,'TCP','DENY','OUTBOUND',GETDATE()),
('192.168.1.10','172.167.3.2',50200,'TCP','DENY','OUTBOUND',GETDATE());
