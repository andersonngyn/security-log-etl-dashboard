import re
import sqlite3
from datetime import datetime
from pathlib import Path

RAW_LOG_PATH = Path("data/raw/OpenSSH.log")
DB_PATH = Path("security_logs.db")
SCHEMA_PATH = Path("sql/schema.sql")

PATTERNS = [
    (
        "failed_password",
        re.compile(
            r"^(?P<ts>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+"
            r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+) port (?P<port>\d+)"
        ),
    ),
    (
        "accepted_password",
        re.compile(
            r"^(?P<ts>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+"
            r"Accepted password for (?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+) port (?P<port>\d+)"
        ),
    ),
    (
        "invalid_user",
        re.compile(
            r"^(?P<ts>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+"
            r"Invalid user (?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
        ),
    ),
]


def parse_timestamp(ts_str: str, year: int = 2026) -> str:
    dt = datetime.strptime(f"{year} {ts_str}", "%Y %b %d %H:%M:%S")
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def run_etl():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    with open(SCHEMA_PATH, "r", encoding="utf-8") as f:
        cursor.executescript(f.read())

    batch = []
    total_inserted = 0

    with open(RAW_LOG_PATH, "r", encoding="utf-8", errors="ignore") as log_file:
        for line in log_file:
            for event_type, pattern in PATTERNS:
                match = pattern.search(line)
                if match:
                    ts = parse_timestamp(match.group("ts"))
                    user = match.group("user")
                    ip = match.group("ip")
                    port = int(match.group("port")) if "port" in match.groupdict() else None

                    batch.append((ts, event_type, user, ip, port))
                    break

            if len(batch) >= 10000:
                cursor.executemany(
                    "INSERT INTO auth_events (timestamp, event_type, username, source_ip, port) VALUES (?, ?, ?, ?, ?)",
                    batch,
                )
                total_inserted += len(batch)
                batch.clear()

    if batch:
        cursor.executemany(
            "INSERT INTO auth_events (timestamp, event_type, username, source_ip, port) VALUES (?, ?, ?, ?, ?)",
            batch,
        )
        total_inserted += len(batch)

    conn.commit()
    conn.close()
    print(f"ETL complete. Loaded {total_inserted:,} security events into {DB_PATH}.")


if __name__ == "__main__":
    run_etl()
