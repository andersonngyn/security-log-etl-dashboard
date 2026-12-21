import csv
import sqlite3
from pathlib import Path

DB_PATH = Path("security_logs.db")
EXPORT_DIR = Path("data/exports")
EXPORT_DIR.mkdir(parents=True, exist_ok=True)

QUERIES = {
    "top_attacker_ips.csv": """
        SELECT
            source_ip,
            COUNT(*) AS failed_attempts,
            COUNT(DISTINCT username) AS unique_users_targeted,
            MIN(timestamp) AS first_seen,
            MAX(timestamp) AS last_seen
        FROM auth_events
        WHERE event_type IN ('failed_password', 'invalid_user')
        GROUP BY source_ip
        ORDER BY failed_attempts DESC
        LIMIT 50;
    """,
    "password_spraying_alerts.csv": """
        SELECT
            source_ip,
            COUNT(DISTINCT username) AS distinct_usernames,
            COUNT(*) AS total_attempts
        FROM auth_events
        WHERE event_type IN ('failed_password', 'invalid_user')
        GROUP BY source_ip
        HAVING COUNT(DISTINCT username) >= 5
        ORDER BY distinct_usernames DESC;
    """,
    "top_targeted_users.csv": """
        SELECT
            username,
            COUNT(*) AS attempt_count,
            COUNT(DISTINCT source_ip) AS unique_attacker_ips
        FROM auth_events
        WHERE event_type IN ('failed_password', 'invalid_user')
        GROUP BY username
        ORDER BY attempt_count DESC
        LIMIT 25;
    """,
    "hourly_attack_trend.csv": """
        SELECT
            strftime('%Y-%m-%d %H:00:00', timestamp) AS hour_bucket,
            event_type,
            COUNT(*) AS event_count
        FROM auth_events
        GROUP BY hour_bucket, event_type
        ORDER BY hour_bucket ASC;
    """,
}


def export_queries():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    for filename, query in QUERIES.items():
        cursor.execute(query)
        rows = cursor.fetchall()
        headers = [desc[0] for desc in cursor.description]

        out_path = EXPORT_DIR / filename
        with open(out_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(headers)
            writer.writerows(rows)

        print(f"Exported {len(rows):,} rows -> {out_path}")

    conn.close()


if __name__ == "__main__":
    export_queries()
