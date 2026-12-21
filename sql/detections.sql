-- 1. Top attacking IPs by failed login volume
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

-- 2. Password spraying suspects (1 IP targeting 5+ distinct usernames)
SELECT
    source_ip,
    COUNT(DISTINCT username) AS distinct_usernames,
    COUNT(*) AS total_attempts
FROM auth_events
WHERE event_type IN ('failed_password', 'invalid_user')
GROUP BY source_ip
HAVING COUNT(DISTINCT username) >= 5
ORDER BY distinct_usernames DESC;

-- 3. Most targeted usernames
SELECT
    username,
    COUNT(*) AS attempt_count,
    COUNT(DISTINCT source_ip) AS unique_attacker_ips
FROM auth_events
WHERE event_type IN ('failed_password', 'invalid_user')
GROUP BY username
ORDER BY attempt_count DESC
LIMIT 25;

-- 4. Hourly attack trend (time-series)
SELECT
    strftime('%Y-%m-%d %H:00:00', timestamp) AS hour_bucket,
    event_type,
    COUNT(*) AS event_count
FROM auth_events
GROUP BY hour_bucket, event_type
ORDER BY hour_bucket ASC;
