DROP TABLE IF EXISTS auth_events;

CREATE TABLE auth_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    event_type TEXT NOT NULL,
    username TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    port INTEGER
);

CREATE INDEX idx_source_ip ON auth_events(source_ip);
CREATE INDEX idx_timestamp ON auth_events(timestamp);
CREATE INDEX idx_event_type ON auth_events(event_type);
