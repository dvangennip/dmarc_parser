-- Initial schema. All timestamps are INTEGER epoch seconds (UTC).
-- Enum-like columns are plain TEXT holding the models' StrEnum values; they are not
-- constrained here so a new enum member never needs a migration.

CREATE TABLE mailbox_cursors (
    account     TEXT    NOT NULL,
    folder      TEXT    NOT NULL,
    uidvalidity INTEGER NOT NULL,
    last_uid    INTEGER NOT NULL CHECK (last_uid >= 0),
    PRIMARY KEY (account, folder)
) STRICT;

-- Log of every fetched message, whatever its outcome.
CREATE TABLE messages (
    id           INTEGER PRIMARY KEY,
    account      TEXT    NOT NULL,
    folder       TEXT    NOT NULL,
    uidvalidity  INTEGER NOT NULL,
    uid          INTEGER NOT NULL,
    message_id   TEXT,
    from_addr    TEXT    NOT NULL DEFAULT '',
    subject      TEXT    NOT NULL DEFAULT '',
    sent_at      INTEGER,
    size         INTEGER NOT NULL DEFAULT 0,
    status       TEXT    NOT NULL,
    detail       TEXT,
    processed_at INTEGER NOT NULL,
    UNIQUE (account, folder, uidvalidity, uid)
) STRICT;

CREATE INDEX idx_messages_processed_at ON messages (processed_at);
CREATE INDEX idx_messages_status ON messages (status);

CREATE TABLE reports (
    id             INTEGER PRIMARY KEY,
    org_name       TEXT    NOT NULL,
    org_email      TEXT,
    report_id      TEXT    NOT NULL,
    policy_domain  TEXT    NOT NULL,
    date_begin     INTEGER NOT NULL,
    date_end       INTEGER NOT NULL,
    p              TEXT    NOT NULL,
    sp             TEXT,
    pct            INTEGER NOT NULL,
    adkim          TEXT    NOT NULL,
    aspf           TEXT    NOT NULL,
    errors         TEXT    NOT NULL DEFAULT '[]',  -- JSON array of strings
    message_total  INTEGER NOT NULL DEFAULT 0,     -- sum of record counts (denormalised)
    record_total   INTEGER NOT NULL DEFAULT 0,     -- number of record rows (denormalised)
    received_at    INTEGER NOT NULL,
    message_row_id INTEGER REFERENCES messages (id) ON DELETE SET NULL,
    raw_sha256     TEXT    NOT NULL,
    UNIQUE (org_name, report_id, policy_domain, date_begin, date_end)
) STRICT;

CREATE INDEX idx_reports_domain_begin ON reports (policy_domain, date_begin);
CREATE INDEX idx_reports_received_at ON reports (received_at);
CREATE INDEX idx_reports_message_row ON reports (message_row_id);
CREATE INDEX idx_reports_sha256 ON reports (raw_sha256);

CREATE TABLE records (
    id            INTEGER PRIMARY KEY,
    report_id     INTEGER NOT NULL REFERENCES reports (id) ON DELETE CASCADE,
    source_ip     TEXT    NOT NULL,
    count         INTEGER NOT NULL CHECK (count >= 0),
    disposition   TEXT    NOT NULL,
    dkim_aligned  TEXT    NOT NULL,
    spf_aligned   TEXT    NOT NULL,
    header_from   TEXT    NOT NULL,
    envelope_from TEXT,
    envelope_to   TEXT,
    reasons       TEXT    NOT NULL DEFAULT '[]',  -- JSON: [{"type", "comment"}]
    dkim_auth     TEXT    NOT NULL DEFAULT '[]',  -- JSON: [{"domain", "result", "selector"}]
    spf_auth      TEXT    NOT NULL DEFAULT '[]'   -- JSON: [{"domain", "result", "scope"}]
) STRICT;

CREATE INDEX idx_records_report ON records (report_id);
CREATE INDEX idx_records_source_ip ON records (source_ip);
CREATE INDEX idx_records_header_from ON records (header_from);

-- Gzip-compressed original XML, pruned by retention.
CREATE TABLE raw_reports (
    report_id INTEGER PRIMARY KEY REFERENCES reports (id) ON DELETE CASCADE,
    xml_gz    BLOB    NOT NULL,
    stored_at INTEGER NOT NULL
) STRICT;

CREATE INDEX idx_raw_reports_stored_at ON raw_reports (stored_at);

-- Operational events feeding the daily digest.
CREATE TABLE events (
    id          INTEGER PRIMARY KEY,
    occurred_at INTEGER NOT NULL,
    kind        TEXT    NOT NULL,
    severity    TEXT    NOT NULL,
    account     TEXT,
    message     TEXT    NOT NULL,
    data        TEXT    NOT NULL DEFAULT '{}'  -- JSON object
) STRICT;

CREATE INDEX idx_events_occurred_at ON events (occurred_at);
CREATE INDEX idx_events_kind ON events (kind);

CREATE TABLE findings (
    key              TEXT    PRIMARY KEY,
    rule             TEXT    NOT NULL,
    severity         TEXT    NOT NULL,
    domain           TEXT,
    title            TEXT    NOT NULL,
    detail           TEXT    NOT NULL,
    data             TEXT    NOT NULL DEFAULT '{}',  -- JSON object
    first_seen       INTEGER NOT NULL,
    last_seen        INTEGER NOT NULL,
    last_notified_at INTEGER
) STRICT;

CREATE INDEX idx_findings_last_seen ON findings (last_seen);

CREATE TABLE state (
    key        TEXT    PRIMARY KEY,
    value      TEXT    NOT NULL,
    updated_at INTEGER NOT NULL
) STRICT;

-- hostname NULL is a cached negative result.
CREATE TABLE rdns_cache (
    ip           TEXT    PRIMARY KEY,
    hostname     TEXT,
    looked_up_at INTEGER NOT NULL
) STRICT;

CREATE INDEX idx_rdns_looked_up_at ON rdns_cache (looked_up_at);
