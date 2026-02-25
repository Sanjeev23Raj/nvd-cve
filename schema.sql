CREATE TABLE IF NOT EXISTS cves (
    cve_id TEXT PRIMARY KEY,
    identifier TEXT,
    description TEXT,
    published_date TEXT,
    last_modified_date TEXT,
    base_score REAL,
    status TEXT
);
CREATE INDEX IF NOT EXISTS idx_published_date ON cves(published_date);
CREATE INDEX IF NOT EXISTS idx_last_modified_date ON cves(last_modified_date);