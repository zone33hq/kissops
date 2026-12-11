-- 0018_vitals.sql
-- KissOPS System Vitals pillar: per-host monitoring agent.
-- Three payloads land in three tables:
--   - hosts             : latest-state cache, one row per agent install
--   - system_metrics    : high-frequency (60s) time-series
--   - hardware_checks   : low-frequency (5min) RAID/ZFS state + last-known per host

CREATE TABLE hosts (
    org_id                  TEXT NOT NULL,
    project_id              TEXT NOT NULL,
    agent_id                TEXT NOT NULL,                  -- stable UUID from /var/lib/kissops-agent/agent_id
    hostname                TEXT NOT NULL DEFAULT '',
    first_seen              TEXT NOT NULL,
    last_seen               TEXT NOT NULL,
    -- Inventory columns (last known; NULL until first inventory POST):
    distro_id               TEXT,                            -- debian | ubuntu | rhel | amzn | ...
    distro_version          TEXT,
    kernel_version          TEXT,
    cpu_model               TEXT,
    cpu_cores               INTEGER,
    total_mem_bytes         INTEGER,
    agent_version           TEXT,
    security_updates_pending INTEGER NOT NULL DEFAULT -1,    -- -1 = never checked / unknown
    other_updates_pending    INTEGER NOT NULL DEFAULT -1,
    updates_checked_at       TEXT,
    PRIMARY KEY (org_id, project_id, agent_id)
);
CREATE INDEX idx_hosts_project_last_seen ON hosts(org_id, project_id, last_seen DESC);

CREATE TABLE system_metrics (
    org_id       TEXT NOT NULL,
    project_id   TEXT NOT NULL,
    agent_id     TEXT NOT NULL,
    ts           TEXT NOT NULL,                              -- ISO8601 UTC
    cpu_pct      REAL NOT NULL DEFAULT 0,
    mem_pct      REAL NOT NULL DEFAULT 0,
    swap_pct     REAL NOT NULL DEFAULT 0,
    disk_pct     REAL NOT NULL DEFAULT 0,
    inodes_pct   REAL NOT NULL DEFAULT 0,
    load1        REAL NOT NULL DEFAULT 0,
    load5        REAL NOT NULL DEFAULT 0,
    load15       REAL NOT NULL DEFAULT 0,
    net_rx_bps   REAL NOT NULL DEFAULT 0,
    net_tx_bps   REAL NOT NULL DEFAULT 0,
    containers_json BLOB                                     -- JSON array; NULL when no docker
);
CREATE INDEX idx_system_metrics_recent ON system_metrics(org_id, project_id, agent_id, ts DESC);

CREATE TABLE hardware_checks (
    org_id           TEXT NOT NULL,
    project_id       TEXT NOT NULL,
    agent_id         TEXT NOT NULL,
    ts               TEXT NOT NULL,
    mdraids_json     BLOB,                                   -- JSON array, NULL when no /proc/mdstat
    zpools_json      BLOB,                                   -- JSON array, NULL when no zpool
    has_degradation  INTEGER NOT NULL DEFAULT 0              -- 1 if any RAID/pool not healthy
);
CREATE INDEX idx_hardware_checks_recent  ON hardware_checks(org_id, project_id, agent_id, ts DESC);
CREATE INDEX idx_hardware_checks_degraded ON hardware_checks(org_id, has_degradation, ts DESC);
