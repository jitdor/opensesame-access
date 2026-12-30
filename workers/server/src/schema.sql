-- OpenSesame policy state. One schema for both storage modes: the Durable
-- Object applies it on first start; a D1 deployment applies it once with
--   wrangler d1 execute opensesame --remote --file=src/schema.sql
--
-- Timestamps are Unix seconds. Booleans are 0/1.

CREATE TABLE IF NOT EXISTS meta (
  key TEXT PRIMARY KEY CHECK (key = 'revision'),
  value INTEGER NOT NULL
);
INSERT OR IGNORE INTO meta (key, value) VALUES ('revision', 0);

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  enabled INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS chambers (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  enabled INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS devices (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  enabled INTEGER NOT NULL,
  user_id TEXT NOT NULL REFERENCES users (id),
  secret TEXT NOT NULL
);

-- One current address per family per device, refreshed by knocks.
CREATE TABLE IF NOT EXISTS presence (
  device_id TEXT NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
  family TEXT NOT NULL CHECK (family IN ('4', '6')),
  ip TEXT NOT NULL,
  last_seen INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  PRIMARY KEY (device_id, family)
);
CREATE INDEX IF NOT EXISTS presence_expires ON presence (expires_at);

-- What each Device last reported about its own knocking, per address family.
-- Diagnostics only: nothing here is read when a knock or a fetch is
-- authenticated, and it is written after the knock itself has been accepted, so
-- a database that predates this table (a D1 deployment that has not re-run this
-- file) still takes knocks.
CREATE TABLE IF NOT EXISTS knock_health (
  device_id TEXT NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
  family TEXT NOT NULL CHECK (family IN ('4', '6')),
  last_knock INTEGER NOT NULL,
  interval_seconds INTEGER,
  failures INTEGER NOT NULL DEFAULT 0,
  attempts INTEGER NOT NULL DEFAULT 1,
  reason TEXT,
  PRIMARY KEY (device_id, family)
);

-- Signatures already accepted (knocks, leaves and Gatekeeper fetches), so each
-- is accepted once. A knock signature has no address in it, so without this a
-- captured knock could be posted again from anywhere for as long as it
-- verifies, and a captured fetch would disclose the chamber's addresses. Rows
-- are only written for signatures that verified, and are dropped once they
-- could no longer verify.
CREATE TABLE IF NOT EXISTS knock_seen (
  sig TEXT PRIMARY KEY,
  expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS knock_seen_expires ON knock_seen (expires_at);

CREATE TABLE IF NOT EXISTS gatekeepers (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  enabled INTEGER NOT NULL,
  chamber_id TEXT NOT NULL REFERENCES chambers (id),
  secret TEXT NOT NULL,
  last_seen INTEGER,
  applied_at INTEGER
);

CREATE TABLE IF NOT EXISTS policies (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  enabled INTEGER NOT NULL,
  all_chambers INTEGER NOT NULL,
  starts_at TEXT,
  expires_at TEXT,
  schedule TEXT
);

CREATE TABLE IF NOT EXISTS policy_subjects (
  policy_id TEXT NOT NULL REFERENCES policies (id) ON DELETE CASCADE,
  user_id TEXT REFERENCES users (id),
  device_id TEXT REFERENCES devices (id),
  CHECK ((user_id IS NULL) <> (device_id IS NULL))
);
CREATE INDEX IF NOT EXISTS policy_subjects_policy ON policy_subjects (policy_id);

CREATE TABLE IF NOT EXISTS policy_chambers (
  policy_id TEXT NOT NULL REFERENCES policies (id) ON DELETE CASCADE,
  chamber_id TEXT NOT NULL REFERENCES chambers (id),
  PRIMARY KEY (policy_id, chamber_id)
);

CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  at INTEGER NOT NULL,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  entity TEXT NOT NULL
);

-- Protocol 2 additions. New tables rather than new columns, so re-applying
-- this file stays idempotent on D1 and the Durable Object alike.

-- The services a Policy is limited to. No rows: every port the rules cover.
CREATE TABLE IF NOT EXISTS policy_ports (
  policy_id TEXT NOT NULL REFERENCES policies (id) ON DELETE CASCADE,
  port TEXT NOT NULL,
  PRIMARY KEY (policy_id, port)
);

-- The network granted with a presence (32 or 128: the address alone).
CREATE TABLE IF NOT EXISTS presence_prefix (
  device_id TEXT NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
  family TEXT NOT NULL CHECK (family IN ('4', '6')),
  prefix INTEGER NOT NULL,
  PRIMARY KEY (device_id, family)
);

-- One-time enrollment codes: a Device or Gatekeeper posts its public key under
-- the code, and the code is spent.
CREATE TABLE IF NOT EXISTS enrollments (
  kind TEXT NOT NULL CHECK (kind IN ('devices', 'gatekeepers')),
  id TEXT NOT NULL,
  code TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  PRIMARY KEY (kind, id)
);

-- Which list each Gatekeeper last reported applying.
CREATE TABLE IF NOT EXISTS gatekeeper_applied (
  id TEXT PRIMARY KEY REFERENCES gatekeepers (id) ON DELETE CASCADE,
  fingerprint TEXT NOT NULL
);

-- The server's own reply-signing key, generated on first use.
CREATE TABLE IF NOT EXISTS server_keys (
  id TEXT PRIMARY KEY,
  private_key TEXT NOT NULL,
  public_key TEXT NOT NULL
);
