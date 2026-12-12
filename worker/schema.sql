-- Users (free sign-up, advertisers are users with a profile)
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- Sessions for logged-in users
CREATE TABLE IF NOT EXISTS sessions (
  token TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id),
  expires_at TEXT NOT NULL
);

-- Advertisers, added and approved by admin
CREATE TABLE IF NOT EXISTS advertisers (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER REFERENCES users(id),
  company_name TEXT NOT NULL,
  destination_url TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending', -- pending | approved | rejected
  certificate_number TEXT UNIQUE,         -- set only on approval, e.g. ORV-2026-000123
  approved_at TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- Tracked links, one per user-advertiser pair, created by admin
CREATE TABLE IF NOT EXISTS tracked_links (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  advertiser_id INTEGER NOT NULL REFERENCES advertisers(id),
  code TEXT NOT NULL UNIQUE,              -- short code used in /t/:code
  owner_user_id INTEGER REFERENCES users(id), -- the user who shares it (for their stats view)
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- One row per unique visitor per link (counted once)
CREATE TABLE IF NOT EXISTS unique_visits (
  link_id INTEGER NOT NULL REFERENCES tracked_links(id),
  visitor_hash TEXT NOT NULL,             -- hashed IP + UA + day salt, not raw IP
  country TEXT,
  visited_at TEXT NOT NULL DEFAULT (datetime('now')),
  PRIMARY KEY (link_id, visitor_hash)
);

CREATE INDEX IF NOT EXISTS idx_links_code ON tracked_links(code);
CREATE INDEX IF NOT EXISTS idx_visits_country ON unique_visits(link_id, country);
