-- YG VPN Control Plane Schema Migration 003:
-- 1) Company-managed Clash YAML subscriptions (upload / paste / remote URL)
-- 2) User-to-subscription assignment bindings

CREATE TABLE IF NOT EXISTS subscriptions (
  id              TEXT PRIMARY KEY,
  name            TEXT NOT NULL,
  source_type     TEXT NOT NULL DEFAULT 'upload',
  source_url      TEXT,
  raw_yaml        TEXT NOT NULL,
  proxy_count     INTEGER NOT NULL DEFAULT 0,
  group_count     INTEGER NOT NULL DEFAULT 0,
  rule_count      INTEGER NOT NULL DEFAULT 0,
  upload_bytes    BIGINT NOT NULL DEFAULT 0,
  download_bytes  BIGINT NOT NULL DEFAULT 0,
  total_bytes     BIGINT NOT NULL DEFAULT 0,
  expire_at       TIMESTAMPTZ,
  status          TEXT NOT NULL DEFAULT 'active',
  is_default      BOOLEAN NOT NULL DEFAULT FALSE,
  last_fetched_at TIMESTAMPTZ,
  content_hash    TEXT NOT NULL DEFAULT '',
  created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS user_subscriptions (
  user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  subscription_id TEXT NOT NULL REFERENCES subscriptions(id) ON DELETE CASCADE,
  assigned_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (user_id, subscription_id)
);

CREATE INDEX IF NOT EXISTS idx_user_subscriptions_sub_id
  ON user_subscriptions (subscription_id);
