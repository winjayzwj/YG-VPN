-- YG VPN Control Plane Schema Migration 002:
-- 1) Built-in cute animal avatars (A01..A30, empty string = initials fallback) on users
-- 2) Per-node monthly traffic quota (default 1 TB = 1,000,000,000,000 bytes) on nodes
-- 3) Monthly traffic aggregation table (natural month YYYY-MM in Asia/Shanghai UTC+8)

ALTER TABLE users
  ADD COLUMN IF NOT EXISTS avatar_id TEXT NOT NULL DEFAULT '';

ALTER TABLE nodes
  ADD COLUMN IF NOT EXISTS monthly_quota_bytes BIGINT NOT NULL DEFAULT 1000000000000;

CREATE TABLE IF NOT EXISTS traffic_usage_monthly (
  period_month TEXT NOT NULL,
  node_id      TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  user_id      UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  device_id    UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  rx_bytes     BIGINT NOT NULL DEFAULT 0,
  tx_bytes     BIGINT NOT NULL DEFAULT 0,
  updated_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (period_month, node_id, user_id, device_id)
);

CREATE INDEX IF NOT EXISTS idx_traffic_monthly_period_node
  ON traffic_usage_monthly (period_month, node_id);

CREATE INDEX IF NOT EXISTS idx_traffic_monthly_period_user
  ON traffic_usage_monthly (period_month, user_id);
