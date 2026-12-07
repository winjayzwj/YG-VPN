-- 004_app_releases.sql
-- Client app update push & release history (controlled via Admin Console / release script)

CREATE TABLE IF NOT EXISTS app_releases (
  id            TEXT PRIMARY KEY,
  platform      TEXT NOT NULL DEFAULT 'macos',
  version       TEXT NOT NULL,
  build         INTEGER NOT NULL DEFAULT 1,
  download_url  TEXT NOT NULL,
  sha256        TEXT NOT NULL DEFAULT '',
  release_notes TEXT NOT NULL DEFAULT '',
  force_update  BOOLEAN NOT NULL DEFAULT FALSE,
  is_active     BOOLEAN NOT NULL DEFAULT TRUE,
  published_by  TEXT NOT NULL DEFAULT '',
  published_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_app_releases_platform_active
  ON app_releases (platform, is_active, published_at DESC);
