CREATE TABLE IF NOT EXISTS app_fixture (
  id TEXT PRIMARY KEY,
  owner TEXT NOT NULL,
  recipient TEXT NOT NULL,
  payload TEXT NOT NULL,
  expires INTEGER NOT NULL
);
