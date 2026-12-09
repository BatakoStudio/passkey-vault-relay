ALTER TABLE handoff ADD COLUMN mode TEXT NOT NULL DEFAULT 'device' CHECK (mode IN ('device', 'server'));

CREATE TABLE server_key (
  handoff_id TEXT PRIMARY KEY,
  credential_id TEXT NOT NULL UNIQUE,
  credential_public_key TEXT NOT NULL,
  counter INTEGER NOT NULL,
  prf_salt TEXT NOT NULL,
  transit_box TEXT NOT NULL,
  approved_box TEXT
);

CREATE TABLE passkey_challenge (
  id TEXT PRIMARY KEY,
  purpose TEXT NOT NULL CHECK (purpose IN ('register','read')),
  handoff_id TEXT,
  challenge TEXT NOT NULL,
  expires INTEGER NOT NULL
);

CREATE TRIGGER retain_server_box AFTER UPDATE OF state ON handoff
WHEN NEW.mode='server' AND OLD.state='approved' AND NEW.state='received'
BEGIN
  UPDATE server_key SET approved_box=OLD.approval WHERE handoff_id=NEW.id;
END;
