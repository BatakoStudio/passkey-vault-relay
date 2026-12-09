ALTER TABLE handoff ADD COLUMN revoked_at INTEGER;

CREATE TRIGGER erase_server_grant_on_revocation AFTER UPDATE OF revoked_at ON handoff
WHEN OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL
BEGIN
  DELETE FROM server_key WHERE handoff_id = NEW.id;
END;
