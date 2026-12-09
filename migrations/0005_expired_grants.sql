DELETE FROM server_key
WHERE handoff_id IN (SELECT id FROM handoff WHERE state = 'expired');

CREATE TRIGGER erase_server_grant_on_expiry AFTER UPDATE OF state ON handoff
WHEN OLD.state != 'expired' AND NEW.state = 'expired'
BEGIN
  DELETE FROM server_key WHERE handoff_id = NEW.id;
END;
