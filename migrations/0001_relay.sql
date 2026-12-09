CREATE TABLE handoff (
  id TEXT PRIMARY KEY, owner_hash TEXT NOT NULL, recipient_hash TEXT,
  request TEXT, approval TEXT, record TEXT, expires INTEGER NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('invited', 'requested', 'approved', 'received', 'expired'))
);
CREATE TABLE handoff_history (
  sequence INTEGER PRIMARY KEY, handoff_id TEXT NOT NULL,
  actor TEXT NOT NULL, recipient TEXT NOT NULL,
  action TEXT NOT NULL CHECK (action IN ('approved', 'received', 'expired')),
  occurred_at INTEGER NOT NULL
);
CREATE TRIGGER record_handoff_state AFTER UPDATE OF state ON handoff
WHEN NEW.state IN ('approved', 'received', 'expired') AND NEW.state != OLD.state
BEGIN
  INSERT INTO handoff_history (handoff_id, actor, recipient, action, occurred_at)
  VALUES (NEW.id, CASE NEW.state WHEN 'approved' THEN 'A' WHEN 'received' THEN 'B' ELSE 'server' END,
          'B', NEW.state, unixepoch());
END;
