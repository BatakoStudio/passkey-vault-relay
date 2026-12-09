ALTER TABLE handoff ADD COLUMN owner_subject TEXT;
ALTER TABLE handoff ADD COLUMN recipient_subject TEXT;
CREATE INDEX handoff_recipient_subject ON handoff(recipient_subject);
