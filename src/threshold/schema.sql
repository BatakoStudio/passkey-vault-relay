CREATE TABLE threshold_device (
  vault_id TEXT NOT NULL,
  device_id TEXT NOT NULL,
  subject TEXT NOT NULL,
  proof_key TEXT NOT NULL,
  revoked_at INTEGER,
  delivery_key TEXT,
  UNIQUE (vault_id, delivery_key),
  PRIMARY KEY (vault_id, device_id)
);
CREATE TABLE threshold_record (
  vault_id TEXT NOT NULL,
  record_id TEXT NOT NULL,
  enc TEXT NOT NULL,
  PRIMARY KEY (vault_id, record_id),
  UNIQUE (vault_id, enc)
);
CREATE TABLE threshold_nonce (
  vault_id TEXT NOT NULL,
  device_id TEXT NOT NULL,
  nonce TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  PRIMARY KEY (vault_id, device_id, nonce)
);
CREATE INDEX threshold_nonce_expiry ON threshold_nonce (expires_at);
CREATE TABLE threshold_vault_epoch (
  vault_id TEXT PRIMARY KEY NOT NULL,
  epoch INTEGER NOT NULL CHECK(epoch >= 2),
  relay_public TEXT NOT NULL
);

CREATE TABLE threshold_delivery (
  vault_id TEXT NOT NULL,
  device_id TEXT NOT NULL,
  epoch INTEGER NOT NULL CHECK(epoch >= 2),
  recipient_key TEXT NOT NULL,
  device_public TEXT NOT NULL,
  enc TEXT NOT NULL,
  ct TEXT NOT NULL,
  PRIMARY KEY (vault_id,device_id,epoch)
);
