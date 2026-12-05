-- Index `(resource_address)` so SQLite's implicit trailing `rowid` B-tree key satisfies
-- unfiltered discovery-order queries (`WHERE resource_address = ? [AND rowid < ?] ORDER BY rowid DESC`)
-- without scanning all rows of the resource and building a temporary sort B-tree.
CREATE INDEX idx_utxos_resource_discovery ON utxos (resource_address);

-- Partial index covering `Store::list_pending_decrypt` (`WHERE resource_address = ? AND
-- decrypt_state = ? AND ciphertext IS NOT NULL ORDER BY first_seen_at LIMIT ?`) without
-- per-page temporary sort B-trees during backfill.
CREATE INDEX idx_utxos_pending_decrypt ON utxos (resource_address, decrypt_state, first_seen_at)
    WHERE ciphertext IS NOT NULL;

-- Index the foreign key `resources.view_key_id -> view_keys.id`.
CREATE INDEX idx_resources_view_key ON resources (view_key_id);
