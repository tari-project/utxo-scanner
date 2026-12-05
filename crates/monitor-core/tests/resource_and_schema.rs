// Copyright 2026 The Tari Project
// SPDX-License-Identifier: BSD-3-Clause

use std::{
    fs,
    io::{Read, Write},
    net::TcpListener,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use ootle_rs::{Network, provider::ProviderBuilder};
use sqlx::Row;
use tari_crypto::ristretto::RistrettoSecretKey;
use tari_ootle_common_types::{NumPreshards, StateVersion, shard::Shard};
use tari_template_lib_types::{
    ObjectKey,
    ResourceAddress,
    UtxoId,
    crypto::{RistrettoPublicKeyBytes, UtxoTag},
};
use utxo_monitor_core::{
    decrypt::{DecryptPool, ValueLookupFile},
    keys::ViewKeyPair,
    monitor::{Monitor, MonitorConfig, MonitorError},
    store::{Store, UtxoQuery},
    types::{DecryptState, NewUnspentUtxo, ShardBatch},
};

fn resource_address(seed: u8) -> ResourceAddress {
    ResourceAddress::new(ObjectKey::from_array([seed; ObjectKey::LENGTH]))
}

fn stealth_resource_json(view_key: Option<&RistrettoPublicKeyBytes>) -> String {
    let vk_json = match view_key {
        Some(vk) => format!("\"{}\"", hex::encode(vk.as_bytes())),
        None => "null".to_string(),
    };
    format!(
        r#"{{"resource":{{"resource_type":"Stealth","owner_rule":"None","access_rules":{{"mint":"DenyAll","mint_updater":"Locked","burn":"DenyAll","burn_updater":"Locked","recall":"DenyAll","recall_updater":"Locked","withdraw":"AllowAll","withdraw_updater":"Locked","deposit":"AllowAll","deposit_updater":"Locked","update_nft_data":"AllowAll","nft_data_updater":"Locked","freeze":"DenyAll","freeze_updater":"Locked","update_metadata":"DenyAll","metadata_updater":"Owner"}},"metadata":{{}},"total_supply":null,"view_key":{vk_json},"auth_hook":null,"divisibility":6}},"version":1,"total_supply":null}}"#
    )
}

fn write_minimal_lookup_file(tag: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!("utxo_monitor_test_lookup_{tag}_{}.bin", std::process::id()));
    let mut bytes = Vec::with_capacity(32);
    bytes.extend_from_slice(b"VLKT");
    bytes.push(1u8); // LookupFormat::SortedPrefixV1
    bytes.extend_from_slice(&0u64.to_be_bytes()); // min = 0
    bytes.extend_from_slice(&0u64.to_be_bytes()); // max = 0
    bytes.push(8u8); // prefix_len = 8
    bytes.push(1u8); // value_len = 1
    bytes.extend_from_slice(&[0u8; 9]); // 0 * G prefix (8 zero bytes) + offset 0 (1 zero byte)
    fs::write(&path, &bytes).unwrap();
    path
}

struct MockIndexer {
    url: String,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl MockIndexer {
    fn start(resources: Vec<(ResourceAddress, Option<RistrettoPublicKeyBytes>)>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();

        let handle = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                        let mut buf = [0u8; 4096];
                        let n = stream.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let first_line = req.lines().next().unwrap_or("");

                        let mut matched_body = None;
                        for (res_addr, vk) in &resources {
                            let expected_path = format!("/resources/{res_addr}");
                            if first_line.contains(&expected_path) {
                                matched_body = Some(stealth_resource_json(vk.as_ref()));
                                break;
                            }
                        }

                        let (status, body) = match matched_body {
                            Some(b) => ("200 OK", b),
                            None => ("404 Not Found", r#"{"error":"not found"}"#.to_string()),
                        };
                        let resp = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: \
                             close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    },
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    },
                    Err(_) => break,
                }
            }
        });

        Self {
            url: format!("http://{addr}"),
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for MockIndexer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

#[tokio::test]
async fn add_resource_rejects_corrupt_mismatched_and_identity_view_keys_without_persisting() {
    let valid_pair = ViewKeyPair::from_secret(RistrettoSecretKey::from(7u64));
    let other_pair = ViewKeyPair::from_secret(RistrettoSecretKey::from(11u64));

    let res_corrupt = resource_address(1);
    let res_mismatch = resource_address(2);
    let res_identity = resource_address(3);
    let res_valid = resource_address(4);

    let indexer = MockIndexer::start(vec![
        (res_corrupt, Some(valid_pair.public)),
        (res_mismatch, Some(other_pair.public)),
        (res_identity, Some(RistrettoPublicKeyBytes::zero())),
        (res_valid, Some(valid_pair.public)),
    ]);

    let lookup_path = write_minimal_lookup_file("add_resource");
    let lookup = ValueLookupFile::open(&lookup_path).unwrap();
    let store = Store::in_memory().await.unwrap();
    let pool = DecryptPool::new(lookup, 1, store.clone());
    let provider = ProviderBuilder::new()
        .with_network(Network::LocalNet)
        .connect(&indexer.url)
        .await
        .unwrap();
    let monitor = Monitor::new(store.clone(), provider, pool, MonitorConfig {
        num_preshards: NumPreshards::P4,
        poll_interval: Duration::from_secs(60),
        ..Default::default()
    });

    // 1. Non-canonical stored secret bytes paired with a matching public key must fail validation
    // BEFORE inserting into `resources` (otherwise `resources` gets an `active = 1` row that
    // blocks `delete_view_key` with `ViewKeyInUse` and crashes `start_all()` with `CorruptViewKey`).
    let corrupt_row = store
        .insert_view_key("corrupt-scalar", &[0xFF; 32], &valid_pair.public)
        .await
        .unwrap();
    let err = monitor.add_resource(res_corrupt).await.unwrap_err();
    assert!(
        matches!(err, MonitorError::Validation(_)),
        "expected MonitorError::Validation for corrupt stored key, got {err:?}"
    );
    assert!(
        store.list_resources().await.unwrap().is_empty(),
        "corrupt view key must not leave a persisted resource row"
    );
    assert_eq!(monitor.start_all().await.unwrap(), 0);
    monitor.delete_view_key(corrupt_row.id).await.unwrap();

    // 2. Canonical stored secret whose derived public key does not match its stored `public` column
    // must be rejected rather than spawning an ingestor that misclassifies every UTXO as OutOfRange.
    let mismatch_row = store
        .insert_view_key("mismatched-secret", &valid_pair.secret_bytes(), &other_pair.public)
        .await
        .unwrap();
    let err = monitor.add_resource(res_mismatch).await.unwrap_err();
    assert!(
        matches!(err, MonitorError::Validation(_)),
        "expected MonitorError::Validation for mismatched stored key, got {err:?}"
    );
    assert!(store.list_resources().await.unwrap().is_empty());
    monitor.delete_view_key(mismatch_row.id).await.unwrap();

    // 3. Stealth resource embedding the Ristretto identity point `[0u8; 32]` as view key must be
    // rejected even if a zero key row exists in `view_keys`.
    let zero_row = store
        .insert_view_key("zero-key", &[0u8; 32], &RistrettoPublicKeyBytes::zero())
        .await
        .unwrap();
    let err = monitor.add_resource(res_identity).await.unwrap_err();
    assert!(
        matches!(err, MonitorError::Validation(_)),
        "expected MonitorError::Validation for identity resource view key, got {err:?}"
    );
    assert!(store.list_resources().await.unwrap().is_empty());
    monitor.delete_view_key(zero_row.id).await.unwrap();

    // 4. Valid stored view key pair passes all gates and starts the resource task.
    store
        .insert_view_key("valid", &valid_pair.secret_bytes(), &valid_pair.public)
        .await
        .unwrap();
    let added = monitor.add_resource(res_valid).await.unwrap();
    assert!(added.active);
    assert!(monitor.is_running(&res_valid));

    monitor.shutdown();
    let _ = fs::remove_file(lookup_path);
}

#[tokio::test]
async fn utxo_discovery_pagination_pending_decrypt_and_fk_queries_avoid_temp_btree_sorts() {
    let store = Store::in_memory().await.unwrap();
    let pair = ViewKeyPair::from_secret(RistrettoSecretKey::from(3u64));
    let key = store
        .insert_view_key("auditor", &pair.secret_bytes(), &pair.public)
        .await
        .unwrap();

    let res_a = resource_address(10);
    let res_b = resource_address(20);
    store.insert_resource(&res_a, key.id, 6, 0).await.unwrap();
    store.insert_resource(&res_b, key.id, 18, 0).await.unwrap();

    for n in 1u8..=5 {
        let batch = ShardBatch {
            shard: Shard::from(1),
            max_state_version: StateVersion::new(n as u64),
            num_updates: 1,
            unspent: Vec::new(),
            spends: Vec::new(),
        };
        let utxo = NewUnspentUtxo {
            id: UtxoId::from_array([n; 32]),
            tag: UtxoTag::new(n as u32),
            fetch_nonce: pair.public,
            ciphertext: Some(vec![n; 64]),
        };
        store.apply_shard_batch(&res_a, &batch, &[utxo]).await.unwrap();
    }

    let page1 = store
        .query_utxos(&UtxoQuery {
            limit: 2,
            ..UtxoQuery::new(&res_a)
        })
        .await
        .unwrap();
    assert_eq!(page1.len(), 2);
    assert_eq!(page1[0].utxo_id, UtxoId::from_array([5; 32]));
    assert_eq!(page1[1].utxo_id, UtxoId::from_array([4; 32]));

    let page2 = store
        .query_utxos(&UtxoQuery {
            limit: 2,
            after: Some(page1[1].rowid),
            ..UtxoQuery::new(&res_a)
        })
        .await
        .unwrap();
    assert_eq!(page2.len(), 2);
    assert_eq!(page2[0].utxo_id, UtxoId::from_array([3; 32]));
    assert_eq!(page2[1].utxo_id, UtxoId::from_array([2; 32]));

    let pending = store.list_pending_decrypt(&res_a, 3).await.unwrap();
    assert_eq!(pending.len(), 3);

    const UTXO_COLS: &str = "rowid, resource_address, utxo_id, tag, fetch_nonce, ciphertext, value, spend_state, \
                             decrypt_state, fail_lookup_max, created_epoch, created_state_version, spent_epoch, \
                             spent_state_version, first_seen_at, updated_at";

    // Unfiltered `list_utxos` and keyset-paginated `query_utxos` must walk an index in `(resource_address, rowid)`
    // order rather than scanning all rows of the resource and building a temp B-tree sort.
    for (label, sql) in [
        (
            "list_utxos",
            format!("EXPLAIN QUERY PLAN SELECT {UTXO_COLS} FROM utxos WHERE resource_address = ? ORDER BY rowid DESC"),
        ),
        (
            "query_utxos_page1",
            format!(
                "EXPLAIN QUERY PLAN SELECT {UTXO_COLS} FROM utxos WHERE resource_address = ? ORDER BY rowid DESC \
                 LIMIT ?"
            ),
        ),
        (
            "query_utxos_cursor",
            format!(
                "EXPLAIN QUERY PLAN SELECT {UTXO_COLS} FROM utxos WHERE resource_address = ? AND rowid < ? ORDER BY \
                 rowid DESC LIMIT ?"
            ),
        ),
    ] {
        let mut q = sqlx::query(&sql).bind(res_a.to_string());
        if label == "query_utxos_page1" {
            q = q.bind(50i64);
        } else if label == "query_utxos_cursor" {
            q = q.bind(page1[1].rowid).bind(50i64);
        }
        let details: Vec<String> = q
            .fetch_all(store.pool())
            .await
            .unwrap()
            .into_iter()
            .map(|r| r.get::<String, _>("detail"))
            .collect();
        assert!(
            details.iter().all(|d| !d.contains("TEMP B-TREE")),
            "{label} unexpectedly used a temp B-tree sort: {details:?}"
        );
        if label == "query_utxos_cursor" {
            assert!(
                details.iter().any(|d| d.contains("rowid<?")),
                "keyset cursor query did not seek by rowid in index: {details:?}"
            );
        }
    }

    // `list_pending_decrypt` must stream oldest `Decrypting` rows directly from an index without a temp B-tree sort.
    let pending_plan: Vec<String> = sqlx::query(
        "EXPLAIN QUERY PLAN SELECT utxo_id, ciphertext FROM utxos WHERE resource_address = ? AND decrypt_state = ? \
         AND ciphertext IS NOT NULL ORDER BY first_seen_at LIMIT ?",
    )
    .bind(res_a.to_string())
    .bind(DecryptState::Decrypting.as_str())
    .bind(1024i64)
    .fetch_all(store.pool())
    .await
    .unwrap()
    .into_iter()
    .map(|r| r.get::<String, _>("detail"))
    .collect();
    assert!(
        pending_plan.iter().all(|d| !d.contains("TEMP B-TREE")),
        "list_pending_decrypt unexpectedly used a temp B-tree sort: {pending_plan:?}"
    );

    // `resources.view_key_id` foreign key lookup must be indexed rather than scanning `resources`.
    let fk_plan: Vec<String> = sqlx::query("EXPLAIN QUERY PLAN SELECT 1 FROM resources WHERE view_key_id = ?")
        .bind(key.id)
        .fetch_all(store.pool())
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.get::<String, _>("detail"))
        .collect();
    assert!(
        fk_plan.iter().any(|d| d.contains("USING") && d.contains("INDEX")),
        "resources(view_key_id) lookup did not use an index: {fk_plan:?}"
    );

    // Re-opening a file-backed WAL database preserves idempotent migrations and index coverage.
    let db_path = std::env::temp_dir().join(format!("utxo_monitor_schema_upgrade_{}.db", std::process::id()));
    let _ = fs::remove_file(&db_path);
    {
        let disk_store = Store::open(&db_path).await.unwrap();
        let disk_key = disk_store
            .insert_view_key("disk", &pair.secret_bytes(), &pair.public)
            .await
            .unwrap();
        disk_store.insert_resource(&res_a, disk_key.id, 6, 0).await.unwrap();
    }
    {
        let reopened = Store::open(&db_path).await.unwrap();
        assert_eq!(reopened.list_resources().await.unwrap().len(), 1);
    }
    let _ = fs::remove_file(&db_path);
    let _ = fs::remove_file(db_path.with_extension("db-wal"));
    let _ = fs::remove_file(db_path.with_extension("db-shm"));
}
