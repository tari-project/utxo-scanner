// Copyright 2026 The Tari Project
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::HashSet;

use futures::Stream;
use ootle_rs::provider::{IndexerProvider, StealthUtxoFrame, StealthUtxoWatchRequest, UtxoWatcherError};
use tari_ootle_common_types::engine_types::Utxo;
use tari_template_lib_types::{
    ResourceAddress,
    UtxoId,
    crypto::{RistrettoPublicKeyBytes, UtxoTag},
};
use tracing::warn;

use crate::{error::IngestError, types::NewUnspentUtxo};

/// The ingestion loop's view of the indexer: a frame stream plus the batched fetch that resolves
/// `Unspent` fetch keys to full outputs. Abstracted so the loop is testable without an indexer.
pub trait UtxoSource: Send + Sync {
    fn watch(
        &self,
        request: StealthUtxoWatchRequest,
    ) -> impl Stream<Item = Result<StealthUtxoFrame, UtxoWatcherError>> + Send;

    fn fetch_unspent(
        &self,
        resource_address: ResourceAddress,
        pairs: &[(UtxoTag, RistrettoPublicKeyBytes)],
    ) -> impl Future<Output = Result<Vec<NewUnspentUtxo>, IngestError>> + Send;
}

/// [`UtxoSource`] backed by an [`IndexerProvider`].
#[derive(Debug, Clone)]
pub struct IndexerUtxoSource<W> {
    provider: IndexerProvider<W>,
}

impl<W> IndexerUtxoSource<W> {
    pub fn new(provider: IndexerProvider<W>) -> Self {
        Self { provider }
    }
}

impl<W: Send + Sync> UtxoSource for IndexerUtxoSource<W> {
    fn watch(
        &self,
        request: StealthUtxoWatchRequest,
    ) -> impl Stream<Item = Result<StealthUtxoFrame, UtxoWatcherError>> + Send {
        self.provider.watch_stealth_utxos(request).into_stream()
    }

    async fn fetch_unspent(
        &self,
        resource_address: ResourceAddress,
        pairs: &[(UtxoTag, RistrettoPublicKeyBytes)],
    ) -> Result<Vec<NewUnspentUtxo>, IngestError> {
        let unique_pairs = dedup_fetch_pairs(pairs);
        let fetched = self
            .provider
            .fetch_unspent_utxos(resource_address, &unique_pairs)
            .await?;
        Ok(resolve_fetched_utxos(&unique_pairs, fetched))
    }
}

/// Deduplicates `(tag, public_nonce)` fetch keys while preserving first-seen order so outputs
/// sharing a fetch key (or re-versioned across freeze/unfreeze) are not re-queried across
/// `fetch_unspent_utxos` request chunks.
pub fn dedup_fetch_pairs(pairs: &[(UtxoTag, RistrettoPublicKeyBytes)]) -> Vec<(UtxoTag, RistrettoPublicKeyBytes)> {
    let mut seen = HashSet::with_capacity(pairs.len());
    pairs.iter().copied().filter(|pair| seen.insert(*pair)).collect()
}

/// Converts fetched `(UtxoId, Utxo)` pairs into [`NewUnspentUtxo`] rows, discarding unrequested
/// `(tag, fetch_nonce)` outputs and deduplicating by `UtxoId` in first-seen order.
pub fn resolve_fetched_utxos(
    requested_pairs: &[(UtxoTag, RistrettoPublicKeyBytes)],
    fetched: impl IntoIterator<Item = (UtxoId, Utxo)>,
) -> Vec<NewUnspentUtxo> {
    let requested: HashSet<(UtxoTag, RistrettoPublicKeyBytes)> = requested_pairs.iter().copied().collect();
    let mut seen_ids = HashSet::new();
    let mut out = Vec::new();
    for item in fetched {
        let Some(utxo) = convert_fetched_utxo(item) else {
            continue;
        };
        if !requested.contains(&(utxo.tag, utxo.fetch_nonce)) {
            warn!(
                utxo_id = %utxo.id,
                tag = %utxo.tag,
                "fetched UTXO fetch key was not requested; skipping",
            );
            continue;
        }
        if seen_ids.insert(utxo.id) {
            out.push(utxo);
        }
    }
    out
}

/// Converts a fetched `(UtxoId, Utxo)` substate into the persistence shape, extracting the tag,
/// fetch nonce, and the 64-byte viewable-balance ciphertext (`encrypted || public_nonce`).
pub fn convert_fetched_utxo((id, utxo): (UtxoId, Utxo)) -> Option<NewUnspentUtxo> {
    let Some(output) = utxo.into_output() else {
        // /utxos/fetch returns unspent outputs only; a burnt (output-less) substate here is an
        // indexer bug.
        warn!(utxo_id = %id, "fetched UTXO has no output body; skipping");
        return None;
    };
    let ciphertext = output.output.viewable_balance.as_ref().map(|vb| {
        let mut bytes = Vec::with_capacity(64);
        bytes.extend_from_slice(vb.encrypted.as_bytes());
        bytes.extend_from_slice(vb.public_nonce.as_bytes());
        bytes
    });
    Some(NewUnspentUtxo {
        id,
        tag: output.tag,
        fetch_nonce: output.output.public_nonce,
        ciphertext,
    })
}

#[cfg(test)]
mod tests {
    use std::{
        io::{Read, Write},
        net::TcpListener,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

    use ootle_rs::{Network, provider::ProviderBuilder};
    use tari_ootle_common_types::engine_types::{
        UtxoOutput,
        crypto::{ElgamalVerifiableBalanceBytes, OutputBody},
    };
    use tari_template_lib_types::{EncryptedData, stealth::SpendAuthorization};

    use super::*;
    use crate::test_utils::{nonce, test_resource_address, utxo_id};

    fn make_utxo(tag: u32, fetch_nonce_seed: u8, enc_seed: u8) -> Utxo {
        Utxo::new(UtxoOutput {
            output: OutputBody {
                public_nonce: nonce(fetch_nonce_seed),
                encrypted_data: EncryptedData::empty(),
                minimum_value_promise: 0,
                viewable_balance: Some(ElgamalVerifiableBalanceBytes {
                    encrypted: nonce(enc_seed),
                    public_nonce: nonce(enc_seed.wrapping_add(1)),
                }),
            },
            auth: SpendAuthorization::Key(nonce(enc_seed)),
            tag: UtxoTag::new(tag),
        })
    }

    #[test]
    fn resolve_fetched_utxos_deduplicates_ids_and_drops_unrequested_keys() {
        let pair_a = (UtxoTag::new(7), nonce(1));
        let pair_b = (UtxoTag::new(8), nonce(2));
        let requested = dedup_fetch_pairs(&[pair_a, pair_b, pair_a]);
        assert_eq!(requested, vec![pair_a, pair_b]);

        let mut burnt = make_utxo(7, 1, 10);
        burnt.burn();

        let resolved = resolve_fetched_utxos(&requested, vec![
            // Two distinct commitments sharing `pair_a` are both retained once.
            (utxo_id(1), make_utxo(7, 1, 10)),
            (utxo_id(2), make_utxo(7, 1, 20)),
            // Duplicate UtxoId is collapsed.
            (utxo_id(1), make_utxo(7, 1, 10)),
            // Unrequested `(tag, fetch_nonce)` output is discarded.
            (utxo_id(3), make_utxo(99, 9, 30)),
            // Output-less burnt substate is discarded.
            (utxo_id(4), burnt),
            // Matching `pair_b` output is retained.
            (utxo_id(5), make_utxo(8, 2, 50)),
        ]);

        let ids: Vec<UtxoId> = resolved.iter().map(|u| u.id).collect();
        assert_eq!(ids, vec![utxo_id(1), utxo_id(2), utxo_id(5)]);
    }

    #[tokio::test]
    async fn fetch_unspent_deduplicates_pairs_before_chunked_requests() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();

        let requests = Arc::new(AtomicUsize::new(0));
        let requests_bg = requests.clone();
        let stop = Arc::new(AtomicUsize::new(0));
        let stop_bg = stop.clone();

        let server = std::thread::spawn(move || {
            while stop_bg.load(Ordering::Relaxed) == 0 {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                        let mut buf = [0u8; 8192];
                        let _ = stream.read(&mut buf);
                        requests_bg.fetch_add(1, Ordering::SeqCst);
                        let body = r#"{"utxos":[]}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: \
                             close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    },
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    },
                    Err(_) => break,
                }
            }
        });

        let provider = ProviderBuilder::new()
            .with_network(Network::LocalNet)
            .connect(&format!("http://{addr}"))
            .await
            .unwrap();
        let source = IndexerUtxoSource::new(provider);

        // 1,005 pairs consisting of only 2 distinct `(tag, public_nonce)` keys: without
        // deduplication, `fetch_unspent_utxos` splits at 1,000 and issues 2 HTTP requests.
        let mut pairs = vec![(UtxoTag::new(7), nonce(1)); 1004];
        pairs.push((UtxoTag::new(8), nonce(2)));

        let out = source.fetch_unspent(test_resource_address(), &pairs).await.unwrap();
        stop.store(1, Ordering::Relaxed);
        let _ = server.join();

        assert!(out.is_empty());
        assert_eq!(requests.load(Ordering::SeqCst), 1);
    }
}
