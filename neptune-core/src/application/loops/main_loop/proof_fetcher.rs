use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt;
use futures::TryStreamExt;
use itertools::Itertools;
use libp2p::PeerId;
use neptune_consensus::block::Block;
use rand::seq::SliceRandom;
use tasm_lib::prelude::Digest;
use tokio::sync::broadcast;
use tokio::sync::oneshot;
use tokio::sync::Mutex;
use tokio::time::Interval;
use tokio::time::MissedTickBehavior;
use tracing::info;
use tracing::warn;

use crate::application::loops::peer_loop::channel::MainToPeerTask;
use crate::state::GlobalStateLock;

/// How long to wait for a peer to send a block.
const PEER_TIMEOUT: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 20 });

/// How long to wait between two requests. Peers limit how many blocks they
/// serve per minute.
const REQUEST_PERIOD: Duration = Duration::from_millis(100);

/// How many blocks to fetch at a time.
const NUM_CONCURRENT_FETCHES: usize = 5;

/// Fetches blocks with their proofs from the peers that store them.
#[derive(Debug, Clone)]
pub(super) struct ProofFetcher {
    global_state_lock: GlobalStateLock,
    main_to_peer_broadcast_tx: broadcast::Sender<MainToPeerTask>,
    request_ticks: Arc<Mutex<Interval>>,

    /// The blocks being fetched, by hash, and where to send them.
    awaited: Arc<Mutex<HashMap<Digest, oneshot::Sender<Block>>>>,
}

impl ProofFetcher {
    pub(super) fn new(
        global_state_lock: GlobalStateLock,
        main_to_peer_broadcast_tx: broadcast::Sender<MainToPeerTask>,
    ) -> Self {
        let mut request_ticks = tokio::time::interval(REQUEST_PERIOD);
        request_ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
        Self {
            global_state_lock,
            main_to_peer_broadcast_tx,
            request_ticks: Arc::new(Mutex::new(request_ticks)),
            awaited: Arc::default(),
        }
    }

    /// Hand over a requested block that a peer sent.
    pub(super) async fn receive(&self, block: Block) {
        if let Some(sender) = self.awaited.lock().await.remove(&block.hash()) {
            // It is fine if nobody waits for the block any longer.
            let _ = sender.send(block);
        }
    }

    /// The connected peers that store block proofs, in random order.
    fn peers(&self) -> Vec<PeerId> {
        let mut peers = self
            .global_state_lock
            .peers()
            .snapshot()
            .into_iter()
            .filter(|(_, info)| info.stores_block_proofs())
            .map(|(peer, _)| peer)
            .collect_vec();
        peers.shuffle(&mut rand::rng());

        peers
    }

    /// Ask one peer after the other for the block with its proof. Returns
    /// `None` if no peer sends it.
    pub(super) async fn fetch(&self, block_hash: Digest) -> Option<Block> {
        let (sender, mut receiver) = oneshot::channel();
        self.awaited.lock().await.insert(block_hash, sender);
        for target_peer in self.peers() {
            self.request_ticks.lock().await.tick().await;

            // Sending fails only if no peer is connected.
            let _ = self
                .main_to_peer_broadcast_tx
                .send(MainToPeerTask::RequestBlockWithProof {
                    target_peer,
                    block_hash,
                });
            if let Ok(block) = tokio::time::timeout(PEER_TIMEOUT, &mut receiver).await {
                return block.ok();
            }
        }
        self.awaited.lock().await.remove(&block_hash);

        None
    }

    /// Fetch and store the proofs of all canonical blocks that are stored
    /// without them.
    pub(super) async fn fetch_missing_proofs(self) {
        let tip_height = self
            .global_state_lock
            .lock(|state| state.chain.tip_height())
            .await;
        info!("Fetching missing block proofs up to height {tip_height}");

        let mut num_stored = 0;
        let mut num_missing = 0;
        let mut results = futures::stream::iter(1..=tip_height.value())
            .map(|height| self.fetch_proof_if_missing(height))
            .buffered(NUM_CONCURRENT_FETCHES)
            .enumerate()
            .map(|(i, result)| result.map(|found| (i + 1, found)))
            .boxed();
        loop {
            match results.try_next().await {
                Ok(Some((height, found))) => {
                    match found {
                        Some(true) => num_stored += 1,
                        Some(false) => num_missing += 1,
                        None => (),
                    }
                    if height % 1000 == 0 {
                        info!("Fetched missing block proofs up to height {height}");
                    }
                }
                Ok(None) => break,
                Err(error) => {
                    warn!("Stopped fetching missing block proofs: {error}");
                    return;
                }
            }
        }

        info!("Stored {num_stored} missing block proofs");
        if num_missing > 0 {
            warn!("No peer sent the proofs of {num_missing} blocks");
        }
    }

    /// If the canonical block of this height is stored without its proof, fetch
    /// and store it. Returns whether that succeeded, or `None` if there was
    /// nothing to do.
    async fn fetch_proof_if_missing(&self, height: u64) -> anyhow::Result<Option<bool>> {
        let block_hash = {
            let state = self.global_state_lock.lock_guard().await;
            let archival_state = state.chain.archival_state();
            let block_mmr = archival_state.archival_block_mmr.ammr();
            let Some(block_hash) = block_mmr.try_get_leaf(height).await else {
                return Ok(None);
            };
            if !archival_state.lacks_block_proof(block_hash).await? {
                return Ok(None);
            }

            block_hash
        };

        while self.peers().is_empty() {
            tokio::time::sleep(PEER_TIMEOUT).await;
        }

        let Some(block) = self.fetch(block_hash).await else {
            return Ok(Some(false));
        };
        self.global_state_lock
            .clone()
            .lock_guard_mut()
            .await
            .store_block_not_tip(block)
            .await?;

        Ok(Some(true))
    }
}
